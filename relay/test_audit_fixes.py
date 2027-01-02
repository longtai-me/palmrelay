"""Regression tests for the self-hosted relay (multi_auth, multi_relay, oauth, mcp_defenses, mailer,
webauthn_hw). Everything runs in-process: no network, no live server."""
import asyncio
import ipaddress
import json
import sqlite3
import threading
import time

import pytest
from starlette.websockets import WebSocketDisconnect

import multi_auth
import multi_relay
import oauth
from mailer import Mailer, normalize_email
from mcp_defenses import OTP_MASK, _check_ip_blocked, enforce_argument_firewall, sanitize_untrusted_data
from multi_auth import MultiUserAuth, totp_at
from multi_relay import PHONE_INITIALIZING_MSG, SESSION_COOKIE, ConnectedDevice, MultiRelayServer, permission_error_reply
from webauthn_hw import HardwareWebAuthn


def test_mailer_handles_empty_smtp_port(monkeypatch):
    monkeypatch.setenv("SMTP_PORT", "")
    m = Mailer.from_env("relay.example.com")
    assert m.smtp_port == 587


def test_mcp_defenses_batch_get_file_content_uri_and_ipv6_wildcard():
    # get_file with content:// inside batch_actions must succeed
    cleaned = enforce_argument_firewall(
        "batch_actions",
        {"steps": [{"type": "get_file", "uri": "content://media/external/images/media/1"}]},
    )
    assert cleaned["steps"][0]["uri"] == "content://media/external/images/media/1"

    # open_and_wait allows http://
    cleaned_http = enforce_argument_firewall("open_and_wait", {"url": "http://example.com/ok"})
    assert cleaned_http["url"] == "http://example.com/ok"

    # IPv6 wildcard DNS SSRF must be blocked
    with pytest.raises(ValueError, match="SSRF"):
        enforce_argument_firewall("open_url", {"url": "https://0--1.sslip.io/secret"})
    with pytest.raises(ValueError, match="SSRF"):
        enforce_argument_firewall("open_url", {"url": "https://fe80--1.sslip.io/secret"})


def test_webauthn_rejects_cross_origin():
    import base64
    import json

    svc = HardwareWebAuthn("relay.example.com")
    cd = base64.urlsafe_b64encode(
        json.dumps({
            "type": "webauthn.get",
            "origin": "https://relay.example.com",
            "challenge": "abc",
            "crossOrigin": True,
        }).encode()
    ).decode().rstrip("=")
    with pytest.raises(ValueError, match="cross-origin"):
        svc.verify_assertion(
            "u1",
            {"response": {"clientDataJSON": cd, "authenticatorData": "AAAA", "signature": "AAAA"}},
            {"public_key_pem": "", "alg": -7, "sign_count": 0},
        )


# ---------------------------------------------------------------------------------------------------------------
# Shared fixtures and helpers
# ---------------------------------------------------------------------------------------------------------------

HOST = "relay.example.test"
EMAIL = "owner@example.test"
PASSWORD = "Correct-Test-Passphrase!42"
IP = "198.51.100.20"


class _CaptureMailer:
    """Keeps the registration code instead of sending mail."""

    def __init__(self):
        self.codes: dict[str, str] = {}

    async def send_registration_verification(self, to_email: str, code: str) -> None:
        self.codes[to_email.lower()] = code

    async def send_login_notification(self, *args, **kwargs) -> None:
        pass


class _FakeWS:
    """Just enough of a Starlette WebSocket for the relay's phone and E2EE-proxy handlers."""

    def __init__(self, headers: dict | None = None, slug: str | None = None):
        self.headers = dict(headers or {})
        self.path_params = {"slug": slug} if slug is not None else {}
        self.accepted = False
        self.sent: list[dict] = []
        self.closed: list[int] = []
        self.denied: list[tuple[int, bytes]] = []
        self._incoming: asyncio.Queue = asyncio.Queue()

    async def accept(self) -> None:
        self.accepted = True

    async def send_text(self, text: str) -> None:
        self.sent.append(json.loads(text))

    async def receive_text(self) -> str:
        item = await self._incoming.get()
        if item is None:
            raise WebSocketDisconnect()
        return item

    async def close(self, code: int = 1000, reason: str = "") -> None:
        self.closed.append(code)

    async def send_denial_response(self, response) -> None:
        self.denied.append((response.status_code, bytes(response.body)))

    def feed(self, frame: dict | None) -> None:
        """Queues a frame from the peer; None disconnects."""
        self._incoming.put_nowait(None if frame is None else json.dumps(frame))


@pytest.fixture
def auth(tmp_path):
    a = MultiUserAuth(db_path=str(tmp_path / "audit.sqlite3"), relay_secret="A" * 48, public_host=HOST,
                      mailer=_CaptureMailer(), webauthn=HardwareWebAuthn(HOST))
    yield a
    a.close()


@pytest.fixture
def relay(auth):
    return MultiRelayServer(auth=auth, public_host=HOST)


def _new_user(auth, email: str = EMAIL) -> str:
    reg = asyncio.run(auth.start_registration(email, PASSWORD, ip="198.51.100.1"))
    return auth.complete_registration(reg["reg_id"], auth.mailer.codes[email])["user_id"]


def _new_paired_user(auth, email: str = EMAIL) -> tuple[str, str]:
    """Registers an account with one paired phone; returns (user_id, device_token)."""
    async def go():
        reg = await auth.start_registration(email, PASSWORD, ip="198.51.100.1")
        return await auth.complete_registration_and_pair(
            reg["reg_id"], auth.mailer.codes[email], device_id="and_audit123456", device_name="Audit Pixel",
            ip="198.51.100.1")
    res = asyncio.run(go())
    return auth.authenticate_device_token(res["device_token"])["user_id"], res["device_token"]


def _slug(auth, uid: str) -> str:
    return auth.account_summary(uid)["mcp_url"].split("/u/")[1].split("/")[0]


def _session_version(auth, uid: str) -> int:
    return int(auth._conn.execute("SELECT session_version FROM users WHERE id = ?", (uid,)).fetchone()[0])


def _enable_totp(auth, uid: str) -> str:
    secret = auth.start_totp_setup(uid)["totp_secret"]
    auth.verify_totp_setup(uid, totp_at(secret, int(time.time() // 30)), password=PASSWORD)
    return secret


def _fresh_totp(auth, uid: str, secret: str) -> str:
    """A code the account accepts right now. An accepted time-step is single-use, so the test rewinds it."""
    auth._conn.execute("UPDATE users SET last_totp_step = -1 WHERE id = ?", (uid,))
    return totp_at(secret, int(time.time() // 30))


def _wrong_totp(secret: str) -> str:
    cur = int(time.time() // 30)
    valid = {totp_at(secret, step) for step in range(cur - 2, cur + 3)}
    return next(c for c in ("000000", "111111", "222222", "333333", "444444", "555555") if c not in valid)


async def _until(predicate, timeout: float = 3.0) -> None:
    deadline = time.monotonic() + timeout
    while not predicate():
        assert time.monotonic() < deadline, "condition not reached in time"
        await asyncio.sleep(0.005)


async def _asgi(app, method: str, path: str, body=None, headers=(), ip: str = "203.0.113.10"):
    sent: list[dict] = []
    payload = json.dumps(body).encode("utf-8") if body is not None else b""
    hdrs = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in headers]
    if body is not None:
        hdrs.append((b"content-type", b"application/json"))

    async def receive():
        return {"type": "http.request", "body": payload, "more_body": False}

    async def send(message):
        sent.append(message)

    await app({"type": "http", "method": method, "path": path, "raw_path": path.encode("latin-1"),
               "query_string": b"", "headers": hdrs, "client": (ip, 50000)}, receive, send)
    return sent[0]["status"], b"".join(m.get("body", b"") for m in sent[1:])


# ---------- per-IP limit before email parsing, no scrypt for malformed emails ----------

def test_ip_limit_precedes_email_parsing_and_bad_emails_skip_scrypt(auth, monkeypatch):
    scrypt_runs: list[str] = []
    real_verify = multi_auth.verify_password

    def counting_verify(password, stored):
        scrypt_runs.append(password)
        return real_verify(password, stored)

    monkeypatch.setattr(multi_auth, "verify_password", counting_verify)
    malformed = ["", None, "plainaddress", "no-at.example.test", "a b@example.test", "evil\r\nx@example.test",
                 "@example.test", "user@", "x" * 300 + "@example.test", "two@@example.test"]
    for bad in malformed * 2:
        with pytest.raises(ValueError):
            normalize_email(bad)
        with pytest.raises(PermissionError) as err:
            auth._authenticate_password(bad, "some-password-guess", IP)
        assert str(err.value) == "invalid_credentials: 帳號或密碼錯誤"     # same answer as a wrong password
    assert scrypt_runs == [], "a malformed email must not cost a scrypt run"

    # Those 20 requests used up the address's allowance: the limiter answers before the email is even parsed.
    for email in ("still-not-an-email", "someone@example.test"):
        with pytest.raises(PermissionError, match="rate_limited"):
            auth._authenticate_password(email, "some-password-guess", IP)
    assert scrypt_runs == []

    # A well-formed unknown account from another address still pays the dummy scrypt (no timing oracle).
    with pytest.raises(PermissionError) as err:
        auth._authenticate_password("someone@example.test", "some-password-guess", "198.51.100.21")
    assert str(err.value).startswith("invalid_credentials:") and scrypt_runs == ["some-password-guess"]


# ---------- attempts are reserved atomically, refunded only on success, and bounded ----------

def test_parallel_wrong_passwords_cannot_outrun_the_limiter(auth, monkeypatch):
    _new_user(auth)
    in_scrypt: list[str] = []
    release = threading.Event()

    def slow_verify(password, stored):
        in_scrypt.append(password)
        release.wait(10)   # keep every caller "inside scrypt" until all 40 requests have met the limiter
        return False

    monkeypatch.setattr(multi_auth, "verify_password", slow_verify)
    outcomes: list[str] = []

    def guess(i: int) -> None:
        try:
            auth._authenticate_password(EMAIL, f"wrong-guess-{i:03d}", IP)
        except PermissionError as e:
            outcomes.append(str(e))

    threads = [threading.Thread(target=guess, args=(i,)) for i in range(40)]
    for t in threads:
        t.start()
    deadline = time.monotonic() + 10
    while outcomes.count("rate_limited") < 20 and time.monotonic() < deadline:
        time.sleep(0.005)
    release.set()
    for t in threads:
        t.join(10)
    # 20 per account+address per 10 minutes: of 40 simultaneous guesses exactly 20 got a password comparison.
    assert len(in_scrypt) == 20, f"{len(in_scrypt)} parallel guesses reached the password check"
    assert outcomes.count("rate_limited") == 20 and sum(o.startswith("invalid_credentials:") for o in outcomes) == 20


def test_successful_logins_are_refunded_and_failures_stay_counted(auth, monkeypatch):
    uid = _new_user(auth)
    monkeypatch.setattr(multi_auth, "verify_password", lambda pw, stored: bool(stored) and pw == PASSWORD)
    for _ in range(25):   # far beyond every limit: a correct login never spends allowance
        assert auth._authenticate_password(EMAIL, PASSWORD, IP)["id"] == uid
    assert not any(hits for key, hits in auth._login_attempts.items() if key.startswith("login_"))

    for _ in range(19):
        with pytest.raises(PermissionError, match="^invalid_credentials:"):
            auth._authenticate_password(EMAIL, "wrong", IP)
    assert len(auth._login_attempts[f"login_acct_ip:{EMAIL}:{IP}"]) == 19
    assert len(auth._login_attempts[f"login_ip:{IP}"]) == 19 and len(auth._login_attempts[f"login_acct:{EMAIL}"]) == 19
    assert auth._authenticate_password(EMAIL, PASSWORD, IP)["id"] == uid   # takes the 20th slot and gives it back
    assert len(auth._login_attempts[f"login_acct_ip:{EMAIL}:{IP}"]) == 19
    with pytest.raises(PermissionError, match="^invalid_credentials:"):
        auth._authenticate_password(EMAIL, "wrong", IP)
    with pytest.raises(PermissionError, match="rate_limited"):
        auth._authenticate_password(EMAIL, "wrong", IP)


def test_rate_limit_state_is_bounded_and_refund_is_exact(auth):
    for _ in range(auth._RATE_MAX_HITS * 4):
        auth.record_failure("factor_pw_fail:usr_someone")
    assert len(auth._login_attempts["factor_pw_fail:usr_someone"]) == auth._RATE_MAX_HITS
    for i in range(auth._RATE_MAX_KEYS + 64):
        auth.record_failure(f"spray:{i}")
    assert len(auth._login_attempts) <= auth._RATE_MAX_KEYS

    first = auth.consume_rate_limit("refund-check", limit=2, window=60.0)
    second = auth.consume_rate_limit("refund-check", limit=2, window=60.0)
    with pytest.raises(PermissionError, match="rate_limited"):
        auth.consume_rate_limit("refund-check", limit=2, window=60.0)
    auth.refund_rate_limit("refund-check", first)
    assert list(auth._login_attempts["refund-check"]) == [second]
    auth.refund_rate_limit("refund-check", -1.0)        # not a hit of this key: nothing happens
    assert list(auth._login_attempts["refund-check"]) == [second]
    auth.refund_rate_limit("refund-check", second)
    assert "refund-check" not in auth._login_attempts
    auth.refund_rate_limit("refund-check", second)      # nothing left to refund


def test_mfa_attempt_is_reserved_before_the_code_is_checked(auth, monkeypatch):
    uid = _new_user(auth)
    secret = _enable_totp(auth, uid)
    on_the_books: list[int] = []
    real_verify_totp = multi_auth.verify_totp_code

    def spying_verify(*args, **kwargs):
        on_the_books.append(len(auth._login_attempts.get(f"mfa_acct:{uid}", ())))
        return real_verify_totp(*args, **kwargs)

    monkeypatch.setattr(multi_auth, "verify_totp_code", spying_verify)

    def ticket() -> str:
        return auth._issue_login_mfa_challenge(
            uid, "web", True, [], session_version=_session_version(auth, uid))["mfa_ticket"]

    for n in range(5):
        with pytest.raises(PermissionError, match="TOTP"):
            asyncio.run(auth.complete_web_login_mfa(ticket(), _wrong_totp(secret), ip=f"198.51.100.{30 + n}"))
    assert on_the_books == [1, 2, 3, 4, 5], "each guess must be counted before its code is compared"

    # The account's 5 attempts are spent: the next request is refused before any comparison, right code or not.
    with pytest.raises(PermissionError, match="rate_limited"):
        asyncio.run(auth.complete_web_login_mfa(ticket(), _fresh_totp(auth, uid, secret), ip="198.51.100.40"))
    assert len(on_the_books) == 5


# ---------- an MFA ticket is bound to the session generation and to the live set of factors ----------

@pytest.mark.parametrize("flow", ["web", "app", "social"])
def test_mfa_ticket_follows_live_session_version_and_factors(auth, flow):
    uid = _new_user(auth)
    secret = _enable_totp(auth, uid)
    complete = {"web": auth.complete_web_login_mfa, "app": auth.complete_app_login_mfa,
                "social": auth.complete_social_login_mfa}[flow]
    extra = {"web": {}, "app": {"dev_id": "and_audit123456", "dev_name": "Audit Pixel"},
             "social": {"prv": "github"}}[flow]

    def ticket() -> str:
        return auth._issue_login_mfa_challenge(
            uid, flow, True, [], extra, session_version=_session_version(auth, uid))["mfa_ticket"]

    def finish(tkt: str):
        return asyncio.run(complete(tkt, _fresh_totp(auth, uid, secret), ip=IP))

    # 1. Sessions were revoked after the ticket was issued (password change / reset, sign-out everywhere).
    stale = ticket()
    auth.revoke_all_sessions(uid)
    with pytest.raises(PermissionError, match="^mfa_ticket_invalid:"):
        finish(stale)

    # 2. A ticket in the old format, without a session version, is not honoured either.
    unversioned = auth._sign_token(auth._mfa_ticket_key, "login_mfa", {
        "p": "login_mfa", "uid": uid, "flow": flow, "need_totp": True, "need_pk": False,
        "nonce": "ab" * 12, "exp": int(time.time()) + 180, **extra,
    })
    with pytest.raises(PermissionError, match="^mfa_ticket_invalid:"):
        finish(unversioned)

    # 3. A Passkey was bound after the ticket was issued: the ticket must not log in with TOTP alone.
    before_passkey = ticket()
    auth._conn.execute(
        "INSERT INTO passkeys (cred_id, user_id, name, public_key_pem, alg, aaguid, sign_count, created_at) "
        "VALUES ('cred_audit', ?, 'Key', 'pem', -7, ?, 0, ?)", (uid, "00" * 16, int(time.time())))
    with pytest.raises(PermissionError, match="^mfa_factors_changed:"):
        finish(before_passkey)
    auth._conn.execute("DELETE FROM passkeys WHERE user_id = ?", (uid,))

    # 4. TOTP was removed after the ticket was issued: any change of the factor set voids the ticket.
    before_removal = ticket()
    auth._conn.execute("UPDATE users SET totp_enabled = 0 WHERE id = ?", (uid,))
    with pytest.raises(PermissionError, match="^mfa_factors_changed:"):
        finish(before_removal)
    auth._conn.execute("UPDATE users SET totp_enabled = 1 WHERE id = ?", (uid,))

    # 5. An untouched ticket still completes, and the attempt it reserved is given back.
    auth._login_attempts.clear()
    result = finish(ticket())
    assert result.get("session") or result.get("device_token"), result
    assert f"mfa_acct:{uid}" not in auth._login_attempts and f"login_ip:{IP}" not in auth._login_attempts


def test_login_issues_a_ticket_carrying_the_session_version(auth):
    uid = _new_user(auth)
    secret = _enable_totp(auth, uid)
    challenge = asyncio.run(auth.login_web(EMAIL, PASSWORD, ip=IP))
    assert challenge["action"] == "mfa_required"
    issued_for = _session_version(auth, uid)
    auth.revoke_all_sessions(uid)      # e.g. the owner changed the password while the attacker held this ticket
    with pytest.raises(PermissionError, match="^mfa_ticket_invalid:"):
        asyncio.run(auth.complete_web_login_mfa(challenge["mfa_ticket"], _fresh_totp(auth, uid, secret), ip=IP))
    payload = auth._verify_token(auth._mfa_ticket_key, "login_mfa", challenge["mfa_ticket"])
    assert payload["ver"] == issued_for and _session_version(auth, uid) == issued_for + 1


# ---------- binding a Passkey needs TOTP when enabled; whole-account revocation voids pending OAuth ----------

def test_binding_a_passkey_requires_totp_when_enabled(auth):
    uid = _new_user(auth)
    secret = _enable_totp(auth, uid)
    for code in ("", _wrong_totp(secret)):
        with pytest.raises(PermissionError, match="totp_required"):
            auth.complete_passkey_registration(uid, {}, password=PASSWORD, totp_code=code)

    # With a valid code the request passes re-authentication; only now is the (empty) attestation looked at.
    code = _fresh_totp(auth, uid, secret)
    with pytest.raises(ValueError, match="authenticator response"):
        auth.complete_passkey_registration(uid, {}, password=PASSWORD, totp_code=code)
    # The accepted step is spent, as on every other TOTP check.
    with pytest.raises(PermissionError, match="totp_required"):
        auth.complete_passkey_registration(uid, {}, password=PASSWORD, totp_code=code)
    assert auth.account_summary(uid)["passkey_count"] == 0

    # Guessing is throttled per account: 20 failed re-authentications per 5 minutes.
    auth._login_attempts.clear()
    for _ in range(20):
        with pytest.raises(PermissionError, match="totp_required"):
            auth.complete_passkey_registration(uid, {}, password=PASSWORD, totp_code="")
    with pytest.raises(PermissionError, match="rate_limited"):
        auth.complete_passkey_registration(uid, {}, password=PASSWORD, totp_code=_fresh_totp(auth, uid, secret))


def test_binding_a_passkey_without_totp_still_needs_only_the_password(auth):
    uid = _new_user(auth)
    with pytest.raises(PermissionError, match="password_required"):
        auth.complete_passkey_registration(uid, {}, password="not-the-password")
    with pytest.raises(ValueError, match="authenticator response"):
        auth.complete_passkey_registration(uid, {}, password=PASSWORD)


def test_additional_passkey_requires_password_and_totp(auth):
    uid = _new_user(auth)
    now = int(time.time())
    auth._conn.execute(
        """INSERT INTO passkeys (cred_id, user_id, name, public_key_pem, alg, aaguid, sign_count, created_at)
           VALUES (?, ?, 'Key 1', '{}', -7, '0102030405060708090a0b0c0d0e0f10', 0, ?)""",
        ("cred_first_1", uid, now),
    )
    auth._conn.commit()
    # Password alone when a Passkey is already bound and TOTP is off -> MUST be rejected
    with pytest.raises(PermissionError, match="totp_required"):
        auth.complete_passkey_registration(uid, {}, password=PASSWORD)
    # Enable TOTP directly in DB to simulate user who enabled TOTP with Key 1
    secret = auth.start_totp_setup(uid)["totp_secret"]
    auth._conn.execute(
        "UPDATE users SET totp_enabled = 1, totp_secret_enc = ?, last_totp_step = -1 WHERE id = ?",
        (auth._enc_totp(secret, uid), uid),
    )
    auth._conn.commit()
    # Wrong TOTP -> rejected
    with pytest.raises(PermissionError, match="totp_required"):
        auth.complete_passkey_registration(uid, {}, password=PASSWORD, totp_code=_wrong_totp(secret))
    # Password + valid TOTP -> passes auth and proceeds to WebAuthn credential check
    with pytest.raises(ValueError, match="authenticator response"):
        auth.complete_passkey_registration(uid, {}, password=PASSWORD, totp_code=_fresh_totp(auth, uid, secret))


def test_whole_account_revocation_purges_pending_oauth(auth, relay):
    uid = _new_user(auth)
    other = _new_user(auth, "other@example.test")

    async def scenario():
        pending = {"user_id": uid, "created": time.time(), "outcome": None, "final_redirect": None}
        relay._oauth_reqs.update({
            "rid_mine": pending,
            "rid_other": {"user_id": other, "created": time.time(), "outcome": None, "final_redirect": None},
        })
        relay._oauth_codes.update({
            "code_mine": {"user_id": uid, "exp": time.time() + 120},
            "code_other": {"user_id": other, "exp": time.time() + 120},
        })
        relay.kick_user(uid, device_id="and_one_phone")   # one phone signed out: authorizations are untouched
        assert set(relay._oauth_reqs) == {"rid_mine", "rid_other"}
        assert set(relay._oauth_codes) == {"code_mine", "code_other"}

        auth.revoke_all_sessions(uid)                      # on_user_revoked -> kick_user(uid)
        assert set(relay._oauth_reqs) == {"rid_other"} and set(relay._oauth_codes) == {"code_other"}
        assert pending["outcome"] == "revoked", "a request still waiting for the phone must not be finalized later"

    asyncio.run(scenario())


def test_a_new_passkey_page_replaces_only_requests_nobody_answered(relay):
    waiting = {"user_id": "u1", "created": time.time(), "outcome": None}
    relay._oauth_reqs.update({
        "waiting": waiting,
        "answered": {"user_id": "u1", "created": time.time(), "outcome": "allowed"},
        "someone_else": {"user_id": "u2", "created": time.time(), "outcome": None},
    })
    relay._drop_oauth_reqs("u1", unanswered_only=True)
    assert set(relay._oauth_reqs) == {"answered", "someone_else"}
    assert waiting["outcome"] == "revoked", "the phone may still answer it: that answer must not finalize it"


@pytest.mark.parametrize("change", ["totp", "password"])
def test_delete_account_sees_what_changed_while_the_password_was_checked(auth, monkeypatch, change):
    uid = _new_user(auth)
    real = multi_auth.verify_password

    def slow_check(password, stored):
        ok = real(password, stored)
        if change == "totp":
            _enable_totp(auth, uid)
        else:
            auth._conn.execute("UPDATE users SET password_hash = 'scrypt$changed' WHERE id = ?", (uid,))
        return ok

    # Only the check made by delete_account is slow; verify_totp_setup checks the password too.
    calls = []
    monkeypatch.setattr(multi_auth, "verify_password",
                        lambda p, h: real(p, h) if calls else (calls.append(1), slow_check(p, h))[1])
    with pytest.raises(PermissionError, match="TOTP" if change == "totp" else "請重試"):
        asyncio.run(auth.delete_account(uid, PASSWORD))
    assert auth._conn.execute("SELECT COUNT(*) FROM users WHERE id = ?", (uid,)).fetchone()[0] == 1


def test_oauth_status_answers_with_the_same_cors_rules_as_the_rest(relay):
    async def headers_for(origin):
        sent = []

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message):
            sent.append(message)

        await relay({"type": "http", "method": "GET", "path": "/oauth/status", "raw_path": b"/oauth/status",
                     "query_string": b"req=x", "headers": [(b"origin", origin.encode())],
                     "client": ("203.0.113.10", 50000)}, receive, send)
        return sent[0]["status"], dict(sent[0]["headers"])

    status, known = asyncio.run(headers_for("https://claude.ai"))
    assert status == 401 and known[b"access-control-allow-origin"] == b"https://claude.ai"
    assert b"access-control-allow-credentials" not in known
    status, unknown = asyncio.run(headers_for("https://evil.example"))
    assert status == 401 and b"access-control-allow-origin" not in unknown


# ---------- nothing is exchanged with a phone before its first hello ----------

def test_plaintext_calls_and_events_wait_for_hello(auth, relay):
    uid = _new_user(auth)

    async def scenario():
        phone = _FakeWS()
        dev = ConnectedDevice(user_id=uid, device_id="dev1", device_name="Audit Pixel", ws=phone)
        relay._runtime(uid).devices["dev1"] = dev
        assert dev.hello_seen is False
        ctx = relay._ctx_user.set({"user_id": uid, "caller": "test"})
        try:
            for tool, args in (("phone_status", {}),
                               ("approve_client", {"name": "AI", "redirect_host": "claude.ai", "code": "1234",
                                                   "grant_id": "0011223344556677"})):
                with pytest.raises(RuntimeError) as err:
                    await relay.call_user_phone(tool, args, timeout=0.2)
                assert str(err.value) == PHONE_INITIALIZING_MSG
            with pytest.raises(Exception, match="still initializing"):
                await relay.mcp.call_tool("get_events", {"since_seq": 0, "wait_seconds": 0})
            assert phone.sent == [] and not dev.waiting

            dev.hello_seen = True
            with pytest.raises(asyncio.TimeoutError):      # forwarded now; nobody answers in this test
                await relay.call_user_phone("phone_status", timeout=0.05)
            assert [m["tool"] for m in phone.sent] == ["phone_status"]
            events = await relay.mcp.call_tool("get_events", {"since_seq": 0, "wait_seconds": 0})
            assert not events.is_error
        finally:
            relay._ctx_user.reset(ctx)

    asyncio.run(scenario())


def test_relay_refusals_open_with_the_codes_the_official_relays_use(auth, relay):
    uid = _new_user(auth)
    rt = relay._runtime(uid)
    with pytest.raises(RuntimeError, match=r"^\[PHONE_OFFLINE\] "):
        relay._select_device(rt)
    rt.devices["dev1"] = ConnectedDevice(user_id=uid, device_id="dev1", device_name="Pixel", ws=_FakeWS())
    rt.devices["dev2"] = ConnectedDevice(user_id=uid, device_id="dev2", device_name="Pixel", ws=_FakeWS())
    rt.devices["dev3"] = ConnectedDevice(user_id=uid, device_id="dev3", device_name="Pixel Tablet", ws=_FakeWS())
    for sel in (None, "Pixel", "pix"):
        with pytest.raises(ValueError, match=r"^\[DEVICE_AMBIGUOUS\] "):
            relay._select_device(rt, sel)
    with pytest.raises(ValueError, match=r"^\[DEVICE_NOT_FOUND\] "):
        relay._select_device(rt, "Galaxy")
    assert relay._select_device(rt, "dev3").device_id == "dev3"


def test_get_events_and_calls_refuse_with_the_official_relays_codes(auth, relay, monkeypatch):
    uid = _new_user(auth)

    async def scenario():
        dev = ConnectedDevice(user_id=uid, device_id="dev1", device_name="Pixel", ws=_FakeWS(), hello_seen=True)
        relay._runtime(uid).devices["dev1"] = dev
        ctx = relay._ctx_user.set({"user_id": uid, "caller": "test"})
        try:
            async def events_refusal() -> str:
                with pytest.raises(Exception) as err:
                    await relay.mcp.call_tool("get_events", {"since_seq": 0, "wait_seconds": 0})
                return str(err.value)

            # As in the official relays: E2EE-only first, then paused, then the read group.
            dev.paused, dev.e2ee_only = True, True
            assert "[E2EE_ONLY]" in await events_refusal()
            dev.e2ee_only = False
            assert "[TEMP_BLOCK_PAUSED]" in await events_refusal()
            dev.paused, dev.read_enabled, dev.read_mode = False, False, "ask"
            assert "[NOTIF_ASK_NO_STREAM]" in await events_refusal()
            dev.read_mode = "deny"
            assert "[GROUP_DENIED]" in await events_refusal()
            # One phone paused and one with reading off: refused, without the code, as the official relays.
            rt = relay._runtime(uid)
            rt.devices["dev2"] = ConnectedDevice(user_id=uid, device_id="dev2", device_name="Tab", ws=_FakeWS(), hello_seen=True, paused=True)
            mixed = await events_refusal()
            assert "Reading notifications is turned off" in mixed and "[GROUP_DENIED]" not in mixed
            del rt.devices["dev2"]
            # A tool call to a paused phone.
            dev.read_enabled, dev.read_mode, dev.paused = True, "allow", True
            with pytest.raises(RuntimeError, match=r"^\[PAUSED\] "):
                await relay.call_user_phone("phone_status", timeout=0.05)
        finally:
            relay._ctx_user.reset(ctx)

    asyncio.run(scenario())
    # The allowance used up: one call allowed, and one made in this window.
    monkeypatch.setattr(multi_relay, "DAILY_TOOL_CALLS", 1)
    rt = relay._runtime(uid)
    rt.window_start, rt.window_count = time.time(), 1
    with pytest.raises(RuntimeError, match=r"^\[QUOTA_EXCEEDED\] "):
        relay._charge_daily_call(rt)


def test_a_refusal_code_goes_in_the_error_field_and_the_words_in_detail():
    assert permission_error_reply(PermissionError("totp_required: 須先通過 TOTP 驗證")) == (
        403, {"error": "totp_required", "detail": "須先通過 TOTP 驗證"})
    assert permission_error_reply(PermissionError("invalid_credentials: 帳號或密碼錯誤")) == (
        403, {"error": "invalid_credentials", "detail": "帳號或密碼錯誤"})
    assert permission_error_reply(PermissionError("rate_limited")) == (429, {"error": "rate_limited", "detail": "rate_limited"})
    assert permission_error_reply(PermissionError("unauthenticated")) == (403, {"error": "forbidden", "detail": "unauthenticated"})
    assert permission_error_reply(PermissionError("沒有權限")) == (403, {"error": "forbidden", "detail": "沒有權限"})


def test_a_wrong_password_answers_with_its_code_over_http(relay):
    status, body = asyncio.run(_asgi(relay, "POST", "/auth/login", {"email": EMAIL, "password": "wrong"}))
    assert status == 403, body
    data = json.loads(body)
    assert data["error"] == "invalid_credentials" and data["detail"] == "帳號或密碼錯誤", data


def test_e2ee_envelopes_wait_for_hello(auth, relay):
    uid = _new_user(auth)
    token = auth.create_mcp_client_token(uid, "Proxy", ttl_days=0)["token"]   # stored on the relay

    async def scenario():
        phone = _FakeWS()
        dev = ConnectedDevice(user_id=uid, device_id="dev1", device_name="Audit Pixel", ws=phone)
        relay._runtime(uid).devices["dev1"] = dev
        proxy = _FakeWS(headers={"authorization": f"Bearer {token}"}, slug=_slug(auth, uid))
        task = asyncio.create_task(relay.e2ee_proxy_ws(proxy))

        proxy.feed({"type": "e2ee_req", "id": "req-1", "iv": "A" * 16, "ct": "B" * 32})
        await _until(lambda: any(m["type"] == "e2ee_err" for m in proxy.sent))
        assert proxy.accepted and proxy.sent[0]["type"] == "devices"
        assert proxy.sent[1] == {"type": "e2ee_err", "id": "req-1", "error": PHONE_INITIALIZING_MSG}
        assert phone.sent == [], "an envelope reached the phone before hello"

        dev.hello_seen = True
        proxy.feed({"type": "e2ee_req", "id": "req-2", "iv": "A" * 16, "ct": "B" * 32})
        await _until(lambda: phone.sent)
        assert phone.sent[0]["type"] == "e2ee_req" and phone.sent[0]["req_id"] == "req-2"
        proxy.feed(None)
        await asyncio.wait_for(task, 3)

    asyncio.run(scenario())


def test_phone_frames_before_hello_are_dropped(auth, relay):
    uid, device_token = _new_paired_user(auth)

    async def scenario():
        phone = _FakeWS(headers={"authorization": f"Bearer {device_token}"})
        task = asyncio.create_task(relay.phone_ws(phone))
        await _until(lambda: uid in relay.users and relay.users[uid].devices)
        rt = relay.users[uid]
        dev = next(iter(rt.devices.values()))
        waiting = asyncio.get_running_loop().create_future()
        dev.waiting["rid-1"] = waiting

        event = {"type": "event", "event": "notification", "time": 1, "data": {"title": "Chat", "text": "hi"}}
        phone.feed(event)
        phone.feed({"type": "e2ee_event", "evt_id": "boot:1", "iv": "A" * 16, "ct": "B" * 32})
        phone.feed({"id": "rid-1", "ok": True, "result": {"forged": True}})
        phone.feed({"type": "hello", "client_token_sha256": []})
        await _until(lambda: dev.hello_seen)               # frames are handled in order: the three above are done
        assert not rt.events and not rt.e2ee_events and not waiting.done()

        phone.feed(event)
        phone.feed({"id": "rid-1", "ok": True, "result": {"battery": 80}})
        await _until(lambda: waiting.done())
        assert len(rt.events) == 1 and waiting.result()["result"] == {"battery": 80}
        phone.feed(None)
        await asyncio.wait_for(task, 3)

    asyncio.run(scenario())


# ---------- OAuth login confirmed on the phone: an account with several phones asks all of them ----------

_APPROVE_ARGS = {"name": "AI", "redirect_host": "claude.ai", "code": "1234", "grant_id": "0011223344556677"}


def _ready_phones(relay, uid: str, *names: str, **flags) -> list[tuple[ConnectedDevice, _FakeWS]]:
    out = []
    for name in names:
        phone = _FakeWS()
        dev = ConnectedDevice(user_id=uid, device_id=f"and_{name.lower()}", device_name=name, ws=phone,
                              hello_seen=flags.get("hello_seen", True), paused=flags.get("paused", False))
        relay._runtime(uid).devices[dev.device_id] = dev
        out.append((dev, phone))
    return out


def _approval_rid(phone: _FakeWS) -> str:
    frames = [m for m in phone.sent if m.get("tool") == "approve_client"]
    assert len(frames) == 1, phone.sent
    return frames[0]["id"]


def _reply(dev: ConnectedDevice, phone: _FakeWS, frame: dict) -> None:
    dev.waiting[_approval_rid(phone)].set_result(frame)


def test_oauth_approval_goes_to_every_phone_and_the_first_answer_decides(auth, relay):
    uid = _new_user(auth)

    async def scenario():
        (a, pa), (b, pb) = _ready_phones(relay, uid, "Pixel", "Galaxy")

        async def ask(*steps):
            pa.sent.clear()
            pb.sent.clear()
            task = asyncio.create_task(relay._ask_phones_to_approve(uid, [a.device_id, b.device_id], _APPROVE_ARGS))
            await _until(lambda: a.waiting and b.waiting)
            assert _approval_rid(pa) != _approval_rid(pb)
            assert pa.sent[0]["args"] == _APPROVE_ARGS and pa.sent[0]["caller"] == "oauth_login"
            for step in steps:
                step()
                await asyncio.sleep(0)
            result = await asyncio.wait_for(task, 3)
            assert not a.waiting and not b.waiting          # the phone that did not answer is no longer waited on
            return result

        ok = {"ok": True, "result": {"status": "allowed", "ttl_days": 7}}
        assert await ask(lambda: _reply(b, pb, ok)) == ("allowed", 7)
        assert await ask(lambda: _reply(a, pa, {"ok": True, "result": {"status": "denied"}})) == ("denied", None)
        # A phone that cannot run the request, or drops off, leaves the decision to the others.
        assert await ask(lambda: _reply(a, pa, {"ok": False, "error": "busy"}),
                         lambda: _reply(b, pb, ok)) == ("allowed", 7)
        assert await ask(lambda: a.waiting[_approval_rid(pa)].set_exception(RuntimeError("The phone disconnected.")),
                         lambda: _reply(b, pb, ok)) == ("allowed", 7)
        # A phone that takes no new AI logins answers "closed", and that answer, like any other, is final.
        assert await ask(lambda: _reply(b, pb, {"ok": True, "result": {"status": "closed"}})) == ("closed", None)
        assert await ask(lambda: _reply(b, pb, {"ok": True, "result": {"status": 1}})) == ("denied", None)

        # Answers arriving together: the phone asked first decides, every time.
        def both():
            _reply(b, pb, ok)
            _reply(a, pa, {"ok": True, "result": {"status": "denied"}})
        assert await ask(both) == ("denied", None)

    asyncio.run(scenario())


def test_oauth_approval_with_no_answer_times_out_only_when_every_phone_ran_out_of_time(auth, relay):
    uid = _new_user(auth)

    async def scenario():
        (a, pa), (b, pb) = _ready_phones(relay, uid, "Pixel", "Galaxy")
        ids = [a.device_id, b.device_id]
        assert await relay._ask_phones_to_approve(uid, ids, _APPROVE_ARGS, timeout=0.05) == ("timeout", None)
        assert await relay._ask_phones_to_approve(uid, [a.device_id], _APPROVE_ARGS, timeout=0.05) == ("timeout", None)

        task = asyncio.create_task(relay._ask_phones_to_approve(uid, ids, _APPROVE_ARGS, timeout=0.3))
        await _until(lambda: a.waiting and b.waiting)
        next(iter(a.waiting.values())).set_exception(RuntimeError("The phone disconnected."))
        assert await asyncio.wait_for(task, 3) == ("denied", None)

        # A phone gone before it is asked is not mistaken for another one whose name contains its id, and a phone
        # paused meanwhile is not asked either.
        relay._runtime(uid).devices.pop(b.device_id)
        a.device_name = f"{b.device_id} backup"
        pa.sent.clear()
        pb.sent.clear()
        assert await relay._ask_phones_to_approve(uid, [b.device_id], _APPROVE_ARGS, timeout=0.05) == ("denied", None)
        assert pa.sent == [] and pb.sent == []
        a.paused = True
        assert await relay._ask_phones_to_approve(uid, [a.device_id], _APPROVE_ARGS, timeout=0.05) == ("denied", None)
        assert pa.sent == []
        assert await relay._ask_phones_to_approve(uid, [], _APPROVE_ARGS) == ("denied", None)
        assert not a.waiting and not b.waiting

    asyncio.run(scenario())


async def _post_authorize(relay, auth, uid: str):
    from urllib.parse import quote, urlencode
    status, raw = await _asgi(relay, "POST", "/register", {"client_name": "AI",
                                                           "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"]})
    assert status == 201, raw
    session, csrf = auth.issue_web_session(uid)
    query = urlencode({"response_type": "code", "client_id": json.loads(raw)["client_id"], "state": "s",
                       "redirect_uri": "https://claude.ai/api/mcp/auth_callback",
                       "code_challenge": "A" * 43, "code_challenge_method": "S256"})
    body = f"csrf={quote(csrf)}".encode()
    sent: list[dict] = []
    headers = [(b"cookie", f"{SESSION_COOKIE}={session}".encode()),
               (b"content-type", b"application/x-www-form-urlencoded")]

    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(message):
        sent.append(message)

    await relay({"type": "http", "method": "POST", "path": "/authorize", "raw_path": b"/authorize",
                 "query_string": query.encode(), "headers": headers, "client": ("203.0.113.10", 50000)}, receive, send)
    return sent[0]["status"], b"".join(m.get("body", b"") for m in sent[1:]).decode()


def test_oauth_login_with_several_phones_online_is_confirmed_on_any_of_them(auth, relay):
    uid = _new_user(auth)
    allowed = {"ok": True, "result": {"status": "allowed", "ttl_days": 7}}

    async def scenario():
        (a, pa), (b, pb) = _ready_phones(relay, uid, "Pixel", "Galaxy")
        (c, pc), = _ready_phones(relay, uid, "Paused", paused=True)
        (d, pd), = _ready_phones(relay, uid, "Booting", hello_seen=False)

        # Every online phone paused (or still starting up): the page says so, keeps no request and asks nobody.
        a.paused = b.paused = True
        status, page = await _post_authorize(relay, auth, uid)
        assert status == 503 and "暫停" in page, page[:300]
        assert not any(r["user_id"] == uid for r in relay._oauth_reqs.values())
        assert all(not p.sent for p in (pa, pb, pc, pd))
        a.paused = b.paused = False

        # Revoked while the phones were being asked: a late "allowed" grants nothing.
        status, _ = await _post_authorize(relay, auth, uid)
        assert status == 200
        await _until(lambda: a.waiting and b.waiting)
        relay._drop_oauth_reqs(uid)
        _reply(a, pa, allowed)
        await _until(lambda: not a.waiting and not b.waiting)
        await asyncio.sleep(0.01)
        assert auth.account_summary(uid)["ai_count"] == 0
        pa.sent.clear()
        pb.sent.clear()

        status, page = await _post_authorize(relay, auth, uid)
        assert status == 200 and "到手機上按" in page, page[:300]
        await _until(lambda: a.waiting and b.waiting)
        assert pc.sent == [] and pd.sent == []           # paused or still starting up: not asked
        (entry,) = [r for r in relay._oauth_reqs.values() if r["user_id"] == uid]
        _reply(b, pb, allowed)
        await _until(lambda: entry["outcome"] is not None)
        assert entry["outcome"] == "allowed" and "code=" in entry["final_redirect"], entry
        assert not a.waiting and auth.account_summary(uid)["ai_count"] == 1

    asyncio.run(scenario())

# ---------- /u/<slug>/e2ee tells an unauthenticated caller nothing about the slug or the phone ----------

def test_unverified_e2ee_bearer_gets_the_same_401_whatever_the_phone_does(auth, relay):
    uid = _new_user(auth)
    slug = _slug(auth, uid)

    async def knock(target_slug: str, phone_hello: bool | None, bearer: str = "Bearer pmcp_" + "f" * 64):
        rt = relay._runtime(uid)
        rt.devices.clear()
        if phone_hello is not None:
            rt.devices["dev1"] = ConnectedDevice(user_id=uid, device_id="dev1", device_name="Audit Pixel",
                                                 ws=_FakeWS(), hello_seen=phone_hello)
        ws = _FakeWS(headers={"authorization": bearer} if bearer else {}, slug=target_slug)
        await relay.e2ee_proxy_ws(ws)
        assert not ws.accepted and ws.sent == []
        return ws.denied

    async def scenario():
        answers = [
            await knock(slug, None),            # real slug, owner's phone offline (used to be 503 phone_offline)
            await knock(slug, False),           # real slug, phone connected but before hello (used to be 503)
            await knock(slug, True),            # real slug, phone online
            await knock("0" * 24, True),        # slug that does not exist
            await knock(slug, None, bearer=""), # no credentials at all
        ]
        assert answers == [[(401, b"unauthorized")]] * 5, answers

    asyncio.run(scenario())


# ---------- a new finite expiry reaches E2EE sockets that are already open ----------

def test_ttl_change_without_rotation_closes_open_e2ee_sockets(auth, relay):
    uid, device_token = _new_paired_user(auth)
    tok = auth.create_mcp_client_token(uid, "Proxy", ttl_days=0)
    session, csrf = auth.issue_web_session(uid)
    web = [("cookie", f"{SESSION_COOKIE}={session}"), ("x-csrf-token", csrf)]
    app = [("authorization", f"Bearer {device_token}")]
    caller = f"token:{tok['sha256'][:8]}"

    async def scenario():
        rt = relay._runtime(uid)

        def open_proxy(as_caller: str) -> _FakeWS:
            ws = _FakeWS()
            rt.e2ee_proxies.add(ws)
            rt.e2ee_proxy_callers[ws] = as_caller
            return ws

        async def post(path: str, body: dict, headers) -> None:
            status, raw = await _asgi(relay, "POST", path, body, headers)
            assert status == 200, (path, status, raw)
            await asyncio.sleep(0)      # let the scheduled close() calls run

        for token_path, link_path, headers in (
            (f"/account/tokens/{tok['sha256']}", "/account/mcp-link", web),
            (f"/api/app/tokens/{tok['sha256']}", "/api/app/mcp-link", app),
            (f"/api/app/tokens/{tok['sha256']}", "/api/app/mcp-links/primary", app),
        ):
            mine, other = open_proxy(caller), open_proxy("oauth:0011aabb")

            # Permanent settings carry no deadline to enforce: nobody is disconnected.
            await post(token_path, {"ttl_days": 0}, headers)
            await post(link_path, {"ttl_days": 0, "rotate": False}, headers)
            assert mine.closed == [] and other.closed == [] and rt.e2ee_proxies == {mine, other}

            # A finite token expiry closes that token's sockets only.
            await post(token_path, {"ttl_days": 30}, headers)
            assert mine.closed == [4401] and other.closed == [] and rt.e2ee_proxies == {other}

            # A finite link expiry, without rotating the link, closes every socket of the account.
            mine = open_proxy(caller)
            await post(link_path, {"ttl_days": 30, "rotate": False}, headers)
            assert mine.closed == [4401] and other.closed == [4401] and not rt.e2ee_proxies

    asyncio.run(scenario())


# ---------- which header names the client address ----------

def _scope(peer: str, **headers: str) -> dict:
    return {"client": (peer, 40000),
            "headers": [(k.replace("_", "-").encode("latin-1"), v.encode("latin-1")) for k, v in headers.items()]}


def test_real_ip_header_never_auto_trusts_spoofable_cf_ray(monkeypatch):
    client_ip = MultiRelayServer._client_ip
    monkeypatch.delenv("REAL_IP_HEADER", raising=False)
    monkeypatch.delenv("TRUSTED_PROXY_IPS", raising=False)
    cloudflare = {"cf_ray": "8f2a1b3c4d5e6f70-TPE", "cf_connecting_ip": "198.51.100.7"}

    # When REAL_IP_HEADER is unset/blank, NEVER auto-switch to CF-Connecting-IP on a client-spoofable CF-Ray.
    assert client_ip(_scope("127.0.0.1", x_real_ip="203.0.113.9", **cloudflare)) == "203.0.113.9"
    assert client_ip(_scope("127.0.0.1", **cloudflare)) == "127.0.0.1"
    assert client_ip(_scope("::1", CF_Ray="8f2a", CF_Connecting_IP="2001:db8::7")) == "::1"
    assert client_ip(_scope("127.0.0.1", x_real_ip="203.0.113.9")) == "203.0.113.9"
    # Headers from a peer that is not a trusted proxy are never read.
    assert client_ip(_scope("192.0.2.50", x_real_ip="203.0.113.9", **cloudflare)) == "192.0.2.50"

    # Explicit REAL_IP_HEADER=CF-Connecting-IP enables Cloudflare Tunnel mode; blank still defaults to X-Real-IP.
    monkeypatch.setenv("REAL_IP_HEADER", "CF-Connecting-IP")
    assert client_ip(_scope("127.0.0.1", x_real_ip="203.0.113.9", **cloudflare)) == "198.51.100.7"
    assert client_ip(_scope("::1", CF_Connecting_IP="2001:db8::7")) == "2001:db8::7"
    assert client_ip(_scope("127.0.0.1", x_real_ip="203.0.113.9", cf_connecting_ip="nope")) == "127.0.0.1"
    monkeypatch.setenv("REAL_IP_HEADER", "X-Real-IP")
    assert client_ip(_scope("127.0.0.1", x_real_ip="203.0.113.9", **cloudflare)) == "203.0.113.9"
    monkeypatch.setenv("REAL_IP_HEADER", "   ")
    assert client_ip(_scope("127.0.0.1", x_real_ip="203.0.113.9", **cloudflare)) == "203.0.113.9"


# ---------- OAuth redirect_uri allowlist ----------

def test_redirect_uri_is_checked_against_a_strict_allowlist(monkeypatch):
    monkeypatch.delenv("OAUTH_EXTRA_REDIRECT_HOSTS", raising=False)
    for good in (
        "https://claude.ai/api/mcp/auth_callback", "https://claude.com/api/mcp/auth_callback",
        "https://chatgpt.com/connector_platform_oauth_redirect", "https://chat.openai.com/aip/g-1/oauth/callback",
        "https://platform.openai.com/cb", "https://gemini.google.com/cb", "https://grok.com/cb?x=1",
        "https://vscode.dev/redirect", "https://CLAUDE.AI/cb", "https://claude.ai:443/cb",
        "cursor://anysphere.cursor-mcp/oauth/callback", "cursor://anysphere.cursor-retrieval/oauth/callback",
        "http://127.0.0.1:8787/callback", "http://localhost/cb", "http://[::1]:9000/cb",
    ):
        assert oauth.redirect_ok(good), good
    for bad in (
        "https://client.example/cb", "https://attacker.example/claude.ai", "https://claude.ai.attacker.example/cb",
        "https://evilclaude.ai/cb", "https://notchatgpt.com/cb", "https://claude.ai@attacker.example/cb",
        "https://claude.ai./cb", "https://claude.ai/cb#fragment", "https://claude.ai\\@attacker.example/cb",
        "https://claude.ai:notaport/cb", "http://claude.ai/cb", "http://192.168.1.10/cb",
        "http://localhost.attacker.example/cb", "myapp://oauth/callback", "com.example.app:/oauth",
        "intent://x#Intent;end", "javascript:alert(1)", "cursor:anysphere/cb", "cursor:///cb",
        "vscode://vscode.github-authentication/did-authenticate", "vscode://user@host/cb", "", None,
    ):
        assert not oauth.redirect_ok(bad), bad

    # The operator can add exact https hostnames; nothing else in the variable is honoured.
    monkeypatch.setenv("OAUTH_EXTRA_REDIRECT_HOSTS", " mcp.example.com , Client.Example ,*.wild.example,https://x.example")
    assert oauth.redirect_ok("https://mcp.example.com/cb") and oauth.redirect_ok("https://client.example/cb")
    for bad in ("https://sub.mcp.example.com/cb", "https://a.wild.example/cb", "https://x.example/cb",
                "http://mcp.example.com/cb"):
        assert not oauth.redirect_ok(bad), bad

def test_google_account_linking_redirects_are_scoped_to_their_two_paths():
    base = "https://oauth-redirect.googleusercontent.com"
    for host in ("oauth-redirect", "oauth-redirect-sandbox", "oauth-redirect-test"):
        for kind in ("r", "a"):
            assert oauth.redirect_ok(f"https://{host}.googleusercontent.com/{kind}/user_bound_custom-mcp-abc123")
    assert oauth.redirect_ok("https://vertexaisearch.cloud.google.com/oauth/callback")
    assert oauth.redirect_label(base + "/r/user_bound_custom-mcp-abc123") == \
        "oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-abc123"
    for bad in (
        base + "/", base + "/r/", base + "/a/", base + "/r/.", base + "/r/abc?x=1", base + "/other/path",
        base + "/r/../evil", "https://oauth-redirect.googleusercontent.com:8443/r/abc",
        "https://evil.googleusercontent.com/r/user_bound_custom-mcp-abc123",
        "http://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-abc123",
        "vscode://evil.ext/callback", "cursor://evil.ext/callback",
    ):
        assert not oauth.redirect_ok(bad), bad



def test_dynamic_client_registration_refuses_unlisted_redirects(relay, monkeypatch):
    monkeypatch.delenv("OAUTH_EXTRA_REDIRECT_HOSTS", raising=False)

    async def register(redirect: str) -> int:
        status, _ = await _asgi(relay, "POST", "/register", {"client_name": "AI", "redirect_uris": [redirect]})
        return status

    async def scenario():
        assert await register("https://attacker.example/steal") == 400
        assert await register("attackerapp://oauth") == 400
        assert await register("https://claude.ai/api/mcp/auth_callback") == 201

    asyncio.run(scenario())


# ---------- get_file / put_file arguments, NAT64 local-use prefix ----------

def test_get_file_reads_mediastore_uris_only():
    media = "content://media/external/images/media/42"
    assert enforce_argument_firewall("get_file", {"uri": media, "max_width": 480})["uri"] == media
    for bad in ("file:///data/data/org.palmrelay/shared_prefs/prefs.xml", "content://com.android.contacts/contacts/1",
                "content://org.palmrelay.fileprovider/root/data/x", "content://media.attacker/x", "content://media",
                "/sdcard/DCIM/a.jpg", "https://example.com/a.jpg", "content://media/external\\..\\x",
                "content://media/external/ima ges/1", "content://media/" + "a" * 2100):
        with pytest.raises(ValueError, match="content://media/"):
            enforce_argument_firewall("get_file", {"uri": bad})
        with pytest.raises(ValueError, match="content://media/"):
            enforce_argument_firewall("batch_actions", {"steps": [{"type": "get_file", "uri": bad}]})
    for missing in ({}, {"uri": ""}, {"uri": None}, {"uri": 42}, {"uri": [media]}):
        with pytest.raises(ValueError, match="content://media/"):
            enforce_argument_firewall("get_file", missing)


def test_nat64_local_use_prefix_is_blocked():
    # 64:ff9b:1::/48 (RFC 8215) embeds an IPv4 address just like the well-known 64:ff9b::/96.
    for blocked in ("64:ff9b:1::a9fe:a9fe", "64:ff9b:1:ffff::7f00:1", "64:ff9b::a9fe:a9fe"):
        with pytest.raises(ValueError):
            _check_ip_blocked(ipaddress.ip_address(blocked))
    _check_ip_blocked(ipaddress.ip_address("2606:4700:4700::1111"))   # an ordinary public address stays allowed
    with pytest.raises(ValueError, match="SSRF"):
        enforce_argument_firewall("open_url", {"url": "https://[64:ff9b:1::a9fe:a9fe]/latest/meta-data/"})


# ---------- verification codes written in non-ASCII digits ----------

@pytest.mark.parametrize("digits", [
    "１２３４５６",   # fullwidth
    "𝟏𝟐𝟑𝟒𝟓𝟔",        # mathematical bold
    "𝟙𝟚𝟛𝟜𝟝𝟞",        # mathematical double-struck
    "١٢٣٤٥٦",        # Arabic-Indic
    "۱۲۳۴۵۶",        # Extended Arabic-Indic (Persian)
    "1２𝟑٤۵6",       # mixed with ASCII
])
def test_codes_in_non_ascii_digits_are_masked_like_ascii_ones(digits):
    assert len(digits) == 6
    for build in (
        lambda d: f"Your verification code is {d}",
        lambda d: f"[1] Verification code\n[2] {d[:3]} {d[3:]} @540,1200",     # the code on the next screen line
        lambda d: {"lines": ["[1] 您的驗證碼", f"[2] {d}"]},
        lambda d: [{"title": "Bank", "text": f"您的驗證碼是 {d}，請勿告知他人"}],
    ):
        expected = sanitize_untrusted_data(build("123456"), scrub_otp=True)
        flat = json.dumps(expected, ensure_ascii=False)
        assert OTP_MASK in flat and "123" not in flat and "456" not in flat, flat
        assert sanitize_untrusted_data(build(digits), scrub_otp=True) == expected


def test_ordinary_text_is_not_rewritten():
    # Only digits that hide a code are folded: dashes, other scripts and enclosed digits are left as the phone
    # shows them, because the phone matches click-by-text literally.
    text = "Mon–Fri ९:३० ①②③ 10² — ok"
    assert sanitize_untrusted_data(text, scrub_otp=True) == text
    assert sanitize_untrusted_data("Total １２３ items", scrub_otp=False) == "Total 123 items"


def test_default_fido_roots_bundle_loads_and_verifies_yubikey_57_chain(monkeypatch):
    monkeypatch.delenv("WEBAUTHN_TRUSTED_ROOTS_PEM", raising=False)
    monkeypatch.delenv("WEBAUTHN_TRUSTED_ROOTS_FILE", raising=False)
    svc = HardwareWebAuthn("relay.example.com")
    assert len(svc.trusted_roots) == 88
    subjects = [c.subject.rfc4514_string() for c in svc.trusted_roots]
    assert any("Yubico U2F Root CA Serial 457200631" in s for s in subjects)
    assert any("Yubico FIDO Attestation A 1" in s for s in subjects)
    assert any("Yubico FIDO Attestation B 1" in s for s in subjects)
    assert any("Titan Security Key" in s for s in subjects)
    assert any("Feitian FIDO" in s for s in subjects)
    assert any("Nitrokey" in s for s in subjects)
    assert not any("PIV Attestation" in s or "OPGP Attestation" in s for s in subjects)
    from webauthn_hw import _verify_cert_sig
    by_subj = {c.subject.rfc4514_string(): c for c in svc.trusted_roots}
    assert _verify_cert_sig(by_subj["CN=Yubico Attestation Intermediate A 1"], by_subj["CN=Yubico Attestation Root 1"])
    assert _verify_cert_sig(by_subj["CN=Yubico FIDO Attestation A 1"], by_subj["CN=Yubico Attestation Intermediate A 1"])


def test_social_bind_requires_password_and_passkey_step_up(auth, monkeypatch):
    uid = _new_user(auth)
    monkeypatch.setenv("GITHUB_CLIENT_ID", "cid")
    monkeypatch.setenv("GITHUB_CLIENT_SECRET", "csec")

    with pytest.raises(PermissionError, match="password_required"):
        auth.start_social_flow("github", purpose="bind", user_id=uid, password="")
    with pytest.raises(PermissionError, match="password_required"):
        auth.start_social_flow("github", purpose="bind", user_id=uid, password="Wrong-Password-99!")

    # Valid password succeeds when no hardware Passkey is bound
    res = auth.start_social_flow("github", purpose="bind", user_id=uid, password=PASSWORD)
    assert res["state"] and res["url"]

    # When a hardware Passkey is bound, password alone must be rejected until passkey_assertion is provided
    with auth._lock:
        auth._conn.execute(
            "INSERT INTO passkeys (cred_id, user_id, name, public_key_pem, alg, sign_count, aaguid, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            ("cred_bound_1", uid, "YubiKey", "pem", -7, 1, "aaguid", int(time.time())),
        )
    with pytest.raises(PermissionError, match="passkey_required"):
        auth.start_social_flow("github", purpose="bind", user_id=uid, password=PASSWORD)


def test_selfhosted_mailer_security_factor_notifications():
    import asyncio
    from mailer import Mailer

    mailer = Mailer(public_host="selfhost.example")
    added = asyncio.run(
        mailer.send_security_factor_notification("alice@example.com", "硬體 Passkey（YubiKey 5C）", ip="203.0.113.9", action="added")
    )
    removed = asyncio.run(
        mailer.send_security_factor_notification("alice@example.com", "硬體 Passkey", ip="203.0.113.9", action="removed")
    )
    assert added.kind == "security_factor_added"
    assert "YubiKey 5C" in added.subject
    assert removed.kind == "security_factor_removed"
    assert "移除或關閉" in removed.subject
    assert len(mailer.outbox) == 2


def test_high_risk_step_weighting():
    from mcp_defenses import count_high_risk_steps, is_high_risk_tool_call

    assert count_high_risk_steps("read_screen", {}) == 0
    assert count_high_risk_steps("shell", {"command": "id"}) == 1
    assert count_high_risk_steps("run_script", {"name": "s"}) == 1
    assert is_high_risk_tool_call("run_script", {"name": "s"}) is True
    assert (
        count_high_risk_steps(
            "batch_actions",
            {
                "steps": [
                    {"type": "click", "text": "ok"},
                    {"type": "send_sms", "to": "123", "text": "hi"},
                    {"type": "call_phone", "number": "123"},
                    {"type": "shell", "command": "id"},
                ]
            },
        )
        == 3
    )


def test_pairing_the_same_phone_again_drops_its_old_connection(auth):
    """The token changes on a repeat pairing, so the connection made with the old one must be told to close."""
    _new_user(auth)
    dropped = []
    auth.on_user_revoked = lambda user_id, device_id=None: dropped.append((user_id, device_id))
    first = asyncio.run(auth.login_app_and_pair(EMAIL, PASSWORD, device_id="and_repair_phone", device_name="Pixel"))
    uid = auth._conn.execute("SELECT id FROM users WHERE email = ?", (EMAIL,)).fetchone()["id"]
    assert dropped == []                                   # a first pairing has no older connection
    second = asyncio.run(auth.login_app_and_pair(EMAIL, PASSWORD, device_id="and_repair_phone", device_name="Pixel"))
    assert second["device_token"] != first["device_token"]
    assert dropped == [(uid, "and_repair_phone")]


# The users table as relays up to 1.2.18 created it, with the columns of the retired paid plans.
_USERS_1_2_18 = """CREATE TABLE users (
    id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL,
    totp_secret_enc TEXT NOT NULL DEFAULT '', totp_enabled INTEGER NOT NULL DEFAULT 0,
    pending_totp_enc TEXT NOT NULL DEFAULT '', last_totp_step INTEGER NOT NULL DEFAULT -1,
    passkey_replace_allow INTEGER NOT NULL DEFAULT 0, plan TEXT NOT NULL DEFAULT 'free',
    subscription_expires_at INTEGER NOT NULL DEFAULT 0, extra_devices INTEGER NOT NULL DEFAULT 0,
    purchase_token_sha256 TEXT UNIQUE, lite_expires_at INTEGER NOT NULL DEFAULT 0, lite_token_sha256 TEXT UNIQUE,
    session_version INTEGER NOT NULL DEFAULT 1, mcp_slug TEXT NOT NULL UNIQUE,
    mcp_slug_expires_at INTEGER NOT NULL DEFAULT 0, last_device_switch_at INTEGER NOT NULL DEFAULT 0,
    active_delete_cooldown_at INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)"""


def test_a_1_2_18_database_opens_and_old_plan_values_change_nothing(tmp_path):
    db = str(tmp_path / "old.sqlite3")
    con = sqlite3.connect(db)
    con.execute(_USERS_1_2_18)
    con.close()

    def start() -> MultiUserAuth:
        return MultiUserAuth(db_path=db, relay_secret="A" * 48, public_host=HOST, mailer=_CaptureMailer(),
                             webauthn=HardwareWebAuthn(HOST))

    a = start()
    uid, token = _new_paired_user(a)
    later = int(time.time()) + 30 * 86400
    a._conn.execute("UPDATE users SET plan = 'pro', subscription_expires_at = ?, lite_expires_at = ? WHERE id = ?",
                    (later, later, uid))
    a.close()
    a = start()
    try:
        s = a.account_summary(uid)
        assert (s["plan"], s["subscription_expires_at"], s["max_devices"], s["max_ai_grants"]) == ("free", 0, 1, 1)
        assert a.authenticate_device_token(token)["is_active"] is True
        second = asyncio.run(a.login_app_and_pair(EMAIL, PASSWORD, device_id="and_second12345", device_name="Second",
                                                  ip="198.51.100.1"))
        assert second["device_active"] is False
        a.create_mcp_client_token(uid, "One")
        with pytest.raises(PermissionError, match="ai_limit_reached"):
            a.create_mcp_client_token(uid, "Two")
    finally:
        a.close()


# ---------- The self-hosted relay offers the official tools: the same names, arguments, results and errors ----------

class _AnsweringPhone(_FakeWS):
    """A phone that answers each tool call at once: with `answers[tool]` when given, else with the call it received."""

    def __init__(self, answers: dict | None = None):
        super().__init__()
        self.answers = answers or {}
        self.device: ConnectedDevice | None = None

    async def send_text(self, text: str) -> None:
        msg = json.loads(text)
        self.sent.append(msg)
        fut = self.device.waiting.get(msg.get("id"))
        if fut is not None and not fut.done() and msg["tool"] != "never_answers":
            answer = self.answers.get(msg["tool"], {"ok": True, "result": {"tool": msg["tool"], "args": msg["args"]}})
            if answer is not None:
                fut.set_result({"id": msg["id"], **answer})


def _phone(relay, uid: str, app_version_code: int = 61, answers: dict | None = None) -> _AnsweringPhone:
    phone = _AnsweringPhone(answers)
    phone.device = ConnectedDevice(user_id=uid, device_id="dev1", device_name="Parity Pixel", ws=phone,
                                   hello_seen=True, app_version_code=app_version_code)
    relay._runtime(uid).devices["dev1"] = phone.device
    return phone


def _mcp_call(relay, uid: str, name: str, args: dict | None = None, server=None):
    """One tools/call as the user, as the MCP endpoint makes it; a refusal raises ToolError, an unknown tool MCPError."""
    async def go():
        ctx = relay._ctx_user.set({"user_id": uid, "caller": "test"})
        try:
            return await (server or relay.mcp).call_tool(name, args or {})
        finally:
            relay._ctx_user.reset(ctx)
    return asyncio.run(go())


def test_selfhost_lists_the_official_tools_under_the_official_names(relay):
    from mcp_defenses import MCP_TOOLS, TOOL_ANNOTATIONS

    async def go():
        return await relay.mcp.list_tools(), await relay.mcp_directory.list_tools()
    full, shared = asyncio.run(go())
    listed = [t for t in MCP_TOOLS if not t.get("hidden")]
    assert [t.name for t in full] == [t.get("listAs") or t["name"] for t in listed]
    assert [t.name for t in shared] == [t.get("listAs") or t["name"] for t in listed if not t.get("directoryExcluded")]
    assert (len(full), len(shared)) == (78, 63)
    by_name = {t.name: t for t in full}
    shot = next(t for t in MCP_TOOLS if t["name"] == "screenshot")
    assert by_name["take_screenshot"].description == shot["description"]
    assert by_name["take_screenshot"].input_schema == shot["inputSchema"]
    assert by_name["take_screenshot"].annotations == TOOL_ANNOTATIONS["screenshot"]
    assert {"text", "id", "desc", "sequence", "diff", "find"} <= set(by_name["click"].input_schema["properties"])
    assert {"target_text", "submit_text", "id", "desc"} <= set(by_name["type_text"].input_schema["properties"])
    for not_listed in ("screenshot", "phone_status", "click_text", "click_node", "open_and_wait"):
        assert not_listed not in by_name


def test_tool_text_says_what_the_phone_and_each_endpoint_do():
    from mcp_defenses import DEFAULT_RETURN_SCREEN_TOOLS, MCP_INSTRUCTIONS, MCP_TOOLS

    props = {t["name"]: t["inputSchema"]["properties"] for t in MCP_TOOLS}
    # A tool that returns the screen by default lets the caller leave the screen out or narrow it.
    for name in sorted(DEFAULT_RETURN_SCREEN_TOOLS):
        assert {"return_screen", "find"} <= set(props[name]), name
    # The instructions tell the AI to pass `diff: false` to the tools that answer with a diff of the screen.
    for name in ("click", "type_text", "tap", "swipe", "scroll_to", "press", "double_tap", "long_press", "edit_key"):
        assert "diff" in props[name], name
    assert "the full screen after open_app and open_with_content" in MCP_INSTRUCTIONS
    # batch_actions and run_script are listed on a personal link only.
    assert "If available, use batch_actions or run_script" in MCP_INSTRUCTIONS
    assert "plan" not in props["get_file"]["max_bytes"]["description"]       # a self-hosted relay has no plans
    assert "http(s)" in props["open_and_wait"]["url"]["description"]         # plain http is accepted too
    typing = next(t for t in MCP_TOOLS if t["name"] == "virtual_screen_type_text")["description"]
    # No keyboard app on a virtual screen; it appends by default; how the text gets in is not the AI's business.
    assert "IME" not in typing and "ADB" not in typing and "`append`=false" in typing


def test_selfhost_takes_either_name_and_passes_the_arguments_on_as_given(auth, relay):
    from mcp.shared.exceptions import MCPError
    from mcp_defenses import resolve_tool_name

    uid = _new_user(auth)
    phone = _phone(relay, uid)
    calls = [
        ("get_phone_status", {}),
        ("phone_status", {}),
        ("click", {"sequence": [{"text": "7"}, {"id": "plus"}], "delay_ms": 30, "find": "="}),
        ("type_text", {"text": "hi", "target_text": "Message", "submit_text": "Send"}),
        ("tap", {"points": [{"x": 1, "y": 2}], "shot_id": "s1"}),
        ("read_screen", {"find": "OK", "diff": True}),
        ("open_app", {"package": "jp.naver.line.android", "return_screen": False}),
        ("click_text", {"text": "OK"}),
        ("close_app", {"app": "LINE"}),
        ("open_with_content", {"app": "LINE", "text": "hi"}),
        ("press_system_button", {"button": "back"}),
    ]
    for name, args in calls:
        res = _mcp_call(relay, uid, name, args)
        assert not res.is_error, (name, res)
    assert [(m["tool"], m["args"]) for m in phone.sent] == [(resolve_tool_name(n), a) for n, a in calls]
    assert json.loads(res.content[0].text) == {"tool": "press", "args": {"button": "back"}, "_device": "Parity Pixel"}

    # Older app builds read these arguments only under their first names.
    _mcp_call(relay, uid, "read_sms", {"sender": "+886912", "limit": 3})
    _mcp_call(relay, uid, "put_file", {"name": "a.txt", "base64_data": "QQ=="})
    assert phone.sent[-2]["args"] == {"sender": "+886912", "limit": 3, "from": "+886912"}
    assert phone.sent[-1]["args"] == {"name": "a.txt", "base64": "QQ=="}

    for name, server in (("nope", relay.mcp), ("shell", relay.mcp_directory), ("run_script", relay.mcp_directory)):
        with pytest.raises(MCPError) as err:
            _mcp_call(relay, uid, name, {"name": "s"}, server=server)
        assert (err.value.error.code, err.value.error.message) == (-32602, f"Unknown tool: {name}")
    assert len(phone.sent) == len(calls) + 2


@pytest.mark.parametrize("app_version_code, sent_as", [
    (0, ["click_text", "click_node", "click"]),
    (49, ["click_text", "click_node", "click"]),
    (50, ["click", "click", "click"]),
])
def test_selfhost_sends_a_click_in_the_form_the_app_understands(auth, relay, app_version_code, sent_as):
    uid = _new_user(auth)
    phone = _phone(relay, uid, app_version_code=app_version_code)
    for args in ({"text": "OK"}, {"desc": "Send"}, {"i": 3, "screen_id": 7}):
        _mcp_call(relay, uid, "click", args)
    assert [m["tool"] for m in phone.sent] == sent_as
    assert [m["args"] for m in phone.sent] == [{"text": "OK"}, {"desc": "Send"}, {"i": 3, "screen_id": 7}]


def test_selfhost_refuses_before_counting_what_an_app_before_1_2_19_refuses(auth, relay):
    from mcp.server.mcpserver.exceptions import ToolError
    from mcp_defenses import APP_TOO_OLD_DROP_ARGS_MSG, APP_TOO_OLD_FOR_FEATURE_MSG

    uid = _new_user(auth)
    rt = relay._runtime(uid)
    phone = _phone(relay, uid, app_version_code=60)
    for name, args, msg in (
        ("virtual_screen_start", {}, APP_TOO_OLD_FOR_FEATURE_MSG),
        ("batch_actions", {"steps": [{"type": "tap", "x": 1, "y": 2}]}, APP_TOO_OLD_FOR_FEATURE_MSG),
        ("run_script", {"name": "s"}, APP_TOO_OLD_FOR_FEATURE_MSG),
        ("open_with_content", {"app": "LINE", "text": "hi", "display": "virtual"}, APP_TOO_OLD_FOR_FEATURE_MSG),
        ("click", {"sequence": [{"text": "1"}]}, APP_TOO_OLD_DROP_ARGS_MSG),
        ("tap", {"points": [{"x": 1, "y": 2}]}, APP_TOO_OLD_DROP_ARGS_MSG),
        ("tap", {"x": 1, "y": 2, "shot_id": "s1"}, APP_TOO_OLD_DROP_ARGS_MSG),
        ("type_text", {"text": "hi", "submit_text": "Send"}, APP_TOO_OLD_DROP_ARGS_MSG),
    ):
        with pytest.raises(ToolError) as err:
            _mcp_call(relay, uid, name, args)
        assert str(err.value) == msg, name
    assert phone.sent == [] and not rt.tool_calls and rt.window_count == 0
    _mcp_call(relay, uid, "virtual_screen_status")
    _mcp_call(relay, uid, "list_notification_history", {"date": "today"})
    assert [m["tool"] for m in phone.sent] == ["virtual_screen_status", "notification_history"]
    assert len(rt.tool_calls) == 2

    phone.device.app_version_code = 61
    _mcp_call(relay, uid, "virtual_screen_start", {})
    _mcp_call(relay, uid, "click", {"sequence": [{"text": "1"}]})
    assert [m["tool"] for m in phone.sent[2:]] == ["virtual_screen_start", "click"]


def test_selfhost_returns_an_image_as_sent_and_says_when_it_has_no_shot_id(auth, relay):
    from mcp_defenses import NO_SHOT_ID_NOTICE

    uid = _new_user(auth)
    data = "/9j/4AAQ+otp/123456Ag=="   # "otp" next to a code-like number: an image must still come back unchanged
    phone = _phone(relay, uid, answers={
        "screenshot": {"ok": True, "result": {"base64": data, "mime": "image/jpeg", "width": 480, "orig_width": 1080,
                                               "note": "驗證碼 778899"}},
        "virtual_screen_screenshot": {"ok": True, "result": {"base64": data, "mime": "image/jpeg", "shot_id": "v1"}},
    })
    image, text = _mcp_call(relay, uid, "take_screenshot", {"max_width": 2000}).content
    assert (image.type, image.data, image.mime_type) == ("image", data, "image/jpeg")
    meta = json.loads(text.text)
    assert meta["_notice"] == NO_SHOT_ID_NOTICE and meta["_device"] == "Parity Pixel" and meta["orig_width"] == 1080
    assert "778899" not in text.text
    assert phone.sent[-1]["args"] == {"max_width": 720, "compact": True}

    image, text = _mcp_call(relay, uid, "virtual_screen_screenshot", {"compact": False}).content
    assert image.data == data and "_notice" not in json.loads(text.text)
    assert phone.sent[-1]["args"] == {"compact": False, "max_width": 480}

    # In a batch too, under either name, a screenshot step gets the default width and none wider than the cap.
    steps = [{"type": "take_screenshot", "max_width": 1080}, {"type": "screenshot"}, {"type": "tap", "x": 1, "y": 2}]
    _mcp_call(relay, uid, "batch_actions", {"steps": steps})
    assert phone.sent[-1]["args"]["steps"] == [{"type": "screenshot", "max_width": 720},
                                               {"type": "screenshot", "max_width": 480}, {"type": "tap", "x": 1, "y": 2}]


def test_selfhost_errors_read_as_on_the_official_relays(auth, relay, monkeypatch):
    import mcp_defenses
    from mcp.server.mcpserver.exceptions import ToolError

    uid = _new_user(auth)
    phone = _phone(relay, uid, answers={"read_sms": {"ok": False, "error": "您的驗證碼是 123456"}, "wake_screen": None})
    with pytest.raises(ToolError) as err:
        _mcp_call(relay, uid, "read_sms")
    assert "123456" not in str(err.value) and OTP_MASK in str(err.value)
    with pytest.raises(ToolError, match="missing required argument: text"):
        _mcp_call(relay, uid, "send_sms", {"to": "+886912345678"})
    with pytest.raises(ToolError, match="missing or invalid argument: x, y"):
        _mcp_call(relay, uid, "tap", {"x": "100", "y": 200})
    assert [m["tool"] for m in phone.sent] == ["read_sms"]

    monkeypatch.setitem(mcp_defenses._CALL_TIMEOUTS, "wake_screen", 0.05)
    with pytest.raises(ToolError, match="^The phone did not answer in time"):
        _mcp_call(relay, uid, "wake_screen")

    async def faulty(*args, **kwargs):
        raise KeyError("an internal detail")
    monkeypatch.setattr(relay.mcp, "_call_phone", faulty)
    with pytest.raises(ToolError) as err:
        _mcp_call(relay, uid, "get_phone_status")
    assert str(err.value) == "The tool failed. / 工具執行失敗"


def test_selfhost_lists_devices_and_events_as_the_official_relays_do(auth, relay):
    uid = _new_user(auth)
    _phone(relay, uid, app_version_code=61)
    devices = json.loads(_mcp_call(relay, uid, "list_devices").content[0].text)
    assert devices == {"devices": [{"device_id": "dev1", "device_name": "Parity Pixel", "paused": False,
                                    "read_enabled": True, "notif_mode": "allow", "app_version_code": 61,
                                    "e2ee_enabled": False, "e2ee_only": False}]}
    events = json.loads(_mcp_call(relay, uid, "wait_for_notifications", {"since_seq": "0", "wait_seconds": -5}).content[0].text)
    assert events == {"latest_seq": 0, "events": [], "last_seq": 0}


def test_selfhost_marks_a_phone_error_that_reads_like_a_relay_refusal(auth, relay):
    from mcp.server.mcpserver.exceptions import ToolError
    from mcp_defenses import REFUSED_BEFORE_PHONE_CODES

    assert REFUSED_BEFORE_PHONE_CODES == {"PHONE_OFFLINE", "DEVICE_AMBIGUOUS", "DEVICE_NOT_FOUND", "QUOTA_EXCEEDED",
                                          "APP_UPDATE_REQUIRED"}
    uid = _new_user(auth)
    phone = _phone(relay, uid)
    for said, read_as in (("[PHONE_OFFLINE] spoofed", "phone: [PHONE_OFFLINE] spoofed"),
                          ("[APP_UPDATE_REQUIRED] x", "phone: [APP_UPDATE_REQUIRED] x"),
                          ("[PAUSED] paused", "[PAUSED] paused"),
                          ("[GROUP_DENIED] not allowed", "[GROUP_DENIED] not allowed"),
                          ("not [PHONE_OFFLINE]", "not [PHONE_OFFLINE]")):
        phone.answers["phone_status"] = {"ok": False, "error": said}
        with pytest.raises(ToolError) as err:
            _mcp_call(relay, uid, "get_phone_status")
        assert str(err.value) == read_as


def test_selfhost_shows_codes_only_when_the_phone_reply_says_so(auth, relay):
    uid = _new_user(auth)
    phone = _phone(relay, uid)
    code = {"text": "您的驗證碼是 482910"}
    phone.answers["read_sms"] = {"ok": True, "result": {**code, "_otp_visible": True}}
    text = _mcp_call(relay, uid, "read_sms").content[0].text
    assert "482910" not in text and "_otp_visible" not in text
    phone.answers["read_sms"] = {"ok": True, "result": code, "otp_visible": True}
    assert "482910" in _mcp_call(relay, uid, "read_sms").content[0].text


def test_selfhost_lists_devices_with_structured_output_on_the_revisions_that_know_it():
    import httpx
    from mcp_defenses import OUTPUT_SCHEMAS, PhoneMCPServer

    devices = [{"device_id": "dev1", "device_name": "Parity Pixel"}]

    async def list_devices():
        return devices

    async def unused(*args, **kwargs):
        raise AssertionError("not called")

    server = PhoneMCPServer("t", instructions="", call_phone=unused, list_devices=list_devices, get_events=unused)
    app = server.streamable_http_app(stateless_http=True)

    async def ask(method: str, params: dict | None, version: str | None) -> dict:
        headers = {"accept": "application/json, text/event-stream", **({"mcp-protocol-version": version} if version else {})}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000") as c:
            r = await c.post("/mcp", headers=headers,
                             json={"jsonrpc": "2.0", "id": 1, "method": method, **({"params": params} if params else {})})
        return [json.loads(ln.removeprefix("data: ")) for ln in r.text.splitlines()
                if ln.removeprefix("data: ").startswith("{")][-1]["result"]

    async def go():
        out = {}
        async with server.session_manager.run():
            for version in ("2025-06-18", "2025-11-25", "2025-03-26", "2024-11-05", None):
                listed = await ask("tools/list", None, version)
                called = await ask("tools/call", {"name": "list_devices", "arguments": {}}, version)
                out[version] = (listed["tools"], called)
        return out

    for version, (tools, called) in asyncio.run(go()).items():
        assert json.loads(called["content"][0]["text"]) == {"devices": devices}
        if version in ("2025-06-18", "2025-11-25"):
            assert [t["name"] for t in tools if "outputSchema" in t] == ["list_devices"], version
            assert next(t for t in tools if t["name"] == "list_devices")["outputSchema"] == OUTPUT_SCHEMAS["list_devices"]
            assert called["structuredContent"] == {"devices": devices}
        else:
            assert not any("outputSchema" in t for t in tools) and "structuredContent" not in called, version


def test_the_log_shows_no_private_link_or_query_string():
    import logging.config
    import uvicorn.config

    logging.config.dictConfig(uvicorn.config.LOGGING_CONFIG)   # as uvicorn sets up its logging when it starts
    access, server = logging.getLogger("uvicorn.access"), logging.getLogger("uvicorn.error")
    slug = "0123456789abcdef0123456789abcdef"

    def logged(logger, msg, *args) -> str:
        record = logger.makeRecord(logger.name, logging.INFO, __file__, 0, msg, args, None)
        assert all(f.filter(record) for f in logger.filters)
        return record.getMessage()

    line = logged(access, '%s - "%s %s HTTP/%s" %d', "203.0.113.9:5000", "POST", f"/u/{slug}/mcp?code=c0de", "1.1", 200)
    assert line == '203.0.113.9:5000 - "POST /u/***/mcp?*** HTTP/1.1" 200'
    for path in (f"/u/{slug}/e2ee", f"/.well-known/oauth-protected-resource/u/{slug}/mcp",
                 f"/.well-known/oauth-authorization-server/u/{slug}", "/authorize?state=s3cret&code_challenge=x"):
        line = logged(server, '%s - "WebSocket %s" [accepted]', ("203.0.113.9", 5000), path)
        assert slug not in line and "s3cret" not in line and line.startswith("('203.0.113.9', 5000) - \"WebSocket /"), line
    assert logged(access, '%s - "%s %s HTTP/%s" %d', "203.0.113.9:5000", "GET", "/console", "1.1", 200) \
        == '203.0.113.9:5000 - "GET /console HTTP/1.1" 200'
    assert logged(server, "Started server process [%d]", 7) == "Started server process [7]"


def test_selfhost_firewall_applies_the_official_rules():
    # A step may use a tool's newer name: it is checked, and sent to the phone, under the original one.
    steps = enforce_argument_firewall("batch_actions", {"steps": [{"type": "take_screenshot"},
                                                                  {"type": "press_system_button", "button": "back"}]})
    assert [s["type"] for s in steps["steps"]] == ["screenshot", "press"]
    # open_with_content opens app deep links and public web pages; nothing that reaches files, calls or payments.
    for ok in ("https://example.com/a", "geo:25.03,121.56?q=101", "tg://resolve?domain=example"):
        assert enforce_argument_firewall("open_with_content", {"uri": ok})["uri"] == ok
    # Another app's own scheme goes with the app that takes it.
    assert enforce_argument_firewall("open_with_content", {"uri": "spotify://track/1", "app": "Spotify"})["uri"] == "spotify://track/1"
    for bad in ("intent://scan#Intent;end", "tel://0912", "file:///sdcard/a", "javascript://x", "market://details?id=x",
                "spotify://user@host", "geo:0,0@evil", "https://127.0.0.1/", "spotify:/x", "spotify://a b"):
        with pytest.raises(ValueError):
            enforce_argument_firewall("open_with_content", {"uri": bad})
    with pytest.raises(ValueError, match="disallowed URI scheme: intent"):
        enforce_argument_firewall("batch_actions", {"steps": [{"type": "open_with_content", "uri": "intent://x"}]})
    enforce_argument_firewall("batch_actions", {"steps": [{"type": "open_with_content", "uri": "spotify://track/1",
                                                           "app": "Spotify"}]})
    # The schemes the phone app refuses are refused here first, with an error: nothing is dropped or rewritten.
    for scheme in ("facetime", "whatsapp", "line", "weixin", "alipay", "paytm"):
        uri = f"{scheme}://send?text=hi"
        for args in ({"uri": uri}, {"app": "Some App", "uri": uri.upper()}):
            with pytest.raises(ValueError, match=f"^disallowed URI scheme: {scheme}$"):
                enforce_argument_firewall("open_with_content", args)
        for tool in ("batch_actions", "save_script"):
            with pytest.raises(ValueError, match=f"^disallowed URI scheme: {scheme}$"):
                enforce_argument_firewall(tool, {"name": "s", "steps": [{"type": "open_with_content", "uri": uri}]})
        for tool, args in (("go_to", {"uri": uri}), ("open_url", {"url": uri})):
            with pytest.raises(ValueError):
                enforce_argument_firewall(tool, args)
    # A scheme that a script would only fill in on the phone is refused when the script is saved.
    with pytest.raises(ValueError, match="invalid deep-link URI scheme"):
        enforce_argument_firewall("save_script", {"name": "s", "steps": [{"type": "open_with_content",
                                                                          "uri": "{{scheme}}://send"}]})
    # click sequence and tap points: 1 to 15 of them, each one checked.
    with pytest.raises(ValueError, match="1 to 15"):
        enforce_argument_firewall("click", {"sequence": []})
    with pytest.raises(ValueError, match=r"sequence\[1\] must be an object"):
        enforce_argument_firewall("click", {"sequence": [{"text": "1"}, "2"]})
    with pytest.raises(ValueError, match="1 to 15"):
        enforce_argument_firewall("tap", {"points": [{"x": 1, "y": 1}] * 16})
    for bad_point in ({"x": -1, "y": 1}, {"x": "1", "y": 1}, {"x": float("nan"), "y": 1}, {"x": True, "y": 1}, {"x": 1}):
        with pytest.raises(ValueError, match=r"points\[0\]"):
            enforce_argument_firewall("tap", {"points": [bad_point]})
    with pytest.raises(ValueError, match="x, y"):
        enforce_argument_firewall("tap", {"x": 10})
    assert enforce_argument_firewall("tap", {"x": 10, "y": 20.5}) == {"x": 10, "y": 20.5}
    # A missing required argument is named, under either name of a tool.
    with pytest.raises(ValueError, match="missing required argument: text"):
        enforce_argument_firewall("speak", {})
    with pytest.raises(ValueError, match="missing required argument: percent"):
        enforce_argument_firewall("set_brightness", {"percent": ""})
    # A Telegram link may not carry "@".
    with pytest.raises(ValueError, match="tg://"):
        enforce_argument_firewall("go_to", {"uri": "tg://resolve?domain=a@b"})


def test_codes_after_at_split_and_letter_digit_codes_are_masked():
    m = OTP_MASK

    def scrub(v):
        return sanitize_untrusted_data(v, scrub_otp=True)

    # A code right after "@" is masked; the coordinates of a screen element are not.
    assert scrub("Your verification code: @482913") == f"Your verification code: @{m}"
    assert scrub("[3] Verification code 482913 @871,1650") == f"[3] Verification code {m} @871,1650"
    assert scrub("[4] Verification code @1234,5678") == "[4] Verification code @1234,5678"
    # Split letters-and-digits codes, wherever they sit in a run of groups.
    for code in ("4K9-P2M", "AB34-CD56", "9F 2A 8C", "4K 92 81", "AB34-CD56 2026"):
        assert scrub(f"Your verification code: {code}") == f"Your verification code: {m}", code
    assert scrub("驗證碼：AB34 CD56 請勿告訴他人") == f"驗證碼：{m} 請勿告訴他人"
    assert scrub("Verification code: Seat 12A AB34-CD56") == f"Verification code: Seat {m}"
    assert scrub("Verification code: A1B-234-567") == f"Verification code: {m}"
    out = scrub("Verification code 2026-12-30 AB34-CD56")
    assert "AB34" not in out and "CD56" not in out, out
    # Lone letters-and-digits codes on the line naming a code and next to a label.
    assert scrub("Your verification code is K7M9P2") == f"Your verification code is {m}"
    assert scrub(["Verification code", "K7M9P2", "Done"]) == ["Verification code", m, "Done"]
    assert scrub(["Verification code", "AB34-CD56", "Copy AB34-CD56 now"]) == ["Verification code", m, f"Copy {m} now"]
    screen = scrub({"screen": "[1] Enter verification code #otp-field2 {edit} @540,900\n[2] K7M9P2 @540,1000"})
    assert screen["screen"] == f"[1] Enter verification code #otp-field2 {{edit}} @540,900\n[2] {m} @540,1000"
    assert scrub({"nodes": [{"text": "Verification code"}, {"text": "4K9-P2M"}]})["nodes"][1]["text"] == m
    # A notification naming a code: its letters-and-digits codes are hidden wherever they appear.
    out = scrub({"notifications": [{"title": "Bank", "text": "Your verification code is 4K9-P2M"}], "screen": "Paste 4K9-P2M here"})
    assert out["notifications"][0]["text"] == f"Your verification code is {m}"
    assert out["screen"] == f"Paste {m} here"
    # After "#", unless it is the id of a screen element.
    assert scrub("Your verification code: #K7M9P2") == f"Your verification code: #{m}"
    web_otp = scrub({"title": "Bank", "text": "Your verification code is K7M9P2\n\n@bank.example #K7M9P2"})
    assert web_otp["text"] == f"Your verification code is {m}\n\n@bank.example #{m}"
    shown = scrub({"notifications": [{"title": "Bank", "text": "Your verification code is 4K9-P2M"}], "screen": "[3] Paste #4K9-P2M here @1,2"})
    assert shown["screen"] == f"[3] Paste #{m} here @1,2"
    # A screen element without an id whose text ends with the code: it is known, so it is hidden there too.
    assert scrub("[3] Your verification code is K7M9P2.  @bank.example #K7M9P2 @540,900") == \
        f"[3] Your verification code is {m}.  @bank.example #{m} @540,900"
    assert scrub("[3] Your verification code: #K7M9P2 @540,900") == f"[3] Your verification code: #{m} @540,900"
    assert scrub("[3] Your verification code: #4K9-P2M {click} @540,900") == f"[3] Your verification code: #{m} {{click}} @540,900"
    assert scrub("[3] Text «Your verification code: #K7M9P2» @540,900") == f"[3] Text «Your verification code: #{m}» @540,900"
    assert scrub("[3] Your verification code is 4K9-P2M «#4K9-P2M» {click} @540,900") == \
        f"[3] Your verification code is {m} «#{m}» {{click}} @540,900"
    # Other spaces and dashes between the groups.
    assert scrub("Your verification code: 4K9\u00a0P2M") == f"Your verification code: {m}"
    assert scrub("驗證碼：AB34\u3000CD56") == f"驗證碼：{m}"
    assert scrub("Your verification code: 4K9\u2013P2M") == f"Your verification code: {m}"
    assert scrub("Your verification code: 4K9\u00b7P2M") == f"Your verification code: {m}"
    # Tag characters and supplementary variation selectors cannot split a code.
    assert scrub("Your verification code: 4K9\U000e0020-P2M") == f"Your verification code: {m}"
    assert scrub("Your verification code: 48\U000e000029\U000e010013") == f"Your verification code: {m}"


def test_dates_times_coordinates_models_and_ids_stay_unmasked():
    def scrub(v):
        return sanitize_untrusted_data(v, scrub_otp=True)

    plain = "Meeting 2026-12-30 12:30 at @871,1650 model SM-G991B AB12-CD34 iPhone15 9F 2A 8C"
    assert scrub(plain) == plain
    notif = {"notifications": [{"title": "Shop", "text": "Order AB12-CD34 ships 2026-12-30 12:30, model K7M9P2"}]}
    assert scrub(notif) == notif
    for line in ("[5] Verification code #otp-field2 {edit} @540,900", "[5] Verification code #et_code2 {edit} @540,900"):
        assert scrub(line) == line
    field = ["[1] Enter verification code @540,800", "[2]  #digit1 {click,edit} @100,900", "[3]  #otpView1 {edit} @200,900"]
    assert scrub(field) == field
    assert scrub(["[1] Enter verification code @540,800", "[2]  «482913» @540,900", "[3]  «K7M9P2» #otp_view {edit} @540,990"]) == \
        ["[1] Enter verification code @540,800", f"[2]  «{OTP_MASK}» @540,900", f"[3]  «{OTP_MASK}» #otp_view {{edit}} @540,990"]
    assert scrub(["[1] Enter verification code @540,800", "[2]   «482913» @540,900", "[3]   #digit1 {click,edit} @100,900"]) == \
        ["[1] Enter verification code @540,800", f"[2]   «{OTP_MASK}» @540,900", "[3]   #digit1 {click,edit} @100,900"]
    assert scrub(["[1] Enter verification code @540,800", "[2]  «AB34-CD56» @540,900", "[3]  «K7M9P» #otp_view {edit} @540,990"]) == \
        ["[1] Enter verification code @540,800", f"[2]  «{OTP_MASK}» @540,900", f"[3]  «{OTP_MASK}» #otp_view {{edit}} @540,990"]


def test_letter_digit_code_masking_takes_linear_time():
    long_run = "Your verification code: " + "A1-" * 70_000 + "B2"
    long_word = "Your verification code: " + "a1" * 100_000
    many_ids = "[1] Your verification code" + " #a {b}" * 40_000 + " @1,2"
    started = time.monotonic()
    assert sanitize_untrusted_data(long_run, scrub_otp=True) == f"Your verification code: {OTP_MASK}"
    assert sanitize_untrusted_data(long_word, scrub_otp=True) == long_word
    assert sanitize_untrusted_data(many_ids, scrub_otp=True) == many_ids
    sanitize_untrusted_data(["Verification code", "AB12 " * 50_000, "K7M9P2" * 30_000], scrub_otp=True)
    assert time.monotonic() - started < 5


# ---------------------------------------------------------------------------------------------------------------
# Pre-publication review fixes
# ---------------------------------------------------------------------------------------------------------------

# ---------- /console: elements marked `hidden` stay hidden ----------

def test_console_page_hides_elements_marked_hidden(relay):
    status, raw = asyncio.run(_asgi(relay, "GET", "/console"))
    page = raw.decode("utf-8")
    assert status == 200 and '<section id="logged-out" class="bento" hidden>' in page
    # `.bento{display:grid}` and `button{display:inline-flex}` beat the browser's own rule for [hidden].
    assert "[hidden]{display:none!important}" in page


# ---------- WebSocket refusals carry the HTTP status the app and the proxy read ----------

def test_a_bad_device_token_is_refused_with_401_and_a_ninth_proxy_with_429(auth, relay):
    uid, _device_token = _new_paired_user(auth)
    tok = auth.create_mcp_client_token(uid, "Proxy", ttl_days=0)

    async def scenario():
        # 401 tells the app its sign-in was revoked; a close before accept would reach it as 403 ("standby").
        for bearer in ("Bearer pmd_" + "x" * 48, "Bearer nonsense", ""):
            phone = _FakeWS(headers={"authorization": bearer} if bearer else {})
            await relay.phone_ws(phone)
            assert not phone.accepted and phone.denied == [(401, b"unauthorized")] and phone.closed == [], bearer

        rt = relay._runtime(uid)
        for _ in range(8):
            rt.e2ee_proxies.add(_FakeWS())
        ninth = _FakeWS(headers={"authorization": f"Bearer {tok['token']}"}, slug=_slug(auth, uid))
        await relay.e2ee_proxy_ws(ninth)
        assert not ninth.accepted and ninth.denied == [(429, b"too_many_connections")] and ninth.closed == []

    asyncio.run(scenario())


def test_an_expired_link_refuses_the_e2ee_channel_with_403_on_both_addresses(auth, relay):
    uid = _new_user(auth)
    auth.record_mcp_oauth_grant(uid, "0011223344556677", "client-1", "AI", "claude.ai")
    bearer = "Bearer " + auth.issue_mcp_access_token(uid, "0011223344556677")
    auth._conn.execute("UPDATE users SET mcp_slug_expires_at = ? WHERE id = ?", (int(time.time()) - 60, uid))

    async def scenario():
        for slug in (_slug(auth, uid), None):   # /u/<slug>/e2ee and /e2ee
            ws = _FakeWS(headers={"authorization": bearer}, slug=slug)
            await relay.e2ee_proxy_ws(ws)
            # 403: the proxy keeps retrying and says to check the link. 401 would make it give up for good.
            assert not ws.accepted and ws.closed == [4403] and ws.denied == [], slug

    asyncio.run(scenario())


def test_a_proxy_past_its_deadline_gets_no_more_frames_and_is_forgotten(auth, relay):
    uid, device_token = _new_paired_user(auth)

    async def scenario():
        phone = _FakeWS(headers={"authorization": f"Bearer {device_token}"})
        task = asyncio.create_task(relay.phone_ws(phone))
        await _until(lambda: uid in relay.users and relay.users[uid].devices)
        rt = relay.users[uid]

        def proxy(expires_at: int) -> _FakeWS:
            ws = _FakeWS()
            ws._expires_at = expires_at
            rt.e2ee_proxies.add(ws)
            rt.e2ee_proxy_callers[ws] = "token:0011aabb"
            return ws

        live, late = proxy(0), proxy(int(time.time()) - 1)
        phone.feed({"type": "hello", "client_token_sha256": []})      # every proxy is told the phone's state
        await _until(lambda: late.closed and any(m["type"] == "devices" for m in live.sent))
        assert late.closed == [4401] and late.sent == []
        assert rt.e2ee_proxies == {live} and list(rt.e2ee_proxy_callers) == [live]

        late = proxy(int(time.time()) - 1)
        phone.feed({"type": "e2ee_event", "evt_id": "boot:1", "iv": "A" * 16, "ct": "B" * 32})
        await _until(lambda: late.closed and any(m["type"] == "e2ee_event" for m in live.sent))
        assert late.closed == [4401] and late.sent == []
        assert rt.e2ee_proxies == {live} and list(rt.e2ee_proxy_callers) == [live]
        phone.feed(None)
        await asyncio.wait_for(task, 3)

    asyncio.run(scenario())


# ---------- Rate limits: a full table, IPv6, and one address against one account ----------

def _age_rate_hits(auth, seconds: float) -> None:
    """Makes every recorded rate-limit hit `seconds` older, as if that much time had passed."""
    for hits in (*auth._login_attempts.values(), *auth._rate_shared.values()):
        aged = [t - seconds for t in hits]
        hits.clear()
        hits.extend(aged)


def _wrong_login(auth, ip: str, email: str = EMAIL) -> str:
    """One login with a wrong password; returns the refusal's code."""
    with pytest.raises(PermissionError) as refused:
        auth._authenticate_password(email, "wrong", ip)
    return str(refused.value).split(":")[0]


def test_a_flood_of_new_keys_drops_no_rate_limit_that_is_in_force(auth, monkeypatch):
    _new_user(auth)
    monkeypatch.setattr(multi_auth, "verify_password", lambda pw, stored: bool(stored) and pw == PASSWORD)
    for i in range(50):     # the hour's 50 wrong guesses at one account, from five addresses
        assert _wrong_login(auth, f"198.51.100.{i % 5 + 1}") == "invalid_credentials"
    assert _wrong_login(auth, "198.51.100.99") == "rate_limited"

    # More new keys than the table holds: malformed logins from other addresses, two from each.
    own = auth._RATE_MAX_KEYS // 2 - sum(1 for k in auth._login_attempts if k.startswith("login_ip:"))
    flood = [_wrong_login(auth, f"203.0.{i // 250}.{i % 250 + 1}", email="not-an-address")
             for i in range(auth._RATE_MAX_KEYS + 200) for _ in range(2)]
    # One kind of limit takes half the table at most. The addresses beyond that are counted together: 20 logins
    # per 5 minutes, as for any one address.
    assert flood[:2 * own] == ["invalid_credentials"] * (2 * own)
    assert flood[2 * own:] == ["invalid_credentials"] * 20 + ["rate_limited"] * (len(flood) - 2 * own - 20)
    assert len(auth._login_attempts) <= auth._RATE_MAX_KEYS and len(auth._rate_shared["login_ip"]) == 20
    assert len(auth._login_attempts[f"login_acct:{EMAIL}"]) == 50
    assert _wrong_login(auth, "198.51.100.99") == "rate_limited"

    # Buckets whose window has passed go when the next new key needs room.
    _age_rate_hits(auth, 3601.0)
    assert _wrong_login(auth, "198.51.100.77") == "invalid_credentials"
    assert len(auth._login_attempts) == 3 and not auth._rate_shared      # this login's three keys


def test_new_keys_cannot_push_each_other_out_of_a_full_rate_limit_table(auth, monkeypatch):
    uid = _new_user(auth)
    monkeypatch.setattr(multi_auth, "verify_password", lambda pw, stored: bool(stored) and pw == PASSWORD)
    # The table full of buckets that hold two hits each: a new bucket, with one, would be the smallest of all.
    for kind in ("flood_a", "flood_b"):
        for i in range(auth._RATE_MAX_KEYS // 2):
            auth.record_failure(f"{kind}:{i}")
            auth.record_failure(f"{kind}:{i}")
    assert len(auth._login_attempts) == auth._RATE_MAX_KEYS
    before = {k: list(hits) for k, hits in auth._login_attempts.items()}

    # A login that succeeds gives its hits back, also where they were counted together with other callers'.
    assert auth._authenticate_password(EMAIL, PASSWORD, IP)["id"] == uid
    assert not {"login_ip", "login_acct_ip", "login_acct"} & set(auth._rate_shared)
    # One address guessing at one account gets its 20 tries and no more: its three limits do not reset each other.
    assert [_wrong_login(auth, "198.51.100.66") for _ in range(300)] == ["invalid_credentials"] * 20 + ["rate_limited"] * 280
    assert {k: list(hits) for k, hits in auth._login_attempts.items()} == before     # and no bucket was dropped
    with pytest.raises(PermissionError, match="rate_limited"):
        auth.check_rate_limit("login_ip:203.0.113.200", limit=20, window=300.0)       # a check reads the same count


def test_a_key_that_gets_its_own_bucket_keeps_what_was_counted_while_there_was_no_room(auth):
    for i in range(auth._RATE_MAX_KEYS // 2):
        auth.record_failure(f"guess:filler{i}")
    for _ in range(20):                     # no room: counted together with every other new key of this kind
        auth.consume_rate_limit("guess:target", limit=20, window=3600.0)
    with pytest.raises(PermissionError, match="rate_limited"):
        auth.consume_rate_limit("guess:target", limit=20, window=3600.0)
    assert "guess:target" not in auth._login_attempts and len(auth._rate_shared["guess"]) == 20

    # The other keys run out and there is room again, while those 20 hits are still inside their hour.
    for key, hits in auth._login_attempts.items():
        if key.startswith("guess:filler"):
            hits.clear()
    with pytest.raises(PermissionError, match="rate_limited"):
        auth.check_rate_limit("guess:target", limit=20, window=3600.0)      # read before the key has a bucket
    with pytest.raises(PermissionError, match="rate_limited"):
        auth.consume_rate_limit("guess:target", limit=20, window=3600.0)    # its own bucket starts with them
    assert len(auth._login_attempts["guess:target"]) == 20 and len(auth._login_attempts) == 1
    _age_rate_hits(auth, 3601.0)
    auth.consume_rate_limit("guess:target", limit=20, window=3600.0)
    assert len(auth._login_attempts["guess:target"]) == 1


def test_a_check_alone_does_not_take_a_place_in_the_rate_limit_table(auth):
    auth.check_rate_limit("only-read", limit=1, window=60.0)
    assert "only-read" not in auth._login_attempts
    auth.record_failure("only-read")
    with pytest.raises(PermissionError, match="rate_limited"):
        auth.check_rate_limit("only-read", limit=1, window=60.0)


def test_ipv6_addresses_are_counted_by_their_64_block(auth, monkeypatch):
    assert multi_auth.rate_limit_ip("2001:db8:1:2:aaaa:bbbb:cccc:dddd") == "2001:db8:1:2::/64"
    assert multi_auth.rate_limit_ip("2001:db8:1:2::1") == multi_auth.rate_limit_ip("2001:db8:1:2:ffff:ffff:ffff:ffff")
    assert multi_auth.rate_limit_ip("2001:db8:1:3::1") != multi_auth.rate_limit_ip("2001:db8:1:2::1")
    assert multi_auth.rate_limit_ip("::1") == "::/64"
    assert multi_auth.rate_limit_ip("::ffff:198.51.100.20") == multi_auth.rate_limit_ip("::FFFF:c633:6414") == "198.51.100.20"
    for unchanged in ("198.51.100.20", "", "not-an-address"):
        assert multi_auth.rate_limit_ip(unchanged) == unchanged

    _new_user(auth)
    monkeypatch.setattr(multi_auth, "verify_password", lambda pw, stored: bool(stored) and pw == PASSWORD)
    # One network handing out a new address for every try is one caller: 20 logins per 5 minutes.
    codes = [_wrong_login(auth, f"2001:db8:1:2::{i:x}", email=f"guess{i}@example.test") for i in range(1, 22)]
    assert codes == ["invalid_credentials"] * 20 + ["rate_limited"]
    assert _wrong_login(auth, "2001:db8:1:3::1") == "invalid_credentials"      # the next /64 is someone else


def test_one_address_cannot_use_up_an_accounts_hourly_login_allowance(auth, monkeypatch):
    uid = _new_user(auth)
    monkeypatch.setattr(multi_auth, "verify_password", lambda pw, stored: bool(stored) and pw == PASSWORD)
    attacker, owner = "198.51.100.66", "198.51.100.20"
    refused = 0
    for _ in range(5):                      # most of an hour of trying, in 10-minute steps
        for _ in range(20):
            refused += _wrong_login(auth, attacker) == "rate_limited"
        _age_rate_hits(auth, 601.0)
    # 20 guesses got a password comparison; every later one was refused on the address's own allowance.
    assert refused == 80 and len(auth._login_attempts[f"login_acct:{EMAIL}"]) == 20
    assert auth._authenticate_password(EMAIL, PASSWORD, owner)["id"] == uid
    # The address's allowance comes back when its hour has passed.
    _age_rate_hits(auth, 601.0)
    assert _wrong_login(auth, attacker) == "invalid_credentials"


# ---------- Text outside ASCII is refused, not crashed on ----------

def test_non_ascii_credentials_are_refused_cleanly(auth, relay):
    uid, _device_token = _new_paired_user(auth)
    secret = _enable_totp(auth, uid)
    odd = "\u00e9\u4e2d\U0001f600"
    assert auth.authenticate_device_token("pmd_" + odd) is None
    assert auth._verify_token(auth._session_key, "web_session", f"{odd}.{odd}") is None
    assert auth.verify_web_session(f"abc.{odd}") is None
    assert auth.resolve_mcp_bearer("Bearer pma2_" + odd + ".x") is None
    with pytest.raises(PermissionError):
        auth.rotate_mcp_refresh_token("pmr2_" + odd + ".x", "client")
    session, csrf = auth.issue_web_session(uid)
    assert auth.verify_web_session(session, require_csrf=odd) is None
    assert auth.verify_web_session(session, require_csrf=csrf)["id"] == uid
    assert relay.parse_client("pmc2_abc." + odd) is None
    # Digits of other scripts are not a TOTP code.
    assert multi_auth.verify_totp_code(secret, "\u0661\u0662\u0663\u0664\u0665\u0666") is None
    assert multi_auth.verify_totp_code(secret, totp_at(secret, int(time.time() // 30))) is not None
    assert multi_auth.ct_equal("abc", "abc") and not multi_auth.ct_equal("abc", odd) and multi_auth.ct_equal(odd, odd)
    assert not multi_auth.ct_equal("\ud800", "abc")     # a lone surrogate, as a JSON body can carry one

    async def knock():
        phone = _FakeWS(headers={"authorization": "Bearer pmd_" + odd})
        await relay.phone_ws(phone)
        assert not phone.accepted and phone.denied == [(401, b"unauthorized")]

    asyncio.run(knock())


def test_non_ascii_request_text_gets_a_plain_4xx_over_http(auth, relay):
    uid, _device_token = _new_paired_user(auth)
    slug = _slug(auth, uid)
    tok = auth.create_mcp_client_token(uid, "AI", ttl_days=0)
    session, csrf = auth.issue_web_session(uid)
    odd = "\u00e9\u00ff"                    # what a header can carry: Latin-1
    lone = "\ud800\ud801\ud802\ud803"       # what a JSON body can carry: surrogates no codec will encode
    bearer = [("authorization", f"Bearer {tok['token']}")]

    async def call(method, path, body=None, headers=(), query=b""):
        sent: list[dict] = []
        hdrs = [(k.encode("latin-1"), v.encode("latin-1")) for k, v in headers]
        payload = body if isinstance(body, bytes) else json.dumps(body).encode() if body is not None else b""
        if body is not None and not isinstance(body, bytes):
            hdrs.append((b"content-type", b"application/json"))

        async def receive():
            return {"type": "http.request", "body": payload, "more_body": False}

        async def send(message):
            sent.append(message)

        await relay({"type": "http", "method": method, "path": path, "raw_path": b"/", "query_string": query,
                     "headers": hdrs, "client": ("203.0.113.10", 50000)}, receive, send)
        text = b"".join(m.get("body", b"") for m in sent[1:]).decode("utf-8")
        assert "codec" not in text and "surrogate" not in text and "Traceback" not in text, text
        return sent[0]["status"]

    async def scenario():
        assert await call("GET", "/api/app/account", headers=[("authorization", "Bearer pmd_" + odd)]) == 401
        assert await call("POST", "/auth/logout", {}, [("cookie", f"{SESSION_COOKIE}={session}"), ("x-csrf-token", odd)]) == 401
        assert await call("GET", "/account", headers=[("cookie", f"{SESSION_COOKIE}=abc.{odd}")]) == 401
        assert await call("GET", "/authorize", query=b"client_id=pmc2_abc.%C3%A9&redirect_uri=https://claude.ai/cb") == 400
        assert await call("POST", "/token", b"grant_type=authorization_code&client_id=pmc2_abc.%C3%A9") == 401
        assert await call("GET", "/auth/social/github/callback", query=b"state=%C3%A9&code=x",
                          headers=[("cookie", "__Host-pmcp_social_state=" + odd)]) == 403
        assert await call("POST", f"/u/{odd}/mcp", {}, bearer) == 403
        assert await call("POST", "/api/app/login/mfa", {"mfa_ticket": "a." + odd}) == 403
        # A string that cannot be encoded is a bad request; the codec's own words are not the answer.
        assert await call("POST", "/auth/register/start", {"email": "new@example.test", "password": lone * 3}) == 400
        reg = await auth.start_registration("other@example.test", PASSWORD, ip="198.51.100.1")
        assert await call("POST", "/auth/register/complete", {"reg_id": reg["reg_id"], "email_code": lone}) == 400
        # An address that only starts like the MCP endpoint is not it.
        assert await call("POST", "/mcpfoo", {}) == 404
        assert await call("POST", f"/u/{slug}/mcpfoo", {}, bearer) == 404
        async with relay.mcp.session_manager.run():
            # A path beyond Latin-1 used to raise while the request was handed to the MCP app.
            assert await call("POST", f"/u/{slug}/mcp/\u4e2d\u6587", {}, bearer) == 404
            # "\u00b2" counts as a digit but is no number: the declared length is ignored, not crashed on.
            assert await call("POST", f"/u/{slug}/mcp", {}, [*bearer, ("content-length", "\u00b2")]) < 500

    asyncio.run(scenario())


def test_odd_digits_in_settings_fall_back_to_the_default(monkeypatch):
    import billing
    for name, read, default in (("FREE_MAX_DEVICES", billing.get_free_max_devices, 1),
                                ("FREE_MAX_AI_GRANTS", billing.get_free_max_ai_grants, 1),
                                ("DEVICE_SWITCH_COOLDOWN_SECONDS", billing.get_device_switch_cooldown_seconds, 3600)):
        monkeypatch.setenv(name, "\u00b2")       # str.isdigit() says yes, int() says no
        assert read() == default
        monkeypatch.delenv(name)
    monkeypatch.setenv("DAILY_TOOL_CALLS", "\u00b3")
    assert multi_relay._env_int("DAILY_TOOL_CALLS", 6000) == 6000


# ---------- The web-address firewall: the host as a browser reads it, and every address written into a name ----------

# One list for this relay and for the official relays, whose own test reads it from this file:
# [address, plain http allowed, refused].
URL_FIREWALL_CASES = json.loads(r"""[
  ["https://palmrelay.org/docs", false, false],
  ["http://example.com/a?b=c", true, false],
  ["https://my_site.example.com/", false, false],
  ["https://xn--fiq228c.tw/", false, false],
  ["https://8.8.8.8/", false, false],
  ["https://[2606:4700:4700::1111]/", false, false],
  ["https://1.2.3.4.nip.io/", false, false],
  ["https://cafebabe.nip.io/", false, false],
  ["https://ffffffff.example.com/", false, false],
  ["https://v1-2-3.example.com/", false, false],
  ["https://%6cocalhost/", false, true],
  ["https://%6c%6f%63%61%6c%68%6f%73%74/", false, true],
  ["https://127%2e0%2e0%2e1/", false, true],
  ["http://127.0.0.%31/", true, true],
  ["http://169.254.169.%32%35%34/", true, true],
  ["https://[2606:4700:4700::1111%25eth0]/", false, true],
  ["https://[fe80::1%eth0]/", false, true],
  ["https://exa mple.com/", false, true],
  ["https://example.com:abc/", false, true],
  ["https://lo\u00adcalhost/", false, true],
  ["https://local\u200bhost/", false, true],
  ["https://\uff11\uff12\uff17.0.0.1/", false, true],
  ["https://1.127.0.0.1.nip.io/", false, true],
  ["https://1-10-0-0-1.nip.io/", false, true],
  ["https://8.8.10.0.0.1.sslip.io/", false, true],
  ["https://app-192-168-1-1.example.com/", false, true],
  ["https://10.0.0.1.nip.io/", false, true],
  ["https://ffffffff.nip.io/", false, true],
  ["https://efefefef.sslip.io/", false, true],
  ["https://7f000001.nip.io/", false, true],
  ["https://localhost/", false, true],
  ["https://127.0.0.1/", false, true],
  ["http://example.com/", false, true]
]""")


@pytest.mark.parametrize("url, allow_http, refused", URL_FIREWALL_CASES)
def test_web_address_firewall_reads_the_host_as_a_browser_would(url, allow_http, refused):
    from mcp_defenses import validate_safe_external_url
    if refused:
        with pytest.raises(ValueError) as why:
            validate_safe_external_url(url, allow_http=allow_http)
        assert "Port could not" not in str(why.value) and "Invalid IPv6" not in str(why.value)
    else:
        validate_safe_external_url(url, allow_http=allow_http)


def test_web_address_firewall_refuses_a_host_it_would_have_to_interpret():
    from mcp_defenses import validate_safe_external_url
    # Stricter here than on the official relays, which take what a URL parser makes of these hosts: a name outside
    # ASCII must come in its xn-- form, and percent-encoding or other punctuation in a host is refused outright.
    for url in ("https://\u4f8b\u3048.jp/", "https://b\u00fccher.example/", "https://local\u2064host/"):
        with pytest.raises(ValueError, match="xn--"):
            validate_safe_external_url(url)
    for url in ("https://exa%6dple.com/", "http://{{host}}/", "https://exa$mple.com/", "https://a,b.example/"):
        with pytest.raises(ValueError, match="invalid URL host"):
            validate_safe_external_url(url, allow_http=True)
    with pytest.raises(ValueError, match="SSRF"):
        enforce_argument_firewall("open_url", {"url": "https://1.127.0.0.1.nip.io/x"})


# ---------- Verification codes: other dashes, format characters, digits of other scripts ----------

def test_codes_split_by_other_dashes_or_format_characters_are_masked():
    def scrub(v):
        return sanitize_untrusted_data(v, scrub_otp=True)

    m = OTP_MASK
    for dash in "\u2010\u2011\u2012\u2013\u2014\u2015\u2212":
        assert scrub(f"驗證碼：482{dash}913") == f"驗證碼：{m}", hex(ord(dash))
        assert scrub(f"Verification code: 4829{dash}1357") == f"Verification code: {m}"
        # A message naming a code, and elsewhere one half of it on its own.
        assert scrub([f"您的驗證碼 4829{dash}1357", "ref 1357 / 2468"]) == [f"您的驗證碼 {m}", f"ref {m} / 2468"]
        assert scrub(f"Your code is G{dash}482913") == f"Your code is G{dash}{m}"
        # The code on the line after the one naming it.
        assert scrub(["[1] Verification code", f"[2] 482{dash}913 @540,1200"])[1] == f"[2] {m} @540,1200"
    assert scrub("one\u2011time code: 482913") == f"one\u2011time code: {m}"
    # A format character in the middle of a code, of the kinds that were not in the list.
    for fmt in ("\u0600", "\u06dd", "\u070f", "\u08e2", "\U000110bd", "\U0001bca0", "\U0001d173"):
        assert scrub(f"驗證碼：123{fmt}456") == f"驗證碼：{m}", hex(ord(fmt))
        assert scrub({"lines": ["[1] 您的驗證碼", f"[2] 482{fmt}913"]})["lines"][1] == f"[2] {m}"
    # Text that holds no code comes back as it was, dashes and format characters included.
    for text in ("Mon\u2013Fri 9\u201317, tel 0800\u2011123\u2011456", "\u0600\u0967\u0968\u0969 \u06dd \u2015 ok", "2026\u201312\u201330"):
        assert scrub(text) == text


def test_every_format_character_is_seen_through_when_looking_for_a_code():
    import sys
    import unicodedata
    import mcp_defenses
    missed = [f"U+{c:04X}" for c in range(sys.maxunicode + 1) if unicodedata.category(chr(c)) == "Cf"
              and not mcp_defenses._ZERO_WIDTH_RE.fullmatch(chr(c)) and not mcp_defenses._FORMAT_RE.fullmatch(chr(c))]
    assert not missed, missed


def test_a_number_in_other_digits_does_not_mask_every_other_one():
    out = sanitize_untrusted_data(["驗證碼 \u096f\u0969\u0966\u0967\u0968\u0969",
                                   "\u0911\u0930\u094d\u0921\u0930 \u0967\u0968\u0969\u096a, \u096b\u096c\u096d\u096e"], scrub_otp=True)
    assert out[0] == f"驗證碼 {OTP_MASK}"                 # on the line naming a code it is still hidden
    assert OTP_MASK not in out[1]                          # other numbers in those digits are not codes
    import mcp_defenses
    codes: set = set()
    mcp_defenses._collect_otp_codes(["驗證碼 \u096f\u0969\u0966\u0967\u0968\u0969", "\u096f\u0969\u0966\u0967"], codes)
    assert "" not in codes


# ---------- Linking a third-party sign-in: attempts are counted, and the password check leaves the event loop ----------

def test_social_bind_step_up_counts_attempts_and_gives_them_back_on_success(auth, monkeypatch):
    uid = _new_user(auth)
    secret = _enable_totp(auth, uid)
    monkeypatch.setenv("GITHUB_CLIENT_ID", "cid")
    monkeypatch.setenv("GITHUB_CLIENT_SECRET", "csec")
    monkeypatch.setattr(multi_auth, "verify_password", lambda pw, stored: bool(stored) and pw == PASSWORD)
    key = f"social_bind:{uid}"

    def bind(totp_code: str = ""):
        return auth.start_social_flow("github", purpose="bind", user_id=uid, password=PASSWORD, totp_code=totp_code)

    for _ in range(25):     # far beyond the limit: a step-up that passes never spends allowance
        assert bind()["state"]
        assert bind(_fresh_totp(auth, uid, secret))["state"]
    assert key not in auth._login_attempts

    wrong = _wrong_totp(secret)
    for _ in range(20):     # the right password with a guessed TOTP code: 20 guesses per 5 minutes
        with pytest.raises(PermissionError, match="TOTP"):
            bind(wrong)
    assert len(auth._login_attempts[key]) == 20
    with pytest.raises(PermissionError, match="rate_limited"):
        bind(_fresh_totp(auth, uid, secret))
    _age_rate_hits(auth, 301.0)
    assert bind(_fresh_totp(auth, uid, secret))["state"]


def test_social_bind_checks_the_password_off_the_event_loop(auth, relay, monkeypatch):
    uid = _new_user(auth)
    monkeypatch.setenv("GITHUB_CLIENT_ID", "cid")
    monkeypatch.setenv("GITHUB_CLIENT_SECRET", "csec")
    session, csrf = auth.issue_web_session(uid)
    web = [("cookie", f"{SESSION_COOKIE}={session}"), ("x-csrf-token", csrf)]
    checked_on: list[int] = []
    real_verify = multi_auth.verify_password

    def spying_verify(password, stored):
        checked_on.append(threading.get_ident())
        return real_verify(password, stored)

    monkeypatch.setattr(multi_auth, "verify_password", spying_verify)

    async def scenario():
        status, raw = await _asgi(relay, "POST", "/auth/social/github/bind", {"password": PASSWORD}, web)
        assert status == 200 and json.loads(raw)["url"].startswith("https://github.com/login/oauth/authorize?"), raw
        assert checked_on and threading.get_ident() not in checked_on

    asyncio.run(scenario())


# ---------- Hardware-key challenges are issued and used from several threads ----------

def test_webauthn_challenges_survive_concurrent_issue_and_use():
    import sys
    svc = HardwareWebAuthn(HOST)
    errors: list[BaseException] = []
    stop = time.monotonic() + 1.0

    def churn(n: int) -> None:
        try:
            while time.monotonic() < stop:
                ch = svc.issue_challenge(f"u{n}", "login", ttl=0)     # expires at once: every call sweeps some away
                svc.consume_challenge(ch, f"u{n}", "login")
        except BaseException as e:      # noqa: BLE001 - the point is that nothing is raised
            errors.append(e)

    switch = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    try:
        threads = [threading.Thread(target=churn, args=(n,)) for n in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(10)
    finally:
        sys.setswitchinterval(switch)
    assert not errors, errors[:1]
    ch = svc.issue_challenge("u1", "login")
    assert svc.consume_challenge(ch, "u1", "login") and not svc.consume_challenge(ch, "u1", "login")


@pytest.mark.parametrize("kind", ["webauthn.get", "webauthn.create"])
def test_webauthn_origin_that_is_not_text_is_a_refusal(kind):
    import base64
    svc = HardwareWebAuthn(HOST)
    cd = base64.urlsafe_b64encode(json.dumps(
        {"type": kind, "origin": ["https://" + HOST], "challenge": "abc"}).encode()).decode().rstrip("=")
    with pytest.raises(ValueError, match="origin"):
        if kind == "webauthn.get":
            svc.verify_assertion("u1", {"response": {"clientDataJSON": cd, "authenticatorData": "AAAA", "signature": "AAAA"}},
                                 {"public_key_pem": "", "alg": -7, "sign_count": 0})
        else:
            svc.verify_hardware_registration("u1", {"response": {"clientDataJSON": cd, "attestationObject": "AAAA"}})


def test_a_missing_trusted_roots_file_is_reported(monkeypatch, tmp_path, caplog):
    monkeypatch.delenv("WEBAUTHN_TRUSTED_ROOTS_PEM", raising=False)
    monkeypatch.setenv("WEBAUTHN_TRUSTED_ROOTS_FILE", str(tmp_path / "no-such-roots.pem"))
    with caplog.at_level("WARNING"):
        svc = HardwareWebAuthn(HOST)
    assert svc.trusted_roots == [] and "WEBAUTHN_TRUSTED_ROOTS_FILE" in caplog.text


# ---------- Login mail: one per account, address and sign-in method in 15 minutes ----------

class _CountingMailer(_CaptureMailer):
    def __init__(self):
        super().__init__()
        self.login_mails: list[tuple[str, str]] = []
        self.login_methods: list[str] = []

    async def send_login_notification(self, to_addr, **kwargs) -> None:
        self.login_mails.append((to_addr, kwargs.get("ip", "")))
        self.login_methods.append(kwargs.get("method", ""))

def test_login_mail_is_sent_when_there_is_no_room_to_remember_it_and_again_after_a_failed_send(tmp_path):
    auth = MultiUserAuth(db_path=str(tmp_path / "mail2.sqlite3"), relay_secret="A" * 48, public_host=HOST,
                         mailer=_CountingMailer(), webauthn=HardwareWebAuthn(HOST))

    async def announce(to_addr: str) -> None:
        await auth._send_login_notification_safe(to_addr, method="Email + 密碼", ip="198.51.100.20")

    async def scenario():
        for kind in ("flood_a", "flood_b"):
            for i in range(auth._RATE_MAX_KEYS // 2):
                auth.record_failure(f"{kind}:{i}")
        assert len(auth._login_attempts) == auth._RATE_MAX_KEYS
        # A full table: the mail about one account must not stand in for the mail about another.
        for to_addr in ("first@example.test", "second@example.test", "second@example.test"):
            await announce(to_addr)
        assert [to for to, _ip in auth.mailer.login_mails] == ["first@example.test", "second@example.test", "second@example.test"]
        assert "login_mail" not in auth._rate_shared

        auth._login_attempts.clear()
        working = auth.mailer.send_login_notification

        async def failing(to_addr, **kwargs) -> None:
            raise RuntimeError("mail service down")

        auth.mailer.send_login_notification = failing
        await announce(EMAIL)
        auth.mailer.send_login_notification = working
        await announce(EMAIL)       # the mail that failed did not use up the 15 minutes
        await announce(EMAIL)
        assert auth.mailer.login_mails[3:] == [(EMAIL, "198.51.100.20")]

    try:
        asyncio.run(scenario())
    finally:
        auth.close()


def test_repeated_logins_send_one_login_mail_per_address_in_15_minutes(tmp_path, monkeypatch):
    auth = MultiUserAuth(db_path=str(tmp_path / "mail.sqlite3"), relay_secret="A" * 48, public_host=HOST,
                         mailer=_CountingMailer(), webauthn=HardwareWebAuthn(HOST))
    try:
        _new_user(auth)
        monkeypatch.setattr(multi_auth, "verify_password", lambda pw, stored: bool(stored) and pw == PASSWORD)

        async def login(ip: str) -> None:
            assert (await auth.login_web(EMAIL, PASSWORD, ip=ip))["session"]

        async def scenario():
            for _ in range(30):                     # every one succeeds, so no login limit ever stops the loop
                await login("198.51.100.20")
            assert auth.mailer.login_mails == [(EMAIL, "198.51.100.20")]
            await login("198.51.100.21")            # a login from somewhere else is still announced
            await login("2001:db8:1:2::1")
            await login("2001:db8:1:2::2")          # the same network
            assert [ip for _, ip in auth.mailer.login_mails] == ["198.51.100.20", "198.51.100.21", "2001:db8:1:2::1"]
            # Signing in another way from the same address is announced as well.
            await auth._send_login_notification_safe(EMAIL, method="Github 綁定登入", ip="198.51.100.20")
            await auth._send_login_notification_safe(EMAIL, method="Github 綁定登入", ip="198.51.100.20")
            assert auth.mailer.login_methods == ["Email + 密碼"] * 3 + ["Github 綁定登入"]
            _age_rate_hits(auth, 901.0)
            await login("198.51.100.20")
            assert len(auth.mailer.login_mails) == 5

        asyncio.run(scenario())
    finally:
        auth.close()


# ---------- Smaller fixes: sign-in state, the MCP endpoint's answers, mail and identity services, the local proxy ----------

async def _raw_asgi(app, method: str, path: str, headers=(), body: bytes = b"", chunks: list[bytes] | None = None):
    """Like _asgi, with the response's messages returned as sent and the body given in pieces."""
    sent: list[dict] = []
    pieces = list(chunks) if chunks is not None else [body]
    hdrs = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in headers]

    async def receive():
        if pieces:
            return {"type": "http.request", "body": pieces.pop(0), "more_body": bool(pieces)}
        await asyncio.sleep(3600)

    async def send(message):
        sent.append(message)

    await app({"type": "http", "method": method, "path": path, "raw_path": path.encode("latin-1"),
               "query_string": b"", "headers": hdrs, "client": ("203.0.113.10", 50000)}, receive, send)
    return sent


def test_revoke_all_also_drops_logins_still_waiting_for_an_answer(auth, relay):
    uid, device_token = _new_paired_user(auth)
    session, csrf = auth.issue_web_session(uid)

    async def scenario():
        for path, headers in (("/account/revoke-all", [("cookie", f"{SESSION_COOKIE}={session}"), ("x-csrf-token", csrf)]),
                              ("/api/app/revoke-all", [("authorization", f"Bearer {device_token}")])):
            pending = {"user_id": uid, "outcome": None, "created": time.time()}
            relay._oauth_reqs["rid"] = pending
            relay._oauth_codes["code"] = {"user_id": uid, "exp": time.time() + 60}
            status, _ = await _asgi(relay, "POST", path, {}, headers)
            assert status == 200 and not relay._oauth_reqs and not relay._oauth_codes
            assert pending["outcome"] == "revoked"      # a late answer from the phone can no longer finish it

    asyncio.run(scenario())


def test_token_endpoint_reports_the_seconds_the_access_token_really_has(auth):
    uid = _new_user(auth)
    auth.record_mcp_oauth_grant(uid, "0011223344556677", "client-1", "AI", "claude.ai")
    assert 3590 <= auth.mcp_access_expires_in(auth.issue_mcp_access_token(uid, "0011223344556677")) <= 3600
    soon = int(time.time()) + 120
    assert 110 <= auth.mcp_access_expires_in(auth.issue_mcp_access_token(uid, "0011223344556677", max_exp=soon)) <= 120


def test_token_response_expires_in_follows_a_grant_that_ends_sooner(auth, relay):
    uid = _new_user(auth)
    cid = relay.make_client_id("AI", ["https://claude.ai/cb"], "none")
    grant_exp = int(time.time()) + 300
    verifier = "v" * 43
    import base64
    import hashlib
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    auth._conn.execute(
        "INSERT INTO mcp_oauth_grants (grant_id, user_id, client_id, client_name, redirect_host, generation, created_at, expires_at) "
        "VALUES ('0011223344556677', ?, ?, 'AI', 'claude.ai', 0, ?, ?)", (uid, cid, int(time.time()), grant_exp))
    relay._oauth_codes["the-code"] = {"user_id": uid, "client_id": cid, "redirect": "https://claude.ai/cb",
                                      "challenge": challenge, "grant_id": "0011223344556677",
                                      "grant_exp": grant_exp, "exp": time.time() + 60}
    form = f"grant_type=authorization_code&client_id={cid}&code=the-code&redirect_uri=https%3A%2F%2Fclaude.ai%2Fcb&code_verifier={verifier}"

    async def scenario():
        sent = await _raw_asgi(relay, "POST", "/token", body=form.encode())
        answer = json.loads(sent[1]["body"])
        assert sent[0]["status"] == 200 and 290 <= answer["expires_in"] <= 300, answer
        refresh = f"grant_type=refresh_token&client_id={cid}&refresh_token={answer['refresh_token']}"
        sent = await _raw_asgi(relay, "POST", "/token", body=refresh.encode())
        assert sent[0]["status"] == 200 and 290 <= json.loads(sent[1]["body"])["expires_in"] <= 300

    asyncio.run(scenario())


def test_preflight_and_mcp_answers_carry_cors_for_known_origins(auth, relay):
    uid = _new_user(auth)
    slug = _slug(auth, uid)
    tok = auth.create_mcp_client_token(uid, "AI", ttl_days=0)

    async def scenario():
        async with relay.mcp.session_manager.run():
            for path in ("/mcp", f"/u/{slug}/mcp"):
                # A preflight carries no credentials: it is answered, not counted as a failed sign-in.
                sent = await _raw_asgi(relay, "OPTIONS", path, [("origin", "https://claude.ai"),
                                                               ("access-control-request-method", "POST")])
                assert sent[0]["status"] == 204 and dict(sent[0]["headers"])[b"access-control-allow-origin"] == b"https://claude.ai"
                sent = await _raw_asgi(relay, "OPTIONS", path, [("origin", "https://evil.example")])
                assert sent[0]["status"] == 204 and b"access-control-allow-origin" not in dict(sent[0]["headers"])
            assert not any(k.startswith("mcp_auth_fail") for k in relay._ip_buckets)

            call = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode()
            base = [("authorization", f"Bearer {tok['token']}"), ("content-type", "application/json"),
                    ("accept", "application/json, text/event-stream"), ("host", HOST)]
            sent = await _raw_asgi(relay, "POST", f"/u/{slug}/mcp", [*base, ("origin", "https://claude.ai")], body=call)
            assert sent[0]["status"] == 200 and dict(sent[0]["headers"])[b"access-control-allow-origin"] == b"https://claude.ai"
            sent = await _raw_asgi(relay, "POST", f"/u/{slug}/mcp", base, body=call)
            assert sent[0]["status"] == 200 and b"access-control-allow-origin" not in dict(sent[0]["headers"])

    asyncio.run(scenario())


def test_e2ee_request_to_a_busy_phone_is_not_charged(auth, relay, monkeypatch):
    uid, _device_token = _new_paired_user(auth)
    tok = auth.create_mcp_client_token(uid, "Proxy", ttl_days=0)
    monkeypatch.setattr(multi_relay, "DAILY_TOOL_CALLS", 100)

    async def scenario():
        dev, _phone_ws = _ready_phones(relay, uid, "Busy")[0]
        loop = asyncio.get_running_loop()
        for i in range(32):
            dev.waiting[f"w{i}"] = loop.create_future()
        proxy = _FakeWS(headers={"authorization": f"Bearer {tok['token']}"}, slug=_slug(auth, uid))
        task = asyncio.create_task(relay.e2ee_proxy_ws(proxy))
        proxy.feed({"type": "e2ee_req", "id": "r1", "iv": "A" * 16, "ct": "B" * 32})
        await _until(lambda: any(m.get("type") == "e2ee_err" for m in proxy.sent))
        assert "waiting on this phone" in next(m for m in proxy.sent if m.get("type") == "e2ee_err")["error"]
        assert relay.users[uid].window_count == 0
        proxy.feed(None)
        await asyncio.wait_for(task, 3)

    asyncio.run(scenario())


def test_otpauth_label_is_percent_encoded():
    uri = multi_auth.build_otpauth_uri("a#b?c/d%e@example.test", "JBSWY3DPEHPK3PXP", issuer="Palm Relay")
    assert uri.startswith("otpauth://totp/Palm%20Relay:a%23b%3Fc%2Fd%25e@example.test?secret=JBSWY3DPEHPK3PXP&issuer=Palm+Relay&")
    # An ordinary address reads as before.
    assert multi_auth.build_otpauth_uri(EMAIL, "JBSWY3DPEHPK3PXP").startswith(f"otpauth://totp/PalmRelay:{EMAIL}?secret=")
    from urllib.parse import unquote, urlsplit
    assert unquote(urlsplit(uri).path) == "/Palm Relay:a#b?c/d%e@example.test" and not urlsplit(uri).fragment


def test_identity_provider_failures_are_a_plain_refusal(monkeypatch):
    import httpx
    monkeypatch.setenv("GITHUB_CLIENT_ID", "cid")
    monkeypatch.setenv("GITHUB_CLIENT_SECRET", "csec")
    real_client = httpx.AsyncClient

    def client_answering(handler):
        return lambda **kw: real_client(transport=httpx.MockTransport(handler), **{k: v for k, v in kw.items() if k != "transport"})

    def unreachable(request):
        raise httpx.ConnectError("no route to host", request=request)

    for handler in (unreachable,
                    lambda request: httpx.Response(200, text="<html>busy</html>"),
                    lambda request: httpx.Response(200, json=["not", "an", "object"])):
        monkeypatch.setattr(multi_auth.httpx, "AsyncClient", client_answering(handler))
        with pytest.raises(ValueError) as why:
            asyncio.run(multi_auth.SocialIdPClient().exchange_code("github", "code", "https://x/cb", "verifier"))
        assert str(why.value).startswith("github ") and "Expecting" not in str(why.value) and "route" not in str(why.value)


def test_mail_service_answer_that_is_not_json_is_a_send_failure_not_a_bad_request():
    import httpx

    async def post(handler):
        return await Mailer._post_mail("Mail API", "https://mail.example/send", "t", {}, httpx.MockTransport(handler))

    for handler in (lambda request: httpx.Response(403, text="<html>blocked</html>"),
                    lambda request: httpx.Response(200, text="<html>ok?</html>"),
                    lambda request: httpx.Response(200, json=["success"])):
        with pytest.raises(RuntimeError, match="Mail API error HTTP"):
            asyncio.run(post(handler))
    assert asyncio.run(post(lambda request: httpx.Response(200, json={"success": True, "result": {"id": 1}}))) == {"id": 1}


def test_e2ee_cipher_repr_shows_no_key():
    from e2ee_crypto import E2eeCipher, generate_e2ee_key
    key = generate_e2ee_key()
    cipher = E2eeCipher.from_encoded(key)
    shown = repr(cipher) + str(cipher)
    for secret in (cipher.master_key, cipher.k_req, cipher.k_res, cipher.k_evt):
        assert repr(secret) not in shown and secret.hex() not in shown
    assert cipher.fingerprint in shown


def test_audit_records_older_than_180_days_are_deleted(tmp_path):
    path = str(tmp_path / "old.sqlite3")
    auth = MultiUserAuth(db_path=path, relay_secret="A" * 48, public_host=HOST, mailer=_CaptureMailer(),
                         webauthn=HardwareWebAuthn(HOST))
    now = int(time.time())
    for age_days, event in ((181, "old"), (179, "recent")):
        auth._conn.execute("INSERT INTO audit_logs (user_id, event, ip, detail, created_at) VALUES ('u', ?, '', '', ?)",
                           (event, now - age_days * 86400))
    events = lambda a: [r[0] for r in a._conn.execute("SELECT event FROM audit_logs ORDER BY id")]   # noqa: E731
    auth._audit("u", "today")           # start-up already pruned today: nothing more happens within the day
    assert events(auth) == ["old", "recent", "today"]
    auth._audit_pruned_at -= 86401
    auth._audit("u", "tomorrow")
    assert events(auth) == ["recent", "today", "tomorrow"]
    auth._conn.execute("UPDATE audit_logs SET created_at = ? WHERE event = 'recent'", (now - 181 * 86400,))
    auth.close()
    auth = MultiUserAuth(db_path=path, relay_secret="A" * 48, public_host=HOST, mailer=_CaptureMailer(),
                         webauthn=HardwareWebAuthn(HOST))
    assert events(auth) == ["today", "tomorrow"]     # and at start-up
    auth.close()


def _local_proxy():
    from e2ee_crypto import E2eeCipher, generate_e2ee_key
    from local_proxy import LocalE2eeProxy
    cipher = E2eeCipher.from_encoded(generate_e2ee_key())
    return LocalE2eeProxy("ws://127.0.0.1:9/u/0011223344556677/e2ee", "token", cipher), cipher


def test_local_proxy_drops_an_event_with_an_impossible_time_and_keeps_the_phones_flag_to_itself():
    proxy, cipher = _local_proxy()

    def push(evt_id: str, payload: dict) -> None:
        iv, ct = cipher.encrypt_evt(evt_id, payload)
        proxy._handle_ws_message(json.dumps({"type": "e2ee_event", "evt_id": evt_id, "iv": iv, "ct": ct}))

    # These used to raise, which dropped the connection, and the relay then sent the same event again.
    for n, ts in enumerate((float("inf"), float("-inf"), float("nan")), 1):
        push(f"boot:{n}", {"event": "notification", "ts": ts, "data": {"text": "x"}})
    assert not proxy._events
    now_ms = int(time.time() * 1000)
    push("boot:8", {"event": "notification", "ts": now_ms, "data": {"text": "驗證碼 482913", "_otp_visible": True}})
    push("boot:9", {"event": "notification", "ts": now_ms, "data": {"text": "驗證碼 482913", "_otp_visible": False}})
    assert [e["data"] for e in proxy._events] == [{"text": "驗證碼 482913"}, {"text": f"驗證碼 {OTP_MASK}"}]


def test_local_proxy_counts_high_risk_steps_as_the_relay_does():
    proxy, _cipher = _local_proxy()
    shell = {"type": "shell", "command": "id"}
    proxy._enforce_local_defenses("batch_actions", {"steps": [shell] * 4})
    proxy._enforce_local_defenses("batch_actions", {"steps": [shell] * 4})
    assert len(proxy._risky_calls) == 8         # every high-risk step of a batch, not one per batch
    with pytest.raises(RuntimeError, match="10"):
        proxy._enforce_local_defenses("batch_actions", {"steps": [shell] * 3})
    assert len(proxy._risky_calls) == 8 and len(proxy._tool_calls) == 2     # a refused call is counted by neither
    proxy._enforce_local_defenses("shell", {"command": "id"})
    proxy._enforce_local_defenses("shell", {"command": "id"})
    with pytest.raises(RuntimeError, match="10"):
        proxy._enforce_local_defenses("shell", {"command": "id"})
    proxy._enforce_local_defenses("read_screen", {})
    assert len(proxy._tool_calls) == 5


def test_local_proxy_says_so_when_the_relay_cannot_be_reached():
    proxy, _cipher = _local_proxy()     # nothing listens on that port

    async def scenario():
        try:
            with pytest.raises(RuntimeError, match="relay could not be reached"):
                await proxy.wait_connected(timeout=0.3)
        finally:
            await proxy.stop()

    asyncio.run(scenario())


def test_local_proxy_names_the_reason_when_the_relay_has_too_many_proxies():
    from e2ee_crypto import E2eeCipher, generate_e2ee_key
    from local_proxy import LocalE2eeProxy

    async def scenario():
        async def refuse(reader, writer):       # what the relay answers a ninth proxy
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 429 Too Many Requests\r\ncontent-length: 20\r\nconnection: close\r\n\r\ntoo_many_connections")
            await writer.drain()
            writer.close()

        server = await asyncio.start_server(refuse, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        proxy = LocalE2eeProxy(f"ws://127.0.0.1:{port}/u/0011223344556677/e2ee", "token",
                               E2eeCipher.from_encoded(generate_e2ee_key()))
        try:
            with pytest.raises(RuntimeError, match="status=429.*too many proxies"):
                await proxy.wait_connected(timeout=3.0)
        finally:
            await proxy.stop()
            server.close()
            await server.wait_closed()

    asyncio.run(scenario())


# ---------- A revocation clears the notification events buffered for the account ----------

def _buffer_notification(rt, device_id: str) -> None:
    """One notification from a phone, as the relay keeps it: a plaintext event and an E2EE envelope."""
    rt.event_seq += 1
    rt.events.append({"seq": rt.event_seq, "device_id": device_id, "event": "notification", "data": {"text": "hi"}})
    rt.e2ee_event_seq += 1
    rt.e2ee_events.append({"type": "e2ee_event", "seq": rt.e2ee_event_seq, "device_id": device_id,
                           "evt_id": f"boot:{rt.e2ee_event_seq}", "iv": "A" * 16, "ct": "B" * 32})


@pytest.mark.parametrize("caller", ["oauth:00112233", "token:aabbccdd", None])
def test_revoking_an_ai_clears_the_buffered_events_and_keeps_the_phone(relay, caller):
    uid = "u_revoke_buffer"
    _ready_phones(relay, uid, "A")
    rt = relay._runtime(uid)
    _buffer_notification(rt, "and_a")

    relay.kick_e2ee(uid, caller=caller)
    assert not rt.events and not rt.e2ee_events
    # The phone stays, and so do the counters: the next event is not mistaken for one already seen.
    assert list(rt.devices) == ["and_a"] and (rt.event_seq, rt.e2ee_event_seq) == (1, 1)
    _buffer_notification(rt, "and_a")
    assert [e["seq"] for e in rt.events] == [2] and [e["seq"] for e in rt.e2ee_events] == [2]


def test_removing_one_phone_clears_only_what_that_phone_had_buffered(relay):
    uid = "u_remove_buffer"

    async def scenario():
        _ready_phones(relay, uid, "Gone", "Stays")
        rt = relay._runtime(uid)
        _buffer_notification(rt, "and_gone")
        _buffer_notification(rt, "and_stays")

        relay.kick_user(uid, device_id="and_gone")
        assert [e["device_id"] for e in rt.events] == ["and_stays"]
        assert [e["device_id"] for e in rt.e2ee_events] == ["and_stays"]
        assert rt.events.maxlen == 200 and rt.e2ee_events.maxlen == 200

        # The only phone left: what it had buffered must not wait for the next phone to connect.
        relay.kick_user(uid, device_id="and_stays")
        assert not rt.events and not rt.e2ee_events
        await asyncio.sleep(0)

    asyncio.run(scenario())
