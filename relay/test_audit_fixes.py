"""Verification tests for audit fixes in self-hosted relay (multi_auth, multi_relay, oauth, mcp_defenses, mailer,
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
import oauth
from mailer import Mailer, normalize_email
from mcp_defenses import OTP_MASK, _check_ip_blocked, enforce_argument_firewall, sanitize_untrusted_data
from multi_auth import MultiUserAuth, totp_at
from multi_relay import PHONE_INITIALIZING_MSG, SESSION_COOKIE, ConnectedDevice, MultiRelayServer
from webauthn_hw import HardwareWebAuthn


def test_mailer_handles_empty_smtp_port(monkeypatch):
    monkeypatch.setenv("SMTP_PORT", "")
    m = Mailer.from_env("relay.example.com")
    assert m.smtp_port == 587


def test_mcp_defenses_batch_get_file_content_uri_and_ipv6_wildcard():
    # H-7: get_file with content:// inside batch_actions must succeed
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
# Round-1 audit regressions
# ---------------------------------------------------------------------------------------------------------------

HOST = "relay.example.test"
EMAIL = "owner@example.test"
PASSWORD = "Round1-Audit-Passphrase!42"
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


# ---------- BE-01: per-IP limit before email parsing, no scrypt for malformed emails ----------

def test_be01_ip_limit_precedes_email_parsing_and_bad_emails_skip_scrypt(auth, monkeypatch):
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
        assert str(err.value) == "帳號或密碼錯誤"     # same answer as a wrong password
    assert scrypt_runs == [], "a malformed email must not cost a scrypt run"

    # Those 20 requests used up the address's allowance: the limiter answers before the email is even parsed.
    for email in ("still-not-an-email", "someone@example.test"):
        with pytest.raises(PermissionError, match="rate_limited"):
            auth._authenticate_password(email, "some-password-guess", IP)
    assert scrypt_runs == []

    # A well-formed unknown account from another address still pays the dummy scrypt (no timing oracle).
    with pytest.raises(PermissionError) as err:
        auth._authenticate_password("someone@example.test", "some-password-guess", "198.51.100.21")
    assert str(err.value) == "帳號或密碼錯誤" and scrypt_runs == ["some-password-guess"]


# ---------- BE-08: attempts are reserved atomically, refunded only on success, and bounded ----------

def test_be08_parallel_wrong_passwords_cannot_outrun_the_limiter(auth, monkeypatch):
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
    assert outcomes.count("rate_limited") == 20 and outcomes.count("帳號或密碼錯誤") == 20


def test_be08_successful_logins_are_refunded_and_failures_stay_counted(auth, monkeypatch):
    uid = _new_user(auth)
    monkeypatch.setattr(multi_auth, "verify_password", lambda pw, stored: bool(stored) and pw == PASSWORD)
    for _ in range(25):   # far beyond every limit: a correct login never spends allowance
        assert auth._authenticate_password(EMAIL, PASSWORD, IP)["id"] == uid
    assert not any(hits for key, hits in auth._login_attempts.items() if key.startswith("login_"))

    for _ in range(19):
        with pytest.raises(PermissionError, match="帳號或密碼錯誤"):
            auth._authenticate_password(EMAIL, "wrong", IP)
    assert len(auth._login_attempts[f"login_acct_ip:{EMAIL}:{IP}"]) == 19
    assert len(auth._login_attempts[f"login_ip:{IP}"]) == 19 and len(auth._login_attempts[f"login_acct:{EMAIL}"]) == 19
    assert auth._authenticate_password(EMAIL, PASSWORD, IP)["id"] == uid   # takes the 20th slot and gives it back
    assert len(auth._login_attempts[f"login_acct_ip:{EMAIL}:{IP}"]) == 19
    with pytest.raises(PermissionError, match="帳號或密碼錯誤"):
        auth._authenticate_password(EMAIL, "wrong", IP)
    with pytest.raises(PermissionError, match="rate_limited"):
        auth._authenticate_password(EMAIL, "wrong", IP)


def test_be08_rate_limit_state_is_bounded_and_refund_is_exact(auth):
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


def test_be08_mfa_attempt_is_reserved_before_the_code_is_checked(auth, monkeypatch):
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


# ---------- BE-07: an MFA ticket is bound to the session generation and to the live set of factors ----------

@pytest.mark.parametrize("flow", ["web", "app", "social"])
def test_be07_mfa_ticket_follows_live_session_version_and_factors(auth, flow):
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
    with pytest.raises(PermissionError, match="已失效"):
        finish(stale)

    # 2. A ticket in the old format, without a session version, is not honoured either.
    unversioned = auth._sign_token(auth._mfa_ticket_key, "login_mfa", {
        "p": "login_mfa", "uid": uid, "flow": flow, "need_totp": True, "need_pk": False,
        "nonce": "ab" * 12, "exp": int(time.time()) + 180, **extra,
    })
    with pytest.raises(PermissionError, match="已失效"):
        finish(unversioned)

    # 3. A Passkey was bound after the ticket was issued: the ticket must not log in with TOTP alone.
    before_passkey = ticket()
    auth._conn.execute(
        "INSERT INTO passkeys (cred_id, user_id, name, public_key_pem, alg, aaguid, sign_count, created_at) "
        "VALUES ('cred_audit', ?, 'Key', 'pem', -7, ?, 0, ?)", (uid, "00" * 16, int(time.time())))
    with pytest.raises(PermissionError, match="安全設定已變更"):
        finish(before_passkey)
    auth._conn.execute("DELETE FROM passkeys WHERE user_id = ?", (uid,))

    # 4. TOTP was removed after the ticket was issued: any change of the factor set voids the ticket.
    before_removal = ticket()
    auth._conn.execute("UPDATE users SET totp_enabled = 0 WHERE id = ?", (uid,))
    with pytest.raises(PermissionError, match="安全設定已變更"):
        finish(before_removal)
    auth._conn.execute("UPDATE users SET totp_enabled = 1 WHERE id = ?", (uid,))

    # 5. An untouched ticket still completes, and the attempt it reserved is given back (BE-08).
    auth._login_attempts.clear()
    result = finish(ticket())
    assert result.get("session") or result.get("device_token"), result
    assert f"mfa_acct:{uid}" not in auth._login_attempts and f"login_ip:{IP}" not in auth._login_attempts


def test_be07_login_issues_a_ticket_carrying_the_session_version(auth):
    uid = _new_user(auth)
    secret = _enable_totp(auth, uid)
    challenge = asyncio.run(auth.login_web(EMAIL, PASSWORD, ip=IP))
    assert challenge["action"] == "mfa_required"
    issued_for = _session_version(auth, uid)
    auth.revoke_all_sessions(uid)      # e.g. the owner changed the password while the attacker held this ticket
    with pytest.raises(PermissionError, match="已失效"):
        asyncio.run(auth.complete_web_login_mfa(challenge["mfa_ticket"], _fresh_totp(auth, uid, secret), ip=IP))
    payload = auth._verify_token(auth._mfa_ticket_key, "login_mfa", challenge["mfa_ticket"])
    assert payload["ver"] == issued_for and _session_version(auth, uid) == issued_for + 1


# ---------- BE-09: binding a Passkey needs TOTP when enabled; whole-account revocation voids pending OAuth ----------

def test_be09_binding_a_passkey_requires_totp_when_enabled(auth):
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


def test_be09_binding_a_passkey_without_totp_still_needs_only_the_password(auth):
    uid = _new_user(auth)
    with pytest.raises(PermissionError, match="password_required"):
        auth.complete_passkey_registration(uid, {}, password="not-the-password")
    with pytest.raises(ValueError, match="authenticator response"):
        auth.complete_passkey_registration(uid, {}, password=PASSWORD)


def test_be01_additional_passkey_requires_password_and_totp(auth):
    uid = _new_user(auth)
    now = int(time.time())
    auth._conn.execute(
        """INSERT INTO passkeys (cred_id, user_id, name, public_key_pem, alg, aaguid, sign_count, created_at)
           VALUES (?, ?, 'Key 1', '{}', -7, '0102030405060708090a0b0c0d0e0f10', 0, ?)""",
        ("be01_pk_1", uid, now),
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


def test_be09_whole_account_revocation_purges_pending_oauth(auth, relay):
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


# ---------- BE-03: nothing is exchanged with a phone before its first hello ----------

def test_be03_plaintext_calls_and_events_wait_for_hello(auth, relay):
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


def test_be03_e2ee_envelopes_wait_for_hello(auth, relay):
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


def test_be03_phone_frames_before_hello_are_dropped(auth, relay):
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


# ---------- BE-23: /u/<slug>/e2ee tells an unauthenticated caller nothing about the slug or the phone ----------

def test_be23_unverified_e2ee_bearer_gets_the_same_401_whatever_the_phone_does(auth, relay):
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


# ---------- BE-24: a new finite expiry reaches E2EE sockets that are already open ----------

def test_be24_ttl_change_without_rotation_closes_open_e2ee_sockets(auth, relay):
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


# ---------- BE-22: which header names the client address ----------

def _scope(peer: str, **headers: str) -> dict:
    return {"client": (peer, 40000),
            "headers": [(k.replace("_", "-").encode("latin-1"), v.encode("latin-1")) for k, v in headers.items()]}


def test_r2_be08_real_ip_header_never_auto_trusts_spoofable_cf_ray(monkeypatch):
    client_ip = MultiRelayServer._client_ip
    monkeypatch.delenv("REAL_IP_HEADER", raising=False)
    monkeypatch.delenv("TRUSTED_PROXY_IPS", raising=False)
    cloudflare = {"cf_ray": "8f2a1b3c4d5e6f70-TPE", "cf_connecting_ip": "198.51.100.7"}

    # R2-BE-08: When REAL_IP_HEADER is unset/blank, NEVER auto-switch to CF-Connecting-IP on a client-spoofable CF-Ray.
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


# ---------- BE-06: OAuth redirect_uri allowlist ----------

def test_be06_redirect_uri_is_checked_against_a_strict_allowlist(monkeypatch):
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



def test_be06_dynamic_client_registration_refuses_unlisted_redirects(relay, monkeypatch):
    monkeypatch.delenv("OAUTH_EXTRA_REDIRECT_HOSTS", raising=False)

    async def register(redirect: str) -> int:
        status, _ = await _asgi(relay, "POST", "/register", {"client_name": "AI", "redirect_uris": [redirect]})
        return status

    async def scenario():
        assert await register("https://attacker.example/steal") == 400
        assert await register("attackerapp://oauth") == 400
        assert await register("https://claude.ai/api/mcp/auth_callback") == 201

    asyncio.run(scenario())


# ---------- BE-11: get_file / put_file arguments, NAT64 local-use prefix ----------

def test_be11_get_file_reads_mediastore_uris_only():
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


def test_be11_nat64_local_use_prefix_is_blocked():
    # 64:ff9b:1::/48 (RFC 8215) embeds an IPv4 address just like the well-known 64:ff9b::/96.
    for blocked in ("64:ff9b:1::a9fe:a9fe", "64:ff9b:1:ffff::7f00:1", "64:ff9b::a9fe:a9fe"):
        with pytest.raises(ValueError):
            _check_ip_blocked(ipaddress.ip_address(blocked))
    _check_ip_blocked(ipaddress.ip_address("2606:4700:4700::1111"))   # an ordinary public address stays allowed
    with pytest.raises(ValueError, match="SSRF"):
        enforce_argument_firewall("open_url", {"url": "https://[64:ff9b:1::a9fe:a9fe]/latest/meta-data/"})


# ---------- BE-26: verification codes written in non-ASCII digits ----------

@pytest.mark.parametrize("digits", [
    "１２３４５６",   # fullwidth
    "𝟏𝟐𝟑𝟒𝟓𝟔",        # mathematical bold
    "𝟙𝟚𝟛𝟜𝟝𝟞",        # mathematical double-struck
    "١٢٣٤٥٦",        # Arabic-Indic
    "۱۲۳۴۵۶",        # Extended Arabic-Indic (Persian)
    "1２𝟑٤۵6",       # mixed with ASCII
])
def test_be26_codes_in_non_ascii_digits_are_masked_like_ascii_ones(digits):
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


def test_be26_ordinary_text_is_not_rewritten():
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


def test_r2_be06_social_bind_requires_password_and_passkey_step_up(auth, monkeypatch):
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
            ("cred_r2_1", uid, "YubiKey", "pem", -7, 1, "aaguid", int(time.time())),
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


def test_wave2_high_risk_step_weighting():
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
