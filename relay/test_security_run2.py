"""Local isolated Red/Green security regression tests for Security Audit Run 2 (Task 1).

Follows Appendix 6 Section 7 of 通用安全開發指令.md:
- Pure in-memory / synthetic test fixtures (no external network, no real secrets, no exploit payloads).
- All tunable inputs centralized in TEST_CONFIG with environment variable overrides (TEST_*).
- Fails (RED) on unpatched baseline v0.13.1 (beed554) and passes (GREEN) after fixes.

Run:
  python relay/test_security_run2.py
  TEST_ALLOWED_ORIGIN="https://claude.ai" python relay/test_security_run2.py
"""
import asyncio, base64, hashlib, hmac, json, os, sys, time
from urllib.parse import urlencode

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def _env_list(name: str, fallback: list[str]) -> list[str]:
    raw = os.environ.get(name, "").strip()
    return [x.strip() for x in raw.split(",") if x.strip()] if raw else fallback


TEST_CONFIG = {
    "RELAY_SECRET": os.environ.get("TEST_RELAY_SECRET", "s" * 40),
    "STATIC_TOKEN": os.environ.get("TEST_STATIC_TOKEN", "z" * 32),
    "PUBLIC_HOST": os.environ.get("TEST_PUBLIC_HOST", "phone.example.test"),
    "ALLOWED_ORIGIN": os.environ.get("TEST_ALLOWED_ORIGIN", "https://claude.ai"),
    "UNTRUSTED_ORIGIN": os.environ.get("TEST_UNTRUSTED_ORIGIN", "https://untrusted.example.test"),
    "SPOOFED_REDIRECTS": _env_list("TEST_SPOOFED_REDIRECTS", [
        r"https://evil.example.test\@claude.ai/cb",
        "https://claude.ai@evil.example.test/cb",
        "https://user:pass@client.example.test/cb",
        "smb://192.0.2.10/share/cb",
        "tel:+886900000000",
        "sms:+886900000000",
        "mailto:test@example.test",
        "chrome-extension://abcdefghijklmnop/cb.html",
        "ssh://git@example.test/repo",
    ]),
    "SAFE_REDIRECTS": _env_list("TEST_SAFE_REDIRECTS", [
        "https://claude.ai/api/mcp/auth_callback",
        "http://localhost:3334/callback",
        "http://127.0.0.1:8080/cb",
        "cursor://anysphere.cursor-retrieval/oauth/callback",
    ]),
    "RATE_LIMIT_TRIES": int(os.environ.get("TEST_RATE_LIMIT_TRIES", "25")),
}


async def _asgi_call(handler, method: str, path: str, query: str = "", body: bytes = b"",
                     headers: list[tuple[str, str]] = (), client_ip: str = "198.51.100.10"):
    sent = []
    done = False

    async def receive():
        nonlocal done
        if done:
            return {"type": "http.disconnect"}
        done = True
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(m):
        sent.append(m)

    scope = {
        "type": "http",
        "method": method,
        "path": path,
        "query_string": query.encode("latin-1"),
        "headers": [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in headers],
        "client": (client_ip, 54321),
    }
    res = await handler(scope, receive, send)
    if res is False or not sent:
        return None, {}, b""
    hdrs = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in sent[0]["headers"]}
    out_body = b"".join(m.get("body", b"") for m in sent[1:] if m["type"] == "http.response.body")
    return sent[0]["status"], hdrs, out_body


def _pkce():
    v = base64.urlsafe_b64encode(b"v" * 32).rstrip(b"=").decode()
    c = base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()
    return v, c


async def check_f01_redirect_spoofing_and_schemes(failures: list[str]):
    import oauth
    for bad in TEST_CONFIG["SPOOFED_REDIRECTS"]:
        if oauth.redirect_ok(bad):
            failures.append(f"F-01: redirect_ok erroneously allowed dangerous/spoofed URI: {bad!r} (label={oauth.redirect_label(bad)!r})")
    for good in TEST_CONFIG["SAFE_REDIRECTS"]:
        if not oauth.redirect_ok(good):
            failures.append(f"F-01: redirect_ok rejected valid URI: {good!r}")


async def check_f06_oauth_refresh_ttl_and_hpp_and_basic_failclosed(failures: list[str]):
    import oauth
    o = oauth.OAuth(TEST_CONFIG["RELAY_SECRET"], TEST_CONFIG["PUBLIC_HOST"],
                    lambda info: asyncio.sleep(0, result="allowed"), lambda: True)
    st, _, b = await _asgi_call(o.handle, "POST", "/register", body=json.dumps({
        "client_name": "SecTest",
        "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
        "token_endpoint_auth_method": "none",
    }).encode())
    assert st == 201
    cid = json.loads(b)["client_id"]
    _, ch = _pkce()

    # 1. Duplicate query parameters (HTTP Parameter Pollution) must be rejected (400)
    dup_q = (f"response_type=code&client_id={cid}&client_id=forged"
             f"&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback"
             f"&code_challenge={ch}&code_challenge_method=S256")
    st_hpp, _, _ = await _asgi_call(o.handle, "GET", "/authorize", query=dup_q)
    if st_hpp == 200:
        failures.append("F-06a: /authorize accepted duplicate client_id parameter (HTTP Parameter Pollution)")

    # 2. Malformed Basic Authorization header must fail-closed (401), not fall back to form client_id
    st_basic, _, _ = await _asgi_call(
        o.handle, "POST", "/token",
        body=urlencode({"grant_type": "refresh_token", "client_id": cid, "refresh_token": "pmr_x"}).encode(),
        headers=[("authorization", "Basic !!!not_base64!!!")],
    )
    if st_basic != 401:
        failures.append(f"F-06b: /token with malformed Basic auth header returned {st_basic} instead of 401 fail-closed")

    # 3. Refresh token must embed expiration and expire after REFRESH_TTL
    grant = "0123456789abcdef"
    o.set_grants([grant])
    o.generation[grant] = 0
    rt = o._refresh(grant, 0, cid)
    real_time = oauth.time.time
    try:
        oauth.time.time = lambda: real_time() + 86400 * 365  # 1 year later
        st_exp, _, _ = await _asgi_call(
            o.handle, "POST", "/token",
            body=urlencode({"grant_type": "refresh_token", "client_id": cid, "refresh_token": rt}).encode(),
        )
        if st_exp == 200:
            failures.append("F-06c: refresh token has no expiration (accepted 1 year later)")
    finally:
        oauth.time.time = real_time


async def check_f08_cors_and_headers_and_methods(failures: list[str]):
    import oauth
    o = oauth.OAuth(TEST_CONFIG["RELAY_SECRET"], TEST_CONFIG["PUBLIC_HOST"],
                    lambda info: asyncio.sleep(0, result="allowed"), lambda: True)
    # 1. Untrusted Origin or Origin: null must NOT be allowed on /register or /token
    for bad_origin in (TEST_CONFIG["UNTRUSTED_ORIGIN"], "null"):
        st, hdrs, _ = await _asgi_call(
            o.handle, "OPTIONS", "/token",
            headers=[("origin", bad_origin), ("access-control-request-method", "POST")],
        )
        acao = hdrs.get("access-control-allow-origin", "")
        if acao == "*" or acao == bad_origin:
            failures.append(f"F-08a: /token CORS allowed untrusted origin {bad_origin!r} -> ACAO={acao!r}")

    # 2. Disallowed HTTP method on /.well-known/oauth-authorization-server must return 405
    st_m, hdrs_m, _ = await _asgi_call(o.handle, "DELETE", "/.well-known/oauth-authorization-server")
    if st_m != 405:
        failures.append(f"F-08b: DELETE /.well-known/oauth-authorization-server returned {st_m} instead of 405")

    # 3. Security headers on OAuth responses
    _, hdrs_meta, _ = await _asgi_call(o.handle, "GET", "/.well-known/oauth-authorization-server")
    for required in ("x-content-type-options", "x-frame-options", "strict-transport-security", "cross-origin-resource-policy"):
        if required not in hdrs_meta:
            failures.append(f"F-08c: missing security header {required!r} on OAuth response")


async def check_f07_and_f13_relay_hardening(failures: list[str]):
    import tempfile
    from multi_auth import MultiUserAuth
    from multi_relay import MultiRelayServer

    with tempfile.TemporaryDirectory() as tmp:
        auth = MultiUserAuth(
            db_path=os.path.join(tmp, "sec.sqlite3"),
            relay_secret=TEST_CONFIG["RELAY_SECRET"],
            public_host=TEST_CONFIG["PUBLIC_HOST"],
        )
        srv = MultiRelayServer(auth=auth, public_host=TEST_CONFIG["PUBLIC_HOST"])
        try:
            # 1. Duplicate Authorization headers must be rejected (401/400)
            st_dup, _, _ = await _asgi_call(
                srv, "POST", "/mcp",
                headers=[
                    ("authorization", "Bearer invalid_first_token"),
                    ("authorization", f"Bearer {TEST_CONFIG['STATIC_TOKEN']}"),
                ],
                client_ip="198.51.100.20",
            )
            if st_dup not in (400, 401):
                failures.append(f"F-07a: /mcp accepted request with duplicate Authorization headers (status={st_dup})")

            # 2. /mcp 401 response must include security headers (nosniff, no-store, DENY)
            st_401, hdrs_401, _ = await _asgi_call(
                srv, "POST", "/mcp",
                headers=[("authorization", "Bearer wrong_token_once")],
                client_ip="198.51.100.21",
            )
            assert st_401 == 401
            for required in ("x-content-type-options", "cache-control", "x-frame-options"):
                if required not in hdrs_401:
                    failures.append(f"F-08d: /mcp 401 response missing header {required!r}")

            # 3. Repeated 401 brute-force from same IP must eventually be rate-limited (429)
            got_429 = False
            for _ in range(TEST_CONFIG["RATE_LIMIT_TRIES"]):
                st_bf, _, _ = await _asgi_call(
                    srv, "POST", "/mcp",
                    headers=[("authorization", "Bearer brute_force_synthetic")],
                    client_ip="198.51.100.99",
                )
                if st_bf == 429:
                    got_429 = True
                    break
            if not got_429:
                failures.append(f"F-07b: /mcp allowed {TEST_CONFIG['RATE_LIMIT_TRIES']} consecutive 401 auth failures with no 429 rate limit")

            # 4. Web portal GET / must enforce strict nonce-only CSP without unsafe-inline
            st_web, hdrs_web, _ = await _asgi_call(srv, "GET", "/", client_ip="198.51.100.30")
            csp = hdrs_web.get("content-security-policy", "")
            if st_web != 200 or "default-src 'none'" not in csp or "unsafe-inline" in csp:
                failures.append(f"F-08e: GET / web portal missing strict CSP (status={st_web}, csp={csp!r})")
        finally:
            auth.close()


async def check_run3_l6_async_client_approval(failures: list[str]):
    """Run3 L6: /internal/approve-client answers at once and reports the phone's answer by signed callback."""
    import base64, hashlib, json, tempfile
    from multi_auth import MultiUserAuth
    from multi_relay import MultiRelayServer

    secret = "S" * 40
    old = os.environ.get("INTERNAL_PROXY_SECRET")
    os.environ["INTERNAL_PROXY_SECRET"] = secret

    def signed(payload: dict, *, method: str = "POST", path: str = "/internal/approve-client",
               body: bytes = b"{}", bind: bool = True) -> list[tuple[str, str]]:
        p = dict(payload)
        if bind:
            p["_m"] = method.upper()
            p["_p"] = path
            p["_bh"] = hashlib.sha256(body).hexdigest()
        ts = str(int(time.time()))
        b64 = base64.urlsafe_b64encode(json.dumps(p).encode()).decode().rstrip("=")
        sig = hmac.new(secret.encode(), f"{ts}.{b64}".encode(), hashlib.sha256).hexdigest()
        return [("x-pr-proxy-ts", ts), ("x-pr-proxy-payload", b64), ("x-pr-proxy-sig", sig),
                ("content-type", "application/json")]

    try:
        with tempfile.TemporaryDirectory() as tmp:
            auth = MultiUserAuth(db_path=os.path.join(tmp, "l6.sqlite3"), relay_secret=TEST_CONFIG["RELAY_SECRET"],
                                 public_host=TEST_CONFIG["PUBLIC_HOST"])
            srv = MultiRelayServer(auth=auth, public_host=TEST_CONFIG["PUBLIC_HOST"])
            try:
                base = {"kind": "approve_client", "user_id": "usr_l6", "req_id": "rid-l6", "name": "X",
                        "redirect_host": "claude.ai", "code": "1234", "grant_id": "g"}
                st, _, _ = await _asgi_call(srv, "POST", "/internal/approve-client", body=b"{}",
                                            headers=signed({**base, "kind": "approval_result"}))
                if st != 403:
                    failures.append(f"L6a: wrong-kind signature accepted (status={st})")
                # BE-05: Unbound legacy v1 signature or tampered body MUST be rejected (403)
                st_ub, _, _ = await _asgi_call(srv, "POST", "/internal/approve-client", body=b"{}",
                                               headers=signed({**base, "callback_url": f"https://{TEST_CONFIG['PUBLIC_HOST']}/internal/oauth/approval-result"}, bind=False))
                if st_ub != 403:
                    failures.append(f"L6d: unbound v1 proxy signature accepted (status={st_ub})")
                st_tb, _, _ = await _asgi_call(srv, "POST", "/internal/approve-client", body=b'{"tampered":true}',
                                               headers=signed({**base, "callback_url": f"https://{TEST_CONFIG['PUBLIC_HOST']}/internal/oauth/approval-result"}, body=b"{}"))
                if st_tb != 403:
                    failures.append(f"L6e: tampered request body accepted under proxy HMAC (status={st_tb})")
                st, _, _ = await _asgi_call(srv, "POST", "/internal/approve-client", body=b"{}",
                                            headers=signed({**base, "callback_url": "http://evil.example/cb"}))
                if st != 400:
                    failures.append(f"L6b: non-https callback accepted (status={st})")
                st, _, _ = await _asgi_call(srv, "POST", "/internal/approve-client", body=b"{}",
                                            headers=signed({**base, "callback_url": "https://w.example/internal/oauth/approval-result"}))
                if st != 400:
                    failures.append(f"L6b2: untrusted-origin https callback accepted (status={st})")
                t0 = time.monotonic()
                st, _, _ = await _asgi_call(srv, "POST", "/internal/approve-client", body=b"{}",
                                            headers=signed({**base, "callback_url": f"https://{TEST_CONFIG['PUBLIC_HOST']}/internal/oauth/approval-result"}))
                if st != 409 or time.monotonic() - t0 > 2:
                    failures.append(f"L6c: offline phone must be refused at once with 409 (status={st})")
            finally:
                auth.close()
    finally:
        if old is None:
            os.environ.pop("INTERNAL_PROXY_SECRET", None)
        else:
            os.environ["INTERNAL_PROXY_SECRET"] = old


async def main():
    failures: list[str] = []
    await check_run3_l6_async_client_approval(failures)
    await check_f01_redirect_spoofing_and_schemes(failures)
    await check_f06_oauth_refresh_ttl_and_hpp_and_basic_failclosed(failures)
    await check_f08_cors_and_headers_and_methods(failures)
    await check_f07_and_f13_relay_hardening(failures)
    if failures:
        print(f"RED ({len(failures)} security assertion(s) failed):")
        for f in failures:
            print("  FAIL:", f)
        raise SystemExit(1)
    print("GREEN: all security run2 checks passed")


if __name__ == "__main__":
    asyncio.run(main())
