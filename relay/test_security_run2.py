"""Local isolated Red/Green security regression tests for Security Audit Run 2 (Task 1).

Follows Appendix 6 Section 7 of 通用安全開發指令.md:
- Pure in-memory / synthetic test fixtures (no external network, no real secrets, no exploit payloads).
- All tunable inputs centralized in TEST_CONFIG with environment variable overrides (TEST_*).
- Fails (RED) on unpatched baseline v0.13.1 (beed554) and passes (GREEN) after fixes.

Run:
  python relay/test_security_run2.py
  TEST_ALLOWED_ORIGIN="https://claude.ai" python relay/test_security_run2.py
"""
import asyncio, base64, hashlib, json, os, sys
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


async def check_f06_f08_on_the_relay(failures: list[str]):
    """F-06a/b and F-08a/b/c against the relay's own OAuth endpoints (the ones a deployment serves)."""
    import tempfile
    from multi_auth import MultiUserAuth
    from multi_relay import MultiRelayServer

    with tempfile.TemporaryDirectory() as tmp:
        auth = MultiUserAuth(db_path=os.path.join(tmp, "f06.sqlite3"), relay_secret=TEST_CONFIG["RELAY_SECRET"],
                             public_host=TEST_CONFIG["PUBLIC_HOST"])
        srv = MultiRelayServer(auth=auth, public_host=TEST_CONFIG["PUBLIC_HOST"])
        try:
            st, _, b = await _asgi_call(srv, "POST", "/register", body=json.dumps({
                "client_name": "SecTest",
                "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
                "token_endpoint_auth_method": "none",
            }).encode(), headers=[("content-type", "application/json")], client_ip="198.51.100.40")
            if st != 201:
                failures.append(f"F-06: /register on the relay returned {st}")
                return
            cid = json.loads(b)["client_id"]
            _, ch = _pkce()

            # 1. Duplicate query parameters (HTTP Parameter Pollution) must be rejected
            dup_q = (f"response_type=code&client_id={cid}&client_id=forged"
                     f"&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback"
                     f"&code_challenge={ch}&code_challenge_method=S256")
            st_hpp, _, _ = await _asgi_call(srv, "GET", "/authorize", query=dup_q, client_ip="198.51.100.41")
            if st_hpp != 400:
                failures.append(f"F-06a: /authorize with a duplicate client_id returned {st_hpp} instead of 400")

            # 2. Malformed Basic Authorization header must fail closed (401), not fall back to form client_id
            st_basic, _, _ = await _asgi_call(
                srv, "POST", "/token",
                body=urlencode({"grant_type": "refresh_token", "client_id": cid, "refresh_token": "pmr_x"}).encode(),
                headers=[("authorization", "Basic !!!not_base64!!!"),
                         ("content-type", "application/x-www-form-urlencoded")],
                client_ip="198.51.100.42",
            )
            if st_basic != 401:
                failures.append(f"F-06b: /token with malformed Basic auth header returned {st_basic} instead of 401")

            # 3. Untrusted Origin or Origin: null must not be allowed on /token
            for bad_origin in (TEST_CONFIG["UNTRUSTED_ORIGIN"], "null"):
                _, hdrs, _ = await _asgi_call(
                    srv, "OPTIONS", "/token",
                    headers=[("origin", bad_origin), ("access-control-request-method", "POST")],
                    client_ip="198.51.100.43",
                )
                acao = hdrs.get("access-control-allow-origin", "")
                if acao == "*" or acao == bad_origin:
                    failures.append(f"F-08a: /token CORS allowed untrusted origin {bad_origin!r} -> ACAO={acao!r}")

            # 4. Disallowed HTTP method on the metadata document must return 405
            st_m, _, _ = await _asgi_call(srv, "DELETE", "/.well-known/oauth-authorization-server",
                                          client_ip="198.51.100.44")
            if st_m != 405:
                failures.append(f"F-08b: DELETE /.well-known/oauth-authorization-server returned {st_m} instead of 405")

            # 5. Security headers on OAuth responses
            st_meta, hdrs_meta, _ = await _asgi_call(srv, "GET", "/.well-known/oauth-authorization-server",
                                                     client_ip="198.51.100.45")
            if st_meta != 200:
                failures.append(f"F-08c: metadata document returned {st_meta}")
            for required in ("x-content-type-options", "x-frame-options", "strict-transport-security",
                             "cross-origin-resource-policy"):
                if required not in hdrs_meta:
                    failures.append(f"F-08c: missing security header {required!r} on OAuth response")
        finally:
            auth.close()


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

            # 3b. The old shard interface is gone: /internal/* is not found, and proxy headers grant nothing
            # With the secret set the old interface would have answered 403 here, not 404.
            old_secret = os.environ.get("INTERNAL_PROXY_SECRET")
            os.environ["INTERNAL_PROXY_SECRET"] = "S" * 40
            try:
                st_int, _, _ = await _asgi_call(srv, "POST", "/internal/kick", body=b"{}", client_ip="198.51.100.31")
            finally:
                if old_secret is None:
                    os.environ.pop("INTERNAL_PROXY_SECRET", None)
                else:
                    os.environ["INTERNAL_PROXY_SECRET"] = old_secret
            if st_int != 404:
                failures.append(f"internal: POST /internal/kick returned {st_int} instead of 404")
            st_px, _, _ = await _asgi_call(
                srv, "POST", "/mcp", body=b"{}",
                headers=[("x-pr-proxy-ts", "1"), ("x-pr-proxy-payload", "e30"), ("x-pr-proxy-sig", "0" * 64)],
                client_ip="198.51.100.32",
            )
            if st_px != 401:
                failures.append(f"internal: /mcp with forged proxy headers returned {st_px} instead of 401")

            # 4. Web portal GET / must enforce strict nonce-only CSP without unsafe-inline
            st_web, hdrs_web, _ = await _asgi_call(srv, "GET", "/", client_ip="198.51.100.30")
            csp = hdrs_web.get("content-security-policy", "")
            if st_web != 200 or "default-src 'none'" not in csp or "unsafe-inline" in csp:
                failures.append(f"F-08e: GET / web portal missing strict CSP (status={st_web}, csp={csp!r})")
        finally:
            auth.close()


async def main():
    failures: list[str] = []
    await check_f01_redirect_spoofing_and_schemes(failures)
    await check_f06_f08_on_the_relay(failures)
    await check_f07_and_f13_relay_hardening(failures)
    if failures:
        print(f"RED ({len(failures)} security assertion(s) failed):")
        for f in failures:
            print("  FAIL:", f)
        raise SystemExit(1)
    print("GREEN: all security run2 checks passed")


if __name__ == "__main__":
    asyncio.run(main())
