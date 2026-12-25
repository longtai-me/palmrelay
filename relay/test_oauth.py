"""Checks of the built-in OAuth login with no network and no phone. Run: python relay/test_oauth.py"""
import asyncio, base64, hashlib, json, os, sys, time
from urllib.parse import parse_qs, urlencode, urlsplit

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import oauth as oauth_mod
from oauth import OAuth, redirect_ok

answer = "allowed"
asked = []


async def approve(info):
    asked.append(info)
    await asyncio.sleep(0.05)
    return answer


online = True
o = OAuth("k" * 40, "phone.example.com", approve, lambda: online)


async def req(method, path, query="", body=b"", headers=()):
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

    scope = {"type": "http", "method": method, "path": path, "query_string": query.encode(),
             "headers": [(k.encode(), v.encode()) for k, v in headers]}
    handled = await o.handle(scope, receive, send)
    if not handled:
        return None, {}, b""
    hdrs = {k.decode(): v.decode() for k, v in sent[0]["headers"]}
    return sent[0]["status"], hdrs, sent[1]["body"]


def pkce():
    verifier = base64.urlsafe_b64encode(os.urandom(40)).rstrip(b"=").decode()
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


async def register(redirect="https://claude.ai/api/mcp/auth_callback", name="Test AI", auth="none"):
    st, _, b = await req("POST", "/register", body=json.dumps(
        {"client_name": name, "redirect_uris": [redirect], "token_endpoint_auth_method": auth}).encode())
    assert st == 201, (st, b)
    return json.loads(b)


async def authorize(client_id, redirect, challenge, state="xyz"):
    qs = urlencode({
        "response_type": "code", "client_id": client_id, "redirect_uri": redirect,
        "code_challenge": challenge, "code_challenge_method": "S256", "state": state})
    st, h, b = await req("GET", "/authorize", qs)
    page = b.decode()
    if st != 200 or 'name="csrf"' not in page:
        return st, h, page
    csrf = page.split('name="csrf" value="', 1)[1].split('"', 1)[0]
    st2, h2, b2 = await req(
        "POST", "/authorize", qs,
        body=urlencode({"csrf": csrf}).encode(),
        headers=[("cookie", f"pr_oauth_csrf={csrf}"), ("origin", "https://phone.example.com")],
    )
    return st2, h2, b2.decode()


async def wait_redirect(page):
    rid = page.split("/oauth/status?req=")[1].split('"')[0]
    for _ in range(100):
        st, _, b = await req("GET", "/oauth/status", f"req={rid}")
        j = json.loads(b)
        if j["status"] != "pending":
            return j
        await asyncio.sleep(0.02)
    raise AssertionError("login request never finished")


async def token(**form):
    st, _, b = await req("POST", "/token", body=urlencode(form).encode())
    return st, json.loads(b)


async def full_login(name="Test AI"):
    o.prompts.clear()   # the cap on prompts has its own check below
    c = await register(name=name)
    verifier, challenge = pkce()
    st, h, page = await authorize(c["client_id"], "https://claude.ai/api/mcp/auth_callback", challenge)
    assert st == 200, (st, page)
    j = await wait_redirect(page)
    q = parse_qs(urlsplit(j["redirect"]).query)
    return c, verifier, q, j


async def main():
    global answer, online
    # redirect rules
    assert redirect_ok("https://claude.ai/api/mcp/auth_callback")
    assert redirect_ok("http://localhost:3334/callback") and redirect_ok("http://127.0.0.1/cb")
    assert redirect_ok("cursor://anysphere.cursor-retrieval/oauth/callback")
    for bad in ("http://evil.example/cb", "javascript:alert(1)", "data:text/html,x", "https://a.example/#frag",
                "file:///etc/passwd", "", "https://a.example/\ncb", r"https://evil.example\@claude.ai/cb",
                "https://claude.ai@evil.example/cb", "smb://192.0.2.1/share", "tel:+886900000000",
                "mailto:a@example.com", "chrome-extension://abcd/cb",
                # BE-06: https and custom schemes are allowlisted, no longer "anything goes"
                "https://client.example/cb", "https://claude.ai.evil.example/cb", "myapp://oauth/callback"):
        assert not redirect_ok(bad), bad
    print("ok  redirect rules")

    # metadata
    st, h, b = await req("GET", "/.well-known/oauth-authorization-server")
    m = json.loads(b)
    assert st == 200 and m["issuer"] == "https://phone.example.com" and m["code_challenge_methods_supported"] == ["S256"]
    st, _, b = await req("GET", "/.well-known/oauth-protected-resource/mcp")
    assert json.loads(b)["resource"] == "https://phone.example.com/mcp"
    assert (await req("GET", "/mcp"))[0] is None, "the OAuth handler must leave /mcp alone"
    print("ok  metadata")

    # registration is refused for bad redirects
    st, _, b = await req("POST", "/register", body=json.dumps({"redirect_uris": ["http://evil.example/cb"]}).encode())
    assert st == 400, st
    st, _, b = await req("POST", "/register", body=b"not json")
    assert st == 400, st
    print("ok  bad registrations refused")

    # full login, approved on the phone
    c, verifier, q, j = await full_login()
    assert j["status"] == "allowed" and q["state"] == ["xyz"] and q["iss"] == ["https://phone.example.com"], j
    assert asked[-1]["name"] == "Test AI" and asked[-1]["redirect_host"] == "claude.ai" and len(asked[-1]["code"]) == 4
    code = q["code"][0]
    st, t = await token(grant_type="authorization_code", code=code, client_id=c["client_id"],
                        redirect_uri="https://claude.ai/api/mcp/auth_callback", code_verifier="wrong" * 10)
    assert st == 400, "a wrong PKCE verifier must fail"
    st, t = await token(grant_type="authorization_code", code=code, client_id=c["client_id"],
                        redirect_uri="https://claude.ai/api/mcp/auth_callback", code_verifier=verifier)
    assert st == 400, "a code is used up even by a failed try"
    c, verifier, q, j = await full_login()
    code = q["code"][0]
    st, t = await token(grant_type="authorization_code", code=code, client_id=c["client_id"],
                        redirect_uri="https://claude.ai/api/mcp/auth_callback", code_verifier=verifier)
    assert st == 200 and t["token_type"] == "Bearer" and t["expires_in"] == 3600, (st, t)
    assert o.access_ok(t["access_token"])
    st, t2 = await token(grant_type="authorization_code", code=code, client_id=c["client_id"],
                         redirect_uri="https://claude.ai/api/mcp/auth_callback", code_verifier=verifier)
    assert st == 400, "a code works once"
    print("ok  login approved on the phone -> tokens; PKCE checked; code works once")

    # tampered and foreign tokens
    assert not o.access_ok(t["access_token"][:-2] + "xx") and not o.access_ok("pma_x.y.z") and not o.access_ok("")
    other = OAuth("z" * 40, "phone.example.com", approve, lambda: True)
    other.grants = set(o.grants)
    assert not other.access_ok(t["access_token"]), "a token signed with another PHONE_TOKEN must fail"
    assert other.client(c["client_id"]) is None
    print("ok  tampered tokens and tokens from another relay refused")

    # refresh with rotation
    st, r1 = await token(grant_type="refresh_token", refresh_token=t["refresh_token"], client_id=c["client_id"])
    assert st == 200 and r1["refresh_token"] != t["refresh_token"] and o.access_ok(r1["access_token"]), (st, r1)
    st, again = await token(grant_type="refresh_token", refresh_token=t["refresh_token"], client_id=c["client_id"])
    assert st == 200 and again["refresh_token"] == r1["refresh_token"], "a retry within a minute gets the same new token"
    st, r2 = await token(grant_type="refresh_token", refresh_token=r1["refresh_token"], client_id=c["client_id"])
    assert st == 200
    st, old = await token(grant_type="refresh_token", refresh_token=t["refresh_token"], client_id=c["client_id"])
    assert st == 400, "an old refresh token must fail"
    c2 = await register(name="Other")
    st, x = await token(grant_type="refresh_token", refresh_token=r2["refresh_token"], client_id=c2["client_id"])
    assert st == 400, "a refresh token belongs to one client"
    print("ok  refresh tokens rotate, old ones and other clients refused")

    # revoked on the phone
    grant = t["access_token"][4:].split(".")[0]
    o.set_grants([g for g in o.grants if g != grant])
    assert not o.access_ok(r1["access_token"])
    st, x = await token(grant_type="refresh_token", refresh_token=r2["refresh_token"], client_id=c["client_id"])
    assert st == 400
    print("ok  revoking on the phone cuts the access and refresh tokens off")

    # expired code and expired access token
    c, verifier, q, j = await full_login()
    c3, verifier3, q3, _ = await full_login()
    st, t3 = await token(grant_type="authorization_code", code=q3["code"][0], client_id=c3["client_id"],
                         redirect_uri="https://claude.ai/api/mcp/auth_callback", code_verifier=verifier3)
    assert st == 200 and o.access_ok(t3["access_token"])
    real = time.time
    oauth_mod.time.time = lambda: real() + 121
    try:
        st, t = await token(grant_type="authorization_code", code=q["code"][0], client_id=c["client_id"],
                            redirect_uri="https://claude.ai/api/mcp/auth_callback", code_verifier=verifier)
        assert st == 400, "a code older than two minutes must fail"
        assert o.access_ok(t3["access_token"])
        oauth_mod.time.time = lambda: real() + 3601
        assert not o.access_ok(t3["access_token"]), "an access token lasts one hour"
    finally:
        oauth_mod.time.time = real
    print("ok  expired codes and expired access tokens refused")

    # denied, closed and offline
    for answer, why in (("denied", "denied"), ("closed", "accept"), ("timeout", "answer")):
        c, verifier, q, j = await full_login()
        assert j["status"] == answer and q["error"] == ["access_denied"] and why in q["error_description"][0], (answer, q)
        assert "code" not in q
    answer = "allowed"
    online = False
    c = await register()
    st, _, page = await authorize(c["client_id"], "https://claude.ai/api/mcp/auth_callback", pkce()[1])
    assert st == 503, st
    online = True
    print("ok  denied, closed, no answer and offline give no code")

    # wrong client or redirect never reaches the phone
    n = len(asked)
    st, _, page = await authorize(c["client_id"], "https://evil.example/cb", pkce()[1])
    assert st == 400
    st, _, page = await authorize(c["client_id"][:-3] + "abc", "https://claude.ai/api/mcp/auth_callback", pkce()[1])
    assert st == 400
    st, h, page = await authorize(c["client_id"], "https://claude.ai/api/mcp/auth_callback", "short")
    assert st == 302 and "error=invalid_request" in h["location"]
    assert len(asked) == n
    print("ok  forged client, other redirect and missing PKCE never reach the phone")

    # one prompt at a time, and a cap per ten minutes
    o.prompts.clear()
    c = await register()
    st1, _, page1 = await authorize(c["client_id"], "https://claude.ai/api/mcp/auth_callback", pkce()[1])
    st2, _, _ = await authorize(c["client_id"], "https://claude.ai/api/mcp/auth_callback", pkce()[1])
    assert st1 == 200 and st2 == 429, (st1, st2)
    await wait_redirect(page1)
    for _ in range(oauth_mod.PROMPT_MAX - 1):
        st, _, page = await authorize(c["client_id"], "https://claude.ai/api/mcp/auth_callback", pkce()[1])
        assert st == 200, st
        await wait_redirect(page)
    st, _, _ = await authorize(c["client_id"], "https://claude.ai/api/mcp/auth_callback", pkce()[1])
    assert st == 429, st
    print("ok  one phone prompt at a time, at most %d per ten minutes" % oauth_mod.PROMPT_MAX)

    # the page escapes the client's name
    o.prompts.clear()
    c = await register(name='<script>alert(1)</script>')
    st, h, page = await authorize(c["client_id"], "https://claude.ai/api/mcp/auth_callback", pkce()[1])
    assert "<script>alert" not in page and "frame-ancestors 'none'" in h["content-security-policy"]
    await wait_redirect(page)
    print("ok  page escapes the client name")

    # confidential client
    o.prompts.clear()
    c = await register(auth="client_secret_post")
    verifier, challenge = pkce()
    st, _, page = await authorize(c["client_id"], "https://claude.ai/api/mcp/auth_callback", challenge)
    q = parse_qs(urlsplit((await wait_redirect(page))["redirect"]).query)
    st, t = await token(grant_type="authorization_code", code=q["code"][0], client_id=c["client_id"],
                        redirect_uri="https://claude.ai/api/mcp/auth_callback", code_verifier=verifier)
    assert st == 401, "a client with a secret must send it"
    print("ok  client secret enforced")

    # H-3: identical DCR registrations must produce unique client_id & client_secret
    ca = await register(name="SameClient", redirect="https://claude.ai/api/mcp/auth_callback", auth="client_secret_post")
    cb = await register(name="SameClient", redirect="https://claude.ai/api/mcp/auth_callback", auth="client_secret_post")
    assert ca["client_id"] != cb["client_id"], "DCR client_id must be unique (non-deterministic)"
    assert ca["client_secret"] != cb["client_secret"], "DCR client_secret must be unique"
    print("ok  H-3 unique non-deterministic DCR client_id & client_secret")

    # M-11: /oauth/status consumes terminal redirect once (second poll returns 404 gone)
    o.prompts.clear()
    _, challenge_s = pkce()
    st, _, page_s = await authorize(ca["client_id"], "https://claude.ai/api/mcp/auth_callback", challenge_s)
    assert st == 200
    rid_s = page_s.split("/oauth/status?req=")[1].split('"')[0]
    for _ in range(100):
        st1, _, b1 = await req("GET", "/oauth/status", f"req={rid_s}")
        j1 = json.loads(b1)
        if j1["status"] != "pending":
            break
        await asyncio.sleep(0.02)
    assert st1 == 200 and j1["status"] == "allowed" and j1.get("redirect")
    st2, _, b2 = await req("GET", "/oauth/status", f"req={rid_s}")
    assert st2 == 404 and json.loads(b2)["status"] == "gone", (st2, b2)

    # M-11: _rate_ok ignores invalid X-Real-IP header on localhost
    o._ip_hits.clear()
    fake_scope = {
        "client": ("127.0.0.1", 12345),
        "headers": [(b"x-real-ip", b"not-a-valid-ip; spoofed")],
    }
    assert o._rate_ok(fake_scope, "test_bkt", limit=2, window=60.0)
    assert o._rate_ok(fake_scope, "test_bkt", limit=2, window=60.0)
    assert not o._rate_ok(fake_scope, "test_bkt", limit=2, window=60.0)
    assert "test_bkt:127.0.0.1" in o._ip_hits
    assert "test_bkt:not-a-valid-ip; spoofed" not in o._ip_hits
    print("ok  M-11 /oauth/status terminal consumption & X-Real-IP validation")

    # Gemini / Google Account Linking redirect_uri allowlist (/r/ & /a/ path scoped, 6+ URIs) & long state
    gemini_uris = [
        "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-abc123",
        "https://oauth-redirect.googleusercontent.com/a/user_bound_custom-mcp-abc123",
        "https://oauth-redirect-sandbox.googleusercontent.com/r/user_bound_custom-mcp-abc123",
        "https://oauth-redirect-sandbox.googleusercontent.com/a/user_bound_custom-mcp-abc123",
        "https://oauth-redirect-test.googleusercontent.com/r/user_bound_custom-mcp-abc123",
        "https://oauth-redirect-test.googleusercontent.com/a/user_bound_custom-mcp-abc123",
    ]
    for u in gemini_uris:
        assert redirect_ok(u), u
    assert redirect_ok("https://vertexaisearch.cloud.google.com/oauth/callback")
    assert oauth_mod.redirect_label(gemini_uris[0]) == "oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-abc123"
    assert not redirect_ok("https://oauth-redirect.googleusercontent.com/")
    assert not redirect_ok("https://oauth-redirect.googleusercontent.com/r/")
    assert not redirect_ok("https://oauth-redirect.googleusercontent.com/a/")
    assert not redirect_ok("https://oauth-redirect.googleusercontent.com/r/.")
    assert not redirect_ok("https://oauth-redirect.googleusercontent.com/r/abc?x=1")
    assert not redirect_ok("https://oauth-redirect.googleusercontent.com:8443/r/abc")
    assert not redirect_ok("https://oauth-redirect.googleusercontent.com/other/path")
    assert not redirect_ok("https://oauth-redirect.googleusercontent.com/r/../evil")
    assert not redirect_ok("https://evil.googleusercontent.com/r/user_bound_custom-mcp-abc123")
    assert not redirect_ok("http://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-abc123")
    assert not redirect_ok("vscode://evil.ext/callback")
    assert not redirect_ok("cursor://evil.ext/callback")
    st_g, _, b_g = await req("POST", "/register", body=json.dumps(
        {"client_name": "Gemini", "redirect_uris": gemini_uris, "token_endpoint_auth_method": "none"}).encode())
    assert st_g == 201, (st_g, b_g)
    cid_g = json.loads(b_g)["client_id"]
    assert o.client(cid_g) is not None and len(o.client(cid_g)["redirects"]) == 6
    # GET /authorize must be read-only (does not consume prompts or call phone approve)
    before_asked = len(asked)
    _, ch_ro = pkce()
    st_ro, _, b_ro = await req("GET", "/authorize", urlencode({
        "response_type": "code", "client_id": cid_g, "redirect_uri": gemini_uris[0],
        "code_challenge": ch_ro, "code_challenge_method": "S256", "state": "ro"}))
    assert st_ro == 200 and 'name="csrf"' in b_ro.decode() and len(asked) == before_asked
    # Cross-site POST without CSRF rejected (403)
    st_csrf, _, _ = await req("POST", "/authorize", urlencode({
        "response_type": "code", "client_id": cid_g, "redirect_uri": gemini_uris[0],
        "code_challenge": ch_ro, "code_challenge_method": "S256", "state": "ro"}),
        body=b"csrf=bad", headers=[("origin", "https://evil.example")])
    assert st_csrf == 403
    print("ok  Gemini 6-URI DCR, /r/+/a/ strict checks, redirect_label & GET/POST CSRF")

    print("ALL PASSED")


asyncio.run(main())
