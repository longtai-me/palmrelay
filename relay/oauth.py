"""OAuth 2.1 login built into the relay, so AI clients that only speak OAuth (Claude, Gemini, …)
can connect without any outside login service.

How it works
  1. The client registers itself (POST /register, RFC 7591) and sends the user's browser to /authorize.
  2. The relay asks the phone. The phone shows the client's name, where the login returns to and a
     4-digit code that is also on the browser page. Nothing is granted unless the owner taps Allow.
  3. The browser goes back to the client with a one-time code, which the client swaps at /token
     (PKCE S256 required) for an access token (1 hour) and a refresh token.

Nothing is kept on the server. Client ids and tokens are signed with a key derived from PHONE_TOKEN,
and the list of approved logins ("grants") lives in the phone app, which sends it on every connect.
Revoking a login in the app, or changing PHONE_TOKEN, cuts that client off at once.

Only the Python standard library is used here.
"""
import asyncio, base64, collections, hashlib, hmac, html, ipaddress, json, logging, os, re, secrets, time
from urllib.parse import parse_qs, parse_qsl, unquote, urlencode, urlsplit, urlunsplit

log = logging.getLogger("uvicorn.error")

ACCESS_TTL = 3600          # seconds an access token lasts
REFRESH_TTL = 86400 * 30   # seconds a refresh token lasts (30 days)
CODE_TTL = 120             # seconds an authorization code lasts
REQUEST_TTL = 300          # seconds a finished login request stays readable by its browser page
PROMPT_WINDOW = 600        # at most PROMPT_MAX phone prompts per PROMPT_WINDOW seconds
PROMPT_MAX = 6
SCOPE = "phone"
LOOPBACK = {"localhost", "127.0.0.1", "::1"}
# Where an authorization code may be sent (BE-06): a strict allowlist, the same one the hosted PalmRelay service
# uses, instead of "any https site or any custom scheme". A code only ever goes to a known AI client, to a program on
# this computer, or to a host the operator added on purpose in OAUTH_EXTRA_REDIRECT_HOSTS.
ALLOWED_REDIRECT_HOSTS = frozenset({
    "claude.ai", "claude.com", "chatgpt.com", "chat.openai.com", "gemini.google.com", "grok.com",
    "cursor.sh", "vscode.dev", "insiders.vscode.dev", "glama.ai", "vertexaisearch.cloud.google.com",
})
GOOGLE_OAUTH_REDIRECT_HOSTS = frozenset({
    "oauth-redirect.googleusercontent.com",
    "oauth-redirect-sandbox.googleusercontent.com",
    "oauth-redirect-test.googleusercontent.com",
})
_GOOGLE_OAUTH_REDIRECT_PATH_RE = re.compile(
    r"^/(?:r|a)/[A-Za-z0-9_\-][A-Za-z0-9._\-]{0,127}(?:/[A-Za-z0-9_\-][A-Za-z0-9._\-]{0,127})?$"
)
ALLOWED_REDIRECT_HOST_SUFFIXES = (".claude.ai", ".openai.com")
ALLOWED_NATIVE_REDIRECTS = frozenset({
    "cursor://anysphere.cursor-mcp/oauth/callback",
    "cursor://anysphere.cursor-retrieval/oauth/callback",
})
EXTRA_REDIRECT_HOSTS_ENV = "OAUTH_EXTRA_REDIRECT_HOSTS"    # comma-separated https hostnames, exact match
EXTRA_NATIVE_REDIRECTS_ENV = "OAUTH_EXTRA_NATIVE_REDIRECTS"  # comma-separated exact native callback URIs
_HOSTNAME_RE = re.compile(r"(?=.{1,253}\Z)[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)*")
_NATIVE_AUTHORITY_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._\-]{0,127}")
DEFAULT_ORIGINS = ("https://claude.ai", "https://chatgpt.com", "https://gemini.google.com", "https://grok.com")
SEC_HEADERS = (
    (b"cache-control", b"no-store, private"),
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"strict-transport-security", b"max-age=63072000; includeSubDomains"),
    (b"cross-origin-resource-policy", b"same-origin"),
    (b"referrer-policy", b"no-referrer"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=(), payment=()"),
)


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _extra_redirect_hosts() -> frozenset[str]:
    """Hostnames the operator allows on top of the built-in list (read on every call, so no restart quirks)."""
    raw = os.environ.get(EXTRA_REDIRECT_HOSTS_ENV, "")
    return frozenset(h for h in (p.strip().lower() for p in raw.split(",")) if _HOSTNAME_RE.fullmatch(h))


def _extra_native_redirects() -> frozenset[str]:
    raw = os.environ.get(EXTRA_NATIVE_REDIRECTS_ENV, "")
    return frozenset(p.strip() for p in raw.split(",") if p.strip())


def redirect_ok(uri: str) -> bool:
    """An allowlisted AI client over https, http only to this computer (CLI clients), or an exact allowlisted
    desktop callback URI. Everything else is refused, so a client that registers itself cannot have a
    login's authorization code delivered to a site or app of its choosing."""
    if (not isinstance(uri, str) or not uri or len(uri) > 512 or "\\" in uri
            or any(c.isspace() or ord(c) < 32 or ord(c) > 126 for c in uri)):
        return False
    if uri in ALLOWED_NATIVE_REDIRECTS or uri in _extra_native_redirects():
        return True
    try:
        u = urlsplit(uri)
        _ = u.port  # a malformed port raises ValueError
    except ValueError:
        return False
    if u.fragment or "@" in u.netloc or u.username is not None or u.password is not None:
        return False
    host = (u.hostname or "").lower()
    if u.scheme == "https":
        if host in GOOGLE_OAUTH_REDIRECT_HOSTS:
            segs = [s for s in u.path.split("/") if s]
            return (
                u.port is None
                and not u.query
                and bool(_GOOGLE_OAUTH_REDIRECT_PATH_RE.fullmatch(u.path))
                and not any(s in (".", "..") for s in segs)
                and ".." not in u.path
                and "%2e" not in uri.lower()
            )
        return bool(_HOSTNAME_RE.fullmatch(host)) and (
            host in ALLOWED_REDIRECT_HOSTS
            or host.endswith(ALLOWED_REDIRECT_HOST_SUFFIXES)
            or host in _extra_redirect_hosts()
        )
    if u.scheme == "http":
        return host in LOOPBACK
    return False


def _single_params(raw_qs: str) -> dict[str, str] | None:
    """Parses query/form string, returning None if any parameter is repeated (RFC 6749 §3.1/3.2)."""
    if not raw_qs:
        return {}
    parsed = parse_qs(raw_qs, keep_blank_values=True)
    if any(len(v) != 1 for v in parsed.values()):
        return None
    return {k: v[0] for k, v in parsed.items()}


def _same_redirect(registered: str, given: str) -> bool:
    if registered == given:
        return True
    try:
        a, b = urlsplit(registered), urlsplit(given)
    except ValueError:
        return False
    # RFC 8252: a client on this computer may use any port.
    return (a.scheme == b.scheme == "http" and a.hostname in LOOPBACK and a.hostname == b.hostname
            and a.path == b.path and a.query == b.query)


def redirect_label(uri: str) -> str:
    """What the phone shows as the place the login returns to."""
    u = urlsplit(uri)
    if u.scheme == "https":
        host = (u.hostname or "").lower()
        if host in GOOGLE_OAUTH_REDIRECT_HOSTS:
            return f"{u.netloc or host}{u.path}"[:96]
        return u.hostname or uri
    if u.scheme == "http":
        return "這台電腦上的程式 (localhost)"
    return f"{u.scheme}:// app"


class OAuth:
    """ASGI handlers for the OAuth endpoints. `approve(info)` asks the phone and returns
    "allowed", "denied", "closed", "timeout" or "offline"; `phone_online()` says if a phone is connected."""

    def __init__(self, secret: str, public_host: str, approve, phone_online, allowed_origins=()):
        self.key = hmac.new(secret.encode(), f"palmrelay oauth v1:{public_host.lower()}".encode(), hashlib.sha256).digest()
        self.base = f"https://{public_host}"
        self.approve = approve
        self.phone_online = phone_online
        self.allowed_origins: set[str] = set(allowed_origins) if allowed_origins else {
            *DEFAULT_ORIGINS, f"https://{public_host}"
        }
        self.grants: set[str] = set()          # approved logins, as sent by the phone
        self.requests: dict[str, dict] = {}    # login requests waiting on the phone or just finished
        self.codes: dict[str, dict] = {}       # authorization codes, used once
        self.generation: dict[str, int] = {}   # newest refresh-token number per grant
        self.grace: dict[str, float] = {}      # until when the previous refresh token is still taken
        self.prompts: collections.deque = collections.deque()
        self._ip_hits: dict[str, collections.deque] = {}
        self._tasks: set = set()

    # ---------- signing ----------

    def _sig(self, *parts: str) -> str:
        return _b64(hmac.new(self.key, "\x1f".join(parts).encode(), hashlib.sha256).digest())

    def _check(self, sig: str, *parts: str) -> bool:
        return hmac.compare_digest(sig.encode(), self._sig(*parts).encode())

    def make_client_id(self, name: str, redirects: list[str], auth: str) -> str:
        payload = _b64(json.dumps({"n": name, "r": redirects, "a": auth, "jti": secrets.token_urlsafe(12)},
                                  separators=(",", ":"), ensure_ascii=False).encode())
        return f"pmc_{payload}.{self._sig('client', payload)[:22]}"

    def client(self, client_id: str) -> dict | None:
        if not client_id.startswith("pmc_") or len(client_id) > 4096 or "." not in client_id:
            return None
        payload, sig = client_id[4:].rsplit(".", 1)
        if not hmac.compare_digest(sig.encode(), self._sig("client", payload)[:22].encode()):
            return None
        try:
            c = json.loads(_unb64(payload))
            return {"name": c["n"], "redirects": c["r"], "auth": c["a"]}
        except Exception:
            return None

    def client_secret(self, client_id: str) -> str:
        return self._sig("secret", client_id)

    def _access(self, grant: str) -> str:
        exp = str(int(time.time()) + ACCESS_TTL)
        return f"pma_{grant}.{exp}.{self._sig('access', grant, exp)}"

    def _refresh(self, grant: str, gen: int, client_id: str) -> str:
        exp = str(int(time.time()) + REFRESH_TTL)
        return f"pmr_{grant}.{gen}.{exp}.{self._sig('refresh', grant, str(gen), exp, client_id)}"

    def access_ok(self, token: str) -> bool:
        """True for an unexpired access token whose login is still approved on the phone."""
        if not token.startswith("pma_"):
            return False
        try:
            grant, exp, sig = token[4:].split(".")
            return (self._check(sig, "access", grant, exp) and int(exp) > time.time()
                    and grant in self.grants)
        except ValueError:
            return False

    def set_grants(self, ids) -> None:
        """Called with the phone's list of approved logins each time it connects or the list changes."""
        self.grants = {g for g in ids if isinstance(g, str) and re.fullmatch(r"[0-9a-f]{16}", g)}
        for g in [g for g in self.generation if g not in self.grants]:
            self.generation.pop(g, None); self.grace.pop(g, None)

    def phone_disconnected(self) -> None:
        """Clears active grants while offline without forgetting refresh-token generation counters."""
        self.grants.clear()

    # ---------- HTTP plumbing ----------

    def _cors_headers(self, scope) -> list[tuple[bytes, bytes]]:
        origin = ""
        for k, v in (scope.get("headers") or []):
            if k.lower() == b"origin":
                origin = v.decode("latin-1").strip()
                break
        if origin and origin.lower() != "null" and origin in self.allowed_origins:
            return [
                (b"access-control-allow-origin", origin.encode("latin-1")),
                (b"vary", b"Origin"),
                (b"access-control-allow-methods", b"GET, POST, OPTIONS"),
                (b"access-control-allow-headers", b"authorization, content-type, mcp-protocol-version"),
                (b"access-control-max-age", b"600"),
            ]
        return [(b"vary", b"Origin")]

    def _rate_ok(self, scope, bucket: str, limit: int = 30, window: float = 60.0) -> bool:
        client = scope.get("client")
        ip = client[0] if isinstance(client, (tuple, list)) and client else "local"
        if ip.startswith("::ffff:"):
            ip = ip[7:]
        if ip in ("127.0.0.1", "::1"):
            for k, v in (scope.get("headers") or []):
                if k.lower() == b"x-real-ip":
                    cand = v.decode("latin-1").strip()
                    if cand.startswith("::ffff:"):
                        cand = cand[7:]
                    if cand:
                        try:
                            ipaddress.ip_address(cand)
                            ip = cand
                        except ValueError:
                            pass
                    break
        key = f"{bucket}:{ip}"
        now = time.monotonic()
        dq = self._ip_hits.get(key)
        if dq is None:
            if len(self._ip_hits) >= 4096:
                for k in [k for k, v in list(self._ip_hits.items()) if not v or now - v[-1] > 600.0]:
                    self._ip_hits.pop(k, None)
                while len(self._ip_hits) >= 4096:
                    self._ip_hits.pop(next(iter(self._ip_hits)), None)
            dq = collections.deque()
            self._ip_hits[key] = dq
        while dq and now - dq[0] > window:
            dq.popleft()
        if len(dq) >= limit:
            return False
        dq.append(now)
        return True

    @staticmethod
    async def _send(send, status: int, body: bytes, ctype: bytes, extra=()):
        extra_keys = {k.lower() for k, _ in extra}
        base_hdrs = [(k, v) for k, v in SEC_HEADERS if k not in extra_keys]
        await send({"type": "http.response.start", "status": status, "headers": [
            (b"content-type", ctype), (b"content-length", str(len(body)).encode()),
            *base_hdrs, *extra]})
        await send({"type": "http.response.body", "body": body})

    async def _json(self, send, status: int, obj, cors=True, extra=(), scope=None):
        cors_hdrs = self._cors_headers(scope) if (cors and scope is not None) else ([(b"vary", b"Origin")] if cors else [])
        await self._send(send, status, json.dumps(obj).encode(), b"application/json",
                         [*cors_hdrs, *extra])

    async def _page(self, send, status: int, title: str, body_html: str, script: str = "",
                    extra=(), allow_form: bool = False):
        nonce = secrets.token_urlsafe(12)
        doc = (f'<!doctype html><html lang="zh-Hant"><meta charset="utf-8">'
               f'<meta name="viewport" content="width=device-width,initial-scale=1"><title>PalmRelay</title>'
               f'<style nonce="{nonce}">body{{font-family:system-ui,sans-serif;max-width:28rem;margin:12vh auto;'
               f'padding:0 1.2rem;line-height:1.6}}.code{{font-size:2.6rem;letter-spacing:.3em;font-weight:700}}'
               f'.muted{{color:#666}}button{{padding:.7rem 1.4rem;font-size:1rem;border-radius:10px;border:0;'
               f'background:#111;color:#fff;cursor:pointer}}@media(prefers-color-scheme:dark){{body{{background:#111;color:#eee}}'
               f'.muted{{color:#aaa}}button{{background:#fff;color:#111}}}}</style><h1>{html.escape(title)}</h1>{body_html}'
               + (f'<script nonce="{nonce}">{script}</script>' if script else "") + "</html>")
        form_act = "'self'" if allow_form else "'none'"
        csp = (f"default-src 'none'; style-src 'nonce-{nonce}'; script-src 'nonce-{nonce}'; "
               f"connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action {form_act}")
        await self._send(send, status, doc.encode(), b"text/html; charset=utf-8", [
            (b"content-security-policy", csp.encode()), *extra])

    @staticmethod
    async def _body(receive, limit: int = 16384, timeout: float = 15.0) -> bytes | None:
        buf = b""
        deadline = time.monotonic() + timeout
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                return None
            try:
                m = await asyncio.wait_for(receive(), rem)
            except asyncio.TimeoutError:
                return None
            if m["type"] != "http.request":
                return None
            buf += m.get("body", b"")
            if len(buf) > limit:
                return None
            if not m.get("more_body"):
                return buf

    # ---------- routing ----------

    def metadata(self) -> dict:
        return {
            "issuer": self.base,
            "authorization_endpoint": f"{self.base}/authorize",
            "token_endpoint": f"{self.base}/token",
            "registration_endpoint": f"{self.base}/register",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
            "scopes_supported": [SCOPE],
            "authorization_response_iss_parameter_supported": True,
        }

    def resource_metadata(self) -> dict:
        return {"resource": f"{self.base}/mcp", "authorization_servers": [self.base],
                "bearer_methods_supported": ["header"], "scopes_supported": [SCOPE],
                "resource_name": "PalmRelay"}

    async def handle(self, scope, receive, send) -> bool:
        """Serves the request if it is for an OAuth path. Returns False for anything else."""
        path, method = scope["path"], scope["method"]
        if path == "/.well-known/oauth-protected-resource" or path.startswith("/.well-known/oauth-protected-resource/"):
            route = self._resource_meta
        elif path in ("/.well-known/oauth-authorization-server", "/.well-known/openid-configuration") or \
                path.startswith(("/.well-known/oauth-authorization-server/", "/.well-known/openid-configuration/")):
            route = self._server_meta
        else:
            route = {"/register": self._register, "/authorize": self._authorize,
                     "/oauth/status": self._status, "/token": self._token}.get(path)
        if route is None:
            return False
        if method == "OPTIONS" and route not in (self._authorize, self._status):
            await self._send(send, 204, b"", b"text/plain", self._cors_headers(scope))
            return True
        await route(scope, receive, send)
        return True

    async def _resource_meta(self, scope, receive, send):
        if scope["method"] not in ("GET", "HEAD"):
            return await self._json(send, 405, {"error": "method_not_allowed"}, scope=scope,
                                    extra=[(b"allow", b"GET, HEAD")])
        await self._json(send, 200, self.resource_metadata(), scope=scope)

    async def _server_meta(self, scope, receive, send):
        if scope["method"] not in ("GET", "HEAD"):
            return await self._json(send, 405, {"error": "method_not_allowed"}, scope=scope,
                                    extra=[(b"allow", b"GET, HEAD")])
        await self._json(send, 200, self.metadata(), scope=scope)

    # ---------- /register ----------

    async def _register(self, scope, receive, send):
        if scope["method"] != "POST":
            return await self._json(send, 405, {"error": "invalid_request"}, scope=scope,
                                    extra=[(b"allow", b"POST")])
        if not self._rate_ok(scope, "register", limit=30, window=60.0):
            return await self._json(send, 429, {"error": "temporarily_unavailable",
                                                "error_description": "too many registrations"}, scope=scope)
        raw = await self._body(receive)
        try:
            req = json.loads(raw or b"")
        except Exception:
            req = None
        if not isinstance(req, dict):
            return await self._json(send, 400, {"error": "invalid_client_metadata",
                                                "error_description": "body must be a JSON object"}, scope=scope)
        redirects = req.get("redirect_uris")
        if (not isinstance(redirects, list) or not 1 <= len(redirects) <= 12
                or not all(isinstance(r, str) and redirect_ok(r) for r in redirects)):
            return await self._json(send, 400, {
                "error": "invalid_redirect_uri",
                "error_description": "1 to 12 redirect_uris: https, http://localhost, or an app scheme"}, scope=scope)
        auth = req.get("token_endpoint_auth_method") or "none"
        if auth not in ("none", "client_secret_post", "client_secret_basic"):
            return await self._json(send, 400, {"error": "invalid_client_metadata",
                                                "error_description": "unsupported token_endpoint_auth_method"}, scope=scope)
        name = req.get("client_name") if isinstance(req.get("client_name"), str) else ""
        name = "".join(ch for ch in name if ch.isprintable()).strip()[:60] or "AI"
        client_id = self.make_client_id(name, redirects, auth)
        if len(client_id) > 4096:
            return await self._json(send, 400, {"error": "invalid_client_metadata",
                                                "error_description": "client metadata too large"}, scope=scope)
        out = {"client_id": client_id, "client_id_issued_at": int(time.time()), "client_name": name,
               "redirect_uris": redirects, "token_endpoint_auth_method": auth,
               "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
               "scope": SCOPE}
        if auth != "none":
            out["client_secret"] = self.client_secret(client_id)
            out["client_secret_expires_at"] = 0
        log.info("oauth client registered: name=%r redirects=%d auth=%s", name, len(redirects), auth)
        await self._json(send, 201, out, scope=scope)

    # ---------- /authorize ----------

    def _sweep(self):
        now = time.time()
        for k in [k for k, r in self.requests.items() if now - r["created"] > REQUEST_TTL + 180]:
            self.requests.pop(k, None)
        for k in [k for k, c in self.codes.items() if c["exp"] < now]:
            self.codes.pop(k, None)
        while self.prompts and now - self.prompts[0] > PROMPT_WINDOW:
            self.prompts.popleft()

    def _make_csrf(self) -> str:
        exp = str(int(time.time()) + 300)
        tok = secrets.token_urlsafe(18)
        sig = self._sig("csrf", tok, exp)[:22]
        return f"{tok}.{exp}.{sig}"

    def _check_csrf(self, val: str) -> bool:
        parts = val.split(".")
        if len(parts) != 3:
            return False
        tok, exp, sig = parts
        try:
            if int(exp) < time.time():
                return False
        except ValueError:
            return False
        return hmac.compare_digest(sig.encode(), self._sig("csrf", tok, exp)[:22].encode())

    @staticmethod
    def _cookie_value(scope, name: str) -> str:
        for k, v in (scope.get("headers") or []):
            if k.lower() == b"cookie":
                for part in v.decode("latin-1").split(";"):
                    ck, _, cv = part.strip().partition("=")
                    if ck.strip() == name:
                        return cv.strip()
        return ""

    async def _authorize(self, scope, receive, send):
        method = scope["method"]
        if method not in ("GET", "POST"):
            return await self._page(send, 405, "不支援的請求", "<p>Use GET or POST.</p>")
        raw_qs = scope.get("query_string", b"").decode("latin-1")
        q = _single_params(raw_qs)
        if q is None:
            return await self._page(send, 400, "登入請求無效", "<p>查詢參數不可重複。</p>")
        client = self.client(q.get("client_id", ""))
        redirect = q.get("redirect_uri", "")
        if client is None or not any(_same_redirect(r, redirect) for r in client["redirects"]) \
                or not redirect_ok(redirect):
            return await self._page(send, 400, "登入請求無效",
                                    "<p>這個 AI 的登入資料不對（client_id 或 redirect_uri）。請在 AI 那邊移除這個連接器後重新加入。</p>"
                                    "<p class=muted>Unknown client_id or redirect_uri. Remove the connector and add it again.</p>")
        state = q.get("state", "")
        if len(state) > 2048 or any(ord(c) < 32 for c in state):
            return await self._page(send, 400, "登入請求無效", "<p>state 參數無效。</p>")

        def back(**params):
            u = urlsplit(redirect)
            existing = [(k, v) for k, v in parse_qsl(u.query, keep_blank_values=True)
                        if k not in ("code", "state", "iss", "error", "error_description")]
            if state:
                params["state"] = state
            params["iss"] = self.base
            for k, v in params.items():
                existing.append((k, v))
            return urlunsplit((u.scheme, u.netloc, u.path, urlencode(existing), ""))

        async def bounce(error: str, why: str):
            await self._send(send, 302, b"", b"text/plain",
                             [(b"location", back(error=error, error_description=why).encode())])

        if q.get("response_type") != "code":
            return await bounce("unsupported_response_type", "only response_type=code")
        challenge = q.get("code_challenge", "")
        if q.get("code_challenge_method") != "S256" or not re.fullmatch(r"[A-Za-z0-9_\-]{43}", challenge):
            return await bounce("invalid_request", "PKCE with S256 is required")
        label = redirect_label(redirect)

        # GET /authorize is strictly read-only: render a CSRF-protected confirmation interstitial
        # so cross-site GET navigations/prefetches cannot trigger phone prompts or consume PROMPT_MAX.
        if method == "GET":
            csrf = self._make_csrf()
            action = f"/authorize?{raw_qs}" if raw_qs else "/authorize"
            body = (
                f"<p><b>{html.escape(client['name'])}</b> 想要求存取你的手機，授權完成後會回到 "
                f"<b>{html.escape(label)}</b>。</p>"
                f"<p>確認是你親自發起後，點擊下方按鈕送出手機確認請求：</p>"
                f'<form method="POST" action="{html.escape(action, quote=True)}">'
                f'<input type="hidden" name="csrf" value="{html.escape(csrf, quote=True)}">'
                f'<button type="submit">送出手機確認請求 / Continue to phone approval</button></form>'
            )
            cookie = f"pr_oauth_csrf={csrf}; Path=/authorize; HttpOnly; Secure; SameSite=Lax; Max-Age=300".encode()
            return await self._page(
                send, 200, "確認 AI 登入請求", body,
                extra=[(b"set-cookie", cookie), (b"referrer-policy", b"same-origin")],
                allow_form=True,
            )

        # POST /authorize: verify same-origin headers and double-submit signed CSRF token before mutating state.
        hdrs = {k.lower(): v.decode("latin-1").strip() for k, v in (scope.get("headers") or [])}
        origin = hdrs.get(b"origin", "")
        sfs = hdrs.get(b"sec-fetch-site", "").lower()
        if sfs and sfs not in ("same-origin", "none"):
            return await self._page(send, 403, "跨站請求已被拒絕", "<p>Cross-site POST refused.</p>")
        if origin and origin != self.base and not (origin.lower() == "null" and sfs == "same-origin"):
            return await self._page(send, 403, "跨站請求已被拒絕", "<p>Origin mismatch.</p>")
        raw_body = await self._body(receive, limit=4096)
        form = _single_params((raw_body or b"").decode("latin-1"))
        csrf_form = (form or {}).get("csrf", "")
        csrf_cookie = self._cookie_value(scope, "pr_oauth_csrf")
        if not csrf_form or not csrf_cookie or not hmac.compare_digest(csrf_form, csrf_cookie) or not self._check_csrf(csrf_form):
            return await self._page(send, 403, "確認工作階段已過期", "<p>請回到 AI 應用程式重新發起登入。</p>")

        self._sweep()
        if any(r["outcome"] is None for r in self.requests.values()):
            return await self._page(send, 429, "目前已有另一個登入請求在等待",
                                    "<p>若手機跳出的確認<b>不是你剛剛親自發起的</b>，請務必在手機上按「<b>拒絕</b>」，切勿按允許！兩分鐘後再重新連線。</p>"
                                    "<p class=muted>Another login request is pending. If you did not start it, tap Deny on your phone.</p>")
        if len(self.prompts) >= PROMPT_MAX:
            return await self._page(send, 429, "登入請求太頻繁",
                                    "<p>十分鐘內的登入請求太多，請晚一點再試。</p>"
                                    "<p class=muted>Too many login requests. Try again later.</p>")
        if not self.phone_online():
            return await self._page(send, 503, "手機沒有連線",
                                    "<p>PalmRelay App 現在沒有連上中繼。請打開手機上的 App 確認「已連線」，再回到 AI 那邊重新連線。</p>"
                                    "<p class=muted>The phone is not connected to the relay. Open the app, then try again.</p>")
        self.prompts.append(time.time())
        rid = secrets.token_urlsafe(24)
        code4 = f"{secrets.randbelow(10000):04d}"
        grant = secrets.token_hex(8)
        req = {"created": time.time(), "outcome": None, "redirect": None}
        self.requests[rid] = req

        async def ask():
            try:
                answer = await self.approve({"name": client["name"], "redirect_host": label,
                                             "code": code4, "grant_id": grant})
            except Exception:
                answer = "offline"
            if answer == "allowed":
                code = secrets.token_urlsafe(32)
                self.codes[code] = {"client_id": q["client_id"], "redirect": redirect, "challenge": challenge,
                                    "grant": grant, "exp": time.time() + CODE_TTL}
                self.grants.add(grant)
                req["redirect"] = back(code=code)
            else:
                why = {"denied": "denied on the phone", "closed": "the phone does not accept new logins",
                       "timeout": "no answer on the phone", "offline": "the phone is not connected"}.get(answer, "denied")
                req["redirect"] = back(error="access_denied", error_description=why)
            req["outcome"] = answer
            log.info("oauth authorize finished: client=%r grant=%s outcome=%s", client["name"], grant, answer)

        t = asyncio.create_task(ask())
        self._tasks.add(t); t.add_done_callback(self._tasks.discard)
        body = (f"<p><b>{html.escape(client['name'])}</b> 想使用你的手機，完成後會回到 <b>{html.escape(label)}</b>。</p>"
                f"<p>手機上的 PalmRelay 會跳出通知。確認驗證碼一樣，再按「允許」：</p>"
                f'<p class="code">{code4}</p><p class="muted" id="s">等待手機確認…</p>'
                f'<p class="muted">Check the same code on your phone, then tap Allow there.</p>')
        script = ('const s=document.getElementById("s");async function poll(){try{'
                  f'const r=await fetch("/oauth/status?req={rid}",{{cache:"no-store"}});const j=await r.json();'
                  'if(j.status==="pending"){setTimeout(poll,1500);return}'
                  'if(j.redirect){s.textContent=j.status==="allowed"?"已允許，正在返回…":"沒有允許，正在返回…";'
                  'location.replace(j.redirect);return}'
                  's.textContent="這個請求已失效，請回到 AI 那邊重新連線。"}catch(e){setTimeout(poll,3000)}}poll();')
        await self._page(send, 200, "到手機上按「允許」", body, script)

    async def _status(self, scope, receive, send):
        if scope["method"] not in ("GET", "HEAD"):
            return await self._json(send, 405, {"error": "method_not_allowed"}, cors=False,
                                    extra=[(b"allow", b"GET, HEAD")])
        if not self._rate_ok(scope, "status", limit=120, window=60.0):
            return await self._json(send, 429, {"error": "temporarily_unavailable"}, cors=False)
        q = parse_qs(scope.get("query_string", b"").decode("latin-1"))
        rid = (q.get("req") or [""])[0]
        req = self.requests.get(rid)
        if req is None or time.time() - req["created"] > REQUEST_TTL:
            return await self._json(send, 404, {"status": "gone"}, cors=False)
        if req["outcome"] is None:
            return await self._json(send, 200, {"status": "pending"}, cors=False)
        self.requests.pop(rid, None)
        await self._json(send, 200, {"status": req["outcome"], "redirect": req["redirect"]}, cors=False)

    # ---------- /token ----------

    async def _token(self, scope, receive, send):
        if scope["method"] != "POST":
            return await self._json(send, 405, {"error": "invalid_request"}, scope=scope,
                                    extra=[(b"allow", b"POST")])
        if not self._rate_ok(scope, "token", limit=60, window=60.0):
            return await self._json(send, 429, {"error": "temporarily_unavailable",
                                                "error_description": "too many token requests"}, scope=scope)
        self._sweep()
        raw = await self._body(receive)
        if raw is None:
            return await self._json(send, 400, {"error": "invalid_request", "error_description": "invalid body"}, scope=scope)
        form = _single_params(raw.decode("utf-8", "replace"))
        if form is None:
            return await self._json(send, 400, {"error": "invalid_request", "error_description": "duplicate parameter"}, scope=scope)
        client_id, secret = form.get("client_id", ""), form.get("client_secret", "")
        auth_hdrs = [v for k, v in (scope.get("headers") or []) if k.lower() == b"authorization"]
        if len(auth_hdrs) > 1:
            return await self._json(send, 401, {"error": "invalid_client"}, scope=scope,
                                    extra=[(b"www-authenticate", b'Basic realm="palmrelay"')])
        if auth_hdrs:
            hdr = auth_hdrs[0].decode("latin-1")
            if not hdr.lower().startswith("basic "):
                return await self._json(send, 401, {"error": "invalid_client"}, scope=scope,
                                        extra=[(b"www-authenticate", b'Basic realm="palmrelay"')])
            try:
                decoded = base64.b64decode(hdr[6:].strip(), validate=True).decode("utf-8")
                if ":" not in decoded:
                    raise ValueError("missing colon")
                cid, _, sec = decoded.partition(":")
                basic_id, basic_sec = unquote(cid), unquote(sec)
            except Exception:
                log.warning("oauth /token rejected malformed Basic auth header")
                return await self._json(send, 401, {"error": "invalid_client"}, scope=scope,
                                        extra=[(b"www-authenticate", b'Basic realm="palmrelay"')])
            if (client_id and client_id != basic_id) or "client_secret" in form:
                return await self._json(send, 400, {"error": "invalid_request",
                                                    "error_description": "conflicting client authentication"}, scope=scope)
            client_id, secret = basic_id, basic_sec
        client = self.client(client_id)
        if client is None or (client["auth"] != "none" and not hmac.compare_digest(
                secret.encode(), self.client_secret(client_id).encode())):
            log.warning("oauth /token invalid_client")
            return await self._json(send, 401, {"error": "invalid_client"}, scope=scope,
                                    extra=[(b"www-authenticate", b'Basic realm="palmrelay"')])

        async def bad(why: str):
            log.warning("oauth /token invalid_grant: %s", why)
            await self._json(send, 400, {"error": "invalid_grant", "error_description": why}, scope=scope)

        kind = form.get("grant_type")
        if kind == "authorization_code":
            entry = self.codes.pop(form.get("code", ""), None)
            if entry is None or entry["exp"] < time.time():
                return await bad("code is unknown, used or expired")
            if entry["client_id"] != client_id or entry["redirect"] != form.get("redirect_uri"):
                return await bad("code was issued to another client or redirect_uri")
            verifier = form.get("code_verifier", "")
            if not re.fullmatch(r"[A-Za-z0-9\-._~]{43,128}", verifier) or not hmac.compare_digest(
                    _b64(hashlib.sha256(verifier.encode()).digest()).encode(), entry["challenge"].encode()):
                return await bad("code_verifier does not match")
            grant = entry["grant"]
            if grant not in self.grants:
                return await bad("this login was revoked on the phone")
            self.generation[grant] = 0
            gen = 0
            log.info("oauth token issued via authorization_code: grant=%s", grant)
        elif kind == "refresh_token":
            tok = form.get("refresh_token", "")
            if not tok.startswith("pmr_"):
                return await bad("refresh token is not valid")
            parts = tok[4:].split(".")
            if len(parts) != 4:
                return await bad("refresh token is not valid")
            grant, gen_s, exp_s, sig = parts
            try:
                gen = int(gen_s)
                exp = int(exp_s)
            except ValueError:
                return await bad("refresh token is not valid")
            if gen < 0 or not self._check(sig, "refresh", grant, gen_s, exp_s, client_id):
                return await bad("refresh token is not valid")
            if exp <= time.time():
                return await bad("refresh token has expired")
            if grant not in self.grants:
                return await bad("this login was revoked on the phone")
            current = self.generation.get(grant)
            if current is None or gen == current:
                # Rotation: each refresh token works once.
                gen += 1
                self.generation[grant] = gen
                self.grace[grant] = time.time() + 60
                log.info("oauth token refreshed: grant=%s gen=%d", grant, gen)
            elif gen == current - 1 and time.time() < self.grace.get(grant, 0):
                gen = current        # the client retried: give the same new token again
            else:
                # Reuse of an old rotated refresh token: revoke the grant immediately (OAuth 2.1).
                self.grants.discard(grant)
                self.generation.pop(grant, None)
                self.grace.pop(grant, None)
                log.warning("oauth refresh token replay detected -> grant=%s revoked", grant)
                return await bad("refresh token was already used")
        else:
            return await self._json(send, 400, {"error": "unsupported_grant_type"}, scope=scope)
        await self._json(send, 200, {"access_token": self._access(grant), "token_type": "Bearer",
                                     "expires_in": ACCESS_TTL, "scope": SCOPE,
                                     "refresh_token": self._refresh(grant, gen, client_id)},
                         extra=[(b"pragma", b"no-cache")], scope=scope)
