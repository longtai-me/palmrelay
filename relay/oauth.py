"""What the relay's OAuth login needs to judge a redirect URI and to answer a browser safely.

`redirect_ok` is the allowlist a client's redirect URI must pass, `redirect_label` is what the owner is shown
for it, `resource_audience` / `audience_allows` read and enforce an RFC 8707 resource, and the rest are the request
helpers and response headers the OAuth endpoints in multi_relay.py share.

Only the Python standard library is used here.
"""
import os, re
from urllib.parse import parse_qs, urlsplit

LOOPBACK = {"localhost", "127.0.0.1", "::1"}
# Where an authorization code may be sent: a strict allowlist, like the one the hosted PalmRelay service uses,
# instead of "any https site or any custom scheme". A code only ever goes to a known AI client, to a program on
# this computer, or to a host or native callback the operator added on purpose (OAUTH_EXTRA_REDIRECT_HOSTS,
# OAUTH_EXTRA_NATIVE_REDIRECTS).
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


# RFC 8707 resource indicators. The value is read with this one pattern rather than a URL parser (the official relay
# uses the same one), so no two parsers can disagree on its host: scheme, host name or [IPv6], port, path, query.
_RESOURCE_URI_RE = re.compile(r"(https?)://([a-z0-9.\-]+|\[[0-9a-f:.]+\])(?::(\d{1,5}))?(/[^?]*)?(\?.*)?", re.IGNORECASE)
_PERSONAL_MCP_PATH_RE = re.compile(r"/u/([0-9a-f]{16,64})/mcp(?:/.*)?")
_PRINTABLE_ASCII_RE = re.compile(r"[\x21-\x7e]+")


def _uri_parts(uri: str) -> tuple[str, str, int, str] | None:
    m = _RESOURCE_URI_RE.fullmatch(uri)
    if m is None:
        return None
    scheme = m.group(1).lower()
    port = int(m.group(3)) if m.group(3) is not None else (443 if scheme == "https" else 80)
    if not 1 <= port <= 65535:
        return None
    return scheme, m.group(2).lower(), port, m.group(4) or "/"


def resource_audience(base_url: str, raw: str | None) -> tuple[bool, str | None]:
    """RFC 8707 `resource`, with which an MCP client names the server a token is for: (accepted, aud).

    Exactly one of this relay's /u/<slug>/mcp addresses binds the token to that link (aud). Any other address on
    this host (/mcp, the origin, another scheme or port) is accepted and binds nothing, as before. A value naming
    another host, or not a plain http(s) URI, is refused: a server that names this relay as its authorization
    server gets no token for it. A grant that is bound is refreshed for its own link only (rotate_mcp_refresh_token)."""
    if not raw:
        return True, None
    if (len(raw) > 2048 or not _PRINTABLE_ASCII_RE.fullmatch(raw) or "\\" in raw or "#" in raw
            or "%00" in raw.lower()):
        return False, None
    target = _uri_parts(raw)
    if target is None:
        return False, None
    own = _uri_parts(base_url)
    if own is None:  # a host name the pattern cannot read leaves things as they were: accepted, nothing bound
        return True, None
    if target[1] != own[1]:
        return False, None
    if target[0] != own[0] or target[2] != own[2]:
        return True, None
    link = _PERSONAL_MCP_PATH_RE.fullmatch(target[3])
    return True, (f"{base_url}/u/{link.group(1)}/mcp" if link else None)


def audience_allows(aud: str | None, base_url: str, slug: str | None) -> bool:
    """Whether a token bound to `aud` (None: bound to nothing) may be used on the personal link `slug` (None: /mcp, /e2ee)."""
    return not aud or (slug is not None and aud == f"{base_url}/u/{slug}/mcp")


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
