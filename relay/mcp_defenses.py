"""Shared MCP defenses and the phone tools for both `multi_relay.py` (remote MCP) and `local_proxy.py`
(local E2EE MCP proxy).

Centralizes:
- The tools, their names, arguments and descriptions, and the rules keyed by tool name, loaded from
  `mcp_tools.json`: the official relays' definitions, so every PalmRelay relay offers the same tools
- SSRF / USSD / Bidi argument firewall
- LLM control-token & precision OTP scrubbing (avoids false positives on order/tracking codes)
- PhoneMCPServer, which lists those tools and passes each call on to the phone as given; the phone does the work
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import math
import pathlib
import re
import socket
import unicodedata
from typing import Awaitable, Callable
from urllib.parse import urlsplit

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.shared.exceptions import MCPError
from mcp.types import INVALID_PARAMS, CallToolResult, ImageContent, ListToolsResult, TextContent, Tool, ToolAnnotations

log = logging.getLogger(__name__)

# Exceptions raised on purpose, with a message meant for the AI (refusals, bad arguments, timeouts). Any other
# exception is a fault of the relay: the AI gets a general message and the log gets the details.
_EXPOSED_ERRORS = (ValueError, RuntimeError, PermissionError, TimeoutError, asyncio.TimeoutError)

# Generated from the official relays' definitions (see its "note"); kept next to this file.
_CATALOGUE = json.loads((pathlib.Path(__file__).resolve().parent / "mcp_tools.json").read_text(encoding="utf-8"))

MCP_TOOLS: list[dict] = _CATALOGUE["tools"]
TOOL_MAP: dict[str, dict] = {t["name"]: t for t in MCP_TOOLS}
# Newer names, verb-first, for tools whose original name is a bare noun or easy to confuse with another tool:
# {new name: original name}. A call under a new name is resolved to the original one as it arrives, so the rules
# below and the phone only ever see original names; both names stay callable, with the same arguments.
TOOL_RENAMES: dict[str, str] = {t["listAs"]: t["name"] for t in MCP_TOOLS if t.get("listAs")}
MCP_INSTRUCTIONS: str = _CATALOGUE["instructions"]

# High-risk / general-purpose tools excluded from the curated public Directory endpoint (`/mcp`).
# Full personal endpoints (`/u/<slug>/mcp` and local E2EE proxy) keep all tools.
DIRECTORY_EXCLUDED_TOOLS: frozenset[str] = frozenset(t["name"] for t in MCP_TOOLS if t.get("directoryExcluded"))
# MCP ToolAnnotations for every tool, by original name (the directories that list MCP servers ask for them).
TOOL_ANNOTATIONS: dict[str, ToolAnnotations] = {
    t["name"]: ToolAnnotations(
        title=t["title"],
        readOnlyHint=bool(t.get("readOnly")),
        destructiveHint=bool(t.get("destructive")),
        idempotentHint=bool(t.get("idempotent")),
        openWorldHint=bool(t.get("openWorld")),
    )
    for t in MCP_TOOLS
}
HIGH_RISK_TOOLS: frozenset[str] = frozenset(_CATALOGUE["high_risk_tools"])
URL_ARG_TOOLS: dict[str, str] = _CATALOGUE["url_arg_tools"]
# Tools whose `uri` is an address of its own kind: a deep link, a MediaStore item, or a downloaded or local APK.
URI_ARG_TOOLS: frozenset[str] = frozenset(_CATALOGUE["uri_arg_tools"])
PHONE_NUM_TOOLS: dict[str, str] = _CATALOGUE["phone_num_tools"]
# Tools that read text which may hold a verification code: their results are always scrubbed.
OTP_SCRUB_TOOLS: frozenset[str] = frozenset(_CATALOGUE["otp_scrub_tools"])
# Tools whose result includes the screen unless `return_screen` is false.
DEFAULT_RETURN_SCREEN_TOOLS: frozenset[str] = frozenset(_CATALOGUE["default_return_screen_tools"])
_BLOCKED_DEEPLINK_SCHEMES: frozenset[str] = frozenset(_CATALOGUE["blocked_deeplink_schemes"])
# The first app build whose `click` takes `text`, `id` or `desc`; earlier builds only take the index `i`.
CLICK_BY_TARGET_MIN_VERSION_CODE: int = _CATALOGUE["click_by_target_min_version_code"]
# The first app version (1.2.19) that runs every feature wherever it is connected.
ALL_FEATURES_MIN_VERSION_CODE: int = _CATALOGUE["all_features_min_version_code"]
APP_TOO_OLD_FOR_FEATURE_MSG: str = _CATALOGUE["app_too_old_for_feature_msg"]
APP_TOO_OLD_DROP_ARGS_MSG: str = _CATALOGUE["app_too_old_drop_args_msg"]
NO_SHOT_ID_NOTICE: str = _CATALOGUE["no_shot_id_notice"]
# The codes of errors the relay raises before a call reaches any phone: the call never ran.
REFUSED_BEFORE_PHONE_CODES: frozenset[str] = frozenset(_CATALOGUE["refused_before_phone_codes"])
# MCP revisions that know a tool's outputSchema and a result's structuredContent, and the output schemas of the
# tools whose result the relay builds itself.
STRUCTURED_OUTPUT_VERSIONS: frozenset[str] = frozenset(_CATALOGUE["structured_output_versions"])
OUTPUT_SCHEMAS: dict[str, dict] = _CATALOGUE["output_schemas"]
PHONE_TIMEOUT_MSG = "The phone did not answer in time. / 手機回應逾時"


def resolve_tool_name(name: str) -> str:
    """The original tool name for a call made under either name; any other name is returned unchanged."""
    return TOOL_RENAMES.get(name, name)


def count_high_risk_steps(tool: str, args: dict | None = None) -> int:
    if tool in HIGH_RISK_TOOLS:
        return 1
    if tool == "batch_actions" and isinstance(args, dict):
        steps = args.get("steps")
        if isinstance(steps, list):
            return sum(1 for st in steps if isinstance(st, dict) and str(st.get("type") or "") in HIGH_RISK_TOOLS)
    return 0


def is_high_risk_tool_call(tool: str, args: dict | None = None) -> bool:
    return count_high_risk_steps(tool, args) > 0


# Invisible format characters (zero-width spaces, U+2063 invisible separator, word joiner, bidi marks…)
# that can split a verification code so it no longer looks like one.
_ZERO_WIDTH_RE = re.compile(
    "[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e"
    "\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)
_LLM_CONTROL_RE = re.compile(
    r"(?:<\|(?:im_start|im_end|system|user|assistant|endoftext|tool_call|tool_response)\|>|\[/?INST\]|<<SYS>>|<</SYS>>|</SYS>>)",
    re.IGNORECASE,
)
_BIDI_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c\x00]")
# The other format characters. Some of them are drawn (the Arabic number sign, a musical beam), so they stay in the
# text the AI reads, and only the search for a verification code looks through them.
_FORMAT_RE = re.compile(
    "[\u0600-\u0605\u06dd\u070f\u0890\u0891\u08e2\U000110bd\U000110cd\U00013430-\U0001343f"
    "\U0001bca0-\U0001bca3\U0001d173-\U0001d17a]"
)
# What separates the parts of a code: a space or a hyphen, or one of the dashes a keyboard or a mail template puts
# in a hyphen's place (U+2010 to U+2015, and the minus sign).
_SEP = r"[\s\-\u2010-\u2015\u2212]"
_DASH_RE = re.compile(r"[\u2010-\u2015\u2212]")
# A code-like number. Not the coordinates read_screen appends ("@871,1650"), which must stay usable, but a code
# right after "@" ("code: @482913") is one.
_OTP_DIGITS_RE = re.compile(
    r"(?<!\d)(?!(?<=@)\d{1,5},\d)(?<!@\d,)(?<!@\d\d,)(?<!@\d\d\d,)(?<!@\d\d\d\d,)(?<!@\d\d\d\d\d,)"
    rf"(?:\d{{4}}{_SEP}\d{{4}}|\d{{4,10}}|\d{{3}}{_SEP}\d{{3,4}}|(?:\d{_SEP}){{3,7}}\d|(?:\d{{2}}{_SEP}){{2,3}}\d{{2}}|[A-Za-z]{{1,3}}{_SEP}?\d{{4,8}})(?!\d)"
)
OTP_MASK = "[REDACTED-OTP]"
# A letters-and-digits code of 5 to 10 characters ("K7M9P2").
_OTP_ALNUM_RE = re.compile(r"(?<![A-Za-z0-9])(?=[A-Za-z0-9]{5,10}(?![A-Za-z0-9]))(?=[A-Za-z0-9]*[A-Za-z])(?=[A-Za-z0-9]*[0-9])[A-Za-z0-9]{5,10}")
# One group of a split letters-and-digits code: 2 to 4 letters and digits with a digit.
_SPLIT_GROUP_RE = re.compile(r"(?<![A-Za-z0-9])(?=[A-Za-z0-9]{0,3}[0-9])[A-Za-z0-9]{2,4}(?![A-Za-z0-9])")
# The " #id" of a screen element line, just before its flags and centre ("[5] Code #otp-field2 {edit} @540,900").
# An id with a small letter is a resource id, not a code: only codes already known are hidden in it, so the AI can
# still click by id. Without one ("#K7M9P2" at the end of the text of an element with no id) it is read as text.
_ELEMENT_ID_RE = re.compile(r" #[^ «»]+(?=(?: \{[a-z,]*\})? @-?[0-9]+,-?[0-9]+ *\Z)")
_SMALL_LETTER_RE = re.compile(r"[a-z]")
# What joins the groups of a split code: a hyphen or a space, also the dashes and spaces that stand in for one.
_SPLIT_SEPS = frozenset("- \u00a0\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u202f\u205f\u3000"
                        "\u2010\u2011\u2012\u2013\u2014\u2015\u2212\u00b7\u2022")
_HAS_LETTER_RE = re.compile(r"[A-Za-z]")
# Precision OTP keywords: avoids over-matching generic "code"/"pin" in order or logistics notifications.
_OTP_WORDS_RE = re.compile(
    r"(驗證碼|验证码|認證碼|认证码|動態密碼|动态密码|交易密碼|交易密码|簡訊密碼|短信密码|安全碼|安全码|授權碼|授权码|一次性密碼|一次性密码|"
    r"認証コード|確認コード|ワンタイム|暗証番号|인증번호|인증코드|보안코드|일회용\s*비밀번호|"
    r"\botp\b|\btotp\b|\b2fa\b|\bmfa\b|verification\s*code|passcode|security\s*code|login\s*code|"
    r"auth(?:entication)?\s*code|access\s*code|one[\-\s]?time\s*(?:code|pin|password)|pin\s*code|"
    r"\b(?:is\s+your|your)\s+(?!(?:zip|postal|area|error|status|exit|promo|coupon|discount|tracking|order|qr|bar|country|source|invite|referral|voucher|gift|bank|swift|branch|sort|routing|color|hex|sku|item|product|store)\b)(?:[A-Za-z0-9._-]{1,24}\s+){0,2}code\b|"
    r"(?:^|\b(?!(?:zip|postal|area|error|status|exit|promo|coupon|discount|tracking|order|qr|bar|country|source|invite|referral|voucher|gift|bank|swift|branch|sort|routing|color|hex|sku|item|product|store)\b)[A-Za-z0-9._-]{1,24}\s+)code\s*(?:is\b|:)\s*(?:[A-Za-z]{1,3}[\-\s])?\d{3,4}[\-\s]?\d{3,4}\b)",
    re.IGNORECASE,
)
_SAFE_PHONE_RE = re.compile(r"^\+?[0-9][0-9\-\s()]{1,24}$")


_NON_CANONICAL_IP_LABEL_RE = re.compile(r"^(?:0x[0-9a-f]+|[0-9]+)$", re.IGNORECASE)
# What a host name is made of once it is in the form DNS carries. Anything else in a host (percent-encoding, a
# character a browser would drop or map, a name outside ASCII) is something the phone's browser reads differently
# from this check, so it is refused rather than interpreted. "_" is not a host-name character by the book, but
# names with it are in use and no browser treats it specially.
_HOST_NAME_RE = re.compile(r"[a-z0-9._-]+")


def _check_ip_blocked(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if (
        ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
        or ip.is_reserved or ip.is_unspecified
        or ip in ipaddress.ip_network("100.64.0.0/10")
        or (isinstance(ip, ipaddress.IPv6Address) and (
            ip in ipaddress.ip_network("64:ff9b::/96")       # NAT64 well-known prefix
            or ip in ipaddress.ip_network("64:ff9b:1::/48")  # NAT64 local-use prefix (RFC 8215)
            or ip in ipaddress.ip_network("fc00::/7")
            or ip in ipaddress.ip_network("fec0::/10")
        ))
    ):
        raise ValueError("private/internal IP is blocked (SSRF protection)")


def validate_safe_external_url(url: str, allow_http: bool = False) -> None:
    """Blocks SSRF targets (loopback, RFC1918, CGNAT, link-local, NAT64, cloud IMDS)
    including non-canonical IPv4 forms (octal, hex, integer, short-form like 127.1 or 0)."""
    if not isinstance(url, str) or not url or len(url) > 2048 or "\\" in url:
        raise ValueError("invalid URL")
    if any(ord(c) < 32 or ord(c) == 127 for c in url):
        raise ValueError("invalid URL control characters")
    try:
        u = urlsplit(url)
        _ = u.port   # a port that is not a number raises ValueError
    except ValueError:
        raise ValueError("invalid URL") from None
    allowed_schemes = ("https", "http") if allow_http else ("https",)
    if u.scheme.lower() not in allowed_schemes or not u.hostname:
        raise ValueError(f"URL must use {'http(s)' if allow_http else 'https'}")
    if u.username is not None or u.password is not None:
        raise ValueError("URL userinfo is not allowed")
    host = unicodedata.normalize("NFKC", u.hostname).replace("\u3002", ".").replace("\uff0e", ".").replace("\uff61", ".").lower().strip("[]").rstrip(".")
    if "%" in host:
        # A browser decodes %6c to "l" before it resolves the name, and "%" in an IPv6 literal starts a zone.
        raise ValueError("invalid URL host: percent-encoding is not allowed in the host")
    if not host or host in ("localhost", "metadata.google.internal", "metadata.goog", "metadata", "100.100.100.200") or host.endswith((".localhost", ".local", ".internal")):
        raise ValueError("internal host is blocked (SSRF protection)")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        _check_ip_blocked(ip)
        return
    if not _HOST_NAME_RE.fullmatch(host):
        raise ValueError("invalid URL host: use letters, digits, '.', '-' and '_' only "
                         "(an internationalized name in its xn-- form)")
    # Reject non-canonical IPv4 notations (integer, hex, octal, short dotted forms like 127.1, 0x7f000001, 0177.0.0.1)
    labels = host.split(".")
    if all(_NON_CANONICAL_IP_LABEL_RE.fullmatch(lbl) for lbl in labels):
        raise ValueError("non-canonical numeric IP is blocked (SSRF protection)")
    try:
        packed = socket.inet_aton(host)
    except OSError:
        packed = None
    if packed is not None:
        _check_ip_blocked(ipaddress.IPv4Address(packed))
        return
    _assert_no_embedded_private_ip(host)


_LOOPBACK_DOMAINS = ("localtest.me", "lvh.me", "vcap.me", "lacolhost.com", "localhost.direct", "fbi.com")
_IP_GROUP_RE = re.compile(r"[0-9]{1,3}")
_HEX_IP_DOMAINS_RE = re.compile(r"(^|\.)(nip\.io|sslip\.io|xip\.io|traefik\.me|localtls\.com)$")


def _assert_no_embedded_private_ip(host: str) -> None:
    """Wildcard DNS names that resolve to the address inside them (127.0.0.1.nip.io, 10-0-0-1.sslip.io,
    7f000001.nip.io) are refused when that address is private; the phone also resolves names itself."""
    if any(host == d or host.endswith("." + d) for d in _LOOPBACK_DOMAINS):
        raise ValueError("host resolves to this machine (SSRF protection)")
    # Every four number groups in a row, also where two such runs overlap ("1.127.0.0.1.nip.io" carries 127.0.0.1).
    groups = re.split(r"[.-]", host)
    for i in range(len(groups) - 3):
        run = groups[i:i + 4]
        if all(_IP_GROUP_RE.fullmatch(g) for g in run):
            n = [int(g) for g in run]
            if all(x <= 255 for x in n):
                _check_ip_blocked(ipaddress.IPv4Address(".".join(map(str, n))))
    if _HEX_IP_DOMAINS_RE.search(host):
        for lbl in host.split("."):
            hx = re.fullmatch(r"(?:.*-)?([0-9a-f]{8})", lbl, re.I)
            if hx:   # with or without a digit: "ffffffff" is 255.255.255.255
                _check_ip_blocked(ipaddress.IPv4Address(int(hx.group(1), 16)))
            if "--" in lbl or lbl.count("-") == 7:
                cand_v6 = lbl.replace("-", ":")
                if re.fullmatch(r"[0-9a-f:]+", cand_v6, re.I):
                    try:
                        _check_ip_blocked(ipaddress.IPv6Address(cand_v6))
                    except ValueError as e:
                        if "SSRF" in str(e):
                            raise


def _has_space_or_control(s: str) -> bool:
    return any(c.isspace() or ord(c) < 32 or ord(c) == 127 or c == "\ufeff" for c in s)


def _validate_tg_uri(uri: str) -> None:
    if not isinstance(uri, str) or not uri or len(uri) > 512 or "\\" in uri or _has_space_or_control(uri):
        raise ValueError("invalid tg:// URI")
    if not uri.lower().startswith("tg://") or "@" in uri:
        raise ValueError("invalid tg:// URI")


def _validate_mediastore_uri(uri) -> None:
    """get_file reads MediaStore items only (what list_files returns): never file://, another app's content
    provider or a raw path. The official relays apply the same rule."""
    if (not isinstance(uri, str) or not uri or len(uri) > 2048 or "\\" in uri or _has_space_or_control(uri)
            or not uri.lower().startswith("content://media/")):
        raise ValueError("get_file uri must be a MediaStore content://media/ URI")


def _validate_content_uri(uri: str) -> None:
    if (not isinstance(uri, str) or not uri or len(uri) > 2048 or "\\" in uri or _has_space_or_control(uri)
            or not uri.lower().startswith("content://")):
        raise ValueError("invalid content:// URI")


_DEEPLINK_SCHEME_RE = re.compile(r"^([a-z][a-z0-9+.-]{1,24})://")


def _validate_app_deep_link_or_url(uri) -> None:
    """open_with_content's `uri`: a public web address, a geo: location, or an app's deep link, except the schemes
    that reach files, other apps' data, calls, messages, stores, payments or codes (_BLOCKED_DEEPLINK_SCHEMES)."""
    if not isinstance(uri, str) or not uri or len(uri) > 1024 or "\\" in uri or _has_space_or_control(uri):
        raise ValueError("invalid deep-link URI")
    lower = uri.lower()
    if lower.startswith(("https://", "http://")):
        validate_safe_external_url(uri, allow_http=True)
        return
    if lower.startswith("geo:"):
        if "@" in uri:
            raise ValueError("invalid geo: URI")
        return
    m = _DEEPLINK_SCHEME_RE.match(lower)
    if not m:
        raise ValueError("invalid deep-link URI scheme")
    if m.group(1) in _BLOCKED_DEEPLINK_SCHEMES or "@" in uri:
        raise ValueError(f"disallowed URI scheme: {m.group(1)}")


def _check_address_arg(tool: str, key: str, val) -> None:
    """Checks one address argument by the rule of its tool: a Telegram link for go_to, a deep link for
    open_with_content, a MediaStore item for get_file, a content URI for install_apk; anything else must be a
    public web address, over plain http only for the tools that open it in a browser."""
    lower = val.lower() if isinstance(val, str) else ""
    if tool == "go_to" and key == "uri" and lower.startswith("tg://"):
        _validate_tg_uri(val)
    elif tool == "open_with_content" and key == "uri":
        _validate_app_deep_link_or_url(val)
    elif tool == "get_file" and key == "uri":
        _validate_mediastore_uri(val)
    elif tool == "install_apk" and key == "uri" and lower.startswith("content://"):
        _validate_content_uri(val)
    else:
        validate_safe_external_url(val, allow_http=tool in ("open_url", "go_to", "open_and_wait"))


def _sanitize_nested_steps(steps, _depth: int = 0) -> list:
    if not isinstance(steps, list):
        return steps
    if len(steps) > 50:
        raise ValueError("steps exceeds maximum length (50)")
    out = []
    for step in steps:
        if not isinstance(step, dict):
            out.append(step)
            continue
        # A step may use a tool's newer name; the phone and every check below know the original one.
        stype = resolve_tool_name(str(step.get("type") or "").strip())
        if stype in ("batch_actions", "save_script", "run_script"):
            raise ValueError(f"nested {stype} is not allowed inside steps")
        cleaned_step = enforce_argument_firewall(stype, step, _depth=_depth + 1)
        if isinstance(step.get("type"), str):
            cleaned_step["type"] = stype
        # In a step, any url or uri is checked, whatever the step's tool.
        for k in ("url", "uri"):
            val = cleaned_step.get(k)
            if isinstance(val, str) and val:
                _check_address_arg(stype, k, val)
        out.append(cleaned_step)
    return out


def _strip_bidi_deep(v, key_path: str, depth: int = 0):
    if depth > 8:
        return v
    if isinstance(v, str):
        if len(v) > 28_000_000:
            raise ValueError(f"argument {key_path} exceeds maximum size")
        return _BIDI_RE.sub("", v)
    if isinstance(v, list):
        return [_strip_bidi_deep(item, f"{key_path}[{i}]", depth + 1) for i, item in enumerate(v)]
    if isinstance(v, dict):
        return {ck: _strip_bidi_deep(cv, f"{key_path}.{ck}", depth + 1) for ck, cv in v.items()}
    return v


def _is_coordinate(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) and v >= 0


def enforce_argument_firewall(tool: str, args: dict, _depth: int = 0) -> dict:
    """Applies Bidi stripping, size bounds, address checks (SSRF, deep links, MediaStore), the limits of click
    `sequence` and tap `points`, required arguments, and USSD/MMI phone-number blocking: the official relays'
    rules (enforceArgumentFirewall), under either name of a tool."""
    if _depth > 3:
        raise ValueError("nested steps depth exceeds maximum (3)")
    tool = resolve_tool_name(tool)
    clean_args = {k: _strip_bidi_deep(v, str(k), 0) for k, v in (args or {}).items()}

    if tool in ("batch_actions", "save_script") and isinstance(clean_args.get("steps"), list):
        clean_args["steps"] = _sanitize_nested_steps(clean_args["steps"], _depth=_depth)

    # At the top level, only the address arguments each tool has: its URL_ARG_TOOLS key, and the uri of three tools.
    url_key = URL_ARG_TOOLS.get(tool)
    if url_key and clean_args.get(url_key):
        _check_address_arg(tool, url_key, clean_args[url_key])
    if tool in URI_ARG_TOOLS and clean_args.get("uri"):
        _check_address_arg(tool, "uri", clean_args["uri"])
    if tool == "get_file":
        # A missing uri is refused here too, at the top level and, through _sanitize_nested_steps, in batch steps.
        _validate_mediastore_uri(clean_args.get("uri"))

    if tool == "click" and isinstance(clean_args.get("sequence"), list):
        if not 1 <= len(clean_args["sequence"]) <= 15:
            raise ValueError("click sequence must have 1 to 15 items")
        targets = []
        for idx, item in enumerate(clean_args["sequence"]):
            if not isinstance(item, dict):
                raise ValueError(f"click sequence[{idx}] must be an object")
            targets.append(enforce_argument_firewall("click", item, _depth=_depth + 1))
        clean_args["sequence"] = targets
    if tool == "tap":
        points = clean_args.get("points")
        if isinstance(points, list):
            if not 1 <= len(points) <= 15:
                raise ValueError("tap points must have 1 to 15 items")
            for idx, pt in enumerate(points):
                if not (isinstance(pt, dict) and _is_coordinate(pt.get("x")) and _is_coordinate(pt.get("y"))):
                    raise ValueError(f"tap points[{idx}] must be an object with finite non-negative x and y")
        elif _depth == 0 and not (_is_coordinate(clean_args.get("x")) and _is_coordinate(clean_args.get("y"))):
            raise ValueError("missing or invalid argument: x, y (finite non-negative, or points) / 缺少或無效參數：x, y（或 points）")

    if _depth == 0:
        # Say which argument is missing, instead of letting a later check fail with an unrelated message.
        for k in (TOOL_MAP.get(tool) or {}).get("inputSchema", {}).get("required", []):
            v = (args or {}).get(k)
            if v is None or (isinstance(v, str) and v == ""):
                raise ValueError(f"missing required argument: {k} / 缺少必要參數：{k}")

    if tool in PHONE_NUM_TOOLS:
        num_key = PHONE_NUM_TOOLS[tool]
        num_val = str(clean_args.get(num_key) or "").strip()
        if not _SAFE_PHONE_RE.fullmatch(num_val):
            raise ValueError("Invalid phone number: use digits, spaces, dashes, parentheses and a leading + only; * and # (USSD/MMI codes) are not allowed. / 電話號碼格式無效（禁止 * 與 # 等 USSD/MMI 指令碼）")
        clean_args[num_key] = num_val

    return clean_args


_OTP_INSPECT_KEYS = ("title", "text", "desc", "body", "subText", "bigText", "message", "content", "snippet", "lines", "candidates", "header", "subject")
_OTP_SKIP_REDACT_KEYS = frozenset({"key", "id", "device_id", "evt_id", "package", "package_name", "pkg", "uri", "_device",
                                   "next_cursor", "cursor", "from", "to", "time", "timezone"})


def _extract_dict_text(d: dict) -> str:
    parts: list[str] = []
    for k in _OTP_INSPECT_KEYS:
        v = d.get(k)
        if isinstance(v, str) and v:
            parts.append(v)
        elif isinstance(v, list):
            for elem in v:
                if isinstance(elem, str) and elem:
                    parts.append(elem)
    return " ".join(parts)


# Digits folded to ASCII before _OTP_DIGITS_RE runs, the same set as on the official relays: fullwidth and
# mathematical (bold, double-struck, sans-serif, monospace) digits, whose NFKC form is 0-9, plus Arabic-Indic and
# Extended Arabic-Indic (Persian) digits. The code keys below are ASCII-only, so without this a code written in
# those digits was not matched against the lines around it.
# Deliberately not all of NFKC and not every script: the cleaned text is what the AI reads, and the phone
# matches click-by-text literally, so nothing is rewritten here beyond what hides a verification code.
_FOLD_DIGIT_RE = re.compile("[\u0660-\u0669\u06f0-\u06f9\uff10-\uff19\U0001d7ce-\U0001d7ff]")


def _fold_digit(m: re.Match) -> str:
    return str(unicodedata.decimal(m.group(0)))


def _clean_invisible(s: str) -> str:
    if s.isascii():
        return s  # nothing below can match plain ASCII
    s = _ZERO_WIDTH_RE.sub("", s)
    return _FOLD_DIGIT_RE.sub(_fold_digit, s)


def _for_code_search(s: str) -> str:
    """The text as the search for a verification code reads it: also without the format characters that stay in it."""
    s = _clean_invisible(s)
    return s if s.isascii() else _FORMAT_RE.sub("", s)


_SPLIT_4X4_RE = re.compile(rf"^(\d{{4}}){_SEP}(\d{{4}})$")
_CODE_PREFIX_RE = re.compile(rf"^[A-Za-z]{{1,3}}{_SEP}?(?=\d)")
_OTHER_DIGIT_RE = re.compile(r"(?![0-9])\d")


def _otp_key(s: str) -> str:
    """A code without separators and without a letter prefix ("G-123456" and "is 123456" are both "123456"), its
    digits as 0-9 whatever script they are written in: `\\d` matches every script's digits, and a key that dropped
    them would be empty, the same for every such number."""
    s = _CODE_PREFIX_RE.sub("", s)
    if not s.isascii():
        s = _OTHER_DIGIT_RE.sub(_fold_digit, s)
    return re.sub(r"[^0-9A-Za-z]", "", s).lower()


def _add_otp_key(raw: str, codes: set) -> None:
    codes.add(_otp_key(raw))
    sp = _SPLIT_4X4_RE.match(raw)
    if sp:
        codes.add(_otp_key(sp.group(1)))
        codes.add(_otp_key(sp.group(2)))


def _mask_match(m: str) -> str:
    """Masks the digits and keeps a letter prefix, so "code is 123456" reads "code is [REDACTED-OTP]"."""
    p = _CODE_PREFIX_RE.match(m)
    return (p.group(0) if p else "") + OTP_MASK


def _split_runs(s: str) -> list:
    """Where letters-and-digits codes split by a hyphen or a space sit ("4K9-P2M", "AB34-CD56", "9F 2A 8C"): 2 to 4
    groups one hyphen or space apart, with a letter and 6 to 10 characters in all. Groups that follow each other make
    a run, and every 2 to 4 groups in a row of a run that make such a code are listed, so a code is found wherever it
    sits in a run ("2026-12-30 AB34-CD56"). Each run that holds a code comes as ((start, end), [(start, end), ...]).
    The groups are found one by one, not by a repeated regex group, so a long run costs linear time."""
    out: list = []
    run: list = []

    def flush() -> None:
        codes = []
        for i in range(len(run)):
            chars = run[i][1] - run[i][0]
            for end in range(i + 1, min(len(run), i + 4)):
                chars += run[end][1] - run[end][0]
                if 6 <= chars <= 10 and _HAS_LETTER_RE.search(s, run[i][0], run[end][1]):
                    codes.append((run[i][0], run[end][1]))
        if codes:
            out.append(((run[0][0], run[-1][1]), codes))
        run.clear()

    for m in _SPLIT_GROUP_RE.finditer(s):
        start = m.start()
        if run and not (start == run[-1][1] + 1 and s[run[-1][1]] in _SPLIT_SEPS):
            flush()
        run.append((start, m.end()))
    flush()
    return out


def _id_start(line: str) -> int:
    """Where the " #id" of a screen element line starts, or the line's length when it has none (or one without a small
    letter)."""
    m = _ELEMENT_ID_RE.search(line)
    return m.start() if m and _SMALL_LETTER_RE.search(m.group(0)) else len(line)


def _add_alnum_keys(s: str, codes: set) -> None:
    """Adds the keys of the letters-and-digits codes in a text, split or not, up to the id of a screen element."""
    part = s[:_id_start(s)]
    for a in _OTP_ALNUM_RE.finditer(part):
        codes.add(_otp_key(a.group(0)))
    for _span, run_codes in _split_runs(part):
        for x, y in run_codes:
            codes.add(_otp_key(part[x:y]))


def _has_otp_word(s: str) -> bool:
    return bool(_OTP_WORDS_RE.search(_DASH_RE.sub("-", unicodedata.normalize("NFKC", s))))


def _line_codes(line: str) -> list:
    """The code when a screen line holds little else ("[3] 482 913 @540,1200", "K7M9P2"), otherwise none. For a split
    letters-and-digits code, every code its groups make: which of them is the real one cannot be told."""
    # One space after the index: an element with no text reads "[2]  #digit1 {edit} @100,900", and its id is not a code,
    # but its description, without the quotes, is its text ("[2]  «482913» @540,900").
    bare = re.sub(r"^\s+«", "«", re.sub(r"^\s*\[\d+\] ?", "", line))
    bare = re.sub(r"\s@\d+,\d+.*$", "", bare)
    bare = re.sub(r"\s[#{«].*$", "", bare).strip()
    bare = re.sub(r"^«([^«»]*)»\Z", r"\1", bare)
    non_space = len(re.sub(r"\s", "", bare))
    m = _OTP_DIGITS_RE.search(bare)
    if m:
        code = re.sub(_SEP, "", m.group(0))
        # 4 to 8 characters and most of the line: a code, not a phone number or an order total.
        if len(code) <= 8 and len(code) * 4 >= non_space * 3:
            return [_otp_key(code)]

    def fills(v: str) -> bool:
        return len(re.sub(r"[^A-Za-z0-9]", "", v)) * 4 >= non_space * 3

    runs = _split_runs(bare)
    if runs:
        (a, b), run_codes = runs[0]
        return [_otp_key(bare[x:y]) for x, y in run_codes] if fills(bare[a:b]) else []
    alnum = _OTP_ALNUM_RE.search(bare)
    return [_otp_key(alnum.group(0))] if alnum and fills(alnum.group(0)) else []


def _collect_otp_codes(obj, codes: set, depth: int = 0) -> None:
    """Numbers on a line naming a code, a lone number within two lines of one, and numbers in a record naming a code."""
    if depth > 20:
        return
    if isinstance(obj, str):
        lines = _for_code_search(obj).split("\n")
        for i, line in enumerate(lines):
            if not _has_otp_word(line):
                continue
            for m in _OTP_DIGITS_RE.finditer(line):
                _add_otp_key(m.group(0), codes)
            _add_alnum_keys(line, codes)
            for j in range(max(0, i - 2), min(len(lines), i + 3)):
                if j != i:
                    codes.update(_line_codes(lines[j]))
    elif isinstance(obj, list):
        if obj and all(isinstance(v, str) for v in obj):
            _collect_otp_codes("\n".join(obj), codes, depth + 1)
        else:
            node_texts: list[str] = []
            any_node_obj = False
            for v in obj:
                if isinstance(v, dict):
                    is_msg_rec = any(
                        k in v for k in ("title", "sender", "address", "app", "package", "from", "body", "subject", "header")
                    )
                    txt = "" if is_msg_rec else _for_code_search(_extract_dict_text(v)).strip()
                    node_texts.append(txt)
                    if txt:
                        any_node_obj = True
                else:
                    node_texts.append("")
                _collect_otp_codes(v, codes, depth + 1)
            if any_node_obj and len(node_texts) > 1:
                for i, line in enumerate(node_texts):
                    if not line or not _has_otp_word(line):
                        continue
                    for j in range(max(0, i - 2), min(len(node_texts), i + 3)):
                        if j != i and node_texts[j]:
                            codes.update(_line_codes(node_texts[j]))
    elif isinstance(obj, dict):
        if _has_otp_word(_for_code_search(_extract_dict_text(obj))):
            for k in _OTP_INSPECT_KEYS + ("header", "subject"):
                v = obj.get(k)
                parts = [v] if isinstance(v, str) else [x for x in v if isinstance(x, str)] if isinstance(v, list) else []
                for p in parts:
                    t = _for_code_search(p)
                    for m in _OTP_DIGITS_RE.finditer(t):
                        _add_otp_key(m.group(0), codes)
                    _add_alnum_keys(t, codes)
        for v in obj.values():
            _collect_otp_codes(v, codes, depth + 1)


def _mask_split_codes(line: str, own: bool, codes: set) -> str:
    """Hides the split letters-and-digits codes of a line (all of them, or only the known ones), overlapping ones as one."""
    spans = sorted(c for _span, run_codes in _split_runs(line) for c in run_codes if own or _otp_key(line[c[0]:c[1]]) in codes)
    if not spans:
        return line
    out = []
    at = 0
    o_start, o_end = spans[0]
    for a, b in spans[1:]:
        if a < o_end:
            o_end = max(o_end, b)
        else:
            out.append(line[at:o_start] + OTP_MASK)
            at = o_end
            o_start, o_end = a, b
    out.append(line[at:o_start] + OTP_MASK + line[o_end:])
    return "".join(out)


def _mask_otp(s: str, codes: set) -> str:
    def _repl(m, own: bool) -> str:
        raw = m.group(0)
        if own or _otp_key(raw) in codes:
            return _mask_match(raw)
        sp = _SPLIT_4X4_RE.match(raw)
        if sp:
            k1 = _otp_key(sp.group(1)) in codes
            k2 = _otp_key(sp.group(2)) in codes
            if k1 or k2:
                return f"{OTP_MASK if k1 else sp.group(1)}{raw[4]}{OTP_MASK if k2 else sp.group(2)}"
        return raw

    out = []
    for shown in s.split("\n"):
        # A code is looked for with the remaining format characters taken out, and a line in which nothing was
        # hidden goes back as it was.
        line = bare = shown if shown.isascii() else _FORMAT_RE.sub("", shown)
        own = _has_otp_word(line)
        if not own and not codes:
            out.append(shown)
            continue
        # Split letters-and-digits codes first: otherwise the digit groups of "4K 92 81" would be masked on their own.
        # In the id of a screen element, only known codes.
        cut = _id_start(line)
        line = _mask_split_codes(line[:cut], own, codes) + _mask_split_codes(line[cut:], False, codes)
        line = _OTP_DIGITS_RE.sub(lambda m, _own=own: _repl(m, _own), line)

        def alnum(part: str, every: bool) -> str:
            return _OTP_ALNUM_RE.sub(lambda m: OTP_MASK if every or _otp_key(m.group(0)) in codes else m.group(0), part)

        cut = _id_start(line)
        line = alnum(line[:cut], own) + alnum(line[cut:], False)
        out.append(shown if line == bare else line)
    return "\n".join(out)


def _sanitize_inner(obj, scrub_otp: bool, codes: set, key: str = "", depth: int = 0):
    if depth > 32:
        return "[depth-limit]"
    if isinstance(obj, str):
        cleaned = _LLM_CONTROL_RE.sub("[filtered-token]", _clean_invisible(obj))
        if scrub_otp and key not in _OTP_SKIP_REDACT_KEYS:
            cleaned = _mask_otp(cleaned, codes)
        return cleaned
    if isinstance(obj, list):
        return [_sanitize_inner(v, scrub_otp, codes, key, depth + 1) for v in obj]
    if isinstance(obj, dict):
        return {
            k: (sanitize_untrusted_data(v, scrub_otp=True) if k == "events" and not scrub_otp
                else _sanitize_inner(v, scrub_otp, codes, k, depth + 1))
            for k, v in obj.items()
        }
    return obj


def sanitize_untrusted_data(obj, scrub_otp: bool = False):
    """Removes prompt-control markers and invisible characters from phone results and, with scrub_otp,
    replaces verification codes with [REDACTED-OTP]. Only the codes are hidden: the rest of a message,
    coordinates and phone numbers stay, and no item is dropped."""
    codes: set = set()
    if scrub_otp:
        _collect_otp_codes(obj, codes)
    return _sanitize_inner(obj, scrub_otp, codes)


def needs_otp_scrub(tool: str, args: dict, result) -> bool:
    """Same rule as the official relays: reading tools, multi-step calls, any call whose result includes the screen
    (asked for, or by default), and anything carrying screen text."""
    if tool in OTP_SCRUB_TOOLS or tool in ("batch_actions", "run_script", "click_text", "read_list"):
        return True
    args = args if isinstance(args, dict) else {}
    if args.get("return_screen") or args.get("screen_text"):
        return True
    if tool in DEFAULT_RETURN_SCREEN_TOOLS and args.get("return_screen") is not False:
        return True
    return isinstance(result, dict) and any(
        k in result for k in ("screen", "screen_text", "current_screen", "steps", "nodes", "candidates", "lines", "added", "changed", "removed")
    )


def _number(v) -> float:
    """A number as JavaScript's Number(v) || 0 reads it, for the values a tool call can carry."""
    try:
        n = float(v)
    except (TypeError, ValueError):
        return 0.0
    return n if math.isfinite(n) else 0.0


def _error_text(message) -> str:
    """An error as the AI may read it: control tokens and verification codes removed, at most 1000 characters."""
    safe = sanitize_untrusted_data(str(message), scrub_otp=True)
    return (safe if isinstance(safe, str) else str(safe))[:1000]


def format_phone_tool_reply(reply: dict, device_name: str) -> tuple[dict, bool]:
    """The phone's answer to a tool call, read the same way on every relay: a refusal raises its message; a list
    comes back as {"items": [...]}, so an empty one still reads as "nothing found", and a plain value as
    {"result": ...}; `_device` names the phone that ran the call, so an AI driving several phones knows which one it
    used. Also returns whether the owner chose to show verification codes to the AI."""
    if not reply.get("ok") or reply.get("error"):
        msg = str(reply.get("error") or "phone_tool_failed")
        # The phone's own words must never read as the relay's "never reached the phone".
        code = re.match(r"\[([A-Z][A-Z0-9_]*)\]", msg)
        raise RuntimeError(_error_text(f"phone: {msg}" if code and code.group(1) in REFUSED_BEFORE_PHONE_CODES else msg))
    raw = reply.get("result")
    result = {"items": raw} if isinstance(raw, list) else dict(raw) if isinstance(raw, dict) else {"result": raw}
    # Only the reply's own flag says the owner shows codes to the AI: one inside the result is the result's data.
    result.pop("_otp_visible", None)
    if device_name:
        result["_device"] = device_name
    return result, reply.get("otp_visible") is True


def is_image_result(tool: str, result) -> bool:
    """A screenshot or an image file, which goes to the AI as the image itself."""
    return (tool in ("screenshot", "virtual_screen_screenshot", "get_file") and isinstance(result, dict)
            and isinstance(result.get("base64"), str) and isinstance(result.get("mime"), str)
            and result["mime"].startswith("image/"))


def clean_phone_result(tool: str, args: dict, result: dict, otp_visible: bool = False) -> dict:
    """Removes control tokens from a phone result and, where it may hold one, verification codes (unless the owner
    chose to show them). An image is left as it is, since masking a run of digits in its data would break it; the
    fields that come with it are always scrubbed, as on the official relays."""
    if is_image_result(tool, result):
        meta = sanitize_untrusted_data({k: v for k, v in result.items() if k != "base64"}, scrub_otp=not otp_visible)
        return {**meta, "base64": result["base64"]}
    return sanitize_untrusted_data(result, scrub_otp=not otp_visible and needs_otp_scrub(tool, args, result))


def adapt_tool_for_app_version(tool: str, args: dict, app_version_code) -> str:
    """The name under which to send a call to the connected app build. Builds before
    CLICK_BY_TARGET_MIN_VERSION_CODE click by text or by id/description only through `click_text` and `click_node`,
    which take the same arguments. Those builds do not report their version, so an unknown version (0) counts as
    old; current builds still accept both tools. The target order (text, then id/desc, then `i`) is the app's own."""
    if tool != "click" or _number(app_version_code) >= CLICK_BY_TARGET_MIN_VERSION_CODE:
        return tool
    if isinstance(args.get("sequence"), list) and args["sequence"]:
        return tool
    if isinstance(args.get("text"), str) and args["text"]:
        return "click_text"
    if any(isinstance(args.get(k), str) and args[k] for k in ("id", "desc")):
        return "click_node"
    return tool


def assert_app_runs_feature(tool: str, args: dict, app_version_code) -> None:
    """Refuses, before anything is counted, a call that an app before 1.2.19 refuses on a self-hosted relay itself
    (the official relays' rule for their Lite plan, which such an app applies here): the virtual screen, batches and
    scripts, and the arguments that put several actions or a compact screenshot into one call."""
    if _number(app_version_code) >= ALL_FEATURES_MIN_VERSION_CODE:
        return

    def given(v) -> bool:
        return v is not None and str(v).strip() != ""

    display = args.get("display")
    if ((tool.startswith("virtual_screen_") and tool != "virtual_screen_status")
            or tool in ("batch_actions", "run_script")
            or (tool == "open_with_content" and ("" if display is None else str(display)).lower() == "virtual")):
        raise RuntimeError(APP_TOO_OLD_FOR_FEATURE_MSG)
    if (given(args.get("shot_id")) or given(args.get("submit_text"))
            or any(isinstance(args.get(k), list) and len(args[k]) > 0 for k in ("sequence", "points"))):
        raise RuntimeError(APP_TOO_OLD_DROP_ARGS_MSG)


def args_for_phone(tool: str, args: dict) -> dict:
    """The arguments under names every app build reads: older builds read an SMS sender only as `from`, and
    put_file's data only as `base64`; current builds read both names."""
    if tool == "read_sms" and args.get("sender") is not None and "from" not in args:
        return {**args, "from": args["sender"]}
    if tool == "put_file" and "base64_data" in args and "base64" not in args:
        out = dict(args)
        out["base64"] = out.pop("base64_data")
        return out
    return args


# Calls that may take longer than the usual 150 s: installing an app, a shell command and a script. A relay may
# wait less long (the official relays answer an encrypted call within 180 s).
_CALL_TIMEOUTS = {"install_apk": 600.0, "shell": 180.0, "run_script": 180.0}


def _json_text(obj, compact: bool = False) -> TextContent:
    if compact:
        return TextContent(type="text", text=json.dumps(obj, ensure_ascii=False, separators=(",", ":")))
    return TextContent(type="text", text=json.dumps(obj, ensure_ascii=False, indent=2))


def _protocol_version(context) -> str | None:
    """The MCP revision of the request a tool call came in, or None when it is called without one."""
    try:
        return context.request_context.protocol_version
    except (AttributeError, ValueError):
        return None


class PhoneMCPServer(MCPServer):
    """An MCP server offering the phone tools exactly as the official relays do: the same names (a newer name and the
    original both work), descriptions, arguments and annotations. A call is passed on to the phone with its arguments
    as given, after the argument firewall; the phone app does the work.

    `call_phone(tool, args, device=, timeout=)` sends one call and returns the cleaned result (a dict);
    `list_devices()` returns the phones; `get_events(since_seq, wait_seconds)` returns new notification events.
    With `directory_mode`, the tools in DIRECTORY_EXCLUDED_TOOLS are neither listed nor callable."""

    def __init__(self, name: str, *, instructions: str, call_phone: Callable[..., Awaitable[dict]],
                 list_devices: Callable[[], Awaitable[list]], get_events: Callable[[int, float], Awaitable[dict]],
                 directory_mode: bool = False):
        super().__init__(name, instructions=instructions)
        self._call_phone = call_phone
        self._list_devices = list_devices
        self._get_events = get_events
        self._directory_mode = directory_mode

    def _offers(self, tool: dict | None) -> bool:
        return tool is not None and not (self._directory_mode and tool.get("directoryExcluded"))

    async def list_tools(self, protocol_version: str | None = None) -> list[Tool]:
        """The tools; on an MCP revision that knows structured output, with the output schemas the relay has."""
        structured = protocol_version in STRUCTURED_OUTPUT_VERSIONS
        return [
            Tool(name=t.get("listAs") or t["name"], description=t["description"], input_schema=t["inputSchema"],
                 annotations=TOOL_ANNOTATIONS[t["name"]],
                 **({"output_schema": OUTPUT_SCHEMAS[t["name"]]} if structured and t["name"] in OUTPUT_SCHEMAS else {}))
            for t in MCP_TOOLS if self._offers(t) and not t.get("hidden")
        ]

    async def _handle_list_tools(self, ctx, params) -> ListToolsResult:
        # The SDK's own handler asks list_tools() without the request: this one passes on the request's MCP revision.
        return ListToolsResult(tools=await self.list_tools(ctx.protocol_version))

    async def call_tool(self, name: str, arguments: dict, context=None) -> CallToolResult:
        tool = resolve_tool_name(name)
        if not self._offers(TOOL_MAP.get(tool)):
            raise MCPError(INVALID_PARAMS, f"Unknown tool: {name}")
        args = arguments if isinstance(arguments, dict) else {}
        try:
            if tool == "list_devices":
                # The relay builds this result itself, so a client on a revision that knows structured output gets
                # the same object as structuredContent too.
                listed = {"devices": await self._list_devices()}
                structured = {"structured_content": listed} if _protocol_version(context) in STRUCTURED_OUTPUT_VERSIONS else {}
                return CallToolResult(content=[_json_text(listed)], **structured)
            return CallToolResult(content=await self._run(tool, args))
        except ToolError:
            raise
        except (TimeoutError, asyncio.TimeoutError) as e:
            raise ToolError(_error_text(str(e) or PHONE_TIMEOUT_MSG)) from e
        except _EXPOSED_ERRORS as e:
            raise ToolError(_error_text(str(e) or type(e).__name__)) from e
        except Exception as e:
            log.exception("Tool %r raised an unexpected exception", tool)
            raise ToolError("The tool failed. / 工具執行失敗") from e

    async def _run(self, tool: str, args: dict) -> list:
        if tool == "get_events":
            since = int(_number(args.get("since_seq")))
            wait = min(max(0.0, _number(args.get("wait_seconds"))), 30.0)
            return [_json_text(await self._get_events(since, wait))]
        device = args.get("device") if isinstance(args.get("device"), str) else None
        call_args = {k: v for k, v in args.items() if k != "device"}
        shot = tool in ("screenshot", "virtual_screen_screenshot")
        # The relay states the default, since the phone folds blank bands only when asked.
        if shot and call_args.get("compact") is None:
            call_args["compact"] = True
        result = await self._call_phone(tool, call_args, device=device, timeout=_CALL_TIMEOUTS.get(tool, 150.0))
        # Asked for the compact image and the phone sent a plain one: say so, since the tools tell the AI to tap by
        # image position.
        if (shot and call_args.get("compact") is True and isinstance(result.get("base64"), str)
                and not (isinstance(result.get("shot_id"), str) and result["shot_id"])):
            result["_notice"] = NO_SHOT_ID_NOTICE
        if is_image_result(tool, result):
            meta = {k: v for k, v in result.items() if k != "base64"}
            content: list = [ImageContent(type="image", data=result["base64"], mime_type=result["mime"])]
            if meta:
                content.append(_json_text(meta, compact=True))
            return content
        return [_json_text(result)]
