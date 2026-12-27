"""Shared MCP defense-in-depth primitives and complete tool registration for both
`multi_relay.py` (remote MCP) and `local_proxy.py` (local E2EE MCP proxy).

Centralizes:
- SSRF / USSD / Bidi argument firewall
- LLM control-token & precision OTP scrubbing (avoids false positives on order/tracking codes)
- Accurate UI-mutating tool list matching the Android app's actual tool names
- Complete registration of all Android-implemented MCP tools so remote and local clients stay in sync
"""
from __future__ import annotations

import base64
import ipaddress
import re
import unicodedata
import asyncio
import functools
import inspect
import socket
from typing import Awaitable, Callable
from urllib.parse import urlsplit

from mcp.server.mcpserver import MCPServer, Image
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations


# Exceptions the tools raise on purpose, with a message meant for the AI (refusals,
# bad arguments, timeouts). mcp 2 hides the text of anything that is not a ToolError,
# so these are re-raised as ToolError; any other exception stays hidden.
_EXPOSED_ERRORS = (ValueError, RuntimeError, PermissionError, TimeoutError, asyncio.TimeoutError)


def expose_tool_errors(fn):
    """Wraps a tool so its deliberate error messages reach the AI under mcp 2."""
    if inspect.iscoroutinefunction(fn):
        @functools.wraps(fn)
        async def _async(*args, **kwargs):
            try:
                return await fn(*args, **kwargs)
            except ToolError:
                raise
            except _EXPOSED_ERRORS as e:
                raise ToolError(str(e) or type(e).__name__) from e
        return _async

    @functools.wraps(fn)
    def _sync(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except ToolError:
            raise
        except _EXPOSED_ERRORS as e:
            raise ToolError(str(e) or type(e).__name__) from e
    return _sync


def _ann(
    title: str,
    *,
    read_only: bool = False,
    destructive: bool = False,
    idempotent: bool = False,
    open_world: bool = False,
) -> ToolAnnotations:
    return ToolAnnotations(
        title=title,
        readOnlyHint=read_only,
        destructiveHint=destructive,
        idempotentHint=idempotent,
        openWorldHint=open_world,
    )


# High-risk / general-purpose tools excluded from the curated public Directory endpoint (`/mcp`).
# Full personal endpoints (`/u/<slug>/mcp` and local E2EE proxy) keep all tools.
DIRECTORY_EXCLUDED_TOOLS: frozenset[str] = frozenset({
    "shell", "shell_status", "install_apk", "reboot", "toggle",
    "batch_actions", "save_script", "list_scripts", "delete_script",
    "run_script", "schedule_script", "list_schedules", "cancel_schedule",
    "download_url", "put_file", "record_screen", "stop_recording",
    "network_connections",
})

# Authoritative MCP ToolAnnotations for every PalmRelay tool (required for Claude Connectors Directory).
TOOL_ANNOTATIONS: dict[str, ToolAnnotations] = {
    # Core status & read-only tools
    "list_devices": _ann("List Connected Phones", read_only=True, idempotent=True),
    "phone_status": _ann("Get Phone Status", read_only=True, idempotent=True),
    "list_notifications": _ann("List Notifications", read_only=True, idempotent=True),
    "notification_history": _ann("Read Notification History", read_only=True, idempotent=True),
    "get_events": _ann("Get Notification Events", read_only=True),
    "read_screen": _ann("Read Screen UI Tree", read_only=True, idempotent=True),
    "read_list": _ann("Read Scrollable List", read_only=True),
    "screenshot": _ann("Capture Screen Image", read_only=True, idempotent=True),
    "list_apps": _ann("List Installed Apps", read_only=True, idempotent=True),
    "read_sms": _ann("Read Recent SMS", read_only=True, idempotent=True),
    "call_log": _ann("Read Call Log", read_only=True, idempotent=True),
    "search_contacts": _ann("Search Contacts", read_only=True, idempotent=True),
    "list_files": _ann("List Phone Files", read_only=True, idempotent=True),
    "get_file": _ann("Read Phone File", read_only=True, idempotent=True),
    "get_location": _ann("Get Phone Location", read_only=True, idempotent=True),
    "read_clipboard": _ann("Read Clipboard", read_only=True, idempotent=True),
    "list_events": _ann("List Calendar Events", read_only=True, idempotent=True),
    "read_sensors": _ann("Read Device Sensors", read_only=True, idempotent=True),
    "network_info": _ann("Get Network Info", read_only=True, idempotent=True),
    "app_traffic": _ann("Get App Data Usage", read_only=True, idempotent=True),
    "network_connections": _ann("List Network Connections", read_only=True, idempotent=True),
    "shell_status": _ann("Get Wireless ADB Status", read_only=True, idempotent=True),
    "get_action_log": _ann("Get Recent Action Log", read_only=True, idempotent=True),
    "list_scripts": _ann("List Saved Scripts", read_only=True, idempotent=True),
    "list_schedules": _ann("List Scheduled Scripts", read_only=True, idempotent=True),
    "virtual_screen_status": _ann("Get Virtual Screen Status", read_only=True, idempotent=True),
    "virtual_screen_read_screen": _ann("Read Virtual Screen UI", read_only=True, idempotent=True),
    "virtual_screen_screenshot": _ann("Capture Virtual Screen Image", read_only=True, idempotent=True),
    # UI interaction & navigation (non-destructive local device state changes)
    "click": _ann("Click UI Element"),
    "click_text": _ann("Click Element by Text"),
    "click_node": _ann("Click Element by ID or Description"),
    "double_tap": _ann("Double-Tap Screen"),
    "long_press": _ann("Long-Press Screen"),
    "tap": _ann("Tap Screen Coordinates"),
    "type_text": _ann("Type Text into Field"),
    "edit_key": _ann("Send Text Editing Key"),
    "swipe": _ann("Swipe Screen"),
    "drag": _ann("Drag on Screen"),
    "pinch": _ann("Pinch to Zoom"),
    "scroll_to": _ann("Scroll Until Text Appears"),
    "press": _ann("Press System Button"),
    "wait_for": _ann("Wait for Screen Element", read_only=True),
    "open_app": _ann("Open Android App"),
    "go_to": _ann("Open App Page or Chat"),
    "open_url": _ann("Open URL on Phone", open_world=True),
    "open_and_wait": _ann("Open App or URL and Wait", open_world=True),
    # Calendar, alarms, device controls
    "add_event": _ann("Add Calendar Event"),
    "set_alarm": _ann("Set Alarm"),
    "set_timer": _ann("Set Timer"),
    "wake_screen": _ann("Wake Phone Screen", idempotent=True),
    "brightness": _ann("Set Screen Brightness", idempotent=True),
    "set_volume": _ann("Set Device Volume", idempotent=True),
    "dnd": _ann("Set Do Not Disturb Mode", idempotent=True),
    "torch": _ann("Toggle Flashlight", idempotent=True),
    "media_key": _ann("Send Media Playback Key"),
    "speak": _ann("Speak Text Aloud"),
    "set_clipboard": _ann("Set Clipboard Text", idempotent=True),
    # Virtual screen controls (Plus / Pro)
    "virtual_screen_start": _ann("Start Background Virtual Screen", idempotent=True),
    "virtual_screen_stop": _ann("Stop Background Virtual Screen", idempotent=True),
    "virtual_screen_open_app": _ann("Open App on Virtual Screen"),
    "virtual_screen_tap": _ann("Tap on Virtual Screen"),
    "virtual_screen_swipe": _ann("Swipe on Virtual Screen"),
    "virtual_screen_type_text": _ann("Type Text on Virtual Screen"),
    "virtual_screen_press": _ann("Press Key on Virtual Screen"),
    # Destructive / external-impact tools (phone owner confirmation enforced on device)
    "reply_notification": _ann("Reply to Notification", destructive=True, open_world=True),
    "clear_notifications": _ann("Dismiss Notifications", destructive=True),
    "send_sms": _ann("Send SMS Message", destructive=True, open_world=True),
    "call_phone": _ann("Place Phone Call", destructive=True, open_world=True),
    # Full-mode only (excluded from curated Directory `/mcp`)
    "batch_actions": _ann("Run Batch UI Actions", destructive=True),
    "download_url": _ann("Download File from URL", destructive=True, open_world=True),
    "put_file": _ann("Write File to Phone", destructive=True),
    "install_apk": _ann("Install Android APK", destructive=True, open_world=True),
    "record_screen": _ann("Start Screen Recording", destructive=True),
    "stop_recording": _ann("Stop Screen Recording", idempotent=True),
    "shell": _ann("Run ADB Shell Command", destructive=True),
    "toggle": _ann("Toggle System Radio", destructive=True),
    "reboot": _ann("Reboot Phone", destructive=True),
    "save_script": _ann("Save Automation Script"),
    "delete_script": _ann("Delete Automation Script", destructive=True),
    "run_script": _ann("Run Automation Script", destructive=True),
    "schedule_script": _ann("Schedule Automation Script"),
    "cancel_schedule": _ann("Cancel Scheduled Script", destructive=True),
}

HIGH_RISK_TOOLS = {
    "shell", "install_apk", "send_sms", "call_phone",
    "reply_notification", "run_script", "schedule_script", "reboot",
}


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
URL_ARG_TOOLS = {
    "install_apk": "url",
    "download_url": "url",
    "open_url": "url",
    "open_and_wait": "url",
    "go_to": "uri",
}
PHONE_NUM_TOOLS = {"call_phone": "number", "send_sms": "to"}
UI_MUTATING_TOOLS = {
    "click", "click_text", "click_node", "type_text", "edit_key",
    "tap", "double_tap", "long_press", "swipe", "drag", "pinch", "scroll_to",
    "press", "open_app", "go_to", "open_url", "open_and_wait",
    "batch_actions", "run_script",
}
OTP_SCRUB_TOOLS = frozenset({
    "list_notifications", "notification_history", "read_sms", "read_screen", "read_list",
    "read_clipboard", "virtual_screen_read_screen", "shell", "get_file",
})

# Invisible format characters (zero-width spaces, U+2063 invisible separator, word joiner, bidi marks…)
# that can split a verification code so it no longer looks like one.
_ZERO_WIDTH_RE = re.compile(
    "[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e"
    "\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb]"
)
_LLM_CONTROL_RE = re.compile(
    r"(?:<\|(?:im_start|im_end|system|user|assistant|endoftext|tool_call|tool_response)\|>|\[/?INST\]|<<SYS>>|<</SYS>>|</SYS>>)",
    re.IGNORECASE,
)
_BIDI_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c\x00]")
# A code-like number. Not the coordinates read_screen appends ("@871,1650"), which must stay usable.
_OTP_DIGITS_RE = re.compile(
    r"(?<![\d@])(?<!@\d,)(?<!@\d\d,)(?<!@\d\d\d,)(?<!@\d\d\d\d,)(?<!@\d\d\d\d\d,)"
    r"(?:\d{4}[\s\-]\d{4}|\d{4,10}|\d{3}[\s\-]\d{3,4}|(?:\d[\s\-]){3,7}\d|(?:\d{2}[\s\-]){2,3}\d{2}|[A-Za-z]{1,3}[\-\s]?\d{4,8})(?!\d)"
)
OTP_MASK = "[REDACTED-OTP]"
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


def _check_ip_blocked(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if (
        ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
        or ip.is_reserved or ip.is_unspecified
        or ip in ipaddress.ip_network("100.64.0.0/10")
        or (isinstance(ip, ipaddress.IPv6Address) and (
            ip in ipaddress.ip_network("64:ff9b::/96")       # NAT64 well-known prefix
            or ip in ipaddress.ip_network("64:ff9b:1::/48")  # NAT64 local-use prefix (RFC 8215), BE-11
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
    u = urlsplit(url)
    allowed_schemes = ("https", "http") if allow_http else ("https",)
    if u.scheme.lower() not in allowed_schemes or not u.hostname:
        raise ValueError(f"URL must use {'http(s)' if allow_http else 'https'}")
    if u.username is not None or u.password is not None:
        raise ValueError("URL userinfo is not allowed")
    host = unicodedata.normalize("NFKC", u.hostname).replace("\u3002", ".").replace("\uff0e", ".").replace("\uff61", ".").lower().strip("[]").rstrip(".")
    if not host or host in ("localhost", "metadata.google.internal", "metadata.goog", "metadata", "100.100.100.200") or host.endswith((".localhost", ".local", ".internal")):
        raise ValueError("internal host is blocked (SSRF protection)")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        _check_ip_blocked(ip)
        return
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
_EMBEDDED_IP_RE = re.compile(r"(?:^|[.-])(\d{1,3})[.-](\d{1,3})[.-](\d{1,3})[.-](\d{1,3})(?=[.-]|$)")
_HEX_IP_DOMAINS_RE = re.compile(r"(^|\.)(nip\.io|sslip\.io|xip\.io|traefik\.me|localtls\.com)$")


def _assert_no_embedded_private_ip(host: str) -> None:
    """Wildcard DNS names that resolve to the address inside them (127.0.0.1.nip.io, 10-0-0-1.sslip.io,
    7f000001.nip.io) are refused when that address is private; the phone also resolves names itself."""
    if any(host == d or host.endswith("." + d) for d in _LOOPBACK_DOMAINS):
        raise ValueError("host resolves to this machine (SSRF protection)")
    for m in _EMBEDDED_IP_RE.finditer(host):
        n = [int(x) for x in m.groups()]
        if all(x <= 255 for x in n):
            _check_ip_blocked(ipaddress.IPv4Address(".".join(map(str, n))))
    if _HEX_IP_DOMAINS_RE.search(host):
        for lbl in host.split("."):
            hx = re.fullmatch(r"(?:.*-)?([0-9a-f]{8})", lbl, re.I)
            if hx and re.search(r"[0-9]", hx.group(1)):
                _check_ip_blocked(ipaddress.IPv4Address(int(hx.group(1), 16)))
            if "--" in lbl or lbl.count("-") == 7:
                cand_v6 = lbl.replace("-", ":")
                if re.fullmatch(r"[0-9a-f:]+", cand_v6, re.I):
                    try:
                        _check_ip_blocked(ipaddress.IPv6Address(cand_v6))
                    except ValueError as e:
                        if "SSRF" in str(e):
                            raise


def _validate_tg_uri(uri: str) -> None:
    if not isinstance(uri, str) or not uri or len(uri) > 512 or "\\" in uri:
        raise ValueError("invalid tg:// URI")
    if any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in uri):
        raise ValueError("invalid tg:// URI")
    u = urlsplit(uri)
    if u.scheme.lower() != "tg" or u.username is not None or u.password is not None:
        raise ValueError("invalid tg:// URI")


def _validate_mediastore_uri(uri) -> None:
    """get_file reads MediaStore items only (what list_files returns): never file://, another app's content
    provider or a raw path. Same rule as validateMediaStoreUri in the TypeScript relays (BE-11)."""
    if (not isinstance(uri, str) or not uri or len(uri) > 2048 or "\\" in uri
            or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in uri)
            or not uri.lower().startswith("content://media/")):
        raise ValueError("get_file uri must be a MediaStore content://media/ URI")


# put_file may name one of the phone's standard public folders, never a path (BE-11).
PUT_FILE_FOLDERS = ("Download", "Documents", "Pictures", "Movies", "Music")
_PUT_FILE_FOLDER_BY_LOWER = {f.lower(): f for f in PUT_FILE_FOLDERS}


def _validate_put_file_folder(folder) -> str:
    canonical = _PUT_FILE_FOLDER_BY_LOWER.get(folder.strip().lower()) if isinstance(folder, str) else None
    if canonical is None:
        raise ValueError(
            "put_file folder must be one of " + ", ".join(PUT_FILE_FOLDERS)
            + " (a folder name only: no path, no '/', '\\' or '..')"
        )
    return canonical


def _sanitize_nested_steps(steps, _depth: int = 0) -> list:
    if not isinstance(steps, list):
        return steps
    if _depth >= 3:
        raise ValueError("nested steps exceed maximum depth")
    if len(steps) > 50:
        raise ValueError("too many steps (maximum 50)")
    out = []
    for step in steps:
        if not isinstance(step, dict):
            out.append(step)
            continue
        stype = str(step.get("type") or "").strip()
        if stype in ("batch_actions", "save_script", "run_script"):
            raise ValueError(f"nested {stype} is not allowed inside steps")
        cleaned_step = enforce_argument_firewall(stype, step, _depth=_depth + 1)
        # Also guard raw url/uri fields even if step type is unknown or aliased
        for k in ("url", "uri"):
            val = cleaned_step.get(k)
            if isinstance(val, str) and val:
                if stype == "go_to" and k == "uri" and val.lower().startswith("tg://"):
                    _validate_tg_uri(val)
                elif stype == "get_file" and k == "uri":
                    # Already enforced by enforce_argument_firewall(stype, ...) above; repeated so this branch
                    # stays fail-closed on its own and a MediaStore URI never reaches the http(s) check below.
                    _validate_mediastore_uri(val)
                elif stype == "install_apk" and k == "uri" and val.lower().startswith("content://"):
                    if len(val) > 2048 or "\\" in val or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in val):
                        raise ValueError("invalid content:// URI")
                else:
                    validate_safe_external_url(val, allow_http=(stype in ("open_url", "open_and_wait", "go_to")))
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


def enforce_argument_firewall(tool: str, args: dict, _depth: int = 0) -> dict:
    """Applies Bidi stripping, size bounds, SSRF checks, and USSD/MMI phone-number blocking."""
    if _depth > 3:
        raise ValueError("nested steps exceed maximum depth")
    clean_args = {k: _strip_bidi_deep(v, str(k), 0) for k, v in (args or {}).items()}

    if tool in ("batch_actions", "save_script") and isinstance(clean_args.get("steps"), list):
        clean_args["steps"] = _sanitize_nested_steps(clean_args["steps"], _depth=_depth)

    if tool in URL_ARG_TOOLS:
        url_key = URL_ARG_TOOLS[tool]
        u_val = clean_args.get(url_key)
        if u_val:
            if tool == "go_to" and str(u_val).lower().startswith("tg://"):
                _validate_tg_uri(str(u_val))
            else:
                validate_safe_external_url(u_val, allow_http=(tool in ("open_url", "open_and_wait", "go_to")))

    if tool == "install_apk":
        apk_uri = clean_args.get("uri")
        if isinstance(apk_uri, str) and apk_uri:
            if apk_uri.lower().startswith("content://"):
                if len(apk_uri) > 2048 or "\\" in apk_uri or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in apk_uri):
                    raise ValueError("invalid content:// URI")
            else:
                validate_safe_external_url(apk_uri, allow_http=False)

    if tool == "get_file":
        # BE-11: checked here for the top-level tool and, through _sanitize_nested_steps, for batch steps.
        _validate_mediastore_uri(clean_args.get("uri"))

    if tool == "put_file" and clean_args.get("folder") not in (None, ""):
        clean_args["folder"] = _validate_put_file_folder(clean_args["folder"])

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


# Digits folded to ASCII before _OTP_DIGITS_RE runs (BE-26), the same set as cleanInvisible in the TypeScript
# relays: fullwidth and mathematical (bold, double-struck, sans-serif, monospace) digits, whose NFKC form is 0-9,
# plus Arabic-Indic and Extended Arabic-Indic (Persian) digits. The code keys below are ASCII-only, so without
# this a code written in those digits was not matched against the lines around it.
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


_SPLIT_4X4_RE = re.compile(r"^(\d{4})[\s\-](\d{4})$")


def _otp_key(s: str) -> str:
    """A code without separators and without a letter prefix ("G-123456" and "is 123456" are both "123456")."""
    s = re.sub(r"^[A-Za-z]{1,3}[\-\s]?(?=\d)", "", s)
    return re.sub(r"[^0-9A-Za-z]", "", s).lower()


def _add_otp_key(raw: str, codes: set) -> None:
    codes.add(_otp_key(raw))
    sp = _SPLIT_4X4_RE.match(raw)
    if sp:
        codes.add(sp.group(1))
        codes.add(sp.group(2))


def _mask_match(m: str) -> str:
    """Masks the digits and keeps a letter prefix, so "code is 123456" reads "code is [REDACTED-OTP]"."""
    p = re.match(r"^[A-Za-z]{1,3}[\-\s]?(?=\d)", m)
    return (p.group(0) if p else "") + OTP_MASK


def _has_otp_word(s: str) -> bool:
    return bool(_OTP_WORDS_RE.search(unicodedata.normalize("NFKC", s)))


def _line_code(line: str) -> str | None:
    """The code when a screen line holds little else ("[3] 482 913 @540,1200"), otherwise None."""
    bare = re.sub(r"^\s*\[\d+\]\s*", "", line)
    bare = re.sub(r"\s@\d+,\d+.*$", "", bare)
    bare = re.sub(r"\s[#{«].*$", "", bare).strip()
    m = _OTP_DIGITS_RE.search(bare)
    if not m:
        return None
    code = re.sub(r"[\s\-]", "", m.group(0))
    # 4 to 8 characters and most of the line: a code, not a phone number or an order total.
    return _otp_key(code) if len(code) <= 8 and len(code) * 4 >= len(re.sub(r"\s", "", bare)) * 3 else None


def _collect_otp_codes(obj, codes: set, depth: int = 0) -> None:
    """Numbers on a line naming a code, a lone number within two lines of one, and numbers in a record naming a code."""
    if depth > 20:
        return
    if isinstance(obj, str):
        lines = _clean_invisible(obj).split("\n")
        for i, line in enumerate(lines):
            if not _has_otp_word(line):
                continue
            for m in _OTP_DIGITS_RE.finditer(line):
                _add_otp_key(m.group(0), codes)
            for j in range(max(0, i - 2), min(len(lines), i + 3)):
                if j != i:
                    c = _line_code(lines[j])
                    if c:
                        codes.add(c)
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
                    txt = "" if is_msg_rec else _clean_invisible(_extract_dict_text(v)).strip()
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
                            c = _line_code(node_texts[j])
                            if c:
                                codes.add(c)
    elif isinstance(obj, dict):
        if _has_otp_word(_clean_invisible(_extract_dict_text(obj))):
            for k in _OTP_INSPECT_KEYS + ("header", "subject"):
                v = obj.get(k)
                parts = [v] if isinstance(v, str) else [x for x in v if isinstance(x, str)] if isinstance(v, list) else []
                for p in parts:
                    for m in _OTP_DIGITS_RE.finditer(_clean_invisible(p)):
                        _add_otp_key(m.group(0), codes)
        for v in obj.values():
            _collect_otp_codes(v, codes, depth + 1)


def _mask_otp(s: str, codes: set) -> str:
    def _repl(m, own: bool) -> str:
        raw = m.group(0)
        if own or _otp_key(raw) in codes:
            return _mask_match(raw)
        sp = _SPLIT_4X4_RE.match(raw)
        if sp:
            k1 = sp.group(1) in codes
            k2 = sp.group(2) in codes
            if k1 or k2:
                return f"{OTP_MASK if k1 else sp.group(1)}{raw[4]}{OTP_MASK if k2 else sp.group(2)}"
        return raw

    out = []
    for line in s.split("\n"):
        own = _has_otp_word(line)
        out.append(_OTP_DIGITS_RE.sub(lambda m, _own=own: _repl(m, _own), line))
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
    """Same rule as the TypeScript relays: reading tools, multi-step calls, and anything carrying screen text."""
    if tool in OTP_SCRUB_TOOLS or tool in ("batch_actions", "run_script", "click_text", "read_list"):
        return True
    if isinstance(args, dict) and (args.get("return_screen") or args.get("screen_text")):
        return True
    return isinstance(result, dict) and any(
        k in result for k in ("screen", "screen_text", "current_screen", "steps", "nodes", "candidates", "lines", "added", "changed", "removed")
    )


def register_extended_phone_tools(
    mcp: MCPServer,
    call_phone: Callable[..., Awaitable],
    require_plus: Callable[[], None] | None = None,
    directory_mode: bool = False,
    include_virtual_screen: bool = True,
) -> None:
    """Registers extended Android tools (and, unless include_virtual_screen=False, the virtual screen tools) on an MCPServer instance.

    Shared by both `multi_relay.py` and `local_proxy.py`. When `directory_mode=True` (used by
    the fixed public `/mcp` endpoint for Claude Connectors Directory), high-risk / general-purpose
    tools in `DIRECTORY_EXCLUDED_TOOLS` are omitted and every registered tool includes explicit
    MCP `ToolAnnotations`.
    """

    def _tool(fn):
        name = fn.__name__
        if directory_mode and name in DIRECTORY_EXCLUDED_TOOLS:
            return fn
        if not include_virtual_screen and name.startswith("virtual_screen_"):
            return fn
        ann = TOOL_ANNOTATIONS.get(name)
        return mcp.tool(name=name, annotations=ann)(expose_tool_errors(fn))

    def _check_plus() -> None:
        if require_plus is not None:
            require_plus()

    # ---- Extended UI & Gestures ----

    @_tool
    async def click_text(text: str, exact: bool = False, index: int | None = None,
                         regex: bool = False, return_screen: bool = True,
                         device: str | None = None) -> dict:
        """Click an element matching visible text."""
        a = {"text": text, "exact": exact, "regex": regex, "return_screen": return_screen}
        if index is not None:
            a["index"] = index
        return await call_phone("click_text", a, device=device)

    @_tool
    async def click_node(id: str | None = None, desc: str | None = None,
                         index: int | None = None, return_screen: bool = True,
                         device: str | None = None) -> dict:
        """Click an element by Android view resource id or content description."""
        a = {k: v for k, v in {"id": id, "desc": desc, "index": index, "return_screen": return_screen}.items() if v is not None}
        return await call_phone("click_node", a, device=device)

    @_tool
    async def double_tap(x: float | None = None, y: float | None = None,
                         i: int | None = None, return_screen: bool = True,
                         device: str | None = None) -> dict:
        """Double-tap screen coordinates (x, y) or element index i."""
        a = {k: v for k, v in {"x": x, "y": y, "i": i, "return_screen": return_screen}.items() if v is not None}
        return await call_phone("double_tap", a, device=device)

    @_tool
    async def long_press(x: float | None = None, y: float | None = None,
                         i: int | None = None, ms: int = 800, return_screen: bool = True,
                         device: str | None = None) -> dict:
        """Long-press coordinates (x, y) or element index i."""
        a = {k: v for k, v in {"x": x, "y": y, "i": i, "ms": ms, "return_screen": return_screen}.items() if v is not None}
        return await call_phone("long_press", a, device=device)

    @_tool
    async def swipe(x1: float, y1: float, x2: float, y2: float, ms: int = 300,
                    return_screen: bool = True, device: str | None = None) -> dict:
        """Swipe from (x1, y1) to (x2, y2)."""
        return await call_phone(
            "swipe",
            {"x1": x1, "y1": y1, "x2": x2, "y2": y2, "ms": max(50, min(int(ms), 5000)), "return_screen": return_screen},
            device=device,
        )

    @_tool
    async def drag(x1: float, y1: float, x2: float, y2: float, hold_ms: int = 600,
                   ms: int = 500, return_screen: bool = True, device: str | None = None) -> dict:
        """Hold and drag from (x1, y1) to (x2, y2)."""
        return await call_phone(
            "drag",
            {"x1": x1, "y1": y1, "x2": x2, "y2": y2, "hold_ms": hold_ms, "ms": ms, "return_screen": return_screen},
            device=device,
        )

    @_tool
    async def pinch(x: float, y: float, start_gap: float = 200.0, end_gap: float = 600.0,
                    ms: int = 400, return_screen: bool = True, device: str | None = None) -> dict:
        """Pinch-zoom centered at (x, y)."""
        return await call_phone(
            "pinch",
            {"x": x, "y": y, "start_gap": start_gap, "end_gap": end_gap, "ms": ms, "return_screen": return_screen},
            device=device,
        )

    @_tool
    async def scroll_to(text: str, direction: str = "down", max_scrolls: int = 10,
                        device: str | None = None) -> dict:
        """Scroll up or down until text appears on screen."""
        return await call_phone(
            "scroll_to",
            {"text": text, "direction": direction, "max_scrolls": max(1, min(int(max_scrolls), 30))},
            device=device,
        )

    @_tool
    async def press(button: str, return_screen: bool = True, device: str | None = None) -> dict:
        """Press a system navigation button (back, home, recents, notifications, quick_settings, lock)."""
        return await call_phone("press", {"button": button, "return_screen": return_screen}, device=device)

    @_tool
    async def edit_key(key: str, return_screen: bool = True, device: str | None = None) -> dict:
        """Send an editing key (backspace, enter, select_all, copy, paste, cut, clear) to the focused input."""
        return await call_phone("edit_key", {"key": key, "return_screen": return_screen}, device=device)

    @_tool
    async def read_list(max_scrolls: int = 15, device: str | None = None) -> dict:
        """Scroll through a list view and collect all visible text items."""
        return await call_phone("read_list", {"max_scrolls": max(1, min(int(max_scrolls), 30))}, device=device, timeout=60)

    @_tool
    async def wait_for(text: str | None = None, package: str | None = None,
                       timeout_ms: int = 10000, gone: bool = False, regex: bool = False,
                       device: str | None = None) -> dict:
        """Wait until text or an app package appears (or disappears when gone=True)."""
        a = {k: v for k, v in {
            "text": text, "package": package,
            "timeout_ms": max(500, min(int(timeout_ms), 30000)),
            "gone": gone, "regex": regex,
        }.items() if v is not None}
        return await call_phone("wait_for", a, device=device, timeout=45)

    @_tool
    async def batch_actions(steps: list[dict], stop_on_error: bool = True,
                            screenshot: bool = False, screen_text: bool = True,
                            max_width: int = 540, device: str | None = None) -> dict:
        """Run multiple UI steps sequentially in one round-trip.
        Returns updated screen text by default (set screenshot=True only when an image is needed)."""
        return await call_phone(
            "batch_actions",
            {
                "steps": steps[:30],
                "stop_on_error": stop_on_error,
                "screenshot": bool(screenshot),
                "screen_text": bool(screen_text),
                "max_width": max(240, min(int(max_width), 1080)),
            },
            device=device,
            timeout=120,
        )

    @_tool
    async def list_apps(device: str | None = None) -> dict:
        """List launchable installed apps on the phone (name & package)."""
        return await call_phone("list_apps", device=device)

    @_tool
    async def open_url(url: str, device: str | None = None) -> dict:
        """Open a safe external http(s) URL in the phone's browser."""
        return await call_phone("open_url", {"url": url}, device=device)

    @_tool
    async def open_and_wait(url: str | None = None, package: str | None = None,
                            timeout_ms: int = 8000, device: str | None = None) -> dict:
        """Open a URL or app package and wait for it to load."""
        a = {k: v for k, v in {"url": url, "package": package, "timeout_ms": timeout_ms}.items() if v is not None}
        return await call_phone("open_and_wait", a, device=device, timeout=45)

    # ---- Files, Media, Contacts, Location, Clipboard ----

    @_tool
    async def list_files(kind: str = "photos", limit: int = 20, device: str | None = None) -> dict:
        """List recent files on the phone (kind: photos, screenshots, downloads, videos, audio, documents)."""
        return await call_phone("list_files", {"kind": kind, "limit": max(1, min(int(limit), 200))}, device=device)

    @_tool
    async def get_file(uri: str, max_bytes: int = 5_000_000, max_width: int = 1600,
                       device: str | None = None):
        """Read a file from the phone by URI returned from list_files.
        Image files are returned directly as MCP Image content."""
        r = await call_phone(
            "get_file",
            {"uri": uri, "max_bytes": max(1, min(int(max_bytes), 10_000_000)), "max_width": max(240, min(int(max_width), 2400))},
            device=device,
        )
        if isinstance(r, dict) and r.get("base64"):
            mime = str(r.get("mime") or r.get("original_mime") or "").lower()
            if mime.startswith("image/"):
                fmt = "png" if "png" in mime else ("webp" if "webp" in mime else "jpeg")
                return Image(data=base64.b64decode(r["base64"]), format=fmt)
        return r

    @_tool
    async def put_file(name: str, base64_data: str, mime: str = "application/octet-stream",
                       folder: str = "Download", device: str | None = None) -> dict:
        """Save a base64-encoded file into the phone's Download/PalmRelay folder.
        `folder` takes a standard top-level folder name only (Download, Documents, Pictures, Movies, Music): no path."""
        return await call_phone(
            "put_file",
            {"name": name, "base64": base64_data, "mime": mime, "folder": folder},
            device=device,
        )

    @_tool
    async def get_location(device: str | None = None) -> dict:
        """Get the phone's current GPS/network location."""
        return await call_phone("get_location", device=device)

    @_tool
    async def search_contacts(query: str, limit: int = 10, device: str | None = None) -> dict:
        """Search contacts by name or part of a name."""
        return await call_phone("search_contacts", {"query": query, "limit": max(1, min(int(limit), 50))}, device=device)

    @_tool
    async def call_log(limit: int = 20, device: str | None = None) -> dict:
        """Read recent call log entries."""
        return await call_phone("call_log", {"limit": max(1, min(int(limit), 200))}, device=device)

    @_tool
    async def read_clipboard(device: str | None = None) -> dict:
        """Read current clipboard text (refused while locked or on protected apps)."""
        return await call_phone("read_clipboard", device=device)

    @_tool
    async def set_clipboard(text: str, device: str | None = None) -> dict:
        """Write text to the phone clipboard."""
        return await call_phone("set_clipboard", {"text": text}, device=device)

    @_tool
    async def clear_notifications(key: str | None = None, device: str | None = None) -> dict:
        """Dismiss one notification by key, or all dismissible notifications if omitted."""
        a = {"key": key} if key is not None else {}
        return await call_phone("clear_notifications", a, device=device)

    # ---- Calendar, Alarms, Timers, System Controls & Sensors ----

    @_tool
    async def list_events(days: int = 7, query: str = "", device: str | None = None) -> dict:
        """List upcoming calendar events."""
        return await call_phone("list_events", {"days": max(1, min(int(days), 365)), "query": query}, device=device)

    @_tool
    async def add_event(title: str, start: int, end: int, all_day: bool = False,
                        location: str = "", note: str = "", device: str | None = None) -> dict:
        """Add a calendar event (start/end are Unix epoch milliseconds)."""
        return await call_phone(
            "add_event",
            {"title": title, "start": start, "end": end, "all_day": all_day, "location": location, "note": note},
            device=device,
        )

    @_tool
    async def set_alarm(hour: int, minute: int, label: str = "", device: str | None = None) -> dict:
        """Set an alarm on the phone."""
        return await call_phone("set_alarm", {"hour": hour, "minute": minute, "label": label}, device=device)

    @_tool
    async def set_timer(seconds: int, label: str = "", device: str | None = None) -> dict:
        """Set a countdown timer on the phone."""
        return await call_phone("set_timer", {"seconds": max(1, int(seconds)), "label": label}, device=device)

    @_tool
    async def wake_screen(device: str | None = None) -> dict:
        """Wake the phone display."""
        return await call_phone("wake_screen", device=device)

    @_tool
    async def brightness(percent: int, device: str | None = None) -> dict:
        """Adjust screen brightness (0-100)."""
        return await call_phone("brightness", {"percent": max(0, min(int(percent), 100))}, device=device)

    @_tool
    async def set_volume(stream: str = "music", percent: int = 50, device: str | None = None) -> dict:
        """Set volume for a stream (music, ring, alarm, notification, call)."""
        return await call_phone("set_volume", {"stream": stream, "percent": max(0, min(int(percent), 100))}, device=device)

    @_tool
    async def dnd(mode: str, device: str | None = None) -> dict:
        """Set Do Not Disturb mode (off, priority, alarms, silent / total_silence)."""
        return await call_phone("dnd", {"mode": mode}, device=device)

    @_tool
    async def torch(on: bool = True, device: str | None = None) -> dict:
        """Turn the flashlight on or off."""
        return await call_phone("torch", {"on": on}, device=device)

    @_tool
    async def media_key(key: str, device: str | None = None) -> dict:
        """Send a media key (play_pause, play, pause, next, previous, stop)."""
        return await call_phone("media_key", {"key": key}, device=device)

    @_tool
    async def speak(text: str, lang: str | None = None, device: str | None = None) -> dict:
        """Say `text` aloud through the phone's speaker (text-to-speech), in the phone's language unless `lang`
        (e.g. "en", "zh-TW") is given."""
        args = {"text": text}
        if lang:
            args["lang"] = lang
        return await call_phone("speak", args, device=device)

    @_tool
    async def read_sensors(sensors: list[str] | None = None, device: str | None = None) -> dict:
        """Read phone sensors (e.g. steps / step_counter, light, accelerometer, gyroscope, proximity, pressure, magnetic, gravity, rotation)."""
        return await call_phone("read_sensors", {"sensors": sensors or []}, device=device)

    @_tool
    async def network_info(device: str | None = None) -> dict:
        """Inspect active Wi-Fi/cellular network info."""
        return await call_phone("network_info", device=device)

    @_tool
    async def app_traffic(hours: int = 24, limit: int = 15, device: str | None = None) -> dict:
        """Inspect per-app network traffic usage."""
        return await call_phone("app_traffic", {"hours": max(1, min(int(hours), 720)), "limit": max(1, min(int(limit), 50))}, device=device)

    @_tool
    async def network_connections(device: str | None = None) -> dict:
        """Inspect active TCP sockets via built-in ADB shell."""
        return await call_phone("network_connections", device=device)

    @_tool
    async def record_screen(seconds: int = 30, device: str | None = None) -> dict:
        """Start screen recording (aborts & deletes immediately if locked, entering a protected app, or while a password or PIN field or a verification code is on screen; do not retry until it is gone)."""
        return await call_phone("record_screen", {"seconds": max(1, min(int(seconds), 180))}, device=device)

    @_tool
    async def stop_recording(device: str | None = None) -> dict:
        """Stop an active screen recording."""
        return await call_phone("stop_recording", device=device)

    @_tool
    async def shell_status(device: str | None = None) -> dict:
        """Check pairing and connection status of the built-in wireless ADB shell."""
        return await call_phone("shell_status", device=device)

    @_tool
    async def toggle(what: str, on: bool, device: str | None = None) -> dict:
        """Toggle a system radio via built-in ADB shell (wifi, bluetooth, mobile_data, airplane)."""
        return await call_phone("toggle", {"what": what, "on": on}, device=device)

    @_tool
    async def reboot(device: str | None = None) -> dict:
        """Reboot the phone (requires confirmation/system permission)."""
        return await call_phone("reboot", device=device)

    @_tool
    async def get_action_log(limit: int = 30, device: str | None = None) -> dict:
        """Read recent on-phone redacted AI action audit log."""
        return await call_phone("get_action_log", {"limit": max(1, min(int(limit), 300))}, device=device)

    # ---- Scripts & Schedules ----

    @_tool
    async def save_script(name: str, steps: list[dict], note: str = "", device: str | None = None) -> dict:
        """Save a reusable automation script on the phone."""
        return await call_phone("save_script", {"name": name, "steps": steps, "note": note}, device=device)

    @_tool
    async def list_scripts(device: str | None = None) -> dict:
        """List saved automation scripts on the phone."""
        return await call_phone("list_scripts", device=device)

    @_tool
    async def delete_script(name: str, device: str | None = None) -> dict:
        """Delete a saved automation script."""
        return await call_phone("delete_script", {"name": name}, device=device)

    @_tool
    async def run_script(name: str, screenshot: bool = False, max_width: int = 540,
                         device: str | None = None) -> dict:
        """Run a saved automation script (requires owner confirmation on phone)."""
        return await call_phone(
            "run_script",
            {"name": name, "screenshot": bool(screenshot), "max_width": max(240, min(int(max_width), 1080))},
            device=device,
            timeout=180,
        )

    @_tool
    async def schedule_script(script: str, at: int, every_minutes: int = 0,
                              id: str = "", device: str | None = None) -> dict:
        """Schedule a saved script at Unix epoch ms `at` (optional repeat `every_minutes`)."""
        return await call_phone(
            "schedule_script",
            {"script": script, "at": at, "every_minutes": max(0, int(every_minutes)), "id": id},
            device=device,
        )

    @_tool
    async def list_schedules(device: str | None = None) -> dict:
        """List scheduled scripts."""
        return await call_phone("list_schedules", device=device)

    @_tool
    async def cancel_schedule(id: str, device: str | None = None) -> dict:
        """Cancel a scheduled script by ID."""
        return await call_phone("cancel_schedule", {"id": id}, device=device)

    # ---- Plus-Only Background Virtual Display ----

    @_tool
    async def virtual_screen_start(width: int = 720, height: int = 1280, dpi: int = 240,
                                   device: str | None = None) -> dict:
        """[Official relay Plus/Pro only; not on self-hosted relays] Start an isolated background virtual display on the phone (requires built-in wireless ADB shell)."""
        _check_plus()
        return await call_phone(
            "virtual_screen_start",
            {
                "width": max(480, min(int(width), 1440)),
                "height": max(640, min(int(height), 2560)),
                "dpi": max(160, min(int(dpi), 480)),
            },
            device=device,
        )

    @_tool
    async def virtual_screen_stop(device: str | None = None) -> dict:
        """[Official relay Plus/Pro only; not on self-hosted relays] Stop and remove the active virtual display."""
        _check_plus()
        return await call_phone("virtual_screen_stop", device=device)

    @_tool
    async def virtual_screen_status(device: str | None = None) -> dict:
        """[Official relay Plus/Pro only; not on self-hosted relays] Check whether a background virtual display is currently active."""
        _check_plus()
        return await call_phone("virtual_screen_status", device=device)

    @_tool
    async def virtual_screen_open_app(app: str | None = None, package: str | None = None,
                                      device: str | None = None) -> dict:
        """[Official relay Plus/Pro only; not on self-hosted relays] Launch an app onto the background virtual display without disturbing the main screen."""
        _check_plus()
        name = app or package
        if not name:
            raise ValueError("give app or package")
        return await call_phone("virtual_screen_open_app", {"name": name}, device=device)

    @_tool
    async def virtual_screen_read_screen(max_nodes: int = 300, clickable_only: bool = False,
                                         format: str = "lines", device: str | None = None) -> dict:
        """[Official relay Plus/Pro only; not on self-hosted relays] Read UI elements on the active virtual display as structured text."""
        _check_plus()
        return await call_phone(
            "virtual_screen_read_screen",
            {"max_nodes": max(10, min(max_nodes, 1000)), "clickable_only": clickable_only, "format": format},
            device=device,
        )

    @_tool
    async def virtual_screen_screenshot(max_width: int = 540, device: str | None = None):
        """[Official relay Plus/Pro only; not on self-hosted relays] Capture a JPEG screenshot of the active virtual display."""
        _check_plus()
        clamped_w = max(240, min(int(max_width), 1080))
        r = await call_phone("virtual_screen_screenshot", {"max_width": clamped_w}, device=device)
        return Image(data=base64.b64decode(r["base64"]), format="jpeg")

    @_tool
    async def virtual_screen_tap(x: float, y: float, device: str | None = None) -> dict:
        """[Official relay Plus/Pro only; not on self-hosted relays] Tap coordinates (x, y) on the active virtual display."""
        _check_plus()
        return await call_phone("virtual_screen_tap", {"x": x, "y": y}, device=device)

    @_tool
    async def virtual_screen_swipe(x1: float, y1: float, x2: float, y2: float,
                                   ms: int = 300, device: str | None = None) -> dict:
        """[Official relay Plus/Pro only; not on self-hosted relays] Swipe from (x1, y1) to (x2, y2) on the active virtual display."""
        _check_plus()
        return await call_phone(
            "virtual_screen_swipe",
            {"x1": x1, "y1": y1, "x2": x2, "y2": y2, "ms": max(50, min(int(ms), 5000))},
            device=device,
        )

    @_tool
    async def virtual_screen_type_text(text: str, device: str | None = None) -> dict:
        """[Official relay Plus/Pro only; not on self-hosted relays] Type text into the focused input on the active virtual display (password fields refused)."""
        _check_plus()
        return await call_phone("virtual_screen_type_text", {"text": text}, device=device)

    @_tool
    async def virtual_screen_press(key: str, device: str | None = None) -> dict:
        """[Official relay Plus/Pro only; not on self-hosted relays] Press a navigation/editing key (back, home, enter, del, tab, recents) on the virtual display."""
        _check_plus()
        return await call_phone("virtual_screen_press", {"key": key}, device=device)
