"""Next-generation multi-user PalmRelay relay (no Cloudflare required, outbound phone WS, built-in OAuth 2.1).

Features:
- Email + strong Password registration with 6-digit email verification; optional Software TOTP & Hardware Passkey;
  Google / GitHub / Meta OAuth are strictly bind-only.
- Hardware-only WebAuthn Passkeys (attestation required, cross-platform, touch-only UV=discouraged / no PIN),
  with optional "use passkey touch instead of tapping Allow" toggle (disabled/greyed-out until >=1 key bound)
  and hardware Passkey step-up verification on sensitive account changes.
- Login notification email on every login (web, social+MFA, Android app auto-pair).
- Automatic pairing of Android app to the user's own isolated MCP endpoint (`/u/<slug>/mcp` and `/mcp`),
  with multi-tenant MCP-side defense-in-depth (rate limits, SSRF/USSD/Bidi firewall, LLM delimiter & OTP scrubbing).
- Device quota: FREE_MAX_DEVICES phones and FREE_MAX_AI_GRANTS AIs per account (default 1 each). No paid plans.
- Editable device name synced from the Android app's Settings tab.
"""
import asyncio, base64, collections, contextvars, dataclasses, datetime, hashlib, hmac, html, ipaddress, json, logging, os, re, secrets, time, uuid
from urllib.parse import parse_qs, unquote, urlencode, urlsplit

import httpx

from mcp.server.mcpserver import MCPServer, Image
from mcp.server.transport_security import TransportSecuritySettings
from starlette.responses import PlainTextResponse
from starlette.routing import WebSocketRoute
from starlette.websockets import WebSocket, WebSocketDisconnect

from mailer import clean_header
from mcp_defenses import (
    DIRECTORY_EXCLUDED_TOOLS,
    count_high_risk_steps,
    TOOL_ANNOTATIONS,
    UI_MUTATING_TOOLS,
    enforce_argument_firewall,
    needs_otp_scrub,
    expose_tool_errors,
    register_extended_phone_tools,
    sanitize_untrusted_data,
)
from multi_auth import CooldownError, DEFAULT_GRANT_DAYS, MultiUserAuth, SocialNotConfiguredError, clean_device_name, normalize_grant_days
from oauth import DEFAULT_ORIGINS, SEC_HEADERS, _same_redirect, _single_params, redirect_label, redirect_ok
from webauthn_hw import parse_android_cert_fingerprints

log = logging.getLogger("uvicorn.error")

SESSION_COOKIE = "__Host-pmcp_sess"
SOCIAL_STATE_COOKIE = "__Host-pmcp_social_state"
PHONE_INITIALIZING_MSG = "Phone is still initializing its session; try again in a moment. / 手機正在初始化連線狀態，請稍後再試"


@dataclasses.dataclass
class ConnectedDevice:
    user_id: str
    device_id: str
    device_name: str
    ws: WebSocket
    connected_at: float = dataclasses.field(default_factory=time.monotonic)
    paused: bool = False
    read_enabled: bool = True
    read_mode: str = "allow"
    e2ee_enabled: bool = False
    e2ee_only: bool = False
    hello_seen: bool = False
    client_hashes: set[str] = dataclasses.field(default_factory=set)
    waiting: dict[str, asyncio.Future] = dataclasses.field(default_factory=dict)
    ui_action_seq: int = 0
    last_shot_seq: int = -1
    last_shot_key: tuple = ()
    last_shot_at: float = 0.0


@dataclasses.dataclass
class UserRuntime:
    user_id: str = ""
    devices: dict[str, ConnectedDevice] = dataclasses.field(default_factory=dict)
    events: collections.deque = dataclasses.field(default_factory=lambda: collections.deque(maxlen=200))
    event_seq: int = 0
    event_signal: asyncio.Event = dataclasses.field(default_factory=asyncio.Event)
    e2ee_proxies: set[WebSocket] = dataclasses.field(default_factory=set)
    e2ee_proxy_callers: dict[WebSocket, str] = dataclasses.field(default_factory=dict)
    e2ee_events: collections.deque = dataclasses.field(default_factory=lambda: collections.deque(maxlen=200))
    e2ee_event_seq: int = 0
    e2ee_calls: collections.deque = dataclasses.field(default_factory=collections.deque)
    e2ee_event_polls: collections.deque = dataclasses.field(default_factory=collections.deque)
    event_waiters: int = 0
    tool_calls: collections.deque = dataclasses.field(default_factory=collections.deque)
    risky_calls: collections.deque = dataclasses.field(default_factory=collections.deque)
    window_start: float = 0.0   # rolling 24-hour usage window, opened by the first call (0 = none open)
    window_count: int = 0


class _PayloadTooLargeError(Exception):
    pass


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    return int(raw) if raw.lstrip("-").isdigit() else default


# Configurable self-hosted relay defaults (override or set to 0 in .env to disable).
DAILY_TOOL_CALLS = max(0, _env_int("DAILY_TOOL_CALLS", 6000))          # per account per 24-hour window; 0 = no limit
USAGE_WINDOW_SECONDS = 24 * 3600   # like AI chat apps: the window opens with the first call, the allowance returns 24 h later


def _active_window(rt: "UserRuntime", now: float) -> None:
    if rt.window_start and now >= rt.window_start + USAGE_WINDOW_SECONDS:
        rt.window_start, rt.window_count = 0.0, 0


def _fmt_reset(ts: float) -> str:
    utc = datetime.datetime.fromtimestamp(ts, datetime.timezone.utc)
    return utc.strftime("%Y-%m-%d %H:%M UTC")
IMAGE_MAX_WIDTH = max(0, _env_int("IMAGE_MAX_WIDTH", 720))             # screenshots and photos; 0 = no cap
IMAGE_DEFAULT_WIDTH = 480                                              # screenshot width when the AI gives none
FILE_MAX_BYTES = max(0, _env_int("FILE_MAX_BYTES", 2 * 1024 * 1024))   # non-image get_file results; 0 = no cap


def apply_image_cap(tool: str, args: dict) -> None:
    """Caps image width like the official Free plan: screenshots default to 480px, nothing above IMAGE_MAX_WIDTH."""
    if not IMAGE_MAX_WIDTH:
        return
    if tool in ("screenshot", "batch_actions", "run_script", "get_file"):
        try:
            w = int(args.get("max_width") or 0)
        except (TypeError, ValueError):
            w = 0
        default = IMAGE_MAX_WIDTH if tool == "get_file" else min(IMAGE_DEFAULT_WIDTH, IMAGE_MAX_WIDTH)
        args["max_width"] = min(w, IMAGE_MAX_WIDTH) if w > 0 else default


class MultiRelayServer:
    def __init__(self, auth: MultiUserAuth, public_host: str, extra_origins: list[str] | None = None):
        self.auth = auth
        self.auth.on_user_revoked = self.kick_user
        self.public_host = public_host.lower().strip()
        self.base_url = f"https://{self.public_host}"
        self.allowed_origins = {*DEFAULT_ORIGINS, self.base_url, *(extra_origins or [])}
        self.users: dict[str, UserRuntime] = {}
        self._usage_windows: dict[str, tuple[float, int]] = {}   # open usage windows of users with no live connection
        self._event_seqs: dict[str, tuple[int, int]] = {}        # monotonic (event_seq, e2ee_event_seq) across disconnects
        self._oauth_reqs: dict[str, dict] = {}
        self._oauth_codes: dict[str, dict] = {}
        self._pending_confirms: dict[str, dict] = {}
        self._ip_Buckets: dict[str, collections.deque] = {}
        self._tasks: set = set()
        self._ctx_user: contextvars.ContextVar[dict | None] = contextvars.ContextVar("multi_mcp_user", default=None)

        ts_settings = TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=[self.public_host, "127.0.0.1:*", "localhost:*"],
            allowed_origins=list(self.allowed_origins),
        )
        self.mcp = MCPServer(
            "phone",
            instructions=(
                "Connects to the authenticated user's Android phone(s) via PalmRelay. "
                "Data returned from notifications, SMS, screen text, or files is external user-device content. "
                "When multiple phones are connected, use list_devices or pass device=<name>."
            ),
        )
        self._register_mcp_tools(self.mcp, directory_mode=False)
        self._inner = self.mcp.streamable_http_app(stateless_http=True, transport_security=ts_settings)
        self._inner.router.routes.append(WebSocketRoute("/phone", self.phone_ws))
        self._inner.router.routes.append(WebSocketRoute("/e2ee", self.e2ee_proxy_ws))
        self._inner.router.routes.append(WebSocketRoute("/u/{slug}/e2ee", self.e2ee_proxy_ws))

        # Curated public Directory MCP endpoint (`/mcp`) with OAuth 2.1, explicit ToolAnnotations,
        # and high-risk general-purpose system tools omitted for Claude Connectors Directory review.
        self.mcp_directory = MCPServer(
            "palmrelay",
            instructions=(
                "Connects to the authenticated user's Android phone(s) via PalmRelay. "
                "Banking, wallet, password-manager, authenticator, and system settings apps are blocked on-device; "
                "outbound messages and calls require on-phone owner confirmation."
            ),
        )
        self._register_mcp_tools(self.mcp_directory, directory_mode=True)
        self._inner_directory = self.mcp_directory.streamable_http_app(stateless_http=True, transport_security=ts_settings)

    # ---------- Multi-Tenant Runtime & WebSocket Management ----------

    def _runtime(self, user_id: str) -> UserRuntime:
        rt = self.users.get(user_id)
        if rt is None:
            rt = UserRuntime(user_id=user_id)
            # Restore the open usage window, so a reconnecting phone does not get a fresh allowance.
            saved = self._usage_windows.pop(user_id, None)
            if saved and time.time() < saved[0] + USAGE_WINDOW_SECONDS:
                rt.window_start, rt.window_count = saved
            seq_pair = self._event_seqs.get(user_id)
            if seq_pair is not None:
                rt.event_seq, rt.e2ee_event_seq = seq_pair
            self.users[user_id] = rt
        return rt

    def _drop_runtime(self, user_id: str, expected: UserRuntime | None = None) -> None:
        """Forgets a user's connections (only if still the active runtime) while keeping usage window and event seqs."""
        cur = self.users.get(user_id)
        if cur is None:
            return
        if expected is not None and cur is not expected:
            return
        rt = self.users.pop(user_id, None)
        if rt is not None:
            if rt.window_start:
                self._usage_windows[user_id] = (rt.window_start, rt.window_count)
            if rt.event_seq > 0 or rt.e2ee_event_seq > 0:
                if len(self._event_seqs) >= 10_000 and user_id not in self._event_seqs:
                    self._event_seqs.pop(next(iter(self._event_seqs)), None)
                self._event_seqs[user_id] = (rt.event_seq, rt.e2ee_event_seq)
        now = time.time()
        for uid, (start, _) in list(self._usage_windows.items()):
            if now >= start + USAGE_WINDOW_SECONDS:
                self._usage_windows.pop(uid, None)

    def _phone_hashes_by_user(self) -> dict[str, set[str]]:
        out: dict[str, set[str]] = {}
        for uid, rt in list(self.users.items()):
            merged: set[str] = set()
            for dev in list(rt.devices.values()):
                merged.update(dev.client_hashes)
            if merged:
                out[uid] = merged
        return out

    @staticmethod
    def _token_deadline(summary: dict, token_sha256: str) -> int:
        """Expiry (0 = permanent) of one static MCP token as listed in an account summary."""
        for tok in summary.get("client_tokens") or []:
            if tok.get("sha256") == token_sha256:
                return int(tok.get("expires_at") or 0)
        return 0

    def kick_e2ee(self, user_id: str, caller: str | None = None) -> None:
        rt = self.users.get(user_id)
        if not rt:
            return
        for pws in list(rt.e2ee_proxies):
            if caller is not None and rt.e2ee_proxy_callers.get(pws) != caller:
                continue
            rt.e2ee_proxies.discard(pws)
            rt.e2ee_proxy_callers.pop(pws, None)
            try:
                t = asyncio.get_running_loop().create_task(pws.close(code=4401))
                self._tasks.add(t); t.add_done_callback(self._tasks.discard)
            except RuntimeError:
                pass

    def _purge_oauth_state(self, user_id: str) -> None:
        """Drops the user's pending /authorize requests and not-yet-redeemed authorization codes. A request
        that is still waiting for the phone is marked `revoked` first, so a late answer cannot finalize it."""
        for rid in [k for k, r in self._oauth_reqs.items() if r.get("user_id") == user_id]:
            entry = self._oauth_reqs.pop(rid, None)
            if entry is not None and entry.get("outcome") is None:
                entry["outcome"] = "revoked"
        for code in [k for k, c in self._oauth_codes.items() if c.get("user_id") == user_id]:
            self._oauth_codes.pop(code, None)

    def kick_user(self, user_id: str, device_id: str | None = None) -> None:
        try:
            self._loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = getattr(self, "_loop", None)
            if loop is not None and loop.is_running():
                loop.call_soon_threadsafe(self.kick_user, user_id, device_id)
            return
        if not device_id:
            # BE-09: a whole-account revocation (password change / reset, sign-out-everywhere, deletion) also
            # voids authorizations still in flight, even when no phone or proxy is connected right now.
            self._purge_oauth_state(user_id)
        rt = self.users.get(user_id)
        if not rt:
            return
        targets = [rt.devices.get(device_id)] if device_id else list(rt.devices.values())
        for dev in targets:
            if dev is None:
                continue
            rt.devices.pop(dev.device_id, None)
            for fut in list(dev.waiting.values()):
                if not fut.done():
                    fut.set_exception(RuntimeError("The connection was revoked. / 連線已被撤銷"))
            dev.waiting.clear()
            try:
                t = asyncio.get_running_loop().create_task(dev.ws.close(code=4401))
                self._tasks.add(t); t.add_done_callback(self._tasks.discard)
            except RuntimeError:
                pass
        if not device_id:
            rt.events.clear()
            rt.event_signal.set()
            rt.e2ee_events.clear()
            self.kick_e2ee(user_id)
        else:
            self._schedule_e2ee_devices_broadcast(user_id)

    def _e2ee_device_list(self, rt: UserRuntime) -> list[dict]:
        return [
            {
                "device_id": d.device_id,
                "device_name": d.device_name,
                "paused": d.paused,
                "read_enabled": d.read_enabled,
                "notif_mode": d.read_mode,
                "e2ee_enabled": d.e2ee_enabled,
                "e2ee_only": d.e2ee_only,
            }
            for d in rt.devices.values()
        ]

    def _schedule_e2ee_devices_broadcast(self, user_id: str) -> None:
        rt = self.users.get(user_id)
        if not rt or not rt.e2ee_proxies:
            return
        payload = json.dumps({"type": "devices", "devices": self._e2ee_device_list(rt)}, ensure_ascii=False)
        for pws in list(rt.e2ee_proxies):
            try:
                t = asyncio.get_running_loop().create_task(self._safe_ws_send(pws, payload))
                self._tasks.add(t); t.add_done_callback(self._tasks.discard)
            except RuntimeError:
                pass

    @staticmethod
    async def _safe_ws_send(ws: WebSocket, text: str) -> None:
        try:
            await ws.send_text(text)
        except Exception:
            pass

    async def _run_client_approval(self, uid: str, req_id: str, callback_url: str, args: dict) -> None:
        """Asks the phone to approve an OAuth login and posts the answer to the Worker (signed, retried)."""
        status, ttl_days = "denied", None
        ctx_tok = self._ctx_user.set({"user_id": uid, "caller": "oauth_login"})
        try:
            r = await self.call_user_phone("approve_client", args, timeout=150)
            if isinstance(r, dict):
                status = r.get("status") if isinstance(r.get("status"), str) else "denied"
                ttl_days = r.get("ttl_days")
        except asyncio.TimeoutError:
            status = "timeout"
        except Exception:
            status = "denied"
        finally:
            self._ctx_user.reset(ctx_tok)
        secret = os.environ.get("INTERNAL_PROXY_SECRET", "").strip()
        cb_body = b"{}"
        cb_path = urlsplit(callback_url).path or "/internal/oauth/approval-result"
        payload = {
            "kind": "approval_result",
            "user_id": uid,
            "req_id": req_id,
            "status": status,
            "ttl_days": ttl_days,
            "_m": "POST",
            "_p": cb_path,
            "_bh": hashlib.sha256(cb_body).hexdigest(),
        }
        for attempt in range(3):
            ts = str(int(time.time()))
            payload_b64 = base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).decode("ascii").rstrip("=")
            sig = hmac.new(secret.encode("utf-8"), f"{ts}.{payload_b64}".encode("ascii"), hashlib.sha256).hexdigest()
            headers = {"x-pr-proxy-ts": ts, "x-pr-proxy-payload": payload_b64, "x-pr-proxy-sig": sig,
                       "content-type": "application/json"}
            try:
                async with httpx.AsyncClient(timeout=8.0, follow_redirects=False) as client:
                    resp = await client.post(callback_url, headers=headers, content=cb_body)
                if 200 <= resp.status_code < 300:
                    return
            except Exception:
                pass
            await asyncio.sleep(1 + attempt)
        logging.getLogger("palmrelay").warning("approval-result callback failed for %s", req_id)

    def _verify_internal_proxy(
        self,
        headers_map: dict[str, str],
        expected_kind: str | None = None,
        *,
        method: str | None = None,
        path: str | None = None,
        body: bytes | None = None,
    ) -> dict | None:
        secret = os.environ.get("INTERNAL_PROXY_SECRET", "").strip()
        if len(secret) < 32:
            return None
        ts_raw = (headers_map.get("x-pr-proxy-ts") or "").strip()
        payload_b64 = (headers_map.get("x-pr-proxy-payload") or "").strip()
        sig = (headers_map.get("x-pr-proxy-sig") or "").strip().lower()
        if not ts_raw or not payload_b64 or not sig or not ts_raw.isdigit():
            return None
        if abs(int(time.time()) - int(ts_raw)) > 60:
            return None
        expected = hmac.new(secret.encode("utf-8"), f"{ts_raw}.{payload_b64}".encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        try:
            padded = payload_b64 + "=" * (-len(payload_b64) % 4)
            obj = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
        except Exception:
            return None
        if not isinstance(obj, dict):
            return None
        if expected_kind is not None and obj.get("kind") != expected_kind:
            return None
        if method is not None or path is not None or body is not None:
            has_bind = ("_m" in obj) or ("_p" in obj) or ("_bh" in obj)
            strict = os.environ.get("INTERNAL_PROXY_ALLOW_LEGACY_V1", "").strip() != "1"
            if has_bind or strict:
                if not isinstance(obj.get("_m"), str) or not isinstance(obj.get("_p"), str) or not isinstance(obj.get("_bh"), str):
                    return None
                if method is not None and obj["_m"] != method.upper():
                    return None
                if path is not None and obj["_p"] != (path.split("?", 1)[0] or "/"):
                    return None
                if body is not None:
                    exp_bh = hashlib.sha256(body).hexdigest()
                    if not hmac.compare_digest(obj["_bh"].lower(), exp_bh):
                        return None
        return obj

    def _scope_headers_map(self, scope) -> dict[str, str]:
        return {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in (scope.get("headers") or [])}

    async def phone_ws(self, ws: WebSocket) -> None:
        ws_path = getattr(getattr(ws, "url", None), "path", None)
        if not ws_path:
            ws_scope = getattr(ws, "scope", None)
            ws_path = ws_scope.get("path", "") if isinstance(ws_scope, dict) else ""
        proxied = self._verify_internal_proxy(
            {k.lower(): v for k, v in ws.headers.items()},
            expected_kind="phone",
            method="GET",
            path=str(ws_path or ""),
            body=b"",
        )
        if proxied is not None:
            uid = str(proxied.get("user_id") or "")
            dev_id = str(proxied.get("device_id") or "")
            dev_name = str(proxied.get("device_name") or "Android Phone")
            max_dev = max(1, int(proxied.get("max_devices") or 1))
            if not uid or not dev_id:
                await ws.close(code=4401)
                return
        else:
            hdr = ws.headers.get("authorization", "")
            raw_tok = hdr[7:].strip() if hdr.lower().startswith("bearer ") else ""
            dev_row = self.auth.authenticate_device_token(raw_tok, require_active=False)
            if dev_row is None:
                await ws.close(code=4401)
                return
            if not dev_row.get("is_active", False):
                await ws.close(code=4403)
                return
            uid = dev_row["user_id"]
            dev_id = dev_row["device_id"]
            dev_name = dev_row["device_name"]
            summary = self.auth.account_summary(uid, current_device_id=dev_id)
            max_dev = summary["max_devices"]
        existing_rt = self.users.get(uid)
        if existing_rt is not None and dev_id not in existing_rt.devices and len(existing_rt.devices) >= max_dev:
            await ws.close(code=4403)
            return

        await ws.accept()
        self._loop = asyncio.get_running_loop()
        # Re-fetch after awaiting accept() so an old socket's finally cannot orphan this new connection.
        rt = self._runtime(uid)
        if dev_id not in rt.devices and len(rt.devices) >= max_dev:
            await ws.close(code=4403)
            if not rt.devices and not rt.e2ee_proxies:
                self._drop_runtime(uid, rt)
            return
        old = rt.devices.get(dev_id)
        conn = ConnectedDevice(user_id=uid, device_id=dev_id, device_name=dev_name, ws=ws)
        rt.devices[dev_id] = conn
        self._schedule_e2ee_devices_broadcast(uid)
        if old is not None and old.ws is not ws:
            for fut in list(old.waiting.values()):
                if not fut.done():
                    fut.set_exception(RuntimeError("The phone reconnected; try again. / 裝置已重新連線"))
            old.waiting.clear()
            try:
                await old.ws.close(code=4000)
            except Exception:
                pass

        try:
            while rt.devices.get(dev_id) is conn:
                raw = await ws.receive_text()
                if len(raw) > 28_000_000:
                    continue
                try:
                    msg = json.loads(raw)
                except ValueError:
                    continue
                if not isinstance(msg, dict):
                    continue
                mtype = msg.get("type")
                if mtype == "hello":
                    raw_hs = msg.get("client_token_sha256")
                    valid_hs = [
                        h.lower() for h in (raw_hs if isinstance(raw_hs, list) else [])
                        if isinstance(h, str) and re.fullmatch(r"[0-9a-fA-F]{64}", h)
                    ]
                    # Enforce authoritative plan AI limit on phone-synced client tokens
                    try:
                        acct_info = self.auth.account_summary(uid, current_device_id=dev_id)
                        max_ai = int(acct_info.get("max_ai_grants", 1))
                        oauth_used = len(acct_info.get("oauth_grants") or [])
                        tok_used = len(acct_info.get("client_tokens") or [])
                        allowed_phone_tokens = max(0, max_ai - oauth_used - tok_used)
                    except Exception:
                        allowed_phone_tokens = 1
                    prev_hashes = set(conn.client_hashes)
                    conn.client_hashes = set(valid_hs[:allowed_phone_tokens])
                    conn.hello_seen = True
                    removed_hashes = prev_hashes - conn.client_hashes
                    for rh in removed_hashes:
                        self.kick_e2ee(uid, caller=f"phone_tok:{rh[:8]}")
                    conn.paused = bool(msg.get("paused", False))
                    conn.read_enabled = bool(msg.get("read_enabled", True))
                    rm = msg.get("read_mode")
                    conn.read_mode = rm if rm in ("allow", "ask", "deny") else ("allow" if conn.read_enabled else "deny")
                    conn.e2ee_enabled = bool(msg.get("e2ee_enabled", False))
                    conn.e2ee_only = bool(msg.get("e2ee_only", False))
                    if isinstance(msg.get("device"), str) and msg["device"].strip():
                        new_name = clean_device_name(msg["device"])
                        if new_name != conn.device_name:
                            try:
                                conn.device_name = self.auth.rename_device(uid, dev_id, new_name)
                            except Exception:
                                conn.device_name = new_name
                    if conn.paused or not conn.read_enabled or conn.e2ee_only:
                        rt.events = collections.deque(
                            (e for e in rt.events if e.get("device_id") != dev_id),
                            maxlen=rt.events.maxlen,
                        )
                        rt.event_signal.set()
                    if conn.paused or not conn.read_enabled:
                        rt.e2ee_events = collections.deque(
                            (e for e in rt.e2ee_events if e.get("device_id") != dev_id),
                            maxlen=rt.e2ee_events.maxlen,
                        )
                    self._schedule_e2ee_devices_broadcast(uid)
                    continue
                if not conn.hello_seen:
                    # BE-03: events and results are only accepted once `hello` declared the phone's posture.
                    continue
                if mtype == "e2ee_event":
                    if conn.paused or not conn.read_enabled:
                        continue
                    now_ev = time.monotonic()
                    ev_hits = getattr(conn, "_ev_hits", None)
                    if ev_hits is None:
                        ev_hits = collections.deque()
                        conn._ev_hits = ev_hits
                    while ev_hits and now_ev - ev_hits[0] > 1.0:
                        ev_hits.popleft()
                    if len(ev_hits) >= 30:
                        continue
                    ev_hits.append(now_ev)
                    evt_id = msg.get("evt_id")
                    iv = msg.get("iv")
                    ct = msg.get("ct")
                    if (
                        not isinstance(evt_id, str) or not (1 <= len(evt_id) <= 64)
                        or not isinstance(iv, str) or not isinstance(ct, str)
                        or not (12 <= len(iv) <= 64) or not (16 <= len(ct) <= 131072)
                    ):
                        continue
                    rt.e2ee_event_seq += 1
                    ev_env = {
                        "type": "e2ee_event",
                        "seq": rt.e2ee_event_seq,
                        "evt_id": evt_id,
                        "device_id": dev_id,
                        "device_name": conn.device_name,
                        "iv": iv,
                        "ct": ct,
                    }
                    rt.e2ee_events.append(ev_env)
                    if rt.e2ee_proxies:
                        ev_txt = json.dumps(ev_env, ensure_ascii=False)
                        now_ts = int(time.time())
                        for pws in list(rt.e2ee_proxies):
                            exp = int(getattr(pws, "_expires_at", 0) or 0)
                            if exp > 0 and now_ts >= exp:
                                rt.e2ee_proxies.discard(pws)
                                t = asyncio.get_running_loop().create_task(pws.close(code=4003, reason="expired"))
                                self._tasks.add(t); t.add_done_callback(self._tasks.discard)
                                continue
                            t = asyncio.get_running_loop().create_task(self._safe_ws_send(pws, ev_txt))
                            self._tasks.add(t); t.add_done_callback(self._tasks.discard)
                    continue
                if mtype == "event":
                    if conn.paused or not conn.read_enabled or conn.e2ee_only:
                        continue
                    now_ev = time.monotonic()
                    ev_hits = getattr(conn, "_ev_hits", None)
                    if ev_hits is None:
                        ev_hits = collections.deque()
                        conn._ev_hits = ev_hits
                    while ev_hits and now_ev - ev_hits[0] > 1.0:
                        ev_hits.popleft()
                    if len(ev_hits) >= 30:
                        continue
                    ev_hits.append(now_ev)
                    raw_ev = msg.get("data")
                    otp_vis = isinstance(raw_ev, dict) and raw_ev.get("_otp_visible") is True
                    if isinstance(raw_ev, dict) and "_otp_visible" in raw_ev:
                        raw_ev = {k: v for k, v in raw_ev.items() if k != "_otp_visible"}
                    ev_data = sanitize_untrusted_data(raw_ev, scrub_otp=not otp_vis)
                    if len(json.dumps(ev_data, ensure_ascii=False)) > 65536:
                        continue
                    rt.event_seq += 1
                    rt.events.append({
                        "seq": rt.event_seq,
                        "device_id": dev_id,
                        "device_name": conn.device_name,
                        "event": str(msg.get("event") or "")[:64],
                        "time": msg.get("time"),
                        "data": ev_data,
                    })
                    rt.event_signal.set()
                    continue
                if mtype == "chunk":
                    rid = msg.get("id")
                    seq = msg.get("seq")
                    total = msg.get("total")
                    chunk_data = msg.get("data")
                    fut = conn.waiting.get(rid) if isinstance(rid, str) else None
                    if (
                        not fut or fut.done()
                        or not isinstance(seq, int) or not isinstance(total, int)
                        or isinstance(seq, bool) or isinstance(total, bool)
                        or total < 1 or total > 120 or seq < 0 or seq >= total
                        or not isinstance(chunk_data, str)
                    ):
                        if fut and not fut.done() and isinstance(total, int) and total > 120:
                            fut.set_exception(RuntimeError("回應封包過大，超過分塊上限（120）"))
                        continue
                    chunks_map = getattr(conn, "_chunks", None)
                    if chunks_map is None:
                        chunks_map = {}
                        conn._chunks = chunks_map
                    buf = chunks_map.get(rid)
                    if buf is None:
                        if len(chunks_map) >= 2:
                            fut.set_exception(RuntimeError("同時分段回應過多，請稍後再試"))
                            continue
                        buf = {"total": total, "parts": [None] * total, "received": 0, "chars": 0}
                        chunks_map[rid] = buf
                    if buf["total"] != total or buf["parts"][seq] is not None:
                        continue
                    if buf["chars"] + len(chunk_data) > 36_000_000:
                        chunks_map.pop(rid, None)
                        fut.set_exception(RuntimeError("The phone response exceeded the maximum relay size. / 手機回傳資料超過中繼上限"))
                        continue
                    buf["parts"][seq] = chunk_data
                    buf["received"] += 1
                    buf["chars"] += len(chunk_data)
                    if buf["received"] == total:
                        chunks_map.pop(rid, None)
                        try:
                            assembled = json.loads("".join(buf["parts"]))
                        except ValueError:
                            fut.set_exception(RuntimeError("invalid chunked JSON from phone"))
                            continue
                        if isinstance(assembled, dict) and not fut.done():
                            fut.set_result(assembled)
                    continue
                rid = msg.get("id", "")
                fut = conn.waiting.get(rid) if isinstance(rid, str) else None
                if fut and not fut.done():
                    fut.set_result(msg)
        except WebSocketDisconnect:
            pass
        finally:
            if rt.devices.get(dev_id) is conn:
                rt.devices.pop(dev_id, None)
                for fut in list(conn.waiting.values()):
                    if not fut.done():
                        fut.set_exception(RuntimeError("The phone disconnected. / 手機已斷線"))
                conn.waiting.clear()
                if not rt.devices:
                    rt.events.clear()
                    rt.event_signal.set()
                    rt.e2ee_events.clear()
                    if not rt.e2ee_proxies:
                        self._drop_runtime(uid, rt)
                self._schedule_e2ee_devices_broadcast(uid)

    async def _reject_ws_status(self, ws: WebSocket, status_code: int, text: str, fallback_close: int) -> None:
        if hasattr(ws, "send_denial_response"):
            try:
                await ws.send_denial_response(PlainTextResponse(text, status_code=status_code))
                return
            except Exception:
                pass
        await ws.close(code=fallback_close)

    async def _reject_ws_unauth(self, ws: WebSocket) -> None:
        """Reject an unauthenticated / expired WebSocket upgrade with HTTP 401 (matching the Worker)."""
        await self._reject_ws_status(ws, 401, "unauthorized", 4401)

    async def e2ee_proxy_ws(self, ws: WebSocket) -> None:
        """Zero-knowledge blind-relay WebSocket for local E2EE MCP proxies (`/e2ee` and `/u/<slug>/e2ee`).

        The relay authenticates the user and enforces tenant isolation, then forwards opaque
        AES-256-GCM envelopes (`e2ee_req`, `e2ee_res`, `e2ee_event`) without inspecting or
        possessing the decryption key.
        """
        ws_path = getattr(getattr(ws, "url", None), "path", None)
        if not ws_path:
            ws_scope = getattr(ws, "scope", None)
            ws_path = ws_scope.get("path", "") if isinstance(ws_scope, dict) else ""
        proxied = self._verify_internal_proxy(
            {k.lower(): v for k, v in ws.headers.items()},
            expected_kind="e2ee",
            method="GET",
            path=str(ws_path or ""),
            body=b"",
        )
        expires_at = 0
        if proxied is not None:
            uid = str(proxied.get("user_id") or "")
            caller = str(proxied.get("caller") or "local-e2ee-proxy")
            expires_at = int(proxied.get("expires_at") or 0)
            if not uid:
                await self._reject_ws_unauth(ws)
                return
        else:
            hdr = ws.headers.get("authorization", "")
            resolved = self.auth.resolve_mcp_bearer(hdr, self._phone_hashes_by_user()) if hdr else None
            expected_slug = ws.path_params.get("slug") if hasattr(ws, "path_params") else None
            if resolved is None:
                # BE-23: every authentication failure gets the same 401. Answering "503 phone_offline" for an
                # unverified pmcp_-shaped bearer told anyone whether a slug exists and whether its owner's
                # phone is online right now, without holding any credential.
                await self._reject_ws_unauth(ws)
                return
            if expected_slug is not None:
                if not hmac.compare_digest(resolved["mcp_slug"], str(expected_slug)):
                    await ws.close(code=4403)
                    return
                link_exp = int(resolved.get("mcp_slug_expires_at") or 0)
                if link_exp > 0 and link_exp <= int(time.time()):
                    await ws.close(code=4403)
                    return
            else:
                if not str(resolved.get("caller") or "").startswith("oauth:"):
                    await ws.close(code=4403)
                    return

            uid = resolved["user_id"]
            caller = str(resolved.get("caller") or "local-e2ee-proxy")
            cand_exps = [
                int(x) for x in (resolved.get("expires_at"), resolved.get("mcp_slug_expires_at"))
                if x and int(x) > 0
            ]
            expires_at = min(cand_exps) if cand_exps else 0
        if expires_at > 0 and time.time() >= expires_at:
            await self._reject_ws_unauth(ws)
            return
        existing_rt = self.users.get(uid)
        if existing_rt is not None and len(existing_rt.e2ee_proxies) >= 8:
            await ws.close(code=4429)
            return

        await ws.accept()
        self._loop = asyncio.get_running_loop()
        rt = self._runtime(uid)
        if len(rt.e2ee_proxies) >= 8:
            await ws.close(code=4429)
            if not rt.devices and not rt.e2ee_proxies:
                self._drop_runtime(uid, rt)
            return
        ws._expires_at = expires_at
        rt.e2ee_proxies.add(ws)
        rt.e2ee_proxy_callers[ws] = caller
        in_flight: set[asyncio.Task] = set()

        async def handle_e2ee_req(msg: dict) -> None:
            client_req_id = msg.get("id")
            iv = msg.get("iv")
            ct = msg.get("ct")
            device_sel = msg.get("device") if isinstance(msg.get("device"), str) else None
            if (
                not isinstance(client_req_id, str) or not (1 <= len(client_req_id) <= 128)
                or not isinstance(iv, str) or not (12 <= len(iv) <= 64)
                or not isinstance(ct, str) or not (16 <= len(ct) <= 28_000_000)
            ):
                if isinstance(client_req_id, str) and client_req_id:
                    await self._safe_ws_send(ws, json.dumps({
                        "type": "e2ee_err", "id": client_req_id, "error": "invalid e2ee_req envelope",
                    }, ensure_ascii=False))
                return

            now = time.monotonic()
            while rt.e2ee_calls and now - rt.e2ee_calls[0] > 60.0:
                rt.e2ee_calls.popleft()
            if len(rt.e2ee_calls) >= 180:
                await self._safe_ws_send(ws, json.dumps({
                    "type": "e2ee_err", "id": client_req_id, "error": "E2EE 請求頻率超過每分鐘上限（180 次）",
                }, ensure_ascii=False))
                return
            rt.e2ee_calls.append(now)

            try:
                conn = self._select_device(rt, device_sel)
            except Exception as e:
                await self._safe_ws_send(ws, json.dumps({
                    "type": "e2ee_err", "id": client_req_id, "error": str(e),
                }, ensure_ascii=False))
                return

            if not conn.hello_seen:
                # BE-03: no envelope is forwarded before the phone's first `hello` declared its posture.
                await self._safe_ws_send(ws, json.dumps({
                    "type": "e2ee_err", "id": client_req_id, "error": PHONE_INITIALIZING_MSG,
                }, ensure_ascii=False))
                return

            if conn.paused:
                await self._safe_ws_send(ws, json.dumps({
                    "type": "e2ee_err", "id": client_req_id,
                    "error": "The phone is paused: every remote action is refused until the owner resumes it. / 手機已暫停 AI 存取",
                }, ensure_ascii=False))
                return

            try:
                self._charge_daily_call(rt)
            except Exception as e:
                await self._safe_ws_send(ws, json.dumps({
                    "type": "e2ee_err", "id": client_req_id, "error": str(e),
                }, ensure_ascii=False))
                return

            if len(conn.waiting) >= 32:
                await self._safe_ws_send(ws, json.dumps({
                    "type": "e2ee_err", "id": client_req_id, "error": "Too many requests are waiting on this phone. Try again shortly. / 此手機待處理請求過多，請稍後再試",
                }, ensure_ascii=False))
                return

            timeout_s = msg.get("timeout", 150.0)
            try:
                timeout_s = max(5.0, min(float(timeout_s), 600.0))
            except (TypeError, ValueError):
                timeout_s = 150.0

            rid = uuid.uuid4().hex
            fut = asyncio.get_running_loop().create_future()
            conn.waiting[rid] = fut
            try:
                await conn.ws.send_text(json.dumps({
                    "type": "e2ee_req",
                    "id": rid,
                    "req_id": client_req_id,
                    "caller": caller,
                    "iv": iv,
                    "ct": ct,
                }, ensure_ascii=False))
                reply = await asyncio.wait_for(fut, timeout_s)
            except asyncio.TimeoutError:
                await self._safe_ws_send(ws, json.dumps({
                    "type": "e2ee_err", "id": client_req_id, "error": "The phone did not answer in time. / 手機回應逾時",
                }, ensure_ascii=False))
                return
            except Exception as e:
                await self._safe_ws_send(ws, json.dumps({
                    "type": "e2ee_err", "id": client_req_id, "error": str(e),
                }, ensure_ascii=False))
                return
            finally:
                conn.waiting.pop(rid, None)
                chunks_map = getattr(conn, "_chunks", None)
                if chunks_map is not None:
                    chunks_map.pop(rid, None)

            if reply.get("type") == "e2ee_res" and isinstance(reply.get("iv"), str) and isinstance(reply.get("ct"), str):
                await self._safe_ws_send(ws, json.dumps({
                    "type": "e2ee_res",
                    "id": client_req_id,
                    "device_id": conn.device_id,
                    "device_name": conn.device_name,
                    "iv": reply["iv"],
                    "ct": reply["ct"],
                }, ensure_ascii=False))
            else:
                await self._safe_ws_send(ws, json.dumps({
                    "type": "e2ee_err",
                    "id": client_req_id,
                    "error": str(reply.get("error") or "手機拒絕或未啟用端對端加密"),
                }, ensure_ascii=False))

        try:
            await ws.send_text(json.dumps({
                "type": "devices",
                "devices": self._e2ee_device_list(rt),
            }, ensure_ascii=False))
            while True:
                raw = await ws.receive_text()
                if expires_at > 0 and time.time() >= expires_at:
                    await ws.close(code=4401)
                    break
                if ws not in rt.e2ee_proxies:
                    await ws.close(code=4401)
                    break
                if len(raw) > 28_000_000:
                    continue
                try:
                    msg = json.loads(raw)
                except ValueError:
                    continue
                if not isinstance(msg, dict):
                    continue
                mtype = msg.get("type")
                if mtype == "ping":
                    await self._safe_ws_send(ws, json.dumps({"type": "pong"}))
                elif mtype == "list_devices":
                    await self._safe_ws_send(ws, json.dumps({
                        "type": "devices",
                        "devices": self._e2ee_device_list(rt),
                    }, ensure_ascii=False))
                elif mtype == "get_e2ee_events":
                    now_m = time.monotonic()
                    while rt.e2ee_event_polls and now_m - rt.e2ee_event_polls[0] > 60.0:
                        rt.e2ee_event_polls.popleft()
                    if len(rt.e2ee_event_polls) >= 30:
                        await self._safe_ws_send(ws, json.dumps({
                            "type": "e2ee_events",
                            "id": msg.get("id", ""),
                            "events": [],
                            "last_seq": rt.e2ee_event_seq,
                            "error": "rate_limited",
                        }, ensure_ascii=False))
                        continue
                    rt.e2ee_event_polls.append(now_m)
                    since = msg.get("since_seq", 0)
                    try:
                        since = int(since)
                    except (TypeError, ValueError):
                        since = 0
                    eff_since = 0 if since > rt.e2ee_event_seq else since
                    evs = [e for e in rt.e2ee_events if e["seq"] > eff_since]
                    if evs:
                        try:
                            self._charge_daily_call(rt)
                        except Exception as e:
                            await self._safe_ws_send(ws, json.dumps({
                                "type": "e2ee_events",
                                "id": msg.get("id", ""),
                                "events": [],
                                "last_seq": since,
                                "error": str(e),
                            }, ensure_ascii=False))
                            continue
                    await self._safe_ws_send(ws, json.dumps({
                        "type": "e2ee_events",
                        "id": msg.get("id", ""),
                        "events": evs,
                        "last_seq": rt.e2ee_event_seq,
                    }, ensure_ascii=False))
                elif mtype == "e2ee_req":
                    if len(in_flight) >= 16:
                        cid = msg.get("id", "")
                        if isinstance(cid, str) and cid:
                            await self._safe_ws_send(ws, json.dumps({
                                "type": "e2ee_err", "id": cid, "error": "併發 E2EE 請求過多，請稍後再試",
                            }, ensure_ascii=False))
                        continue
                    t = asyncio.create_task(handle_e2ee_req(msg))
                    in_flight.add(t)
                    t.add_done_callback(in_flight.discard)
        except WebSocketDisconnect:
            pass
        finally:
            for t in list(in_flight):
                t.cancel()
            rt.e2ee_proxies.discard(ws)
            rt.e2ee_proxy_callers.pop(ws, None)
            if not rt.devices and not rt.e2ee_proxies:
                self._drop_runtime(uid, rt)

    # ---------- MCP-Side Defense-in-Depth & Multi-Device Tool Routing ----------

    def _offline_phone_message(self, uid: str) -> str:
        try:
            acct = self.auth.account_summary(uid)
            dev_cnt = int(acct.get("device_count", 0))
            act_cnt = int(acct.get("active_device_count", 0))
            if dev_cnt > 0 and act_cnt < dev_cnt:
                return "手機目前待命中（受方案槽位或切換冷卻限制），請在 PalmRelay App 的「登入管理 → 切換分配手機」啟用手機"
        except Exception:
            pass
        return "手機沒有連線"

    def _select_device(self, rt: UserRuntime, device_selector: str | None = None) -> ConnectedDevice:
        if not rt.devices:
            raise RuntimeError(self._offline_phone_message(rt.user_id))
        if not device_selector:
            if len(rt.devices) == 1:
                return next(iter(rt.devices.values()))
            names = ", ".join(f"{d.device_name} ({d.device_id})" for d in rt.devices.values())
            raise ValueError(
                f"Multiple phones are online ({names}); pass `device` (name or device_id) to choose which one. "
                f"/ 目前有多支手機在線（{names}），請傳入 `device` 指定要操作的手機。"
            )
        sel = device_selector.strip()
        if sel in rt.devices:
            return rt.devices[sel]
        sel_low = sel.lower()
        exact = [d for d in rt.devices.values() if d.device_name.lower() == sel_low]
        if len(exact) == 1:
            return exact[0]
        if len(exact) > 1:
            ids = ", ".join(f"{d.device_name} ({d.device_id})" for d in exact)
            raise ValueError(f"Several phones are named \"{sel}\" ({ids}); pass the device_id instead. / 有多支手機同名為「{sel}」：{ids}，請改傳 device_id")
        partial = [d for d in rt.devices.values() if sel_low in d.device_name.lower()]
        if len(partial) == 1:
            return partial[0]
        if len(partial) > 1:
            names = ", ".join(f"{d.device_name} ({d.device_id})" for d in partial)
            raise ValueError(f"Several phones match \"{sel}\" ({names}); give the full name or the device_id. / 有多支手機名稱符合「{sel}」：{names}，請提供完整名稱或 device_id")
        raise ValueError(f"No online phone matches \"{sel}\". / 找不到已連線的手機：{sel}")

    def _charge_daily_call(self, rt: UserRuntime) -> None:
        if not DAILY_TOOL_CALLS:
            return
        wall = time.time()
        _active_window(rt, wall)
        if rt.window_count >= DAILY_TOOL_CALLS:
            when = _fmt_reset(rt.window_start + USAGE_WINDOW_SECONDS)
            raise RuntimeError(
                f"Tool-call allowance used up ({DAILY_TOOL_CALLS} per 24 hours, counted from the first call of the window); "
                f"it comes back at {when}. / 工具呼叫額度已用完（每 24 小時 {DAILY_TOOL_CALLS} 次，從這段時間的第一次呼叫起算），將於 {when} 恢復。")
        if not rt.window_start:
            rt.window_start = wall
        rt.window_count += 1

    def _enforce_mcp_defenses(self, rt: UserRuntime, tool: str, args: dict) -> dict:
        now = time.monotonic()
        while rt.tool_calls and now - rt.tool_calls[0] > 60.0:
            rt.tool_calls.popleft()
        if len(rt.tool_calls) >= 120:
            raise RuntimeError("Too many tool calls: the limit is 120 per minute. Try again shortly. / MCP 工具呼叫頻率超過每分鐘上限（120 次）")
        rt.tool_calls.append(now)

        if tool != "approve_client":
            self._charge_daily_call(rt)

        high_risk_cost = count_high_risk_steps(tool, args)
        if high_risk_cost > 0:
            while rt.risky_calls and now - rt.risky_calls[0] > 60.0:
                rt.risky_calls.popleft()
            if len(rt.risky_calls) + high_risk_cost > 10:
                raise RuntimeError("Too many high-risk tool calls: the limit is 10 per minute. Try again shortly. / 高風險工具呼叫頻率超過每分鐘上限（10 次）")
            for _ in range(high_risk_cost):
                rt.risky_calls.append(now)

        args = dict(args)
        apply_image_cap(tool, args)
        return enforce_argument_firewall(tool, args)

    async def call_user_phone(self, tool: str, args: dict | None = None,
                              device: str | None = None, timeout: float = 150.0):
        ctx = self._ctx_user.get()
        if not ctx:
            raise PermissionError("unauthenticated MCP call")
        uid = ctx["user_id"]
        rt = self._runtime(uid)
        clean_args = self._enforce_mcp_defenses(rt, tool, args or {})
        conn = self._select_device(rt, device)
        if not conn.hello_seen:
            # BE-03: until the phone's first `hello` frame the relay does not know whether it is paused or
            # E2EE-only, so nothing is sent to it (fail closed) rather than assuming the permissive defaults.
            raise RuntimeError(PHONE_INITIALIZING_MSG)
        if tool != "approve_client":
            if conn.paused:
                raise RuntimeError("The phone is paused: every remote action is refused until the owner resumes it. / 手機已暫停 AI 存取")
            if conn.e2ee_only:
                raise RuntimeError("This phone accepts end-to-end encrypted requests only (E2EE Only). Connect through the local E2EE proxy (local_proxy.py). / 手機已啟用「僅允許端對端加密」，拒絕明文請求")
        if len(conn.waiting) >= 32:
            raise RuntimeError("Too many requests are waiting on this phone. Try again shortly. / 此手機待處理請求過多，請稍後再試")

        rid = uuid.uuid4().hex
        fut = asyncio.get_running_loop().create_future()
        conn.waiting[rid] = fut
        try:
            await conn.ws.send_text(json.dumps({
                "id": rid,
                "tool": tool,
                "args": clean_args,
                "caller": ctx.get("caller", ""),
            }))
            msg = await asyncio.wait_for(fut, timeout)
        finally:
            conn.waiting.pop(rid, None)
            chunks_map = getattr(conn, "_chunks", None)
            if chunks_map is not None:
                chunks_map.pop(rid, None)
        if not msg.get("ok"):
            raw_err = str(msg.get("error") or "error")
            safe_err = sanitize_untrusted_data(raw_err, scrub_otp=True)
            raise RuntimeError((safe_err if isinstance(safe_err, str) else str(safe_err))[:1000])
        if tool in UI_MUTATING_TOOLS:
            conn.ui_action_seq += 1
        # The owner chose to show verification codes to the AI: the phone says so, and the relay leaves them.
        scrub_otp = msg.get("otp_visible") is not True and needs_otp_scrub(tool, clean_args, msg["result"])
        if FILE_MAX_BYTES and tool == "get_file" and isinstance(msg["result"], dict):
            r0 = msg["result"]
            b64 = r0.get("base64")
            size = max(int(r0.get("size") or 0), int(len(b64) * 0.75) if isinstance(b64, str) else 0)
            if size > FILE_MAX_BYTES:
                cap_label = (
                    f"{FILE_MAX_BYTES // 1024} KB"
                    if FILE_MAX_BYTES < 1024 * 1024
                    else f"{FILE_MAX_BYTES / (1024 * 1024):g} MB"
                )
                raise RuntimeError(
                    f"Files other than images are limited to {cap_label} per read on this relay. "
                    f"/ 此中繼每次讀取的檔案上限為 {cap_label}（圖片會自動縮小，不受此限）。")
        result = sanitize_untrusted_data(msg["result"], scrub_otp=scrub_otp)
        # A list goes back as {"items": [...]}, as on the official relay: an empty list then still reads as
        # "nothing found" instead of an empty reply.
        if isinstance(result, list):
            result = {"items": result}
        # Name the phone that ran the call, so an AI driving several phones knows which one it used.
        if isinstance(result, dict) and conn.device_name:
            result = {"_device": conn.device_name, **result}
        return result

    def _register_mcp_tools(self, mcp: MCPServer, directory_mode: bool = False) -> None:
        def _tool(fn):
            name = fn.__name__
            if directory_mode and name in DIRECTORY_EXCLUDED_TOOLS:
                return fn
            return mcp.tool(name=name, annotations=TOOL_ANNOTATIONS.get(name))(expose_tool_errors(fn))

        @_tool
        async def list_devices() -> list[dict]:
            """List connected Android phones belonging to the authenticated user (device_id, device_name, paused)."""
            ctx = self._ctx_user.get()
            if not ctx:
                raise PermissionError("unauthenticated")
            rt = self._runtime(ctx["user_id"])
            return [
                {"device_id": d.device_id, "device_name": d.device_name, "paused": d.paused}
                for d in rt.devices.values()
            ]

        @_tool
        async def phone_status(device: str | None = None) -> dict:
            """Get connection status, enabled permissions, setup diagnostics, and battery level of the user's phone."""
            return await self.call_user_phone("phone_status", device=device)

        @_tool
        async def list_notifications(limit: int = 20, app: str = "", device: str | None = None) -> dict:
            """List recent notifications from user-whitelisted apps (OTP codes filtered)."""
            return await self.call_user_phone("list_notifications", {"limit": max(1, min(limit, 100)), "app": app}, device=device)

        @_tool
        async def notification_history(date: str = "", hours: int = 0, app: str = "", cursor: str = "",
                                       device: str | None = None) -> dict:
            """Notifications saved on the phone from the owner's whitelisted apps, including ones already dismissed or
            cleared. Use to sum up a day or find an earlier notification. Default is today (phone's local time); pass
            `date` (YYYY-MM-DD, "today", "yesterday") or `hours` to look back, and `app` (package name) to filter.
            Oldest first, in pages of up to 40: when `next_cursor` is returned, call again with only `cursor` set to it.
            Each page is one tool call. One-time codes are removed."""
            args: dict = {}
            if cursor:
                args["cursor"] = cursor
            else:
                if date:
                    args["date"] = date
                if hours:
                    args["hours"] = max(1, min(int(hours), 24 * 3660))
                if app:
                    args["app"] = app
            return await self.call_user_phone("notification_history", args, device=device)

        @_tool
        async def reply_notification(key: str, text: str, device: str | None = None) -> dict:
            """Reply through a notification's inline reply action after on-phone owner confirmation."""
            return await self.call_user_phone("reply_notification", {"key": key, "text": text}, device=device)

        @_tool
        async def read_screen(max_nodes: int = 300, clickable_only: bool = False,
                              format: str = "lines", device: str | None = None) -> dict:
            """Read visible UI elements on the phone screen as indexed structured text (password fields masked; protected apps blocked)."""
            return await self.call_user_phone(
                "read_screen",
                {"max_nodes": max(10, min(max_nodes, 1000)), "clickable_only": clickable_only, "format": format},
                device=device,
            )

        @_tool
        async def screenshot(max_width: int = 480, crop: str | None = None,
                             grid: int = 0, force: bool = False,
                             device: str | None = None):
            """Capture a JPEG image of the current phone screen through accessibility (no screen-sharing prompt; protected apps and the lock screen are blocked)."""
            ctx = self._ctx_user.get()
            if not ctx:
                raise PermissionError("unauthenticated")
            rt = self._runtime(ctx["user_id"])
            conn = self._select_device(rt, device)
            safe_crop = (crop or "").strip()[:64]
            safe_grid = max(0, min(int(grid), 20))
            shot_key = (safe_crop, safe_grid)
            now_mono = time.monotonic()
            if (
                not force
                and conn.last_shot_seq == conn.ui_action_seq
                and conn.last_shot_key == shot_key
                and (now_mono - conn.last_shot_at) < 15.0
            ):
                self._enforce_mcp_defenses(rt, "screenshot", {})
                return (
                    "Skipped duplicate screenshot: no UI action was performed on this phone since the last "
                    "screenshot (<15s ago). Perform an action first, pass crop=... for a specific region, "
                    "or set force=true for live visual changes."
                )
            clamped_w = max(240, min(int(max_width), 1080))
            a = {"max_width": clamped_w, "grid": safe_grid}
            if safe_crop:
                a["crop"] = safe_crop
            r = await self.call_user_phone("screenshot", a, device=device)
            conn.last_shot_seq = conn.ui_action_seq
            conn.last_shot_key = shot_key
            conn.last_shot_at = time.monotonic()
            return Image(data=base64.b64decode(r["base64"]), format="jpeg")

        @_tool
        async def click(i: int, return_screen: bool = True, device: str | None = None) -> dict:
            """Click UI element index i from the last read_screen result."""
            return await self.call_user_phone("click", {"i": i, "return_screen": return_screen}, device=device)

        @_tool
        async def type_text(text: str, i: int | None = None, append: bool = False,
                            submit: bool = False, return_screen: bool = True,
                            device: str | None = None) -> dict:
            """Type text into UI element index i (password fields refused)."""
            a = {"text": text, "append": append, "submit": submit, "return_screen": return_screen}
            if i is not None:
                a["i"] = i
            return await self.call_user_phone("type_text", a, device=device)

        @_tool
        async def tap(x: float, y: float, return_screen: bool = True, device: str | None = None) -> dict:
            """Tap screen coordinates (x, y)."""
            return await self.call_user_phone("tap", {"x": x, "y": y, "return_screen": return_screen}, device=device)

        @_tool
        async def open_app(app: str | None = None, package: str | None = None, device: str | None = None) -> dict:
            """Open an installed Android app by display label or package name (protected apps blocked)."""
            name = app or package
            if not name:
                raise ValueError("give app or package")
            return await self.call_user_phone("open_app", {"name": name}, device=device)

        @_tool
        async def go_to(app: str | None = None, target: str | None = None, uri: str | None = None,
                        search: bool = True, return_screen: bool = True, timeout_ms: int = 8000,
                        device: str | None = None) -> dict:
            """Navigate to a specific chat, contact, or page in an app."""
            a = {k: v for k, v in {
                "app": app, "target": target, "uri": uri, "search": search,
                "return_screen": return_screen, "timeout_ms": timeout_ms,
            }.items() if v is not None}
            return await self.call_user_phone("go_to", a, device=device, timeout=60)

        @_tool
        async def read_sms(limit: int = 20, sender: str = "", device: str | None = None) -> dict:
            """Read recent SMS messages on the phone (common OTP codes filtered)."""
            return await self.call_user_phone("read_sms", {"limit": max(1, min(limit, 100)), "from": sender}, device=device)

        @_tool
        async def send_sms(to: str, text: str, device: str | None = None) -> dict:
            """Send an SMS message after on-phone owner confirmation."""
            return await self.call_user_phone("send_sms", {"to": to, "text": text}, device=device)

        @_tool
        async def call_phone(number: str, device: str | None = None) -> dict:
            """Place a phone call after on-phone owner confirmation (USSD/MMI codes blocked)."""
            return await self.call_user_phone("call_phone", {"number": number}, device=device)

        @_tool
        async def download_url(url: str, name: str | None = None, device: str | None = None) -> dict:
            """Download an external HTTPS file onto the phone."""
            a = {"url": url}
            if name is not None:
                a["name"] = name
            return await self.call_user_phone("download_url", a, device=device)

        @_tool
        async def install_apk(url: str | None = None, uri: str | None = None, device: str | None = None) -> dict:
            """Install an Android APK after showing verified package metadata and on-phone owner confirmation."""
            a = {k: v for k, v in {"url": url, "uri": uri}.items() if v is not None}
            return await self.call_user_phone("install_apk", a, device=device, timeout=600)

        @_tool
        async def shell(command: str, device: str | None = None) -> dict:
            """Run an ADB shell command after on-phone owner confirmation."""
            return await self.call_user_phone("shell", {"command": command}, device=device, timeout=180)

        def _require_plus_for_virtual_screen() -> None:
            ctx = self._ctx_user.get()
            if not ctx:
                raise PermissionError("unauthenticated")
            # Self-hosted relay: the background virtual screen is a paid feature of the official relay
            # and is never offered here, whatever the account's plan column says.
            raise PermissionError(
                "self_hosted_no_virtual_screen: 自架中繼不提供背景虛擬螢幕（官方中繼 Plus / Pro 方案功能）"
            )

        register_extended_phone_tools(
            mcp,
            self.call_user_phone,
            require_plus=_require_plus_for_virtual_screen,
            directory_mode=directory_mode,
            include_virtual_screen=False,  # self-hosted: no paid-plan features
        )

        @_tool
        async def get_events(since_seq: int = 0, wait_seconds: int = 0) -> dict:
            """Retrieve new notification events pushed by connected phones."""
            ctx = self._ctx_user.get()
            if not ctx:
                raise PermissionError("unauthenticated")
            rt = self._runtime(ctx["user_id"])
            if not rt.devices:
                raise RuntimeError(self._offline_phone_message(ctx["user_id"]))
            # BE-03: a phone's posture (paused / read / E2EE-only) is unknown until its first `hello` frame, so
            # only initialized phones count; one that has not said hello is never treated as readable.
            ready = [d for d in rt.devices.values() if d.hello_seen]
            if not ready:
                raise RuntimeError(PHONE_INITIALIZING_MSG)
            if all(d.paused for d in ready):
                raise RuntimeError("The phone is paused: every remote action is refused until the owner resumes it. / 手機端已暫停所有動作")
            if all(d.e2ee_only for d in ready):
                raise RuntimeError("This phone accepts end-to-end encrypted requests only (E2EE Only). Connect through the local E2EE proxy (local_proxy.py). / 手機已啟用「僅允許端對端加密」，拒絕明文請求")
            if all(d.paused or not d.read_enabled for d in ready):
                if any(not d.paused and d.read_mode == "ask" for d in ready):
                    raise RuntimeError(
                        "手機端將「read」權限設為「事先詢問」，因此不自動背景推送通知；請改用 list_notifications 或將「讀取」改為「一律允許」"
                    )
                raise RuntimeError("Reading notifications is turned off on the phone. / 手機端已關閉「read」權限群組")
            now_m = time.monotonic()
            while rt.tool_calls and now_m - rt.tool_calls[0] > 60.0:
                rt.tool_calls.popleft()
            if len(rt.tool_calls) >= 120:
                raise RuntimeError("Too many tool calls: the limit is 120 per minute. Try again shortly. / MCP 工具呼叫頻率超過每分鐘上限（120 次）")
            rt.tool_calls.append(now_m)
            self._charge_daily_call(rt)
            deadline = time.monotonic() + max(0, min(wait_seconds, 60))
            if wait_seconds > 0 and rt.event_waiters >= 16:
                raise RuntimeError("Too many requests are waiting for events. Try again shortly. / 同時等待事件的請求過多，請稍後再試")
            rt.event_waiters += 1
            try:
                while True:
                    if not rt.devices or all(
                        not d.hello_seen or d.paused or not d.read_enabled or d.e2ee_only for d in rt.devices.values()
                    ):
                        raise RuntimeError("The phone disconnected or reading was turned off. / 手機連線中斷或讀取權限已關閉")
                    eff_since = 0 if since_seq > rt.event_seq else since_seq
                    new = [e for e in rt.events if e["seq"] > eff_since]
                    if new or time.monotonic() >= deadline:
                        return {"events": new, "last_seq": rt.event_seq}
                    rt.event_signal.clear()
                    try:
                        await asyncio.wait_for(rt.event_signal.wait(), max(0.1, deadline - time.monotonic()))
                    except asyncio.TimeoutError:
                        pass
            finally:
                rt.event_waiters = max(0, rt.event_waiters - 1)

    # ---------- HTTP Helpers ----------

    @staticmethod
    def _trusted_proxy_nets() -> list:
        raw = os.environ.get("TRUSTED_PROXY_IPS", "127.0.0.1,::1")
        nets = []
        for item in raw.split(","):
            item = item.strip()
            if not item or item in ("*", "0.0.0.0/0", "::/0"):
                continue
            try:
                nets.append(ipaddress.ip_network(item, strict=False))
            except ValueError:
                pass
        return nets or [ipaddress.ip_network("127.0.0.1/32"), ipaddress.ip_network("::1/128")]

    @classmethod
    def _client_ip(cls, scope) -> str:
        c = scope.get("client")
        peer = c[0] if isinstance(c, (tuple, list)) and c else "127.0.0.1"
        peer = peer[7:] if peer.startswith("::ffff:") else peer
        try:
            peer_ip = ipaddress.ip_address(peer)
            if peer_ip.is_loopback or any(peer_ip in net for net in cls._trusted_proxy_nets()):
                # REAL_IP_HEADER: the header the trusted proxy sets to the client address. Defaults to
                # X-Real-IP (Caddy/Nginx). Behind a Cloudflare Tunnel (cloudflared), set
                # REAL_IP_HEADER=CF-Connecting-IP explicitly. Never auto-switch on client-spoofable
                # CF-Ray headers when REAL_IP_HEADER is unset (R2-BE-08).
                headers = scope.get("headers") or []
                explicit = os.environ.get("REAL_IP_HEADER", "").strip().lower()
                want = explicit.encode("latin-1") if explicit else b"x-real-ip"
                for k, v in headers:
                    if k.lower() == want:
                        cand = v.decode("latin-1").strip()
                        cand = cand[7:] if cand.startswith("::ffff:") else cand
                        ipaddress.ip_address(cand)
                        return cand
        except ValueError:
            pass
        return peer

    @staticmethod
    def _header(scope, name: bytes) -> str:
        for k, v in (scope.get("headers") or []):
            if k.lower() == name:
                return v.decode("latin-1").strip()
        return ""

    @staticmethod
    def _cookies(scope) -> dict[str, str]:
        out: dict[str, str] = {}
        for k, v in (scope.get("headers") or []):
            if k.lower() == b"cookie":
                for part in v.decode("latin-1").split(";"):
                    if "=" in part:
                        ck, cv = part.split("=", 1)
                        out[ck.strip()] = cv.strip()
        return out

    def _cors_headers(self, scope) -> list[tuple[bytes, bytes]]:
        origin = self._header(scope, b"origin")
        if origin and origin.lower() != "null" and origin in self.allowed_origins:
            return [
                (b"access-control-allow-origin", origin.encode("latin-1")),
                (b"vary", b"Origin"),
                (b"access-control-allow-methods", b"GET, POST, PATCH, DELETE, OPTIONS"),
                (b"access-control-allow-headers", b"authorization, content-type, x-csrf-token, mcp-protocol-version"),
                (b"access-control-max-age", b"600"),
            ]
        return [(b"vary", b"Origin")]

    def _rate_ok(self, scope, bucket: str, limit: int = 30, window: float = 60.0) -> bool:
        ip = self._client_ip(scope)
        key = f"{bucket}:{ip}"
        now = time.monotonic()
        dq = self._ip_Buckets.get(key)
        if dq is None:
            if len(self._ip_Buckets) >= 4096:
                for k in [k for k, v in list(self._ip_Buckets.items()) if not v or now - v[-1] > 600.0]:
                    self._ip_Buckets.pop(k, None)
                while len(self._ip_Buckets) >= 4096:
                    self._ip_Buckets.pop(next(iter(self._ip_Buckets)), None)
            dq = collections.deque()
            self._ip_Buckets[key] = dq
        while dq and now - dq[0] > window:
            dq.popleft()
        if len(dq) >= limit:
            return False
        dq.append(now)
        return True

    async def _send(self, send, status: int, body: bytes, ctype: bytes, extra=()) -> None:
        extra_keys = {k.lower() for k, _ in extra}
        base_hdrs = [(k, v) for k, v in SEC_HEADERS if k not in extra_keys]
        await send({"type": "http.response.start", "status": status, "headers": [
            (b"content-type", ctype),
            (b"content-length", str(len(body)).encode()),
            *base_hdrs,
            *extra,
        ]})
        await send({"type": "http.response.body", "body": body})

    async def _json(self, send, status: int, obj: dict, scope=None, extra=()) -> None:
        cors = self._cors_headers(scope) if scope is not None else [(b"vary", b"Origin")]
        await self._send(send, status, json.dumps(obj, ensure_ascii=False).encode("utf-8"),
                         b"application/json; charset=utf-8", [*cors, *extra])

    async def _notify_security_factor_safe(self, email: str, factor: str, ip: str, action: str = "added") -> None:
        if not email:
            return
        try:
            await self.auth.mailer.send_security_factor_notification(email, factor, ip=ip, action=action)
        except Exception:
            pass

    async def _serve_site_file(self, send, rel_path: str, ctype: bytes, method: str = "GET", cache_ctl: bytes = b"no-store") -> bool:
        site_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "site")
        full_path = os.path.join(site_dir, rel_path)
        if not os.path.isfile(full_path):
            return False
        with open(full_path, "rb") as f:
            data = f.read()
        extra = [
            (b"content-security-policy",
             b"default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; "
             b"font-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"),
            (b"cache-control", cache_ctl),
        ]
        if method == "HEAD":
            extra_keys = {k.lower() for k, _ in extra}
            base_hdrs = [(k, v) for k, v in SEC_HEADERS if k not in extra_keys]
            await send({"type": "http.response.start", "status": 200, "headers": [
                (b"content-type", ctype),
                (b"content-length", str(len(data)).encode()),
                *base_hdrs,
                *extra,
            ]})
            await send({"type": "http.response.body", "body": b""})
        else:
            await self._send(send, 200, data, ctype, extra)
        return True

    async def _page(self, send, status: int, title: str, body_html: str, script: str = "", extra=(), wide: bool = False) -> None:
        nonce = secrets.token_urlsafe(12)
        max_w = "56rem" if wide else "30rem"
        doc = (
            f'<!doctype html><html lang="zh-Hant"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<meta name="color-scheme" content="light dark">'
            f'<title>{html.escape(title)} · PalmRelay</title>'
            f'<style nonce="{nonce}">'
            ':root{'
            '--bg-l:#f8faf9;--bg-d:#0b1111;'
            '--sf-l:#ffffff;--sf-d:#121b1b;'
            '--sf2-l:#eef4f2;--sf2-d:#172424;'
            '--bd-l:rgba(16,32,31,.11);--bd-d:rgba(255,255,255,.11);'
            '--fg-l:#10201f;--fg-d:#e8f1f0;'
            '--mu-l:#49605e;--mu-d:#9cb3b0;'
            '--ac-l:#0f766e;--ac-d:#2dd4bf;'
            '--ac-fg-l:#ffffff;--ac-fg-d:#06211e;'
            '--ok-l:#15803d;--ok-d:#34d399;'
            '--ok-bg-l:rgba(21,128,61,.1);--ok-bg-d:rgba(52,211,153,.14);'
            '--dn-l:#dc2626;--dn-d:#f87171;'
            '--dn-bg-l:rgba(220,38,38,.08);--dn-bg-d:rgba(248,113,113,.14);'
            '--bg:var(--bg-l);--sf:var(--sf-l);--sf2:var(--sf2-l);--bd:var(--bd-l);'
            '--fg:var(--fg-l);--mu:var(--mu-l);--ac:var(--ac-l);--ac-fg:var(--ac-fg-l);'
            '--ok:var(--ok-l);--ok-bg:var(--ok-bg-l);--dn:var(--dn-l);--dn-bg:var(--dn-bg-l);'
            'color-scheme:light dark;accent-color:var(--ac)}'
            '@media(prefers-color-scheme:dark){:root{'
            '--bg:var(--bg-d);--sf:var(--sf-d);--sf2:var(--sf2-d);--bd:var(--bd-d);'
            '--fg:var(--fg-d);--mu:var(--mu-d);--ac:var(--ac-d);--ac-fg:var(--ac-fg-d);'
            '--ok:var(--ok-d);--ok-bg:var(--ok-bg-d);--dn:var(--dn-d);--dn-bg:var(--dn-bg-d)}}'
            '@supports(color:light-dark(white,black)){:root{'
            '--bg:light-dark(var(--bg-l),var(--bg-d));--sf:light-dark(var(--sf-l),var(--sf-d));'
            '--sf2:light-dark(var(--sf2-l),var(--sf2-d));--bd:light-dark(var(--bd-l),var(--bd-d));'
            '--fg:light-dark(var(--fg-l),var(--fg-d));--mu:light-dark(var(--mu-l),var(--mu-d));'
            '--ac:light-dark(var(--ac-l),var(--ac-d));--ac-fg:light-dark(var(--ac-fg-l),var(--ac-fg-d));'
            '--ok:light-dark(var(--ok-l),var(--ok-d));--ok-bg:light-dark(var(--ok-bg-l),var(--ok-bg-d));'
            '--dn:light-dark(var(--dn-l),var(--dn-d));--dn-bg:light-dark(var(--dn-bg-l),var(--dn-bg-d))}}'
            '*{box-sizing:border-box}'
            'body{margin:0;min-height:100dvh;font-family:system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI","Noto Sans TC","PingFang TC",sans-serif;'
            'background:radial-gradient(56rem 30rem at 50% -10rem,color-mix(in srgb,var(--ac) 12%,transparent),transparent 72%),var(--bg);'
            'color:var(--fg);line-height:1.6;-webkit-font-smoothing:antialiased}'
            'h1,h2,h3{text-wrap:balance}p,li{text-wrap:pretty}'
            ':where(a,button,summary,input):focus-visible{outline:2px solid var(--ac);outline-offset:2px}'
            f'.wrap{{max-width:{max_w};margin:0 auto;padding:1.75rem 1.25rem 3.5rem}}'
            '.topbar{display:flex;align-items:center;justify-content:space-between;gap:1rem;margin-bottom:1.5rem}'
            '.brand{display:flex;align-items:center;gap:.55rem;font-weight:700;font-size:1.08rem;letter-spacing:-.015em}'
            '.brand a{color:inherit;text-decoration:none;display:inline-flex;align-items:center;gap:.55rem}'
            '.brand-badge{width:1.85rem;height:1.85rem;border-radius:.5rem;display:grid;place-items:center;'
            'background:linear-gradient(135deg,#0f766e,#14b8a6);color:#fff;font-size:.9rem;font-weight:700}'
            '.nav-actions{display:flex;align-items:center;gap:.5rem}'
            '.bento{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:1rem}'
            '@media(max-width:720px){.bento{grid-template-columns:1fr}}'
            '.span2{grid-column:1/-1}'
            '.card{background:var(--sf);border:1px solid var(--bd);border-radius:1rem;padding:1.3rem 1.4rem;'
            'box-shadow:0 1px 2px rgba(0,0,0,.04),0 4px 12px rgba(0,0,0,.02)}'
            '.hero{background:linear-gradient(155deg,color-mix(in srgb,var(--ac) 8%,var(--sf)),var(--sf))}'
            'h1{margin:0 0 .45rem;font-size:1.45rem;letter-spacing:-.02em}'
            'h2{margin:0 0 .65rem;font-size:1.02rem;font-weight:650;letter-spacing:-.01em}'
            'p{margin:.3rem 0}'
            '.muted{color:var(--mu);font-size:.88rem}'
            '.subhead{display:flex;align-items:center;justify-content:space-between;gap:.75rem;flex-wrap:wrap;margin-bottom:.4rem}'
            '.email-line{font-weight:600;font-size:.96rem;margin:0}'
            '.pills{display:flex;flex-wrap:wrap;gap:.4rem;margin:.5rem 0 .8rem}'
            '.pill{display:inline-flex;align-items:center;gap:.3rem;padding:.2rem .6rem;border-radius:999px;'
            'font-size:.76rem;font-weight:600;background:var(--sf2);border:1px solid var(--bd);color:var(--mu)}'
            'a.pill{text-decoration:none;color:var(--fg)}a.pill:hover{border-color:var(--ac);color:var(--ac)}'
            '.pill.ok{background:var(--ok-bg);color:var(--ok);border-color:transparent}'
            '.mono,pre{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}'
            'pre{margin:.45rem 0 .75rem;padding:.7rem .85rem;border-radius:.65rem;background:var(--sf2);'
            'border:1px solid var(--bd);font-size:.84rem;overflow-x:auto;word-break:break-all}'
            '.code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:2.4rem;'
            'letter-spacing:.28em;font-weight:700;text-align:center;padding:.8rem 1rem;border-radius:.85rem;'
            'background:var(--sf2);border:1px solid var(--bd);margin:1rem 0}'
            '.row{display:flex;align-items:center;justify-content:space-between;gap:.65rem;padding:.55rem .75rem;'
            'border-radius:.65rem;background:var(--sf2);border:1px solid var(--bd);margin:.4rem 0}'
            '.row-meta{min-width:0;flex:1;font-size:.88rem;overflow:hidden;text-overflow:ellipsis}'
            '.row-sub{display:block;font-size:.76rem;color:var(--mu)}'
            '.actions{display:flex;flex-wrap:wrap;gap:.45rem;margin-top:.65rem}'
            '.divider{border:0;border-top:1px solid var(--bd);margin:1rem 0}'
            '.fold{margin-top:.75rem;border-top:1px solid var(--bd);padding-top:.65rem}'
            '.fold summary{cursor:pointer;font-size:.86rem;font-weight:600;color:var(--mu);list-style:none;display:inline-flex;align-items:center;gap:.35rem}'
            '.fold summary::-webkit-details-marker{display:none}'
            '.fold summary::before{content:"▸";color:var(--ac);transition:rotate .15s ease}'
            '.fold[open]>summary::before{rotate:90deg}'
            '.fold-body{margin-top:.65rem}'
            '.slider-meta{display:flex;justify-content:space-between;font-size:.8rem;margin-top:.35rem}'
            '.slider-val{font-weight:600}'
            '.subform{margin-top:.7rem;padding-top:.7rem;border-top:1px solid var(--bd)}'
            '.legal-foot{margin-top:.25rem;text-align:center;font-size:.82rem;color:var(--mu)}'
            '.legal-foot a{color:var(--mu);text-decoration:underline;text-underline-offset:.2em;margin:0 .35rem}'
            '.legal-foot a:hover{color:var(--ac)}'
            'input[type=email],input[type=password],input[type=text],input:not([type]),input[inputmode]{'
            'width:100%;padding:.6rem .8rem;margin:.32rem 0;border-radius:.6rem;border:1px solid var(--bd);'
            'background:var(--sf2);color:var(--fg);font-size:.93rem;outline:none;transition:border-color .15s}'
            'input:focus{border-color:var(--ac)}'
            'button{display:inline-flex;align-items:center;justify-content:center;gap:.35rem;cursor:pointer;'
            'font-size:.88rem;font-weight:600;padding:.55rem .9rem;border-radius:.6rem;border:1px solid transparent;'
            'background:var(--ac);color:var(--ac-fg);transition:transform .12s ease,opacity .15s}'
            'button:hover{opacity:.92}button:active{transform:scale(.98)}'
            'button.sec{background:var(--sf2);color:var(--fg);border-color:var(--bd)}'
            'button.danger{background:var(--dn-bg);color:var(--dn);border-color:color-mix(in srgb,var(--dn) 25%,transparent)}'
            'button.sm{padding:.34rem .62rem;font-size:.79rem;border-radius:.48rem}'
            'button:disabled{opacity:.45;cursor:not-allowed}'
            '.btn-gap{margin-right:.35rem}'
            '.switch-row{display:flex;align-items:center;gap:.55rem;margin:.55rem 0;font-size:.9rem;font-weight:500;cursor:pointer}'
            '.toast{position:sticky;bottom:1rem;margin-top:1.25rem;padding:.65rem .95rem;border-radius:.7rem;'
            'background:var(--sf);border:1px solid var(--bd);font-size:.88rem;box-shadow:0 8px 24px rgba(0,0,0,.12)}'
            '.toast:empty{display:none}'
            'input[type=range].ttl-slider{-webkit-appearance:none;appearance:none;width:100%;height:12px;border-radius:99px;'
            'background:linear-gradient(90deg,rgba(245,158,11,.28) 0%,rgba(245,158,11,.28) 33.33%,var(--bd) 33.33%,var(--bd) 100%);'
            'outline:none;margin:.4rem 0;cursor:pointer}'
            'input[type=range].ttl-slider::-webkit-slider-thumb{-webkit-appearance:none;appearance:none;width:24px;height:24px;'
            'border-radius:50%;background:var(--ac);border:3px solid var(--ac-fg);box-shadow:0 2px 6px rgba(0,0,0,.25)}'
            'input[type=range].ttl-slider::-moz-range-thumb{width:24px;height:24px;border-radius:50%;background:var(--ac);border:3px solid var(--ac-fg)}'
            '.otp-wrap{position:relative;display:grid;grid-template-columns:repeat(6,1fr);gap:.4rem;margin:.45rem 0}'
            '.otp-wrap[hidden]{display:none}'
            '.otp-cell{height:2.85rem;display:flex;align-items:center;justify-content:center;border-radius:.6rem;'
            'border:1px solid var(--bd);background:var(--sf2);font-family:ui-monospace,SFMono-Regular,Menlo,monospace;'
            'font-size:1.25rem;font-weight:700;transition:border-color .12s,box-shadow .12s}'
            '.otp-cell.on{border-color:var(--ac);box-shadow:0 0 0 2px color-mix(in srgb,var(--ac) 25%,transparent)}'
            '.otp-wrap input{position:absolute;inset:0;width:100%;height:100%;opacity:0;margin:0;padding:0;cursor:text}'
            'a{color:inherit;text-decoration:none}'
            '</style></head><body><main class="wrap">'
            + ('' if wide else f'<div class="card"><h1>{html.escape(title)}</h1>')
            + body_html
            + ('' if wide else '</div>')
            + '</main>'
            + (f'<script nonce="{nonce}">{script}</script>' if script else "")
            + "</body></html>"
        )
        csp = (
            f"default-src 'none'; style-src 'nonce-{nonce}'; script-src 'nonce-{nonce}'; "
            f"connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        )
        await self._send(send, status, doc.encode("utf-8"), b"text/html; charset=utf-8",
                         [(b"content-security-policy", csp.encode("ascii")), *extra])

    @staticmethod
    async def _read_json(receive, limit: int = 32768) -> dict | None:
        buf = b""
        deadline = time.monotonic() + 15.0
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
                break
        try:
            obj = json.loads(buf or b"{}")
            return obj if isinstance(obj, dict) else None
        except Exception:
            return None

    @staticmethod
    async def _read_raw(receive, limit: int = 32768) -> bytes | None:
        buf = b""
        deadline = time.monotonic() + 15.0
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

    def _require_web_user(self, scope, check_csrf: bool = False) -> dict | None:
        cookie = self._cookies(scope).get(SESSION_COOKIE, "")
        if not cookie:
            return None
        csrf = self._header(scope, b"x-csrf-token") if check_csrf else None
        return self.auth.verify_web_session(cookie, require_csrf=csrf)

    def _require_device(self, scope) -> dict | None:
        auth_hdrs = [v for k, v in (scope.get("headers") or []) if k.lower() == b"authorization"]
        if len(auth_hdrs) != 1:
            return None
        hdr = auth_hdrs[0].decode("latin-1")
        if not hdr.lower().startswith("bearer "):
            return None
        return self.auth.authenticate_device_token(hdr[7:].strip())

    # ---------- Built-in OAuth 2.1 Stateless Client Signing ----------

    def _client_sig(self, *parts: str) -> str:
        return base64.urlsafe_b64encode(
            hmac.new(self.auth._oauth_key, "\x1f".join(parts).encode(), hashlib.sha256).digest()
        ).rstrip(b"=").decode()

    def make_client_id(self, name: str, redirects: list[str], auth_method: str) -> str:
        payload = base64.urlsafe_b64encode(
            json.dumps({"n": name, "r": redirects, "a": auth_method, "jti": secrets.token_urlsafe(12)},
                       separators=(",", ":"), ensure_ascii=False).encode()
        ).rstrip(b"=").decode()
        return f"pmc2_{payload}.{self._client_sig('client', payload)[:24]}"

    def parse_client(self, client_id: str) -> dict | None:
        if not client_id.startswith("pmc2_") or "." not in client_id or len(client_id) > 2400:
            return None
        payload, sig = client_id[5:].rsplit(".", 1)
        if not hmac.compare_digest(sig, self._client_sig("client", payload)[:24]):
            return None
        try:
            c = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
            return {"name": c["n"], "redirects": c["r"], "auth": c["a"]}
        except Exception:
            return None

    def client_secret(self, client_id: str) -> str:
        return self._client_sig("secret", client_id)

    # ---------- Main ASGI Router ----------

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] == "lifespan":
            async with self.mcp_directory.session_manager.run():
                await self._inner(scope, receive, send)
            return
        if scope["type"] == "websocket":
            await self._inner(scope, receive, send)
            return
        if scope["type"] != "http":
            await self._inner(scope, receive, send)
            return

        path = scope["path"]
        method = scope["method"]

        if method == "OPTIONS" and not path.startswith("/mcp") and not path.startswith("/u/"):
            return await self._send(send, 204, b"", b"text/plain", self._cors_headers(scope))

        # 0a. Official Website (`GET /`), Docs & Public Pages, Static Assets (`GET /assets/*`), and Web Account Portal (`GET /console`)
        if path in ("/console", "/console/", "/portal") and method in ("GET", "HEAD"):
            return await self._handle_web_portal(scope, send)

        if method in ("GET", "HEAD"):
            site_pages = {
                "/": ("index.html", b"text/html; charset=utf-8"),
                "/docs": ("docs.html", b"text/html; charset=utf-8"),
                "/docs/": ("docs.html", b"text/html; charset=utf-8"),
                "/docs.html": ("docs.html", b"text/html; charset=utf-8"),
                "/claude": ("claude.html", b"text/html; charset=utf-8"),
                "/claude/": ("claude.html", b"text/html; charset=utf-8"),
                "/compare": ("compare.html", b"text/html; charset=utf-8"),
                "/compare/": ("compare.html", b"text/html; charset=utf-8"),
                "/connect": ("connect.html", b"text/html; charset=utf-8"),
                "/connect/": ("connect.html", b"text/html; charset=utf-8"),
                "/trust": ("trust.html", b"text/html; charset=utf-8"),
                "/trust/": ("trust.html", b"text/html; charset=utf-8"),
                "/en": ("en/index.html", b"text/html; charset=utf-8"),
                "/en/": ("en/index.html", b"text/html; charset=utf-8"),
                "/en/docs": ("en/docs.html", b"text/html; charset=utf-8"),
                "/en/docs/": ("en/docs.html", b"text/html; charset=utf-8"),
                "/en/claude": ("en/claude.html", b"text/html; charset=utf-8"),
                "/en/claude/": ("en/claude.html", b"text/html; charset=utf-8"),
                "/en/compare": ("en/compare.html", b"text/html; charset=utf-8"),
                "/en/compare/": ("en/compare.html", b"text/html; charset=utf-8"),
                "/en/connect": ("en/connect.html", b"text/html; charset=utf-8"),
                "/en/connect/": ("en/connect.html", b"text/html; charset=utf-8"),
                "/en/trust": ("en/trust.html", b"text/html; charset=utf-8"),
                "/en/trust/": ("en/trust.html", b"text/html; charset=utf-8"),
                "/llms.txt": ("llms.txt", b"text/plain; charset=utf-8"),
                "/sitemap.xml": ("sitemap.xml", b"application/xml; charset=utf-8"),
            }
            page_item = site_pages.get(path)
            if page_item:
                if await self._serve_site_file(send, page_item[0], page_item[1], method=method):
                    return
                if path == "/":
                    return await self._handle_web_portal(scope, send)
                return await self._json(send, 404, {"error": "not_found"}, scope)

        if path.startswith("/assets/") and method in ("GET", "HEAD"):
            asset_types = {
                "/assets/styles.css": ("assets/styles.css", b"text/css; charset=utf-8"),
                "/assets/site.js": ("assets/site.js", b"application/javascript; charset=utf-8"),
                "/assets/favicon.svg": ("assets/favicon.svg", b"image/svg+xml"),
                "/assets/og.png": ("assets/og.png", b"image/png"),
                "/assets/mail-logo.png": ("assets/mail-logo.png", b"image/png"),
            }
            item = asset_types.get(path)
            if item and await self._serve_site_file(send, item[0], item[1], method=method, cache_ctl=b"public, max-age=300"):
                return
            return await self._json(send, 404, {"error": "not_found"}, scope)

        # 0. Android Digital Asset Links (`/.well-known/assetlinks.json`) for CredentialManager Passkeys
        if path == "/.well-known/assetlinks.json":
            if method not in ("GET", "HEAD"):
                return await self._json(send, 405, {"error": "method_not_allowed"}, scope, [(b"allow", b"GET, HEAD")])
            pkg = os.environ.get("ANDROID_APP_PACKAGE", "org.palmrelay").strip() or "org.palmrelay"
            fps = [fp for fp, _ in parse_android_cert_fingerprints(os.environ.get("ANDROID_CERT_SHA256", ""))]
            statements = [{
                "relation": [
                    "delegate_permission/common.handle_all_urls",
                    "delegate_permission/common.get_login_creds",
                ],
                "target": {
                    "namespace": "android_app",
                    "package_name": pkg,
                    "sha256_cert_fingerprints": fps,
                },
            }] if fps else []
            return await self._json(send, 200, statements, scope)

        # 1. OAuth 2.1 Discovery & Client Registration / Authorization / Token
        if path == "/.well-known/oauth-protected-resource" or path.startswith("/.well-known/oauth-protected-resource/"):
            if method not in ("GET", "HEAD"):
                return await self._json(send, 405, {"error": "method_not_allowed"}, scope, [(b"allow", b"GET, HEAD")])
            suffix = path.removeprefix("/.well-known/oauth-protected-resource")
            res_path = suffix if re.fullmatch(r"/u/[a-f0-9]{16,64}/mcp", suffix) else "/mcp"
            return await self._json(send, 200, {
                "resource": f"{self.base_url}{res_path}",
                "authorization_servers": [self.base_url],
                "bearer_methods_supported": ["header"],
                "scopes_supported": ["phone"],
                "resource_name": "PalmRelay (Multi-User)",
            }, scope)

        if path in ("/.well-known/oauth-authorization-server", "/.well-known/openid-configuration") or \
                path.startswith(("/.well-known/oauth-authorization-server/", "/.well-known/openid-configuration/")):
            if method not in ("GET", "HEAD"):
                return await self._json(send, 405, {"error": "method_not_allowed"}, scope, [(b"allow", b"GET, HEAD")])
            return await self._json(send, 200, {
                "issuer": self.base_url,
                "authorization_endpoint": f"{self.base_url}/authorize",
                "token_endpoint": f"{self.base_url}/token",
                "registration_endpoint": f"{self.base_url}/register",
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
                "scopes_supported": ["phone"],
                "authorization_response_iss_parameter_supported": True,
            }, scope)

        if path == "/register":
            return await self._handle_oauth_register(scope, receive, send)
        if path == "/authorize":
            return await self._handle_oauth_authorize(scope, receive, send)
        if path == "/oauth/status":
            return await self._handle_oauth_status(scope, receive, send)
        if path == "/oauth/passkey-approve":
            return await self._handle_oauth_passkey_approve(scope, receive, send)
        if path == "/token":
            return await self._handle_oauth_token(scope, receive, send)

        # 2. User Account Registration, Login, Bind-Only Social OAuth & Hardware Passkeys
        if path.startswith("/auth/") or path.startswith("/account"):
            if scope.get("method", "GET").upper() not in ("GET", "HEAD"):
                # Login-CSRF defence: cookie-session routes are only called by this site's own pages
                # (or the Android app, which sends no Origin), and always with a JSON body. A cross-site
                # <form enctype="text/plain"> can neither set Content-Type: application/json nor hide Origin.
                origin = self._header(scope, b"origin")
                if origin and origin != self.base_url:
                    return await self._json(send, 403, {"error": "forbidden_origin"}, scope)
                ctype = self._header(scope, b"content-type").split(";")[0].strip().lower()
                if ctype and ctype != "application/json":
                    return await self._json(send, 415, {"error": "unsupported_media_type"}, scope)
            return await self._handle_account_routes(scope, receive, send)

        # 2b. Google Play RTDN Webhook (Pub/Sub Push)

        # 2c. Internal Signed Worker-to-GCP Control Endpoints (/internal/*)
        if path.startswith("/internal/"):
            return await self._handle_internal_proxy_routes(scope, receive, send)

        # 3. Android App Auto-Pairing, Settings Device Rename, Passkey Confirmation & Subscription APIs
        if path.startswith("/api/app/"):
            return await self._handle_app_routes(scope, receive, send)

        # 4. Multi-Tenant MCP Endpoints: `/u/<mcp_slug>/mcp` and `/mcp`
        expected_slug: str | None = None
        if path.startswith("/u/"):
            parts = path.split("/")
            if len(parts) >= 4 and parts[3].startswith("mcp"):
                expected_slug = parts[2]
            else:
                return await self._json(send, 404, {"error": "not_found"}, scope)

        if expected_slug is not None or path.startswith("/mcp"):
            return await self._handle_mcp_http(scope, receive, send, expected_slug=expected_slug)

        return await self._json(send, 404, {"error": "not_found"}, scope)

    # ---------- Web Account Portal (`GET /`, Strict Nonce-Only CSP, textContent-Only DOM) ----------

    async def _handle_web_portal(self, scope, send) -> None:
        user = self._require_web_user(scope, check_csrf=False)
        body = (
            '<header class="topbar">'
            '<div class="brand"><a href="/"><span class="brand-badge" aria-hidden="true">P</span><span>PalmRelay</span></a></div>'
            '<div class="nav-actions"><a href="/docs" class="pill">文件</a><span id="nav-badge" class="pill">控制台</span>'
            '<button id="btn-logout" class="sec sm" type="button" hidden>登出</button></div>'
            '</header>'
            '<div id="app">'
            '<section id="logged-out" class="bento" hidden>'
            '<div class="card"><h2>登入</h2>'
            '<form id="login-form">'
            '<input id="l-email" type="email" placeholder="Email" required autocomplete="username">'
            '<input id="l-pw" type="password" placeholder="密碼" required autocomplete="current-password">'
            '<div class="actions"><button type="submit">登入</button></div></form>'
            '<div id="login-mfa" class="subform" hidden>'
            '<p id="l-mfa-hint" class="muted"></p>'
            '<div id="l-mfa-totp-wrap" class="otp-wrap" hidden><input id="l-mfa-totp" inputmode="numeric" pattern="[0-9]*" maxlength="6" autocomplete="one-time-code" aria-label="6 位數 TOTP 驗證碼"></div>'
            '<div class="actions"><button id="btn-login-mfa" type="button">完成驗證</button></div></div>'
            '<details class="fold"><summary>忘記密碼</summary>'
            '<div class="fold-body">'
            '<form id="pwreset-start-form">'
            '<input id="pr-email" type="email" placeholder="帳號 Email" required autocomplete="email">'
            '<div class="actions"><button type="submit" class="sec sm">寄送驗證碼</button></div></form>'
            '<form id="pwreset-done-form" class="subform" hidden>'
            '<input id="pr-code" inputmode="numeric" maxlength="6" placeholder="6 位數信箱驗證碼" required>'
            '<input id="pr-pw" type="password" placeholder="新密碼（12 字以上）" required autocomplete="new-password">'
            '<input id="pr-totp" inputmode="numeric" maxlength="6" placeholder="TOTP 驗證碼（未綁定留空）">'
            '<div class="actions"><button type="submit" class="sm">重設密碼</button></div></form></div></details></div>'
            '<div class="card"><h2>註冊</h2>'
            '<form id="reg-start-form">'
            '<input id="r-email" type="email" placeholder="Email" required autocomplete="email">'
            '<input id="r-pw" type="password" placeholder="密碼（12 字以上）" required autocomplete="new-password">'
            '<div class="actions"><button type="submit" class="sec">寄送驗證碼</button></div></form>'
            '<div id="reg-step2" class="subform" hidden>'
            '<form id="reg-done-form">'
            '<div class="otp-wrap"><input id="r-ecode" inputmode="numeric" pattern="[0-9]*" maxlength="6" autocomplete="one-time-code" aria-label="6 位數信箱驗證碼" required></div>'
            '<div class="actions"><button type="submit">完成註冊</button></div></form></div></div>'
            '<p class="legal-foot span2">繼續即同意'
            '<a href="https://github.com/longtai-me/palmrelay/blob/main/legal/TERMS_OF_SERVICE.md" target="_blank" rel="noopener noreferrer">服務條款</a>·'
            '<a href="https://github.com/longtai-me/palmrelay/blob/main/legal/PRIVACY_POLICY.md" target="_blank" rel="noopener noreferrer">隱私權政策</a>·'
            '<a href="https://github.com/longtai-me/palmrelay/blob/main/SECURITY.md" target="_blank" rel="noopener noreferrer">安全說明</a></p>'
            '</section>'
            '<section id="logged-in" class="bento" hidden>'
            '<div class="card hero span2">'
            '<div class="subhead"><h2>專屬 MCP 端點</h2><p id="a-email" class="email-line"></p></div>'
            '<div id="a-pills" class="pills"></div>'
            '<pre id="a-mcp"></pre>'
            '<div class="actions">'
            '<button id="btn-copy-mcp" type="button">複製連結</button>'
            '<button id="btn-revoke-all" class="danger" type="button">全部撤銷 AI</button>'
            '<button id="btn-sub-refresh" class="sec" type="button">重新整理</button>'
            '</div>'
            '<details class="fold"><summary>連結效期與輪替</summary>'
            '<div class="fold-body">'
            '<p id="a-mcp-exp" class="muted"></p>'
            '<div class="slider-meta"><span id="mcp-days-lbl" class="slider-val">永久</span><span class="muted">1 個月 ← → 永久</span></div>'
            '<input id="mcp-days" class="ttl-slider" type="range" min="300" max="900" step="1" value="900">'
            '<div class="actions">'
            '<button id="btn-mcp-ttl" class="sec sm" type="button">套用時限</button>'
            '<button id="btn-mcp-rotate" class="sec sm" type="button">換新連結</button>'
            '</div></div></details></div>'
            '<div class="card"><h2>已配對手機</h2><p id="a-plan" class="muted"></p><div id="a-devs"></div></div>'
            '<div class="card"><h2>已授權 AI 與權杖</h2><p id="a-ai-quota" class="muted"></p>'
            '<div id="a-grants"></div>'
            '<details class="fold"><summary>產生新權杖</summary>'
            '<div class="fold-body">'
            '<form id="tok-form">'
            '<input id="tok-name" type="text" placeholder="權杖名稱（例：Claude CLI）">'
            '<div class="slider-meta"><span id="tok-days-lbl" class="slider-val">1 個月</span><span class="muted">1 個月 ← → 永久</span></div>'
            '<input id="tok-days" class="ttl-slider" type="range" min="300" max="900" step="1" value="300">'
            '<div class="actions"><button type="submit" class="sec sm">產生權杖</button></div></form>'
            '<pre id="tok-out" hidden></pre></div></details></div>'
            '<div class="card"><h2>驗證與密碼</h2>'
            '<p id="a-pk-info" class="muted"></p>'
            '<label class="switch-row"><input id="a-pk-sw" type="checkbox" disabled><span>用 Passkey 觸碰代替按允許</span></label>'
            '<p id="a-pk-hint" class="muted"></p>'
            '<div id="a-pks"></div>'
            '<div class="actions"><button id="btn-bind-pk" class="sm" type="button">綁定硬體 Passkey</button></div>'
            '<form id="bind-pk-form" class="subform" hidden>'
            '<input id="pk-pw" type="password" placeholder="目前密碼（綁定新硬體 Passkey 須驗證）" required autocomplete="current-password">'
            '<input id="pk-totp" inputmode="numeric" maxlength="6" autocomplete="one-time-code" placeholder="TOTP 驗證碼（未綁定留空）">'
            '<div class="actions"><button id="btn-pk-bind-go" type="submit" class="sm">觸碰安全金鑰並綁定</button></div></form>'
            '<hr class="divider">'
            '<p id="a-totp-info" class="muted"></p>'
            '<div class="actions">'
            '<button id="btn-setup-totp" class="sec sm" type="button">綁定 TOTP</button>'
            '<button id="btn-open-disable-totp" class="danger sm" type="button" hidden>解除 TOTP</button>'
            '<button id="btn-open-chpw" class="sec sm" type="button">變更密碼</button></div>'
            '<div id="totp-box" class="subform" hidden>'
            '<p class="muted">將密鑰加入驗證器後輸入目前密碼與 6 位數驗證碼：</p>'
            '<pre id="t-secret"></pre>'
            '<input id="t-pw" type="password" placeholder="目前密碼" required autocomplete="current-password">'
            '<div class="otp-wrap"><input id="t-code" inputmode="numeric" pattern="[0-9]*" maxlength="6" autocomplete="one-time-code" aria-label="6 位數 TOTP 驗證碼"></div>'
            '<div class="actions"><button id="btn-verify-totp" class="sm" type="button">啟用 TOTP</button></div></div>'
            '<form id="disable-totp-form" class="subform" hidden>'
            '<input id="dt-pw" type="password" placeholder="目前密碼" required autocomplete="current-password">'
            '<input id="dt-code" inputmode="numeric" maxlength="6" placeholder="目前 6 位數 TOTP" required>'
            '<div class="actions"><button type="submit" class="danger sm">確認解除 TOTP</button></div></form>'
            '<form id="chpw-form" class="subform" hidden>'
            '<input id="cp-old" type="password" placeholder="目前密碼" required autocomplete="current-password">'
            '<input id="cp-new" type="password" placeholder="新密碼（12 字以上）" required autocomplete="new-password">'
            '<input id="cp-totp" inputmode="numeric" maxlength="6" placeholder="TOTP 驗證碼（未綁定留空）">'
            '<div class="actions"><button type="submit" class="sm">確認變更密碼</button></div></form></div>'
            '<div class="card"><h2>方案與帳號</h2>'
            '<p id="s-official"></p><p id="s-slots" class="muted"></p><p id="s-lite" class="muted"></p>'
            '<div class="actions">'
            '<button id="btn-open-del-acct" class="danger sm" type="button">永久刪除帳號</button></div>'
            '<form id="del-acct-form" class="subform" hidden>'
            '<p class="muted">此操作無法復原，將清除所有裝置、授權與帳號資料。</p>'
            '<input id="del-pw" type="password" placeholder="目前密碼" required autocomplete="current-password">'
            '<input id="del-totp" inputmode="numeric" maxlength="6" placeholder="TOTP 驗證碼（未綁定留空）">'
            '<div class="actions"><button type="submit" class="danger sm">確認刪除帳號</button></div></form></div>'
            '</section>'
            '<div id="msg" class="toast" role="status" aria-live="polite"></div></div>'
        )
        init_csrf = user["csrf"] if user else ""
        script = (
            f"let CSRF={json.dumps(init_csrf)},REG_ID='',MFA_REQ=null;"
            "const $=id=>document.getElementById(id);"
            "const msg=t=>{$('msg').textContent=t||'';};"
            "function b64uToBuf(s){const b=atob(s.replace(/-/g,'+').replace(/_/g,'/')+'=='.slice((2-s.length*3)&3));return Uint8Array.from(b,c=>c.charCodeAt(0));}"
            "function bufToB64u(buf){return btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');}"
            "async function api(method,url,body){const h={};if(body!==undefined)h['Content-Type']='application/json';if(CSRF&&method!=='GET')h['X-CSRF-Token']=CSRF;"
            "const r=await fetch(url,{method,headers:h,body:body!==undefined?JSON.stringify(body):undefined,cache:'no-store'});"
            "const j=await r.json().catch(()=>({}));if(!r.ok)throw new Error(j.detail||j.error||('HTTP '+r.status));return j;}"
            "async function runPkGet(po){const pk=Object.assign({},po,{challenge:b64uToBuf(po.challenge),"
            "allowCredentials:po.allowCredentials.map(c=>Object.assign({},c,{id:b64uToBuf(c.id)}))});"
            "const cred=await navigator.credentials.get({publicKey:pk});"
            "return {id:cred.id,type:cred.type,response:{clientDataJSON:bufToB64u(cred.response.clientDataJSON),"
            "authenticatorData:bufToB64u(cred.response.authenticatorData),signature:bufToB64u(cred.response.signature)}};}"
            "async function stepupPk(purpose,context_id){msg('請觸碰已綁定的硬體 Passkey 完成驗證…');"
            "const po=await api('POST','/account/stepup/options',{purpose,context_id:context_id||''});return await runPkGet(po);}"
            "const fmtDate=s=>s>0?new Date(s*1000).toISOString().slice(0,10):'—';"
            "const fmtExp=s=>s>0?('到期 '+fmtDate(s)):'永久';"
            "const TTL_STOPS=["
            "[300,30,'1 個月'],[420,90,'3 個月'],[540,180,'6 個月'],[660,270,'9 個月'],[780,360,'12 個月'],[900,0,'永久']];"
            "let IS_PLUS=false,HAS_PK=false;"
            "function snapStop(val,allowPlus){const plus=allowPlus??IS_PLUS;const v=Math.max(plus?0:300,Math.min(900,Number(val)||300));"
            "const list=plus?TTL_STOPS:TTL_STOPS.filter(s=>s[0]>=300);"
            "return list.reduce((a,b)=>Math.abs(b[0]-v)<Math.abs(a[0]-v)?b:a);}"
            "function slingshotDot(el,rawV,py){const r=el.getBoundingClientRect();const ax=r.left+r.width/3,ay=r.top+r.height/2;"
            "const fx=r.left+(Math.max(0,Math.min(900,rawV))/900)*r.width,fy=py??ay;"
            "const dx=Math.max(36,ax-fx),dy=ay-fy;let x=fx,y=fy,vx=dx*11,vy=dy*11-160,t0=performance.now();"
            "const d=document.createElement('div');d.style.cssText='position:fixed;left:'+(x-14)+'px;top:'+(y-14)+'px;width:28px;height:28px;border-radius:50%;background:var(--ac);border:3px solid #ef4444;pointer-events:none;z-index:9999';"
            "document.body.appendChild(d);let last=t0;(function step(now){const dt=Math.min(.04,(now-last)/1000);last=now;x+=vx*dt;y+=vy*dt;vy+=1800*dt;"
            "const a=Math.max(0,1-(now-t0)/650);d.style.left=(x-14)+'px';d.style.top=(y-14)+'px';d.style.opacity=a;if(a>0.02)requestAnimationFrame(step);else d.remove();})(t0);}"
            "function bindSlider(el,lblEl){let lastY=null;el.addEventListener('pointermove',e=>{lastY=e.clientY;});el.addEventListener('pointerdown',e=>{lastY=e.clientY;});"
            "const sync=()=>{const raw=Number(el.value);lblEl.textContent=snapStop(raw,true)[2];};"
            "const snap=()=>{const raw=Number(el.value);if(!IS_PLUS&&raw<300){slingshotDot(el,raw,lastY);el.value='300';lblEl.textContent='🔒 Plus 專屬時效';setTimeout(()=>{lblEl.textContent=snapStop(el.value)[2];},900);return;}"
            "const st=snapStop(raw);el.value=String(st[0]);lblEl.textContent=st[2];};"
            "el.addEventListener('input',sync);el.addEventListener('change',snap);snap();return ()=>snapStop(el.value)[1];}"
            "const getTokDays=bindSlider($('tok-days'),$('tok-days-lbl'));"
            "const getMcpDays=bindSlider($('mcp-days'),$('mcp-days-lbl'));"
            "function initOtp(id){const el=$(id);if(!el||!el.parentElement)return;const w=el.parentElement;"
            "const cells=[];for(let i=0;i<6;i++){const c=document.createElement('div');c.className='otp-cell';w.insertBefore(c,el);cells.push(c);}"
            "const sync=()=>{const v=(el.value||'').replace(/\\D/g,'').slice(0,6);if(el.value!==v)el.value=v;"
            "const f=document.activeElement===el,ai=v.length<6?v.length:5;"
            "cells.forEach((c,i)=>{c.textContent=v[i]||'';c.className='otp-cell'+(f&&i===ai?' on':'');});};"
            "el.addEventListener('input',sync);el.addEventListener('focus',sync);el.addEventListener('blur',sync);sync();}"
            "['l-mfa-totp','r-ecode','t-code'].forEach(initOtp);"
            "function makeRow(title,sub,btnLabel,btnCls,onClick){const row=document.createElement('div');row.className='row';"
            "const meta=document.createElement('div');meta.className='row-meta';meta.textContent=title;"
            "if(sub){const sp=document.createElement('span');sp.className='row-sub mono';sp.textContent=sub;meta.appendChild(sp);}"
            "const b=document.createElement('button');b.type='button';b.className=btnCls;b.textContent=btnLabel;b.addEventListener('click',onClick);"
            "row.appendChild(meta);row.appendChild(b);return row;}"
            "function renderAccount(a){$('logged-out').hidden=true;$('logged-in').hidden=false;$('btn-logout').hidden=false;$('login-mfa').hidden=true;MFA_REQ=null;"
            "$('nav-badge').textContent='已登入';$('nav-badge').className='pill ok';"
            "$('a-email').textContent=a.email;"
            "const pills=$('a-pills');pills.textContent='';"
            "[['自架中繼',true],"
            "['裝置 '+a.device_count+'/'+a.max_devices,a.device_count>0],"
            "['AI '+a.ai_count+'/'+a.max_ai_grants,a.ai_count>0],"
            "[a.totp_enabled?'TOTP 已啟用':'TOTP 未綁定',a.totp_enabled],"
            "['硬體 Passkey '+a.passkey_count+' 把',a.passkey_count>0]].forEach(([t,ok])=>{"
            "const el=document.createElement('span');el.className='pill'+(ok?' ok':'');el.textContent=t;pills.appendChild(el);});"
            "IS_PLUS=false;"
            "$('a-ai-quota').textContent='AI 配額：'+a.ai_count+' / '+a.max_ai_grants;"
            "$('tok-days').dispatchEvent(new Event('input'));"
            "$('mcp-days').dispatchEvent(new Event('input'));"
            "$('a-mcp-exp').textContent='連結效期：'+fmtExp(a.mcp_url_expires_at);"
            "$('a-plan').textContent='已啟用 '+(a.active_device_count??a.device_count)+' / '+a.max_devices+' 支（共登入 '+a.device_count+' 支）'+((a.device_switch_cooldown_until>0?' · 切換冷卻剩 '+Math.max(1,Math.ceil((a.device_switch_cooldown_until-Date.now()/1000)/60))+' 分鐘':''));"
            "$('s-official').textContent='自架中繼：沒有付費方案，上限由管理者在 .env 設定';"
            "$('s-slots').textContent='手機槽位 '+(a.active_device_count??a.device_count)+' / '+a.max_devices+' · AI 配額 '+a.ai_count+' / '+a.max_ai_grants;"
            "$('s-lite').textContent='';"
            "$('a-mcp').textContent=a.mcp_url;"
            "const dl=$('a-devs');dl.textContent='';(a.devices||[]).forEach(d=>{"
            "const row=makeRow(d.device_name+(d.is_active?'（使用中）':'（待命中）'),d.device_id,'移除','danger sm',async()=>{"
            "try{renderAccount(await api('DELETE','/account/devices/'+encodeURIComponent(d.device_id)));msg('已移除裝置並中斷連線');}catch(e){msg(e.message);}});"
            "if(!d.is_active){const sb=document.createElement('button');sb.type='button';sb.className='sec sm btn-gap';sb.textContent='切換';"
            "sb.addEventListener('click',async()=>{try{renderAccount(await api('POST','/account/devices/switch',{activate_device_id:d.device_id}));msg('已切換分配手機');}catch(e){msg(e.message);}});"
            "row.insertBefore(sb,row.lastChild);}dl.appendChild(row);});"
            "if(!(a.devices||[]).length){const p=document.createElement('p');p.className='muted';p.textContent='尚未配對手機，請在 Android App「設定」分頁登入。';dl.appendChild(p);}"
            "const gl=$('a-grants');gl.textContent='';"
            "(a.oauth_grants||[]).forEach(g=>{"
            "gl.appendChild(makeRow(g.client_name||'OAuth AI',g.redirect_host+' · '+fmtExp(g.expires_at),'撤銷','danger sm',async()=>{"
            "try{renderAccount(await api('DELETE','/account/grants/'+encodeURIComponent(g.grant_id)));msg('已撤銷 OAuth 授權');}catch(e){msg(e.message);}}));});"
            "(a.client_tokens||[]).forEach(t=>{"
            "gl.appendChild(makeRow(t.name||'權杖','sha256:'+t.sha256.slice(0,12)+'… · '+fmtExp(t.expires_at),'撤銷','danger sm',async()=>{"
            "try{renderAccount(await api('DELETE','/account/tokens/'+encodeURIComponent(t.sha256)));msg('已撤銷權杖');}catch(e){msg(e.message);}}));});"
            "if(!(a.oauth_grants||[]).length&&!(a.client_tokens||[]).length){const p=document.createElement('p');p.className='muted';p.textContent='目前沒有已授權的 AI 用戶端。';gl.appendChild(p);}"
            "$('a-totp-info').textContent=a.totp_enabled?'狀態：已綁定（之後每次登入皆須輸入 TOTP）':'狀態：未綁定（可自由選擇是否啟用）';"
            "$('btn-setup-totp').hidden=!!a.totp_enabled;"
            "$('btn-open-disable-totp').hidden=!a.totp_enabled;"
            "if(!a.totp_enabled)$('disable-totp-form').hidden=true;"
            "$('a-pk-info').textContent='已綁定硬體 Passkey：'+a.passkey_count+' 把'+(a.passkey_count>0?'（之後每次登入皆須觸碰安全金鑰）':'（可自由選擇是否綁定）');"
            "const sw=$('a-pk-sw');sw.disabled=!a.passkey_switch_enabled;sw.checked=!!a.passkey_replace_allow;"
            "$('a-pk-hint').textContent=a.passkey_switch_enabled?'開啟後，AI 連線與敏感操作將改為觸碰安全金鑰確認（免 PIN）。':'請先綁定至少一把硬體 Passkey 才能開啟此開關。';"
            "HAS_PK=a.passkey_count>0;"
            "const pl=$('a-pks');pl.textContent='';(a.passkeys||[]).forEach(k=>{"
            "pl.appendChild(makeRow(k.name||'Hardware Key','AAGUID '+(k.aaguid||'').slice(0,12)+'…','刪除','danger sm',async()=>{"
            "try{const a1=await stepupPk('delete_passkey',k.cred_id);"
            "renderAccount(await api('DELETE','/account/passkeys/'+encodeURIComponent(k.cred_id),{passkey_assertion:a1}));msg('已刪除硬體 Passkey');}catch(e){msg(e.message);}}));});}"
            "async function boot(){try{renderAccount(await api('GET','/account'));}catch(_){$('logged-out').hidden=false;$('logged-in').hidden=true;$('btn-logout').hidden=true;}}"
            "$('login-form').addEventListener('submit',async e=>{e.preventDefault();const b=e.submitter||e.currentTarget.querySelector('button[type=submit]');if(b){if(b.disabled)return;b.disabled=true;}msg('登入中…');try{"
            "const r=await api('POST','/auth/login',{email:$('l-email').value,password:$('l-pw').value});"
            "if(r.action==='mfa_required'){MFA_REQ=r;$('login-mfa').hidden=false;$('l-mfa-totp-wrap').hidden=!r.require_totp;"
            "const reqs=[];if(r.require_totp)reqs.push('軟體金鑰 TOTP');if(r.require_passkey)reqs.push('硬體 Passkey 觸碰');"
            "$('l-mfa-hint').textContent='此帳號已綁定安全金鑰，登入需通過：'+reqs.join(' ＋ ');msg('請完成安全金鑰驗證');return;}"
            "CSRF=r.csrf_token;renderAccount(r.account);msg('登入成功');}catch(err){msg(err.message);}finally{if(b)b.disabled=false;}});"
            "$('btn-login-mfa').addEventListener('click',async e=>{const b=e.currentTarget;if(!MFA_REQ||b.disabled)return;b.disabled=true;msg('驗證中…');try{"
            "let assertion=null;if(MFA_REQ.require_passkey){const po=MFA_REQ.passkey_options;"
            "const pk=Object.assign({},po,{challenge:b64uToBuf(po.challenge),allowCredentials:po.allowCredentials.map(c=>Object.assign({},c,{id:b64uToBuf(c.id)}))});"
            "const cred=await navigator.credentials.get({publicKey:pk});"
            "assertion={id:cred.id,type:cred.type,response:{clientDataJSON:bufToB64u(cred.response.clientDataJSON),"
            "authenticatorData:bufToB64u(cred.response.authenticatorData),signature:bufToB64u(cred.response.signature)}};}"
            "const r=await api('POST','/auth/login/mfa',{mfa_ticket:MFA_REQ.mfa_ticket,totp_code:$('l-mfa-totp').value,passkey_assertion:assertion});"
            "CSRF=r.csrf_token;renderAccount(r.account);msg('登入成功');}catch(err){msg(err.message||'驗證失敗');}finally{b.disabled=false;}});"
            "$('reg-start-form').addEventListener('submit',async e=>{e.preventDefault();const b=e.submitter||e.currentTarget.querySelector('button[type=submit]');if(b){if(b.disabled)return;b.disabled=true;}msg('處理中…');try{"
            "const r=await api('POST','/auth/register/start',{email:$('r-email').value,password:$('r-pw').value});"
            "REG_ID=r.reg_id;$('reg-step2').hidden=false;msg('已寄出 6 位數信箱驗證碼，請輸入後完成註冊');}catch(err){msg(err.message);}finally{if(b)b.disabled=false;}});"
            "$('reg-done-form').addEventListener('submit',async e=>{e.preventDefault();const b=e.submitter||e.currentTarget.querySelector('button[type=submit]');if(b){if(b.disabled)return;b.disabled=true;}msg('驗證中…');try{"
            "await api('POST','/auth/register/complete',{reg_id:REG_ID,email_code:$('r-ecode').value});"
            "$('reg-step2').hidden=true;msg('註冊成功！現在可以直接於上方用 Email + 密碼登入。');}catch(err){msg(err.message);}finally{if(b)b.disabled=false;}});"
            "$('btn-setup-totp').addEventListener('click',async()=>{try{const r=await api('POST','/account/totp/setup');"
            "$('t-secret').textContent=r.totp_secret;$('totp-box').hidden=false;msg('請加入驗證器並輸入 6 碼完成綁定');}catch(e){msg(e.message);}});"
            "$('btn-verify-totp').addEventListener('click',async()=>{try{const payload={totp_code:$('t-code').value,password:$('t-pw').value};"
            "if(HAS_PK)payload.passkey_assertion=await stepupPk('add_totp','');"
            "const a=await api('POST','/account/totp/verify',payload);"
            "$('totp-box').hidden=true;$('t-code').value='';$('t-pw').value='';renderAccount(a);msg('已啟用軟體金鑰（TOTP）！');}catch(e){msg(e.message);}});"
            "$('btn-open-disable-totp').addEventListener('click',()=>{$('disable-totp-form').hidden=!$('disable-totp-form').hidden;});"
            "$('disable-totp-form').addEventListener('submit',async e=>{e.preventDefault();try{"
            "const payload={password:$('dt-pw').value,totp_code:$('dt-code').value};"
            "if(HAS_PK)payload.passkey_assertion=await stepupPk('disable_totp','');"
            "const a=await api('POST','/account/totp/disable',payload);"
            "$('dt-pw').value='';$('dt-code').value='';$('disable-totp-form').hidden=true;renderAccount(a);msg('已解除綁定軟體金鑰（TOTP）');}catch(err){msg(err.message);}});"
            "$('btn-open-chpw').addEventListener('click',()=>{$('chpw-form').hidden=!$('chpw-form').hidden;});"
            "$('chpw-form').addEventListener('submit',async e=>{e.preventDefault();msg('變更中…');try{"
            "const payload={old_password:$('cp-old').value,new_password:$('cp-new').value,totp_code:$('cp-totp').value};"
            "if(HAS_PK)payload.passkey_assertion=await stepupPk('change_password','');"
            "await api('POST','/auth/password',payload);CSRF='';HAS_PK=false;$('cp-old').value='';$('cp-new').value='';$('cp-totp').value='';$('chpw-form').hidden=true;"
            "$('logged-in').hidden=true;$('logged-out').hidden=false;$('btn-logout').hidden=true;$('nav-badge').textContent='端對端安全中繼';$('nav-badge').className='pill';msg('密碼已變更，請使用新密碼重新登入');}catch(err){msg(err.message);}});"
            "$('btn-copy-mcp').addEventListener('click',()=>{navigator.clipboard&&navigator.clipboard.writeText($('a-mcp').textContent).then(()=>msg('已複製專屬 MCP 網址'));});"
            "$('btn-mcp-ttl').addEventListener('click',async()=>{try{renderAccount(await api('POST','/account/mcp-link',{ttl_days:getMcpDays(),rotate:false}));msg('已更新專屬連結時限');}catch(e){msg(e.message);}});"
            "$('btn-mcp-rotate').addEventListener('click',async()=>{try{renderAccount(await api('POST','/account/mcp-link',{ttl_days:getMcpDays(),rotate:true}));msg('已換發新的專屬 MCP 連結');}catch(e){msg(e.message);}});"
            "$('btn-logout').addEventListener('click',async()=>{try{await api('POST','/auth/logout');CSRF='';$('logged-in').hidden=true;$('logged-out').hidden=false;$('btn-logout').hidden=true;$('nav-badge').textContent='端對端安全中繼';$('nav-badge').className='pill';msg('已登出');}catch(e){msg(e.message);}});"
            "$('pwreset-start-form').addEventListener('submit',async e=>{e.preventDefault();msg('處理中…');try{await api('POST','/auth/password-reset/start',{email:$('pr-email').value});$('pwreset-done-form').hidden=false;msg('若此信箱已註冊，已寄出 6 位數重設驗證碼');}catch(err){msg(err.message);}});"
            "$('pwreset-done-form').addEventListener('submit',async e=>{e.preventDefault();msg('重設中…');try{"
            "const payload={email:$('pr-email').value,email_code:$('pr-code').value,new_password:$('pr-pw').value,totp_code:$('pr-totp').value};"
            "let r=await api('POST','/auth/password-reset/complete',payload);"
            "if(r.action==='passkey_required'&&r.passkey_options){msg('請觸碰已綁定的硬體 Passkey 以確認重設密碼…');"
            "payload.passkey_assertion=await runPkGet(r.passkey_options);"
            "r=await api('POST','/auth/password-reset/complete',payload);}"
            "$('pwreset-done-form').hidden=true;$('pr-code').value='';$('pr-pw').value='';$('pr-totp').value='';msg('密碼已重設，所有裝置已登出，請使用新密碼登入');}catch(err){msg(err.message);}});"
            "$('btn-open-del-acct').addEventListener('click',()=>{$('del-acct-form').hidden=!$('del-acct-form').hidden;});"
            "$('del-acct-form').addEventListener('submit',async e=>{e.preventDefault();if(!confirm('確定要永久刪除 PalmRelay 帳號與所有資料嗎？此操作無法復原。'))return;msg('刪除中…');try{"
            "const payload={password:$('del-pw').value,totp_code:$('del-totp').value};"
            "if(HAS_PK)payload.passkey_assertion=await stepupPk('delete_account','');"
            "await api('POST','/account/delete',payload);CSRF='';HAS_PK=false;$('del-pw').value='';$('del-totp').value='';$('del-acct-form').hidden=true;$('logged-in').hidden=true;$('logged-out').hidden=false;$('btn-logout').hidden=true;$('nav-badge').textContent='端對端安全中繼';$('nav-badge').className='pill';msg('帳號與所有資料已永久刪除');}catch(err){msg(err.message);}});"
            "$('btn-revoke-all').addEventListener('click',async()=>{try{renderAccount(await api('POST','/account/revoke-all'));msg('已撤銷所有 AI 授權與權杖');}catch(e){msg(e.message);}});"
            "$('tok-form').addEventListener('submit',async e=>{e.preventDefault();try{"
            "const r=await api('POST','/account/tokens',{name:$('tok-name').value,ttl_days:getTokDays()});"
            "$('tok-name').value='';$('tok-out').textContent=r.token;$('tok-out').hidden=false;"
            "renderAccount(await api('GET','/account'));msg('已產生權杖（僅顯示一次，請立即複製）');}catch(err){msg(err.message);}});"
            "$('a-pk-sw').addEventListener('change',async()=>{const next=$('a-pk-sw').checked;try{"
            "const payload={passkey_replace_allow:next};if(!next&&HAS_PK)payload.passkey_assertion=await stepupPk('passkey_policy','disable');"
            "renderAccount(await api('PATCH','/account/passkey-policy',payload));msg('已更新設定');}catch(e){$('a-pk-sw').checked=!next;msg(e.message);}});"
            "$('btn-bind-pk').addEventListener('click',()=>{$('bind-pk-form').hidden=!$('bind-pk-form').hidden;if(!$('bind-pk-form').hidden)$('pk-pw').focus();});"
            "$('bind-pk-form').addEventListener('submit',async e=>{e.preventDefault();const b=$('btn-pk-bind-go');if(b.disabled)return;b.disabled=true;try{"
            "const PK_PW=$('pk-pw').value;if(!PK_PW){msg('請輸入目前密碼');return;}"
            "msg('請插入並觸碰要綁定的安全金鑰…');"
            "const opts=await api('POST','/account/passkeys/register/options');"
            "const pk=Object.assign({},opts,{challenge:b64uToBuf(opts.challenge),user:Object.assign({},opts.user,{id:b64uToBuf(opts.user.id)}),"
            "excludeCredentials:(opts.excludeCredentials||[]).map(c=>Object.assign({},c,{id:b64uToBuf(c.id)}))});"
            "const c=await navigator.credentials.create({publicKey:pk});"
            "const res=await api('POST','/account/passkeys/register/verify',{name:'Hardware Key',password:PK_PW,totp_code:$('pk-totp').value,credential:{id:c.id,type:c.type,"
            "response:{clientDataJSON:bufToB64u(c.response.clientDataJSON),attestationObject:bufToB64u(c.response.attestationObject)}}});"
            "$('pk-pw').value='';$('pk-totp').value='';$('bind-pk-form').hidden=true;renderAccount(res);msg('已綁定硬體 Passkey！');}catch(e){msg(e.message||'綁定失敗');}finally{b.disabled=false;}});"
            "$('btn-sub-refresh').addEventListener('click',async()=>{try{renderAccount(await api('GET','/account'));msg('已更新訂閱狀態');}catch(e){msg(e.message);}});"
            "boot();"
        )
        await self._page(send, 200, "控制台", body, script, wide=True)

    # ---------- Account & Social & Passkey HTTP Handlers ----------

    async def _handle_account_routes(self, scope, receive, send) -> None:
        path, method = scope["path"], scope["method"]
        ip = self._client_ip(scope)
        ua = self._header(scope, b"user-agent")

        try:
            if path == "/auth/register/start" and method == "POST":
                body = await self._read_json(receive)
                if not body:
                    return await self._json(send, 400, {"error": "invalid_json"}, scope)
                res = await self.auth.start_registration(
                    str(body.get("email", "")), str(body.get("password", "")), ip=ip
                )
                return await self._json(send, 200, res, scope)

            if path == "/auth/register/complete" and method == "POST":
                body = await self._read_json(receive)
                if not body:
                    return await self._json(send, 400, {"error": "invalid_json"}, scope)
                dev_id = str(body.get("device_id", "")).strip()
                if dev_id:
                    res = await self.auth.complete_registration_and_pair(
                        str(body.get("reg_id", "")),
                        str(body.get("email_code", "")),
                        str(body.get("totp_code", "")),
                        device_id=dev_id,
                        device_name=str(body.get("device_name", "")),
                        ip=ip, user_agent=ua,
                    )
                    return await self._json(send, 201, res, scope)
                acct = self.auth.complete_registration(
                    str(body.get("reg_id", "")),
                    str(body.get("email_code", "")),
                    str(body.get("totp_code", "")),
                    ip=ip,
                )
                return await self._json(send, 201, {"status": "registered", "account": acct}, scope)

            if path == "/auth/login" and method == "POST":
                body = await self._read_json(receive)
                if not body:
                    return await self._json(send, 400, {"error": "invalid_json"}, scope)
                res = await self.auth.login_web(
                    str(body.get("email", "")),
                    str(body.get("password", "")),
                    str(body.get("totp_code", "")),
                    ip=ip, user_agent=ua,
                )
                if res.get("action") == "mfa_required":
                    return await self._json(send, 200, res, scope)
                cookie = f"{SESSION_COOKIE}={res['session']}; Path=/; Max-Age=604800; HttpOnly; Secure; SameSite=Lax"
                return await self._json(
                    send, 200, {"csrf_token": res["csrf_token"], "account": res["account"]},
                    scope, extra=[(b"set-cookie", cookie.encode("latin-1"))],
                )

            if path == "/auth/login/mfa" and method == "POST":
                body = await self._read_json(receive)
                if not body:
                    return await self._json(send, 400, {"error": "invalid_json"}, scope)
                res = await self.auth.complete_web_login_mfa(
                    str(body.get("mfa_ticket", "")),
                    totp_code=str(body.get("totp_code", "")),
                    passkey_assertion=body.get("passkey_assertion"),
                    ip=ip, user_agent=ua,
                )
                cookie = f"{SESSION_COOKIE}={res['session']}; Path=/; Max-Age=604800; HttpOnly; Secure; SameSite=Lax"
                return await self._json(
                    send, 200, {"csrf_token": res["csrf_token"], "account": res["account"]},
                    scope, extra=[(b"set-cookie", cookie.encode("latin-1"))],
                )

            if path == "/auth/logout" and method == "POST":
                user = self._require_web_user(scope, check_csrf=True)
                if not user:
                    return await self._json(send, 401, {"error": "unauthorized"}, scope)
                self.auth.revoke_all_sessions(user["id"], ip=ip)
                clear = f"{SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax"
                return await self._json(send, 200, {"status": "logged_out"}, scope,
                                        extra=[(b"set-cookie", clear.encode("latin-1"))])

            if path == "/auth/password" and method == "POST":
                user = self._require_web_user(scope, check_csrf=True)
                if not user:
                    return await self._json(send, 401, {"error": "unauthorized"}, scope)
                body = await self._read_json(receive)
                if not body:
                    return await self._json(send, 400, {"error": "invalid_json"}, scope)
                await asyncio.to_thread(
                    self.auth.change_password,
                    user["id"], str(body.get("old_password", "")),
                    str(body.get("new_password", "")), str(body.get("totp_code", "")),
                    body.get("passkey_assertion"), ip,
                )
                # Always run kick_user on the asyncio event loop after off-loop password change completes.
                self.kick_user(user["id"])
                clear = f"{SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax"
                return await self._json(send, 200, {"status": "password_changed"}, scope,
                                        extra=[(b"set-cookie", clear.encode("latin-1"))])

            if path == "/auth/password-reset/start" and method == "POST":
                body = await self._read_json(receive)
                if not body:
                    return await self._json(send, 400, {"error": "invalid_json"}, scope)
                res = await self.auth.start_password_reset(str(body.get("email", "")), ip=ip)
                return await self._json(send, 200, res, scope)

            if path == "/auth/password-reset/complete" and method == "POST":
                body = await self._read_json(receive)
                if not body:
                    return await self._json(send, 400, {"error": "invalid_json"}, scope)
                res = await self.auth.complete_password_reset(
                    str(body.get("email", "")),
                    str(body.get("email_code", "")),
                    str(body.get("new_password", "")),
                    totp_code=str(body.get("totp_code", "")),
                    passkey_assertion=body.get("passkey_assertion"),
                    ip=ip,
                )
                return await self._json(send, 200, res, scope)

            if path == "/account/delete" and method == "POST":
                user = self._require_web_user(scope, check_csrf=True)
                if not user:
                    return await self._json(send, 401, {"error": "unauthorized"}, scope)
                body = await self._read_json(receive)
                if not body:
                    return await self._json(send, 400, {"error": "invalid_json"}, scope)
                await self.auth.delete_account(
                    user["id"], str(body.get("password", "")),
                    totp_code=str(body.get("totp_code", "")),
                    passkey_assertion=body.get("passkey_assertion"), ip=ip,
                )
                clear = f"{SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax"
                return await self._json(send, 200, {"status": "account_deleted"}, scope,
                                        extra=[(b"set-cookie", clear.encode("latin-1"))])

            # Social OAuth: /auth/social/<provider>/(login|bind|callback)
            m_soc = re.fullmatch(r"/auth/social/(google|github|meta)/(login|bind|callback)", path)
            if m_soc:
                provider, action = m_soc.group(1), m_soc.group(2)
                if action == "login" and method == "GET":
                    self.auth.consume_rate_limit(f"social_login:{ip}", limit=20, window=300.0)
                    res = self.auth.start_social_flow(provider, purpose="login")
                    st_cookie = f"{SOCIAL_STATE_COOKIE}={res['state']}; Path=/; Max-Age=600; HttpOnly; Secure; SameSite=Lax"
                    return await self._json(send, 200, res, scope, extra=[(b"set-cookie", st_cookie.encode("latin-1"))])
                if action == "bind" and method == "POST":
                    user = self._require_web_user(scope, check_csrf=True)
                    if not user:
                        return await self._json(send, 401, {"error": "must_login_before_binding"}, scope)
                    body = await self._read_json(receive) or {}
                    res = self.auth.start_social_flow(
                        provider,
                        purpose="bind",
                        user_id=user["id"],
                        password=str(body.get("password", "")),
                        totp_code=str(body.get("totp_code", "")),
                        passkey_assertion=body.get("passkey_assertion"),
                    )
                    st_cookie = f"{SOCIAL_STATE_COOKIE}={res['state']}; Path=/; Max-Age=600; HttpOnly; Secure; SameSite=Lax"
                    return await self._json(send, 200, res, scope, extra=[(b"set-cookie", st_cookie.encode("latin-1"))])
                if action == "callback" and method in ("GET", "POST"):
                    if method == "GET":
                        q = _single_params(scope.get("query_string", b"").decode("latin-1")) or {}
                        state, code, totp = q.get("state", ""), q.get("code", ""), ""
                    else:
                        body = await self._read_json(receive) or {}
                        state = str(body.get("state", ""))
                        code = str(body.get("code", ""))
                        totp = str(body.get("totp_code", ""))
                    # Bind OAuth state to the initiating browser via HttpOnly cookie to prevent Login-CSRF.
                    cookie_state = self._cookies(scope).get(SOCIAL_STATE_COOKIE, "")
                    if not state or not cookie_state or not hmac.compare_digest(cookie_state, state):
                        return await self._json(send, 403, {"error": "forbidden", "detail": "invalid_social_state_cookie"}, scope)
                    sess_user = self._require_web_user(scope, check_csrf=(method == "POST"))
                    res = await self.auth.handle_social_callback(
                        provider, state=state, code=code,
                        session_user_id=(sess_user["id"] if sess_user else ""),
                        totp_code=totp, ip=ip, user_agent=ua,
                    )
                    clear_state = f"{SOCIAL_STATE_COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax"
                    if res.get("action") == "logged_in":
                        cookie = f"{SESSION_COOKIE}={res['session']}; Path=/; Max-Age=604800; HttpOnly; Secure; SameSite=Lax"
                        return await self._json(
                            send, 200, {"action": "logged_in", "csrf_token": res["csrf_token"], "account": res["account"]},
                            scope, extra=[
                                (b"set-cookie", cookie.encode("latin-1")),
                                (b"set-cookie", clear_state.encode("latin-1")),
                            ],
                        )
                    return await self._json(send, 200, res, scope, extra=[(b"set-cookie", clear_state.encode("latin-1"))])

            if path == "/auth/social/mfa" and method == "POST":
                body = await self._read_json(receive)
                if not body:
                    return await self._json(send, 400, {"error": "invalid_json"}, scope)
                res = await self.auth.complete_social_login_mfa(
                    str(body.get("mfa_ticket", "")),
                    totp_code=str(body.get("totp_code", "")),
                    passkey_assertion=body.get("passkey_assertion"),
                    ip=ip, user_agent=ua,
                )
                cookie = f"{SESSION_COOKIE}={res['session']}; Path=/; Max-Age=604800; HttpOnly; Secure; SameSite=Lax"
                return await self._json(
                    send, 200, {"csrf_token": res["csrf_token"], "account": res["account"]},
                    scope, extra=[(b"set-cookie", cookie.encode("latin-1"))],
                )

            # Authenticated /account endpoints
            if path == "/account" and method == "GET":
                user = self._require_web_user(scope, check_csrf=False)
                if not user:
                    return await self._json(send, 401, {"error": "unauthorized"}, scope)
                return await self._json(send, 200, self.auth.account_summary(user["id"]), scope)

            if path == "/account/totp/setup" and method == "POST":
                user = self._require_web_user(scope, check_csrf=True)
                if not user:
                    return await self._json(send, 401, {"error": "unauthorized"}, scope)
                return await self._json(send, 200, self.auth.start_totp_setup(user["id"]), scope)

            if path == "/account/totp/verify" and method == "POST":
                user = self._require_web_user(scope, check_csrf=True)
                if not user:
                    return await self._json(send, 401, {"error": "unauthorized"}, scope)
                body = await self._read_json(receive) or {}
                summary = await asyncio.to_thread(
                    self.auth.verify_totp_setup, user["id"], str(body.get("totp_code", "")),
                    str(body.get("password", "")), ip, body.get("passkey_assertion"),
                )
                await self._notify_security_factor_safe(summary.get("email", ""), "軟體金鑰（TOTP）", ip, "added")
                return await self._json(send, 200, summary, scope)

            if path == "/account/totp/disable" and method == "POST":
                user = self._require_web_user(scope, check_csrf=True)
                if not user:
                    return await self._json(send, 401, {"error": "unauthorized"}, scope)
                body = await self._read_json(receive) or {}
                summary = await asyncio.to_thread(
                    self.auth.disable_totp,
                    user["id"], str(body.get("password", "")), str(body.get("totp_code", "")),
                    body.get("passkey_assertion"), ip,
                )
                await self._notify_security_factor_safe(summary.get("email", ""), "軟體金鑰（TOTP）", ip, "removed")
                return await self._json(send, 200, summary, scope)

            if path == "/account/passkeys/register/options" and method == "POST":
                user = self._require_web_user(scope, check_csrf=True)
                if not user:
                    return await self._json(send, 401, {"error": "unauthorized"}, scope)
                return await self._json(send, 200, self.auth.start_passkey_registration(user["id"]), scope)

            if path == "/account/passkeys/register/verify" and method == "POST":
                user = self._require_web_user(scope, check_csrf=True)
                if not user:
                    return await self._json(send, 401, {"error": "unauthorized"}, scope)
                body = await self._read_json(receive)
                if not body:
                    return await self._json(send, 400, {"error": "invalid_json"}, scope)
                pk_name = str(body.get("name", "Hardware Key"))
                summary = await asyncio.to_thread(
                    self.auth.complete_passkey_registration,
                    user["id"], body.get("credential") or {}, name=pk_name,
                    step_up_assertion=body.get("passkey_assertion") or body.get("step_up_assertion"),
                    password=str(body.get("password", "")), ip=ip,
                    totp_code=str(body.get("totp_code", "")),
                )
                await self._notify_security_factor_safe(summary.get("email", ""), f"硬體 Passkey（{pk_name}）", ip, "added")
                return await self._json(send, 201, summary, scope)

            if path == "/account/stepup/options" and method == "POST":
                user = self._require_web_user(scope, check_csrf=True)
                if not user:
                    return await self._json(send, 401, {"error": "unauthorized"}, scope)
                body = await self._read_json(receive) or {}
                purpose = str(body.get("purpose", "")).strip()
                if purpose not in ("delete_passkey", "passkey_policy", "delete_account", "change_password", "disable_totp", "add_passkey", "add_totp", "social_bind"):
                    return await self._json(send, 400, {"error": "invalid_stepup_purpose"}, scope)
                # A hardware key's ID can be 1024 bytes (about 1366 characters as base64url); it is compared in
                # full later, so a longer value is refused, never cut short.
                ctx_id = str(body.get("context_id", ""))
                if len(ctx_id) > 2048:
                    return await self._json(send, 400, {"error": "context_id_too_long"}, scope)
                return await self._json(
                    send, 200, self.auth.start_passkey_assertion(user["id"], purpose=purpose, context_id=ctx_id), scope
                )

            if path.startswith("/account/passkeys/") and method == "DELETE":
                user = self._require_web_user(scope, check_csrf=True)
                if not user:
                    return await self._json(send, 401, {"error": "unauthorized"}, scope)
                cred_id = path.removeprefix("/account/passkeys/").strip()
                body = await self._read_json(receive) or {}
                summary = self.auth.delete_passkey(
                    user["id"], cred_id, passkey_assertion=body.get("passkey_assertion"), ip=ip
                )
                await self._notify_security_factor_safe(summary.get("email", ""), "硬體 Passkey", ip, "removed")
                return await self._json(send, 200, summary, scope)

            if path == "/account/passkey-policy" and method == "PATCH":
                user = self._require_web_user(scope, check_csrf=True)
                if not user:
                    return await self._json(send, 401, {"error": "unauthorized"}, scope)
                body = await self._read_json(receive)
                if not body or not isinstance(body.get("passkey_replace_allow"), bool):
                    return await self._json(send, 400, {"error": "passkey_replace_allow boolean required"}, scope)
                summary = self.auth.set_passkey_replace_allow(
                    user["id"], body["passkey_replace_allow"],
                    passkey_assertion=body.get("passkey_assertion"), ip=ip,
                )
                return await self._json(send, 200, summary, scope)

            if path.startswith("/account/social/") and method == "DELETE":
                user = self._require_web_user(scope, check_csrf=True)
                if not user:
                    return await self._json(send, 401, {"error": "unauthorized"}, scope)
                prv = path.removeprefix("/account/social/").strip()
                return await self._json(send, 200, self.auth.unbind_social(user["id"], prv, ip=ip), scope)

            if path == "/account/tokens" and method == "POST":
                user = self._require_web_user(scope, check_csrf=True)
                if not user:
                    return await self._json(send, 401, {"error": "unauthorized"}, scope)
                body = await self._read_json(receive) or {}
                raw_days = body.get("ttl_days", DEFAULT_GRANT_DAYS)
                return await self._json(
                    send, 201,
                    self.auth.create_mcp_client_token(user["id"], str(body.get("name", "AI")), ip=ip, ttl_days=raw_days),
                    scope,
                )

            if path.startswith("/account/devices/") and method == "DELETE":
                user = self._require_web_user(scope, check_csrf=True)
                if not user:
                    return await self._json(send, 401, {"error": "unauthorized"}, scope)
                target_dev = unquote(path.removeprefix("/account/devices/").strip())
                self.auth.remove_device(user["id"], target_dev, ip=ip)
                self.kick_user(user["id"], device_id=target_dev)
                return await self._json(send, 200, self.auth.account_summary(user["id"]), scope)

            if path.startswith("/account/grants/") and method == "DELETE":
                user = self._require_web_user(scope, check_csrf=True)
                if not user:
                    return await self._json(send, 401, {"error": "unauthorized"}, scope)
                gid = unquote(path.removeprefix("/account/grants/").strip())
                self.auth.revoke_mcp_oauth_grant(user["id"], gid, ip=ip)
                self.kick_e2ee(user["id"], caller=f"oauth:{gid[:8]}")
                return await self._json(send, 200, self.auth.account_summary(user["id"]), scope)

            if path.startswith("/account/tokens/") and method == "POST":
                user = self._require_web_user(scope, check_csrf=True)
                if not user:
                    return await self._json(send, 401, {"error": "unauthorized"}, scope)
                sha = unquote(path.removeprefix("/account/tokens/").strip())
                body = await self._read_json(receive) or {}
                summary = self.auth.extend_mcp_client_token(user["id"], sha, ttl_days=body.get("ttl_days", 0), ip=ip)
                # BE-24: a live /e2ee socket keeps the deadline it was opened with, so a new finite expiry closes
                # the token's sockets; the proxy reconnects at once and is then held to the new deadline.
                if self._token_deadline(summary, sha) > 0:
                    self.kick_e2ee(user["id"], caller=f"token:{sha[:8]}")
                return await self._json(send, 200, summary, scope)

            if path.startswith("/account/tokens/") and method == "DELETE":
                user = self._require_web_user(scope, check_csrf=True)
                if not user:
                    return await self._json(send, 401, {"error": "unauthorized"}, scope)
                sha = unquote(path.removeprefix("/account/tokens/").strip())
                self.auth.revoke_mcp_client_token(user["id"], sha, ip=ip)
                self.kick_e2ee(user["id"], caller=f"token:{sha[:8]}")
                return await self._json(send, 200, self.auth.account_summary(user["id"]), scope)

            if path == "/account/revoke-all" and method == "POST":
                user = self._require_web_user(scope, check_csrf=True)
                if not user:
                    return await self._json(send, 401, {"error": "unauthorized"}, scope)
                self.auth.revoke_all_ai_grants(user["id"], ip=ip)
                for k in [k for k, c in self._oauth_codes.items() if c.get("user_id") == user["id"]]:
                    self._oauth_codes.pop(k, None)
                rt = self.users.get(user["id"])
                if rt:
                    for dev in rt.devices.values():
                        dev.client_hashes.clear()
                self.kick_e2ee(user["id"])
                return await self._json(send, 200, self.auth.account_summary(user["id"]), scope)

            if path == "/account/devices/switch" and method == "POST":
                user = self._require_web_user(scope, check_csrf=True)
                if not user:
                    return await self._json(send, 401, {"error": "unauthorized"}, scope)
                body = await self._read_json(receive) or {}
                summary, deactivated = self.auth.switch_active_device(
                    user["id"],
                    activate_device_id=str(body.get("activate_device_id", "")),
                    deactivate_device_id=str(body.get("deactivate_device_id", "")),
                    ip=ip,
                )
                for d_id in deactivated:
                    self.kick_user(user["id"], device_id=d_id)
                return await self._json(send, 200, summary, scope)

            if path == "/account/mcp-link" and method == "POST":
                user = self._require_web_user(scope, check_csrf=True)
                if not user:
                    return await self._json(send, 401, {"error": "unauthorized"}, scope)
                body = await self._read_json(receive) or {}
                rotate = bool(body.get("rotate", False))
                summary = self.auth.update_mcp_link(
                    user["id"], ttl_days=body.get("ttl_days", 0), rotate=rotate, ip=ip
                )
                # BE-24: besides rotation, a new finite link expiry must also reach sockets that are already open.
                if rotate or int(summary.get("mcp_url_expires_at") or 0) > 0:
                    self.kick_e2ee(user["id"])
                return await self._json(send, 200, summary, scope)

            return await self._json(send, 405 if path.startswith(("/auth/", "/account")) else 404,
                                    {"error": "not_allowed_or_not_found"}, scope)
        except CooldownError as e:
            return await self._json(send, 429, {"error": "device_switch_cooldown", "detail": str(e), "retry_after": e.retry_after}, scope)
        except PermissionError as e:
            msg = str(e)
            status = 429 if msg == "rate_limited" else 403
            return await self._json(send, status, {"error": "forbidden", "detail": msg}, scope)
        except ValueError as e:
            return await self._json(send, 400, {"error": "bad_request", "detail": str(e)}, scope)
        except SocialNotConfiguredError as e:
            return await self._json(send, 503, {"error": "service_unavailable", "detail": str(e)}, scope)

    # ---------- Android App Auto-Pairing, Settings, Passkey Confirm & Subscription Handlers ----------

    async def _handle_app_routes(self, scope, receive, send) -> None:
        path, method = scope["path"], scope["method"]
        ip = self._client_ip(scope)
        ua = self._header(scope, b"user-agent")

        try:
            if path == "/api/app/login" and method == "POST":
                body = await self._read_json(receive)
                if not body:
                    return await self._json(send, 400, {"error": "invalid_json"}, scope)
                res = await self.auth.login_app_and_pair(
                    email=str(body.get("email", "")),
                    password=str(body.get("password", "")),
                    totp_code=str(body.get("totp_code", "")),
                    device_id=str(body.get("device_id", "")),
                    device_name=str(body.get("device_name", "")),
                    ip=ip, user_agent=ua,
                )
                return await self._json(send, 200, res, scope)

            if path == "/api/app/login/mfa" and method == "POST":
                body = await self._read_json(receive)
                if not body:
                    return await self._json(send, 400, {"error": "invalid_json"}, scope)
                res = await self.auth.complete_app_login_mfa(
                    str(body.get("mfa_ticket", "")),
                    totp_code=str(body.get("totp_code", "")),
                    passkey_assertion=body.get("passkey_assertion"),
                    ip=ip, user_agent=ua,
                )
                return await self._json(send, 200, res, scope)

            if path == "/api/app/version" and method == "GET":
                raw_code = os.environ.get("APP_LATEST_VERSION_CODE", "54").strip()
                latest_code = int(raw_code) if raw_code.isdigit() else 54
                latest_name = clean_header(os.environ.get("APP_LATEST_VERSION_NAME", "1.2.12"), 32) or "1.2.12"
                gh_latest = "https://github.com/longtai-me/palmrelay/releases/latest"
                dl_url = os.environ.get("APP_DOWNLOAD_URL", gh_latest).strip()
                if not dl_url.startswith("https://"):
                    dl_url = gh_latest
                notes = clean_header(os.environ.get("APP_RELEASE_NOTES", ""), 180)
                return await self._json(send, 200, {
                    "latest_version_code": latest_code,
                    "latest_version_name": latest_name,
                    "download_url": dl_url,
                    "release_notes": notes,
                    # A self-hosted relay sells nothing: the app shows no checkout.
                    "paid_plans_open": False,
                    "self_hosted": True,
                }, scope)

            dev = self._require_device(scope)
            if dev is None:
                return await self._json(send, 401, {"error": "unauthorized_device"}, scope)
            uid, dev_id = dev["user_id"], dev["device_id"]
            if not dev.get("is_active", True):
                standby_allowed = (
                    (path == "/api/app/account" and method == "GET")
                    or (path == "/api/app/usage" and method == "GET")
                    or (path == "/api/app/account/delete" and method == "POST")
                    or (path == "/api/app/stepup/options" and method == "POST")
                    or (path == "/api/app/devices/switch" and method == "POST")
                    or (path == "/api/app/subscription/verify" and method == "POST")
                    or (path.startswith("/api/app/devices/") and method == "DELETE" and unquote(path[len("/api/app/devices/"):]).strip() == dev_id)
                )
                if not standby_allowed:
                    return await self._json(
                        send, 403,
                        {"error": "standby_device_forbidden", "detail": "待命裝置僅可檢視帳號、切換啟用裝置或驗證訂閱"},
                        scope,
                    )

            if path == "/api/app/account" and method == "GET":
                return await self._json(send, 200, self.auth.account_summary(uid, current_device_id=dev_id), scope)

            if path == "/api/app/stepup/options" and method == "POST":
                body = await self._read_json(receive) or {}
                purpose = str(body.get("purpose", "")).strip()
                allowed_purposes = ("delete_account",) if not dev.get("is_active", True) else (
                    "delete_passkey", "passkey_policy", "delete_account", "change_password", "disable_totp", "add_passkey", "add_totp", "social_bind"
                )
                if purpose not in allowed_purposes:
                    return await self._json(send, 400, {"error": "invalid_stepup_purpose"}, scope)
                # A hardware key's ID can be 1024 bytes (about 1366 characters as base64url); it is compared in
                # full later, so a longer value is refused, never cut short.
                ctx_id = str(body.get("context_id", ""))
                if len(ctx_id) > 2048:
                    return await self._json(send, 400, {"error": "context_id_too_long"}, scope)
                return await self._json(
                    send, 200, self.auth.start_passkey_assertion(uid, purpose=purpose, context_id=ctx_id), scope
                )

            if path == "/api/app/account/delete" and method == "POST":
                body = await self._read_json(receive)
                if not body:
                    return await self._json(send, 400, {"error": "invalid_json"}, scope)
                await self.auth.delete_account(
                    uid, str(body.get("password", "")),
                    totp_code=str(body.get("totp_code", "")),
                    passkey_assertion=body.get("passkey_assertion"), ip=ip,
                )
                return await self._json(send, 200, {"status": "account_deleted"}, scope)

            if path == "/api/app/totp/setup" and method == "POST":
                return await self._json(send, 200, self.auth.start_totp_setup(uid), scope)

            if path == "/api/app/totp/verify" and method == "POST":
                body = await self._read_json(receive) or {}
                summary = await asyncio.to_thread(
                    self.auth.verify_totp_setup, uid, str(body.get("totp_code", "")),
                    str(body.get("password", "")), ip, body.get("passkey_assertion"),
                )
                await self._notify_security_factor_safe(summary.get("email", ""), "軟體金鑰（TOTP）", ip, "added")
                return await self._json(send, 200, summary, scope)

            if path == "/api/app/totp/disable" and method == "POST":
                body = await self._read_json(receive) or {}
                summary = await asyncio.to_thread(
                    self.auth.disable_totp,
                    uid, str(body.get("password", "")), str(body.get("totp_code", "")),
                    body.get("passkey_assertion"), ip,
                )
                await self._notify_security_factor_safe(summary.get("email", ""), "軟體金鑰（TOTP）", ip, "removed")
                return await self._json(send, 200, summary, scope)

            if path == "/api/app/device" and method == "PATCH":
                body = await self._read_json(receive)
                if not body or not isinstance(body.get("device_name"), str):
                    return await self._json(send, 400, {"error": "device_name required"}, scope)
                new_name = self.auth.rename_device(uid, dev_id, body["device_name"], ip=ip)
                rt = self.users.get(uid)
                if rt and dev_id in rt.devices:
                    rt.devices[dev_id].device_name = new_name
                self._schedule_e2ee_devices_broadcast(uid)
                return await self._json(
                    send, 200,
                    {"device_name": new_name, "account": self.auth.account_summary(uid, current_device_id=dev_id)},
                    scope,
                )

            if path == "/api/app/passkey-policy" and method == "PATCH":
                body = await self._read_json(receive)
                if not body or not isinstance(body.get("passkey_replace_allow"), bool):
                    return await self._json(send, 400, {"error": "passkey_replace_allow boolean required"}, scope)
                summary = self.auth.set_passkey_replace_allow(
                    uid, body["passkey_replace_allow"],
                    passkey_assertion=body.get("passkey_assertion"), ip=ip,
                )
                return await self._json(send, 200, summary, scope)

            if path == "/api/app/passkey/register-options" and method == "POST":
                return await self._json(send, 200, self.auth.start_passkey_registration(uid), scope)

            if path == "/api/app/passkey/register-verify" and method == "POST":
                body = await self._read_json(receive) or {}
                pk_name = str(body.get("name", "Hardware Key"))
                summary = await asyncio.to_thread(
                    self.auth.complete_passkey_registration,
                    uid, body.get("credential") or {}, name=pk_name,
                    step_up_assertion=body.get("passkey_assertion") or body.get("step_up_assertion"),
                    password=str(body.get("password", "")), ip=ip,
                    totp_code=str(body.get("totp_code", "")),
                )
                await self._notify_security_factor_safe(summary.get("email", ""), f"硬體 Passkey（{pk_name}）", ip, "added")
                return await self._json(send, 201, summary, scope)

            if path.startswith("/api/app/passkeys/") and method == "DELETE":
                cid = path.removeprefix("/api/app/passkeys/").strip()
                body = await self._read_json(receive) or {}
                summary = self.auth.delete_passkey(uid, cid, passkey_assertion=body.get("passkey_assertion"), ip=ip)
                await self._notify_security_factor_safe(summary.get("email", ""), "硬體 Passkey", ip, "removed")
                return await self._json(send, 200, summary, scope)

            if path == "/api/app/passkey/confirm-options" and method == "POST":
                body = await self._read_json(receive) or {}
                cid = str(body.get("confirm_id", ""))[:80]
                if not cid:
                    return await self._json(send, 400, {"error": "confirm_id required"}, scope)
                opts = self.auth.start_passkey_assertion(uid, purpose="confirm_action", context_id=cid)
                return await self._json(send, 200, opts, scope)

            if path == "/api/app/passkey/confirm-verify" and method == "POST":
                body = await self._read_json(receive) or {}
                cid = str(body.get("confirm_id", ""))[:80]
                if not cid or not isinstance(body.get("assertion"), dict):
                    return await self._json(send, 400, {"error": "confirm_id and assertion required"}, scope)
                self.auth.verify_passkey_touch(uid, body["assertion"], purpose="confirm_action", context_id=cid, ip=ip)
                return await self._json(send, 200, {"approved": True, "confirm_id": cid}, scope)

            if path == "/api/app/subscription/verify" and method == "POST":
                return await self._json(send, 410, {"error": "self_hosted_no_paid_plans"}, scope)

            if path == "/api/app/usage" and method == "GET":
                if not DAILY_TOOL_CALLS:
                    return await self._json(send, 200, {"unlimited": True, "used_pct": 0, "resets_at": 0}, scope)
                rt_u = self._runtime(uid)
                _active_window(rt_u, time.time())
                used = rt_u.window_count
                return await self._json(send, 200, {
                    "unlimited": False, "used": used, "limit": DAILY_TOOL_CALLS,
                    "used_pct": min(100, round(used * 100 / DAILY_TOOL_CALLS)),
                    "resets_at": int(rt_u.window_start + USAGE_WINDOW_SECONDS) if rt_u.window_start else 0,
                }, scope)

            if path.startswith("/api/app/devices/") and method == "DELETE":
                target_dev = unquote(path.removeprefix("/api/app/devices/").strip())
                self.auth.remove_device(uid, target_dev, ip=ip)
                self.kick_user(uid, device_id=target_dev)
                return await self._json(send, 200, self.auth.account_summary(uid, current_device_id=dev_id), scope)

            if path.startswith("/api/app/grants/") and method == "DELETE":
                gid = unquote(path.removeprefix("/api/app/grants/").strip())
                self.auth.revoke_mcp_oauth_grant(uid, gid, ip=ip)
                self.kick_e2ee(uid, caller=f"oauth:{gid[:8]}")
                return await self._json(send, 200, self.auth.account_summary(uid, current_device_id=dev_id), scope)

            if path == "/api/app/tokens" and method == "POST":
                # The phone's "new access key": kept here so MCP requests can be checked against it.
                self.auth.consume_rate_limit(f"mcp_token_new:{uid}", limit=20, window=3600.0)
                body = await self._read_json(receive) or {}
                res = self.auth.create_mcp_client_token(
                    uid, str(body.get("name", "AI")), ip=ip, ttl_days=body.get("ttl_days", DEFAULT_GRANT_DAYS))
                res = {**res, "account": self.auth.account_summary(uid, current_device_id=dev_id)}
                return await self._json(send, 201, res, scope)

            if path.startswith("/api/app/tokens/") and method == "POST":
                sha = unquote(path.removeprefix("/api/app/tokens/").strip())
                body = await self._read_json(receive) or {}
                tok_summary = self.auth.extend_mcp_client_token(uid, sha, ttl_days=body.get("ttl_days", 0), ip=ip)
                if self._token_deadline(tok_summary, sha) > 0:  # BE-24, as on /account/tokens/<sha>
                    self.kick_e2ee(uid, caller=f"token:{sha[:8]}")
                return await self._json(send, 200, self.auth.account_summary(uid, current_device_id=dev_id), scope)

            if path.startswith("/api/app/tokens/") and method == "DELETE":
                sha = unquote(path.removeprefix("/api/app/tokens/").strip())
                self.auth.revoke_mcp_client_token(uid, sha, ip=ip)
                self.kick_e2ee(uid, caller=f"token:{sha[:8]}")
                return await self._json(send, 200, self.auth.account_summary(uid, current_device_id=dev_id), scope)

            if path == "/api/app/revoke-all" and method == "POST":
                self.auth.revoke_all_ai_grants(uid, ip=ip)
                for k in [k for k, c in self._oauth_codes.items() if c.get("user_id") == uid]:
                    self._oauth_codes.pop(k, None)
                rt = self.users.get(uid)
                if rt:
                    for dev in rt.devices.values():
                        dev.client_hashes.clear()
                self.kick_e2ee(uid)
                return await self._json(send, 200, self.auth.account_summary(uid, current_device_id=dev_id), scope)

            if path == "/api/app/devices/switch" and method == "POST":
                body = await self._read_json(receive) or {}
                summary, deactivated = self.auth.switch_active_device(
                    uid,
                    activate_device_id=str(body.get("activate_device_id", "")),
                    deactivate_device_id=str(body.get("deactivate_device_id", "")),
                    ip=ip,
                    current_device_id=dev_id,
                )
                for d_id in deactivated:
                    self.kick_user(uid, device_id=d_id)
                return await self._json(send, 200, summary, scope)

            if path in ("/api/app/mcp-link", "/api/app/mcp-links/primary") and method == "POST":
                body = await self._read_json(receive) or {}
                rotate = bool(body.get("rotate", False))
                summary = self.auth.update_mcp_link(
                    uid, ttl_days=body.get("ttl_days", 0), rotate=rotate, ip=ip
                )
                if rotate or int(summary.get("mcp_url_expires_at") or 0) > 0:  # BE-24, as on /account/mcp-link
                    self.kick_e2ee(uid)
                return await self._json(send, 200, summary, scope)

            return await self._json(send, 404, {"error": "not_found"}, scope)
        except CooldownError as e:
            return await self._json(send, 429, {"error": "device_switch_cooldown", "detail": str(e), "retry_after": e.retry_after}, scope)
        except PermissionError as e:
            msg = str(e)
            status = 429 if msg == "rate_limited" else 403
            return await self._json(send, status, {"error": "forbidden", "detail": msg}, scope)
        except ValueError as e:
            return await self._json(send, 400, {"error": "bad_request", "detail": str(e)}, scope)
        except SocialNotConfiguredError as e:
            return await self._json(send, 503, {"error": "service_unavailable", "detail": str(e)}, scope)

    def _sweep_oauth(self) -> None:
        now = time.time()
        for k in [k for k, r in self._oauth_reqs.items() if now - r["created"] > 480]:
            self._oauth_reqs.pop(k, None)
        for k in [k for k, c in self._oauth_codes.items() if c["exp"] < now]:
            self._oauth_codes.pop(k, None)

    async def _handle_oauth_register(self, scope, receive, send) -> None:
        if scope["method"] != "POST":
            return await self._json(send, 405, {"error": "invalid_request"}, scope, [(b"allow", b"POST")])
        if not self._rate_ok(scope, "oauth_reg", limit=30, window=60.0):
            return await self._json(send, 429, {"error": "temporarily_unavailable"}, scope)
        req = await self._read_json(receive)
        if not isinstance(req, dict):
            return await self._json(send, 400, {"error": "invalid_client_metadata"}, scope)
        redirects = req.get("redirect_uris")
        if (not isinstance(redirects, list) or not 1 <= len(redirects) <= 5
                or not all(isinstance(r, str) and redirect_ok(r) for r in redirects)):
            return await self._json(send, 400, {"error": "invalid_redirect_uri"}, scope)
        auth_m = req.get("token_endpoint_auth_method") or "none"
        if auth_m not in ("none", "client_secret_post", "client_secret_basic"):
            return await self._json(send, 400, {"error": "invalid_client_metadata"}, scope)
        raw_name = req.get("client_name") if isinstance(req.get("client_name"), str) else ""
        name = "".join(ch for ch in raw_name if ch.isprintable()).strip()[:60] or "AI"
        cid = self.make_client_id(name, redirects, auth_m)
        out = {
            "client_id": cid,
            "client_id_issued_at": int(time.time()),
            "client_name": name,
            "redirect_uris": redirects,
            "token_endpoint_auth_method": auth_m,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "scope": "phone",
        }
        if auth_m != "none":
            out["client_secret"] = self.client_secret(cid)
            out["client_secret_expires_at"] = 0
        await self._json(send, 201, out, scope)

    async def _handle_oauth_authorize(self, scope, receive, send) -> None:
        method = scope["method"].upper()
        if method not in ("GET", "POST"):
            return await self._page(send, 405, "不支援的請求", "<p>Use GET or POST.</p>")
        qs_raw = scope.get("query_string", b"").decode("latin-1")
        q = _single_params(qs_raw)
        if q is None:
            return await self._page(send, 400, "登入請求無效", "<p>查詢參數不可重複。</p>")
        client = self.parse_client(q.get("client_id", ""))
        redirect = q.get("redirect_uri", "")
        if client is None or not any(_same_redirect(r, redirect) for r in client["redirects"]) or not redirect_ok(redirect):
            return await self._page(send, 400, "登入請求無效", "<p>client_id 或 redirect_uri 無效。</p>")
        state = q.get("state", "")
        if len(state) > 512 or any(ord(c) < 32 for c in state):
            return await self._page(send, 400, "登入請求無效", "<p>state 參數無效。</p>")

        if q.get("response_type") != "code":
            return await self._page(send, 400, "登入請求無效", "<p>僅支援 response_type=code。</p>")
        challenge = q.get("code_challenge", "")
        if q.get("code_challenge_method") != "S256" or not re.fullmatch(r"[A-Za-z0-9_\-]{43}", challenge):
            return await self._page(send, 400, "登入請求無效", "<p>缺少或無效的 PKCE S256 code_challenge。</p>")

        def back(**params):
            if state:
                params["state"] = state
            params["iss"] = self.base_url
            return redirect + ("&" if urlsplit(redirect).query else "?") + urlencode(params)

        # Multi-user OAuth: user MUST be logged in to their own account first (blocks stranger spam & binds user_id!)
        web_user = self._require_web_user(scope, check_csrf=False)
        if web_user is None:
            body = (
                f"<p><b>{html.escape(client['name'])}</b> 請求連接你的 PalmRelay（完成後將回到 <b>{html.escape(redirect_label(redirect))}</b>）。</p>"
                "<p class='muted'>請先登入你的 PalmRelay 帳號：</p>"
                '<form id="f">'
                '<input id="em" type="email" placeholder="Email" required autocomplete="username">'
                '<input id="pw" type="password" placeholder="密碼" required autocomplete="current-password">'
                '<div class="actions"><button type="submit">登入並繼續授權</button></div></form>'
                '<div id="mfa" hidden><p id="mfa-h" class="muted"></p>'
                '<input id="ot" inputmode="numeric" autocomplete="one-time-code" placeholder="6 位數 TOTP 驗證碼" hidden>'
                '<div class="actions"><button id="mfa-b" type="button">完成安全金鑰驗證</button></div></div>'
                '<p class="muted" id="err"></p>'
            )
            script = (
                "let M=null;const $=i=>document.getElementById(i);"
                "function b64uToBuf(s){const b=atob(s.replace(/-/g,'+').replace(/_/g,'/')+'=='.slice((2-s.length*3)&3));return Uint8Array.from(b,c=>c.charCodeAt(0));}"
                "function bufToB64u(buf){return btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');}"
                "$('f').addEventListener('submit',async e=>{e.preventDefault();$('err').textContent='';"
                "const r=await fetch('/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},"
                "body:JSON.stringify({email:$('em').value,password:$('pw').value})});"
                "const j=await r.json().catch(()=>({}));"
                "if(r.ok&&j.action==='mfa_required'){M=j;$('mfa').hidden=false;$('ot').hidden=!j.require_totp;"
                "$('mfa-h').textContent='請完成帳號綁定的安全金鑰驗證';return;}"
                "if(r.ok){location.reload();return}$('err').textContent=j.detail||'登入失敗';});"
                "$('mfa-b').addEventListener('click',async()=>{if(!M)return;try{let a=null;"
                "if(M.require_passkey){const po=M.passkey_options;const pk=Object.assign({},po,{challenge:b64uToBuf(po.challenge),"
                "allowCredentials:po.allowCredentials.map(c=>Object.assign({},c,{id:b64uToBuf(c.id)}))});"
                "const c=await navigator.credentials.get({publicKey:pk});"
                "a={id:c.id,type:c.type,response:{clientDataJSON:bufToB64u(c.response.clientDataJSON),"
                "authenticatorData:bufToB64u(c.response.authenticatorData),signature:bufToB64u(c.response.signature)}};}"
                "const r=await fetch('/auth/login/mfa',{method:'POST',headers:{'Content-Type':'application/json'},"
                "body:JSON.stringify({mfa_ticket:M.mfa_ticket,totp_code:$('ot').value,passkey_assertion:a})});"
                "if(r.ok){location.reload();return}const j=await r.json().catch(()=>({}));"
                "$('err').textContent=j.detail||'驗證失敗';}catch(ex){$('err').textContent=ex.message||'驗證失敗';}});"
            )
            return await self._page(send, 200, "登入 PalmRelay 以授權 AI", body, script)

        self._sweep_oauth()
        uid = web_user["id"]
        acct = self.auth.account_summary(uid)
        if acct["ai_count"] >= acct["max_ai_grants"]:
            return await self._page(
                send, 403, "已達 AI 綁定數量上限",
                f"<p>這台中繼最多可綁定 <b>{acct['max_ai_grants']}</b> 個 AI（已綁定 {acct['ai_count']} 個）。</p>"
                "<p class='muted'>請先在帳號頁撤銷不用的 AI；上限可由管理者在 .env 的 FREE_MAX_AI_GRANTS 調整。</p>",
            )
        label = redirect_label(redirect)

        # BE-04: Keep GET /authorize strictly read-only so cross-site navigations/iframes/prefetches cannot
        # consume OAuth rate limits, mutate _oauth_reqs, or push Mode B confirmation prompts to the phone.
        if method == "GET":
            action_url = f"/authorize?{qs_raw}" if qs_raw else "/authorize"
            body = (
                f"<p>帳號：<b>{html.escape(acct['email'])}</b></p>"
                f"<p><b>{html.escape(client['name'])}</b> 請求連接你的 PalmRelay（完成後將回到 <b>{html.escape(label)}</b>）。</p>"
                "<p class='muted'>請確認這是你剛才親自發起的連線，再點擊下方按鈕傳送確認到你的手機或安全金鑰：</p>"
                f'<form method="post" action="{html.escape(action_url)}">'
                f'<input type="hidden" name="csrf" value="{html.escape(web_user["csrf"])}">'
                '<div class="actions"><button type="submit">繼續授權</button></div></form>'
            )
            return await self._page(
                send, 200, "確認授權請求", body, extra=[(b"referrer-policy", b"same-origin")],
            )

        # POST /authorize: verify same-origin & CSRF token before creating _oauth_reqs or notifying phone.
        origin_hdr = self._header(scope, b"origin")
        fetch_site = (self._header(scope, b"sec-fetch-site") or "").lower()
        origin_allowed = (
            (not origin_hdr)
            or (origin_hdr == self.base_url)
            or (origin_hdr == "null" and fetch_site == "same-origin")
        )
        if (not origin_allowed) or fetch_site == "cross-site":
            return await self._page(
                send, 403, "跨站授權請求已被拒絕", "<p>請從 PalmRelay 授權頁面重新點擊「繼續授權」。</p>",
            )
        raw_post = await self._read_raw(receive, limit=4096)
        if raw_post is None:
            return await self._page(send, 400, "登入請求無效", "<p>表單內容無效或過長。</p>")
        form = _single_params(raw_post.decode("utf-8", errors="replace"))
        csrf_tok = (form or {}).get("csrf", "")
        if not csrf_tok or not hmac.compare_digest(csrf_tok, web_user["csrf"]):
            return await self._page(
                send, 403, "跨站授權請求已被拒絕", "<p>安全權杖驗證失敗，請重新開啟授權頁再試。</p>",
            )

        if any(r["user_id"] == uid and r["outcome"] is None for r in self._oauth_reqs.values()):
            return await self._page(
                send, 429, "目前已有另一個登入請求在等待",
                "<p>若手機跳出的確認<b>不是你剛剛親自發起的</b>，請務必按「<b>拒絕</b>」！請稍候再重試。</p>",
            )
        if not self._rate_ok(scope, f"oauth_auth:{uid}", limit=6, window=600.0):
            return await self._page(send, 429, "登入請求太頻繁", "<p>十分鐘內的授權請求次數已達上限，請稍後再試。</p>")
        while len(self._oauth_reqs) >= 512:
            self._oauth_reqs.pop(next(iter(self._oauth_reqs)), None)
        rid = secrets.token_urlsafe(24)
        grant_id = secrets.token_hex(8)
        code4 = f"{secrets.randbelow(10000):04d}"

        req_entry = {
            "user_id": uid,
            "client_id": q["client_id"],
            "client_name": client["name"],
            "redirect": redirect,
            "redirect_host": label,
            "challenge": challenge,
            "grant_id": grant_id,
            "back": back,
            "created": time.time(),
            "outcome": None,
            "final_redirect": None,
        }
        self._oauth_reqs[rid] = req_entry

        # Mode A: User enabled "用 passkey 觸碰代替按允許" (and has >= 1 hardware passkey bound)
        if acct["passkey_replace_allow"] and acct["passkey_count"] > 0:
            assertion_opts = self.auth.start_passkey_assertion(uid, purpose="oauth_approve", context_id=rid)
            req_entry["passkey_options"] = assertion_opts
            is_plus = False  # self-hosted: no short-lived grants
            opts_json = json.dumps({"req": rid, "csrf": web_user["csrf"], "publicKey": assertion_opts, "isPlus": is_plus})
            body = (
                f"<p>帳號：<b>{html.escape(acct['email'])}</b></p>"
                f"<p><b>{html.escape(client['name'])}</b> 想連線至你的手機 MCP（完成後回到 <b>{html.escape(label)}</b>）。</p>"
                '<div style="margin:.75rem 0">'
                '<div style="display:flex;justify-content:space-between;font-size:.86rem"><span id="ttl-lbl" style="font-weight:700">1 個月</span><span class="muted">1 個月 ← → 永久</span></div>'
                '<input id="ttl" class="ttl-slider" type="range" min="300" max="900" step="1" value="300"></div>'
                "<p>你已開啟「<b>用 Passkey 觸碰代替按允許</b>」，請插入並觸碰你的安全金鑰（不需輸入 PIN）：</p>"
                '<div class="actions"><button id="pkbtn" type="button">觸碰硬體 Passkey 允許授權</button></div>'
                '<p class="muted" id="s">等待安全金鑰觸碰…</p>'
            )
            script = (
                f"const CFG={opts_json};"
                "const STOPS=["
                "[300,30,'1 個月'],[420,90,'3 個月'],[540,180,'6 個月'],[660,270,'9 個月'],[780,360,'12 個月'],[900,0,'永久']];"
                "const sl=document.getElementById('ttl'),lb=document.getElementById('ttl-lbl');let lastY=null;"
                "sl.addEventListener('pointermove',e=>{lastY=e.clientY;});sl.addEventListener('pointerdown',e=>{lastY=e.clientY;});"
                "function snapTtl(v,ap){const p=ap??CFG.isPlus;const c=Math.max(p?0:300,Math.min(900,Number(v)||300));"
                "const ls=p?STOPS:STOPS.filter(s=>s[0]>=300);return ls.reduce((a,b)=>Math.abs(b[0]-c)<Math.abs(a[0]-c)?b:a);}"
                "function syncTtl(){lb.textContent=snapTtl(sl.value,true)[2];}"
                "sl.addEventListener('input',syncTtl);sl.addEventListener('change',()=>{const raw=Number(sl.value);if(!CFG.isPlus&&raw<300){"
                "const r=sl.getBoundingClientRect();const ax=r.left+r.width/3,ay=r.top+r.height/2,fx=r.left+(Math.max(0,raw)/900)*r.width,fy=lastY??ay;"
                "let x=fx,y=fy,vx=Math.max(36,ax-fx)*11,vy=(ay-fy)*11-160,t0=performance.now(),last=t0;"
                "const d=document.createElement('div');d.style.cssText='position:fixed;left:'+(x-14)+'px;top:'+(y-14)+'px;width:28px;height:28px;border-radius:50%;background:var(--ac);border:3px solid #ef4444;pointer-events:none;z-index:9999';"
                "document.body.appendChild(d);(function step(now){const dt=Math.min(.04,(now-last)/1000);last=now;x+=vx*dt;y+=vy*dt;vy+=1800*dt;const a=Math.max(0,1-(now-t0)/650);d.style.left=(x-14)+'px';d.style.top=(y-14)+'px';d.style.opacity=a;if(a>0.02)requestAnimationFrame(step);else d.remove();})(t0);"
                "sl.value='300';lb.textContent='🔒 Plus 專屬時效';setTimeout(()=>{lb.textContent=snapTtl(sl.value)[2];},900);return;}const st=snapTtl(raw);sl.value=String(st[0]);lb.textContent=st[2];});syncTtl();"
                "function b64uToBuf(s){const b=atob(s.replace(/-/g,'+').replace(/_/g,'/')+'=='.slice((2-s.length*3)&3));"
                "return Uint8Array.from(b,c=>c.charCodeAt(0));}"
                "function bufToB64u(buf){return btoa(String.fromCharCode(...new Uint8Array(buf)))"
                ".replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');}"
                "async function runPk(){const s=document.getElementById('s');try{"
                "const pk=Object.assign({},CFG.publicKey,{challenge:b64uToBuf(CFG.publicKey.challenge),"
                "allowCredentials:CFG.publicKey.allowCredentials.map(c=>Object.assign({},c,{id:b64uToBuf(c.id)}))});"
                "const cred=await navigator.credentials.get({publicKey:pk});"
                "const ttl=snapTtl(sl.value)[1];"
                "const res=await fetch('/oauth/passkey-approve',{method:'POST',"
                "headers:{'Content-Type':'application/json','X-CSRF-Token':CFG.csrf},"
                "body:JSON.stringify({req:CFG.req,ttl_days:ttl,assertion:{id:cred.id,type:cred.type,"
                "response:{clientDataJSON:bufToB64u(cred.response.clientDataJSON),"
                "authenticatorData:bufToB64u(cred.response.authenticatorData),"
                "signature:bufToB64u(cred.response.signature)}}})});"
                "const j=await res.json();if(j.redirect){location.replace(j.redirect);return}"
                "s.textContent=j.detail||'Passkey 驗證失敗';}catch(e){s.textContent='請點擊按鈕並觸碰安全金鑰';}}"
                "document.getElementById('pkbtn').addEventListener('click',runPk);"
            )
            return await self._page(send, 200, "觸碰硬體 Passkey 授權", body, script)

        # Mode B: Standard phone confirmation on user's own connected phone
        rt = self._runtime(uid)
        if not rt.devices:
            self._oauth_reqs.pop(rid, None)
            return await self._page(send, 503, "手機沒有連線", "<p>你帳號下的手機目前未連上中繼，請先開啟手機 App 登入連線。</p>")

        async def ask_phone():
            ctx_tok = self._ctx_user.set({"user_id": uid, "caller": "oauth_login"})
            ttl_days = DEFAULT_GRANT_DAYS
            try:
                r = await self.call_user_phone(
                    "approve_client",
                    {"name": client["name"], "redirect_host": label, "code": code4, "grant_id": grant_id},
                    timeout=150,
                )
                answer = r.get("status") if isinstance(r, dict) else "denied"
                if isinstance(r, dict) and r.get("ttl_days") is not None:
                    ttl_days = r.get("ttl_days")
            except Exception:
                answer = "denied"
            finally:
                self._ctx_user.reset(ctx_tok)

            if req_entry["outcome"] is not None:
                return  # voided while waiting (BE-09: the account was revoked and this request purged)
            if answer == "allowed":
                try:
                    self._finalize_oauth_approval(req_entry, ttl_days=ttl_days)
                except (PermissionError, ValueError) as e:
                    req_entry["final_redirect"] = back(error="access_denied", error_description=str(e))
                    req_entry["outcome"] = "denied"
            else:
                req_entry["final_redirect"] = back(error="access_denied", error_description=str(answer))
                req_entry["outcome"] = str(answer)

        t = asyncio.create_task(ask_phone())
        self._tasks.add(t); t.add_done_callback(self._tasks.discard)
        body = (
            f"<p><b>{html.escape(client['name'])}</b> 想使用你的手機，完成後會回到 <b>{html.escape(label)}</b>。</p>"
            f"<p>請在你的手機確認驗證碼相同並按「允許」：</p><p class='code'>{code4}</p>"
            "<p class='muted' id='s'>等待手機確認…</p>"
        )
        script = (
            "const s=document.getElementById('s');async function poll(){try{"
            f"const r=await fetch('/oauth/status?req={rid}',{{cache:'no-store'}});const j=await r.json();"
            "if(j.status==='pending'){setTimeout(poll,1500);return}"
            "if(j.redirect){location.replace(j.redirect);return}"
            "s.textContent='請求已失效';}catch(e){setTimeout(poll,3000)}}poll();"
        )
        await self._page(send, 200, "到手機上按「允許」", body, script)

    def _finalize_oauth_approval(self, req_entry: dict, ttl_days: int = DEFAULT_GRANT_DAYS) -> str:
        code = secrets.token_urlsafe(32)
        grant_exp = self.auth.record_mcp_oauth_grant(
            req_entry["user_id"], req_entry["grant_id"], req_entry["client_id"],
            req_entry["client_name"], req_entry["redirect_host"], ttl_days=ttl_days,
        )
        self._oauth_codes[code] = {
            "user_id": req_entry["user_id"],
            "client_id": req_entry["client_id"],
            "redirect": req_entry["redirect"],
            "challenge": req_entry["challenge"],
            "grant_id": req_entry["grant_id"],
            "grant_exp": grant_exp,
            "exp": time.time() + 120,
        }
        redir = req_entry["back"](code=code)
        req_entry["final_redirect"] = redir
        req_entry["outcome"] = "allowed"
        return redir

    async def _handle_oauth_passkey_approve(self, scope, receive, send) -> None:
        if scope["method"] != "POST":
            return await self._json(send, 405, {"error": "method_not_allowed"}, scope)
        user = self._require_web_user(scope, check_csrf=True)
        if not user:
            return await self._json(send, 401, {"error": "unauthorized"}, scope)
        try:
            self.auth.consume_rate_limit(f"oauth_pk_approve:{user['id']}", limit=5, window=300.0)
        except PermissionError:
            return await self._json(send, 429, {"error": "forbidden", "detail": "rate_limited"}, scope)
        body = await self._read_json(receive) or {}
        rid = str(body.get("req", ""))
        req_entry = self._oauth_reqs.get(rid)
        if req_entry is None or req_entry["user_id"] != user["id"] or req_entry["outcome"] is not None:
            return await self._json(send, 404, {"error": "invalid_or_expired_request"}, scope)
        try:
            raw_days = body.get("ttl_days", DEFAULT_GRANT_DAYS)
            ttl_days = normalize_grant_days(raw_days, is_plus=False)  # self-hosted: no short-lived grants
            self.auth.verify_passkey_touch(
                user["id"], body.get("assertion") or {},
                purpose="oauth_approve", context_id=rid, ip=self._client_ip(scope),
            )
            redir = self._finalize_oauth_approval(req_entry, ttl_days=ttl_days)
            self._oauth_reqs.pop(rid, None)
        except PermissionError as e:
            msg = str(e)
            status = 429 if msg == "rate_limited" else 403
            return await self._json(send, status, {"error": "forbidden", "detail": msg}, scope)
        except ValueError as e:
            return await self._json(send, 400, {"error": "passkey_failed", "detail": str(e)}, scope)
        await self._json(send, 200, {"status": "allowed", "redirect": redir, "ttl_days": ttl_days}, scope)

    async def _handle_oauth_status(self, scope, receive, send) -> None:
        if scope["method"] not in ("GET", "HEAD"):
            return await self._json(send, 405, {"error": "method_not_allowed"}, extra=[(b"allow", b"GET, HEAD")])
        if not self._rate_ok(scope, "oauth_status", limit=120, window=60.0):
            return await self._json(send, 429, {"error": "temporarily_unavailable"})
        user = self._require_web_user(scope, check_csrf=False)
        if not user:
            return await self._json(send, 401, {"error": "unauthorized"})
        q = parse_qs(scope.get("query_string", b"").decode("latin-1"))
        rid = (q.get("req") or [""])[0]
        req_entry = self._oauth_reqs.get(rid)
        if req_entry is None or req_entry["user_id"] != user["id"] or time.time() - req_entry["created"] > 300:
            return await self._json(send, 404, {"status": "gone"})
        if req_entry["outcome"] is None:
            return await self._json(send, 200, {"status": "pending"})
        self._oauth_reqs.pop(rid, None)
        await self._json(send, 200, {"status": req_entry["outcome"], "redirect": req_entry["final_redirect"]})

    async def _handle_oauth_token(self, scope, receive, send) -> None:
        if scope["method"] != "POST":
            return await self._json(send, 405, {"error": "invalid_request"}, scope, [(b"allow", b"POST")])
        if not self._rate_ok(scope, "oauth_tok", limit=60, window=60.0):
            return await self._json(send, 429, {"error": "temporarily_unavailable"}, scope)
        self._sweep_oauth()
        raw = await self._read_raw(receive)
        if raw is None:
            return await self._json(send, 400, {"error": "invalid_request"}, scope)
        form = _single_params(raw.decode("utf-8", "replace"))
        if form is None:
            return await self._json(send, 400, {"error": "invalid_request", "error_description": "duplicate parameter"}, scope)

        client_id, secret = form.get("client_id", ""), form.get("client_secret", "")
        auth_hdrs = [v for k, v in (scope.get("headers") or []) if k.lower() == b"authorization"]
        if len(auth_hdrs) > 1:
            return await self._json(send, 401, {"error": "invalid_client"}, scope)
        if auth_hdrs:
            hdr = auth_hdrs[0].decode("latin-1")
            if not hdr.lower().startswith("basic "):
                return await self._json(send, 401, {"error": "invalid_client"}, scope)
            try:
                decoded = base64.b64decode(hdr[6:].strip(), validate=True).decode("utf-8")
                if ":" not in decoded:
                    raise ValueError("no colon")
                cid, _, sec = decoded.partition(":")
                basic_id, basic_sec = unquote(cid), unquote(sec)
            except Exception:
                return await self._json(send, 401, {"error": "invalid_client"}, scope)
            if (client_id and client_id != basic_id) or "client_secret" in form:
                return await self._json(send, 400, {"error": "invalid_request"}, scope)
            client_id, secret = basic_id, basic_sec

        client = self.parse_client(client_id)
        if client is None or (client["auth"] != "none" and not hmac.compare_digest(secret, self.client_secret(client_id))):
            return await self._json(send, 401, {"error": "invalid_client"}, scope)

        kind = form.get("grant_type")
        if kind == "authorization_code":
            entry = self._oauth_codes.pop(form.get("code", ""), None)
            if entry is None or entry["exp"] < time.time():
                return await self._json(send, 400, {"error": "invalid_grant"}, scope)
            if entry["client_id"] != client_id or entry["redirect"] != form.get("redirect_uri"):
                return await self._json(send, 400, {"error": "invalid_grant"}, scope)
            verifier = form.get("code_verifier", "")
            expected_ch = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
            if not re.fullmatch(r"[A-Za-z0-9\-._~]{43,128}", verifier) or not hmac.compare_digest(expected_ch, entry["challenge"]):
                return await self._json(send, 400, {"error": "invalid_grant"}, scope)
            uid, gid = entry["user_id"], entry["grant_id"]
            grant_exp = entry.get("grant_exp")
            access = self.auth.issue_mcp_access_token(uid, gid, max_exp=grant_exp)
            refresh = self.auth.issue_mcp_refresh_token(uid, gid, client_id, 0, max_exp=grant_exp)
        elif kind == "refresh_token":
            try:
                uid, access, refresh = self.auth.rotate_mcp_refresh_token(form.get("refresh_token", ""), client_id)
            except PermissionError as exc:
                revoked_gid = getattr(exc, "revoked_grant_id", None)
                revoked_uid = getattr(exc, "revoked_user_id", None)
                if revoked_uid and revoked_gid:
                    self.kick_e2ee(revoked_uid, caller=f"oauth:{revoked_gid[:8]}")
                return await self._json(send, 400, {"error": "invalid_grant"}, scope)
        else:
            return await self._json(send, 400, {"error": "unsupported_grant_type"}, scope)

        await self._json(send, 200, {
            "access_token": access,
            "token_type": "Bearer",
            "expires_in": 3600,
            "scope": "phone",
            "refresh_token": refresh,
        }, scope, extra=[(b"pragma", b"no-cache")])

    # ---------- Multi-Tenant MCP Request Handler ----------

    async def _handle_internal_proxy_routes(self, scope, receive, send) -> None:
        if len(os.environ.get("INTERNAL_PROXY_SECRET", "").strip()) < 32:
            return await self._json(send, 404, {"error": "not_found"}, scope)
        path, method = scope["path"], scope["method"]
        hmap = self._scope_headers_map(scope)
        if path == "/internal/kick" and method == "POST":
            raw_b = await self._read_raw(receive, limit=32768)
            p = self._verify_internal_proxy(hmap, expected_kind="kick", method=method, path=path, body=raw_b or b"") if raw_b is not None else None
            if p is None:
                return await self._json(send, 403, {"error": "invalid_proxy_signature"}, scope)
            uid = str(p.get("user_id") or "")
            dev_id = str(p.get("device_id") or "") or None
            if uid:
                self.kick_user(uid, device_id=dev_id)
            return await self._json(send, 200, {"ok": True}, scope)

        if path == "/internal/rename" and method == "POST":
            raw_b = await self._read_raw(receive, limit=32768)
            p = self._verify_internal_proxy(hmap, expected_kind="rename", method=method, path=path, body=raw_b or b"") if raw_b is not None else None
            if p is None:
                return await self._json(send, 403, {"error": "invalid_proxy_signature"}, scope)
            uid = str(p.get("user_id") or "")
            dev_id = str(p.get("device_id") or "")
            new_name = clean_device_name(str(p.get("device_name") or ""))
            rt = self.users.get(uid)
            if rt and dev_id in rt.devices:
                rt.devices[dev_id].device_name = new_name
                self._schedule_e2ee_devices_broadcast(uid)
            return await self._json(send, 200, {"ok": True}, scope)

        if path == "/internal/online" and method == "GET":
            p = self._verify_internal_proxy(hmap, expected_kind="online", method=method, path=path, body=b"")
            if p is None:
                return await self._json(send, 403, {"error": "invalid_proxy_signature"}, scope)
            uid = str(p.get("user_id") or "")
            rt = self.users.get(uid)
            devs = self._e2ee_device_list(rt) if rt else []
            return await self._json(send, 200, {"online": bool(devs), "devices": devs}, scope)

        if path == "/internal/approve-client" and method == "POST":
            raw_b = await self._read_raw(receive, limit=32768)
            p = self._verify_internal_proxy(hmap, expected_kind="approve_client", method=method, path=path, body=raw_b or b"") if raw_b is not None else None
            if p is None:
                return await self._json(send, 403, {"error": "invalid_proxy_signature"}, scope)
            uid = str(p.get("user_id") or "")
            req_id = str(p.get("req_id") or "")
            callback_url = str(p.get("callback_url") or "")
            cb_ok = False
            try:
                cu = urlsplit(callback_url)
                cb_origin = f"{cu.scheme}://{cu.netloc}".lower()
                cb_ok = (
                    cu.scheme == "https"
                    and cu.path == "/internal/oauth/approval-result"
                    and cb_origin in {"https://palmrelay.org", "https://beta.palmrelay.org", self.base_url}
                )
            except Exception:
                cb_ok = False
            if not uid or not req_id or not cb_ok:
                return await self._json(send, 400, {"error": "invalid_payload"}, scope)
            rt = self.users.get(uid)
            if not (rt and self._e2ee_device_list(rt)):
                return await self._json(send, 409, {"error": "phone_offline"}, scope)
            # Answer at once: the owner may take up to 150s, longer than the Worker may wait. The result is
            # delivered to the Worker's signed callback instead.
            args = {
                "name": str(p.get("name") or "AI"),
                "redirect_host": str(p.get("redirect_host") or ""),
                "code": str(p.get("code") or ""),
                "grant_id": str(p.get("grant_id") or ""),
            }
            t = asyncio.get_running_loop().create_task(self._run_client_approval(uid, req_id, callback_url, args))
            self._tasks.add(t)
            t.add_done_callback(self._tasks.discard)
            return await self._json(send, 202, {"ok": True, "started": True}, scope)

        return await self._json(send, 404, {"error": "not_found"}, scope)

    async def _handle_mcp_http(self, scope, receive, send, expected_slug: str | None) -> None:
        if not self._rate_ok(scope, "mcp_http", limit=180, window=60.0):
            return await self._json(send, 429, {"error": "too_many_requests"}, scope, [(b"retry-after", b"60")])

        hdr_map = self._scope_headers_map(scope)
        replayed_body: bytes | None = None
        if hdr_map.get("x-pr-proxy-sig"):
            # R2-H2: Read full bounded body before verifying method + path + SHA-256 body hash on proxied /mcp calls.
            if scope.get("type") == "http":
                clen_raw = self._header(scope, b"content-length")
                if clen_raw.isdigit() and int(clen_raw) > 28_000_000:
                    return await self._json(send, 413, {"error": "payload_too_large"}, scope)
                chunks: list[bytes] = []
                total_len = 0
                while True:
                    msg = await receive()
                    if msg.get("type") != "http.request":
                        break
                    chunk = msg.get("body", b"")
                    total_len += len(chunk)
                    if total_len > 28_000_000:
                        return await self._json(send, 413, {"error": "payload_too_large"}, scope)
                    if chunk:
                        chunks.append(chunk)
                    if not msg.get("more_body", False):
                        break
                replayed_body = b"".join(chunks)
            proxied = self._verify_internal_proxy(
                hdr_map,
                expected_kind="mcp",
                method=str(scope.get("method") or "POST"),
                path=str(scope.get("path") or "/mcp"),
                body=replayed_body if replayed_body is not None else b"",
            )
            if proxied is None:
                return await self._json(send, 403, {"error": "invalid_proxy_signature"}, scope)
        else:
            proxied = None
        if proxied is not None:
            resolved = {
                "user_id": str(proxied.get("user_id") or ""),
                "caller": str(proxied.get("caller") or "worker-proxy"),
                "mcp_slug": str(proxied.get("mcp_slug") or ""),
                "mcp_slug_expires_at": 0,
            }
            if not resolved["user_id"]:
                return await self._json(send, 403, {"error": "invalid_proxy_payload"}, scope)
            if expected_slug is not None and resolved["mcp_slug"] and not hmac.compare_digest(resolved["mcp_slug"], expected_slug):
                return await self._json(send, 403, {"error": "forbidden_cross_tenant_mcp"}, scope)
        else:
            auth_hdrs = [v for k, v in (scope.get("headers") or []) if k.lower() == b"authorization"]
            resolved = (
                self.auth.resolve_mcp_bearer(auth_hdrs[0].decode("latin-1"), self._phone_hashes_by_user())
                if len(auth_hdrs) == 1 else None
            )
            if resolved is None:
                if not self._rate_ok(scope, "mcp_auth_fail", limit=15, window=60.0):
                    return await self._json(send, 429, {"error": "too_many_requests"}, scope, [(b"retry-after", b"60")])
                challenge = f'Bearer realm="palmrelay", resource_metadata="{self.base_url}/.well-known/oauth-protected-resource"'
                return await self._json(send, 401, {"error": "unauthorized"}, scope,
                                        extra=[(b"www-authenticate", challenge.encode("ascii"))])

            # Anti-IDOR tenant check & link expiry check on `/u/<mcp_slug>/mcp` and shared `/mcp`
            if expected_slug is not None:
                if not hmac.compare_digest(resolved["mcp_slug"], expected_slug):
                    return await self._json(send, 403, {"error": "forbidden_cross_tenant_mcp"}, scope)
                link_exp = int(resolved.get("mcp_slug_expires_at") or 0)
                if link_exp > 0 and link_exp <= int(time.time()):
                    return await self._json(send, 403, {"error": "mcp_link_expired"}, scope)
            else:
                if not str(resolved.get("caller") or "").startswith("oauth:"):
                    return await self._json(send, 403, {"error": "slug_required"}, scope)
                link_exp = int(resolved.get("mcp_slug_expires_at") or 0)
                if link_exp > 0 and link_exp <= int(time.time()):
                    return await self._json(send, 403, {"error": "mcp_link_expired"}, scope)

        # Enforce HTTP payload size cap matching the phone WebSocket limit (28 MB), including chunked bodies
        if scope.get("type") == "http":
            clen_raw = self._header(scope, b"content-length")
            if clen_raw.isdigit() and int(clen_raw) > 28_000_000:
                return await self._json(send, 413, {"error": "payload_too_large"}, scope)

        rewritten = dict(scope)
        if expected_slug is not None:
            suffix = scope["path"].split(f"/u/{expected_slug}", 1)[1] or "/mcp"
            rewritten["path"] = suffix
            rewritten["raw_path"] = suffix.encode("latin-1")

        target_app = self._inner if expected_slug is not None else self._inner_directory
        ctx_tok = self._ctx_user.set(resolved)
        orig_receive = receive
        if replayed_body is not None:
            sent_replay = False
            async def _replay_receive():
                nonlocal sent_replay
                if not sent_replay:
                    sent_replay = True
                    return {"type": "http.request", "body": replayed_body, "more_body": False}
                return await orig_receive()
            orig_receive = _replay_receive
        body_too_large = False
        received_bytes = 0

        async def _bounded_receive():
            nonlocal received_bytes, body_too_large
            msg = await orig_receive()
            if msg.get("type") == "http.request":
                chunk = msg.get("body", b"")
                received_bytes += len(chunk)
                if received_bytes > 28_000_000:
                    body_too_large = True
                    raise _PayloadTooLargeError()
            return msg

        try:
            await target_app(rewritten, _bounded_receive if scope.get("type") == "http" else receive, send)
        except _PayloadTooLargeError:
            return await self._json(send, 413, {"error": "payload_too_large"}, scope)
        finally:
            self._ctx_user.reset(ctx_tok)


def create_app_from_env() -> MultiRelayServer:
    secret = os.environ.get("RELAY_SECRET", "").strip()
    if len(secret) < 32:
        raise SystemExit("RELAY_SECRET is missing or shorter than 32 characters")
    host = os.environ.get("PUBLIC_HOST", "").strip()
    if not host:
        raise SystemExit("PUBLIC_HOST is missing")
    db_path = os.environ.get("RELAY_DB_PATH", "palmrelay_multi.sqlite3").strip()
    extra_origins = [o.strip() for o in os.environ.get("ALLOWED_ORIGINS", "").split(",") if o.strip()]
    auth = MultiUserAuth(db_path=db_path, relay_secret=secret, public_host=host)
    return MultiRelayServer(auth=auth, public_host=host, extra_origins=extra_origins)


if __name__ == "__main__" or os.environ.get("RELAY_SECRET"):
    app = create_app_from_env()


def __getattr__(name: str):
    if name == "app":
        globals()["app"] = create_app_from_env()
        return globals()["app"]
    raise AttributeError(name)
