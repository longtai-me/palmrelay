#!/usr/bin/env python3
"""PalmRelay Local E2EE MCP Proxy (stdio) for local AI clients.

Connects to a PalmRelay blind-relay WebSocket (`/e2ee` or `/u/<slug>/e2ee`) and
exposes a local stdio MCP server for Claude Desktop, Cursor, Claude Code, Codex,
and other local MCP clients.

All tool calls, notifications, screen trees, and screenshots are end-to-end
encrypted (AES-256-GCM + HKDF-SHA256) between this local process and the Android
phone; the relay server only forwards opaque ciphertext envelopes.

Usage:
    PALMRELAY_URL=https://palmrelay.org/u/<slug>/mcp \
    PALMRELAY_TOKEN=pmcp_... \
    PALMRELAY_E2EE_KEY=pme2e_... \
    python3 relay/local_proxy.py
"""
from __future__ import annotations

import argparse
import asyncio
import collections
import json
import logging
import math
import os
import sys
import time
import uuid
from urllib.parse import urlsplit

import websockets

from e2ee_crypto import E2eeCipher, generate_e2ee_key
from mcp_defenses import (
    MCP_INSTRUCTIONS,
    PhoneMCPServer,
    adapt_tool_for_app_version,
    args_for_phone,
    clean_phone_result,
    count_high_risk_steps,
    enforce_argument_firewall,
    format_phone_tool_reply,
    resolve_tool_name,
    sanitize_untrusted_data,
)

logging.basicConfig(
    stream=sys.stderr,
    level=logging.INFO,
    format="%(asctime)s [palmrelay-e2ee-proxy] %(levelname)s %(message)s",
)
log = logging.getLogger("palmrelay-e2ee-proxy")


def normalize_e2ee_ws_url(raw_url: str) -> str:
    """Converts a personal `/u/<slug>/mcp` or `/u/<slug>/e2ee` URL into `ws(s)://.../u/<slug>/e2ee`.

    Bare host URLs without `/u/<slug>` are rejected because static `pmcp_` tokens require a per-user slug.
    """
    s = (raw_url or "").strip()
    if not s:
        raise ValueError("PALMRELAY_URL / --relay is required")
    u = urlsplit(s)
    scheme = u.scheme.lower()
    if scheme == "https":
        ws_scheme = "wss"
    elif scheme == "http":
        host = (u.hostname or "").lower().strip("[]")
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError("non-localhost relay URL must use https:// or wss://")
        ws_scheme = "ws"
    elif scheme == "wss":
        ws_scheme = "wss"
    elif scheme == "ws":
        host = (u.hostname or "").lower().strip("[]")
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError("non-localhost relay URL must use wss://")
        ws_scheme = "ws"
    else:
        raise ValueError(f"unsupported URL scheme: {scheme}")

    if not u.netloc:
        raise ValueError("relay URL is missing host")

    path = u.path.rstrip("/")
    parts = path.split("/")
    # Accept /u/<slug>, /u/<slug>/mcp, or /u/<slug>/e2ee only.
    if len(parts) in (3, 4) and parts[1] == "u" and parts[2] and (len(parts) == 3 or parts[3] in ("mcp", "e2ee")):
        return f"{ws_scheme}://{u.netloc}/u/{parts[2]}/e2ee"
    raise ValueError(
        "PALMRELAY_URL must include your personal /u/<slug>/mcp (or /u/<slug>/e2ee) path; "
        "bare relay URLs without a slug are rejected for Client Tokens."
    )


_CATCHUP_ID = "catchup"  # id of the connect-time get_e2ee_events request

class LocalE2eeProxy:
    """Maintains an authenticated blind-relay WebSocket and decrypts/encrypts all traffic locally."""

    def __init__(self, ws_url: str, bearer_token: str, cipher: E2eeCipher):
        self.ws_url = ws_url
        self.bearer_token = bearer_token.strip()
        self.cipher = cipher
        self._ws = None
        self._reader_task: asyncio.Task | None = None
        self._connected_event = asyncio.Event()
        self._wake_event = asyncio.Event()
        self._closed = False
        self._fatal_error: str | None = None
        self._last_error: str | None = None

        self.devices: list[dict] = []
        self._pending: dict[str, asyncio.Future] = {}
        self._events: collections.deque = collections.deque(maxlen=200)
        self._last_event_seq: int = 0
        self._seen_evt_ids: collections.OrderedDict[str, float] = collections.OrderedDict()
        self._evt_session_max_seq: dict[str, int] = {}
        self._evt_session_seen: collections.OrderedDict[str, set[int]] = collections.OrderedDict()
        self._event_signal = asyncio.Event()

        self._tool_calls: collections.deque = collections.deque()
        self._risky_calls: collections.deque = collections.deque()

        self.mcp = PhoneMCPServer(
            "phone",
            instructions=MCP_INSTRUCTIONS + (
                " Through this local proxy, calls and their results are end-to-end encrypted (AES-256-GCM) between "
                "this computer and the phone; the relay server only forwards ciphertext and cannot read them."
            ),
            call_phone=self.call_phone_e2ee,
            list_devices=self._list_devices,
            get_events=self._get_events,
        )

    async def start(self) -> None:
        if self._fatal_error:
            raise RuntimeError(self._fatal_error)
        if self._reader_task is None or self._reader_task.done():
            self._closed = False
            self._last_error = None
            self._connected_event.clear()
            self._wake_event.clear()
            self._reader_task = asyncio.create_task(self._ws_loop())

    async def stop(self) -> None:
        self._closed = True
        if self._ws is not None:
            try:
                await self._ws.close()
            except Exception:
                pass
            self._ws = None
        if self._reader_task is not None:
            self._reader_task.cancel()
            try:
                await self._reader_task
            except (asyncio.CancelledError, Exception):
                pass
            self._reader_task = None

    async def wait_connected(self, timeout: float = 15.0) -> None:
        await self.start()
        if self._connected_event.is_set() and self._ws is not None:
            return
        if self._fatal_error:
            raise RuntimeError(self._fatal_error)
        if self._last_error:
            raise RuntimeError(self._last_error)
        self._wake_event.clear()
        if self._connected_event.is_set() and self._ws is not None:
            return
        try:
            await asyncio.wait_for(self._wake_event.wait(), timeout)
        except asyncio.TimeoutError:
            # Said in so many words: a bare timeout is reported to the AI as the phone not answering.
            raise RuntimeError(
                "The relay could not be reached: check PALMRELAY_URL and the network. / 無法連線至中繼，請檢查 PALMRELAY_URL 與網路"
            ) from None
        if self._connected_event.is_set() and self._ws is not None:
            return
        raise RuntimeError(self._fatal_error or self._last_error or "與盲中繼的連線尚未建立")

    async def _ws_loop(self) -> None:
        backoff = 1.0
        consec_4401 = 0
        while not self._closed:
            next_backoff: float | None = None
            max_backoff = 30.0
            connected_at: float | None = None
            try:
                headers = {"Authorization": f"Bearer {self.bearer_token}"}
                async with websockets.connect(
                    self.ws_url,
                    additional_headers=headers,
                    max_size=28_000_000,
                    ping_interval=20,
                    ping_timeout=20,
                ) as ws:
                    self._ws = ws
                    self._last_error = None
                    connected_at = time.monotonic()
                    self._connected_event.set()
                    self._wake_event.set()
                    backoff = 1.0
                    log.info("Connected to blind relay %s (E2EE key fingerprint: %s)", self.ws_url, self.cipher.fingerprint)
                    # Catch up on events the relay buffered while this proxy was not connected (the phone may have
                    # pushed some before the proxy came up, or during a reconnect). Duplicates are dropped below.
                    try:
                        await ws.send(json.dumps({"type": "get_e2ee_events", "id": _CATCHUP_ID,
                                                  "since_seq": 0}))
                    except Exception:
                        pass
                    async for raw in ws:
                        if time.monotonic() - connected_at >= 30.0:
                            consec_4401 = 0
                        if isinstance(raw, bytes):
                            continue
                        self._handle_ws_message(raw)
            except asyncio.CancelledError:
                break
            except Exception as e:
                if connected_at is not None and time.monotonic() - connected_at >= 30.0:
                    consec_4401 = 0
                status_code = getattr(getattr(e, "response", None), "status_code", None) or getattr(e, "status_code", None)
                close_code = getattr(e, "code", None) or getattr(getattr(e, "rcvd", None), "code", None)
                if status_code == 401:
                    self._fatal_error = (
                        f"Blind relay rejected credentials (status={status_code}): "
                        f"PALMRELAY_TOKEN is invalid, revoked, or expired."
                    )
                    log.error("%s", self._fatal_error)
                    self._closed = True
                    self._wake_event.set()
                    break
                if close_code == 4401:
                    # Relays also send 4401 when a socket's connect-time deadline passes (billing renewal, link
                    # TTL extend/rotation). Never fatal on its own: reconnect quickly first, then escalate backoff;
                    # a truly invalid/revoked token will be rejected with HTTP 401 on the reconnect handshake.
                    consec_4401 += 1
                    next_backoff = 0.5 if consec_4401 == 1 else min(2.0 ** (consec_4401 - 1), 30.0)
                    log.warning("Blind relay closed connection with 4401 (reconnecting in %.1fs to re-verify credentials)", next_backoff)
                elif status_code == 403 or close_code == 4403:
                    consec_4401 = 0
                    next_backoff = min(max(backoff, 30.0), 60.0)
                    max_backoff = 60.0
                    self._last_error = (
                        f"Blind relay refused connection (status={status_code or close_code}): "
                        f"verify PALMRELAY_URL includes /u/<slug>/mcp, the link is not expired, "
                        f"and PALMRELAY_TOKEN has not been revoked (retrying in {next_backoff:.0f}s)."
                    )
                    log.error("%s", self._last_error)
                    self._wake_event.set()
                elif status_code == 429 or close_code == 4429:
                    consec_4401 = 0
                    self._last_error = (
                        f"Blind relay refused connection (status={status_code or close_code}): too many proxies "
                        f"are connected with this account; stop one that is no longer in use (retrying in {backoff:.0f}s)."
                    )
                    log.error("%s", self._last_error)
                    self._wake_event.set()
                else:
                    log.warning("Blind relay connection dropped: %s (retrying in %.1fs)", e, backoff)
            finally:
                self._ws = None
                self._connected_event.clear()
                err_msg = self._fatal_error or self._last_error or "與盲中繼的連線中斷"
                for fut in list(self._pending.values()):
                    if not fut.done():
                        fut.set_exception(RuntimeError(err_msg))
                self._pending.clear()
            if not self._closed:
                delay = next_backoff if next_backoff is not None else backoff
                await asyncio.sleep(delay)
                backoff = min(max(delay, backoff) * 2.0, max_backoff)

    @staticmethod
    def _clean_relay_str(val: object, max_len: int = 80) -> str:
        if not isinstance(val, str):
            return ""
        cleaned = sanitize_untrusted_data(val, scrub_otp=False)
        return (cleaned if isinstance(cleaned, str) else str(cleaned)).replace("\r", " ").replace("\n", " ").strip()[:max_len]

    @classmethod
    def _sanitize_device_entry(cls, item: object) -> dict | None:
        if not isinstance(item, dict):
            return None
        dev_id = cls._clean_relay_str(item.get("device_id"), 64)
        dev_name = cls._clean_relay_str(item.get("device_name"), 80)
        notif_mode = str(item.get("notif_mode") or "")[:16]
        if notif_mode not in ("allow", "ask", "deny", ""):
            notif_mode = ""
        raw_vc = item.get("app_version_code")
        app_vc = int(raw_vc) if isinstance(raw_vc, (int, float)) and not isinstance(raw_vc, bool) and math.isfinite(raw_vc) else 0
        return {
            "device_id": dev_id,
            "device_name": dev_name,
            "paused": bool(item.get("paused", False)),
            "read_enabled": bool(item.get("read_enabled", False)),
            "notif_mode": notif_mode,
            "app_version_code": app_vc,
            "e2ee_enabled": bool(item.get("e2ee_enabled", False)),
            "e2ee_only": bool(item.get("e2ee_only", False)),
        }

    def _handle_ws_message(self, raw: str) -> None:
        try:
            msg = json.loads(raw)
        except ValueError:
            return
        if not isinstance(msg, dict):
            return
        mtype = msg.get("type")
        if mtype == "devices":
            devs = msg.get("devices")
            if isinstance(devs, list):
                cleaned_devs = [d for item in devs[:32] if (d := self._sanitize_device_entry(item)) is not None]
                self.devices = cleaned_devs
            ev = getattr(self, "_devices_event", None)
            if ev is not None:
                ev.set()
            return
        if mtype == "e2ee_event":
            evt_id = msg.get("evt_id")
            iv = msg.get("iv")
            ct = msg.get("ct")
            if not isinstance(evt_id, str) or not (1 <= len(evt_id) <= 64) or not isinstance(iv, str) or not isinstance(ct, str):
                return
            if evt_id in self._seen_evt_ids:
                log.warning("Dropped replayed e2ee_event id=%s", evt_id)
                return
            try:
                plain = self.cipher.decrypt_evt(evt_id, iv, ct)
            except ValueError as e:
                log.warning("Dropped undecryptable e2ee_event: %s", e)
                return
            ts_ms = plain.get("ts") or plain.get("time") or 0
            now_ms = int(time.time() * 1000)
            ts_ok = isinstance(ts_ms, (int, float)) and math.isfinite(ts_ms)    # int() of inf or NaN raises
            if not ts_ok or abs(now_ms - int(ts_ms)) > 600_000:
                log.warning(
                    "Dropped expired/out-of-window e2ee_event id=%s (clock skew=%sms; verify phone and host clocks)",
                    evt_id,
                    abs(now_ms - int(ts_ms)) if ts_ok else "invalid",
                )
                return
            if ":" in evt_id:
                sess, _, seq_s = evt_id.partition(":")
                if seq_s.isdecimal():
                    seq_n = int(seq_s)
                    max_seq = self._evt_session_max_seq.get(sess, 0)
                    seen_set = self._evt_session_seen.get(sess)
                    if seen_set is None:
                        seen_set = set()
                        self._evt_session_seen[sess] = seen_set
                    else:
                        self._evt_session_seen.move_to_end(sess)
                    # Per-session IPsec-style anti-replay sliding window (256 seqs): allows out-of-order
                    # catch-up events after a live push while strictly preventing replays even if global LRU evicts.
                    if (max_seq > 256 and seq_n <= max_seq - 256) or seq_n in seen_set:
                        log.warning("Dropped replayed/stale e2ee_event id=%s", evt_id)
                        return
                    seen_set.add(seq_n)
                    if seq_n > max_seq:
                        self._evt_session_max_seq[sess] = seq_n
                        floor = seq_n - 256
                        if floor > 0 and len(seen_set) > 256:
                            seen_set.difference_update({x for x in seen_set if x <= floor})
                    while len(self._evt_session_seen) > 64:
                        oldest_sess, _ = self._evt_session_seen.popitem(last=False)
                        self._evt_session_max_seq.pop(oldest_sess, None)
            self._seen_evt_ids[evt_id] = time.monotonic()
            while len(self._seen_evt_ids) > 512:
                self._seen_evt_ids.popitem(last=False)
            # Assign a proxy-local monotonic seq so a relay restart never causes get_events to miss events.
            self._last_event_seq += 1
            local_seq = self._last_event_seq
            raw_ev = plain.get("data")
            otp_vis = isinstance(raw_ev, dict) and raw_ev.get("_otp_visible") is True
            if isinstance(raw_ev, dict) and "_otp_visible" in raw_ev:
                raw_ev = {k: v for k, v in raw_ev.items() if k != "_otp_visible"}   # the phone's note, not event data
            ev_data = sanitize_untrusted_data(raw_ev, scrub_otp=not otp_vis)
            self._events.append({
                "seq": local_seq,
                "evt_id": evt_id,
                "device_id": self._clean_relay_str(msg.get("device_id", ""), 64),
                "device_name": self._clean_relay_str(msg.get("device_name", ""), 80),
                "event": self._clean_relay_str(plain.get("event") or "", 64),
                "time": plain.get("time"),
                "data": ev_data,
            })
            self._event_signal.set()
            return
        if mtype == "e2ee_events":
            rid = msg.get("id")
            pending = self._pending.get(rid) if isinstance(rid, str) else None
            if pending is None:
                # The connect-time catch-up (the official relays answer without an id): replay each event through
                # the normal checks, which drop replays, stale and out-of-order events.
                for ev in msg.get("events") or []:
                    if isinstance(ev, dict):
                        self._handle_ws_message(json.dumps({**ev, "type": "e2ee_event"}))
                return
        if mtype in ("e2ee_res", "e2ee_err", "e2ee_events"):
            rid = msg.get("id")
            fut = self._pending.get(rid) if isinstance(rid, str) else None
            if fut and not fut.done():
                fut.set_result(msg)

    def _enforce_local_defenses(self, tool: str, args: dict) -> dict:
        """The argument firewall, then the counts the relay keeps for calls it can read: at most 120 a minute, and
        10 high-risk steps a minute, each such step of a batch counted. A call that either refuses is counted by
        neither."""
        clean_args = enforce_argument_firewall(tool, args)
        now = time.monotonic()
        while self._tool_calls and now - self._tool_calls[0] > 60.0:
            self._tool_calls.popleft()
        if len(self._tool_calls) >= 120:
            raise RuntimeError("MCP 工具呼叫頻率超過每分鐘上限（120 次）")
        high_risk_cost = count_high_risk_steps(tool, clean_args)
        if high_risk_cost > 0:
            while self._risky_calls and now - self._risky_calls[0] > 60.0:
                self._risky_calls.popleft()
            if len(self._risky_calls) + high_risk_cost > 10:
                raise RuntimeError("高風險工具呼叫頻率超過每分鐘上限（10 次）")
        self._risky_calls.extend([now] * high_risk_cost)
        self._tool_calls.append(now)
        return clean_args

    def _app_version_code(self, device: str | None) -> int:
        """The app version of the phone a call goes to, as the relay reports it; 0 (unknown) when that phone is not
        known for sure, so a click is sent in the form every app build understands."""
        sel = (device or "").strip()
        devs = self.devices
        if sel:
            devs = ([d for d in self.devices if d.get("device_id") == sel]
                    or [d for d in self.devices if str(d.get("device_name", "")).lower() == sel.lower()])
        return int(devs[0].get("app_version_code") or 0) if len(devs) == 1 else 0

    async def call_phone_e2ee(
        self,
        tool: str,
        args: dict | None = None,
        device: str | None = None,
        timeout: float = 150.0,
    ):
        tool = resolve_tool_name(tool)
        raw_args = args or {}
        clean_args = self._enforce_local_defenses(tool, raw_args)
        if self._fatal_error:
            raise RuntimeError(self._fatal_error)
        await self.wait_connected(timeout=15.0)
        ws = self._ws
        if ws is None:
            raise RuntimeError("尚未連線至盲中繼")

        req_id = uuid.uuid4().hex
        inner = {
            # Only what the phone receives is adapted to its app version; the scrubbing below keeps the name called.
            "tool": adapt_tool_for_app_version(tool, clean_args, self._app_version_code(device)),
            "args": args_for_phone(tool, clean_args),
            "ts": int(time.time() * 1000),
        }
        iv_b64, ct_b64 = self.cipher.encrypt_req(req_id, inner)

        envelope = {
            "type": "e2ee_req",
            "id": req_id,
            "iv": iv_b64,
            "ct": ct_b64,
            "timeout": timeout,
        }
        if device:
            envelope["device"] = device

        fut = asyncio.get_running_loop().create_future()
        self._pending[req_id] = fut
        try:
            await ws.send(json.dumps(envelope, ensure_ascii=False))
            reply = await asyncio.wait_for(fut, timeout + 5.0)
        finally:
            self._pending.pop(req_id, None)

        if reply.get("type") == "e2ee_err":
            relay_err = self._clean_relay_str(reply.get("error"), 240)
            raise RuntimeError(relay_err or "E2EE 請求失敗")
        if reply.get("type") != "e2ee_res":
            raise RuntimeError("收到異常的中繼回應")

        plain = self.cipher.decrypt_res(req_id, reply["iv"], reply["ct"])
        dev_id = self._clean_relay_str(reply.get("device_id") or device or "default", 64) or "default"
        dev_name = self._clean_relay_str(reply.get("device_name"), 80)
        if not dev_name:
            for d in self.devices:
                if d.get("device_id") == dev_id and d.get("device_name"):
                    dev_name = self._clean_relay_str(d["device_name"], 80)
                    break
        result, otp_visible = format_phone_tool_reply(plain, dev_name)
        return clean_phone_result(tool, raw_args, result, otp_visible)

    async def _list_devices(self) -> list[dict]:
        """Connected phones belonging to your account (including E2EE status), asked of the relay again."""
        await self.wait_connected(timeout=15.0)
        if self._ws is not None:
            try:
                ev = asyncio.Event()
                self._devices_event = ev
                await self._ws.send(json.dumps({"type": "list_devices"}))
                try:
                    await asyncio.wait_for(ev.wait(), timeout=1.0)
                except asyncio.TimeoutError:
                    pass
            except Exception:
                pass
        return list(self.devices)

    async def _get_events(self, since_seq: int, wait_seconds: float) -> dict:
        """New end-to-end encrypted notifications pushed by connected phones (decrypted locally)."""
        await self.wait_connected(timeout=15.0)
        deadline = time.monotonic() + wait_seconds
        while True:
            eff_since = 0 if since_seq > self._last_event_seq else since_seq
            new = [e for e in self._events if e["seq"] > eff_since]
            if new or time.monotonic() >= deadline:
                # last_seq: the same number under the name this proxy used before.
                return {"latest_seq": self._last_event_seq, "events": new, "last_seq": self._last_event_seq}
            self._event_signal.clear()
            try:
                await asyncio.wait_for(self._event_signal.wait(), max(0.1, deadline - time.monotonic()))
            except asyncio.TimeoutError:
                pass


def _load_key(args) -> str:
    if args.key:
        return args.key.strip()
    env_key = os.environ.get("PALMRELAY_E2EE_KEY", "").strip()
    if env_key:
        return env_key
    key_file = args.key_file or os.environ.get("PALMRELAY_E2EE_KEY_FILE", "").strip()
    if key_file:
        with open(os.path.expanduser(key_file), "r", encoding="utf-8") as f:
            return f.read().strip()
    raise SystemExit("Missing E2EE key: set PALMRELAY_E2EE_KEY, PALMRELAY_E2EE_KEY_FILE, --key, or --key-file")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="PalmRelay Local E2EE MCP Proxy (stdio) — zero-knowledge blind relay client",
    )
    parser.add_argument("--relay", default=os.environ.get("PALMRELAY_URL", ""), help="Relay URL or personal MCP URL")
    parser.add_argument("--token", default=os.environ.get("PALMRELAY_TOKEN", ""), help="AI access token (pmcp_...)")
    parser.add_argument("--key", default="", help="E2EE master key (pme2e_...)")
    parser.add_argument("--key-file", default="", help="Path to a file containing the E2EE master key")
    parser.add_argument("--keygen", action="store_true", help="Generate a new random E2EE master key and exit")
    parser.add_argument("--check", action="store_true", help="Connect to blind relay, verify E2EE phone_status, and exit")
    args = parser.parse_args()

    if args.keygen:
        k = generate_e2ee_key()
        c = E2eeCipher.from_encoded(k)
        print(f"Key:         {k}")
        print(f"Fingerprint: {c.fingerprint}")
        return

    if not args.relay:
        raise SystemExit("Missing relay URL: set PALMRELAY_URL or --relay")
    if not args.token:
        raise SystemExit("Missing access token: set PALMRELAY_TOKEN or --token")

    ws_url = normalize_e2ee_ws_url(args.relay)
    cipher = E2eeCipher.from_encoded(_load_key(args))
    proxy = LocalE2eeProxy(ws_url=ws_url, bearer_token=args.token, cipher=cipher)

    if args.check:
        async def _check() -> None:
            await proxy.wait_connected(timeout=15.0)
            # Wait briefly for the initial `devices` frame from the relay before checking.
            wait_end = time.monotonic() + 2.0
            while not proxy.devices and time.monotonic() < wait_end:
                await asyncio.sleep(0.05)
            print(f"Connected to: {ws_url}")
            print(f"E2EE Key FP:  {cipher.fingerprint}")
            print(f"Devices:      {json.dumps(proxy.devices, ensure_ascii=False)}")
            if proxy.devices:
                st = await proxy.call_phone_e2ee("phone_status")
                print(f"E2EE Status:  OK (device_name={st.get('device_name')}, battery={st.get('battery')}%)")
            await proxy.stop()

        asyncio.run(_check())
        return

    proxy.mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
