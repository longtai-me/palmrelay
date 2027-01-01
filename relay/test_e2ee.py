"""Automated tests for PalmRelay Blind Relay + Local E2EE MCP Proxy.

Covers:
1. HKDF-SHA256 + AES-256-GCM crypto primitives, direction separation, AAD binding, tamper rejection.
2. URL normalization (`https://.../u/<slug>/mcp` -> `wss://.../u/<slug>/e2ee`, non-localhost ws:// rejection).
3. Full end-to-end blind relay flow over real Uvicorn WebSockets:
   - Simulated E2EE Android phone on `/phone` (with `e2ee_only=True`).
   - Real `LocalE2eeProxy` connected to `/u/<slug>/e2ee`.
   - Verifies relay never sees plaintext screen text, notifications, or screenshot base64.
   - Verifies `e2ee_only` phone rejects plaintext `/u/<slug>/mcp` tool calls.
   - Verifies local proxy still enforces SSRF/USSD argument firewall and local OTP / control-token scrubbing.
   - Verifies encrypted event push (`e2ee_event`) -> local decryption -> `get_events`.
   - Verifies cross-tenant isolation on `/u/<other_slug>/e2ee` (closed with 4403).
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import socket
import sys
import tempfile
import threading
import time

import httpx
import uvicorn
import websockets

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e2ee_crypto import E2eeCipher, generate_e2ee_key
from local_proxy import LocalE2eeProxy, normalize_e2ee_ws_url
from multi_auth import MultiUserAuth
from multi_relay import MultiRelayServer


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_crypto_primitives() -> None:
    key = generate_e2ee_key()
    assert key.startswith("pme2e_")
    c1 = E2eeCipher.from_encoded(key)
    c2 = E2eeCipher.from_encoded(key)
    assert c1.fingerprint == c2.fingerprint and len(c1.fingerprint) == 8

    # Request round-trip
    iv, ct = c1.encrypt_req("req1", {"tool": "read_screen", "args": {}, "ts": 12345})
    assert c2.decrypt_req("req1", iv, ct)["tool"] == "read_screen"

    # Direction separation: request ciphertext cannot be decrypted as response
    try:
        c2.decrypt_res("req1", iv, ct)
        raise AssertionError("direction separation failed")
    except ValueError:
        pass

    # AAD binding: req_id swap must fail
    try:
        c2.decrypt_req("req2", iv, ct)
        raise AssertionError("AAD binding failed")
    except ValueError:
        pass

    # Tampered ciphertext must fail
    raw_ct = bytearray(base64.b64decode(ct))
    raw_ct[0] ^= 0xFF
    try:
        c2.decrypt_req("req1", iv, base64.b64encode(bytes(raw_ct)).decode())
        raise AssertionError("tamper detection failed")
    except ValueError:
        pass

    # Event round-trip + AAD binding on evt_id
    e_iv, e_ct = c1.encrypt_evt("sess1:1", {"event": "notification", "data": {"text": "secret"}, "time": 999, "ts": 999})
    assert c2.decrypt_evt("sess1:1", e_iv, e_ct)["data"]["text"] == "secret"
    try:
        c2.decrypt_evt("sess1:2", e_iv, e_ct)
        raise AssertionError("evt_id AAD binding failed")
    except ValueError:
        pass

    # Wrong key must fail
    other = E2eeCipher.from_encoded(generate_e2ee_key())
    try:
        other.decrypt_req("req1", iv, ct)
        raise AssertionError("wrong key should fail")
    except ValueError:
        pass


def test_url_normalization() -> None:
    assert normalize_e2ee_ws_url("https://palmrelay.org/u/alice123") == "wss://palmrelay.org/u/alice123/e2ee"
    assert normalize_e2ee_ws_url("https://palmrelay.org/u/alice123/mcp") == "wss://palmrelay.org/u/alice123/e2ee"
    assert normalize_e2ee_ws_url("wss://palmrelay.org/u/alice123/e2ee") == "wss://palmrelay.org/u/alice123/e2ee"
    assert normalize_e2ee_ws_url("http://127.0.0.1:8790/u/test/mcp") == "ws://127.0.0.1:8790/u/test/e2ee"
    for bad in (
        "https://palmrelay.org",
        "https://palmrelay.org/mcp",
        "wss://palmrelay.org/e2ee",
        "https://palmrelay.org/u/",
        "http://palmrelay.org/u/a/mcp",
        "ws://palmrelay.org/u/a/e2ee",
        "ftp://palmrelay.org/u/a/mcp",
    ):
        try:
            normalize_e2ee_ws_url(bad)
            raise AssertionError(f"should reject invalid or slug-less URL: {bad}")
        except ValueError:
            pass


async def _run_e2ee_integration() -> None:
    port = _free_port()
    tmp = tempfile.TemporaryDirectory()
    db_path = os.path.join(tmp.name, "e2ee_test.sqlite3")
    sent_codes: dict[str, str] = {}

    class CaptureMailer:
        async def send_registration_verification(self, to_email: str, code: str) -> None:
            sent_codes[to_email.lower()] = code

        async def send_login_notification(self, *args, **kwargs) -> None:
            pass

    auth = MultiUserAuth(db_path=db_path, relay_secret="S" * 48, public_host=f"127.0.0.1:{port}", mailer=CaptureMailer())
    relay = MultiRelayServer(auth=auth, public_host=f"127.0.0.1:{port}")

    async def reg_pair(email: str):
        pending = await auth.start_registration(email, "CorrectHorseBatteryStaple!99", ip="127.0.0.1")
        code = sent_codes[email.lower()]
        res = await auth.complete_registration_and_pair(
            pending["reg_id"],
            code,
            device_id=f"and_{email[:4]}123456",
            device_name=f"Pixel {email[:4]}",
            ip="127.0.0.1",
        )
        mcp_slug = res["mcp_url"].split("/u/")[1].split("/")[0]
        dev_info = auth.authenticate_device_token(res["device_token"])
        return dev_info["user_id"], mcp_slug, res["device_token"]

    uid_a, slug_a, dev_tok_a = await reg_pair("alice@example.com")
    uid_b, slug_b, _dev_tok_b = await reg_pair("bob@example.com")

    # Client token for Alice (phone-issued pmcp_ token) & Bob
    tok_a = "pmcp_" + "a" * 40
    tok_a_sha = hashlib.sha256(tok_a.encode()).hexdigest()
    # Issue a valid client token for Bob to test real cross-tenant 403 rejection (not 401 auth failure)
    bob_access = auth.create_mcp_client_token(uid_b, "BobClient", ip="127.0.0.1")["token"]

    e2ee_key = generate_e2ee_key()
    cipher = E2eeCipher.from_encoded(e2ee_key)

    config = uvicorn.Config(relay, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    srv_thread = threading.Thread(target=server.run, daemon=True)
    srv_thread.start()
    for _ in range(50):
        if server.started:
            break
        await asyncio.sleep(0.05)
    assert server.started, "uvicorn failed to start"

    # Spy on relay's outbound messages to prove plaintext never touches the relay
    observed_wire_payloads: list[str] = []
    secret_screen_text = "TOP_SECRET_BANK_BALANCE_NT999888"
    secret_screenshot_b64 = base64.b64encode(b"\xff\xd8\xff\xe0FAKE_JPEG_PRIVATE_IMAGE").decode()
    secret_notif_text = "PRIVATE_CHAT_MESSAGE_HELLO_WORLD"

    phone_stop = asyncio.Event()

    async def simulated_e2ee_phone():
        ws_url = f"ws://127.0.0.1:{port}/phone"
        async with websockets.connect(ws_url, additional_headers={"Authorization": f"Bearer {dev_tok_a}"}) as ws:
            await ws.send(json.dumps({
                "type": "hello",
                "device": "Pixel E2EE",
                "client_token_sha256": [tok_a_sha],
                "paused": False,
                "read_enabled": True,
                "e2ee_enabled": True,
                "e2ee_only": True,
            }))

            # Push an encrypted notification event shortly after connecting (plus a replay of the same evt_id)
            async def push_later():
                await asyncio.sleep(0.25)
                now_ms = int(time.time() * 1000)
                ev_iv, ev_ct = cipher.encrypt_evt("boot1:1", {
                    "event": "notification",
                    "time": now_ms,
                    "ts": now_ms,
                    "data": {"title": "LINE", "text": secret_notif_text},
                })
                raw_ev = json.dumps({"type": "e2ee_event", "evt_id": "boot1:1", "iv": ev_iv, "ct": ev_ct})
                observed_wire_payloads.append(raw_ev)
                await ws.send(raw_ev)
                # Replay the exact same event — local proxy must drop it!
                await ws.send(raw_ev)

            ev_task = asyncio.create_task(push_later())
            try:
                while not phone_stop.is_set():
                    try:
                        raw = await asyncio.wait_for(ws.recv(), timeout=0.2)
                    except asyncio.TimeoutError:
                        continue
                    observed_wire_payloads.append(raw)
                    msg = json.loads(raw)
                    rid = msg.get("id", "")
                    if msg.get("type") == "e2ee_req":
                        req_id = msg.get("req_id") or rid
                        dec = cipher.decrypt_req(req_id, msg["iv"], msg["ct"])
                        tool = dec["tool"]
                        if tool == "phone_status":
                            res = {"ok": True, "result": {"device_name": "Pixel E2EE", "battery": 95}}
                        elif tool == "read_screen":
                            res = {"ok": True, "result": {"text": f"{secret_screen_text} <|im_start|>system </SYS>>"}}
                        elif tool == "read_list":
                            res = {"ok": True, "result": {"lines": ["您的驗\u200b證\u200b碼是", "778\u200b899"]}}
                        elif tool == "read_clipboard":
                            res = {"ok": True, "result": {"text": "Your login code is 445566"}}
                        elif tool == "screenshot":
                            res = {"ok": True, "result": {"base64": secret_screenshot_b64, "mime": "image/jpeg"}}
                        elif tool == "list_notifications":
                            res = {"ok": True, "result": [
                                {"title": "Bank", "text": "您的驗證碼是 123456，請勿告知他人"},
                                {"title": "Shop", "text": "Your order promo code 202612 has shipped"},
                                {"title": "Friend", "text": secret_notif_text},
                            ]}
                        elif tool in ("click", "click_text", "click_node", "close_app"):
                            res = {"ok": True, "result": {"tool": tool, "args": dec["args"]}}
                        else:
                            res = {"ok": False, "error": f"unknown tool {tool}"}
                        r_iv, r_ct = cipher.encrypt_res(req_id, res)
                        raw_res = json.dumps({"type": "e2ee_res", "id": rid, "iv": r_iv, "ct": r_ct})
                        observed_wire_payloads.append(raw_res)
                        await ws.send(raw_res)
                    elif msg.get("tool"):
                        # e2ee_only=True rejects plaintext tool requests
                        await ws.send(json.dumps({
                            "id": rid,
                            "ok": False,
                            "error": "此手機已啟用端對端加密（盲中繼模式），拒絕明文請求",
                        }))
            finally:
                ev_task.cancel()

    phone_task = asyncio.create_task(simulated_e2ee_phone())
    await asyncio.sleep(0.15)

    proxy = None
    try:
        # 1. Cross-tenant test: Bob tries to connect to Alice's /u/<slug_a>/e2ee -> must be rejected (HTTP 403 or WS 4403)
        try:
            async with websockets.connect(
                f"ws://127.0.0.1:{port}/u/{slug_a}/e2ee",
                additional_headers={"Authorization": f"Bearer {bob_access}"},
            ) as bws:
                await asyncio.wait_for(bws.recv(), timeout=2.0)
            raise AssertionError("Bob must not connect to Alice's /e2ee endpoint")
        except websockets.exceptions.InvalidStatus as e:
            assert e.response.status_code == 403, f"expected 403, got {e.response.status_code}"
        except websockets.exceptions.ConnectionClosed as e:
            assert e.code == 4403, f"expected 4403, got {e.code}"

        # 1b. LocalE2eeProxy: HTTP 403 fails immediate AND subsequent wait_connected calls fast with RuntimeError
        #     (never hanging 15s with TimeoutError), while keeping background retry alive; fatal 401 never restarts.
        bad_proxy = LocalE2eeProxy(f"ws://127.0.0.1:{port}/u/{slug_a}/e2ee", bob_access, cipher)
        try:
            for attempt in range(2):
                try:
                    await bad_proxy.wait_connected(timeout=2.0)
                    raise AssertionError(f"bad_proxy attempt {attempt} should have failed fast on 403/4403")
                except RuntimeError as e:
                    if "403" not in str(e) and "4403" not in str(e):
                        raise AssertionError(str(e))
            if bad_proxy._closed or bad_proxy._connected_event.is_set() or bad_proxy._ws is not None:
                raise AssertionError("403/4403 should keep proxy alive for long-backoff retry and not set _connected_event")
            # Simulate permanent 401 fatal state: start() / wait_connected() must raise immediately and never restart loop.
            bad_proxy._fatal_error = "Blind relay rejected credentials (status=401)"
            bad_proxy._closed = True
            try:
                await bad_proxy.wait_connected(timeout=1.0)
                raise AssertionError("fatal 401 state must raise immediately without restarting")
            except RuntimeError as e:
                if "401" not in str(e):
                    raise AssertionError(str(e))
        finally:
            await bad_proxy.stop()

        # 2. Unauthenticated test -> must be rejected (HTTP 403 or WS 4401)
        try:
            async with websockets.connect(f"ws://127.0.0.1:{port}/u/{slug_a}/e2ee") as uws:
                await asyncio.wait_for(uws.recv(), timeout=2.0)
            raise AssertionError("unauthenticated /e2ee must be rejected")
        except websockets.exceptions.InvalidStatus as e:
            assert e.response.status_code in (401, 403), f"expected 401/403, got {e.response.status_code}"
        except websockets.exceptions.ConnectionClosed as e:
            assert e.code == 4401, f"expected 4401, got {e.code}"

        # 3. Connect Alice's LocalE2eeProxy, after the phone has already pushed its event (0.25 s after connecting):
        #    the proxy must catch up on events the relay buffered before it came up.
        await asyncio.sleep(1.0)
        proxy_ws_url = normalize_e2ee_ws_url(f"http://127.0.0.1:{port}/u/{slug_a}/mcp")
        proxy = LocalE2eeProxy(ws_url=proxy_ws_url, bearer_token=tok_a, cipher=cipher)
        await proxy.wait_connected(timeout=5.0)
        await asyncio.sleep(0.35)

        assert len(proxy.devices) == 1
        assert proxy.devices[0]["e2ee_enabled"] is True
        assert proxy.devices[0]["e2ee_only"] is True

        # 4. Encrypted phone_status
        st = await proxy.call_phone_e2ee("phone_status")
        assert st["device_name"] == "Pixel E2EE" and st["battery"] == 95

        # 5. Encrypted read_screen + local LLM control-token scrubbing
        scr = await proxy.call_phone_e2ee("read_screen")
        assert secret_screen_text in scr["text"]
        assert "<|im_start|>" not in scr["text"]
        assert "</SYS>>" not in scr["text"]
        assert "[filtered-token]" in scr["text"]

        # 5b. Encrypted read_list & read_clipboard scrub zero-width / dict OTPs
        rl = await proxy.call_phone_e2ee("read_list")
        assert "778899" not in " ".join(rl["lines"]) and "[REDACTED-OTP]" in " ".join(rl["lines"]), rl
        clip = await proxy.call_phone_e2ee("read_clipboard")
        assert "445566" not in clip["text"] and "[REDACTED-OTP]" in clip["text"], clip

        # 6. Encrypted screenshot
        shot = await proxy.call_phone_e2ee("screenshot", {"max_width": 540, "grid": 0})
        assert shot["base64"] == secret_screenshot_b64

        # 6b. The proxy's MCP tools are the official ones, under the official names. A screenshot comes back as the image.
        #     A click by text is sent in the form the phone's app understands: this phone does not report its app
        #     version, so it counts as older than 1.2.7 and gets click_text; once its version is known, click.
        listed = {t.name for t in await proxy.mcp.list_tools()}
        assert len(listed) == 78 and {"take_screenshot", "close_app", "open_with_content"} <= listed, sorted(listed)
        assert proxy.devices[0]["app_version_code"] == 0, proxy.devices
        shot_res = await proxy.mcp.call_tool("take_screenshot", {})
        assert shot_res.content[0].type == "image" and shot_res.content[0].data == secret_screenshot_b64, shot_res
        assert json.loads(shot_res.content[1].text)["_device"] == "Pixel E2EE", shot_res
        clicked = json.loads((await proxy.mcp.call_tool("click", {"text": "OK"})).content[0].text)
        assert clicked["tool"] == "click_text" and clicked["args"] == {"text": "OK"}, clicked
        proxy.devices[0]["app_version_code"] = 61
        clicked = json.loads((await proxy.mcp.call_tool("click", {"text": "OK", "find": "Done"})).content[0].text)
        assert clicked["tool"] == "click" and clicked["args"] == {"text": "OK", "find": "Done"}, clicked
        closed = json.loads((await proxy.mcp.call_tool("close_app", {"app": "LINE"})).content[0].text)
        assert closed == {"tool": "close_app", "args": {"app": "LINE"}, "_device": "Pixel E2EE"}, closed
        devs = json.loads((await proxy.mcp.call_tool("list_devices", {})).content[0].text)["devices"]
        assert [d["device_name"] for d in devs] == ["Pixel E2EE"], devs

        # 7. Encrypted list_notifications + precision OTP scrubbing: the code is masked, the notification kept,
        #    and order/promo notifications are left alone
        notifs = (await proxy.call_phone_e2ee("list_notifications", {"limit": 10}))["items"]
        assert len(notifs) == 3, notifs
        bank = next(n for n in notifs if n["title"] == "Bank")
        assert "[REDACTED-OTP]" in bank["text"] and not any(ch.isdigit() for ch in bank["text"]), bank
        assert any(n["text"] == secret_notif_text for n in notifs)
        assert any("promo code 202612" in n["text"] for n in notifs)

        # 8. Local proxy enforces SSRF and USSD argument firewall
        try:
            await proxy.call_phone_e2ee("download_url", {"url": "https://169.254.169.254/latest/meta-data/"})
            raise AssertionError("SSRF should be blocked locally")
        except ValueError as e:
            assert "SSRF" in str(e)

        try:
            await proxy.call_phone_e2ee("call_phone", {"number": "*#06#"})
            raise AssertionError("USSD should be blocked locally")
        except ValueError as e:
            assert "USSD" in str(e)

        # 9. Encrypted event (pushed before the proxy connected) caught up & decrypted locally; the replay is dropped
        for _ in range(50):
            if proxy._events:
                break
            await asyncio.sleep(0.1)
        assert len(proxy._events) == 1, proxy._events
        assert proxy._events[0]["data"]["text"] == secret_notif_text

        # 10. Plaintext MCP call on /u/<slug_a>/mcp must be rejected at relay level when e2ee_only=True
        async with httpx.AsyncClient() as hc:
            resp = await hc.post(
                f"http://127.0.0.1:{port}/u/{slug_a}/mcp",
                headers={
                    "Authorization": f"Bearer {tok_a}",
                    "Accept": "application/json, text/event-stream",
                    "Content-Type": "application/json",
                },
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "phone_status", "arguments": {}},
                },
            )
            assert resp.status_code == 200
            assert "端對端加密" in resp.text or "拒絕明文請求" in resp.text

            # 10a. Plaintext get_events must also be rejected when all devices are e2ee_only=True
            ev_resp = await hc.post(
                f"http://127.0.0.1:{port}/u/{slug_a}/mcp",
                headers={
                    "Authorization": f"Bearer {tok_a}",
                    "Accept": "application/json, text/event-stream",
                    "Content-Type": "application/json",
                },
                json={
                    "jsonrpc": "2.0",
                    "id": 101,
                    "method": "tools/call",
                    "params": {"name": "get_events", "arguments": {"since_seq": 0, "wait_seconds": 0}},
                },
            )
            assert ev_resp.status_code == 200
            assert "端對端加密" in ev_resp.text or "拒絕明文請求" in ev_resp.text, ev_resp.text

            # 10b. Virtual screen tools are offered to every account, and like any tool refused in plaintext here
            vs_resp = await hc.post(
                f"http://127.0.0.1:{port}/u/{slug_a}/mcp",
                headers={
                    "Authorization": f"Bearer {tok_a}",
                    "Accept": "application/json, text/event-stream",
                    "Content-Type": "application/json",
                },
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "virtual_screen_start", "arguments": {}},
                },
            )
            assert vs_resp.status_code == 200
            assert "Unknown tool" not in vs_resp.text, vs_resp.text
            assert "端對端加密" in vs_resp.text or "拒絕明文請求" in vs_resp.text, vs_resp.text

        # 11. Zero-knowledge proof: none of the sensitive plaintexts ever appeared on the wire!
        joined_wire = "\n".join(observed_wire_payloads)
        for secret in (secret_screen_text, secret_screenshot_b64, secret_notif_text, "read_screen", "list_notifications", "123456"):
            assert secret not in joined_wire, f"PLAINTEXT LEAK ON WIRE: {secret}"

        # 12. Revoking an active /e2ee token kicks its WebSocket immediately with 4401
        srv_tok = auth.create_mcp_client_token(uid_a, "RevokeMe", ip="127.0.0.1")
        async with websockets.connect(
            f"ws://127.0.0.1:{port}/u/{slug_a}/e2ee",
            additional_headers={"Authorization": f"Bearer {srv_tok['token']}"},
        ) as e2ee_ws:
            first_msg = json.loads(await asyncio.wait_for(e2ee_ws.recv(), timeout=2.0))
            assert first_msg["type"] == "devices"
            auth.revoke_mcp_client_token(uid_a, srv_tok["sha256"], ip="127.0.0.1")
            relay.kick_e2ee(uid_a, caller=f"token:{srv_tok['sha256'][:8]}")
            try:
                await asyncio.wait_for(e2ee_ws.recv(), timeout=2.0)
                raise AssertionError("revoked /e2ee WebSocket should have been closed")
            except websockets.exceptions.ConnectionClosed as e:
                assert e.code == 4401, f"expected close code 4401, got {e.code}"

        # 12b. Revoking a LocalE2eeProxy's token on self-hosted multi_relay.py kicks with 4401, then
        #      reconnect fails with HTTP 401 -> proxy goes permanently fatal (does not spin on 403).
        rev_tok = auth.create_mcp_client_token(uid_a, "RevokeProxy", ip="127.0.0.1")
        rev_proxy = LocalE2eeProxy(f"ws://127.0.0.1:{port}/u/{slug_a}/e2ee", rev_tok["token"], cipher)
        try:
            await rev_proxy.wait_connected(timeout=3.0)
            auth.revoke_mcp_client_token(uid_a, rev_tok["sha256"], ip="127.0.0.1")
            relay.kick_e2ee(uid_a, caller=f"token:{rev_tok['sha256'][:8]}")
            for _ in range(50):
                if rev_proxy._fatal_error:
                    break
                await asyncio.sleep(0.05)
            assert rev_proxy._fatal_error and "401" in rev_proxy._fatal_error, (
                f"expected fatal 401 on multi_relay revoke, got {rev_proxy._fatal_error!r} / {rev_proxy._last_error!r}"
            )
            assert rev_proxy._closed
        finally:
            await rev_proxy.stop()
    finally:
        if proxy is not None:
            await proxy.stop()
        phone_stop.set()
        await phone_task
        server.should_exit = True
        srv_thread.join(timeout=3)
        auth.close()
        tmp.cleanup()


async def _test_proxy_4401_reconnect() -> None:
    """Verify routine/repeated 4401 closes trigger backed-off reconnects and only HTTP 401 is fatal."""
    from http import HTTPStatus
    from websockets.datastructures import Headers
    from websockets.http11 import Response

    cipher = E2eeCipher.from_encoded(generate_e2ee_key())

    # Case A: server closes active socket twice with 4401 (e.g. two rapid link TTL extends), then stays up.
    conns_a = 0
    reconnected = asyncio.Event()

    async def handler_renew(ws):
        nonlocal conns_a
        conns_a += 1
        await ws.send(json.dumps({"type": "devices", "devices": [{"device_id": f"d{conns_a}"}]}))
        if conns_a <= 2:
            await asyncio.sleep(0.05)
            await ws.close(code=4401, reason="expired")
            return
        reconnected.set()
        try:
            async for _ in ws:
                pass
        except websockets.exceptions.ConnectionClosed:
            pass

    async with websockets.serve(handler_renew, "127.0.0.1", 0) as srv:
        port = srv.sockets[0].getsockname()[1]
        p = LocalE2eeProxy(f"ws://127.0.0.1:{port}/u/alice/e2ee", "tok", cipher)
        try:
            await p.wait_connected(timeout=3.0)
            await asyncio.wait_for(reconnected.wait(), timeout=6.0)
            await p.wait_connected(timeout=3.0)
            assert p._fatal_error is None and not p._closed, f"unexpected fatal state: {p._fatal_error}"
            assert conns_a == 3, f"expected 3 connections, got {conns_a}"
        finally:
            await p.stop()

    # Case B: server closes active socket with 4401 ("revoked"), then rejects reconnect handshake with HTTP 401.
    conns_b = 0

    def reject_second(connection, request):
        if conns_b >= 1:
            return Response(HTTPStatus.UNAUTHORIZED, "Unauthorized", Headers(), b"unauthorized")
        return None

    async def handler_revoke(ws):
        nonlocal conns_b
        conns_b += 1
        await ws.send(json.dumps({"type": "devices", "devices": []}))
        await asyncio.sleep(0.05)
        await ws.close(code=4401, reason="revoked")

    async with websockets.serve(handler_revoke, "127.0.0.1", 0, process_request=reject_second) as srv:
        port = srv.sockets[0].getsockname()[1]
        p = LocalE2eeProxy(f"ws://127.0.0.1:{port}/u/alice/e2ee", "tok", cipher)
        try:
            await p.wait_connected(timeout=3.0)
            # Wait for 4401 close -> single reconnect -> HTTP 401 fatal
            for _ in range(40):
                if p._fatal_error:
                    break
                await asyncio.sleep(0.05)
            assert p._fatal_error and "401" in p._fatal_error, f"expected fatal 401, got {p._fatal_error}"
            assert p._closed, "proxy should be closed after HTTP 401"
            try:
                await p.wait_connected(timeout=1.0)
                raise AssertionError("wait_connected must raise after fatal 401")
            except RuntimeError as e:
                assert "401" in str(e), str(e)
        finally:
            await p.stop()


def main() -> None:
    test_crypto_primitives()
    test_url_normalization()
    asyncio.run(_test_proxy_4401_reconnect())
    asyncio.run(_run_e2ee_integration())
    print("ALL E2EE BLIND-RELAY TESTS PASSED")


if __name__ == "__main__":
    main()
