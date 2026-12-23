# PalmRelay Multi-User Relay (Self-Hostable, Apache-2.0)

Standalone multi-user MCP relay for the PalmRelay Android app.
No Cloudflare Tunnel required — phones connect outbound over `wss://`, and AI clients connect over Streamable HTTP MCP (`/u/<slug>/mcp`) with built-in OAuth 2.1 + PKCE.

## Features

- **Strict tenant isolation**: Every account gets its own `/u/<slug>/mcp` endpoint; cross-tenant calls return `403 Forbidden`.
- **Flexible security keys**: Email + strong password (`scrypt`) + 6-digit email verification code at registration; optional software TOTP (AES-256-GCM at rest) and hardware-only FIDO2 Passkeys (packed attestation, touch-only, no PIN). Once bound, all bound keys are enforced on subsequent logins.
- **MCP-side defenses**: Blocks SSRF (`169.254.169.254`, private IPs, and hostnames such as `127.0.0.1.nip.io` that resolve to them), USSD dialer codes, masks one-time codes in phone results (the phone masks them first), and neutralizes prompt-injection control tokens.
- **Transactional email**: Supports Cloudflare Worker `send_email` bridge (`cf-email-bridge/`), Cloudflare Email Service REST API, or standard SMTP (587 STARTTLS / 465 SSL).
- **End-to-end encrypted blind relay (`/e2ee` & `/u/<slug>/e2ee`)**: For local AI clients (Claude Desktop, Cursor, CLI), run `local_proxy.py` (stdio MCP) with a `pme2e_...` key generated on the phone. All notifications, screen trees, and screenshots are encrypted with `HKDF-SHA256 + AES-256-GCM` before leaving the phone so the relay only forwards opaque ciphertext.
- **Self-host friendly**: Configurable limits in `.env`: `FREE_MAX_DEVICES` (phones, default `1`, up to `100`), `FREE_MAX_AI_GRANTS` (AI grants, default `1`, or 2 per phone when `FREE_MAX_DEVICES` is set), `DEVICE_SWITCH_COOLDOWN_SECONDS` (default `3600`, `0` turns it off), `DAILY_TOOL_CALLS` (default `6000` per 24h window, `0` = no limit), `IMAGE_MAX_WIDTH` (default `720` px, `0` = no cap) and `FILE_MAX_BYTES` (default 2 MB, `0` = no cap). Unlike the official Free tier (which has tighter call/data caps and no notification history), a self-hosted relay has no paid plans: you own your limits and local notification history works without a subscription, while official paid-plan features (background virtual screen and <1-month short-lived AI grants) are not included.
- **Web console**: Manage your account, tokens, passkeys, and connected phones at `https://<PUBLIC_HOST>/console`.
- **Hardware Passkey roots**: To bind hardware FIDO2 keys, configure `WEBAUTHN_TRUSTED_ROOTS_FILE` (for example pointing to `fido-roots.pem`) and, if registering from the Android app, set `ANDROID_CERT_SHA256` to your APK signing certificate SHA-256 fingerprint.
- **Official vs. open-source relay**: to keep the open-source relay simple to run, it can differ from the official relay in a few details (for example, the official relay runs on Cloudflare Workers, hashes passwords with PBKDF2-SHA256 instead of scrypt, and also has a daily data allowance). We keep the features and protections of the two as close as we can.
- **Same tools as the official relay**: Every tool result names the phone that ran it (`_device`), so an AI driving several phones knows which one it used. In-app updates point to GitHub Releases (`APP_DOWNLOAD_URL`).

## Quick Start (Docker Compose)

1. Copy `.env.example` to `.env` (`chmod 600 .env`) and set `PUBLIC_HOST`, `RELAY_SECRET`, and your email provider (`SMTP_*` or `CF_EMAIL_*`).
2. Put a TLS reverse proxy (Caddy or Nginx) in front of `127.0.0.1:8790` serving `https://<PUBLIC_HOST>`.
3. Prepare the data directory with restricted permissions (`10790` matches the container user) and start the relay:

```bash
sudo install -d -m 700 -o 10790 -g 10790 data
docker compose up -d --build
```

4. Point the PalmRelay Android app at `https://<PUBLIC_HOST>` (see below), register your account, and copy your personal MCP URL (`/u/<slug>/mcp`) into Claude / ChatGPT / Cursor.

The reverse proxy must overwrite `X-Real-IP` with the client address. With Docker, the proxy reaches the container through the bridge network, so keep `172.16.0.0/12` in `TRUSTED_PROXY_IPS` (see `.env.example`); otherwise every client shares one rate-limit bucket. Behind a Cloudflare Tunnel (`cloudflared`), set `REAL_IP_HEADER=CF-Connecting-IP` instead, since cloudflared does not set `X-Real-IP`.

### Point the app at your relay

1. **Not signed in yet:** on the sign-in screen tap **Use my own relay**, enter your address (for example `https://relay.example.com`), then sign in or register with an account on your relay. No official account is needed.
2. **Already signed in to the official relay:** open **Connection** from the menu and tap **Switch to my own relay**. On success the phone connects to your relay and is signed out of the official one. To go back, tap **Switch back to the official relay** in the same place.
3. Add your relay's MCP URL to your AI client.

## Without Docker (systemd)

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
install -m 600 .env.example .env
```

`/etc/systemd/system/palmrelay.service`:

```ini
[Service]
User=palmrelay
Group=palmrelay
WorkingDirectory=/opt/palmrelay/relay
EnvironmentFile=/opt/palmrelay/relay/.env
ExecStart=/opt/palmrelay/relay/.venv/bin/uvicorn multi_relay:app --host 127.0.0.1 --port 8790 --ws-max-size 16777216
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/opt/palmrelay/relay/data
UMask=0077
```

## Local E2EE Proxy (Zero-Knowledge Blind Relay)

For local MCP clients (Claude Desktop, Cursor, Claude Code, Codex), you can prevent the relay server from reading any phone content:

1. In the Android app, open **Connection**, tap **Create a token** to get `pmcp_...`, tap **Generate / rotate E2EE key** to get `pme2e_...`, and optionally turn on **Require E2EE only**.
2. Verify connectivity and run the stdio proxy locally:

```bash
PALMRELAY_URL="https://<PUBLIC_HOST>/u/<slug>/mcp" \
PALMRELAY_TOKEN="pmcp_..." \
PALMRELAY_E2EE_KEY="pme2e_..." \
.venv/bin/python local_proxy.py --check
```

## Feedback

Ideas and bug reports: open a [GitHub issue](https://github.com/longtai-me/palmrelay/issues) or email [support@palmrelay.org](mailto:support@palmrelay.org). Report security issues privately as described in [SECURITY.md](../SECURITY.md).

## Running Tests

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt websockets
.venv/bin/python test_e2ee.py
.venv/bin/python test_oauth.py
.venv/bin/python test_security_run2.py
.venv/bin/python test_multiuser.py
```
