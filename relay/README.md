# PalmRelay Multi-User Relay (Self-Hostable, Apache-2.0)

Standalone multi-user MCP relay for the PalmRelay Android app.
No Cloudflare Tunnel required — phones connect outbound over `wss://`, and AI clients connect over Streamable HTTP MCP (`/u/<slug>/mcp`) with built-in OAuth 2.1 + PKCE.

## Features

- **Strict tenant isolation**: Every account gets its own `/u/<slug>/mcp` endpoint; cross-tenant calls return `403 Forbidden`.
- **Flexible security keys**: Email + strong password (`scrypt`) + 6-digit email verification code at registration; optional software TOTP (AES-256-GCM at rest) and hardware-only FIDO2 Passkeys (packed attestation, touch-only, no PIN). Once bound, all bound keys are enforced on subsequent logins.
- **MCP-side defenses**: Blocks SSRF (`169.254.169.254`, private IPs, and hostnames such as `127.0.0.1.nip.io` that resolve to them), USSD dialer codes, masks one-time codes in phone results (the phone masks them first), and neutralizes prompt-injection control tokens.
- **Transactional email**: Supports Cloudflare Worker `send_email` bridge (`cf-email-bridge/`), Cloudflare Email Service REST API, or standard SMTP (587 STARTTLS / 465 SSL).
- **End-to-end encrypted blind relay (`/e2ee` & `/u/<slug>/e2ee`)**: For local AI clients (Claude Desktop, Cursor, CLI), run `local_proxy.py` (stdio MCP) with a `pme2e_...` key generated on the phone. All notifications, screen trees, and screenshots are encrypted with `HKDF-SHA256 + AES-256-GCM` before leaving the phone so the relay only forwards opaque ciphertext.
- **Self-host friendly**: All limits (`FREE_MAX_DEVICES`, `FREE_MAX_AI_GRANTS`, `DEVICE_SWITCH_COOLDOWN_SECONDS`, `DAILY_TOOL_CALLS`, `IMAGE_MAX_WIDTH`, `FILE_MAX_BYTES`) are configurable in `.env` (set `0` to disable a cap; see `.env.example` for current defaults). Unlike the official relay's tiered plans, a self-hosted relay has no paid plans: you own your limits and local notification history works without a subscription, and every tool is available to every account. Extra MCP links (more than one `/u/<slug>/mcp` address per account) are not provided.
- **Web console**: Manage your account, tokens, passkeys, and connected phones at `https://<PUBLIC_HOST>/console`.
- **Hardware Passkey roots**: The self-hosted relay ships with the same curated `fido-roots.pem` bundle (88 FIDO Alliance MDS3 hardware security key CAs, including YubiKey 4/5/5.7.4+, Google Titan, Feitian, Nitrokey, SoloKeys, Token2, Thetis, TrustKey, Swissbit, etc.) loaded by default; set `WEBAUTHN_TRUSTED_ROOTS_FILE` to override or extend it, and set `ANDROID_CERT_SHA256` to your APK signing certificate SHA-256 fingerprint if registering from the Android app.
- **Official vs. open-source relay**: to keep the open-source relay simple to run, it can differ from the official relay in a few details (for example, the official relay runs on Cloudflare Workers, hashes passwords with Argon2id instead of scrypt, and also has a daily data allowance). We keep the features and protections of the two as close as we can.
- **Tools**: the self-hosted relay lists 79 tools on the personal URL and 64 on the shared `/mcp` (which leaves out 15: shell, installing apps, scripts and similar). Compared with the official relay it does not have `open_with_content` or `close_app`; its `click` takes an element index only (use `click_text` or `click_node` to tap by text or id); and the 10 `virtual_screen_*` tools, `batch_actions` and `run_script` need app 1.2.19 or later. It uses, and only accepts, the original tool names: the official relay lists 15 tools under verb-first names such as `take_screenshot`, which the self-hosted relay does not accept. Every tool result names the phone that ran it (`_device`), so an AI driving several phones knows which one it used. The official Android APK verifies in-app updates only against `palmrelay.org` (or GitHub Releases as fallback) and ignores self-hosted `/api/app/version` endpoints.

## Quick Start (Docker Compose)

1. Copy `.env.example` to `.env` (`chmod 600 .env`) and set `PUBLIC_HOST`, `RELAY_SECRET`, and your email provider (`SMTP_*` or `CF_EMAIL_*`).
2. Put a TLS reverse proxy (Caddy or Nginx) in front of `127.0.0.1:8790` serving `https://<PUBLIC_HOST>`.
3. Prepare the data directory with restricted permissions (`10790` matches the container user) and start the relay:

```bash
sudo install -d -m 700 -o 10790 -g 10790 data
docker compose up -d --build
```

4. Point the PalmRelay Android app at `https://<PUBLIC_HOST>` (see below), register your account, and copy your personal MCP URL (`/u/<slug>/mcp`) into Claude / ChatGPT / Cursor.

The reverse proxy must overwrite `X-Real-IP` with the client address. With Docker, the proxy reaches the container through the bridge network, so keep `172.16.0.0/12` in `TRUSTED_PROXY_IPS` (see `.env.example`); otherwise every client shares one rate-limit bucket. Behind a Cloudflare Tunnel (`cloudflared`), explicitly set `REAL_IP_HEADER=CF-Connecting-IP` (cloudflared does not set `X-Real-IP`, and the relay never auto-trusts `CF-Ray` / `CF-Connecting-IP` unless configured).

The built-in OAuth server only redirects to known AI clients (Claude, ChatGPT, Gemini, Grok, Cursor, VS Code, Glama) and to loopback addresses. To authorize another https client, list its exact hostname in `OAUTH_EXTRA_REDIRECT_HOSTS` (comma-separated).

Without an email provider the relay still starts, but its messages go nowhere: nobody receives a registration or password-reset code, so nobody can register.

### Back up and upgrade

Everything the relay stores is in the one SQLite file at `RELAY_DB_PATH` (with Docker: `data/palmrelay_multi.sqlite3`). Keep the `.env` next to your backup: two-factor secrets in the file can only be read with the same `RELAY_SECRET`.

```bash
sudo sh -c 'umask 077 && sqlite3 data/palmrelay_multi.sqlite3 ".backup palmrelay-backup.tmp" && mv -f palmrelay-backup.tmp palmrelay-backup.sqlite3'   # safe while the relay runs; only root can read the copy, and a failed run keeps the old one
git pull && docker compose up -d --build                                          # upgrade
```

The relay brings the database up to date when it starts. Back up first: an older version may not start with a newer database.

### Point the app at your relay

1. **Not signed in yet:** on the sign-in screen tap **Use my own relay**, enter your address (for example `https://relay.example.com`), then sign in or register with an account on your relay. No official account is needed.
2. **Already signed in to the official relay:** open **Connection** from the menu and tap **Switch to my own relay**. On success the phone connects to your relay and is signed out of the official one. To go back, tap **Switch back to the official relay** in the same place.
3. Add your relay's MCP URL to your AI client.

## Without Docker (systemd)

```bash
sudo useradd --system --home-dir /opt/palmrelay --shell /usr/sbin/nologin palmrelay
sudo git clone https://github.com/longtai-me/palmrelay.git /opt/palmrelay
sudo install -d -m 700 -o palmrelay -g palmrelay /opt/palmrelay/relay/data
cd /opt/palmrelay/relay
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
install -m 600 .env.example .env
# Edit .env: set PUBLIC_HOST, RELAY_SECRET, email settings,
# RELAY_DB_PATH=/opt/palmrelay/relay/data/palmrelay_multi.sqlite3,
# and (if binding hardware Passkeys) WEBAUTHN_TRUSTED_ROOTS_FILE=/opt/palmrelay/relay/fido-roots.pem
sudo chown -R palmrelay:palmrelay /opt/palmrelay/relay/.env /opt/palmrelay/relay/data
```

`/etc/systemd/system/palmrelay.service`:

```ini
[Unit]
Description=PalmRelay Self-Hosted MCP Relay
After=network-online.target
Wants=network-online.target

[Service]
User=palmrelay
Group=palmrelay
WorkingDirectory=/opt/palmrelay/relay
EnvironmentFile=/opt/palmrelay/relay/.env
ExecStart=/opt/palmrelay/relay/.venv/bin/uvicorn multi_relay:app --host 127.0.0.1 --port 8790 --ws-max-size 29360128
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/opt/palmrelay/relay/data
UMask=0077

[Install]
WantedBy=multi-user.target
```

Then enable and start the service with `sudo systemctl daemon-reload && sudo systemctl enable --now palmrelay`.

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
.venv/bin/pip install -r requirements.txt websockets pytest
.venv/bin/python test_e2ee.py
.venv/bin/python test_security_run2.py
.venv/bin/python test_multiuser.py
.venv/bin/python -m pytest -q test_audit_fixes.py
```
