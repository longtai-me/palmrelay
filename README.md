# PalmRelay

讓你自己的 AI（Claude、ChatGPT、Gemini、Cursor⋯⋯）透過 MCP 使用你的 Android 手機：讀通知、看畫面、點擊打字、開 App、回訊息、管理檔案。所有權限預設關閉；傳訊息、打電話、執行指令與安裝 App 這類動作，除非你自己設成「一律允許」，否則每次都要你在手機上確認。

*Multi-user, self-hostable MCP relay for the PalmRelay Android app. Docs are in Traditional Chinese; see [relay/README.md](relay/README.md) for an English quick start.*

```
雲端 AI（Claude.ai、ChatGPT）：
AI ──HTTPS + OAuth 2.1──▶ 中繼（/u/<slug>/mcp）◀──WSS── 手機上的 PalmRelay App

本機 AI（Claude Desktop、Cursor、Claude Code）＋端對端加密：
AI ◀─stdio─▶ local_proxy.py ──WSS（AES-256-GCM 密文）──▶ 中繼（只轉發密文）◀──WSS── 手機
```

這個倉庫包含：

- **`relay/`**：開源的多使用者中繼（Python）。每個帳號有獨立的 MCP 網址，內建 OAuth 2.1、端對端加密通道與本機 Proxy（`local_proxy.py`）。
- **`legal/`**：隱私權政策、服務條款等文件。
- **Android App**：以 [Releases](https://github.com/longtai-me/palmrelay/releases/latest) 的 APK 發布（Android 12 以上）。

功能介紹與方案請見官網 <https://palmrelay.org>，操作說明見 <https://palmrelay.org/docs>。

## 快速開始（官方中繼）

1. 安裝 App。側載 APK 時，請先到「設定 → 應用程式 → PalmRelay → 右上角選單 → 允許受限制的設定」，才能開啟無障礙與通知權限。
2. 打開 App，用 Email 驗證碼與密碼註冊、登入，手機會自動配對。
3. 到「AI 可以做什麼」決定 AI 能做哪些事：新安裝全部預設「不允許」，可以逐項開啟或按「套用建議設定」。
4. 把 App 裡的專屬 MCP 網址（`https://palmrelay.org/u/<slug>/mcp`）貼到 AI 的連接器設定，在手機上按「允許」完成授權。

## 本機 AI 端對端加密

用 Claude Desktop、Cursor、Claude Code 等本機 AI 時，可以讓中繼完全看不到內容：

1. 在 App「AI」分頁建立存取權杖（`pmcp_...`），再按「產生／更換 E2EE 金鑰」取得 `pme2e_...`。想封鎖所有未加密請求，可開啟「僅允許端對端加密」。
2. 在電腦上驗證連線：

```bash
cd palmrelay/relay
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
PALMRELAY_URL="https://palmrelay.org/u/<slug>/mcp" \
PALMRELAY_TOKEN="pmcp_..." \
PALMRELAY_E2EE_KEY="pme2e_..." \
.venv/bin/python local_proxy.py --check
```

3. 在 AI 的 MCP 設定加入 stdio 伺服器（金鑰建議存成 `chmod 600` 的檔案，用 `PALMRELAY_E2EE_KEY_FILE` 指定）：

```json
{
  "mcpServers": {
    "palmrelay-e2ee": {
      "command": "/path/to/palmrelay/relay/.venv/bin/python",
      "args": ["/path/to/palmrelay/relay/local_proxy.py"],
      "env": {
        "PALMRELAY_URL": "https://palmrelay.org/u/<slug>/mcp",
        "PALMRELAY_TOKEN": "pmcp_...",
        "PALMRELAY_E2EE_KEY_FILE": "/path/to/e2ee.key"
      }
    }
  }
}
```

## 自行架設中繼

需要一台有網域、開放 TCP 80/443 的 Linux 主機。App 連自架中繼完全免費。

```bash
git clone https://github.com/longtai-me/palmrelay.git && cd palmrelay/relay
install -m 600 .env.example .env      # 填入 PUBLIC_HOST、RELAY_SECRET（32 字以上）與寄信設定
install -d -m 700 -o 10790 -g 10790 data
docker compose up -d --build
```

前面放 Caddy 處理 HTTPS：

```
relay.example.com {
    header -Server
    reverse_proxy 127.0.0.1:8790 {
        header_up X-Real-IP {remote_host}
    }
}
```

讓 App 連到自架中繼：

1. 用官方帳號登入 App，打開選單的「連線管理」。
2. 在「中繼伺服器」按「改用自架中繼」，填入你的網址（例如 `https://relay.example.com`），再用自架中繼上的帳號登入或註冊。成功後手機會改連自架中繼並登出官方中繼。
3. 把自架中繼給的 MCP 網址貼到 AI。要改回來時，在同一處按「改回官方中繼」。

所有環境變數說明見 [relay/.env.example](relay/.env.example)；不用 Docker 的 systemd 部署方式見 [relay/README.md](relay/README.md)。

## 測試

```bash
cd relay && .venv/bin/pip install -r requirements.txt websockets
for t in test_e2ee test_oauth test_security_run2 test_multiuser; do .venv/bin/python $t.py; done
```

## 意見回饋

目前所有人都能免費使用（付費方案即將推出）。功能建議與問題回報請開 [GitHub Issue](https://github.com/longtai-me/palmrelay/issues)，或寄信到 [support@palmrelay.org](mailto:support@palmrelay.org)。安全性問題請依 [SECURITY.md](SECURITY.md) 私下回報，不要公開開 Issue。

## 安全與授權

這個工具能讀你的訊息並操作手機，使用前請先閱讀 [SECURITY.md](SECURITY.md)。發現安全問題請用 GitHub 的「Security → Report a vulnerability」私下回報。

授權條款：本倉庫的原始碼（開源自架中繼 `relay/` 與文件）採 [Apache License 2.0](LICENSE)；於 GitHub Releases 發布的 Android App（APK）為專有軟體，不在此授權範圍內。第三方元件見 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。PalmRelay 為獨立開發的專案，與所列 AI 服務及其公司無隸屬、合作或背書關係。
