# PalmRelay

讓你自己的 AI（Claude、ChatGPT、Gemini、Grok⋯⋯）透過 MCP 使用你自己的 Android 手機：讀通知、看畫面、點擊打字、開 App、傳訊息、截圖、管理檔案。支援多人帳號隔離，也支援任何人自行架設中繼，**完全不依賴 Cloudflare**。

*Multi-user & self-hostable Android app + MCP relay over the Model Context Protocol. Docs are in Traditional Chinese; code comments are in English.*

```
標準遠端 MCP（雲端 AI 網頁／App）：
AI 用戶端 ──HTTPS──▶ 中繼 relay（/u/<slug>/mcp，內建 OAuth 2.1）◀──WSS── 手機上的 PalmRelay App

端對端加密盲中繼（本機 AI：Claude Desktop / Cursor / CLI）：
本機 AI ◀──stdio MCP──▶ 本機 Proxy（local_proxy.py，加解密）──WSS /e2ee (AES-256-GCM 密文)──▶ 盲中繼 ◀──WSS── 手機
```

- **`app/`**：Android App（Kotlin，Android 12 以上，v1.1.0）。手機主動以 `wss://` 連出中繼，不需要固定 IP 也不用開埠。在「設定」分頁可選擇官方或自架中繼網址、註冊登入後自動配對專屬 MCP，並支援繁／簡／英／日／韓五語介面。
- **`relay/`**：多使用者中繼（Python，FastMCP + Uvicorn + SQLite）。內建 OAuth 2.1、跨租戶隔離（每位使用者獨立 `/u/<slug>/mcp`）、盲中繼端對端加密通道（`/u/<slug>/e2ee` + `local_proxy.py`）、硬體 Passkey Attestation、登入通知信與 MCP 雙層安全防禦。

## 完整功能一覽

### 畫面讀取與 UI 操作（無障礙服務）
- **結構化畫面讀取**：`read_screen`、`read_list`（捲動讀取長清單），自動遮蔽密碼欄位，優先以輕量文字樹提供元素索引。
- **視覺擷取**：`screenshot`（支援裁切 `crop`、格線 `grid` 與 15 秒去重）與 `record_screen` / `stop_recording`（鎖屏或切入受保護 App 時自動中止並刪檔）。
- **精準互動與手勢**：`click`、`click_text`、`click_node`、`tap`、`double_tap`、`long_press`、`type_text`（拒絕密碼欄）、`edit_key`、`swipe`、`drag`、`pinch`、`scroll_to`、`press`（返回／首頁／多工等）、`wait_for`、`batch_actions`。
- **App 與頁面導覽**：`open_app`、`list_apps`、`go_to`（直接導向特定聊天室／聯絡人／URI）、`open_url`、`open_and_wait`、`start_intent`。

### 通知、訊息與通訊
- **通知管理**：`list_notifications`（僅限白名單 App，自動過濾五語系 OTP）、`reply_notification`（需手機端確認）、`clear_notifications`、`get_events`（即時推送新通知事件）。
- **簡訊與通話**：`read_sms`（自動過濾 OTP）、`send_sms`（需手機端確認）、`call_phone`（需手機端確認，封鎖 USSD/MMI 指令碼）、`call_log`、`search_contacts`。

### 檔案、裝置資訊與日常工具
- **檔案傳輸**：`list_files`、`get_file`、`put_file`、`download_url`（含 SSRF 保護）、`install_apk`（下載後顯示驗證過的套件名、版本、簽章指紋與 SHA-256 並經手機確認）。
- **行事曆與提醒**：`list_events`、`add_event`、`set_alarm`、`set_timer`。
- **系統狀態與控制**：`phone_status`、`list_devices`、`get_location`、`read_clipboard` / `set_clipboard`、`read_sensors`、`network_info`、`app_traffic`、`wake_screen`、`brightness`、`set_volume`、`dnd`（勿擾模式）、`torch`（手電筒）、`media_key`、`speak`（語音朗讀）、`get_action_log`。

### 自動化腳本與排程
- **腳本管理**：`save_script`、`list_scripts`、`delete_script`、`run_script`（需手機端確認）。
- **定時排程**：`schedule_script`、`list_schedules`、`cancel_schedule`（精確鬧鐘排程執行）。

- **內建無線偵錯 Shell（選用）**：
  - **免電腦配對 ADB**：支援 Android 11+ TLS 無線偵錯配對，免除傳統未加密 `tcpip:5555`。
  - **進階系統能力**：`shell`（每條指令皆須手機端確認）、`shell_status`、`toggle`（Wi-Fi／藍牙等開關）、`network_connections`、`reboot`。
  - **背景虛擬螢幕（Plus／Pro 方案專屬）**：`virtual_screen_start` / `virtual_screen_stop` / `virtual_screen_status` / `virtual_screen_open_app` / `virtual_screen_read_screen` / `virtual_screen_screenshot` / `virtual_screen_tap` / `virtual_screen_swipe` / `virtual_screen_type_text` / `virtual_screen_press`，讓 AI 在獨立虛擬螢幕操作 App 不打擾主畫面（仍受鎖屏阻斷與受保護 App 限制）。

### 連線模式、隱私與安全控制
- **雙連線模式**：支援**標準遠端 MCP**（OAuth 2.1 + PKCE，適用 Claude.ai、ChatGPT 網頁版等）與**盲中繼 + 本機 E2EE Proxy**（`HKDF-SHA256 + AES-256-GCM`，適用 Claude Desktop、Cursor、CLI，中繼完全無法讀取內容）。
- **細粒度權限與即時保護**：4 大類共 **12 個細粒度權限群組**（各支援「一律允許／事先詢問／不允許」三段式控制）、一鍵暫停、**AI 呼叫 MCP 時狀態列動態脈動圖示＋通知進度條＋一鍵暫停按鈕**、通知白名單、受保護 App 清單（自動保護銀行／錢包／密碼管理器／驗證器／系統設定與權限視窗）、鎖屏全面阻斷、防懸浮窗遮蔽與 `FLAG_SECURE` 確認視窗。
- **帳號與多裝置管理**：Email 驗證碼 + 高強度密碼、選用軟體金鑰（TOTP）與實體硬體 Passkey（支援以實體觸碰取代按「允許」）、多裝置配額管理與切換、網頁控制台 `/console`（緊急停權、撤銷授權、裝置管理與刪除帳號）。
- **五語系介面**：繁體中文、簡體中文、英文、日文、韓文。

## 核心架構與安全設計

- **註冊與第三方綁定**：強制 `Email 驗證碼 + 12 字以上密碼（scrypt N=16384, r=8, p=1）` 註冊，登入後可依需求自由選擇綁定軟體金鑰（TOTP）與實體硬體 Passkey（一旦綁定，後續登入即強制驗證）；Google／GitHub／Meta OAuth 僅供已登入帳號綁定，禁止直接註冊或依同 Email 自動合併。
- **硬體 Passkey（僅限實體安全金鑰觸碰、免 PIN）**：嚴格要求 `cross-platform`、`attestation="direct"`、驗證 X.509 憑證鏈與 FIDO AAGUID，拒絕軟體／雲端同步金鑰（`BE=1`）。未綁定硬體金鑰前，「用 passkey 觸碰代替按允許」開關保持灰階停用；開啟後可用實體觸碰取代按「允許」，且刪除硬體金鑰、關閉觸碰策略、變更／重設密碼與永久刪除帳號皆強制要求硬體金鑰 Step-Up 二次驗證。
- **每次登入寄通知信與一步自動配對**：註冊完成或登入即寄發通知信，並自動配對至帳號專屬的 `/u/<slug>/mcp`；裝置名稱可在 App「設定」分頁隨時修改並同步。
- **方案與裝置配額**：
  - **免費方案（Free）**：官方中繼最多 **1 支手機**、**1 個 AI 授權**，且**官方 Android App 免費開放連線自架中繼**（無須付費）。
  - **Plus 方案**（NT$90／月或 NT$900／年，`palmrelay_plus`）：官方中繼最多 **4 支手機**、**8 個 AI 授權**，解鎖背景虛擬螢幕與 1 小時～27 天短效授權時限。
  - **Pro 方案**（NT$150／月或 NT$1,500／年，`palmrelay_pro`）：官方中繼最高 **10 支手機**、**20 個 AI 授權**、**免切換裝置冷卻時間**，並包含 Plus 全部功能。
  - **Lite 贊助方案**（NT$30／月或 NT$300／年，`palmrelay_lite`）：純自願贊助開源開發與 Google Play 維護（不限制任何功能）。
- **手機端與 MCP 端雙層防禦**：
  - 手機端保護密碼管理器、驗證器、金融 App、系統權限／安裝器／CredentialManager／USB 偵錯對話框與 PalmRelay 自身，防並發自按「允許」；敏感金鑰存於 `AndroidKeyStore` AES-256-GCM。
  - 中繼端強制驗證 `token.user_id === route.user_id`（跨租戶回 `403`）、每帳號速率限制、SSRF／USSD 參數防火牆，並於回傳給 LLM 前清洗 `<|im_start|>` 等控制標記與五語系 OTP 驗證碼。
- **端對端加密盲中繼 + 本機 Proxy（本機 AI 專用）**：
  - 使用 Claude Desktop、Cursor、Claude Code、Codex 等本機 AI 用戶端時，可在手機 App「AI」分頁產生 `pme2e_...` 主金鑰並開啟「僅允許端對端加密（盲中繼模式）」。
  - 所有通知、畫面文字與截圖在離開手機前即以 `HKDF-SHA256 + AES-256-GCM`（每封包隨機 96-bit Nonce、AAD 綁定與時間窗防重放）加密，中繼僅盲轉發密文，**完全無法讀取任何內容**；解密、參數防火牆、OTP 清洗與提示詞控制標記過濾皆改在使用者電腦的 `relay/local_proxy.py` 本機完成。

## 本機 AI 端對端加密（盲中繼 + 本機 Proxy）

1. 在手機 App「**AI**」分頁建立一組存取權杖（`pmcp_...`），並在同頁的「**端對端加密（盲中繼／本機 AI）**」卡片點「**產生／更換 E2EE 金鑰**」取得 `pme2e_...`（可選開「僅允許端對端加密」封鎖所有明文請求與明文事件）。
2. 在電腦安裝依賴並驗證連線：

```bash
cd palmrelay/relay
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
PALMRELAY_URL="https://palmrelay.org/u/<slug>/mcp" \
PALMRELAY_TOKEN="pmcp_..." \
PALMRELAY_E2EE_KEY="pme2e_..." \
.venv/bin/python local_proxy.py --check
```

3. 在 Claude Desktop / Cursor / Claude Code 的 MCP 設定加入 stdio 伺服器：

```json
{
  "mcpServers": {
    "palmrelay-e2ee": {
      "command": "/path/to/palmrelay/relay/.venv/bin/python",
      "args": ["/path/to/palmrelay/relay/local_proxy.py"],
      "env": {
        "PALMRELAY_URL": "https://palmrelay.org/u/<slug>/mcp",
        "PALMRELAY_TOKEN": "pmcp_...",
        "PALMRELAY_E2EE_KEY": "pme2e_..."
      }
    }
  }
}
```

## 自行架設中繼（不需要 Cloudflare）

需要：一台有網域與 TCP 80/443 的 Linux VPS（例如最小規格 GCP `e2-micro`）。

### 方法 A：Docker Compose（推薦）

```bash
git clone <這個 repo> && cd palmrelay/relay
install -m 600 .env.example .env      # 填入 PUBLIC_HOST、RELAY_SECRET（32+ 字）與 SMTP 設定
install -d -m 700 -o 10790 -g 10790 data
docker compose up -d --build
```

前面放 Caddy 自動處理 Let's Encrypt HTTPS（`Caddyfile` 只要幾行）：

```
phone.example.com {
    header -Server
    reverse_proxy 127.0.0.1:8790 {
        header_up X-Real-IP {remote_host}
    }
}
```

### 方法 B：Python 虛擬環境 + systemd

```bash
cd palmrelay/relay
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
install -m 600 .env.example .env
set -a; . ./.env; set +a
.venv/bin/uvicorn multi_relay:app --host 127.0.0.1 --port 8790 --ws-max-size 16777216
```

建議於 `/etc/systemd/system/palmrelay.service` 套用最小權限強化：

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

詳細環境變數說明（SMTP、硬體金鑰 Root CA `fido-roots.pem`、`ANDROID_CERT_SHA256`、Google Play 訂閱驗證與選用綁定型 OAuth）見 [relay/.env.example](relay/.env.example)。

## 建置與安裝 App

- **GitHub Actions**：設定 Secrets（`KEYSTORE_BASE64`、`KEYSTORE_PASSWORD`、`KEY_ALIAS`、`KEY_PASSWORD`）後每次 push 自動建置簽章 APK、執行全部測試與 `gitleaks` 掃描。
- **本機建置**：`gradle :app:assembleRelease`（APK）或 `gradle :app:bundleRelease`（Google Play AAB）；可透過環境變數 `UPLOAD_KEYSTORE_PATH` 指定倉庫外正式簽章金鑰。
- **配對流程**：
  1. 側載 APK 請先於系統「設定 → 應用程式 → PalmRelay → 右上角選單 → 允許受限制的設定」，再開啟無障礙與通知權限。
  2. 打開 App「設定」分頁，填入中繼網址（官方或你自架的 `https://...`），點「註冊帳號」（Email 驗證碼 + 高強度密碼）或「登入並自動配對」即可立即連線；登入後可自由選用綁定 TOTP 與硬體 Passkey。
  3. 瀏覽器打開中繼網址 `https://你的中繼網域/` 可檢視官網，`/docs` 為說明文件，`/console` 為網頁帳號管理介面（緊急停權、查看專屬 MCP 網址、管理已配對裝置與刪除帳號）。

## 測試

```bash
pip install -r relay/requirements.txt httpx websockets
python relay/test_e2ee.py
python relay/test_oauth.py && python -O relay/test_oauth.py
python relay/test_security_run2.py
python relay/test_multiuser.py
```

## 安全與授權

這個工具能讀你的訊息並操作手機，請先閱讀 [SECURITY.md](SECURITY.md)。授權條款見 [LICENSE](LICENSE)（Apache License 2.0）與 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

> PalmRelay 為獨立開發的 App，與所列 AI 服務及其公司無隸屬、合作或背書關係。各產品名稱與商標均屬其各自所有者。
