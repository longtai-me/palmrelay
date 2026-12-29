<p align="center">
  <img src="relay/site/assets/favicon.svg" width="88" alt="PalmRelay">
</p>

<h1 align="center">PalmRelay</h1>

<p align="center">
  <b>Let Claude, ChatGPT and other AI assistants use your own Android phone, safely.</b><br>
  A remote MCP server for people who want cloud AI to read notifications, reply to messages, see the screen and operate apps on their everyday Android 12+ phone — with no computer, no USB cable, no debugging mode, and with the phone always deciding what the AI may do.<br>
  <sub>讓你的 AI 安全地使用你的 Android 手機：Claude、ChatGPT、Gemini、Cursor⋯⋯ 透過 MCP 讀通知、看畫面、點擊打字、開 App、回訊息，權限由手機決定。</sub>
</p>

<p align="center">
  <a href="https://github.com/longtai-me/palmrelay/releases/latest"><img src="https://img.shields.io/github/v/release/longtai-me/palmrelay?label=App&color=0f766e" alt="最新版本"></a>
  <img src="https://img.shields.io/badge/Android-12%2B-3ddc84?logo=android&logoColor=white" alt="Android 12+">
  <a href="LICENSE"><img src="https://img.shields.io/badge/relay-Apache%202.0-blue" alt="Apache 2.0"></a>
  <a href="https://palmrelay.org"><img src="https://img.shields.io/badge/web-palmrelay.org-0f766e" alt="官網"></a>
  <a href="https://mcpservers.org/servers/longtai-me/palmrelay"><img src="https://mcpservers.org/badge.svg" alt="Listed on mcpservers.org"></a>
</p>

<p align="center">
  <a href="https://github.com/longtai-me/palmrelay/releases/latest">下載 App</a> ·
  <a href="https://palmrelay.org/docs">使用說明</a> ·
  <a href="#self-host">自己架中繼</a> ·
  <a href="SECURITY.md">安全說明</a> ·
  <a href="https://palmrelay.org/trust">信任與隱私</a> ·
  <a href="#in-english">English</a>
</p>

---

<a id="in-english"></a>
## In English

**What it is** — an Android app plus a remote MCP relay. Your phone connects *out* to the relay over `wss://`, and any MCP client (Claude.ai, Claude Desktop, ChatGPT, Cursor, VS Code…) connects to your own personal URL with OAuth.

**Who it is for** — people who want an AI to work on the phone they actually carry: triage notifications, reply to messages, look at the screen, tap and type in apps, find a file and send it to a computer.

**What it solves** — ADB-based phone-control MCP servers need a computer, a USB cable and debugging mode, and cloud AI cannot reach them at all. PalmRelay needs none of that. Every permission group starts at **“Don’t allow”** and is controlled on the phone, not by the AI.

### Get started in three steps

1. Download the APK from [Releases](https://github.com/longtai-me/palmrelay/releases/latest) (Android 12+). On Android 13+, first allow **“restricted settings”** for PalmRelay in **Settings → Apps → PalmRelay → ⋮ menu**, so you can turn on the accessibility and notification access it uses.
2. Open the app, sign up with your email, and the phone pairs itself.
3. Copy the app’s **personal MCP URL** into your AI’s connector settings, tap **“Allow”** on the phone, then choose what the AI may do in **“What AI can do.”**

Everything is off at install. Turn groups on one at a time, or tap **“Use recommended settings.”**

More: [Claude setup guide](https://palmrelay.org/en/claude) · [Docs](https://palmrelay.org/en/docs) · [Compare with mobile-mcp, scrcpy, Tasker](https://palmrelay.org/en/compare) · [Trust & privacy](https://palmrelay.org/en/trust) · [Self-host the relay](relay/README.md)

---

## 它能做什麼？

把手機交給 AI 當幫手，例如：

- 📬 **整理通知** —「幫我看看今天有哪些重要通知」
- 💬 **回訊息** —「回覆媽媽說我晚點到」
- 📱 **操作 App** — 開 App、看畫面、點按鈕、打字
- 📁 **管理檔案** — 找照片、把檔案傳到電腦

AI 在雲端（Claude.ai、ChatGPT）或在你的電腦上（Claude Desktop、Cursor、Claude Code）都能用。

## 三步開始用

| | |
|:-:|---|
| **1** | 從 [Releases](https://github.com/longtai-me/palmrelay/releases/latest) 下載 APK 安裝（Android 12 以上）。<br>安裝後到「設定 → 應用程式 → PalmRelay → 右上角選單 → 允許受限制的設定」，才能開啟無障礙與通知權限。 |
| **2** | 打開 App，用 Email 註冊並登入，手機會自動配對。 |
| **3** | 複製 App 裡的**專屬 MCP 網址**，貼到 AI 的「連接器」設定，再到手機上按「允許」，就完成了。 |

接著到「**AI 可以做什麼**」決定 AI 能做哪些事。剛安裝時全部是「不允許」，可以逐項打開，或按「**套用建議設定**」。

## 安全嗎？

這個工具能讀你的訊息、操作你的手機，所以安全是第一優先：

| 保護 | 說明 |
|---|---|
| 🔒 **預設全關** | 每一類動作都要你自己打開，AI 才能使用；新安裝時全部是「不允許」。 |
| ✋ **重要動作要你確認** | 傳訊息、打電話在「事先詢問」時要在手機上按確認（傳簡訊與打電話可在確認時選擇對同一個號碼 1 小時內或一律不再詢問；設成「一律允許」時略過）；**執行 shell 指令與安裝 App 則無論任何設定每一筆都必須在手機上確認**。 |
| 🏦 **保護敏感 App** | 套件名稱含 bank、wallet、pay 等字樣的 App，以及常見驗證器與密碼管理器，會自動列入「受保護 App」；名稱不含這些字樣的（例如部分支付、通訊或加密貨幣 App）請自己加入。AI 不能讀取或操作受保護的 App。 |
| 🔒 **鎖定時停止** | 手機鎖定時不能讀取或操作畫面，也不執行 shell；讀取通知、簡訊、檔案、定位等預設也會停止，可在「其他選項」改為允許。 |
| 🙈 **遮蔽驗證碼** | 預設把通知、簡訊、剪貼簿、畫面文字與截圖裡的一次性驗證碼遮蔽後才交給 AI（依文字特徵判斷，無法保證涵蓋所有格式）；可在「其他選項」改為顯示。 |
| 🗂️ **通知紀錄** | 開啟後，白名單 App 的通知會存在手機上，清掉後 AI 仍能用 `list_notification_history`（自架中繼為 `notification_history`）讀到。1.2.19 起新安裝預設關閉，在 App 開啟後才會保存（自較早版本升級者沿用原設定），保留天數由你自己選擇，可隨時關閉並刪除。分包讀取，每包算一次工具呼叫。 |
| 🔐 **端對端加密（選用）** | 用電腦上的 AI 時，中繼只看得到密文。 |
| 🧹 **隨時撤銷** | 在 App 或網頁一鍵撤銷 AI 授權，也能永久刪除帳號。 |

**關於 App 本身**：Android App 的密碼學不依賴任何第三方套件——ADB 配對（SPAKE25519）、連線憑證（X.509／RSA）、端對端加密（HKDF-SHA256 + AES-256-GCM）全部以 Android 內建加密或自研 clean-room Kotlin 實作完成。正式版 APK 以 R8 全模式壓縮、混淆並重新打包，降低被反編譯與分析的難度。

完整的威脅模型和限制請看 [SECURITY.md](SECURITY.md)。

## 運作方式

```
雲端 AI（Claude.ai、ChatGPT）
  AI ──HTTPS + OAuth──▶ 中繼 ◀──WSS── 手機上的 PalmRelay App

電腦上的 AI ＋ 端對端加密（Claude Desktop、Cursor、Claude Code）
  AI ◀─stdio─▶ local_proxy.py ──密文──▶ 中繼（只轉發密文）◀──WSS── 手機
```

可以用**官方中繼**（palmrelay.org，不用架設），也可以**自己架中繼**（免費、開源）。

---

## 進階

<details>
<summary><b>🔐 電腦上的 AI 使用端對端加密</b></summary>

<br>

用 Claude Desktop、Cursor、Claude Code 時，可以讓中繼完全看不到內容。

1. 登入後，在 App 的「**連線管理**」（Connection）中，點選「產生新權杖」取得存取權杖（`pmcp_...`），再點選「產生／更換 E2EE 金鑰」取得 `pme2e_...`。想擋掉所有沒加密的請求，可以開啟「僅允許端對端加密」。
2. 在電腦上測試連線：

   ```bash
   cd palmrelay/relay
   python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
   PALMRELAY_URL="https://palmrelay.org/u/<slug>/mcp" \
   PALMRELAY_TOKEN="pmcp_..." \
   PALMRELAY_E2EE_KEY="pme2e_..." \
   .venv/bin/python local_proxy.py --check
   ```

3. 在 AI 的 MCP 設定加入下面這段（金鑰建議存成 `chmod 600` 的檔案）：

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

</details>

<a id="self-host"></a>
<details>
<summary><b>🖥️ 自己架中繼</b></summary>

<br>

需要一台有網域、開放 TCP 80/443 的 Linux 主機。App 連自架中繼完全免費，也不需要官方帳號，且**不受官方方案的額度限制**。

自架中繼的預設值（裝置數、AI 數、冷卻時間、每日呼叫上限、圖片寬度與非圖片單檔上限）皆可在 `relay/.env` 自由調整或設為 `0` 取消上限；開源中繼同樣提供背景虛擬螢幕（需 1.2.19 以上的 App）與 1 個月以下的短效授權，但不提供額外 MCP 連結。為了讓開源版簡單好架設，官方中繼與開源版在實作上可能有少數差異（例如官方中繼的密碼雜湊使用 Argon2id，開源版使用 scrypt），但我們會盡量讓兩者的功能與防護保持一致。

**1. 啟動中繼**

```bash
git clone https://github.com/longtai-me/palmrelay.git && cd palmrelay/relay
install -m 600 .env.example .env      # 填入 PUBLIC_HOST、RELAY_SECRET（32 字以上）與寄信設定
sudo install -d -m 700 -o 10790 -g 10790 data
docker compose up -d --build
```

**2. 用 Caddy 加上 HTTPS**

```
relay.example.com {
    header -Server
    reverse_proxy 127.0.0.1:8790 {
        header_up X-Real-IP {remote_host}
    }
}
```

**3. 讓 App 連過去**

- **還沒登入**：在登入頁按「**使用自架中繼**」，填入網址（例如 `https://relay.example.com`），再註冊或登入那台中繼上的帳號。
- **已經登入官方中繼**：到選單的「**連線管理**」按「**改用自架中繼**」。想改回來時，在同一處按「**改回官方中繼**」。

最後把自架中繼給你的 MCP 網址貼到 AI 就好。手機數量、AI 數量、換手機冷卻時間都能在 `.env` 自己設定，說明見 [relay/.env.example](relay/.env.example)；不用 Docker 的部署方式見 [relay/README.md](relay/README.md)。

</details>

<details>
<summary><b>🧪 執行測試</b></summary>

<br>

```bash
cd relay && .venv/bin/pip install -r requirements.txt websockets pytest
for t in test_e2ee test_security_run2 test_multiuser; do .venv/bin/python $t.py; done
.venv/bin/python -m pytest -q test_audit_fixes.py
```

</details>

---

## 意見回饋

提供免費方案與進階付費訂閱方案（最新方案與開放狀態見 [palmrelay.org/#pricing](https://palmrelay.org/#pricing)）。很歡迎你的意見：

- 💡 功能建議、問題回報：開 [GitHub Issue](https://github.com/longtai-me/palmrelay/issues)
- ✉️ 寄信：[support@palmrelay.org](mailto:support@palmrelay.org)
- 🛡️ 安全性問題：請用 GitHub 的「Security → Report a vulnerability」私下回報，**不要公開開 Issue**（見 [SECURITY.md](SECURITY.md)）

## 授權

- 本倉庫的原始碼（開源中繼 `relay/` 與文件）採 [Apache License 2.0](LICENSE)。
- Releases 發布的 Android App（APK）是專有軟體，不在這個授權範圍內。
- 第三方元件見 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)；隱私權政策和服務條款見 [legal/](legal/)。

PalmRelay 是獨立開發的專案，和上面提到的 AI 服務及其公司沒有隸屬、合作或背書關係。
