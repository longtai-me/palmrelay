<p align="center">
  <img src="relay/site/assets/favicon.svg" width="88" alt="PalmRelay">
</p>

<h1 align="center">PalmRelay</h1>

<p align="center">
  <b>PalmRelay is a safe way to let Claude, ChatGPT, Gemini, Cursor and other AI assistants use the Android phone you own.</b><br>
  It is a remote MCP server, made for anyone who wants a cloud AI to work on the Android 12+ phone they use every day: reading notifications, replying to messages, seeing the screen and operating apps. It needs no computer and no USB cable, its basic features need no debugging mode, and the phone always decides what the AI may do.
</p>

<p align="center">
  <b>PalmRelay 讓 Claude、ChatGPT、Gemini、Cursor 等 AI 安全地使用你自己的 Android 手機。</b><br>
  它是遠端 MCP 伺服器，讓 AI 在你平常用的 Android 手機上（需 Android 12 以上）讀通知、回訊息、看畫面、點擊打字、開 App；不需要電腦或 USB 線，基本功能不需要偵錯模式，AI 能做什麼一律由手機決定。
</p>

<p align="center">
  <a href="https://github.com/longtai-me/palmrelay/releases/latest"><img src="https://img.shields.io/github/v/release/longtai-me/palmrelay?label=App&color=0f766e" alt="Latest release"></a>
  <img src="https://img.shields.io/badge/Android-12%2B-3ddc84?logo=android&logoColor=white" alt="Android 12+">
  <a href="LICENSE"><img src="https://img.shields.io/badge/relay-Apache%202.0-blue" alt="Apache 2.0"></a>
  <a href="https://palmrelay.org"><img src="https://img.shields.io/badge/web-palmrelay.org-0f766e" alt="Website"></a>
  <a href="https://mcpservers.org/servers/longtai-me/palmrelay"><img src="https://mcpservers.org/badge.svg" alt="Listed on mcpservers.org"></a>
</p>

<p align="center">
  <a href="https://github.com/longtai-me/palmrelay/releases/latest">下載 App</a> ·
  <a href="https://palmrelay.org/docs">使用說明</a> ·
  <a href="#self-host">自己架中繼</a> ·
  <a href="SECURITY.md">安全說明</a> ·
  <a href="https://palmrelay.org/trust">信任與隱私</a> ·
  <a href="#in-english">English</a> ·
  <a href="#zh">中文</a>
</p>

<p align="center">
  <img src="relay/site/assets/readme/demo.gif" width="300" alt="Demo: an MCP client sends PalmRelay a request to open the Clock app and set an alarm; a confirmation notification pops up on the phone, and the owner taps Allow">
</p>

<p align="center">
  <sub>This was recorded on an Android emulator. In the recording, an MCP client uses the PalmRelay tools <code>open_app</code>, <code>set_alarm</code> and <code>read_screen</code>. The phone asks its owner to confirm, and the owner taps Allow. The pause before the confirmation appears has been sped up; everything else plays at normal speed.</sub>
</p>

<p align="center">
  <img src="relay/site/assets/readme/shot-home.png" width="240" alt="The PalmRelay home screen, showing the phone as connected">
  <img src="relay/site/assets/readme/shot-permissions.png" width="240" alt="The “What AI can do” screen, listing the permission groups">
  <img src="relay/site/assets/readme/shot-confirm.png" width="240" alt="A confirmation notification that appears on the phone before an action runs, with Allow and Deny buttons">
</p>

> **What is open source:** The relay in [`relay/`](relay/), which you can host yourself, is open source under [Apache-2.0](LICENSE). The Android app is proprietary. It comes as a compiled APK on [Releases](https://github.com/longtai-me/palmrelay/releases/latest) and is not on Google Play.
>
> **開源的範圍**：開源的部分是可以自己架設的中繼 [`relay/`](relay/)，授權條款是 [Apache-2.0](LICENSE)。Android App 則是專有軟體，提供的是編譯好的 APK，放在 [Releases](https://github.com/longtai-me/palmrelay/releases/latest)，沒有在 Google Play 上架。

---

<a id="in-english"></a>
## In English

PalmRelay is an Android app together with a remote MCP relay. The phone itself opens an outbound `wss://` connection to the relay. Any remote MCP client, such as Claude.ai, Claude Desktop, ChatGPT, Cursor or VS Code, connects to your personal MCP URL and signs in with OAuth.

- **No extra hardware or network setup.** You don’t need a computer, a USB cable, Tailscale or another VPN, or any port forwarding. Because the connection starts from the phone, it also works over mobile data and from behind NAT.
- **Off by default.** Each permission group starts on “Don’t allow”. You change it on the phone; the AI cannot.
- **Verification codes are masked.** By default, one-time codes that appear in notifications, SMS, the clipboard, screen text or screenshots are kept hidden from the AI. The masking is best effort.

### What it can do

You can ask an AI to do things on the phone you carry every day, for example:

- 📬 **Triage notifications:** “What important notifications did I get today?”
- 💬 **Reply to messages:** “Reply to Mom that I’ll be late.”
- 📱 **Operate apps:** “Open Maps and find the nearest gas station.”
- 📁 **Files and photos:** “Show me the photos I took yesterday.”
- ⏰ **Alarms and calendar:** “Wake me up at 7 tomorrow.”

PalmRelay works both with an AI that runs in the cloud (Claude.ai, ChatGPT) and with one that runs on your computer (Claude Desktop, Cursor, Claude Code). The [tools reference](https://palmrelay.org/en/tools) lists every tool.

### Get started in three steps

1. You need a phone running Android 12+. Get the APK from [Releases](https://github.com/longtai-me/palmrelay/releases/latest), or scan this code with the phone, and install it:

   <img src="relay/site/assets/readme/qr-download.png" width="132" alt="QR code for https://github.com/longtai-me/palmrelay/releases/latest">

   On Android 13+, first open “Settings → Apps → PalmRelay”, tap the ⋮ menu, and allow “restricted settings”. Until you do, Android will not let you turn on the accessibility service and notification access that the app uses.
2. In the app, create an account with your email. The phone then pairs itself.
3. Copy your personal MCP URL from the app and paste it into your AI’s connector settings. Then tap “Allow” on the phone.

Next, decide what the AI may do on the “What AI can do” screen. A new install has everything off. You can turn groups on one by one, or tap “Use recommended settings”.

### Try it

After the AI has connected, give it this request:

> Check my phone’s status with PalmRelay.

The AI should respond by calling `get_phone_status`. This tool is read-only. It tells the AI whether the phone is online and which system permissions and permission groups are turned on. It never asks you to confirm anything, and it answers even when every group is still on “Don’t allow”.

For a real task, go to “What AI can do → Notifications”, turn on the notifications group and choose the apps whose notifications the AI may read (the app calls this list the “Notification whitelist”). Then ask, for example, “What notifications did I get today?”

If you work in a terminal, Claude Code can add the connector with a single command. The command needs your own URL. Copy the URL from “Connection” in the app, or tap “Quick connect to AI → Claude Code (CLI)” to copy the complete command.

```bash
claude mcp add --transport http palmrelay https://palmrelay.org/u/<slug>/mcp
```

After that, enter `/mcp` in Claude Code and choose `palmrelay` to sign in, then tap “Allow” on the phone. Other clients have their own guides: [Claude](https://palmrelay.org/en/claude) · [ChatGPT, Cursor, VS Code](https://palmrelay.org/en/connect).

### Is it safe?

PalmRelay can read your messages and operate your phone, so it puts safety first. These are its protections:

| Protection | What it means |
|---|---|
| 🔒 **Off by default** | A new install has every kind of action on “Don’t allow”. The AI can use one only after you have turned it on yourself. |
| ✋ **You confirm important actions** | When a group is on “Ask first”, sending a message or placing a call requires your confirmation on the phone. For SMS and calls, the confirmation prompt also lets you stop being asked about the same number, either for one hour or for good. On “Always allow” there is no prompt. **Shell commands and app installs are different: every single request has to be confirmed on the phone, whatever the setting.** |
| 🏦 **Sensitive apps are protected** | The AI cannot read or operate an app that is on the “Protected apps” list. An app is added automatically when its package name contains a word such as bank or wallet, or in some cases pay. Common authenticators and password managers are added automatically too. If an app’s package name does not match, as with some payment, messaging or crypto apps, add it yourself. |
| 🛑 **Stops while locked** | While the phone is locked, the AI can neither read nor operate the screen, and shell commands are refused. By default, the AI also cannot read notifications, SMS, files, location and similar data during that time; “Extra options” lets you allow that. |
| 🙈 **Verification codes are masked** | By default, one-time codes are masked before the AI receives them, whether they appear in notifications, SMS, the clipboard, screen text or screenshots. The masking goes by what the text looks like, so it does not recognize every format. “Extra options” lets you show the codes instead. |
| 🗂️ **Notification history** | If you turn this on, notifications from the apps on your “Notification whitelist” are saved on the phone, and the AI can read them with `list_notification_history` even after you have cleared them. On a new install of 1.2.19 or later it is off by default, and nothing is saved until you turn it on in the app; an install upgraded from an earlier version keeps the setting it had. You decide how long entries are kept, and you can turn the history off and delete it at any time. The AI reads it in pages, and each page counts as one tool call. |
| 🔐 **End-to-end encryption (optional)** | When the AI runs on your computer, you can use end-to-end encryption, and the relay then sees only ciphertext. |
| 🧹 **Revoke anytime** | One tap in the app or on the web revokes an AI’s access. You can also delete your account permanently. |

**About the app itself:** None of the app’s cryptography comes from a third-party library. ADB pairing (SPAKE25519), connection certificates (X.509 / RSA) and end-to-end encryption (HKDF-SHA256 + AES-256-GCM) are all built on Android’s own crypto or on Kotlin code we wrote ourselves using a clean-room approach. Release APKs go through R8 in full mode, which shrinks, obfuscates and repackages the code and so makes it harder to decompile and analyze.

For the full threat model and the limitations, see [SECURITY.md](SECURITY.md) (written in Chinese). See also the [Trust & privacy](https://palmrelay.org/en/trust) page.

### How it works

```
Cloud AI (Claude.ai, ChatGPT)
  AI ──HTTPS + OAuth──▶ relay ◀──WSS── PalmRelay app on the phone

AI on your computer + end-to-end encryption (Claude Desktop, Cursor, Claude Code)
  AI ◀─stdio─▶ local_proxy.py ──ciphertext──▶ relay (forwards ciphertext only) ◀──WSS── phone
```

You can use the **official relay** at palmrelay.org, where there is nothing to host, or **host the relay yourself**, which is free and open source.

### Known limitations

- **Android 12 or later only.** iPhone is not supported.
- **The APK is sideloaded.** The app is not on Google Play. On Android 13+, accessibility and notification access cannot be turned on until you allow “restricted settings”.
- **It needs the accessibility service and notification access.** The accessibility service is what reads the screen, takes screenshots, taps and types. Notification access is what reads notifications and replies to them.
- **The screen is unavailable while locked.** A locked phone’s screen can be neither read nor operated.
- **Protected apps are off-limits.** Banking and wallet apps, authenticators and password managers on the “Protected apps” list are never read and never operated. The same goes for masked password fields, system settings and the notification shade. If an app blocks screenshots of a screen, that screen cannot be captured.
- **Code masking is best effort.** It goes by what the text looks like, and it cannot recognize every format.
- **The phone has to stay online.** The app holds its connection to the relay with a foreground service. Exempt PalmRelay from battery optimization. If you do not, Android may stop the service, and to the AI the phone will appear offline.
- **The official relay has allowances.** Each plan comes with an allowance of tool calls and data transfer that is counted over a rolling 24-hour window, and the plan also caps image resolution and file size; see [pricing](https://palmrelay.org/en#pricing). On a self-hosted relay you set the limits.
- **The background virtual screen and the built-in shell need wireless debugging.** Both are optional features, and wireless debugging only has to be paired once, in the app. Wireless debugging needs Wi-Fi, though the shell can optionally be set to keep working without Wi-Fi.

More: [Docs](https://palmrelay.org/en/docs) · [End-to-end encryption](https://palmrelay.org/en/docs#e2ee-proxy) · [Self-host the relay](relay/README.md) · [Comparison with mobile-mcp, scrcpy and Tasker](https://palmrelay.org/en/compare) · [Issues](https://github.com/longtai-me/palmrelay/issues). The steps for end-to-end encryption and for hosting the relay yourself are also in the [Advanced](#advanced) section below. Please report security problems privately, as [SECURITY.md](SECURITY.md) describes.

---

## Advanced

<details>
<summary><b>🔐 Turn on end-to-end encryption for an AI on your computer</b></summary>

<br>

With Claude Desktop, Cursor or Claude Code, you can turn on end-to-end encryption, and the relay then cannot see the content at all.

1. After you sign in, open “Connection” in the app and tap “Create a token” to get an access token (`pmcp_...`). Then tap “Generate / rotate E2EE key” to get a key (`pme2e_...`). As soon as the key is generated, “Require E2EE only” turns itself on, and from then on every request that is not encrypted is refused. If you also want a cloud AI to connect in the ordinary way, turn “Require E2EE only” off yourself.
2. Test the connection on your computer (the commands assume this repository is in `palmrelay/` under the current directory):

   ```bash
   cd palmrelay/relay
   python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
   PALMRELAY_URL="https://palmrelay.org/u/<slug>/mcp" \
   PALMRELAY_TOKEN="pmcp_..." \
   PALMRELAY_E2EE_KEY="pme2e_..." \
   .venv/bin/python local_proxy.py --check
   ```

3. We recommend saving the key in a file and restricting it with `chmod 600`. Add this to your AI’s MCP configuration:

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

<a id="self-host-en"></a>
<details>
<summary><b>🖥️ Host the relay yourself</b></summary>

<br>

You need a Linux host with a domain name and with TCP ports 80 and 443 open. Connecting the app to a self-hosted relay is completely free. You do not need an official account, and **the official plans’ allowances do not apply**.

A self-hosted relay has default values for the number of phones, the number of AIs, the cooldown for switching phones, the daily call limit, the image width and the size limit for a single non-image file. You can change them in `relay/.env`. Setting the cooldown, the daily call limit, the image width or the file size limit to `0` removes it; the number of phones (1–100) and the number of AIs (1–200) are at least 1.

Like the official relay, the open-source relay offers the background virtual screen (the app must be 1.2.19 or later) and short-lived AI grants that last one month or less, but it does not offer extra MCP links. An extra MCP link is one more personal MCP URL that an account on the official relay can add beside its main link; each has its own name and expiry, can be revoked on its own, and takes one place in the plan’s AI quota.

To keep the open-source relay easy to set up, its implementation may differ from the official relay’s in a few places. For example, passwords are hashed with Argon2id on the official relay and with scrypt on the open-source relay. We try to keep the features and protections of the two the same.

**1. Start the relay**

```bash
git clone https://github.com/longtai-me/palmrelay.git && cd palmrelay/relay
install -m 600 .env.example .env      # fill in PUBLIC_HOST, RELAY_SECRET (32+ characters) and the mail settings
sudo install -d -m 700 -o 10790 -g 10790 data
docker compose up -d --build
```

**2. Add HTTPS with Caddy**

```
relay.example.com {
    header -Server
    reverse_proxy 127.0.0.1:8790 {
        header_up X-Real-IP {remote_host}
    }
}
```

**3. Point the app at it**

- **If you have not signed in yet:** The sign-in screen has “Use my own relay”. Tap it and enter the relay’s address (for example `https://relay.example.com`), then register or sign in on that relay.
- **If you are already signed in to the official relay:** Open “Connection” in the menu and tap “Switch to my own relay”. To go back later, tap “Switch back to the official relay” in the same place.

The self-hosted relay gives you an MCP URL. Paste it into your AI’s settings and you are done. You can set the number of phones, the number of AIs and the cooldown for switching phones in `.env`; [relay/.env.example](relay/.env.example) explains each setting. To deploy without Docker, see [relay/README.md](relay/README.md).

</details>

<details>
<summary><b>🧪 Run the tests</b></summary>

<br>

```bash
cd relay && python3 -m venv .venv && .venv/bin/pip install -r requirements.txt websockets pytest
for t in test_e2ee test_security_run2 test_multiuser; do .venv/bin/python $t.py; done
.venv/bin/python -m pytest -q test_audit_fixes.py
```

</details>

---

## Plans and feedback

PalmRelay has a free plan, and it also has paid subscription plans that offer more. For the current plans and their availability, see [palmrelay.org/en#pricing](https://palmrelay.org/en#pricing).

We would like to hear what you think:

- 💡 Feature requests and bug reports: open a [GitHub Issue](https://github.com/longtai-me/palmrelay/issues).
- ✉️ Email: [support@palmrelay.org](mailto:support@palmrelay.org).
- 🛡️ Security problems: **please do not open a public issue.** Report them privately through GitHub’s “Security → Report a vulnerability” (see [SECURITY.md](SECURITY.md)).

## License

- The source code in this repository, including the open-source relay `relay/` and the documentation, is licensed under the [Apache License 2.0](LICENSE).
- The Android app (APK) on Releases is proprietary software, and this license does not cover it.
- Third-party components are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). The privacy policy and the terms of service are in [legal/](legal/).

PalmRelay is developed independently. It is not affiliated or partnered with the AI services mentioned above or with the companies that run them, and none of them endorses it.

---

<a id="zh"></a>
## 中文

<p align="center">
  <img src="relay/site/assets/readme/demo-zh.gif" width="300" alt="示範：MCP 用戶端要 PalmRelay 打開時鐘 App 並設定鬧鐘；手機跳出確認通知，由手機主人按「允許」">
</p>

<p align="center">
  <sub>這段影片是在 Android 模擬器上錄的。MCP 用戶端呼叫了 <code>open_app</code>、<code>set_alarm</code> 和 <code>read_screen</code> 這幾個 PalmRelay 工具，手機跳出確認，手機主人按下「允許」。只有確認出現前的等待經過加速，其他部分都是原速。</sub>
</p>

PalmRelay 由一個 Android App 和一個遠端 MCP 中繼組成。手機會主動用 `wss://` 向外連到中繼；支援遠端 MCP 的用戶端（例如 Claude.ai、Claude Desktop、ChatGPT、Cursor、VS Code）則連到你的專屬 MCP 網址，並以 OAuth 登入。

- **不需要額外的設備或網路設定**：電腦、USB 線、Tailscale 或其他 VPN 都用不到，也不必設定連接埠轉發。因為連線是從手機發起的，走行動網路或位在 NAT 後面都連得上。
- **預設全部關閉**：App 剛裝好時，所有權限群組都是「不允許」。要怎麼設定由你在手機上決定，AI 無法更改。
- **遮蔽驗證碼**：一次性驗證碼不管出現在通知、簡訊、剪貼簿、畫面文字還是截圖裡，預設都會先遮起來，AI 拿到的是遮過的內容。這項遮蔽是盡力而為，不保證每種格式都遮得到。

### 它能做什麼

你可以請 AI 用你每天帶在身上的手機做事，例如：

- 📬 **整理通知**：「幫我看看今天有哪些重要通知」
- 💬 **回訊息**：「回覆媽媽說我晚點到」
- 📱 **操作 App**：「打開地圖找最近的加油站」
- 📁 **檔案與照片**：「把昨天拍的照片給我看」
- ⏰ **鬧鐘與行事曆**：「明早 7 點叫我起床」

不論 AI 是在雲端（Claude.ai、ChatGPT），還是在你的電腦上（Claude Desktop、Cursor、Claude Code），PalmRelay 都能搭配使用。所有工具都列在[工具清單](https://palmrelay.org/tools)。

### 三步開始用

1. 在 Android 12 以上的手機安裝 App，可以從 [Releases](https://github.com/longtai-me/palmrelay/releases/latest) 下載 APK，或用手機掃下面的 QR Code：

   <img src="relay/site/assets/readme/qr-download.png" width="132" alt="https://github.com/longtai-me/palmrelay/releases/latest 的 QR Code">

   Android 13 以上的手機，裝好後要先到「設定 → 應用程式 → PalmRelay」，打開右上角選單，按「允許受限制的設定」。沒有做這一步，系統不會讓你開啟 App 需要的無障礙服務與通知存取權。
2. 在 App 裡用 Email 註冊並登入帳號，手機就會自己完成配對。
3. 把 App 裡的專屬 MCP 網址複製下來，貼進 AI 的「連接器」設定，然後在手機上按「允許」，連線就完成了。

然後打開「AI 可以做什麼」，選擇要讓 AI 做哪些事。剛裝好時每一項都是「不允許」，你可以一項一項打開，也可以按「套用建議設定」。

### 試試看

AI 連上後，先請它做這件事：

> 用 PalmRelay 檢查我手機的狀態。

AI 這時應該會去呼叫 `get_phone_status`。它是唯讀的工具，會回報手機是否連線，以及哪些權限群組和系統權限已經開啟。它不會要你確認任何事，而且就算所有群組都還是「不允許」，它也照樣回答。

要試真正的工作，先在「AI 可以做什麼 → 通知」把通知群組打開，勾選允許 AI 讀取通知的 App（也就是「通知白名單」），再問它「幫我看手機上今天有哪些通知」之類的問題。

習慣用終端機的話，Claude Code 只要一行指令就能加入連接器。指令裡的網址要換成你自己的：到 App 的「連線管理」複製，或按「快速加入到 AI 工具 → Claude Code（CLI 指令）」，讓 App 把整行指令複製好。

```bash
claude mcp add --transport http palmrelay https://palmrelay.org/u/<slug>/mcp
```

然後在 Claude Code 輸入 `/mcp`，選 `palmrelay` 來登入，最後在手機上按「允許」。別的用戶端怎麼設定，另有說明：[Claude](https://palmrelay.org/claude) · [ChatGPT、Cursor、VS Code](https://palmrelay.org/connect)。

### 安全嗎？

PalmRelay 可以讀取你的訊息，也能替你操作手機，因此把安全放在第一位。它的保護措施如下：

| 保護 | 說明 |
|---|---|
| 🔒 **預設全部關閉** | 剛裝好時，每一類動作都是「不允許」。你自己打開哪一類，AI 才能用哪一類。 |
| ✋ **重要動作由你確認** | 群組設成「事先詢問」時，傳訊息和打電話都需要你在手機上確認。如果是傳簡訊或打電話，你還可以在確認的同時選擇：同一個號碼 1 小時內不再詢問，或一律不再詢問。設成「一律允許」就不會詢問。**執行 shell 指令和安裝 App 則不同：不管怎麼設定，每一筆都要你在手機上確認過才會執行。** |
| 🏦 **保護敏感 App** | 在「受保護的 App」清單裡的 App，AI 不能讀取也不能操作。如果 App 的套件名稱裡有 bank、wallet 這類字樣（含 pay 的只有部分寫法會列入），它會自動列入清單；常見的驗證器和密碼管理器也會。如果某個 App 的套件名稱不符合這些規則（部分支付、通訊或加密貨幣 App 就是如此），請自己把它加進清單。 |
| 🛑 **鎖定時停止** | 只要手機是鎖定的，AI 就不能讀取畫面，也不能操作畫面，shell 指令同樣會被拒絕。鎖定期間，AI 預設也不能讀取通知、簡訊、檔案、定位等資料，要開放可以到「其他選項」調整。 |
| 🙈 **遮蔽驗證碼** | 預設情況下，一次性驗證碼不論出現在通知、簡訊、剪貼簿、畫面文字或截圖，傳給 AI 之前都會先遮蔽。因為是依文字特徵來判斷，不保證每一種格式都遮得到。想讓 AI 看到驗證碼，可以到「其他選項」改成顯示。 |
| 🗂️ **通知紀錄** | 開啟後，「通知白名單」裡的 App 發出的通知會存在手機上，就算你清掉了，AI 還是能用 `list_notification_history` 讀到。自 1.2.19 版起，新安裝預設是關閉的，要等你在 App 裡開啟才開始保存；從更早版本升級的，則沿用原本的設定。要保留多久由你選，也可以隨時關閉並刪除紀錄。AI 會分頁讀取紀錄，每讀一頁算一次工具呼叫。 |
| 🔐 **端對端加密（選用）** | AI 在你的電腦上執行時，可以使用端對端加密，中繼就只看得到密文。 |
| 🧹 **隨時撤銷** | 在 App 或網頁上按一下，就能撤銷某個 AI 的授權。你也可以永久刪除帳號。 |

**關於 App 本身**：App 的密碼學功能沒有用到任何第三方套件。ADB 配對（SPAKE25519）、連線憑證（X.509／RSA）和端對端加密（HKDF-SHA256 + AES-256-GCM），不是用 Android 內建的加密功能，就是用我們以 clean-room 方式自行撰寫的 Kotlin 程式碼。正式版 APK 經過 R8 全模式處理，程式碼會被壓縮、混淆並重新打包，反編譯和分析起來比較困難。

完整的威脅模型和各項限制寫在 [SECURITY.md](SECURITY.md)，另外可以參考[信任與隱私](https://palmrelay.org/trust)頁面。

### 運作方式

```
雲端 AI（Claude.ai、ChatGPT）
  AI ──HTTPS + OAuth──▶ 中繼 ◀──WSS── 手機上的 PalmRelay App

電腦上的 AI ＋ 端對端加密（Claude Desktop、Cursor、Claude Code）
  AI ◀─stdio─▶ local_proxy.py ──密文──▶ 中繼（只轉發密文）◀──WSS── 手機
```

你可以直接用**官方中繼**（palmrelay.org，不必自己架設），也可以**自己架中繼**（免費，而且開源）。

### 已知限制

- **只支援 Android 12 以上**：iPhone 無法使用。
- **APK 要自己安裝**：App 沒有在 Google Play 上架。Android 13 以上還要先「允許受限制的設定」，才開得了無障礙服務與通知存取權。
- **需要無障礙服務與通知存取權**：讀畫面、截圖、點擊和打字都是透過無障礙服務；讀通知和回覆通知則是透過通知存取權。
- **鎖定時無法使用畫面**：手機鎖定期間，畫面不能讀取，也不能操作。
- **受保護的 App 不開放**：銀行、錢包、驗證器、密碼管理器這些列在「受保護的 App」清單上的 App，AI 都不會讀取，也不會操作。系統設定、通知欄，還有以遮蔽方式顯示的密碼欄，也是如此。App 自己禁止截圖的畫面，同樣截不到。
- **驗證碼遮蔽是盡力而為**：判斷的依據是文字特徵，沒辦法涵蓋所有格式。
- **手機要保持連線**：App 用前景服務維持和中繼的連線。請關掉 PalmRelay 的電池最佳化，不然 Android 可能會停掉這個服務，AI 就會看到手機是離線的。
- **官方中繼有額度**：每個方案的工具呼叫次數和傳輸量都有額度，以滾動的 24 小時計算；圖片解析度和單檔大小的上限也依方案而定，詳見[方案](https://palmrelay.org/#pricing)。如果是自架中繼，上限多少由你決定。
- **背景虛擬螢幕和內建 shell 需要無線偵錯**：這兩項都是選用功能，無線偵錯在 App 裡配對一次就可以。無線偵錯要有 Wi-Fi；內建 shell 另有一個選項，開啟後關掉 Wi-Fi 也能繼續用。

延伸閱讀：[使用說明](https://palmrelay.org/docs) · [和 mobile-mcp、scrcpy、Tasker 的比較](https://palmrelay.org/compare)。端對端加密和自己架中繼的做法，請看下方的「進階」一節。

---

## 進階

<details>
<summary><b>🔐 替電腦上的 AI 開啟端對端加密</b></summary>

<br>

搭配 Claude Desktop、Cursor 或 Claude Code 時，可以開啟端對端加密，讓中繼完全看不到內容。

1. 登入後，到 App 的「連線管理」按「產生新權杖」，取得存取權杖（`pmcp_...`）；再按「產生／更換 E2EE 金鑰」，取得金鑰（`pme2e_...`）。金鑰一產生，「僅允許端對端加密」就會自動開啟，之後沒有加密的請求一律被拒絕。如果你還要讓雲端 AI 用一般方式連線，可以自己把「僅允許端對端加密」關掉。
2. 在電腦上測試連線（指令假設這個儲存庫放在目前目錄下的 `palmrelay/`）：

   ```bash
   cd palmrelay/relay
   python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
   PALMRELAY_URL="https://palmrelay.org/u/<slug>/mcp" \
   PALMRELAY_TOKEN="pmcp_..." \
   PALMRELAY_E2EE_KEY="pme2e_..." \
   .venv/bin/python local_proxy.py --check
   ```

3. 建議把金鑰存成檔案，並用 `chmod 600` 限制權限。把下面這段加進 AI 的 MCP 設定：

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

先準備一台 Linux 主機：要有網域，並開放 TCP 80/443。讓 App 連自架中繼是完全免費的，你不必有官方帳號，也**不受官方方案的額度限制**。

自架中繼的手機數、AI 數、換手機的冷卻時間、每日呼叫上限、圖片寬度和非圖片檔案的單檔上限都有預設值，可以在 `relay/.env` 自行調整。其中冷卻時間、每日呼叫上限、圖片寬度和單檔上限設成 `0` 就是取消；手機數（1–100）和 AI 數（1–200）則至少是 1。

和官方中繼一樣，開源中繼也提供背景虛擬螢幕（App 要 1.2.19 以上）和時限在 1 個月以下的短效授權，但不提供額外 MCP 連結。額外 MCP 連結是官方中繼的帳號在主要連結之外另外新增的專屬 MCP 網址：每一條各有名稱和期限，可以單獨撤銷，並佔用方案 AI 配額裡的一個名額。

為了讓開源中繼容易架設，它和官方中繼在實作上可能有少數不同，例如密碼雜湊在官方中繼用 Argon2id，在開源中繼用 scrypt。不過兩者的功能與防護，我們會盡量保持一致。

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

- **還沒登入時**：登入頁上有「使用自架中繼」，按下去後填入中繼的網址（例如 `https://relay.example.com`），然後在那台中繼上註冊帳號或登入。
- **已經登入官方中繼時**：打開選單裡的「連線管理」，按「改用自架中繼」。之後想換回去，在同一個地方按「改回官方中繼」。

自架中繼會給你一個 MCP 網址，最後把它貼進 AI 的設定就完成了。手機數、AI 數和換手機的冷卻時間都可以在 `.env` 裡自己設定，各項說明寫在 [relay/.env.example](relay/.env.example)。不用 Docker 的部署方式，請看 [relay/README.md](relay/README.md)。

</details>

<details>
<summary><b>🧪 執行測試</b></summary>

<br>

```bash
cd relay && python3 -m venv .venv && .venv/bin/pip install -r requirements.txt websockets pytest
for t in test_e2ee test_security_run2 test_multiuser; do .venv/bin/python $t.py; done
.venv/bin/python -m pytest -q test_audit_fixes.py
```

</details>

---

## 方案與意見回饋

PalmRelay 有免費方案，也有進階的付費訂閱方案。最新的方案和開放狀態，請看 [palmrelay.org/#pricing](https://palmrelay.org/#pricing)。

歡迎告訴我們你的想法：

- 💡 功能建議和問題回報：請開 [GitHub Issue](https://github.com/longtai-me/palmrelay/issues)。
- ✉️ 寫信：[support@palmrelay.org](mailto:support@palmrelay.org)。
- 🛡️ 發現安全性問題：**請不要開公開的 Issue**，改用 GitHub 的「Security → Report a vulnerability」私下回報（見 [SECURITY.md](SECURITY.md)）。

## 授權

- 這個儲存庫的原始碼，包括開源中繼 `relay/` 和文件，以 [Apache License 2.0](LICENSE) 授權。
- Releases 上的 Android App（APK）屬於專有軟體，不適用這份授權。
- 第三方元件列在 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。隱私權政策和服務條款放在 [legal/](legal/)。

PalmRelay 是一個獨立開發的專案。它和前面提到的各家 AI 服務，以及經營這些服務的公司，都沒有隸屬或合作關係，也沒有獲得它們的背書。
