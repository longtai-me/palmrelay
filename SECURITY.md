# 安全說明

PalmRelay 讓 AI 讀你的手機內容、替你操作手機。拿到存取權的人（或 AI）等於拿到你手機的大部分能力，請把它當成遠端遙控器看待。這份文件說明多人中繼架構下的保護機制、殘留風險與事件應變建議。

## 信任關係

| 誰 | 能做什麼 | 靠什麼保護 |
|---|---|---|
| 中繼的管理者（你或官方維運者） | **標準遠端 MCP 模式**：看得到經過的內容（通知、畫面文字、截圖）；**盲中繼 E2EE 模式**：只看得到密文信封與連線中繼資料，**無法解密任何內容** | 本機 AI（Claude Desktop、Cursor、CLI）可啟用「端對端加密盲中繼 + 本機 Proxy」；雲端 AI 敏感用途建議自架 `relay/` |
| 拿到 E2EE 主金鑰（`pme2e_*`）的人 | 若同時取得中繼連線權杖或攔截密文，可解密該手機的 E2EE 內容 | 手機端存於 Android Keystore（AES-256-GCM），絕不傳送給中繼；電腦端建議以 `600` 權限金鑰檔保存，隨時可於手機一鍵更換或清除 |
| 拿到伺服器 `RELAY_SECRET` 的人 | 偽造登入會話、MFA 票證、OAuth 權杖與解密 SQLite 中的 TOTP 密鑰 | 強制 ≥32 字元高熵金鑰、以網域分離子金鑰衍生，僅存於權限 `600` 的 `.env` |
| 拿到 `CF_EMAIL_BRIDGE_TOKEN` 的人（僅自架中繼） | 透過自架版之 Cloudflare Email Bridge 寄送交易郵件（官方中繼直接使用 Cloudflare Email Service 綁定，無此密鑰） | Constant-time SHA-256 驗證、強制 HTTPS、固定 `ALLOWED_FROM`、可選 `ALLOWED_IPS` 白名單 |
| 拿到某支手機裝置權杖（`pmd_*`）的人 | 以該手機身分連上 `/phone` WebSocket 或呼叫 App API（待命裝置受限） | 裝置端以 Android Keystore（AES-256-GCM）加密儲存；中繼僅存 SHA-256，可單獨移除 |
| 拿到某個 AI 權杖（`pma2_*` / `pmcp_*`）的人 | 在有效期限內以該 AI 身分呼叫對應使用者的 MCP 工具 | 跨租戶嚴格隔離（`token.user_id === route.user_id`，否則 `403`）、支援授權到期與隨時撤銷 |
| 已連上的 AI | 讀取與操作手機 | 手機端的確認畫面、暫停、權限群組、受保護 App、鎖屏阻斷與錄影前景監控 |

## 保護機制

- **連線與傳輸**：只走 HTTPS／WSS（App 內建 `network_security_config` 明確禁止非本機明文流量，且強制檢查 `wss://`）。手機主動連出，不開任何連接埠。正式與偵錯組態預設皆關閉 `android:debuggable`。
- **端對端加密盲中繼（本機 AI 選用）**：透過 `/u/<slug>/e2ee` 盲通道搭配本機 `relay/local_proxy.py`（stdio MCP），所有請求、回應與推送事件於手機與本機 Proxy 之間以 `HKDF-SHA256` 方向分離子金鑰（`proxy->phone`、`phone->proxy`、`phone->proxy:event`）及 `AES-256-GCM`（96-bit 隨機 IV、AAD 綁定請求 ID、±120 秒時間窗與請求 ID 防重放快取）加密。手機端產生新的 E2EE 金鑰時會預設開啟「僅允許端對端加密（E2EE Only）」以防明文降級（使用者可手動切換），開啟後手機會直接拒絕所有未加密明文請求並停止推送明文事件；SSRF／USSD 防火牆與 OTP／控制標記清洗則於本機 Proxy 解密後執行。
- **帳號認證與 MFA**：自架的開源中繼（`relay/`）密碼使用 `scrypt(N=16384, r=8, p=1)`；官方中繼執行於 Cloudflare Workers，使用 `Argon2id`（`m=19456 KiB, t=2, p=1`）加鹽雜湊，並以速率限制與帳號鎖定補足；註冊、登入與 MFA 完成端點皆具 IP／帳號／票證 `nonce` 速率限制（連續錯誤 5 次作廢票證）與帳號防列舉保護；TOTP 密鑰於資料庫以 AES-256-GCM（綁定 `user_id` AAD）加密；硬體 Passkey 強制 `cross-platform`、`attestation="direct"` 與 X.509 憑證鏈驗證（深度上限 8、CBOR 嚴格邊界檢查、禁止 `CA=false` 憑證簽章），拒絕雲端同步軟體金鑰（`BE=1`）；官方與自架中繼皆預設內建精選 88 張 FIDO Alliance MDS3 主流硬體金鑰根／中繼憑證（涵蓋 YubiKey 含 5.7+、Google Titan、Feitian、Nitrokey、SoloKeys、Token2、Thetis、TrustKey、Swissbit 等），自架中繼亦可透過 `WEBAUTHN_TRUSTED_ROOTS_FILE` 自訂覆蓋。綁定新的 TOTP、第一把硬體 Passkey（或自架版限定之第三方社群帳號綁定）都必須輸入目前密碼（官方中繼另寄通知信），避免被盜用的登入狀態偷偷綁上攻擊者的驗證因子。一旦綁定硬體 Passkey，新增額外硬體金鑰須同時通過目前密碼與 6 位數 TOTP 驗證；啟用 TOTP（`add_totp`）、刪除金鑰、停用 TOTP、自架版綁定社群帳號、關閉「用觸碰代替允許」、變更／重設密碼與永久刪除帳號皆強制要求硬體金鑰 Step-Up 二次驗證。登入、MFA 與驗證碼的嘗試次數以原子方式計數，並行請求無法突破上限。
- **OAuth 2.1 與多租戶 MCP**：強制 PKCE（S256）、`redirect_uri` 嚴格比對並拒絕反斜線／userinfo／危險協定；授權碼 2 分鐘單次有效；Access Token 1 小時（官方中繼：帳號沒有任何配對手機時，效期跟隨該筆授權到期日，最長 360 天；這種權杖只能連線與列出工具，不會被轉送到任何手機，也不能建立 E2EE 連線；配對手機或撤銷授權後立即被拒）；Refresh Token 效期跟隨該筆授權到期日（最長 360 天；設為永久時仍採輪替機制），重放舊 Refresh Token 立即撤銷整筆授權；每位使用者獨立 `/u/<slug>/mcp` 端點，跨租戶呼叫回 `403`。
- **中繼與容器防禦**：SQL 全數參數化；嚴格 nonce-only CSP、HSTS、`X-Frame-Options: DENY`、`nosniff`、`CORP: same-origin`、`Permissions-Policy`；MCP 層內建 SSRF／USSD 參數防火牆（涵蓋非標準 IPv4 格式與 `batch_actions`／`save_script` 巢狀步驟）、LLM 控制標記與五語系 OTP 清洗；Docker 容器以非 root UID `10790`、唯讀根目錄、`cap_drop: ALL`、`no-new-privileges`、`noexec` tmpfs、記憶體與 PIDs 上限運行。
- **官方中繼維運**：
  - 付款通知只接受藍新金流以商店金鑰加密的內容，並核對商店代號、金額與委託編號；格式錯誤的通知一律只回 `ERR`，不透露原因。
  - 經由 Cloudflare Worker 轉發至 Google Cloud 分流節點的請求均以 HMAC 簽章（含 ±60 秒時間戳與操作類型 kind／載荷綁定）保護，未簽章或過期請求一律拒絕。
  - 帳號資料庫定期以**唯讀**金鑰匯出，匯出檔在寫入磁碟前即以營運者的 `age` 公開金鑰加密，存放於官方主機與營運者之 Google 雲端硬碟（最長保留 60 日；資料庫系統還原點最長保留 30 日）；伺服器上沒有可解密的私鑰。
  - 官方網站、API 與中繼節點由外部可用性監控定期自動探測。
- **手機端保護**：
  - 內建多組細粒度權限群組（支援「一律允許／事先詢問／不允許」三段式控制）；新安裝時所有群組皆為「不允許」。傳訊息、簡訊、電話、執行腳本在「事先詢問」時須手機端確認（簡訊與電話可於確認時選擇對同一號碼 1 小時內或一律不再詢問；啟用「用 Passkey 觸碰代替按允許」時不提供此選項），設為「一律允許」（App 先顯示後果說明）時直接執行；**`shell` 指令與安裝 App（`install_apk`，先以防 DNS 重綁定 `safeDns` 串流下載並解析套件名、版本、簽章指紋與 SHA-256 後才確認）則無論群組設為「事先詢問」或「一律允許」，永遠強制手機端逐次確認且不得在受保護畫面或待審視窗期間執行**。啟用「用 Passkey 觸碰代替按允許」後（1.2.15 起），觸碰金鑰的批准方式有三種模式：**嚴格**（一律在確認頁上批准，單獨觸碰不批准任何請求）、**建議**（預設；一般請求可直接觸碰批准，傳簡訊、撥電話、`shell`、安裝 App、腳本、螢幕操作等高風險請求須在確認頁上批准）、**寬鬆**（高風險請求也可直接觸碰批准，不必開啟確認頁；開啟前顯示風險說明並須等待 5 秒）。金鑰沒有螢幕，觸碰只能證明有人碰了金鑰，無法證明看過請求內容，因此寬鬆模式是以便利換取這層保證，由使用者自行選擇。任何模式下，以下情況都必須在確認頁處理：AI 登入授權、手機鎖定時、同時有多筆待確認請求、確認通知已被滑掉或通知權限關閉；高風險請求出現後 1.8 秒內的觸碰不生效；確認頁上的觸碰只批准畫面上顯示的那一筆。登出、切換帳號或關閉此功能後，模式回到「建議」。確認畫面與 `MainActivity`／`ScreenCaptureActivity` 啟用防外部懸浮窗遮蔽（`setHideOverlayWindows(true)`），確認畫面另啟用 `FLAG_SECURE` 與 `filterTouchesWhenObscured`。
  - PalmRelay 自身、`com.android.settings`、系統權限／安裝器／CredentialManager／USB 與螢幕擷取授權視窗皆受保護；鎖屏時一律拒絕畫面讀取、操作、截圖與 shell；通知、簡訊、通話紀錄、聯絡人、檔案、定位、剪貼簿等讀取預設也於鎖屏時拒絕，除非使用者在「其他選項」開啟「鎖定時也允許讀取」；螢幕錄影期間即時監控前景，一旦切換至受保護畫面或鎖屏即中止並刪除暫存檔；背景虛擬螢幕截圖與控制檔使用每次會話獨立建立的 `0700` 隨機目錄並於結束時即時清除。
  - 配對金鑰、MCP 網址、內建 ADB 私鑰、本機通知紀錄與選用「直連 AI（BYOK）」API 金鑰均以 Android Keystore（AES-256-GCM）加密保存，並透過 `dataExtractionRules` 排除雲端備份與換機轉移。直連 AI 模式由手機直接連線您指定的第三方 LLM API，不經官方中繼。

## 殘留風險與注意事項

1. **Prompt Injection**：通知、網頁、訊息內容屬不可信外部資料；雖已清洗控制標記與 OTP，AI 仍可能受畫面內容誘導操作非受保護 App。重要 App 請加入受保護清單，不需操作時關閉「操作」群組或開啟暫停。
2. **受保護 App 清單**：常見密碼管理器、驗證器、PayPal、街口、Binance、Coinbase 等已預設列入清單，另依套件名稱關鍵字自動識別（如 `bank`、`wallet`、`pay`、`authenticator`）；名稱不含這些字樣且未在預設清單中的 App（例如 LINE、Revolut、Wise 或部分本地銀行／交易所 App）請手動加入受保護清單。
3. **驗證碼遮蔽為盡力而為**：手機端與中繼依文字特徵遮蔽一次性驗證碼（含以不可見字元分隔的寫法），截圖會塗黑偵測到的驗證碼位置；仍可能漏掉罕見格式或圖片中的驗證碼。使用者可自行開啟「把驗證碼顯示給 AI」。
4. **shell 權限很高**：內建 shell 以 `shell`（uid 2000）身分執行，可能存取其他 App 的公開系統資訊；為防濫用，每次執行皆強制於手機端確認（即使「系統」群組設為一律允許亦然），且在鎖屏、受保護 App 前景或待審確認畫面顯示期間一律拒絕，輸出亦會遮蔽驗證碼。不需要時請將「系統」群組設為不允許。
5. **手機上的通知紀錄**：白名單 App 的通知會以 Android Keystore 加密存於 App 私有儲存區（不納入備份），官方中繼依所選方案提供不同保留期間（詳見官網方案頁與 App「訂閱管理」），自架中繼不受官方方案限制，並可隨時關閉與刪除。取得手機解鎖後本機存取權的人仍可能透過 App 檢視這些紀錄。
6. **內建 Shell 與 ADB**：App 透過 Android 11+ 的 TLS 無線偵錯配對與連線。「關閉 Wi-Fi 時也能用內建 Shell」（預設關閉，可在「系統權限」開啟）會在連上後把 adbd 切到 `tcpip:5555` 直到下次重開機，讓 Shell 在沒有 Wi-Fi 時也能透過本機使用；這段期間同一個 Wi-Fi 的裝置可以讓手機跳出「允許 USB 偵錯？」，不按允許就無法操作，關閉這個選項會立即把 adbd 切回 USB 模式並關閉該埠。無線偵錯只在 AI 需要執行 shell 指令時才由 App 開啟，閒置 10 分鐘後自動關閉；開著的期間同網段的裝置看得到配對服務，在不受信任的公共 Wi-Fi 上建議把「系統」與「虛擬螢幕」權限群組設為「不允許」。
7. **相依套件與簽章驗證**：App 內建純 Kotlin 實作之 ADB TLS 配對與 SPAKE25519（不依賴第三方 GPL 套件或外部 JitPack 儲存庫），所有開源相依套件皆採 Apache 2.0 或 MIT-style 授權（其中 AndroidX Credentials 整合之 Google Play services Auth 依 Android SDK License 授權，詳見 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)）。官方發布之 APK 只於 GitHub Releases 提供並以官方金鑰簽章，App 內建更新會核對 SHA-256 與簽章憑證指紋；自架中繼部署請務必設定自己的 `RELAY_SECRET`（FIDO2 硬體金鑰根憑證已預設內建 `relay/fido-roots.pem`，亦可視需要以 `WEBAUTHN_TRUSTED_ROOTS_FILE` 自訂）。

## 金鑰輪替與應變建議

- **懷疑 `RELAY_SECRET` 外洩**：立即於 `.env` 更換新 32+ 字元隨機金鑰並重啟中繼（所有既有網頁會話與 OAuth 權杖會立即失效；請重新綁定 TOTP 並要求使用者重新登入）。
- **懷疑 `CF_EMAIL_BRIDGE_TOKEN` 外洩**：於 Cloudflare Worker 更新 `EMAIL_BRIDGE_SECRET` 並同步更新中繼 `.env` 後重啟。
- **懷疑單一 AI 權杖或手機失竊**：於網頁管理介面或另一支手機撤銷該筆 AI 授權或移除該裝置，或點擊「全部撤銷」。
- **懷疑 E2EE 主金鑰（`pme2e_*`）外洩**：立即於手機 App「連線管理」點擊「產生／更換 E2EE 金鑰」或「清除金鑰」（舊金鑰會即時失效），並更新本機 Proxy 設定。
- **懷疑 APK 簽章金鑰外洩**：立即停用舊 keystore、產生新簽章金鑰並更新 GitHub Actions Secrets（既有安裝需先解除安裝再安裝新版）。

## 回報問題

發現安全問題請不要開公開 issue；請透過 GitHub 倉庫的「Security → Report a vulnerability」（Private vulnerability reporting）私下回報。
