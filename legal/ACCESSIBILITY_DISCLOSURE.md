# 無障礙服務與敏感權限揭露聲明（Accessibility & Prominent Disclosure）

**最後更新日期**：2026 年 12 月 23 日  
**用途**：讓使用者清楚了解 PalmRelay 為何使用 Android `AccessibilityService` 及其他敏感權限。

---

## 繁體中文聲明（App 內顯著揭露文字範本）

### 為什麼 PalmRelay 需要「無障礙服務（AccessibilityService）」？
PalmRelay 是一款個人 AI 輔助操作工具。當您主動要求已授權的 AI 代理協助檢視畫面或操作手機時，本應用程式會透過 Android **無障礙服務 API** 執行以下核心功能：
1. **讀取目前螢幕的介面元素結構與擷取畫面截圖（`takeScreenshot`）**，讓 AI 理解畫面上有哪些文字、按鈕與視覺內容（截圖預設會自動塗黑偵測到的一次性驗證碼，並一律塗黑偵測到的密碼欄，且受保護 App 與鎖屏時一律拒絕）；
2. **代替您執行點擊、長按、滑動、返回、主畫面與文字輸入**等輔助動作。

### 隱私與安全保證
- **僅在您授權時運作**：只有在您已登入帳號、主動開啟服務並授權特定 AI 用戶端時才會運作；您可隨時在 App「AI 可以做什麼」開啟「暫停所有動作」、點擊常駐通知中的「暫停所有動作」，或至 Android 系統設定關閉無障礙服務。
- **不儲存畫面資料**：官方共享中繼伺服器採零儲存轉發架構，不會保留您的螢幕內容、文字或操作紀錄（標準模式下中繼於傳輸過程可讀取明文；啟用 E2EE 盲中繼模式後中繼即無法解密）。
- **受保護 App 與密碼防護**：本應用程式內建「受保護 App」清單，會阻擋 AI 讀取清單中應用程式之畫面，並一律阻擋密碼欄位。清單依套件名稱自動加入常見銀行、錢包、密碼管理器與驗證器，名稱不含這些字樣之應用程式須由您自行加入。
- **不會用於錄音通話或更改系統無障礙設定**：本應用程式不會透過無障礙服務秘密錄製通話音訊，也不會在未經您同意的情況下變更系統設定或阻礙您解除安裝。

---

## English Disclosure (In-App Prominent Disclosure)

### Why PalmRelay Uses the AccessibilityService API
PalmRelay is a personal AI device-bridge assistant that lets you control your own Android device through an AI client you explicitly authorize (via Model Context Protocol). When you explicitly enable the Accessibility Service, PalmRelay uses Android's **AccessibilityService API** strictly to:
1. **Read on-screen UI hierarchy, visible text, and take on-demand screenshots (`takeScreenshot`)** so your authorized AI assistant can understand the current screen (detected one-time codes are blacked out by default, detected password fields are always blacked out, and protected apps or lock-screen states are always refused); and
2. **Perform user-requested touch gestures and navigation actions** (tap, swipe, scroll, text input, back, home) on your behalf.

### Privacy & User Control Commitments
- **Zero-storage relay**: The official shared relay forwards requests in real time over encrypted TLS/WSS connections (in the standard mode the relay can read them in transit; enable E2EE so it cannot) and does **not** store screen content, screenshots, notifications, SMS, or UI trees.
- **Built-in sensitive app protection**: Password fields and user-configured Protected Apps (such as banking, authenticator, and password manager apps) are blocked from AI inspection and interaction. Apps are auto-matched by package-name keywords, so apps whose package names do not match must be added manually by you.
- **Explicit user consent & instant revocation**: The service is off by default, requires manual opt-in in Android Settings, and can be paused with one tap inside the app or revoked anytime in system settings.
- **No covert call recording or deceptive behavior**: PalmRelay never uses AccessibilityService for remote call audio recording, never prevents users from disabling or uninstalling the app, and never performs unauthorized settings changes.
