# Privacy Policy (English)

> This is an English translation of the [Chinese privacy policy](./PRIVACY_POLICY.md). If the two differ, the Chinese version prevails.

**Last updated**: December 31, 2026  
**Applies to**: the PalmRelay Android app (package `org.palmrelay`), the official shared relay at `https://palmrelay.org`, and its web console.

We take your privacy seriously. This policy explains what data we collect when you use PalmRelay, why we collect it, how we protect it, and the rights you have over your personal data.

---

## 1. Core design: a relay that stores no content, with optional end-to-end encryption (E2EE)

The official PalmRelay shared relay forwards data in real time and stores no content:
- It **does not store** your screenshots, screen recordings, on-screen text, notification content, SMS content, call logs, clipboard content, contacts or GPS location: apart from the buffering the next two points describe, none of it is written to a database or disk.
- **Standard remote MCP mode**: this data is sent from your phone to an AI agent over an encrypted connection (TLS/WSS) only when an AI agent you have authorized calls the matching tool. The relay keeps no copy. The one exception is notification events: while the "Notifications (read & dismiss)" permission group is set to "Always allow" and "Require E2EE only" is off, the phone sends each new notification from an allowlisted app to the relay as it arrives, so that an AI can wait for new notifications (`wait_for_notifications`). The relay holds at most the 60 most recent of these per account (max 512 KB, with the device ID and name) in memory only and never writes them to a database or disk. They are cleared when the phone is paused, that permission group is no longer set to "Always allow", or "Require E2EE only" is turned on (that phone's events); when one phone is removed, switched to standby or paired again (that phone's events); when one or all AI grants, tokens or MCP links are revoked, a link is replaced with a new one, or an expiry is set on a token or link (all of the account's events; AIs that remain authorized only receive what arrives afterwards); when the account has no phone connected; when the relay disconnects all of the account's phones (for example a password change or reset, a plan change, account deletion); and when the relay process restarts or frees its memory.
- **Blind-relay E2EE mode (optional, for local AI clients)**: if you use a local AI client (Claude Desktop, Cursor, a CLI, etc.) and turn on end-to-end encryption on the phone (with the local `local_proxy.py`), all of the above is encrypted with `AES-256-GCM` before it leaves the phone. The keys exist only on your phone and your computer; the official relay forwards ciphertext blindly and **cannot decrypt or view any content**. To support brief reconnect catch-up for the local proxy, the official relay temporarily buffers up to 60 opaque encrypted notification envelopes (max 512 KB, with device ID and name); depending on the relay node the account is connected through, they are kept in Durable Object storage or in that node's memory. They are cleared when the phone is paused or its "Notifications (read & dismiss)" permission group is no longer set to "Always allow" (that phone's envelopes); when the account has no phone connected; and when the relay disconnects all of the account's phones (for example a password change or reset, a plan change, account deletion). Revoking one or all AI grants, tokens or MCP links, replacing a link with a new one, or setting an expiry on a token or link closes the affected AI connections and clears all of the account's buffered envelopes; AIs that remain authorized only receive what arrives afterwards. Removing one phone, switching it to standby or pairing it again clears that phone's envelopes. Newer events also replace the oldest envelopes.

---

## 2. Data we collect and store

### 2.1 Account and security data (stored in the official relay database)
- **Email address**: to identify your account, send registration codes, sign-in and security-key notices, billing/subscription reminders, and essential onboarding or promotional-grant service notices.
- **Password hash**: the official relay stores a salted `Argon2id` hash (`m=19456 KiB, t=2, p=1`); the self-hosted open-source relay uses salted `scrypt`. We cannot recover your plain-text password.
- **Multi-factor credentials (optional)**: if you add them, your TOTP secret encrypted with `AES-GCM` and/or the public key and signature counter of your hardware Passkey.
- **Device pairing information**: a device ID derived as a one-way `SHA-256` hash of Android's app-scoped `ANDROID_ID` (falling back to a random UUID if unavailable, used solely to prevent duplicate device records on reinstall), the device name you choose, a `SHA-256` hash of the device token, active/standby state, last connection time, and the app version code (`app_version_code`, reported on connect solely for compatibility checks and version-targeted security notices).
- **AI authorization and link records**: for OAuth grants, the client name, callback domain and expiry; for tokens you create manually, the token name and its `SHA-256` hash (the plain-text token is not stored); and for primary/extra MCP links, the link name, slug and expiry.
- **Subscription, payment and reset-voucher records**: plan, monthly or yearly billing, amount, expiry, the NewebPay order number, recurring-payment mandate number, each charge's transaction number, time and amount, and your available usage reset-voucher count. Card number, expiry date and security code are handled directly by NewebPay; we never receive or store them.
- **Update and dynamic safety config checks**: the official Android app periodically queries `https://palmrelay.org/api/app/version` (falling back to `api.github.com` only if the official endpoint is unreachable) and `https://palmrelay.org/api/app/config` for release metadata, additive protected-app / OTP masking rules, and service announcements. Neither request includes account credentials or personal phone content. When connected to a self-hosted relay with "Check for updates automatically" turned off, the app skips these background checks.
- **Usage and operational telemetry**: each account's rolling 24-hour window usage counters (tool calls and transfer volume, used internally to enforce fair-use allowances and display a percentage) and the window start time (after the window ends they no longer count; the values stay at most until the next use opens a new window and overwrites them, or until you use a usage reset voucher or delete your account), plus aggregate tool-call, transfer, and node health metrics without account or phone content (kept for up to 90 days for capacity planning and anomaly detection). Our relay code also writes its own error diagnostic and operational logs (which may include account or order identifiers). Where the relay code runs on Cloudflare, these logs are deleted automatically under the provider's default retention period, and the provider may attach request metadata to them; where it runs on servers we manage ourselves, they are kept on that server (under a small size cap, and overwritten as they rotate) and in its periodic disk snapshots. The servers we manage ourselves keep no access log of each request; connection logs that the infrastructure providers produce by default are deleted under their default retention periods.
- **Security audit records**: timestamps and source IP addresses of events such as sign-ins, device pairing or switching, and token creation or revocation, used to prevent brute-force attacks and unusual sign-ins.

### 2.2 Data stored only on your phone
- Your preferences, notification allowlist, protected-app list, local notification history for allowlisted apps (off by default on new installs from 1.2.19, saved only after you turn it on; upgrades from earlier versions keep their existing setting; encrypted per entry with Android Keystore `AES-256-GCM`), recent tool-call log, and local credentials protected with Android Keystore (pairing token, E2EE master key, MCP URL, built-in ADB private key, and any third-party LLM API key you optionally enter for "Direct AI (BYOK)") are stored only on your phone and excluded from system cloud backups.

### 2.3 Device name sent to the AI
- Each tool-call result includes the name of the phone that performed it (the device name you set in the app), so an AI working with an account that has several phones can tell them apart. Do not put information in the device name that you do not want the AI to see.

### 2.4 Website analytics, cookies and browser local storage
**Website analytics**: the public pages of the website (home, docs, guides, tools reference, comparison and trust pages) load Cloudflare Web Analytics so that we can see how many times each page is viewed, which address visitors came from, and how fast pages load. Your browser sends the address of the page, the referring address and load-performance figures to Cloudflare, which also derives aggregate figures by country or region, device type, browser and operating system. It uses no cookies or `localStorage`, does not identify individuals by IP address or browser characteristics, and is not used for advertising. The web console, the AI authorization page and every API do not load it, and neither does the phone app.

**Cookies and local storage**: the website and web console use only the cookies they need to work, and no advertising or cross-site tracking cookies:
- `pr_lang`: written only when you switch the site language by hand, to remember your choice; kept for 1 year.
- `__Host-pmcp_sess`: the sign-in session written when you sign in to the web console or the AI authorization page; kept for up to 7 days and cleared at once when you sign out; set with `HttpOnly`, `Secure` and `SameSite=Lax`.
- The web console also remembers its interface language in browser `localStorage`; this stays in your browser.
- The site is served through Cloudflare's network. Cloudflare runs bot detection on pages such as the web console and the authorization page and may set its own security cookies such as `cf_clearance` as a result; their lifetime follows Cloudflare's settings.

---

## 3. How sensitive permissions are used

Unless a row says otherwise, the app uses the following permissions only after you turn them on in Android settings, and only when an AI you have explicitly authorized calls a tool:

| Android permission / service | Purpose | Where the data goes |
|---|---|---|
| **Accessibility service (AccessibilityService)** | Reads the structure of the current screen and taps, swipes and types on your behalf; automatically skips the "protected apps" you set and password fields. | Sent in real time only to the AI you authorized; the relay does not store it. |
| **Notification access (NotificationListener)** | Reads notifications only from the apps you tick in the "notification allowlist", and by default masks common one-time codes (OTP) to reduce the risk of leaks (you can choose to show them). | Sent in real time only to the AI you authorized; the relay does not store it (Section 1 describes how notification events are buffered). |
| **Notification history (stored on your phone)** | Notifications from allowlisted apps are encrypted with Android Keystore and saved in the app's private storage on your phone, so the AI can still read them after they are cleared. Notifications from protected apps and apps not on the allowlist are never saved. | Kept only on your phone: not uploaded to the relay and excluded from backups; sent in real time to the AI you authorized only when it reads them. From 1.2.19 it is off by default on new installs: you turn it on in the app and choose how long entries are kept. Upgrades from earlier versions keep their existing switch and retention. You can turn it off and delete it at any time. |
| **Display over other apps (`SYSTEM_ALERT_WINDOW`)** | Optional: used only if you enable "Auto-popup confirmation" in settings so the background relay service can open the on-phone confirmation screen directly when an AI requests a sensitive action (otherwise shown as a notification). | Local confirmation UI only; never sent to the official relay. |
| **Built-in keyboard (`PalmRelayIme` / `BIND_INPUT_METHOD`)** | Optional: when enabled in Android settings, commits AI-requested text (including CJK/Unicode) cleanly into focused non-password fields in apps where accessibility `setText` is unsupported. Never logs your typing and refuses password fields and protected apps. | Runs locally only when an AI invokes text entry; never records or uploads keystrokes. |
| **Voice input (the microphone button on the "Direct AI" screen)** | Optional, one of two ways. (1) By default: only when you tap the microphone button, the phone's own speech recognition screen opens and turns what you say into text in the input box. (2) From 1.2.20, only if you choose Gemini in Direct AI settings and tick "Let Gemini hear my voice": PalmRelay records only after you tap the microphone button and stops when you stop talking (at most 30 seconds); Gemini writes it down and the text is sent. The reply to a spoken request is read aloud by the phone. This way needs the microphone permission (`RECORD_AUDIO`), asked the first time you use it. | (1) PalmRelay does not record audio itself and does not store or send your voice audio. The audio is handled by the speech recognition service on your phone (on most devices this is provided by Google); whether it is uploaded to that provider's servers depends on that service and its settings and is governed by its privacy policy. The recognized text only fills the input box and is sent, only after you confirm it, to the third-party LLM service you chose (see Section 4). (2) The recording is kept only in the phone's memory, sent directly from the phone to Google's Gemini API with your own key to be written down (bypassing the official PalmRelay relay), and deleted once it is sent or discarded; it is governed by Google's privacy policy (see Section 4). The text is sent without you confirming it first. PalmRelay never records in the background and never starts recording on its own when the screen opens or the digital assistant wakes it. Replies read aloud may include messages or codes from the phone. |
| **Digital assistant entry point (`ACTION_ASSIST`)** | Optional: only when you explicitly set PalmRelay as the device's default digital assistant, a long press of Power or the assistant gesture opens the "Direct AI" screen. | Opens a local screen only; no background audio listening and no data sent to the official relay. While PalmRelay is the default assistant, Android also grants it permission to read and send SMS, read the call log and display over other apps. When you pick another assistant, Android takes back what it granted this way; permissions you had already turned on yourself stay on. What the AI may use is still decided by the in-app permission settings. |
| **Screen capture (MediaProjection)** | Used only for screen recording: each time an AI asks to record, you must agree by tapping on the phone. Screenshots are taken through the accessibility service and do not need screen sharing. | Sent in real time only to the AI you authorized; the relay does not store it. |
| **App installation & updates** | Used for in-app update verification and installation (including optional user-enabled automatic updates via `UPDATE_PACKAGES_WITHOUT_USER_ACTION` to avoid repeated system prompts), and for installing APKs when you explicitly allow the "System" permission group. | Verified and installed locally on your device; no phone content is uploaded to the relay. |
| **SMS / Phone** | Looks up messages and calls. Sending an SMS or placing a call follows your setting for that permission group: with "Ask first" you must tap "Allow" on the phone (on that prompt you can choose to stop being asked for the same number for one hour or for good, and can revoke this in the app at any time); with "Always allow" it happens directly (the app explains this when you choose it). | Sent in real time only to the AI you authorized; the relay does not store it. |
| **NFC and USB host (`NFC` / USB host)** | Optional: only after you turn on "Use Passkey touch instead of tapping Allow" and bind a hardware security key, used to approve a sensitive action an AI asked for by tapping a FIDO2 security key over NFC or connecting it over USB-C. NFC taps are received only while a request is waiting; over USB it looks only for devices with the interface of a FIDO security key, after you authorize it in the app and Android asks per device. | The signature the key produces is sent to the relay to verify that approval; cards that are not FIDO keys are ignored. |
| **Clipboard / contacts / location / files** | Read or written only when an AI calls the matching tool and the permission allows it. | Sent in real time only to the AI you authorized; the relay does not store it. |
| **Calendar (`READ_CALENDAR` / `WRITE_CALENDAR`)** | Only when an AI calls the matching tool and the permission allows it: looks up calendar events (title, time, location and the calendar they belong to) or adds an event. | Sent in real time only to the AI you authorized; the relay does not store it. |
| **Sensors and physical activity recognition (`ACTIVITY_RECOGNITION`)** | Only when an AI calls the matching tool and the permission allows it: reads the current values of the phone's sensors (for example acceleration, light, proximity, air pressure, magnetic field); the step count needs the physical activity permission. | Sent in real time only to the AI you authorized; the relay does not store it. |
| **Usage access (`PACKAGE_USAGE_STATS`)** | Only when an AI calls the matching tool and the permission allows it: used to total each app's network traffic (upload and download) over a chosen period. You turn on "Usage access" in Android settings yourself. | Sent in real time only to the AI you authorized; the relay does not store it. |
| **Network information (`ACCESS_NETWORK_STATE`)** | When an AI calls the matching tool and the permission allows it: reports the current connection type, whether it is metered, the estimated bandwidth, the phone's local IP addresses and its DNS servers. This is a normal permission granted at install; the app also uses it to know whether a network is available, to keep its connection to the relay. | Sent in real time only to the AI you authorized; the relay does not store it. |

For more on the accessibility service, see the [accessibility service and sensitive permission disclosure](./ACCESSIBILITY_DISCLOSURE.md).

---

## 4. Sharing and third-party services

We **never sell, rent or trade** your personal data. Data is sent to third parties only in these necessary cases:
1. **AI agent platforms you authorize** (such as Claude, ChatGPT or Gemini): once you connect one through OAuth or a token, tool results from your phone are sent to that platform and are governed by its privacy policy. If you use the optional in-app **"Direct AI (BYOK)"** feature, the app sends your prompts and matching local tool results directly from your phone to the third-party LLM endpoint you configured using your Keystore-stored API key (bypassing the official PalmRelay relay), governed by that provider's privacy policy. If you also turn on "Let Gemini hear my voice", the voice clip recorded after you tap the microphone button is sent the same way, directly to Gemini, to be written down.
2. **NewebPay (藍新科技股份有限公司)**: processes card payments and recurring charges for paid plans. We send only the order number, plan name, amount and your email address; you enter card details directly on NewebPay's payment page.
3. **Infrastructure providers**: Cloudflare's global network and Google Cloud (US region) provide compute, storage, email delivery, and relay routing. Traffic is dynamically routed and failed over across these providers based on plan, load, capacity quotas, and availability. Regardless of which node forwards a connection, the same TLS/WSS encryption, zero-content-storage policy, and optional E2EE blind-relay guarantees apply. Page-view analytics for the public website pages are also processed by Cloudflare (Web Analytics); see Section 2.4. These providers process data only on our instructions.
4. **Encrypted backups**: the account database is backed up once a week. Each backup is encrypted, before it leaves the server, with an `age` (X25519) public key whose private key only the operator holds, and is stored on the official host (Google Cloud) and in the operator's Google Drive; the providers cannot read the backups. Disk snapshots of the servers we manage ourselves are also stored on Google Cloud (US region); the snapshots themselves carry only Google Cloud's default encryption, not the key above (the encrypted backup files in them stay encrypted with it). Section 6 says how long they are kept.
5. **Legal requirements**: we disclose the necessary account or audit records when required by law, court order or a lawful request from a competent authority.

---

## 5. Security measures

- All traffic is encrypted with HTTPS/WSS (TLS). Local AI clients can also use a blind-relay mode with `HKDF-SHA256 + AES-256-GCM` end-to-end encryption, so the relay cannot access any plain-text content.
- Passwords are salted and hashed (`Argon2id` on the official relay, `scrypt` on the self-hosted open-source relay), TOTP secrets are encrypted with `AES-GCM`, and only `SHA-256` hashes of tokens are stored.
- Sensitive credentials on Android are protected with Android Keystore; code and confirmation screens use `FLAG_SECURE` against screenshots/recording, and `setHideOverlayWindows(true)` plus `filterTouchesWhenObscured` against overlay tap-jacking.
- Server containers run with least privilege, a read-only file system and separated database permissions.
- The backup job holds only a read-only access key, and backups are encrypted with a public key before being written to disk or uploaded.

---

## 6. Lawful bases, international transfers, retention and your rights

**Lawful bases for processing (GDPR Art. 6)**:
- **Contract performance**: providing account registration, device pairing, relay routing and paid subscription management;
- **Legitimate interests**: securing accounts, rate-limiting, preventing abuse, keeping security audit logs, and understanding overall views and load times of the public website pages (aggregate, cookieless analytics);
- **Legal obligation**: retaining required payment and billing records under tax and accounting laws.

**International data transfers**: the official relay processes account and connection data via Cloudflare's global network and Google Cloud (US region), relying on Standard Contractual Clauses (SCCs) or equivalent safeguards provided by those processors.

Under applicable laws such as Taiwan's Personal Data Protection Act, the EU GDPR and the US CCPA, you have the following rights:
- **Access, rectification, restriction, objection and portability**: you can view and manage your paired devices, authorized AIs, subscription status and security keys in the app or web console, and email us to request rectification, restriction, objection to processing, or a portable export of your account data.
- **Revocation and deletion**: in the Android app ("Connection" to revoke AI grants, "Sign-in management" to delete the account) or the web console (`https://palmrelay.org/console`), you can revoke one or all AI grants, remove paired phones, or **permanently delete your account and all related data yourself, immediately** (after password verification, plus TOTP or hardware Passkey verification if you have set them up).
- **Right to complain**: if you believe our processing violates applicable data protection law, you have the right to lodge a complaint with your local supervisory authority.
- **Full control by self-hosting**: if you do not want any account data on the official relay, you can run the open-source relay yourself and decide where data is kept.

**Retention periods**:
- When you delete your account, your personal and account-linked records are removed from the production database at once; however, to prevent duplicate claims of promotional/launch grants or abuse of free resources, the system may retain a one-way `SHA-256` hash of the email address (pseudonymized data; it contains no plain-text email or personal content). Earlier encrypted backups are deleted automatically after at most 60 days (disk snapshots aside; see below), and the database provider's restore points are kept for at most 30 days.
- Anonymous aggregate tool, traffic, and node health telemetry without account or phone content is kept for at most 90 days.
- Error diagnostic and operational logs written by our relay code: on Cloudflare, deleted automatically under the provider's default retention period; on servers we manage ourselves, overwritten by rotation under a small size cap (by size, not by age).
- The servers we manage ourselves take a disk snapshot once a week, and each snapshot is deleted automatically after about two weeks. A snapshot holds what was on the server when it was taken (including the logs, encrypted backup files, usage counters and aggregate metrics above), so data kept on these servers can remain in a snapshot for about two weeks after the retention period this policy gives for it ends, or after it is deleted. If a server's disk itself is deleted, its existing snapshots are kept for recovery until we delete them by hand.
- Website analytics are held by Cloudflare: unsampled data for 7 days, after which only sampled aggregate data remains, viewable for the most recent 6 months.
- Payment and charge records are kept for the period required by tax and accounting law.
- Security audit records on the official relay are kept for at most 180 days and deleted automatically; they are deleted at once when you delete your account.

If you cannot sign in and need help deleting your account or exercising your data rights, contact the PalmRelay project operator/maintainer at `support@palmrelay.org` or through the GitHub project page. We will complete the request within 30 days after verifying your identity.

---

## 7. Children's privacy

The service is not designed for children under 13 (or the digital age of consent where you live), and we do not knowingly collect children's personal data. If we learn that we have collected such data by mistake, tell us and we will delete it at once.

---

## 8. Changes to this policy

We may update this policy for new features or changes in law, and will update the date at the top. We will announce significant changes in the app or on the website.
