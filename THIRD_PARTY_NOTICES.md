# Third-Party Notices

PalmRelay includes or depends on the following open-source components. All bundled Android App dependencies are licensed under permissive licenses (Apache-2.0, MIT-style Bouncy Castle License); no GPL/LGPL libraries are linked into the Android App.

## Android App (APK)

1. **OkHttp (`com.squareup.okhttp3:okhttp:4.12.0`) & Okio (`com.squareup.okio:okio`)**
   - License: Apache License 2.0
   - Copyright: Square, Inc.

2. **Bouncy Castle (`org.bouncycastle:bcpkix-jdk15to18:1.81`, `bcprov-jdk15to18`, `bcutil-jdk15to18`)**
   - License: MIT-style Bouncy Castle License
   - Copyright: The Legion of the Bouncy Castle Inc.

3. **AndroidHiddenApiBypass (`org.lsposed.hiddenapibypass:hiddenapibypass:6.1`)**
   - License: Apache License 2.0
   - Copyright: LSPosed Contributors

4. **Kotlin Standard Library (`org.jetbrains.kotlin:kotlin-stdlib`) & Kotlinx Coroutines**
   - License: Apache License 2.0
   - Copyright: JetBrains s.r.o.

5. **AndroidX Credentials (`androidx.credentials:credentials:1.3.0`, `androidx.credentials:credentials-play-services-auth:1.3.0`) & AndroidX Core/Annotation Libraries**
   - License: Apache License 2.0
   - Copyright: The Android Open Source Project
   - Note: `credentials-play-services-auth` integrates with Google Play services Auth (`com.google.android.gms:play-services-auth`), which is distributed under the Android Software Development Kit License, not an open-source license.

6. **Built-in ADB & SPAKE25519 Protocol Support**
   - Clean-room pure-Kotlin implementation (`AdbClient.kt`, `Spake25519.kt`) written against the public AOSP `packages/modules/adb` and BoringSSL `spake25519` protocol specifications (both Apache License 2.0).

## Python Relay (`relay/`)

1. **Model Context Protocol Python SDK (`mcp`)** — MIT License
2. **Uvicorn (`uvicorn`) & Starlette (`starlette`)** — BSD-3-Clause License
3. **Cryptography (`cryptography`)** — Apache License 2.0 or BSD-3-Clause License
4. **HTTPX (`httpx`)** — BSD-3-Clause License
5. **Transitive Python packages** (`pydantic`, `anyio`, `websockets`, `httptools`, `uvloop`, `PyYAML`, `python-dotenv`, `watchfiles`, `sse-starlette`) — MIT / BSD / Apache-2.0 Licenses
