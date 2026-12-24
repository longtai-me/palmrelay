# Third-Party Notices

PalmRelay includes or depends on the following components (Python relay version constraints are defined in `relay/requirements.txt`). All bundled open-source Android App dependencies are licensed under permissive licenses (Apache-2.0); no GPL/LGPL libraries are linked into the Android App. Google Play services Auth (integrated via AndroidX Credentials, item 4 below) is distributed under the Android Software Development Kit License.

## Android App (APK)

1. **OkHttp (`com.squareup.okhttp3:okhttp`) & Okio (`com.squareup.okio:okio`)**
   - License: Apache License 2.0
   - Copyright: Square, Inc.

2. **AndroidHiddenApiBypass (`org.lsposed.hiddenapibypass:hiddenapibypass`)**
   - License: Apache License 2.0
   - Copyright: LSPosed Contributors

3. **Kotlin Standard Library (`org.jetbrains.kotlin:kotlin-stdlib`) & Kotlinx Coroutines**
   - License: Apache License 2.0
   - Copyright: JetBrains s.r.o.

4. **AndroidX Credentials (`androidx.credentials:credentials`, `androidx.credentials:credentials-play-services-auth`) & AndroidX Core/Annotation Libraries**
   - License: Apache License 2.0
   - Copyright: The Android Open Source Project
   - Note: `credentials-play-services-auth` integrates with Google Play services Auth (`com.google.android.gms:play-services-auth`), which is distributed under the Android Software Development Kit License, not an open-source license.

5. **Built-in ADB, SPAKE25519 & X.509 Certificate Support**
   - Clean-room pure-Kotlin implementation (`AdbClient.kt`, `Spake25519.kt`, `X509Gen.kt`) written against the public AOSP `packages/modules/adb` and BoringSSL `spake25519` protocol specifications (both Apache License 2.0) and the X.509/DER (RFC 5280) format. No third-party cryptography library is linked into the APK.

## Python Relay (`relay/`)

1. **Model Context Protocol Python SDK (`mcp`)** — MIT License
2. **Uvicorn (`uvicorn`) & Starlette (`starlette`)** — BSD-3-Clause License
3. **Cryptography (`cryptography`)** — Apache License 2.0 or BSD-3-Clause License
4. **HTTPX (`httpx`)** — BSD-3-Clause License
5. **Transitive Python packages** (`pydantic`, `anyio`, `websockets`, `httptools`, `uvloop`, `PyYAML`, `python-dotenv`, `watchfiles`, `sse-starlette`) — MIT / BSD / Apache-2.0 Licenses
