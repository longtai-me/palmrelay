# Third-Party Notices

PalmRelay includes or depends on the following open-source components:

## Android App (`app/`)

1. **OkHttp (`com.squareup.okhttp3:okhttp:4.12.0`)**
   - License: Apache License 2.0
   - Copyright: Square, Inc.

2. **Bouncy Castle (`org.bouncycastle:bcpkix-jdk15to18:1.81`)**
   - License: MIT-style Bouncy Castle License
   - Copyright: The Legion of the Bouncy Castle Inc.

3. **AndroidHiddenApiBypass (`org.lsposed.hiddenapibypass:hiddenapibypass:6.1`)**
   - License: Apache License 2.0
   - Copyright: LSPosed Contributors

4. **libadb-android (`com.github.MuntashirAkon:libadb-android:3.1.1`) & spake2-java (`com.github.MuntashirAkon.spake2-java:spake2-java:3.0.0`)**
   - Upstream repositories: `github.com/MuntashirAkon/libadb-android`, `github.com/MuntashirAkon/spake2-java`
   - License note: Check upstream license terms (GPL-3.0-or-later / Apache-2.0 dual-licensing headers where applicable) before making binary or public distributions.

5. **AndroidX Credentials (`androidx.credentials:credentials:1.3.0`, `androidx.credentials:credentials-play-services-auth:1.3.0`)**
   - License: Apache License 2.0
   - Copyright: The Android Open Source Project
   - Note: `credentials-play-services-auth` pulls in Google Play services Auth (`com.google.android.gms:play-services-auth`), which is distributed under the Android Software Development Kit License, not an open-source license.

## Python Relay (`relay/`)

1. **Model Context Protocol Python SDK (`mcp`)** — MIT License
2. **Uvicorn (`uvicorn`) & Starlette (`starlette`)** — BSD-3-Clause License
3. **Cryptography (`cryptography`)** — Apache License 2.0 or BSD-3-Clause License
