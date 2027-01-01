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
   - Clean-room pure-Kotlin implementation written against the public AOSP `packages/modules/adb` and BoringSSL `spake25519` protocol specifications (both Apache License 2.0) and the X.509/DER (RFC 5280) format. No third-party cryptography library is linked into the APK.

6. **Material Design icons (Google)**
   - License: Apache License 2.0
   - Copyright: Google LLC
   - Note: the app's vector icons (`ic_m3_*`) use path data from Google's Material Design icons (https://github.com/google/material-design-icons).

## Python Relay (`relay/`)

1. **Model Context Protocol Python SDK (`mcp`)** — MIT License
2. **Uvicorn (`uvicorn`) & Starlette (`starlette`)** — BSD-3-Clause License
3. **Cryptography (`cryptography`)** — Apache License 2.0 or BSD-3-Clause License
4. **HTTPX (`httpx`)** — BSD-3-Clause License
5. **Other Python packages installed with the above** (versions are not pinned, so the exact set is whatever `pip` resolves; this is the set on Linux and macOS):
   - MIT License: `annotated-types`, `anyio`, `attrs`, `h11`, `httptools`, `jsonschema`, `jsonschema-specifications`, `mcp-types`, `pydantic`, `pydantic-core`, `PyJWT`, `PyYAML`, `referencing`, `rpds-py`, `truststore`, `typing-inspection`, `watchfiles`
   - MIT License or Apache License 2.0: `uvloop`
   - MIT No Attribution License (MIT-0): `cffi`
   - BSD-3-Clause License: `click`, `httpcore`, `httpcore2`, `httpx2`, `idna`, `pycparser`, `python-dotenv`, `sse-starlette`, `websockets`
   - Apache License 2.0: `opentelemetry-api`, `python-multipart`
   - Mozilla Public License 2.0: `certifi`
   - Python Software Foundation License 2.0: `typing-extensions`
6. **Hardware security key attestation certificates (`relay/fido-roots.pem`)** — root and intermediate CA certificates of hardware security key makers, collected from the FIDO Alliance Metadata Service (MDS3) and the Yubico PKI, as the file's header states.
