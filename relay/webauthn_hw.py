"""Hardware-only WebAuthn / FIDO2 Passkey verification (attestation + touch-only UV=discouraged).

Requirements enforced:
1. Only hardware security keys are accepted:
   - authenticatorAttachment = "cross-platform"
   - attestation = "direct"
   - fmt="none" and self-attestation (missing x5c) are strictly rejected.
   - Multi-device cloud-synced passkeys (Backup Eligible flag BE=1, bit 3 of authData flags) are rejected.
   - Known software/platform authenticator AAGUIDs are rejected.
   - X.509 attestation signature (`packed` or `fido-u2f`) is cryptographically verified AND must chain
     to a configured trusted hardware authenticator root CA (fail-closed if untrusted).
2. Touch-only, NO PIN:
   - residentKey = "discouraged", userVerification = "discouraged"
   - Physical user presence touch bit (UP, bit 0 = 0x01) is required on both registration and assertion;
     UV bit (0x04) is NOT required so keys never prompt for a PIN.
"""
import base64, hashlib, hmac, json, logging, os, secrets, struct, threading, time
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

# Well-known cloud/software passkey manager AAGUIDs (blocked in addition to BE=1 and x5c root checks)
BLOCKED_SOFTWARE_AAGUIDS = {
    bytes.fromhex("fbfc3007154e4ecc8c0b6e020557d7bd"),  # iCloud Keychain
    bytes.fromhex("ea9b8d664d011d213ce4b6b48cb575d4"),  # Google Password Manager
    bytes.fromhex("adce000235bcc60a648b0b25f1f05503"),  # Chrome on Mac
    bytes.fromhex("08987058cadc4b81b6e130de50dcbe96"),  # Windows Hello
    bytes.fromhex("bada5566a7aa401fbbd0a5219d55a42c"),  # 1Password
    bytes.fromhex("d548826e79b4db40a3d811116f7e8349"),  # Bitwarden
    bytes.fromhex("531126d6e717415c93203d9aa6981239"),  # Dashlane
    bytes(16),                                          # All-zero AAGUID (generic unattested / software)
}

FIDO_AAGUID_EXT_OID = x509.ObjectIdentifier("1.3.6.1.4.1.45724.1.1.4")


def parse_android_cert_fingerprints(raw: str) -> list[tuple[str, str]]:
    """Parses comma-separated SHA-256 cert fingerprints ('AA:BB:...' or 64-hex) into
    [(colon_upper_fp, 'android:apk-key-hash:<b64u>'), ...]."""
    out: list[tuple[str, str]] = []
    for item in (raw or "").split(","):
        cleaned = item.strip().replace(":", "").replace(" ", "")
        if not cleaned:
            continue
        if len(cleaned) != 64 or any(c not in "0123456789abcdefABCDEF" for c in cleaned):
            raise ValueError(f"invalid ANDROID_CERT_SHA256 fingerprint: {item!r}")
        digest = bytes.fromhex(cleaned)
        colon_fp = ":".join(f"{b:02X}" for b in digest)
        apk_origin = f"android:apk-key-hash:{b64u_encode(digest)}"
        out.append((colon_fp, apk_origin))
    return out


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(s: str) -> bytes:
    if not isinstance(s, str) or not s:
        raise ValueError("invalid base64url string")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


# ---------- Bounded RFC 8949 CBOR decoder ----------

def cbor_decode(data: bytes, max_depth: int = 8) -> object:
    if len(data) > 65536:
        raise ValueError("CBOR payload too large")
    val, idx = _cbor_item(memoryview(data), 0, 0, max_depth)
    if idx != len(data):
        raise ValueError("trailing bytes after CBOR payload")
    return val


def _cbor_uint(buf: memoryview, pos: int, info: int) -> tuple[int, int]:
    if info < 24:
        return info, pos
    if info == 24:
        if pos + 1 > len(buf):
            raise ValueError("CBOR truncated")
        return buf[pos], pos + 1
    if info == 25:
        if pos + 2 > len(buf):
            raise ValueError("CBOR truncated")
        return struct.unpack_from(">H", buf, pos)[0], pos + 2
    if info == 26:
        if pos + 4 > len(buf):
            raise ValueError("CBOR truncated")
        return struct.unpack_from(">I", buf, pos)[0], pos + 4
    if info == 27:
        if pos + 8 > len(buf):
            raise ValueError("CBOR truncated")
        return struct.unpack_from(">Q", buf, pos)[0], pos + 8
    raise ValueError(f"unsupported CBOR additional info: {info}")


def _cbor_item(buf: memoryview, pos: int, depth: int, max_depth: int) -> tuple[object, int]:
    if depth > max_depth or pos >= len(buf):
        raise ValueError("CBOR truncated or too deep")
    initial = buf[pos]
    pos += 1
    major = initial >> 5
    info = initial & 0x1F
    if major == 0:
        return _cbor_uint(buf, pos, info)
    if major == 1:
        n, pos = _cbor_uint(buf, pos, info)
        return -1 - n, pos
    if major == 2:
        n, pos = _cbor_uint(buf, pos, info)
        if pos + n > len(buf):
            raise ValueError("CBOR byte string out of bounds")
        return bytes(buf[pos:pos + n]), pos + n
    if major == 3:
        n, pos = _cbor_uint(buf, pos, info)
        if pos + n > len(buf):
            raise ValueError("CBOR text string out of bounds")
        return bytes(buf[pos:pos + n]).decode("utf-8"), pos + n
    if major == 4:
        n, pos = _cbor_uint(buf, pos, info)
        if n > 256:
            raise ValueError("CBOR array too large")
        arr = []
        for _ in range(n):
            item, pos = _cbor_item(buf, pos, depth + 1, max_depth)
            arr.append(item)
        return arr, pos
    if major == 5:
        n, pos = _cbor_uint(buf, pos, info)
        if n > 256:
            raise ValueError("CBOR map too large")
        mp = {}
        for _ in range(n):
            k, pos = _cbor_item(buf, pos, depth + 1, max_depth)
            v, pos = _cbor_item(buf, pos, depth + 1, max_depth)
            try:
                mp[k] = v
            except TypeError as exc:
                raise ValueError("CBOR map key is not hashable") from exc
        return mp, pos
    if major == 7:
        if info == 20:
            return False, pos
        if info == 21:
            return True, pos
        if info == 22:
            return None, pos
    raise ValueError(f"unsupported CBOR major type: {major}")


def cose_key_to_public_key(cose: dict) -> tuple[object, int, bytes]:
    """Converts COSE_Key dict to a cryptography PublicKey, alg id, and uncompressed EC bytes (if EC2)."""
    if not isinstance(cose, dict):
        raise ValueError("COSE key must be a map")
    kty = cose.get(1)
    alg = cose.get(3)
    if kty == 2 and alg == -7 and cose.get(-1) == 1:  # EC2 P-256 ES256
        x = cose.get(-2)
        y = cose.get(-3)
        if not isinstance(x, bytes) or not isinstance(y, bytes) or len(x) != 32 or len(y) != 32:
            raise ValueError("invalid P-256 coordinates")
        uncompressed = b"\x04" + x + y
        pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), uncompressed)
        return pub, -7, uncompressed
    if kty == 1 and alg == -8 and cose.get(-1) == 6:  # OKP Ed25519 EdDSA
        x = cose.get(-2)
        if not isinstance(x, bytes) or len(x) != 32:
            raise ValueError("invalid Ed25519 key")
        return ed25519.Ed25519PublicKey.from_public_bytes(x), -8, b""
    if kty == 3 and alg == -257:  # RSA RS256
        n = cose.get(-1)
        e = cose.get(-2)
        if not isinstance(n, bytes) or not isinstance(e, bytes) or len(n) < 256:
            raise ValueError("invalid RSA modulus/exponent")
        nums = rsa.RSAPublicNumbers(int.from_bytes(e, "big"), int.from_bytes(n, "big"))
        return nums.public_key(), -257, b""
    raise ValueError(f"unsupported COSE key type/alg: kty={kty} alg={alg}")


def verify_signature(pub_key, alg: int, signature: bytes, signed_data: bytes) -> None:
    try:
        if isinstance(pub_key, ec.EllipticCurvePublicKey) and alg in (-7, -35, -36):
            h = {-7: hashes.SHA256(), -35: hashes.SHA384(), -36: hashes.SHA512()}[alg]
            pub_key.verify(signature, signed_data, ec.ECDSA(h))
        elif isinstance(pub_key, ed25519.Ed25519PublicKey) and alg == -8:
            pub_key.verify(signature, signed_data)
        elif isinstance(pub_key, rsa.RSAPublicKey) and alg == -257:
            pub_key.verify(signature, signed_data, padding.PKCS1v15(), hashes.SHA256())
        else:
            raise ValueError("unsupported public key algorithm")
    except InvalidSignature:
        raise ValueError("invalid WebAuthn signature")


def _verify_cert_sig(child: x509.Certificate, issuer: x509.Certificate) -> bool:
    pub = issuer.public_key()
    try:
        if isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(child.signature, child.tbs_certificate_bytes, ec.ECDSA(child.signature_hash_algorithm))
            return True
        if isinstance(pub, rsa.RSAPublicKey):
            pub.verify(child.signature, child.tbs_certificate_bytes, padding.PKCS1v15(), child.signature_hash_algorithm)
            return True
        if isinstance(pub, ed25519.Ed25519PublicKey):
            pub.verify(child.signature, child.tbs_certificate_bytes)
            return True
    except Exception:
        return False
    return False


def verify_attestation_chain(x5c_ders: list[bytes], trusted_roots: list[x509.Certificate], aaguid: bytes, fmt: str) -> x509.Certificate:
    if not x5c_ders or not all(isinstance(c, bytes) for c in x5c_ders):
        raise ValueError("missing hardware attestation certificate chain (self-attestation rejected)")
    if len(x5c_ders) > 8:
        raise ValueError("attestation certificate chain too deep")
    if not trusted_roots:
        raise ValueError("no trusted hardware authenticator root CAs configured (fail-closed)")
    certs = [x509.load_der_x509_certificate(d) for d in x5c_ders]
    now = time.time()
    for cert in certs:
        if cert.not_valid_before_utc.timestamp() - 300 > now or cert.not_valid_after_utc.timestamp() + 300 < now:
            raise ValueError("attestation certificate expired or not yet valid")
    leaf = certs[0]
    try:
        bc = leaf.extensions.get_extension_for_class(x509.BasicConstraints).value
        if bc.ca:
            raise ValueError("attestation leaf certificate must not be a CA")
    except x509.ExtensionNotFound:
        if fmt == "packed":
            raise ValueError("packed attestation leaf certificate missing BasicConstraints(CA=false)")
    if fmt == "packed":
        if leaf.version != x509.Version.v3:
            raise ValueError("packed attestation leaf certificate must be X.509 v3")
        ous = [attr.value for attr in leaf.subject.get_attributes_for_oid(x509.NameOID.ORGANIZATIONAL_UNIT_NAME)]
        if "Authenticator Attestation" not in ous:
            raise ValueError("packed attestation leaf certificate missing OU=Authenticator Attestation")
        try:
            ext_bytes = leaf.extensions.get_extension_for_oid(FIDO_AAGUID_EXT_OID).value.value
            # ASN.1 OCTET STRING: 0x04 0x10 <16-byte AAGUID>
            if len(ext_bytes) != 18 or ext_bytes[0] != 0x04 or ext_bytes[1] != 0x10:
                raise ValueError("malformed certificate AAGUID extension")
            if ext_bytes[2:] != aaguid:
                raise ValueError("certificate AAGUID extension does not match authData AAGUID")
        except x509.ExtensionNotFound:
            pass
    # Verify chain signatures leaf -> ... -> last_cert -> one of trusted_roots
    for idx in range(len(certs) - 1):
        parent = certs[idx + 1]
        try:
            p_bc = parent.extensions.get_extension_for_class(x509.BasicConstraints).value
        except x509.ExtensionNotFound:
            raise ValueError("intermediate certificate missing BasicConstraints")
        if not p_bc.ca:
            raise ValueError("intermediate certificate is not a CA")
        if child_issuer_mismatch(certs[idx], parent) or not _verify_cert_sig(certs[idx], parent):
            raise ValueError("broken intermediate certificate chain in x5c")
    top = certs[-1]
    top_fp = top.fingerprint(hashes.SHA256())
    anchored = False
    for root in trusted_roots:
        if top.subject == root.subject and top_fp == root.fingerprint(hashes.SHA256()):
            anchored = True
            break
        if not child_issuer_mismatch(top, root):
            try:
                r_bc = root.extensions.get_extension_for_class(x509.BasicConstraints).value
                if not r_bc.ca:
                    continue
            except x509.ExtensionNotFound:
                pass
            if _verify_cert_sig(top, root):
                anchored = True
                break
    if not anchored:
        raise ValueError("attestation certificate is not signed by a trusted hardware key root CA")
    return leaf


def child_issuer_mismatch(child: x509.Certificate, issuer: x509.Certificate) -> bool:
    return child.issuer != issuer.subject


class HardwareWebAuthn:
    def __init__(self, rp_id: str, rp_name: str = "PalmRelay",
                 trusted_roots_pem: str = "", extra_origins: list[str] | None = None):
        self.rp_id = rp_id.lower().strip()
        self.rp_id_hash = hashlib.sha256(self.rp_id.encode("utf-8")).digest()
        self.rp_name = rp_name
        apk_origins = [
            origin for _, origin in parse_android_cert_fingerprints(os.environ.get("ANDROID_CERT_SHA256", ""))
        ]
        self.allowed_origins = {f"https://{self.rp_id}", *apk_origins, *(extra_origins or [])}
        self.trusted_roots: list[x509.Certificate] = []
        pem_src = trusted_roots_pem or os.environ.get("WEBAUTHN_TRUSTED_ROOTS_PEM", "")
        pem_file = os.environ.get("WEBAUTHN_TRUSTED_ROOTS_FILE", "").strip()
        if pem_file:
            if os.path.isfile(pem_file):
                with open(pem_file, "r", encoding="utf-8") as f:
                    pem_src = pem_src + "\n" + f.read()
            else:
                # The bundled roots are not used in its place, so with no other roots given every new hardware key
                # is refused: say why.
                logging.getLogger("uvicorn.error").warning(
                    "WEBAUTHN_TRUSTED_ROOTS_FILE names no file (%s): no trusted roots were loaded from it", pem_file)
        elif not pem_src.strip():
            default_bundle = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fido-roots.pem")
            if os.path.isfile(default_bundle):
                with open(default_bundle, "r", encoding="utf-8") as f:
                    pem_src = f.read()
        if pem_src.strip():
            self.load_trusted_roots_pem(pem_src)
        self._challenges: dict[str, dict] = {}
        # Challenges are issued and used from the event loop and from worker threads.
        self._challenges_lock = threading.Lock()

    def load_trusted_roots_pem(self, pem_bundle: str) -> None:
        marker = "-----END CERTIFICATE-----"
        for chunk in pem_bundle.split(marker):
            if "-----BEGIN CERTIFICATE-----" in chunk:
                pem = (chunk.strip() + "\n" + marker + "\n").encode("utf-8")
                self.trusted_roots.append(x509.load_pem_x509_certificate(pem))

    def _sweep(self) -> None:
        """Drops the expired challenges. The caller holds _challenges_lock."""
        now = time.time()
        for k in [k for k, v in self._challenges.items() if v["exp"] < now]:
            self._challenges.pop(k, None)

    def issue_challenge(self, user_id: str, purpose: str, context_id: str = "", ttl: int = 180) -> str:
        ch = b64u_encode(secrets.token_bytes(32))
        with self._challenges_lock:
            self._sweep()
            while len(self._challenges) >= 4096:
                oldest = next(iter(self._challenges))
                self._challenges.pop(oldest, None)
            self._challenges[ch] = {
                "user_id": user_id,
                "purpose": purpose,
                "context_id": context_id,
                "exp": time.time() + ttl,
            }
        return ch

    def consume_challenge(self, challenge: str, user_id: str, purpose: str, context_id: str = "") -> bool:
        with self._challenges_lock:
            self._sweep()
            entry = self._challenges.pop(challenge, None)
        if entry is None or entry["exp"] < time.time():
            return False
        return (entry["user_id"] == user_id and entry["purpose"] == purpose
                and entry["context_id"] == context_id)

    def build_registration_options(self, user_id: str, email: str, existing_cred_ids: list[str]) -> dict:
        challenge = self.issue_challenge(user_id, "register")
        return {
            "challenge": challenge,
            "rp": {"name": self.rp_name, "id": self.rp_id},
            "user": {
                "id": b64u_encode(user_id.encode("utf-8")),
                "name": email,
                "displayName": email,
            },
            "pubKeyCredParams": [
                {"type": "public-key", "alg": -7},    # ES256
                {"type": "public-key", "alg": -8},    # EdDSA
                {"type": "public-key", "alg": -257},  # RS256
            ],
            "timeout": 120000,
            "attestation": "direct",
            "authenticatorSelection": {
                "authenticatorAttachment": "cross-platform",
                "residentKey": "discouraged",
                "requireResidentKey": False,
                "userVerification": "discouraged",   # Touch-only, NO PIN prompt
            },
            "excludeCredentials": [
                {"type": "public-key", "id": cid, "transports": ["usb", "nfc", "ble"]}
                for cid in existing_cred_ids
            ],
        }

    def verify_hardware_registration(self, user_id: str, credential: dict) -> dict:
        """Verifies a hardware security key WebAuthn registration response.
        Returns {cred_id, public_key_pem, alg, aaguid, sign_count}.
        """
        if not isinstance(credential, dict):
            raise ValueError("credential must be an object")
        resp = credential.get("response")
        if not isinstance(resp, dict):
            raise ValueError("missing authenticator response")
        client_data_bytes = b64u_decode(resp.get("clientDataJSON", ""))
        att_obj_bytes = b64u_decode(resp.get("attestationObject", ""))

        client_data = json.loads(client_data_bytes.decode("utf-8"))
        if not isinstance(client_data, dict):
            raise ValueError("clientDataJSON must be an object")
        if client_data.get("type") != "webauthn.create":
            raise ValueError("unexpected clientData type")
        if client_data.get("crossOrigin") is True:
            raise ValueError("cross-origin WebAuthn request is not allowed")
        origin = client_data.get("origin")
        if not isinstance(origin, str) or origin not in self.allowed_origins:
            raise ValueError("clientData origin mismatch")
        challenge = client_data.get("challenge", "")
        if not isinstance(challenge, str) or not self.consume_challenge(challenge, user_id, "register"):
            raise ValueError("challenge invalid, expired or already used")

        att_obj = cbor_decode(att_obj_bytes)
        if not isinstance(att_obj, dict):
            raise ValueError("invalid attestationObject")
        fmt = att_obj.get("fmt")
        att_stmt = att_obj.get("attStmt")
        auth_data = att_obj.get("authData")
        if fmt not in ("packed", "fido-u2f") or not isinstance(att_stmt, dict) or not isinstance(auth_data, bytes):
            raise ValueError("only attested hardware security keys (packed/fido-u2f) are accepted")
        if len(auth_data) < 55:
            raise ValueError("authData too short")

        rp_hash = auth_data[:32]
        if not hmac.compare_digest(rp_hash, self.rp_id_hash):
            raise ValueError("rpIdHash mismatch")
        flags = auth_data[32]
        up = bool(flags & 0x01)   # Physical touch (User Present)
        be = bool(flags & 0x08)   # Backup Eligible (cloud-synced software passkey)
        at = bool(flags & 0x40)   # Attested credential data included
        if not up:
            raise ValueError("physical touch (UP=1) is required")
        if be:
            raise ValueError("cloud-synced / multi-device software passkeys (BE=1) are not accepted; use a hardware key")
        if not at:
            raise ValueError("missing attested credential data")

        sign_count = struct.unpack_from(">I", auth_data, 33)[0]
        aaguid = auth_data[37:53]
        if fmt == "packed" and aaguid in BLOCKED_SOFTWARE_AAGUIDS:
            raise ValueError("software/platform passkey authenticator rejected")
        cred_id_len = struct.unpack_from(">H", auth_data, 53)[0]
        if cred_id_len == 0 or cred_id_len > 1024 or len(auth_data) <= 55 + cred_id_len:
            raise ValueError("invalid credentialId length")
        cred_id_bytes = auth_data[55:55 + cred_id_len]
        cose_bytes = auth_data[55 + cred_id_len:]
        cose_map, cose_end = _cbor_item(cose_bytes, 0, 0, 16)
        has_ed = bool(flags & 0x80)
        if cose_end != len(cose_bytes) and not has_ed:
            raise ValueError("trailing bytes after CBOR credential public key")
        pub_key, alg, uncompressed_ec = cose_key_to_public_key(cose_map)

        # Verify hardware attestation certificate chain & signature
        x5c = att_stmt.get("x5c")
        sig = att_stmt.get("sig")
        if not isinstance(x5c, list) or not x5c or not isinstance(sig, bytes):
            raise ValueError("self-attestation without hardware x5c certificate is not accepted")
        leaf = verify_attestation_chain(x5c, self.trusted_roots, aaguid, fmt)
        client_data_hash = hashlib.sha256(client_data_bytes).digest()
        if fmt == "packed":
            att_alg = att_stmt.get("alg", -7)
            verify_signature(leaf.public_key(), att_alg, sig, auth_data + client_data_hash)
        elif fmt == "fido-u2f":
            if not uncompressed_ec:
                raise ValueError("fido-u2f requires P-256 key")
            u2f_signed = b"\x00" + rp_hash + client_data_hash + cred_id_bytes + uncompressed_ec
            verify_signature(leaf.public_key(), -7, sig, u2f_signed)

        cred_id_b64 = b64u_encode(cred_id_bytes)
        if credential.get("id") and credential.get("id") != cred_id_b64:
            raise ValueError("credential id mismatch")
        pem = pub_key.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")
        return {
            "cred_id": cred_id_b64,
            "public_key_pem": pem,
            "alg": alg,
            "aaguid": aaguid.hex(),
            "sign_count": sign_count,
        }

    def build_assertion_options(self, user_id: str, cred_ids: list[str],
                                purpose: str = "login", context_id: str = "") -> dict:
        if not cred_ids:
            raise ValueError("no hardware passkeys bound to this account")
        challenge = self.issue_challenge(user_id, purpose, context_id=context_id)
        return {
            "challenge": challenge,
            "rpId": self.rp_id,
            "timeout": 120000,
            "userVerification": "discouraged",   # Touch-only, NO PIN
            "allowCredentials": [
                {"type": "public-key", "id": cid, "transports": ["usb", "nfc", "ble"]}
                for cid in cred_ids
            ],
        }

    def verify_assertion(self, user_id: str, assertion: dict, stored_passkey: dict,
                         purpose: str = "login", context_id: str = "") -> int:
        """Verifies a touch-only WebAuthn assertion and returns the updated sign_count."""
        if not isinstance(assertion, dict):
            raise ValueError("assertion must be an object")
        resp = assertion.get("response")
        if not isinstance(resp, dict):
            raise ValueError("missing assertion response")
        client_data_bytes = b64u_decode(resp.get("clientDataJSON", ""))
        auth_data = b64u_decode(resp.get("authenticatorData", ""))
        sig = b64u_decode(resp.get("signature", ""))

        client_data = json.loads(client_data_bytes.decode("utf-8"))
        if not isinstance(client_data, dict):
            raise ValueError("clientDataJSON must be an object")
        if client_data.get("type") != "webauthn.get":
            raise ValueError("unexpected clientData type")
        if client_data.get("crossOrigin") is True:
            raise ValueError("cross-origin WebAuthn request is not allowed")
        origin = client_data.get("origin")
        if not isinstance(origin, str) or origin not in self.allowed_origins:
            raise ValueError("clientData origin mismatch")
        challenge = client_data.get("challenge", "")
        if not isinstance(challenge, str) or not self.consume_challenge(
                challenge, user_id, purpose, context_id=context_id):
            raise ValueError("challenge invalid, expired or already used")

        if len(auth_data) < 37:
            raise ValueError("authenticatorData too short")
        if not hmac.compare_digest(auth_data[:32], self.rp_id_hash):
            raise ValueError("rpIdHash mismatch")
        flags = auth_data[32]
        if not (flags & 0x01):
            raise ValueError("physical touch (UP=1) is required")

        new_count = struct.unpack_from(">I", auth_data, 33)[0]
        old_count = int(stored_passkey["sign_count"])
        if (old_count > 0 or new_count > 0) and new_count <= old_count:
            raise ValueError("cloned authenticator detected (non-increasing signCount)")

        pub_key = serialization.load_pem_public_key(stored_passkey["public_key_pem"].encode("ascii"))
        client_hash = hashlib.sha256(client_data_bytes).digest()
        verify_signature(pub_key, int(stored_passkey["alg"]), sig, auth_data + client_hash)
        return new_count
