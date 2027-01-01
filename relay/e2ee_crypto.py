"""End-to-end encryption primitives for PalmRelay Blind Relay + Local MCP Proxy.

Protocol v1:
- Master key: 32 random bytes, encoded as `pme2e_<base64url-without-padding>`.
- Direction-separated subkeys via HKDF-SHA256 (salt = b"palmrelay-e2ee-v1"):
  - `k_req`: info = b"proxy->phone"       (AAD = "v1|req|<req_id>")
  - `k_res`: info = b"phone->proxy"       (AAD = "v1|res|<req_id>")
  - `k_evt`: info = b"phone->proxy:event" (AAD = "v1|evt|<evt_id>")
- Cipher: AES-256-GCM with fresh 96-bit (12-byte) random IV per message.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEY_PREFIX = "pme2e_"
HKDF_SALT = b"palmrelay-e2ee-v1"
INFO_REQ = b"proxy->phone"
INFO_RES = b"phone->proxy"
INFO_EVT = b"phone->proxy:event"


def generate_e2ee_key() -> str:
    """Generates a 256-bit random E2EE master key formatted as `pme2e_<b64url>`."""
    raw = secrets.token_bytes(32)
    b64 = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    return f"{KEY_PREFIX}{b64}"


def parse_e2ee_key(encoded: str) -> bytes:
    """Decodes and validates a `pme2e_...` master key."""
    if not isinstance(encoded, str):
        raise ValueError("E2EE key must be a string")
    s = encoded.strip()
    if not s.startswith(KEY_PREFIX):
        raise ValueError(f"E2EE key must start with '{KEY_PREFIX}'")
    body = s[len(KEY_PREFIX):]
    if not body or len(body) > 128:
        raise ValueError("invalid E2EE key length")
    pad = "=" * (-len(body) % 4)
    try:
        raw = base64.urlsafe_b64decode((body + pad).encode("ascii"))
    except Exception as e:
        raise ValueError("invalid base64url in E2EE key") from e
    if len(raw) != 32:
        raise ValueError(f"E2EE key must decode to 32 bytes (got {len(raw)})")
    return raw


def key_fingerprint(master_key: bytes) -> str:
    """Returns an 8-hex-char uppercase fingerprint for visual verification."""
    return hashlib.sha256(master_key).hexdigest()[:8].upper()


def _hkdf_32(master_key: bytes, info: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=HKDF_SALT,
        info=info,
    ).derive(master_key)


def aad_req(req_id: str) -> str:
    return f"v1|req|{req_id}"


def aad_res(req_id: str) -> str:
    return f"v1|res|{req_id}"


def aad_evt(evt_id: str) -> str:
    if not evt_id or len(evt_id) > 64:
        raise ValueError("invalid evt_id")
    return f"v1|evt|{evt_id}"


@dataclass(frozen=True)
class E2eeCipher:
    """Holds derived direction-specific AES-256-GCM subkeys for a single master key."""

    # Not shown by repr(): a logged or printed cipher must not carry its keys.
    master_key: bytes = field(repr=False)
    k_req: bytes = field(repr=False)
    k_res: bytes = field(repr=False)
    k_evt: bytes = field(repr=False)
    fingerprint: str

    @classmethod
    def from_encoded(cls, encoded: str) -> "E2eeCipher":
        master = parse_e2ee_key(encoded)
        return cls(
            master_key=master,
            k_req=_hkdf_32(master, INFO_REQ),
            k_res=_hkdf_32(master, INFO_RES),
            k_evt=_hkdf_32(master, INFO_EVT),
            fingerprint=key_fingerprint(master),
        )

    @staticmethod
    def _encrypt(key: bytes, payload: dict, aad: str) -> tuple[str, str]:
        iv = os.urandom(12)
        pt = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ct = AESGCM(key).encrypt(iv, pt, aad.encode("utf-8"))
        return (
            base64.b64encode(iv).decode("ascii"),
            base64.b64encode(ct).decode("ascii"),
        )

    @staticmethod
    def _decrypt(key: bytes, iv_b64: str, ct_b64: str, aad: str) -> dict:
        try:
            iv = base64.b64decode(iv_b64, validate=True)
            ct = base64.b64decode(ct_b64, validate=True)
        except Exception as e:
            raise ValueError("invalid base64 in E2EE envelope") from e
        if len(iv) != 12 or len(ct) < 16:
            raise ValueError("invalid IV or ciphertext length")
        try:
            pt = AESGCM(key).decrypt(iv, ct, aad.encode("utf-8"))
        except InvalidTag as e:
            raise ValueError("E2EE decryption/authentication failed (wrong key or tampered data)") from e
        try:
            obj = json.loads(pt.decode("utf-8"))
        except Exception as e:
            raise ValueError("decrypted E2EE payload is not valid JSON") from e
        if not isinstance(obj, dict):
            raise ValueError("decrypted E2EE payload must be a JSON object")
        return obj

    def encrypt_req(self, req_id: str, payload: dict) -> tuple[str, str]:
        return self._encrypt(self.k_req, payload, aad_req(req_id))

    def decrypt_req(self, req_id: str, iv_b64: str, ct_b64: str) -> dict:
        return self._decrypt(self.k_req, iv_b64, ct_b64, aad_req(req_id))

    def encrypt_res(self, req_id: str, payload: dict) -> tuple[str, str]:
        return self._encrypt(self.k_res, payload, aad_res(req_id))

    def decrypt_res(self, req_id: str, iv_b64: str, ct_b64: str) -> dict:
        return self._decrypt(self.k_res, iv_b64, ct_b64, aad_res(req_id))

    def encrypt_evt(self, evt_id: str, payload: dict) -> tuple[str, str]:
        return self._encrypt(self.k_evt, payload, aad_evt(evt_id))

    def decrypt_evt(self, evt_id: str, iv_b64: str, ct_b64: str) -> dict:
        return self._decrypt(self.k_evt, iv_b64, ct_b64, aad_evt(evt_id))
