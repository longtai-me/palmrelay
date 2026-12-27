"""Multi-user identity, TOTP, bind-only Social OAuth (Google/GitHub/Meta), Hardware Passkeys,
device quota (1 free / 4 paid), and SQLite persistence for PalmRelay v2.
"""
import asyncio, base64, collections, hashlib, hmac, json, logging, os, re, secrets, sqlite3, struct, threading, time
from urllib.parse import urlencode
import httpx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from billing import (
    DEFAULT_PRODUCT_ID, PRO_PRODUCT_ID, PRO_PRICE_TWD, PRO_YEARLY_PRICE_TWD,
    RTDN_IMMEDIATE_REVOKE_TYPES,
    RTDN_REVERIFY_TYPES, LITE_MONTHLY_PRICE_TWD, LITE_PRODUCT_ID,
    LITE_YEARLY_PRICE_TWD, SUBSCRIPTION_PRICE_TWD,
    SUBSCRIPTION_YEARLY_PRICE_TWD, GooglePlaySubscriptionVerifier,
    effective_max_ai_grants, effective_max_devices, get_device_switch_cooldown_seconds, hash_purchase_token,
)
from mailer import Mailer, clean_header, normalize_email
from webauthn_hw import HardwareWebAuthn

log = logging.getLogger("uvicorn.error")

SOCIAL_PROVIDERS = ("google", "github", "meta")
ONE_HOUR_DAYS = 1 / 24
PLUS_SHORT_GRANT_DAYS = (ONE_HOUR_DAYS, 0.25, 0.5, 1, 7, 14, 21, 27)
FREE_MONTH_GRANT_DAYS = (30, 90, 180, 270, 360)  # 1 / 3 / 6 / 9 / 12 months
ALL_GRANT_DAYS = PLUS_SHORT_GRANT_DAYS + FREE_MONTH_GRANT_DAYS + (0,)  # 0 = permanent
DEFAULT_GRANT_DAYS = 30
MAX_GRANT_DAYS = 360


class CooldownError(Exception):
    def __init__(self, message: str, retry_after: int):
        super().__init__(message)
        self.retry_after = max(1, int(retry_after))


def normalize_grant_days(days: int | float | str | None = DEFAULT_GRANT_DAYS, is_plus: bool = False) -> int | float:
    """Free: 1/3/6/9/12 months (30/90/180/270/360d) or permanent (0). Plus: + 1h/6h/12h/1/7/14/21/27d."""
    if days is None or days == "":
        return DEFAULT_GRANT_DAYS
    try:
        f = float(days)
    except (TypeError, ValueError):
        raise ValueError("授權時限無效（支援 1/3/6/9/12 個月或永久）")
    if abs(f - ONE_HOUR_DAYS) < 0.001:
        n: int | float = ONE_HOUR_DAYS
    elif f in (0.25, 0.5):
        n = f
    elif f.is_integer():
        n = int(f)
    else:
        raise ValueError("授權時限無效（支援 1/3/6/9/12 個月或永久）")
    if n == 0:
        return 0
    if n in PLUS_SHORT_GRANT_DAYS:
        if not is_plus:
            raise PermissionError("plus_required_for_short_ttl: 自架中繼不提供 1 個月以下的短效授權（官方中繼 Plus / Pro 方案功能）")
        return n
    if n in FREE_MONTH_GRANT_DAYS:
        return n
    raise ValueError("授權時限無效（支援 1/3/6/9/12 個月或永久）")
WEAK_PASSWORDS = {
    "123456789012", "1234567890ab", "password1234", "password12345", "qwertyuiop12",
    "qwerty123456", "admin1234567", "iloveyou1234", "welcome12345", "changeme1234",
}
_DUMMY_SALT = b"palmrelay_dummy_"


def _derive_key(master: str, label: str) -> bytes:
    return hmac.new(master.encode("utf-8"), f"palmrelay-v2:{label}".encode("utf-8"), hashlib.sha256).digest()


def validate_password_strength(password: str, email: str = "") -> None:
    if not isinstance(password, str) or len(password) < 12 or len(password) > 128:
        raise ValueError("密碼長度須為 12 到 128 字元")
    low = password.lower()
    if low in WEAK_PASSWORDS or len(set(password)) < 4:
        raise ValueError("密碼過於簡單或屬於常見弱密碼")
    local = email.split("@", 1)[0].lower() if "@" in email else ""
    if len(local) >= 4 and local in low:
        raise ValueError("密碼不得包含信箱帳號名稱")


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    return f"scrypt$16384$8$1${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str | None) -> bool:
    if not isinstance(password, str) or len(password) > 128:
        return False
    if not stored or not stored.startswith("scrypt$"):
        # Constant-time dummy work to prevent user enumeration by response latency
        hashlib.scrypt(password.encode("utf-8"), salt=_DUMMY_SALT, n=16384, r=8, p=1, dklen=32)
        return False
    try:
        _, n_s, r_s, p_s, salt_hex, dk_hex = stored.split("$")
        dk = hashlib.scrypt(
            password.encode("utf-8"),
            salt=bytes.fromhex(salt_hex),
            n=int(n_s), r=int(r_s), p=int(p_s), dklen=32,
        )
        return hmac.compare_digest(dk.hex(), dk_hex)
    except Exception:
        return False


# ---------- RFC 6238 TOTP (6 digits, 30-second step, Base32 secret) ----------

def generate_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def build_otpauth_uri(email: str, secret_b32: str, issuer: str = "PalmRelay") -> str:
    q = urlencode({"secret": secret_b32, "issuer": issuer, "algorithm": "SHA1", "digits": "6", "period": "30"})
    return f"otpauth://totp/{issuer}:{email}?{q}"


def totp_at(secret_b32: str, step: int) -> str:
    pad = "=" * (-len(secret_b32) % 8)
    key = base64.b32decode(secret_b32.upper() + pad, casefold=True)
    msg = struct.pack(">Q", step)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack_from(">I", digest, offset)[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def verify_totp_code(secret_b32: str, code: str, last_used_step: int = -1,
                     now: float | None = None, window: int = 1) -> int | None:
    """Returns matched time-step if valid and strictly > last_used_step (anti-replay), else None."""
    cleaned = re.sub(r"[\s\-]", "", code or "")
    if not re.fullmatch(r"\d{6}", cleaned):
        return None
    ts = time.time() if now is None else now
    center = int(ts // 30)
    matched_step: int | None = None
    for delta in range(-window, window + 1):
        step = center + delta
        expected = totp_at(secret_b32, step)
        if hmac.compare_digest(cleaned, expected):
            matched_step = step
    if matched_step is not None and matched_step > last_used_step:
        return matched_step
    return None


def clean_device_name(name: str) -> str:
    s = "".join(ch for ch in (name or "") if ch.isprintable() and ch not in ("\r", "\n", "\x00")).strip()
    s = re.sub(r"[\u202a-\u202e\u2066-\u2069\u200e\u200f]", "", s)
    return s[:40] or "Android Phone"


# ---------- Pluggable Social OAuth IdP Client (Google / GitHub / Meta) ----------

class SocialNotConfiguredError(RuntimeError):
    """Raised when a social OAuth provider's CLIENT_ID / CLIENT_SECRET is not configured."""


class SocialIdPClient:
    """Exchanges OAuth authorization code with Google / GitHub / Meta for verified provider_user_id."""

    PROVIDER_CFG = {
        "google": {
            "auth_url": "https://accounts.google.com/o/oauth2/v2/auth",
            "token_url": "https://oauth2.googleapis.com/token",
            "userinfo_url": "https://openidconnect.googleapis.com/v1/userinfo",
            "scope": "openid email profile",
        },
        "github": {
            "auth_url": "https://github.com/login/oauth/authorize",
            "token_url": "https://github.com/login/oauth/access_token",
            "userinfo_url": "https://api.github.com/user",
            "scope": "read:user user:email",
        },
        "meta": {
            "auth_url": "https://www.facebook.com/v20.0/dialog/oauth",
            "token_url": "https://graph.facebook.com/v20.0/oauth/access_token",
            "userinfo_url": "https://graph.facebook.com/me?fields=id,email,name",
            "scope": "email public_profile",
        },
    }

    def credentials(self, provider: str) -> tuple[str, str]:
        p = provider.upper()
        cid = os.environ.get(f"{p}_CLIENT_ID", "").strip()
        sec = os.environ.get(f"{p}_CLIENT_SECRET", "").strip()
        if not cid or not sec:
            raise SocialNotConfiguredError(f"{provider} OAuth client is not configured")
        return cid, sec

    def authorize_url(self, provider: str, redirect_uri: str, state: str, code_challenge: str) -> str:
        if provider not in self.PROVIDER_CFG:
            raise ValueError("unsupported social provider")
        cid, _ = self.credentials(provider)
        cfg = self.PROVIDER_CFG[provider]
        q = {
            "client_id": cid,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": cfg["scope"],
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
        return f"{cfg['auth_url']}?{urlencode(q)}"

    async def exchange_code(self, provider: str, code: str, redirect_uri: str, code_verifier: str) -> dict:
        """Returns {'provider': provider, 'provider_user_id': str, 'email': str}."""
        if provider not in self.PROVIDER_CFG:
            raise ValueError("unsupported social provider")
        cid, sec = self.credentials(provider)
        cfg = self.PROVIDER_CFG[provider]
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
            tr = await client.post(
                cfg["token_url"],
                headers={"Accept": "application/json"},
                data={
                    "client_id": cid,
                    "client_secret": sec,
                    "code": code,
                    "redirect_uri": redirect_uri,
                    "grant_type": "authorization_code",
                    "code_verifier": code_verifier,
                },
            )
            if tr.status_code != 200:
                raise ValueError(f"{provider} token exchange failed")
            access_tok = tr.json().get("access_token", "")
            if not access_tok:
                raise ValueError(f"{provider} returned no access_token")
            ur = await client.get(
                cfg["userinfo_url"],
                headers={"Authorization": f"Bearer {access_tok}", "Accept": "application/json"},
            )
            if ur.status_code != 200:
                raise ValueError(f"{provider} userinfo failed")
            info = ur.json()
        uid = str((info.get("sub") if provider == "google" else info.get("id")) or "").strip()
        if not uid:
            raise ValueError(f"{provider} returned empty user id")
        return {
            "provider": provider,
            "provider_user_id": uid,
            "email": str(info.get("email") or "").strip().lower(),
        }


# ---------- Multi-User Store & Auth Service ----------

class MultiUserAuth:
    def __init__(self, db_path: str, relay_secret: str, public_host: str,
                 mailer: Mailer | None = None,
                 webauthn: HardwareWebAuthn | None = None,
                 billing_verifier=None,
                 social_client: SocialIdPClient | None = None,
                 on_user_revoked=None):
        if len(relay_secret) < 32:
            raise ValueError("RELAY_SECRET must be at least 32 characters")
        self.db_path = db_path
        self.public_host = public_host.lower().strip()
        self.base_url = f"https://{self.public_host}"
        self._totp_aead = AESGCM(_derive_key(relay_secret, "totp-aead-v1"))
        self._session_key = _derive_key(relay_secret, f"session-v1:{self.public_host}")
        self._mfa_ticket_key = _derive_key(relay_secret, f"mfa-ticket-v1:{self.public_host}")
        self._oauth_key = _derive_key(relay_secret, f"mcp-oauth-v2:{self.public_host}")
        self.mailer = mailer or Mailer.from_env(self.public_host)
        self.webauthn = webauthn or HardwareWebAuthn(self.public_host)
        self.billing = billing_verifier or GooglePlaySubscriptionVerifier()
        self.social = social_client or SocialIdPClient()
        self.on_user_revoked = on_user_revoked
        self._lock = threading.RLock()
        self._social_states: dict[str, dict] = {}
        self._login_attempts: dict[str, collections.deque] = {}
        self._used_mfa_nonces: dict[str, float] = {}
        self._refresh_grace: dict[tuple[str, int], tuple[float, str, str]] = {}
        self._active_delete_cooldown: dict[str, int] = {}
        self._conn = sqlite3.connect(db_path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._init_db()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_db(self) -> None:
        with self._lock:
            c = self._conn
            c.execute("PRAGMA busy_timeout=5000")
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA foreign_keys=ON")
            c.executescript("""
                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    email TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    totp_secret_enc TEXT NOT NULL DEFAULT '',
                    totp_enabled INTEGER NOT NULL DEFAULT 0,
                    pending_totp_enc TEXT NOT NULL DEFAULT '',
                    last_totp_step INTEGER NOT NULL DEFAULT -1,
                    passkey_replace_allow INTEGER NOT NULL DEFAULT 0,
                    plan TEXT NOT NULL DEFAULT 'free',
                    subscription_expires_at INTEGER NOT NULL DEFAULT 0,
                    extra_devices INTEGER NOT NULL DEFAULT 0,
                    purchase_token_sha256 TEXT UNIQUE,
                    lite_expires_at INTEGER NOT NULL DEFAULT 0,
                    lite_token_sha256 TEXT UNIQUE,
                    session_version INTEGER NOT NULL DEFAULT 1,
                    mcp_slug TEXT NOT NULL UNIQUE,
                    mcp_slug_expires_at INTEGER NOT NULL DEFAULT 0,
                    last_device_switch_at INTEGER NOT NULL DEFAULT 0,
                    active_delete_cooldown_at INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS pending_registrations (
                    reg_id TEXT PRIMARY KEY,
                    email TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    totp_secret_enc TEXT NOT NULL DEFAULT '',
                    email_code_sha256 TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS password_resets (
                    email TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    code_sha256 TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS oauth_identities (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    provider TEXT NOT NULL CHECK(provider IN ('google','github','meta')),
                    provider_user_id TEXT NOT NULL,
                    provider_email TEXT NOT NULL DEFAULT '',
                    created_at INTEGER NOT NULL,
                    UNIQUE(provider, provider_user_id),
                    UNIQUE(user_id, provider)
                );
                CREATE TABLE IF NOT EXISTS passkeys (
                    cred_id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    name TEXT NOT NULL,
                    public_key_pem TEXT NOT NULL,
                    alg INTEGER NOT NULL,
                    aaguid TEXT NOT NULL,
                    sign_count INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS devices (
                    device_id TEXT NOT NULL,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    device_name TEXT NOT NULL,
                    token_sha256 TEXT NOT NULL UNIQUE,
                    is_active INTEGER NOT NULL DEFAULT 1,
                    created_at INTEGER NOT NULL,
                    last_seen_at INTEGER NOT NULL,
                    PRIMARY KEY (user_id, device_id)
                );
                CREATE TABLE IF NOT EXISTS mcp_oauth_grants (
                    grant_id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    client_id TEXT NOT NULL,
                    client_name TEXT NOT NULL,
                    redirect_host TEXT NOT NULL,
                    generation INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS mcp_client_tokens (
                    token_sha256 TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    name TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id TEXT NOT NULL,
                    event TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
            """)
            cols = {r[1] for r in c.execute("PRAGMA table_info(users)").fetchall()}
            if "totp_enabled" not in cols:
                c.execute("ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0")
                c.execute("UPDATE users SET totp_enabled = 1 WHERE totp_secret_enc != ''")
            if "pending_totp_enc" not in cols:
                c.execute("ALTER TABLE users ADD COLUMN pending_totp_enc TEXT NOT NULL DEFAULT ''")
            if "extra_devices" not in cols:
                c.execute("ALTER TABLE users ADD COLUMN extra_devices INTEGER NOT NULL DEFAULT 0")
            if "lite_expires_at" not in cols:
                c.execute("ALTER TABLE users ADD COLUMN lite_expires_at INTEGER NOT NULL DEFAULT 0")
                if "selfhost_expires_at" in cols:
                    c.execute("UPDATE users SET lite_expires_at = selfhost_expires_at WHERE selfhost_expires_at > 0")
            if "lite_token_sha256" not in cols:
                c.execute("ALTER TABLE users ADD COLUMN lite_token_sha256 TEXT")
                if "selfhost_token_sha256" in cols:
                    c.execute("UPDATE users SET lite_token_sha256 = selfhost_token_sha256 WHERE selfhost_token_sha256 IS NOT NULL")
                c.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_lite_tok ON users(lite_token_sha256)")
            if "mcp_slug_expires_at" not in cols:
                c.execute("ALTER TABLE users ADD COLUMN mcp_slug_expires_at INTEGER NOT NULL DEFAULT 0")
            if "last_device_switch_at" not in cols:
                c.execute("ALTER TABLE users ADD COLUMN last_device_switch_at INTEGER NOT NULL DEFAULT 0")
            if "active_delete_cooldown_at" not in cols:
                c.execute("ALTER TABLE users ADD COLUMN active_delete_cooldown_at INTEGER NOT NULL DEFAULT 0")
            dev_cols = {r[1] for r in c.execute("PRAGMA table_info(devices)").fetchall()}
            if "is_active" not in dev_cols:
                c.execute("ALTER TABLE devices ADD COLUMN is_active INTEGER NOT NULL DEFAULT 1")
            grant_cols = {r[1] for r in c.execute("PRAGMA table_info(mcp_oauth_grants)").fetchall()}
            if "expires_at" not in grant_cols:
                c.execute("ALTER TABLE mcp_oauth_grants ADD COLUMN expires_at INTEGER NOT NULL DEFAULT 0")
            tok_cols = {r[1] for r in c.execute("PRAGMA table_info(mcp_client_tokens)").fetchall()}
            if "expires_at" not in tok_cols:
                c.execute("ALTER TABLE mcp_client_tokens ADD COLUMN expires_at INTEGER NOT NULL DEFAULT 0")

    def _enc_totp(self, secret_b32: str, aad: str) -> str:
        nonce = secrets.token_bytes(12)
        ct = self._totp_aead.encrypt(nonce, secret_b32.encode("ascii"), aad.encode("utf-8"))
        return base64.urlsafe_b64encode(nonce + ct).decode("ascii")

    def _dec_totp(self, blob: str, aad: str) -> str:
        raw = base64.urlsafe_b64decode(blob.encode("ascii"))
        return self._totp_aead.decrypt(raw[:12], raw[12:], aad.encode("utf-8")).decode("ascii")

    def _audit(self, user_id: str, event: str, ip: str = "", detail: str = "") -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO audit_logs (user_id, event, ip, detail, created_at) VALUES (?, ?, ?, ?, ?)",
                (user_id, event[:64], (ip or "")[:64], detail[:240], int(time.time())),
            )

    # In-memory sliding-window rate limits: {key: deque of monotonic hit timestamps}. Both the number of keys
    # and the length of every deque are capped, so no caller can grow this state without bound (BE-08).
    _RATE_MAX_KEYS = 4096
    _RATE_MAX_HITS = 128  # per key; far above every limit in use, and limits are clamped to it

    def _rate_bucket_locked(self, key: str, now: float) -> collections.deque:
        """Returns the hit deque for `key`, creating it under the global key cap. Caller holds self._lock."""
        dq = self._login_attempts.get(key)
        if dq is None:
            if len(self._login_attempts) >= self._RATE_MAX_KEYS:
                for k in [k for k, v in list(self._login_attempts.items()) if not v or now - v[-1] > 600.0]:
                    self._login_attempts.pop(k, None)
                while len(self._login_attempts) >= self._RATE_MAX_KEYS:
                    self._login_attempts.pop(next(iter(self._login_attempts)), None)
            dq = collections.deque(maxlen=self._RATE_MAX_HITS)
            self._login_attempts[key] = dq
        return dq

    def check_rate_limit(self, key: str, limit: int = 8, window: float = 300.0) -> None:
        now = time.monotonic()
        with self._lock:
            dq = self._rate_bucket_locked(key, now)
            while dq and now - dq[0] > window:
                dq.popleft()
            if len(dq) >= min(limit, self._RATE_MAX_HITS):
                raise PermissionError("rate_limited")

    def check_mfa_nonce_unused(self, nonce: str) -> None:
        now = time.monotonic()
        with self._lock:
            for k in [k for k, exp in list(self._used_mfa_nonces.items()) if exp < now]:
                self._used_mfa_nonces.pop(k, None)
            if nonce in self._used_mfa_nonces:
                raise PermissionError("rate_limited")

    def mark_mfa_nonce_used(self, nonce: str, ttl: float = 300.0) -> None:
        now = time.monotonic()
        with self._lock:
            while len(self._used_mfa_nonces) >= 8192:
                self._used_mfa_nonces.pop(next(iter(self._used_mfa_nonces)), None)
            self._used_mfa_nonces[nonce] = now + ttl

    def record_failure(self, key: str, window: float = 3600.0) -> int:
        """Records one failed attempt. Hits older than `window` (>= every check window in use) are pruned and the
        deque is length-capped, so a key that is only ever written here cannot grow without bound (BE-08)."""
        now = time.monotonic()
        with self._lock:
            dq = self._rate_bucket_locked(key, now)
            while dq and now - dq[0] > window:
                dq.popleft()
            dq.append(now)
            return len(dq)

    def consume_rate_limit(self, key: str, limit: int = 10, window: float = 300.0) -> float:
        """Atomically reserves one hit: the check and the record happen under one lock, so concurrent requests
        cannot all slip past a stale read. Returns the hit's timestamp for refund_rate_limit()."""
        now = time.monotonic()
        with self._lock:
            dq = self._rate_bucket_locked(key, now)
            while dq and now - dq[0] > window:
                dq.popleft()
            if len(dq) >= min(limit, self._RATE_MAX_HITS):
                raise PermissionError("rate_limited")
            dq.append(now)
            return now

    def refund_rate_limit(self, key: str, ts: float) -> None:
        """Removes one hit reserved by consume_rate_limit() once the attempt turned out to be legitimate."""
        with self._lock:
            dq = self._login_attempts.get(key)
            if not dq:
                return
            try:
                dq.remove(ts)
            except ValueError:
                return
            if not dq:
                self._login_attempts.pop(key, None)

    # ---------- Registration: Email + Password + Email Verification Code (Optional TOTP/Passkey after login) ----------

    async def start_registration(self, email: str, password: str, ip: str = "") -> dict:
        self.consume_rate_limit(f"reg:{ip}", limit=10, window=600.0)
        norm_email = normalize_email(email)
        self.consume_rate_limit(f"reg_email:{norm_email}", limit=3, window=600.0)
        validate_password_strength(password, norm_email)
        pw_hash = await asyncio.to_thread(hash_password, password)
        reg_id = secrets.token_urlsafe(24)
        email_code = f"{secrets.randbelow(1_000_000):06d}"
        code_hash = hashlib.sha256(email_code.encode("ascii")).hexdigest()
        now = int(time.time())

        send_verify = False
        with self._lock:
            self._conn.execute("DELETE FROM pending_registrations WHERE expires_at < ? OR email = ?", (now, norm_email))
            existing = self._conn.execute("SELECT id FROM users WHERE email = ?", (norm_email,)).fetchone()
            if existing is None:
                self._conn.execute(
                    """INSERT INTO pending_registrations
                       (reg_id, email, password_hash, totp_secret_enc, email_code_sha256, expires_at, attempts)
                       VALUES (?, ?, ?, '', ?, ?, 0)""",
                    (reg_id, norm_email, pw_hash, code_hash, now + 600),
                )
                send_verify = True
            else:
                # Anti-enumeration: insert an unmatchable dummy pending row so complete_registration
                # exhibits identical attempt-counting and lockout responses as an unregistered email.
                self._conn.execute(
                    """INSERT INTO pending_registrations
                       (reg_id, email, password_hash, totp_secret_enc, email_code_sha256, expires_at, attempts)
                       VALUES (?, ?, '', '', ?, ?, 0)""",
                    (reg_id, norm_email, "!" + secrets.token_hex(32), now + 600),
                )
                self._audit(existing["id"], "register_duplicate_suppressed", ip, norm_email)
        if send_verify:
            await self.mailer.send_registration_verification(norm_email, email_code)
        return {
            "reg_id": reg_id,
            "email": norm_email,
            "expires_in": 600,
        }

    def complete_registration(self, reg_id: str, email_code: str, totp_code: str = "", ip: str = "") -> dict:
        now = int(time.time())
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM pending_registrations WHERE reg_id = ?", ((reg_id or "").strip(),)
            ).fetchone()
            if row is None or row["expires_at"] < now:
                raise ValueError("信箱驗證碼無效或已過期，請確認最新收到的驗證碼或重新發起註冊")
            if row["attempts"] >= 5:
                self._conn.execute("DELETE FROM pending_registrations WHERE reg_id = ?", (row["reg_id"],))
                raise PermissionError("驗證錯誤次數過多，請重新註冊")
            clean_email_code = re.sub(r"[\s\-]", "", email_code or "")
            given_hash = hashlib.sha256(clean_email_code.encode("utf-8")).hexdigest()
            code_ok = hmac.compare_digest(given_hash, row["email_code_sha256"])
            if not code_ok:
                self._conn.execute(
                    "UPDATE pending_registrations SET attempts = attempts + 1 WHERE reg_id = ?",
                    (row["reg_id"],),
                )
                raise ValueError("信箱驗證碼無效或已過期，請確認最新收到的驗證碼或重新發起註冊")

            user_id = "usr_" + secrets.token_hex(16)
            mcp_slug = secrets.token_hex(12)
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                if self._conn.execute("SELECT 1 FROM users WHERE email = ?", (row["email"],)).fetchone():
                    self._conn.execute("ROLLBACK")
                    raise ValueError("此電子郵件已註冊")
                self._conn.execute(
                    """INSERT INTO users
                       (id, email, password_hash, totp_secret_enc, totp_enabled, pending_totp_enc,
                        last_totp_step, passkey_replace_allow, plan, subscription_expires_at,
                        session_version, mcp_slug, created_at, updated_at)
                       VALUES (?, ?, ?, '', 0, '', -1, 0, 'free', 0, 1, ?, ?, ?)""",
                    (user_id, row["email"], row["password_hash"], mcp_slug, now, now),
                )
                self._conn.execute("DELETE FROM pending_registrations WHERE reg_id = ?", (row["reg_id"],))
                self._conn.execute("COMMIT")
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise
            self._audit(user_id, "register_completed", ip, row["email"])
            return self.account_summary(user_id)

    async def complete_registration_and_pair(self, reg_id: str, email_code: str, totp_code: str = "",
                                             device_id: str = "", device_name: str = "",
                                             ip: str = "", user_agent: str = "") -> dict:
        """Completes Email+Password registration AND immediately pairs the Android device in one step."""
        clean_dev_id = re.sub(r"[^A-Za-z0-9._\-]", "", (device_id or "").strip())[:64]
        if len(clean_dev_id) < 6:
            raise ValueError("device_id 無效")
        safe_dev_name = clean_device_name(device_name)
        acct = self.complete_registration(reg_id, email_code, ip=ip)
        uid = acct["user_id"]
        now = int(time.time())
        raw_device_token = "pmd_" + secrets.token_urlsafe(36)
        tok_sha = hashlib.sha256(raw_device_token.encode("ascii")).hexdigest()
        with self._lock:
            row = self._conn.execute("SELECT email, mcp_slug FROM users WHERE id = ?", (uid,)).fetchone()
            self._conn.execute(
                "INSERT OR REPLACE INTO devices (device_id, user_id, device_name, token_sha256, created_at, last_seen_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (clean_dev_id, uid, safe_dev_name, tok_sha, now, now),
            )
            self._audit(uid, "register_and_paired", ip, f"{clean_dev_id}:{safe_dev_name}")
        await self._send_login_notification_safe(
            row["email"], method="Android App 註冊並自動配對", ip=ip,
            user_agent=user_agent, device_name=safe_dev_name,
        )
        host_only = self.public_host.split(":", 1)[0].strip("[]").lower()
        is_loopback = host_only in ("127.0.0.1", "localhost", "::1")
        ws_scheme = "ws" if is_loopback else "wss"
        http_scheme = "http" if is_loopback else "https"
        return {
            "status": "registered",
            "device_token": raw_device_token,
            "device_id": clean_dev_id,
            "device_name": safe_dev_name,
            "ws_url": f"{ws_scheme}://{self.public_host}/phone",
            "mcp_url": f"{http_scheme}://{self.public_host}/u/{row['mcp_slug']}/mcp",
            "shared_mcp_url": f"{http_scheme}://{self.public_host}/mcp",
            "account": self.account_summary(uid, current_device_id=clean_dev_id),
        }

    # ---------- Optional Software Key (TOTP Authenticator) Binding ----------

    def start_totp_setup(self, user_id: str) -> dict:
        totp_secret = generate_totp_secret()
        with self._lock:
            u = self._conn.execute("SELECT email, totp_enabled FROM users WHERE id = ?", (user_id,)).fetchone()
            if u is None:
                raise ValueError("帳號不存在")
            if int(u["totp_enabled"]) == 1:
                raise PermissionError("已啟用軟體金鑰（TOTP），請先停用後再重新設定")
            enc = self._enc_totp(totp_secret, user_id)
            self._conn.execute(
                "UPDATE users SET pending_totp_enc = ?, updated_at = ? WHERE id = ?",
                (enc, int(time.time()), user_id),
            )
            email = u["email"]
        return {
            "totp_secret": totp_secret,
            "otpauth_uri": build_otpauth_uri(email, totp_secret),
        }

    def _require_current_password(self, user_id: str, password: str) -> None:
        """Re-authenticate before binding a new sign-in factor without holding _lock during scrypt."""
        key = f"factor_pw_fail:{user_id}"
        with self._lock:
            now = time.monotonic()
            dq = self._login_attempts.get(key)
            if dq is not None:
                while dq and now - dq[0] > 600.0:
                    dq.popleft()
                if len(dq) >= 20:
                    raise PermissionError("rate_limited")
            u = self._conn.execute("SELECT password_hash FROM users WHERE id = ?", (user_id,)).fetchone()
            pw_hash = u["password_hash"] if u is not None else None
        if pw_hash is None or not verify_password(password or "", pw_hash):
            self.record_failure(key)
            raise PermissionError("password_required: 綁定新的驗證因子須輸入目前密碼")

    async def _send_login_notification_safe(self, *args, **kwargs) -> None:
        try:
            await self.mailer.send_login_notification(*args, **kwargs)
        except Exception as exc:
            log.warning("login notification email failed (non-fatal): %s", exc)

    def verify_totp_setup(self, user_id: str, totp_code: str, password: str = "", ip: str = "",
                          passkey_assertion: dict | None = None) -> dict:
        self.consume_rate_limit(f"totp_verify:{user_id}", limit=20, window=300.0)
        self._require_current_password(user_id, password)
        with self._lock:
            pk_cnt = self._conn.execute(
                "SELECT COUNT(*) AS c FROM passkeys WHERE user_id = ?", (user_id,)
            ).fetchone()["c"]
            if pk_cnt > 0:
                if not isinstance(passkey_assertion, dict):
                    raise PermissionError("passkey_required: 帳號已綁定硬體 Passkey，新增軟體金鑰須觸碰硬體金鑰驗證")
                self._verify_user_passkey_locked(user_id, passkey_assertion, purpose="add_totp", context_id="")
            u = self._conn.execute("SELECT pending_totp_enc, totp_enabled FROM users WHERE id = ?", (user_id,)).fetchone()
            if u is None:
                raise ValueError("帳號不存在")
            if int(u["totp_enabled"]) == 1:
                raise PermissionError("已啟用軟體金鑰（TOTP），請先停用後再重新設定")
            if not u["pending_totp_enc"]:
                raise ValueError("尚未發起軟體金鑰（TOTP）設定，請先產生密鑰")
            secret = self._dec_totp(u["pending_totp_enc"], user_id)
            step = verify_totp_code(secret, totp_code)
            if step is None:
                raise ValueError("6 位數 TOTP 驗證碼錯誤，請確認驗證器已加入本次密鑰")
            self._conn.execute(
                "UPDATE users SET totp_secret_enc = ?, totp_enabled = 1, pending_totp_enc = '', "
                "last_totp_step = ?, updated_at = ? WHERE id = ?",
                (u["pending_totp_enc"], step, int(time.time()), user_id),
            )
            self._audit(user_id, "totp_bound", ip)
        return self.account_summary(user_id)

    def disable_totp(self, user_id: str, password: str, totp_code: str,
                     passkey_assertion: dict | None = None, ip: str = "") -> dict:
        self.consume_rate_limit(f"totp_disable:{user_id}", limit=20, window=300.0)
        with self._lock:
            row_pw = self._conn.execute("SELECT password_hash FROM users WHERE id = ?", (user_id,)).fetchone()
            pw_hash = row_pw["password_hash"] if row_pw is not None else None
        if pw_hash is None or not verify_password(password, pw_hash):
            raise PermissionError("密碼錯誤")
        with self._lock:
            u = self._conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            if u is None:
                raise PermissionError("密碼錯誤")
            if int(u["totp_enabled"]):
                secret = self._dec_totp(u["totp_secret_enc"], user_id)
                step = verify_totp_code(secret, totp_code, last_used_step=int(u["last_totp_step"]))
                if step is None:
                    raise PermissionError("TOTP 驗證碼錯誤或已使用過")
            pk_cnt = self._conn.execute(
                "SELECT COUNT(*) AS c FROM passkeys WHERE user_id = ?", (user_id,)
            ).fetchone()["c"]
            if pk_cnt > 0:
                if not isinstance(passkey_assertion, dict):
                    raise PermissionError("passkey_required: 帳號已綁定硬體 Passkey，停用軟體金鑰須觸碰硬體金鑰驗證")
                self._verify_user_passkey_locked(user_id, passkey_assertion, purpose="disable_totp", context_id="")
            self._conn.execute(
                "UPDATE users SET totp_secret_enc = '', totp_enabled = 0, pending_totp_enc = '', "
                "updated_at = ? WHERE id = ?",
                (int(time.time()), user_id),
            )
            self._audit(user_id, "totp_unbound", ip)
        return self.account_summary(user_id)

    # ---------- Domain-separated Signed Sessions & MFA Tickets ----------

    def _sign_token(self, key: bytes, purpose: str, payload: dict) -> str:
        raw = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode()).rstrip(b"=").decode()
        sig = base64.urlsafe_b64encode(
            hmac.new(key, f"{purpose}.{raw}".encode("ascii"), hashlib.sha256).digest()
        ).rstrip(b"=").decode()
        return f"{raw}.{sig}"

    def _verify_token(self, key: bytes, purpose: str, token: str) -> dict | None:
        if not isinstance(token, str) or "." not in token or len(token) > 4096:
            return None
        raw, sig = token.rsplit(".", 1)
        expected = base64.urlsafe_b64encode(
            hmac.new(key, f"{purpose}.{raw}".encode("ascii"), hashlib.sha256).digest()
        ).rstrip(b"=").decode()
        if not hmac.compare_digest(sig, expected):
            return None
        try:
            obj = json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))
            if not isinstance(obj, dict) or obj.get("p") != purpose or int(obj.get("exp", 0)) <= time.time():
                return None
            return obj
        except Exception:
            return None

    def issue_web_session(self, user_id: str, ttl: int = 86400 * 7) -> tuple[str, str]:
        """Returns (session_cookie_value, csrf_token)."""
        with self._lock:
            row = self._conn.execute("SELECT session_version FROM users WHERE id = ?", (user_id,)).fetchone()
            if row is None:
                raise ValueError("unknown user")
            ver = int(row["session_version"])
        csrf = secrets.token_urlsafe(24)
        tok = self._sign_token(self._session_key, "web_session", {
            "p": "web_session",
            "uid": user_id,
            "ver": ver,
            "csrf": csrf,
            "exp": int(time.time()) + ttl,
        })
        return tok, csrf

    def verify_web_session(self, cookie_val: str, require_csrf: str | None = None) -> dict | None:
        obj = self._verify_token(self._session_key, "web_session", cookie_val)
        if obj is None:
            return None
        if require_csrf is not None:
            if not require_csrf or not hmac.compare_digest(require_csrf, str(obj.get("csrf", ""))):
                return None
        with self._lock:
            row = self._conn.execute(
                "SELECT id, email, session_version, mcp_slug, passkey_replace_allow, plan, subscription_expires_at "
                "FROM users WHERE id = ?",
                (obj.get("uid", ""),),
            ).fetchone()
            if row is None or int(row["session_version"]) != int(obj.get("ver", -1)):
                return None
            return dict(row) | {"csrf": obj["csrf"]}

    def revoke_all_sessions(self, user_id: str, ip: str = "") -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE users SET session_version = session_version + 1, updated_at = ? WHERE id = ?",
                (int(time.time()), user_id),
            )
            self._audit(user_id, "sessions_revoked", ip)
        if self.on_user_revoked:
            self.on_user_revoked(user_id)

    # ---------- Login (Dynamic Enforcement of Bound Software TOTP / Hardware Passkey) ----------

    def _authenticate_password(self, email: str, password: str, ip: str) -> dict:
        # BE-01: the per-IP limit is reserved BEFORE the email is parsed or any scrypt work runs, so a flood of
        # garbage emails is throttled like any other failed login and never burns scrypt CPU.
        ip_key = f"login_ip:{ip}"
        ip_ts = self.consume_rate_limit(ip_key, limit=20, window=300.0)
        try:
            norm_email = normalize_email(email)
        except ValueError:
            raise PermissionError("帳號或密碼錯誤") from None
        # BE-08: every limit is reserved atomically *before* the password is checked and refunded only on
        # success. A check-then-record-on-failure scheme lets parallel guesses all pass the check.
        # Per account the strict limit counts attempts from one address only, so knowing someone's email is not
        # enough to lock them out; a looser limit across all addresses still slows spread-out guessing.
        acct_ip_key = f"login_acct_ip:{norm_email}:{ip}"
        acct_key = f"login_acct:{norm_email}"
        acct_ip_ts = self.consume_rate_limit(acct_ip_key, limit=20, window=600.0)
        acct_ts = self.consume_rate_limit(acct_key, limit=50, window=3600.0)

        with self._lock:
            row = self._conn.execute("SELECT * FROM users WHERE email = ?", (norm_email,)).fetchone()
            user = dict(row) if row is not None else None
        # Run CPU-intensive scrypt outside self._lock so concurrent DB operations never stall.
        if user is None:
            verify_password(password, None)
            raise PermissionError("帳號或密碼錯誤")
        if not verify_password(password, user["password_hash"]):
            self._audit(user["id"], "login_failed_pw", ip)
            raise PermissionError("帳號或密碼錯誤")
        self.refund_rate_limit(ip_key, ip_ts)
        self.refund_rate_limit(acct_ip_key, acct_ip_ts)
        self.refund_rate_limit(acct_key, acct_ts)
        return user

    def _user_bound_keys(self, user_id: str) -> tuple[bool, list[str]]:
        """Returns (totp_enabled, hardware_passkey_cred_ids)."""
        with self._lock:
            u = self._conn.execute("SELECT totp_enabled FROM users WHERE id = ?", (user_id,)).fetchone()
            cids = [r["cred_id"] for r in self._conn.execute(
                "SELECT cred_id FROM passkeys WHERE user_id = ? ORDER BY created_at ASC", (user_id,)
            ).fetchall()]
        return bool(u and int(u["totp_enabled"])), cids

    def _issue_login_mfa_challenge(self, user_id: str, flow: str, need_totp: bool,
                                   cred_ids: list[str], extra: dict | None = None, *,
                                   session_version: int) -> dict:
        nonce = secrets.token_hex(12)
        payload = {
            "p": "login_mfa",
            "uid": user_id,
            # BE-07: binds the ticket to the session generation of the row whose password / social identity
            # was just verified; see _require_live_mfa_ticket_locked.
            "ver": int(session_version),
            "flow": flow,
            "need_totp": bool(need_totp),
            "need_pk": bool(cred_ids),
            "nonce": nonce,
            "exp": int(time.time()) + 180,
            **(extra or {}),
        }
        ticket = self._sign_token(self._mfa_ticket_key, "login_mfa", payload)
        out: dict = {
            "action": "mfa_required",
            "mfa_ticket": ticket,
            "require_totp": bool(need_totp),
            "require_passkey": bool(cred_ids),
        }
        if cred_ids:
            out["passkey_options"] = self.webauthn.build_assertion_options(
                user_id, cred_ids, purpose="login_mfa", context_id=nonce
            )
        return out

    def _reserve_mfa_attempt(self, user_id: str, nonce: str = "") -> float:
        """BE-08: atomically reserves one MFA attempt for the account (and for the login ticket) BEFORE any
        factor is checked, so parallel guesses cannot all slip past a stale read. Returns the `mfa_acct` hit
        timestamp, which the caller refunds only when the login succeeds; a ticket is good for 5 attempts."""
        acct_ts = self.consume_rate_limit(f"mfa_acct:{user_id}", limit=5, window=300.0)
        if nonce:
            try:
                self.consume_rate_limit(f"mfa_nonce:{nonce}", limit=5, window=300.0)
            except PermissionError:
                self.mark_mfa_nonce_used(nonce)
                raise
        return acct_ts

    def _require_live_mfa_ticket_locked(self, user_row, ticket: dict) -> tuple[bool, bool]:
        """BE-07: a login MFA ticket is honoured only for the account state it was issued against. It dies when
        sessions were revoked since (password change / reset, sign-out-everywhere) and when the set of bound
        factors changed, so a pre-issued ticket can never complete a login with fewer factors than the account
        requires now. Returns the live (need_totp, need_passkey). Caller holds self._lock."""
        ver = ticket.get("ver")
        if isinstance(ver, bool) or not isinstance(ver, int) or ver != int(user_row["session_version"]):
            raise PermissionError("登入驗證票證已失效，請重新登入")
        live_totp, live_cred_ids = self._user_bound_keys(user_row["id"])
        live_pk = bool(live_cred_ids)
        if live_totp != bool(ticket.get("need_totp")) or live_pk != bool(ticket.get("need_pk")):
            raise PermissionError("帳號安全設定已變更，請重新登入")
        return live_totp, live_pk

    def _verify_required_factors_locked(self, user_row, need_totp: bool, need_pk: bool,
                                        totp_code: str, passkey_assertion: dict | None,
                                        pk_purpose: str, pk_context_id: str, ip: str) -> str:
        """Enforces ALL bound security keys. If both TOTP and hardware Passkey are bound, BOTH must pass.
        Callers reserve the attempt first (`login_ip` + _reserve_mfa_attempt) and refund it only on success,
        so a failure here needs no separate rate-limit bookkeeping."""
        parts: list[str] = []
        if need_totp:
            totp_secret = self._dec_totp(user_row["totp_secret_enc"], user_row["id"])
            step = verify_totp_code(totp_secret, totp_code, last_used_step=int(user_row["last_totp_step"]))
            if step is None:
                self._audit(user_row["id"], "login_failed_totp", ip)
                raise PermissionError("需要有效的 6 位數軟體金鑰（TOTP）驗證碼")
            self._conn.execute(
                "UPDATE users SET last_totp_step = ?, updated_at = ? WHERE id = ?",
                (step, int(time.time()), user_row["id"]),
            )
            parts.append("TOTP")
        if need_pk:
            if not isinstance(passkey_assertion, dict):
                self._audit(user_row["id"], "login_failed_passkey_missing", ip)
                raise PermissionError("需要觸碰已綁定的實體硬體 Passkey 完成驗證")
            self._verify_user_passkey_locked(
                user_row["id"], passkey_assertion, purpose=pk_purpose, context_id=pk_context_id
            )
            parts.append("硬體 Passkey")
        return " + ".join(parts)

    async def login_web(self, email: str, password: str, totp_code: str = "",
                        ip: str = "", user_agent: str = "") -> dict:
        user = await asyncio.to_thread(self._authenticate_password, email, password, ip)
        need_totp, cred_ids = self._user_bound_keys(user["id"])
        need_pk = bool(cred_ids)
        if need_pk or (need_totp and not re.sub(r"[\s\-]", "", totp_code or "")):
            return self._issue_login_mfa_challenge(
                user["id"], "web", need_totp, cred_ids, session_version=user["session_version"]
            )
        method_suffix = ""
        if need_totp:
            ip_ts = self.consume_rate_limit(f"login_ip:{ip}", limit=20, window=300.0)
            mfa_ts = self._reserve_mfa_attempt(user["id"])
            with self._lock:
                fresh = self._conn.execute("SELECT * FROM users WHERE id = ?", (user["id"],)).fetchone()
                method_suffix = " + " + self._verify_required_factors_locked(
                    fresh, True, False, totp_code, None, "login_mfa", "", ip
                )
            self.refund_rate_limit(f"login_ip:{ip}", ip_ts)
            self.refund_rate_limit(f"mfa_acct:{user['id']}", mfa_ts)
        sess, csrf = self.issue_web_session(user["id"])
        method_label = f"Email + 密碼{method_suffix}"
        self._audit(user["id"], "login_web", ip, method_label)
        await self._send_login_notification_safe(
            user["email"], method=method_label, ip=ip, user_agent=user_agent
        )
        return {"session": sess, "csrf_token": csrf, "account": self.account_summary(user["id"])}

    async def complete_web_login_mfa(self, mfa_ticket: str, totp_code: str = "",
                                     passkey_assertion: dict | None = None,
                                     ip: str = "", user_agent: str = "") -> dict:
        # BE-08: every limit is reserved up front and refunded only when the login succeeds.
        ip_ts = self.consume_rate_limit(f"login_ip:{ip}", limit=20, window=300.0)
        ticket = self._verify_token(self._mfa_ticket_key, "login_mfa", mfa_ticket)
        if ticket is None or ticket.get("flow") != "web":
            raise PermissionError("登入驗證票證無效或已過期")
        uid = ticket["uid"]
        self.check_mfa_nonce_unused(ticket["nonce"])
        mfa_ts = self._reserve_mfa_attempt(uid, ticket["nonce"])
        with self._lock:
            user = self._conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
            if user is None:
                raise PermissionError("帳號不存在")
            need_totp, need_pk = self._require_live_mfa_ticket_locked(user, ticket)
            suffix = self._verify_required_factors_locked(
                user, need_totp, need_pk,
                totp_code, passkey_assertion, "login_mfa", ticket["nonce"], ip,
            )
            self.mark_mfa_nonce_used(ticket["nonce"])
            method_label = f"Email + 密碼 + {suffix}" if suffix else "Email + 密碼"
            self._audit(uid, "login_web", ip, method_label)
        self.refund_rate_limit(f"login_ip:{ip}", ip_ts)
        self.refund_rate_limit(f"mfa_acct:{uid}", mfa_ts)
        sess, csrf = self.issue_web_session(uid)
        await self._send_login_notification_safe(
            user["email"], method=method_label, ip=ip, user_agent=user_agent
        )
        return {"session": sess, "csrf_token": csrf, "account": self.account_summary(uid)}

    def change_password(self, user_id: str, old_password: str, new_password: str,
                        totp_code: str = "", passkey_assertion: dict | None = None, ip: str = "") -> None:
        self.consume_rate_limit(f"chpw:{user_id}", limit=20, window=300.0)
        with self._lock:
            u0 = self._conn.execute("SELECT email, password_hash FROM users WHERE id = ?", (user_id,)).fetchone()
            pw_hash0 = u0["password_hash"] if u0 is not None else None
            email0 = u0["email"] if u0 is not None else ""
        if pw_hash0 is None or not verify_password(old_password, pw_hash0):
            raise PermissionError("原密碼錯誤")
        validate_password_strength(new_password, email0)
        new_hash = hash_password(new_password)
        with self._lock:
            user = self._conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            if user is None:
                raise PermissionError("原密碼錯誤")
            next_step = int(user["last_totp_step"])
            if int(user["totp_enabled"]):
                totp_secret = self._dec_totp(user["totp_secret_enc"], user["id"])
                step = verify_totp_code(totp_secret, totp_code, last_used_step=next_step)
                if step is None:
                    raise PermissionError("TOTP 驗證碼錯誤或已使用過")
                next_step = step
            pk_cnt = self._conn.execute(
                "SELECT COUNT(*) AS c FROM passkeys WHERE user_id = ?", (user_id,)
            ).fetchone()["c"]
            if pk_cnt > 0:
                if not isinstance(passkey_assertion, dict):
                    raise PermissionError("passkey_required: 帳號已綁定硬體 Passkey，變更密碼須觸碰硬體金鑰驗證")
                self._verify_user_passkey_locked(user_id, passkey_assertion, purpose="change_password", context_id="")
            self._conn.execute(
                "UPDATE users SET password_hash = ?, last_totp_step = ?, session_version = session_version + 1, updated_at = ? WHERE id = ?",
                (new_hash, next_step, int(time.time()), user_id),
            )
            self._conn.execute("DELETE FROM devices WHERE user_id = ?", (user_id,))
            self._conn.execute("DELETE FROM mcp_oauth_grants WHERE user_id = ?", (user_id,))
            self._conn.execute("DELETE FROM mcp_client_tokens WHERE user_id = ?", (user_id,))
            self._conn.execute("DELETE FROM oauth_identities WHERE user_id = ?", (user_id,))
            self._audit(user_id, "password_changed", ip)
        if self.on_user_revoked:
            self.on_user_revoked(user_id)

    async def start_password_reset(self, email: str, ip: str = "") -> dict:
        """Sends a 6-digit password reset code if the email exists (never discloses existence)."""
        self.consume_rate_limit(f"pwreset_ip:{ip}", limit=5, window=600.0)
        norm_email = normalize_email(email)
        self.consume_rate_limit(f"pwreset_email:{norm_email}", limit=3, window=600.0)
        now = int(time.time())
        code = f"{secrets.randbelow(1_000_000):06d}"
        code_hash = hashlib.sha256(code.encode("ascii")).hexdigest()
        send_to = ""
        with self._lock:
            self._conn.execute("DELETE FROM password_resets WHERE expires_at < ?", (now,))
            user = self._conn.execute("SELECT id, email FROM users WHERE email = ?", (norm_email,)).fetchone()
            if user is not None:
                self._conn.execute(
                    """INSERT OR REPLACE INTO password_resets
                       (email, user_id, code_sha256, expires_at, attempts)
                       VALUES (?, ?, ?, ?, 0)""",
                    (norm_email, user["id"], code_hash, now + 600),
                )
                self._audit(user["id"], "password_reset_requested", ip)
                send_to = user["email"]
        if send_to:
            await self.mailer.send_password_reset_code(send_to, code)
        return {"status": "if_exists_sent", "expires_in": 600}

    async def complete_password_reset(self, email: str, email_code: str, new_password: str,
                                      totp_code: str = "", passkey_assertion: dict | None = None,
                                      ip: str = "") -> dict:
        self.consume_rate_limit(f"pwreset_fin_ip:{ip}", limit=10, window=600.0)
        norm_email = normalize_email(email)
        self.consume_rate_limit(f"pwreset_fin_email:{norm_email}", limit=5, window=600.0)
        validate_password_strength(new_password, norm_email)
        clean_code = re.sub(r"[\s\-]", "", email_code or "")
        given_hash = hashlib.sha256(clean_code.encode("utf-8")).hexdigest()
        new_hash = await asyncio.to_thread(hash_password, new_password)
        now = int(time.time())
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM password_resets WHERE email = ?", (norm_email,)
            ).fetchone()
            if row is None or row["expires_at"] < now:
                raise PermissionError("密碼重設驗證碼無效或已過期，請重新申請")
            if int(row["attempts"]) >= 5:
                self._conn.execute("DELETE FROM password_resets WHERE email = ?", (norm_email,))
                raise PermissionError("驗證碼錯誤次數過多，請重新申請")
            if not hmac.compare_digest(given_hash, row["code_sha256"]):
                self._conn.execute(
                    "UPDATE password_resets SET attempts = attempts + 1 WHERE email = ?",
                    (norm_email,),
                )
                raise PermissionError("密碼重設驗證碼無效或已過期，請重新申請")
            uid = row["user_id"]
            user = self._conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
            if user is None:
                raise PermissionError("帳號不存在")
            pk_cids = [
                r["cred_id"] for r in self._conn.execute(
                    "SELECT cred_id FROM passkeys WHERE user_id = ?", (uid,)
                ).fetchall()
            ]
            if pk_cids and not isinstance(passkey_assertion, dict):
                opts = self.webauthn.build_assertion_options(
                    uid, pk_cids, purpose="password_reset", context_id=norm_email
                )
                return {"action": "passkey_required", "passkey_options": opts}
            next_step = int(user["last_totp_step"])
            if int(user["totp_enabled"]):
                totp_secret = self._dec_totp(user["totp_secret_enc"], uid)
                step = verify_totp_code(totp_secret, totp_code, last_used_step=next_step)
                if step is None:
                    self._conn.execute(
                        "UPDATE password_resets SET attempts = attempts + 1 WHERE email = ?",
                        (norm_email,),
                    )
                    raise PermissionError("帳號已啟用軟體金鑰（TOTP），請輸入 6 位數 TOTP 驗證碼")
                next_step = step
            if pk_cids:
                try:
                    self._verify_user_passkey_locked(
                        uid, passkey_assertion, purpose="password_reset", context_id=norm_email
                    )
                except Exception:
                    self._conn.execute(
                        "UPDATE password_resets SET attempts = attempts + 1 WHERE email = ?",
                        (norm_email,),
                    )
                    raise
            self._conn.execute(
                "UPDATE users SET password_hash = ?, last_totp_step = ?, session_version = session_version + 1, updated_at = ? WHERE id = ?",
                (new_hash, next_step, now, uid),
            )
            self._conn.execute("DELETE FROM password_resets WHERE email = ?", (norm_email,))
            self._conn.execute("DELETE FROM mcp_oauth_grants WHERE user_id = ?", (uid,))
            self._conn.execute("DELETE FROM mcp_client_tokens WHERE user_id = ?", (uid,))
            self._conn.execute("DELETE FROM devices WHERE user_id = ?", (uid,))
            self._conn.execute("DELETE FROM oauth_identities WHERE user_id = ?", (uid,))
            self._audit(uid, "password_reset_completed", ip)
        if self.on_user_revoked:
            self.on_user_revoked(uid)
        return {"status": "password_reset"}

    async def delete_account(self, user_id: str, password: str, totp_code: str = "",
                             passkey_assertion: dict | None = None, ip: str = "") -> None:
        """Permanently deletes the account and all associated devices, passkeys, grants, and audit records."""
        self.consume_rate_limit(f"del_acct:{user_id}", limit=20, window=300.0)
        with self._lock:
            user = self._conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            if user is None:
                raise PermissionError("帳號不存在")
            pw_hash = user["password_hash"]
            email = user["email"]
            totp_enabled = bool(int(user["totp_enabled"]))
            totp_enc = user["totp_secret_enc"]
            last_step = int(user["last_totp_step"])
        ok_pw = await asyncio.to_thread(verify_password, password or "", pw_hash)
        if not ok_pw:
            raise PermissionError("密碼錯誤，無法刪除帳號")
        with self._lock:
            if totp_enabled:
                totp_secret = self._dec_totp(totp_enc, user_id)
                step = verify_totp_code(totp_secret, totp_code, last_used_step=last_step)
                if step is None:
                    raise PermissionError("帳號已啟用軟體金鑰（TOTP），請提供 6 位數 TOTP 驗證碼以確認刪除")
            pk_cnt = self._conn.execute(
                "SELECT COUNT(*) AS c FROM passkeys WHERE user_id = ?", (user_id,)
            ).fetchone()["c"]
            if pk_cnt > 0:
                if not isinstance(passkey_assertion, dict):
                    raise PermissionError("passkey_required: 帳號已綁定硬體 Passkey，刪除帳號須觸碰硬體金鑰驗證")
                self._verify_user_passkey_locked(user_id, passkey_assertion, purpose="delete_account", context_id="")
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute("DELETE FROM audit_logs WHERE user_id = ?", (user_id,))
                self._conn.execute("DELETE FROM password_resets WHERE user_id = ?", (user_id,))
                self._conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
                self._conn.execute("COMMIT")
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise
            self._active_delete_cooldown.pop(user_id, None)
        if self.on_user_revoked:
            self.on_user_revoked(user_id)
        try:
            await self.mailer.send_account_deleted_notification(email, ip=ip)
        except Exception:
            pass

    # ---------- App Login & Auto-Pairing to User's Own MCP + Device Quota (1 free / 4 paid) ----------

    def _effective_active_ids_locked(self, user_id: str, max_dev: int) -> set[str]:
        limit = max(1, int(max_dev))
        rows = self._conn.execute(
            "SELECT device_id FROM devices WHERE user_id = ? AND is_active = 1 ORDER BY created_at ASC LIMIT ?",
            (user_id, limit),
        ).fetchall()
        ids = {r["device_id"] for r in rows}
        if len(ids) < limit:
            now = int(time.time())
            row_del = self._conn.execute(
                "SELECT active_delete_cooldown_at FROM users WHERE id = ?", (user_id,)
            ).fetchone()
            db_del_at = int(row_del["active_delete_cooldown_at"] or 0) if row_del is not None else 0
            del_at = max(db_del_at, int(self._active_delete_cooldown.get(user_id, 0)))
            in_del_cooldown = del_at > 0 and (del_at + get_device_switch_cooldown_seconds() > now)
            if not in_del_cooldown:
                # Auto-fill open slots from standby devices so a user is never stuck with 0 active phones
                # when slots are empty (e.g. after kicking an old device or upgrading plan).
                standby = self._conn.execute(
                    "SELECT device_id FROM devices WHERE user_id = ? AND is_active = 0 ORDER BY created_at ASC LIMIT ?",
                    (user_id, limit - len(ids)),
                ).fetchall()
                for r in standby:
                    ids.add(r["device_id"])
                    self._conn.execute(
                        "UPDATE devices SET is_active = 1 WHERE user_id = ? AND device_id = ?",
                        (user_id, r["device_id"]),
                    )
        return ids

    async def _finalize_app_pairing(self, user_id: str, device_id: str, device_name: str,
                                    method_label: str, ip: str, user_agent: str) -> dict:
        clean_dev_id = re.sub(r"[^A-Za-z0-9._\-]", "", (device_id or "").strip())[:64]
        if len(clean_dev_id) < 6:
            raise ValueError("device_id 無效")
        safe_dev_name = clean_device_name(device_name)
        now = int(time.time())
        raw_device_token = "pmd_" + secrets.token_urlsafe(36)
        tok_sha = hashlib.sha256(raw_device_token.encode("ascii")).hexdigest()
        assigned_active = False

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                fresh = self._conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
                pro_active = False  # self-hosted: no paid plans, cooldown is DEVICE_SWITCH_COOLDOWN_SECONDS for all
                max_dev = effective_max_devices(
                    fresh["plan"], int(fresh["subscription_expires_at"]), 0, now
                )
                cooldown_exempt = pro_active
                del_at = max(int(fresh["active_delete_cooldown_at"] or 0), int(self._active_delete_cooldown.get(user_id, 0)))
                in_cooldown = (not cooldown_exempt) and del_at > 0 and (del_at + get_device_switch_cooldown_seconds() > now)
                existing = self._conn.execute(
                    "SELECT device_id, is_active FROM devices WHERE user_id = ? AND device_id = ?",
                    (user_id, clean_dev_id),
                ).fetchone()
                active_ids = self._effective_active_ids_locked(user_id, max_dev)
                if existing is not None:
                    # Keep active if already in active_ids; auto-activate if a free slot is open and not in cooldown
                    new_active = 1 if (clean_dev_id in active_ids or (len(active_ids) < max_dev and not in_cooldown)) else 0
                    self._conn.execute(
                        "UPDATE devices SET device_name = ?, token_sha256 = ?, is_active = ?, last_seen_at = ? "
                        "WHERE user_id = ? AND device_id = ?",
                        (safe_dev_name, tok_sha, new_active, now, user_id, clean_dev_id),
                    )
                    assigned_active = bool(new_active)
                else:
                    # Allow login even when over quota or in switch cooldown; extra phones start in standby (is_active=0)
                    new_active = 1 if (len(active_ids) < max_dev and not in_cooldown) else 0
                    self._conn.execute(
                        "INSERT INTO devices (device_id, user_id, device_name, token_sha256, is_active, created_at, last_seen_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (clean_dev_id, user_id, safe_dev_name, tok_sha, new_active, now, now),
                    )
                    assigned_active = bool(new_active)
                self._conn.execute("COMMIT")
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise
            self._audit(user_id, "login_app_paired", ip, f"{clean_dev_id}:{safe_dev_name}:active={int(assigned_active)}")
            email = fresh["email"]
            mcp_slug = fresh["mcp_slug"]

        if existing is not None and self.on_user_revoked:
            # The same phone paired again: its token changed, so the connection made with the old one is dropped.
            self.on_user_revoked(user_id, clean_dev_id)

        await self._send_login_notification_safe(
            email, method=method_label, ip=ip,
            user_agent=user_agent, device_name=safe_dev_name,
        )
        summary = self.account_summary(user_id, current_device_id=clean_dev_id)
        host_only = self.public_host.split(":", 1)[0].strip("[]").lower()
        is_loopback = host_only in ("127.0.0.1", "localhost", "::1")
        ws_scheme = "ws" if is_loopback else "wss"
        http_scheme = "http" if is_loopback else "https"
        return {
            "device_token": raw_device_token,
            "device_id": clean_dev_id,
            "device_name": safe_dev_name,
            "device_active": assigned_active,
            "ws_url": f"{ws_scheme}://{self.public_host}/phone",
            "mcp_url": f"{http_scheme}://{self.public_host}/u/{mcp_slug}/mcp",
            "shared_mcp_url": f"{http_scheme}://{self.public_host}/mcp",
            "account": summary,
        }

    async def login_app_and_pair(self, email: str, password: str, totp_code: str = "",
                                 device_id: str = "", device_name: str = "",
                                 ip: str = "", user_agent: str = "") -> dict:
        clean_dev_id = re.sub(r"[^A-Za-z0-9._\-]", "", (device_id or "").strip())[:64]
        if len(clean_dev_id) < 6:
            raise ValueError("device_id 無效")
        safe_dev_name = clean_device_name(device_name)
        user = await asyncio.to_thread(self._authenticate_password, email, password, ip)
        need_totp, cred_ids = self._user_bound_keys(user["id"])
        need_pk = bool(cred_ids)
        if need_pk or (need_totp and not re.sub(r"[\s\-]", "", totp_code or "")):
            return self._issue_login_mfa_challenge(
                user["id"], "app", need_totp, cred_ids,
                extra={"dev_id": clean_dev_id, "dev_name": safe_dev_name},
                session_version=user["session_version"],
            )
        method_label = "Android App 登入並自動配對"
        if need_totp:
            ip_ts = self.consume_rate_limit(f"login_ip:{ip}", limit=20, window=300.0)
            mfa_ts = self._reserve_mfa_attempt(user["id"])
            with self._lock:
                fresh = self._conn.execute("SELECT * FROM users WHERE id = ?", (user["id"],)).fetchone()
                suffix = self._verify_required_factors_locked(
                    fresh, True, False, totp_code, None, "login_mfa", "", ip
                )
                method_label = f"Android App 登入（{suffix}）"
            self.refund_rate_limit(f"login_ip:{ip}", ip_ts)
            self.refund_rate_limit(f"mfa_acct:{user['id']}", mfa_ts)
        return await self._finalize_app_pairing(
            user["id"], clean_dev_id, safe_dev_name, method_label, ip, user_agent
        )

    async def complete_app_login_mfa(self, mfa_ticket: str, totp_code: str = "",
                                     passkey_assertion: dict | None = None,
                                     ip: str = "", user_agent: str = "") -> dict:
        # BE-08: every limit is reserved up front and refunded only when the login succeeds.
        ip_ts = self.consume_rate_limit(f"login_ip:{ip}", limit=20, window=300.0)
        ticket = self._verify_token(self._mfa_ticket_key, "login_mfa", mfa_ticket)
        if ticket is None or ticket.get("flow") != "app":
            raise PermissionError("登入驗證票證無效或已過期")
        uid = ticket["uid"]
        self.check_mfa_nonce_unused(ticket["nonce"])
        mfa_ts = self._reserve_mfa_attempt(uid, ticket["nonce"])
        with self._lock:
            user = self._conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
            if user is None:
                raise PermissionError("帳號不存在")
            need_totp, need_pk = self._require_live_mfa_ticket_locked(user, ticket)
            suffix = self._verify_required_factors_locked(
                user, need_totp, need_pk,
                totp_code, passkey_assertion, "login_mfa", ticket["nonce"], ip,
            )
            self.mark_mfa_nonce_used(ticket["nonce"])
        self.refund_rate_limit(f"login_ip:{ip}", ip_ts)
        self.refund_rate_limit(f"mfa_acct:{uid}", mfa_ts)
        return await self._finalize_app_pairing(
            uid, ticket["dev_id"], ticket["dev_name"],
            f"Android App 登入（{suffix}）" if suffix else "Android App 登入並自動配對",
            ip, user_agent,
        )

    def authenticate_device_token(self, raw_token: str, require_active: bool = False) -> dict | None:
        tok = (raw_token or "").strip()
        if not tok.startswith("pmd_") or len(tok) > 256:
            return None
        sha = hashlib.sha256(tok.encode("ascii")).hexdigest()
        with self._lock:
            row = self._conn.execute(
                """SELECT d.device_id, d.device_name, d.user_id, d.is_active, d.created_at,
                          u.email, u.plan, u.subscription_expires_at, u.extra_devices,
                          u.passkey_replace_allow, u.mcp_slug
                   FROM devices d JOIN users u ON u.id = d.user_id
                   WHERE d.token_sha256 = ?""",
                (sha,),
            ).fetchone()
            if row is None:
                return None
            max_dev = effective_max_devices(
                row["plan"], int(row["subscription_expires_at"]), int(row["extra_devices"])
            )
            allowed_ids = self._effective_active_ids_locked(row["user_id"], max_dev)
            is_active = row["device_id"] in allowed_ids
            if require_active and not is_active:
                return None
            self._conn.execute(
                "UPDATE devices SET last_seen_at = ? WHERE user_id = ? AND device_id = ?",
                (int(time.time()), row["user_id"], row["device_id"]),
            )
            out = dict(row)
            out["is_active"] = is_active
            return out

    def switch_active_device(self, user_id: str, activate_device_id: str,
                             deactivate_device_id: str = "", ip: str = "",
                             current_device_id: str = "") -> tuple[dict, list[str]]:
        """Switches an active phone slot to `activate_device_id`.
        The cooldown (DEVICE_SWITCH_COOLDOWN_SECONDS, default 1 hour) applies to every account.
        Returns (account_summary, deactivated_device_ids).
        """
        target_id = (activate_device_id or "").strip()
        drop_id = (deactivate_device_id or "").strip()
        if not target_id:
            raise ValueError("請指定要啟用的裝置")
        now = int(time.time())
        deactivated: list[str] = []
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                u = self._conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
                if u is None:
                    self._conn.execute("ROLLBACK")
                    raise ValueError("帳號不存在")
                target = self._conn.execute(
                    "SELECT device_id FROM devices WHERE user_id = ? AND device_id = ?",
                    (user_id, target_id),
                ).fetchone()
                if target is None:
                    self._conn.execute("ROLLBACK")
                    raise ValueError("找不到指定裝置")

                pro_active = False  # self-hosted: no paid plans
                max_dev = effective_max_devices(u["plan"], int(u["subscription_expires_at"]), 0, now)
                cooldown_exempt = pro_active
                last_sw = int(u["last_device_switch_at"] or 0)
                cooldown_until = 0 if cooldown_exempt else (last_sw + get_device_switch_cooldown_seconds() if last_sw > 0 else 0)

                active_ids = self._effective_active_ids_locked(user_id, max_dev)
                if target_id in active_ids:
                    self._conn.execute("COMMIT")
                    return self.account_summary(user_id, current_device_id=current_device_id), []

                # Enforce switch cooldown when swapping out an occupied slot OR while an active-device
                # deletion cooldown is active (prevents delete + manual switch bypass).
                needs_swap = len(active_ids) >= max_dev
                del_at = max(int(u["active_delete_cooldown_at"] or 0), int(self._active_delete_cooldown.get(user_id, 0)))
                del_until = 0 if cooldown_exempt else (del_at + get_device_switch_cooldown_seconds() if del_at > 0 else 0)
                eff_until = max(cooldown_until, del_until)
                if (needs_swap or del_until > now) and not cooldown_exempt and eff_until > now:
                    rem = eff_until - now
                    mins = max(1, (rem + 59) // 60)
                    self._conn.execute("ROLLBACK")
                    raise CooldownError(
                        f"device_switch_cooldown: 切換分配手機冷卻中，請於 {mins} 分鐘後再試（冷卻時間由管理者在 .env 的 DEVICE_SWITCH_COOLDOWN_SECONDS 設定）",
                        retry_after=rem,
                    )

                # Normalize any stale is_active flags beyond max_dev first
                all_active_rows = self._conn.execute(
                    "SELECT device_id FROM devices WHERE user_id = ? AND is_active = 1 ORDER BY created_at ASC",
                    (user_id,),
                ).fetchall()
                for r in all_active_rows:
                    if r["device_id"] not in active_ids:
                        self._conn.execute(
                            "UPDATE devices SET is_active = 0 WHERE user_id = ? AND device_id = ?",
                            (user_id, r["device_id"]),
                        )
                        deactivated.append(r["device_id"])

                if len(active_ids) >= max_dev:
                    if drop_id and drop_id in active_ids and drop_id != target_id:
                        victim = drop_id
                    else:
                        victim = next(
                            r["device_id"] for r in all_active_rows if r["device_id"] in active_ids
                        )
                    self._conn.execute(
                        "UPDATE devices SET is_active = 0 WHERE user_id = ? AND device_id = ?",
                        (user_id, victim),
                    )
                    deactivated.append(victim)

                self._conn.execute(
                    "UPDATE devices SET is_active = 1 WHERE user_id = ? AND device_id = ?",
                    (user_id, target_id),
                )
                if needs_swap and not cooldown_exempt:
                    self._conn.execute(
                        "UPDATE users SET last_device_switch_at = ?, active_delete_cooldown_at = 0, updated_at = ? WHERE id = ?",
                        (now, now, user_id),
                    )
                    self._active_delete_cooldown.pop(user_id, None)
                elif del_at > 0:
                    self._conn.execute(
                        "UPDATE users SET active_delete_cooldown_at = 0, updated_at = ? WHERE id = ?",
                        (now, user_id),
                    )
                    self._active_delete_cooldown.pop(user_id, None)
                self._conn.execute("COMMIT")
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise
            self._audit(user_id, "device_switched", ip, f"activate={target_id}:deactivated={','.join(deactivated)}")
        return self.account_summary(user_id, current_device_id=current_device_id), deactivated

    def rename_device(self, user_id: str, device_id: str, new_name: str, ip: str = "") -> str:
        safe = clean_device_name(new_name)
        with self._lock:
            cur = self._conn.execute(
                "UPDATE devices SET device_name = ? WHERE user_id = ? AND device_id = ?",
                (safe, user_id, device_id),
            )
            if cur.rowcount == 0:
                raise ValueError("找不到指定裝置")
            self._audit(user_id, "device_renamed", ip, f"{device_id}->{safe}")
        return safe

    def remove_device(self, user_id: str, device_id: str, ip: str = "") -> None:
        now = int(time.time())
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                dev = self._conn.execute(
                    "SELECT is_active FROM devices WHERE user_id = ? AND device_id = ?",
                    (user_id, device_id),
                ).fetchone()
                if dev is None:
                    self._conn.execute("ROLLBACK")
                    raise ValueError("找不到指定裝置")
                was_active = bool(int(dev["is_active"]))
                self._conn.execute(
                    "DELETE FROM devices WHERE user_id = ? AND device_id = ?",
                    (user_id, device_id),
                )
                if was_active:
                    u = self._conn.execute(
                        "SELECT plan, subscription_expires_at, extra_devices FROM users WHERE id = ?",
                        (user_id,),
                    ).fetchone()
                    if u is not None:
                        pro_active = False  # self-hosted: no paid plans
                        cooldown_exempt = pro_active
                        if not cooldown_exempt:
                            self._active_delete_cooldown[user_id] = now
                            self._conn.execute(
                                "UPDATE users SET last_device_switch_at = ?, active_delete_cooldown_at = ?, updated_at = ? WHERE id = ?",
                                (now, now, now, user_id),
                            )
                self._conn.execute("COMMIT")
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise
            self._audit(user_id, "device_removed", ip, device_id)

    # ---------- Social OAuth (Google / GitHub / Meta — Bind-Only, NEVER Register) ----------

    def start_social_flow(
        self,
        provider: str,
        purpose: str,
        user_id: str = "",
        password: str = "",
        totp_code: str = "",
        passkey_assertion: dict | None = None,
    ) -> dict:
        if provider not in SOCIAL_PROVIDERS:
            raise ValueError("僅支援 google、github、meta")
        if purpose not in ("bind", "login"):
            raise ValueError("invalid social flow purpose")
        totp_verified = False
        if purpose == "bind":
            if not user_id:
                raise PermissionError("必須先登入既有帳號才能綁定第三方帳號")
            # R2-BE-06: binding a third-party OAuth login grants future sign-in access, so require
            # Step-Up verification (current password + hardware Passkey if bound; optional TOTP here
            # or mandatory at callback if TOTP is enabled).
            self._require_current_password(user_id, password)
            with self._lock:
                u = self._conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
                if u is None:
                    raise PermissionError("帳號不存在")
                pk_cnt = self._conn.execute(
                    "SELECT COUNT(*) AS c FROM passkeys WHERE user_id = ?", (user_id,)
                ).fetchone()["c"]
                if pk_cnt > 0:
                    if not isinstance(passkey_assertion, dict):
                        raise PermissionError(
                            "passkey_required: 帳號已綁定硬體 Passkey，綁定第三方帳號須觸碰硬體金鑰驗證"
                        )
                    self._verify_user_passkey_locked(user_id, passkey_assertion, purpose="social_bind", context_id="")
                if int(u["totp_enabled"]) and (totp_code or "").strip():
                    totp_secret = self._dec_totp(u["totp_secret_enc"], u["id"])
                    step = verify_totp_code(totp_secret, totp_code, last_used_step=int(u["last_totp_step"]))
                    if step is None:
                        raise PermissionError("綁定第三方帳號需提供有效的 TOTP 六位數驗證碼")
                    self._conn.execute(
                        "UPDATE users SET last_totp_step = ?, updated_at = ? WHERE id = ?",
                        (step, int(time.time()), user_id),
                    )
                    totp_verified = True
        now = time.time()
        with self._lock:
            for k in [k for k, v in list(self._social_states.items()) if v["exp"] < now]:
                self._social_states.pop(k, None)
            while len(self._social_states) >= 2048:
                self._social_states.pop(next(iter(self._social_states)), None)
            state = secrets.token_urlsafe(24)
            verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode("ascii")
            challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
            self._social_states[state] = {
                "provider": provider,
                "purpose": purpose,
                "user_id": user_id,
                "verifier": verifier,
                "totp_verified": totp_verified,
                "exp": now + 300,
            }
        cb = f"{self.base_url}/auth/social/{provider}/callback"
        url = self.social.authorize_url(provider, cb, state, challenge)
        return {"url": url, "state": state}

    async def handle_social_callback(self, provider: str, state: str, code: str,
                                     session_user_id: str = "", totp_code: str = "",
                                     ip: str = "", user_agent: str = "") -> dict:
        self.check_rate_limit(f"social_cb:{ip}", limit=15, window=60.0)
        if provider not in SOCIAL_PROVIDERS:
            raise ValueError("unsupported provider")
        with self._lock:
            st = self._social_states.pop(state or "", None)
        if st is None or st["exp"] < time.time() or st["provider"] != provider:
            raise ValueError("OAuth state 無效、已過期或已重複使用")

        cb = f"{self.base_url}/auth/social/{provider}/callback"
        ident = await self.social.exchange_code(provider, code, cb, st["verifier"])
        ext_uid = str(ident["provider_user_id"]).strip()
        ext_email = str(ident.get("email") or "").strip().lower()
        if not ext_uid:
            raise ValueError("upstream IdP returned no user id")

        if st["purpose"] == "bind":
            if not session_user_id or session_user_id != st["user_id"]:
                raise PermissionError("綁定失敗：請在同一個已登入會話完成綁定")
            with self._lock:
                user = self._conn.execute("SELECT * FROM users WHERE id = ?", (session_user_id,)).fetchone()
                if user is None:
                    raise PermissionError("帳號不存在")
                # If software TOTP is enabled on this account, require TOTP verification for linking social login
                # (unless already verified & burned during start_social_flow).
                now = int(time.time())
                if int(user["totp_enabled"]) and not st.get("totp_verified"):
                    totp_secret = self._dec_totp(user["totp_secret_enc"], user["id"])
                    step = verify_totp_code(totp_secret, totp_code, last_used_step=int(user["last_totp_step"]))
                    if step is None:
                        raise PermissionError("綁定第三方帳號需提供有效的 TOTP 六位數驗證碼")
                    self._conn.execute(
                        "UPDATE users SET last_totp_step = ?, updated_at = ? WHERE id = ?",
                        (step, now, session_user_id),
                    )
                clash = self._conn.execute(
                    "SELECT user_id FROM oauth_identities WHERE provider = ? AND provider_user_id = ?",
                    (provider, ext_uid),
                ).fetchone()
                if clash is not None and clash["user_id"] != session_user_id:
                    raise ValueError("此第三方帳號已綁定至其他帳號")
                self._conn.execute(
                    """INSERT INTO oauth_identities (user_id, provider, provider_user_id, provider_email, created_at)
                       VALUES (?, ?, ?, ?, ?)
                       ON CONFLICT(user_id, provider) DO UPDATE SET
                       provider_user_id = excluded.provider_user_id,
                       provider_email = excluded.provider_email""",
                    (session_user_id, provider, ext_uid, ext_email, now),
                )
                self._audit(session_user_id, f"social_bound:{provider}", ip, ext_uid)
            return {"action": "bound", "provider": provider, "account": self.account_summary(session_user_id)}

        # purpose == "login": STRICTLY BIND-ONLY (never auto-register, never auto-merge by email!)
        with self._lock:
            bound = self._conn.execute(
                """SELECT u.* FROM oauth_identities oi
                   JOIN users u ON u.id = oi.user_id
                   WHERE oi.provider = ? AND oi.provider_user_id = ?""",
                (provider, ext_uid),
            ).fetchone()
        if bound is None:
            self.record_failure(f"social_cb:{ip}")
            raise PermissionError(
                "social_not_bound: Google / GitHub / Meta 僅供已註冊帳號綁定後登入，無法直接註冊"
            )
        need_totp, cred_ids = self._user_bound_keys(bound["id"])
        if not need_totp and not cred_ids:
            sess, csrf = self.issue_web_session(bound["id"])
            method_label = f"{provider.capitalize()} 綁定登入"
            self._audit(bound["id"], f"login_social:{provider}", ip, method_label)
            await self._send_login_notification_safe(bound["email"], method=method_label, ip=ip)
            return {"action": "logged_in", "session": sess, "csrf_token": csrf, "account": self.account_summary(bound["id"])}
        return self._issue_login_mfa_challenge(
            bound["id"], "social", need_totp, cred_ids, extra={"prv": provider},
            session_version=bound["session_version"],
        ) | {"provider": provider}

    async def complete_social_login_mfa(self, mfa_ticket: str, totp_code: str = "",
                                        passkey_assertion: dict | None = None,
                                        ip: str = "", user_agent: str = "") -> dict:
        # BE-08: every limit is reserved up front and refunded only when the login succeeds.
        ip_ts = self.consume_rate_limit(f"login_ip:{ip}", limit=20, window=300.0)
        ticket = self._verify_token(self._mfa_ticket_key, "login_mfa", mfa_ticket)
        if ticket is None or ticket.get("flow") != "social":
            raise PermissionError("MFA 驗證票證無效或已過期")
        uid = ticket["uid"]
        provider = ticket["prv"]
        self.check_mfa_nonce_unused(ticket["nonce"])
        mfa_ts = self._reserve_mfa_attempt(uid, ticket["nonce"])

        with self._lock:
            user = self._conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
            if user is None:
                raise PermissionError("帳號不存在")
            need_totp, need_pk = self._require_live_mfa_ticket_locked(user, ticket)
            suffix = self._verify_required_factors_locked(
                user, need_totp, need_pk,
                totp_code, passkey_assertion, "login_mfa", ticket["nonce"], ip,
            )
            method_label = f"{provider.capitalize()} + {suffix}" if suffix else provider.capitalize()
            self.mark_mfa_nonce_used(ticket["nonce"])
            self._audit(uid, f"login_social:{provider}", ip, method_label)
        self.refund_rate_limit(f"login_ip:{ip}", ip_ts)
        self.refund_rate_limit(f"mfa_acct:{uid}", mfa_ts)

        sess, csrf = self.issue_web_session(uid)
        await self._send_login_notification_safe(
            user["email"], method=method_label, ip=ip, user_agent=user_agent
        )
        return {"session": sess, "csrf_token": csrf, "account": self.account_summary(uid)}

    def unbind_social(self, user_id: str, provider: str, ip: str = "") -> dict:
        if provider not in SOCIAL_PROVIDERS:
            raise ValueError("unsupported provider")
        with self._lock:
            self._conn.execute(
                "DELETE FROM oauth_identities WHERE user_id = ? AND provider = ?",
                (user_id, provider),
            )
            self._audit(user_id, f"social_unbound:{provider}", ip)
        return self.account_summary(user_id)

    # ---------- Hardware Passkeys & "Use Passkey Touch Instead of Allow" ----------

    def start_passkey_registration(self, user_id: str) -> dict:
        with self._lock:
            user = self._conn.execute("SELECT email FROM users WHERE id = ?", (user_id,)).fetchone()
            if user is None:
                raise ValueError("unknown user")
            existing = [
                r["cred_id"] for r in self._conn.execute(
                    "SELECT cred_id FROM passkeys WHERE user_id = ?", (user_id,)
                ).fetchall()
            ]
        return self.webauthn.build_registration_options(user_id, user["email"], existing)

    def complete_passkey_registration(self, user_id: str, credential: dict,
                                      name: str = "Hardware Key",
                                      step_up_assertion: dict | None = None,
                                      password: str = "",
                                      ip: str = "",
                                      totp_code: str = "") -> dict:
        # BE-09: a new sign-in factor may only be bound after EVERY factor already on the account has been
        # presented again; password + session alone must not be enough to add a Passkey to a TOTP account.
        # The attempt is reserved atomically up front (20 per 5 minutes per account) and given back once the
        # existing factors check out, so only failed re-authentication (i.e. guessing) is throttled.
        add_key = f"add_pk:{user_id}"
        add_ts = self.consume_rate_limit(add_key, limit=20, window=300.0)
        self._require_current_password(user_id, password)
        with self._lock:
            pk_cnt = int(self._conn.execute(
                "SELECT COUNT(*) AS c FROM passkeys WHERE user_id = ?", (user_id,)
            ).fetchone()["c"])
            u_totp = self._conn.execute(
                "SELECT totp_enabled, totp_secret_enc, last_totp_step FROM users WHERE id = ?", (user_id,)
            ).fetchone()
            totp_on = u_totp is not None and int(u_totp["totp_enabled"]) != 0
            if pk_cnt > 0 and not totp_on:
                raise PermissionError(
                    "totp_required: 帳號已綁定硬體 Passkey，新增額外硬體金鑰須先啟用 TOTP，並以密碼＋TOTP 驗證"
                )
            if totp_on:
                secret = self._dec_totp(u_totp["totp_secret_enc"], user_id)
                step = verify_totp_code(secret, totp_code, last_used_step=int(u_totp["last_totp_step"]))
                if step is None:
                    raise PermissionError("totp_required: 帳號已啟用 TOTP，新增硬體 Passkey 須先通過 6 位數 TOTP 驗證")
                self._conn.execute(
                    "UPDATE users SET last_totp_step = ?, updated_at = ? WHERE id = ?",
                    (step, int(time.time()), user_id),
                )
        # BE-01: Adding an additional hardware key requires BOTH current password AND TOTP (never password-only
        # once a Passkey is bound), while avoiding repeated USB key unplug/replug.
        _ = step_up_assertion
        self.refund_rate_limit(add_key, add_ts)
        verified = self.webauthn.verify_hardware_registration(user_id, credential)
        safe_name = clean_device_name(name)
        now = int(time.time())
        with self._lock:
            clash = self._conn.execute(
                "SELECT user_id FROM passkeys WHERE cred_id = ?", (verified["cred_id"],)
            ).fetchone()
            if clash is not None:
                raise ValueError("此硬體金鑰已經註冊過")
            self._conn.execute(
                """INSERT INTO passkeys (cred_id, user_id, name, public_key_pem, alg, aaguid, sign_count, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (verified["cred_id"], user_id, safe_name, verified["public_key_pem"],
                 verified["alg"], verified["aaguid"], verified["sign_count"], now),
            )
            self._audit(user_id, "passkey_registered", ip, f"{safe_name}:{verified['aaguid']}")
        return self.account_summary(user_id)

    def delete_passkey(self, user_id: str, cred_id: str, passkey_assertion: dict | None = None,
                       ip: str = "") -> dict:
        with self._lock:
            target = self._conn.execute(
                "SELECT cred_id FROM passkeys WHERE user_id = ? AND cred_id = ?", (user_id, cred_id)
            ).fetchone()
            if target is None:
                raise ValueError("找不到該把硬體 Passkey")
            if not isinstance(passkey_assertion, dict):
                raise PermissionError("passkey_required: 移除硬體 Passkey 須先觸碰已綁定的硬體金鑰驗證")
            self._verify_user_passkey_locked(user_id, passkey_assertion, purpose="delete_passkey", context_id=cred_id)
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    "DELETE FROM passkeys WHERE user_id = ? AND cred_id = ?", (user_id, cred_id)
                )
                if cur.rowcount == 0:
                    self._conn.execute("ROLLBACK")
                    raise ValueError("找不到該把硬體 Passkey")
                rem = self._conn.execute(
                    "SELECT COUNT(*) AS c FROM passkeys WHERE user_id = ?", (user_id,)
                ).fetchone()["c"]
                # Invariant: if 0 passkeys remain, "use passkey touch instead of Allow" MUST reset to OFF
                if rem == 0:
                    self._conn.execute(
                        "UPDATE users SET passkey_replace_allow = 0, updated_at = ? WHERE id = ?",
                        (int(time.time()), user_id),
                    )
                self._conn.execute("COMMIT")
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise
            self._audit(user_id, "passkey_deleted", ip, cred_id[:24])
        return self.account_summary(user_id)

    def set_passkey_replace_allow(self, user_id: str, enabled: bool,
                                  passkey_assertion: dict | None = None, ip: str = "") -> dict:
        with self._lock:
            u = self._conn.execute(
                "SELECT passkey_replace_allow FROM users WHERE id = ?", (user_id,)
            ).fetchone()
            count = self._conn.execute(
                "SELECT COUNT(*) AS c FROM passkeys WHERE user_id = ?", (user_id,)
            ).fetchone()["c"]
            if enabled and count == 0:
                raise ValueError("請先綁定至少一把硬體 Passkey，才能開啟「用 Passkey 觸碰代替按允許」")
            if not enabled and count > 0 and u is not None and int(u["passkey_replace_allow"]):
                if not isinstance(passkey_assertion, dict):
                    raise PermissionError("passkey_required: 關閉「用 Passkey 觸碰代替按允許」須先觸碰已綁定的硬體金鑰驗證")
                self._verify_user_passkey_locked(user_id, passkey_assertion, purpose="passkey_policy", context_id="disable")
            self._conn.execute(
                "UPDATE users SET passkey_replace_allow = ?, updated_at = ? WHERE id = ?",
                (1 if enabled else 0, int(time.time()), user_id),
            )
            self._audit(user_id, "passkey_policy_updated", ip, f"replace_allow={enabled}")
        return self.account_summary(user_id)

    def start_passkey_assertion(self, user_id: str, purpose: str, context_id: str = "") -> dict:
        with self._lock:
            creds = [
                r["cred_id"] for r in self._conn.execute(
                    "SELECT cred_id FROM passkeys WHERE user_id = ?", (user_id,)
                ).fetchall()
            ]
        return self.webauthn.build_assertion_options(user_id, creds, purpose=purpose, context_id=context_id)

    def _verify_user_passkey_locked(self, user_id: str, assertion: dict,
                                    purpose: str, context_id: str = "") -> None:
        cred_id = str((assertion or {}).get("id") or "")
        row = self._conn.execute(
            "SELECT * FROM passkeys WHERE user_id = ? AND cred_id = ?", (user_id, cred_id)
        ).fetchone()
        if row is None:
            raise PermissionError("找不到對應的硬體 Passkey")
        new_count = self.webauthn.verify_assertion(
            user_id, assertion, dict(row), purpose=purpose, context_id=context_id
        )
        self._conn.execute(
            "UPDATE passkeys SET sign_count = ? WHERE user_id = ? AND cred_id = ?",
            (new_count, user_id, cred_id),
        )

    def verify_passkey_touch(self, user_id: str, assertion: dict,
                             purpose: str, context_id: str = "", ip: str = "") -> None:
        with self._lock:
            self._verify_user_passkey_locked(user_id, assertion, purpose=purpose, context_id=context_id)
            self._audit(user_id, f"passkey_touch:{purpose}", ip, context_id[:40])

    # ---------- Legacy Google Play Subscriptions (unused on self-hosted relays) ----------

    async def verify_and_apply_subscription(self, user_id: str, purchase_token: str, ip: str = "") -> dict:
        verified = await self.billing.verify(purchase_token)
        if not verified.active:
            raise ValueError("Google Play 訂閱未啟用或已到期")
        now = int(time.time())
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                if verified.product_id == LITE_PRODUCT_ID:
                    clash = self._conn.execute(
                        "SELECT id FROM users WHERE lite_token_sha256 = ? AND id != ?",
                        (verified.purchase_token_sha256, user_id),
                    ).fetchone()
                    if clash is not None:
                        self._conn.execute("ROLLBACK")
                        raise ValueError("此 Google Play Lite 訂閱收據已綁定於其他帳號")
                    self._conn.execute(
                        """UPDATE users SET lite_expires_at = ?,
                           lite_token_sha256 = ?, updated_at = ? WHERE id = ?""",
                        (verified.expires_at, verified.purchase_token_sha256, now, user_id),
                    )
                    self._conn.execute("COMMIT")
                    self._audit(user_id, "lite_subscription_upgraded", ip, f"exp={verified.expires_at}")
                else:
                    clash = self._conn.execute(
                        "SELECT id FROM users WHERE purchase_token_sha256 = ? AND id != ?",
                        (verified.purchase_token_sha256, user_id),
                    ).fetchone()
                    if clash is not None:
                        self._conn.execute("ROLLBACK")
                        raise ValueError("此 Google Play 訂閱收據已綁定於其他帳號")
                    new_plan = "pro" if verified.product_id == PRO_PRODUCT_ID or verified.plan == "pro" else "plus"
                    self._conn.execute(
                        """UPDATE users SET plan = ?, subscription_expires_at = ?,
                           extra_devices = 0, purchase_token_sha256 = ?, updated_at = ? WHERE id = ?""",
                        (new_plan, verified.expires_at,
                         verified.purchase_token_sha256, now, user_id),
                    )
                    self._conn.execute("COMMIT")
                    self._audit(
                        user_id, "subscription_upgraded", ip,
                        f"plan={new_plan}:exp={verified.expires_at}",
                    )
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise
        return self.account_summary(user_id)

    async def apply_rtdn_notification(self, notif: dict, ip: str = "") -> dict:
        """Applies a Google Play RTDN subscription notification (handles refunds, revocations, expirations, renewals)."""
        if not isinstance(notif, dict) or notif.get("kind") != "subscription":
            return {"status": "ignored"}
        expected_pkg = getattr(self.billing, "package_name", "org.palmrelay")
        if expected_pkg and notif.get("package_name") != expected_pkg:
            raise ValueError("package_name mismatch")
        ptok = str(notif.get("purchase_token") or "").strip()
        ntype = int(notif.get("notification_type") or 0)
        tok_hash = hash_purchase_token(ptok)
        now = int(time.time())

        with self._lock:
            u_plus = self._conn.execute(
                "SELECT id FROM users WHERE purchase_token_sha256 = ?", (tok_hash,)
            ).fetchone()
            u_lite = self._conn.execute(
                "SELECT id FROM users WHERE lite_token_sha256 = ?", (tok_hash,)
            ).fetchone()
        if u_plus is None and u_lite is None:
            return {"status": "unmatched"}

        uid = u_plus["id"] if u_plus is not None else u_lite["id"]
        is_lite = u_plus is None and u_lite is not None
        deactivated: list[str] = []

        if ntype in RTDN_IMMEDIATE_REVOKE_TYPES:
            with self._lock:
                self._conn.execute("BEGIN IMMEDIATE")
                try:
                    if is_lite:
                        self._conn.execute(
                            "UPDATE users SET lite_expires_at = 0, updated_at = ? WHERE id = ?",
                            (now, uid),
                        )
                    else:
                        self._conn.execute(
                            "UPDATE users SET plan = 'free', subscription_expires_at = 0, extra_devices = 0, updated_at = ? WHERE id = ?",
                            (now, uid),
                        )
                        max_free = effective_max_devices("free", 0, 0, now)
                        keep_ids = self._effective_active_ids_locked(uid, max_free)
                        active_rows = self._conn.execute(
                            "SELECT device_id FROM devices WHERE user_id = ? AND is_active = 1", (uid,)
                        ).fetchall()
                        for r in active_rows:
                            if r["device_id"] not in keep_ids:
                                self._conn.execute(
                                    "UPDATE devices SET is_active = 0 WHERE user_id = ? AND device_id = ?",
                                    (uid, r["device_id"]),
                                )
                                deactivated.append(r["device_id"])
                    self._conn.execute("COMMIT")
                except Exception:
                    if self._conn.in_transaction:
                        self._conn.execute("ROLLBACK")
                    raise
                self._audit(uid, "rtdn_revoked", ip, f"type={ntype}:lite={int(is_lite)}")
            return {"status": "revoked", "user_id": uid, "deactivated_devices": deactivated}

        if ntype in RTDN_REVERIFY_TYPES:
            verified = await self.billing.verify(ptok)
            with self._lock:
                self._conn.execute("BEGIN IMMEDIATE")
                try:
                    if is_lite or verified.product_id == LITE_PRODUCT_ID:
                        exp = verified.expires_at if verified.active else 0
                        self._conn.execute(
                            "UPDATE users SET lite_expires_at = ?, updated_at = ? WHERE id = ?",
                            (exp, now, uid),
                        )
                    elif verified.active:
                        new_plan = "pro" if verified.product_id == PRO_PRODUCT_ID or verified.plan == "pro" else "plus"
                        self._conn.execute(
                            "UPDATE users SET plan = ?, subscription_expires_at = ?, extra_devices = 0, updated_at = ? WHERE id = ?",
                            (new_plan, verified.expires_at, now, uid),
                        )
                    else:
                        self._conn.execute(
                            "UPDATE users SET plan = 'free', subscription_expires_at = 0, extra_devices = 0, updated_at = ? WHERE id = ?",
                            (now, uid),
                        )
                        max_free = effective_max_devices("free", 0, 0, now)
                        keep_ids = self._effective_active_ids_locked(uid, max_free)
                        for r in self._conn.execute(
                            "SELECT device_id FROM devices WHERE user_id = ? AND is_active = 1", (uid,)
                        ).fetchall():
                            if r["device_id"] not in keep_ids:
                                self._conn.execute(
                                    "UPDATE devices SET is_active = 0 WHERE user_id = ? AND device_id = ?",
                                    (uid, r["device_id"]),
                                )
                                deactivated.append(r["device_id"])
                    self._conn.execute("COMMIT")
                except Exception:
                    if self._conn.in_transaction:
                        self._conn.execute("ROLLBACK")
                    raise
                self._audit(uid, "rtdn_synced", ip, f"type={ntype}:active={int(verified.active)}")
            return {"status": "synced", "user_id": uid, "active": verified.active, "deactivated_devices": deactivated}

        return {"status": "ignored", "notification_type": ntype}

    # ---------- Per-User MCP Client Tokens & OAuth Grants ----------

    def _user_plan_limits_locked(self, user_id: str, now: int) -> tuple[bool, int, int]:
        """Returns (plus_active, max_devices, max_ai_grants) for user_id."""
        u = self._conn.execute(
            "SELECT plan, subscription_expires_at, extra_devices FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        if u is None:
            raise ValueError("unknown user")
        paid_active = False  # self-hosted: no paid plans
        max_dev = effective_max_devices(u["plan"], int(u["subscription_expires_at"]), 0, now)
        max_ai = effective_max_ai_grants(u["plan"], int(u["subscription_expires_at"]), 0, now)
        return paid_active, max_dev, max_ai

    def _prune_and_count_ai_locked(self, user_id: str, now: int, exclude_grant_id: str = "") -> int:
        self._conn.execute(
            "DELETE FROM mcp_oauth_grants WHERE user_id = ? AND expires_at > 0 AND expires_at <= ?",
            (user_id, now),
        )
        self._conn.execute(
            "DELETE FROM mcp_client_tokens WHERE user_id = ? AND expires_at > 0 AND expires_at <= ?",
            (user_id, now),
        )
        if exclude_grant_id:
            g_cnt = self._conn.execute(
                "SELECT COUNT(*) AS c FROM mcp_oauth_grants WHERE user_id = ? AND grant_id != ?",
                (user_id, exclude_grant_id),
            ).fetchone()["c"]
        else:
            g_cnt = self._conn.execute(
                "SELECT COUNT(*) AS c FROM mcp_oauth_grants WHERE user_id = ?", (user_id,)
            ).fetchone()["c"]
        t_cnt = self._conn.execute(
            "SELECT COUNT(*) AS c FROM mcp_client_tokens WHERE user_id = ?", (user_id,)
        ).fetchone()["c"]
        return int(g_cnt) + int(t_cnt)

    def create_mcp_client_token(self, user_id: str, name: str, ip: str = "", ttl_days: int | float = DEFAULT_GRANT_DAYS) -> dict:
        safe_name = clean_device_name(name or "AI")
        raw = "pmcp_" + secrets.token_hex(32)
        sha = hashlib.sha256(raw.encode("ascii")).hexdigest()
        now = int(time.time())
        with self._lock:
            plus_active, _, max_ai = self._user_plan_limits_locked(user_id, now)
            days = normalize_grant_days(ttl_days, is_plus=plus_active)
            cur_ai = self._prune_and_count_ai_locked(user_id, now)
            if cur_ai >= max_ai:
                raise PermissionError(
                    f"ai_limit_reached: 這台中繼最多可綁定 {max_ai} 個 AI（管理者可在 .env 的 FREE_MAX_AI_GRANTS 調整）"
                )
            exp = 0 if days == 0 else (now + int(round(days * 86400)))
            self._conn.execute(
                "INSERT INTO mcp_client_tokens (token_sha256, user_id, name, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
                (sha, user_id, safe_name, now, exp),
            )
            self._audit(user_id, "mcp_token_created", ip, f"{safe_name}:{sha[:8]}:{days}d")
        return {"token": raw, "sha256": sha, "name": safe_name, "ttl_days": days, "expires_at": exp}

    def update_mcp_link(self, user_id: str, ttl_days: int | float | str | None = 0, rotate: bool = False, ip: str = "") -> dict:
        """Sets expiration (0 = permanent, 1~12mo, Plus +12h/1/7/14/21/27d) on the user's dedicated /u/<slug>/mcp link, optionally rotating slug."""
        now = int(time.time())
        with self._lock:
            plus_active, _, _ = self._user_plan_limits_locked(user_id, now)
            days = normalize_grant_days(ttl_days, is_plus=plus_active)
            exp = 0 if days == 0 else (now + int(round(days * 86400)))
            if rotate:
                new_slug = secrets.token_hex(12)
                self._conn.execute(
                    "UPDATE users SET mcp_slug = ?, mcp_slug_expires_at = ?, updated_at = ? WHERE id = ?",
                    (new_slug, exp, now, user_id),
                )
            else:
                self._conn.execute(
                    "UPDATE users SET mcp_slug_expires_at = ?, updated_at = ? WHERE id = ?",
                    (exp, now, user_id),
                )
            self._audit(user_id, "mcp_link_updated", ip, f"days={days}:rotate={rotate}")
        return self.account_summary(user_id)

    def extend_mcp_client_token(self, user_id: str, token_sha256: str,
                                ttl_days: int | float | str | None = 0, ip: str = "") -> dict:
        now = int(time.time())
        with self._lock:
            plus_active, _, _ = self._user_plan_limits_locked(user_id, now)
            days = normalize_grant_days(ttl_days, is_plus=plus_active)
            exp = 0 if days == 0 else (now + int(round(days * 86400)))
            cur = self._conn.execute(
                "UPDATE mcp_client_tokens SET expires_at = ? WHERE user_id = ? AND token_sha256 = ?",
                (exp, user_id, token_sha256),
            )
            if cur.rowcount == 0:
                raise ValueError("找不到指定權杖")
            self._audit(user_id, "mcp_token_extended", ip, f"{token_sha256[:8]}:{days}d")
        return self.account_summary(user_id)

    def revoke_mcp_client_token(self, user_id: str, token_sha256: str, ip: str = "") -> None:
        with self._lock:
            self._conn.execute(
                "DELETE FROM mcp_client_tokens WHERE user_id = ? AND token_sha256 = ?",
                (user_id, token_sha256),
            )
            self._audit(user_id, "mcp_token_revoked", ip, token_sha256[:8])

    def record_mcp_oauth_grant(self, user_id: str, grant_id: str, client_id: str,
                               client_name: str, redirect_host: str, ttl_days: int | float = DEFAULT_GRANT_DAYS) -> int:
        now = int(time.time())
        with self._lock:
            plus_active, _, max_ai = self._user_plan_limits_locked(user_id, now)
            days = normalize_grant_days(ttl_days, is_plus=plus_active)
            cur_ai = self._prune_and_count_ai_locked(user_id, now, exclude_grant_id=grant_id)
            if cur_ai >= max_ai:
                raise PermissionError(
                    f"ai_limit_reached: 這台中繼最多可綁定 {max_ai} 個 AI（管理者可在 .env 的 FREE_MAX_AI_GRANTS 調整）"
                )
            exp = 0 if days == 0 else (now + int(round(days * 86400)))
            self._conn.execute(
                """INSERT OR REPLACE INTO mcp_oauth_grants
                   (grant_id, user_id, client_id, client_name, redirect_host, generation, created_at, expires_at)
                   VALUES (?, ?, ?, ?, ?, 0, ?, ?)""",
                (grant_id, user_id, client_id, clean_header(client_name, 60),
                 clean_header(redirect_host, 80), now, exp),
            )
        return exp

    def revoke_mcp_oauth_grant(self, user_id: str, grant_id: str, ip: str = "") -> None:
        with self._lock:
            self._conn.execute(
                "DELETE FROM mcp_oauth_grants WHERE user_id = ? AND grant_id = ?",
                (user_id, grant_id),
            )
            self._audit(user_id, "mcp_oauth_revoked", ip, grant_id)

    def revoke_all_ai_grants(self, user_id: str, ip: str = "") -> None:
        with self._lock:
            self._conn.execute("DELETE FROM mcp_oauth_grants WHERE user_id = ?", (user_id,))
            self._conn.execute("DELETE FROM mcp_client_tokens WHERE user_id = ?", (user_id,))
            self._audit(user_id, "mcp_all_revoked", ip)

    def issue_mcp_access_token(self, user_id: str, grant_id: str, ttl: int = 3600, max_exp: int | None = None) -> str:
        exp = int(time.time()) + ttl
        if max_exp is not None and int(max_exp) > 0:
            exp = min(exp, int(max_exp))
        return "pma2_" + self._sign_token(self._oauth_key, "mcp_access", {
            "p": "mcp_access",
            "uid": user_id,
            "gid": grant_id,
            "exp": exp,
        })

    def issue_mcp_refresh_token(self, user_id: str, grant_id: str, client_id: str,
                                gen: int, ttl: int = 86400 * MAX_GRANT_DAYS, max_exp: int | None = None) -> str:
        exp = int(time.time()) + min(ttl, 86400 * MAX_GRANT_DAYS)
        if max_exp is not None and int(max_exp) > 0:
            exp = min(exp, int(max_exp))
        return "pmr2_" + self._sign_token(self._oauth_key, "mcp_refresh", {
            "p": "mcp_refresh",
            "uid": user_id,
            "gid": grant_id,
            "cid": client_id,
            "gen": gen,
            "exp": exp,
        })

    def rotate_mcp_refresh_token(self, raw_refresh: str, client_id: str) -> tuple[str, str, str]:
        """Returns (user_id, new_access_token, new_refresh_token) with rotation and a 60s transient retry grace window."""
        if not raw_refresh.startswith("pmr2_"):
            raise PermissionError("invalid refresh token")
        obj = self._verify_token(self._oauth_key, "mcp_refresh", raw_refresh[5:])
        if obj is None or obj.get("cid") != client_id:
            raise PermissionError("invalid refresh token")
        uid, gid, gen = obj["uid"], obj["gid"], int(obj["gen"])
        now = int(time.time())
        now_m = time.monotonic()
        with self._lock:
            # Sweep expired grace entries
            for k in [k for k, v in self._refresh_grace.items() if v[0] < now_m]:
                self._refresh_grace.pop(k, None)
            row = self._conn.execute(
                "SELECT generation, created_at, expires_at FROM mcp_oauth_grants WHERE grant_id = ? AND user_id = ? AND client_id = ?",
                (gid, uid, client_id),
            ).fetchone()
            if row is None:
                raise PermissionError("grant revoked")
            grant_exp = int(row["expires_at"])
            if grant_exp > 0 and grant_exp <= now:
                self._conn.execute("DELETE FROM mcp_oauth_grants WHERE grant_id = ?", (gid,))
                raise PermissionError("grant expired")
            cur_gen = int(row["generation"])
            if gen == cur_gen - 1:
                cached = self._refresh_grace.get((gid, gen))
                if cached and cached[0] >= now_m:
                    return (uid, cached[1], cached[2])
            if gen != cur_gen:
                # Replay detected: revoke the grant immediately
                self._conn.execute("DELETE FROM mcp_oauth_grants WHERE grant_id = ?", (gid,))
                self._refresh_grace = {k: v for k, v in self._refresh_grace.items() if k[0] != gid}
                self._audit(uid, "mcp_refresh_replay_revoked", "", gid)
                err = PermissionError("refresh token replay detected; grant revoked")
                setattr(err, "revoked_user_id", uid)
                setattr(err, "revoked_grant_id", gid)
                raise err
            next_gen = cur_gen + 1
            self._conn.execute(
                "UPDATE mcp_oauth_grants SET generation = ? WHERE grant_id = ?", (next_gen, gid)
            )
            new_access = self.issue_mcp_access_token(uid, gid, max_exp=grant_exp or None)
            new_refresh = self.issue_mcp_refresh_token(uid, gid, client_id, next_gen, max_exp=grant_exp or None)
            self._refresh_grace[(gid, gen)] = (now_m + 60.0, new_access, new_refresh)
        return (uid, new_access, new_refresh)

    def resolve_mcp_bearer(self, auth_header: str, phone_client_hashes_by_user: dict[str, set[str]] | None = None) -> dict | None:
        """Authenticates an AI client's Bearer token and returns {'user_id', 'caller', 'mcp_slug', 'mcp_slug_expires_at'}."""
        if not auth_header.lower().startswith("bearer "):
            return None
        tok = auth_header[7:].strip()
        if not tok:
            return None
        now = int(time.time())
        if tok.startswith("pma2_"):
            obj = self._verify_token(self._oauth_key, "mcp_access", tok[5:])
            if obj is None:
                return None
            with self._lock:
                row = self._conn.execute(
                    """SELECT u.id AS user_id, u.mcp_slug, u.mcp_slug_expires_at, g.expires_at FROM mcp_oauth_grants g
                       JOIN users u ON u.id = g.user_id
                       WHERE g.grant_id = ? AND g.user_id = ?""",
                    (obj["gid"], obj["uid"]),
                ).fetchone()
                if row is None:
                    return None
                grant_exp = int(row["expires_at"])
                if grant_exp > 0 and grant_exp <= now:
                    return None
                tok_exp = int(obj.get("exp") or 0)
                exp_candidates = [t for t in (tok_exp, grant_exp) if t > 0]
                return {
                    "user_id": row["user_id"], "mcp_slug": row["mcp_slug"],
                    "mcp_slug_expires_at": int(row["mcp_slug_expires_at"] or 0),
                    "caller": f"oauth:{obj['gid'][:8]}",
                    "expires_at": min(exp_candidates) if exp_candidates else 0,
                }

        tok_sha = hashlib.sha256(tok.encode("utf-8")).hexdigest()
        with self._lock:
            row = self._conn.execute(
                """SELECT u.id AS user_id, u.mcp_slug, u.mcp_slug_expires_at, t.expires_at FROM mcp_client_tokens t
                   JOIN users u ON u.id = t.user_id
                   WHERE t.token_sha256 = ?""",
                (tok_sha,),
            ).fetchone()
            if row is not None:
                tok_exp = int(row["expires_at"])
                if tok_exp > 0 and tok_exp <= now:
                    return None
                return {
                    "user_id": row["user_id"], "mcp_slug": row["mcp_slug"],
                    "mcp_slug_expires_at": int(row["mcp_slug_expires_at"] or 0),
                    "caller": f"token:{tok_sha[:8]}",
                    "expires_at": tok_exp,
                }

        # Also support tokens generated locally on one of the user's connected phones
        if phone_client_hashes_by_user:
            for uid, hashes in list(phone_client_hashes_by_user.items()):
                if any(hmac.compare_digest(tok_sha, h) for h in hashes):
                    with self._lock:
                        u = self._conn.execute(
                            "SELECT id, mcp_slug, mcp_slug_expires_at FROM users WHERE id = ?", (uid,)
                        ).fetchone()
                        if u is not None:
                            return {
                                "user_id": u["id"], "mcp_slug": u["mcp_slug"],
                                "mcp_slug_expires_at": int(u["mcp_slug_expires_at"] or 0),
                                "caller": f"phone_tok:{tok_sha[:8]}",
                            }
        return None

    def account_summary(self, user_id: str, current_device_id: str = "") -> dict:
        with self._lock:
            u = self._conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            if u is None:
                raise ValueError("unknown user")
            passkeys = [
                {"cred_id": r["cred_id"], "name": r["name"], "aaguid": r["aaguid"], "created_at": r["created_at"]}
                for r in self._conn.execute(
                    "SELECT cred_id, name, aaguid, created_at FROM passkeys WHERE user_id = ? ORDER BY created_at ASC",
                    (user_id,),
                ).fetchall()
            ]
            now = int(time.time())
            paid_active = False  # self-hosted: no paid plans
            pro_active = False  # self-hosted: no paid plans
            active_plan = u["plan"] if paid_active else "free"
            max_dev = effective_max_devices(active_plan, int(u["subscription_expires_at"]), 0, now)
            max_ai = effective_max_ai_grants(active_plan, int(u["subscription_expires_at"]), 0, now)
            active_ids = self._effective_active_ids_locked(user_id, max_dev)
            cooldown_exempt = pro_active
            last_sw = int(u["last_device_switch_at"] or 0)
            raw_cd_until = 0 if cooldown_exempt else (last_sw + get_device_switch_cooldown_seconds() if last_sw > 0 else 0)
            cooldown_until = raw_cd_until if raw_cd_until > now else 0
            devices = [
                {"device_id": r["device_id"], "device_name": r["device_name"],
                 "is_active": r["device_id"] in active_ids,
                 "created_at": r["created_at"], "last_seen_at": r["last_seen_at"]}
                for r in self._conn.execute(
                    "SELECT device_id, device_name, is_active, created_at, last_seen_at FROM devices WHERE user_id = ? ORDER BY created_at ASC",
                    (user_id,),
                ).fetchall()
            ]
            socials = [
                {"provider": r["provider"], "provider_email": r["provider_email"], "created_at": r["created_at"]}
                for r in self._conn.execute(
                    "SELECT provider, provider_email, created_at FROM oauth_identities WHERE user_id = ?",
                    (user_id,),
                ).fetchall()
            ]
            self._conn.execute(
                "DELETE FROM mcp_oauth_grants WHERE user_id = ? AND expires_at > 0 AND expires_at <= ?",
                (user_id, now),
            )
            self._conn.execute(
                "DELETE FROM mcp_client_tokens WHERE user_id = ? AND expires_at > 0 AND expires_at <= ?",
                (user_id, now),
            )
            oauth_grants = [
                {"grant_id": r["grant_id"], "client_name": r["client_name"],
                 "redirect_host": r["redirect_host"], "created_at": r["created_at"],
                 "expires_at": int(r["expires_at"] or 0)}
                for r in self._conn.execute(
                    "SELECT grant_id, client_name, redirect_host, created_at, expires_at FROM mcp_oauth_grants WHERE user_id = ? ORDER BY created_at DESC",
                    (user_id,),
                ).fetchall()
            ]
            client_tokens = [
                {"sha256": r["token_sha256"], "name": r["name"], "created_at": r["created_at"],
                 "expires_at": int(r["expires_at"] or 0)}
                for r in self._conn.execute(
                    "SELECT token_sha256, name, created_at, expires_at FROM mcp_client_tokens WHERE user_id = ? ORDER BY created_at DESC",
                    (user_id,),
                ).fetchall()
            ]
            lite_exp = int(u["lite_expires_at"] or 0)
            lite_active = lite_exp > now
            pk_count = len(passkeys)
            replace_allow = bool(u["passkey_replace_allow"]) and pk_count > 0
            cur_dev_name = next((d["device_name"] for d in devices if d["device_id"] == current_device_id), "")
            cur_dev_active = (current_device_id in active_ids) if current_device_id else True
            return {
                "user_id": u["id"],
                "email": u["email"],
                "plan": active_plan,
                "subscription_product_id": DEFAULT_PRODUCT_ID,
                "subscription_price_twd": SUBSCRIPTION_PRICE_TWD,
                "subscription_yearly_price_twd": SUBSCRIPTION_YEARLY_PRICE_TWD,
                "subscription_expires_at": int(u["subscription_expires_at"]),
                "pro_product_id": PRO_PRODUCT_ID,
                "pro_price_twd": PRO_PRICE_TWD,
                "pro_yearly_price_twd": PRO_YEARLY_PRICE_TWD,
                "extra_devices": 0,
                "lite_product_id": LITE_PRODUCT_ID,
                "lite_monthly_price_twd": LITE_MONTHLY_PRICE_TWD,
                "lite_yearly_price_twd": LITE_YEARLY_PRICE_TWD,
                "lite_active": lite_active,
                "lite_expires_at": lite_exp,
                "max_devices": max_dev,
                "device_count": len(devices),
                "active_device_count": len(active_ids),
                "device_active": cur_dev_active,
                "device_switch_cooldown_until": cooldown_until,
                "device_switch_cooldown_exempt": cooldown_exempt,
                "max_ai_grants": max_ai,
                "ai_count": len(oauth_grants) + len(client_tokens),
                "devices": devices,
                "device_name": cur_dev_name,
                "totp_enabled": bool(u["totp_enabled"]),
                "passkey_count": pk_count,
                "passkeys": passkeys,
                "passkey_replace_allow": replace_allow,
                "passkey_switch_enabled": pk_count > 0,  # UI greys out switch when False!
                "linked_socials": socials,
                "oauth_grants": oauth_grants,
                "client_tokens": client_tokens,
                "mcp_url": f"https://{self.public_host}/u/{u['mcp_slug']}/mcp",
                "mcp_url_expires_at": int(u["mcp_slug_expires_at"] or 0),
                "ws_url": f"wss://{self.public_host}/phone",
            }
