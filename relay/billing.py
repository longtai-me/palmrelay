"""Device quota & Google Play subscription verification.

Pricing model:
- Free (official relay): 1 phone (self-hosters can override FREE_MAX_DEVICES via env var);
  custom self-hosted relay URLs are free for everyone in the official Android app.
- Lite (`palmrelay_lite`, base plans `monthly` NT$30/month, `yearly` NT$300/year):
  voluntary supporter / sponsor tier to support open-source development and Play maintenance.
- Plus (`palmrelay_plus`, monthly NT$90 / yearly NT$900):
  4 phones, 8 AI grants, background virtual display, short-TTL grants (supports Play promo codes).
- Pro (`palmrelay_pro`, monthly NT$150 / yearly NT$1,500):
  10 phones (maximum), 20 AI grants, no device-switch cooldown, background virtual display, short-TTL grants.

Security rules (通用安全開發指令 I1, I3, Q2, VA5):
- Server-authoritative quota; never trusts client-claimed `is_paid` or `max_devices`.
- Verifies `purchase_token` server-side against Google Play Developer API (`purchases.subscriptionsv2.get`).
- Fails closed when Google Play credentials are unconfigured or upstream returns invalid/expired state.
- Hashes `purchase_token` (SHA-256) in the DB with a UNIQUE owner binding to prevent cross-user receipt replay.
"""
import base64, dataclasses, datetime, hashlib, json, os, re, time
from urllib.parse import quote
import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

FREE_MAX_DEVICES = 1
PLUS_MAX_DEVICES = 4
PRO_MAX_DEVICES = 10
PAID_MAX_DEVICES = PLUS_MAX_DEVICES
MAX_EXTRA_DEVICES = 6
DEFAULT_PRODUCT_ID = "palmrelay_plus"
PRO_PRODUCT_ID = "palmrelay_pro"
LITE_PRODUCT_ID = "palmrelay_lite"
SUBSCRIPTION_PRICE_TWD = 90
SUBSCRIPTION_YEARLY_PRICE_TWD = 900
PRO_PRICE_TWD = 150
PRO_YEARLY_PRICE_TWD = 1500
LITE_MONTHLY_PRICE_TWD = 30
LITE_YEARLY_PRICE_TWD = 300
ACTIVE_PLAY_STATES = {"SUBSCRIPTION_STATE_ACTIVE", "SUBSCRIPTION_STATE_IN_GRACE_PERIOD"}


def get_free_max_devices() -> int:
    raw = os.environ.get("FREE_MAX_DEVICES", "").strip()
    if raw.isdigit():
        return max(1, min(100, int(raw)))
    return FREE_MAX_DEVICES


def get_free_max_ai_grants() -> int:
    """AI grants per free account. FREE_MAX_AI_GRANTS wins; otherwise 2 per phone when FREE_MAX_DEVICES is set, else 1."""
    raw = os.environ.get("FREE_MAX_AI_GRANTS", "").strip()
    if raw.isdigit():
        return max(1, min(200, int(raw)))
    if os.environ.get("FREE_MAX_DEVICES", "").strip().isdigit():
        return get_free_max_devices() * 2
    return 1


def get_device_switch_cooldown_seconds() -> int:
    """Wait after switching or removing an active phone (default 1 hour; 0 turns it off)."""
    raw = os.environ.get("DEVICE_SWITCH_COOLDOWN_SECONDS", "").strip()
    if raw.isdigit():
        return min(7 * 86400, int(raw))
    return 3600


@dataclasses.dataclass
class VerifiedSubscription:
    active: bool
    product_id: str
    expires_at: int
    purchase_token_sha256: str
    plan: str = "plus"  # "plus" | "pro" | "lite"
    lite_active: bool = False
    base_plan_id: str = ""


def effective_max_devices(plan: str, subscription_expires_at: int,
                          extra_devices: int = 0, now: int | None = None) -> int:
    ts = int(time.time()) if now is None else now
    base_free = get_free_max_devices()
    if subscription_expires_at > ts:
        if plan == "pro":
            return max(base_free, PRO_MAX_DEVICES)
        if plan == "plus":
            return max(base_free, PLUS_MAX_DEVICES)
    return base_free


def effective_max_ai_grants(plan: str, subscription_expires_at: int,
                            extra_devices: int = 0, now: int | None = None) -> int:
    """Free: 1 AI (self-hosters: FREE_MAX_AI_GRANTS). Plus: 8 AI (4*2). Pro: 20 AI (10*2)."""
    ts = int(time.time()) if now is None else now
    if plan in ("plus", "pro") and subscription_expires_at > ts:
        return max(get_free_max_ai_grants(), effective_max_devices(plan, subscription_expires_at, extra_devices, ts) * 2)
    return get_free_max_ai_grants()


_PURCHASE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._\-:]{16,512}$")


def hash_purchase_token(purchase_token: str) -> str:
    tok = (purchase_token or "").strip()
    if not _PURCHASE_TOKEN_RE.fullmatch(tok) or ".." in tok:
        raise ValueError("invalid purchase_token")
    return hashlib.sha256(tok.encode("utf-8")).hexdigest()


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _parse_iso_ts(exp_iso: str) -> int:
    if not exp_iso:
        return 0
    return int(datetime.datetime.fromisoformat(exp_iso.replace("Z", "+00:00")).timestamp())


def parse_subscriptionsv2_response(data: dict, tok_hash: str,
                                   plus_product_id: str = DEFAULT_PRODUCT_ID,
                                   pro_product_id: str = PRO_PRODUCT_ID,
                                   now: int | None = None) -> VerifiedSubscription:
    ts = int(time.time()) if now is None else now
    state = data.get("subscriptionState", "")
    items = data.get("lineItems") or []

    pro_item = next((i for i in items if i.get("productId") == pro_product_id), None)
    if pro_item is not None:
        expires_at = _parse_iso_ts(pro_item.get("expiryTime", ""))
        active = state in ACTIVE_PLAY_STATES and expires_at > ts
        base_plan = str(((pro_item.get("offerDetails") or {}).get("basePlanId")) or "")
        return VerifiedSubscription(
            active=active,
            product_id=pro_product_id,
            expires_at=expires_at,
            purchase_token_sha256=tok_hash,
            plan="pro",
            lite_active=False,
            base_plan_id=base_plan,
        )

    plus_item = next((i for i in items if i.get("productId") == plus_product_id), None)
    if plus_item is not None:
        expires_at = _parse_iso_ts(plus_item.get("expiryTime", ""))
        active = state in ACTIVE_PLAY_STATES and expires_at > ts
        base_plan = str(((plus_item.get("offerDetails") or {}).get("basePlanId")) or "")
        return VerifiedSubscription(
            active=active,
            product_id=plus_product_id,
            expires_at=expires_at,
            purchase_token_sha256=tok_hash,
            plan="plus",
            lite_active=False,
            base_plan_id=base_plan,
        )

    lite_item = next((i for i in items if i.get("productId") == LITE_PRODUCT_ID), None)
    if lite_item is not None:
        expires_at = _parse_iso_ts(lite_item.get("expiryTime", ""))
        active = state in ACTIVE_PLAY_STATES and expires_at > ts
        base_plan = str(((lite_item.get("offerDetails") or {}).get("basePlanId")) or "")
        return VerifiedSubscription(
            active=active,
            product_id=LITE_PRODUCT_ID,
            expires_at=expires_at,
            purchase_token_sha256=tok_hash,
            plan="lite",
            lite_active=active,
            base_plan_id=base_plan,
        )

    raise ValueError("purchase token does not match any supported PalmRelay subscription product")


class GooglePlaySubscriptionVerifier:
    """Verifies Google Play Billing subscription tokens via Android Publisher v3 REST API."""

    def __init__(self, package_name: str = "org.palmrelay",
                 product_id: str = DEFAULT_PRODUCT_ID,
                 service_account_json: str = ""):
        self.package_name = package_name
        self.product_id = product_id
        raw_sa = service_account_json or os.environ.get("GOOGLE_PLAY_SERVICE_ACCOUNT_JSON", "")
        sa_file = os.environ.get("GOOGLE_PLAY_SERVICE_ACCOUNT_FILE", "")
        if not raw_sa and sa_file and os.path.isfile(sa_file):
            with open(sa_file, "r", encoding="utf-8") as f:
                raw_sa = f.read()
        self._sa = json.loads(raw_sa) if raw_sa.strip() else None
        self._cached_access_token: str = ""
        self._cached_token_exp: float = 0.0

    def _make_assertion_jwt(self) -> str:
        if not self._sa:
            raise RuntimeError("Google Play service account is not configured (fail-closed)")
        now = int(time.time())
        hdr = _b64u(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode())
        claims = _b64u(json.dumps({
            "iss": self._sa["client_email"],
            "scope": "https://www.googleapis.com/auth/androidpublisher",
            "aud": self._sa.get("token_uri", "https://oauth2.googleapis.com/token"),
            "iat": now,
            "exp": now + 300,
        }, separators=(",", ":")).encode())
        signing_input = f"{hdr}.{claims}".encode("ascii")
        priv = serialization.load_pem_private_key(self._sa["private_key"].encode("utf-8"), password=None)
        sig = priv.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
        return f"{hdr}.{claims}.{_b64u(sig)}"

    async def verify(self, purchase_token: str) -> VerifiedSubscription:
        tok_hash = hash_purchase_token(purchase_token)
        if not self._sa:
            raise RuntimeError("Google Play billing verification is not configured on this relay")
        token_uri = self._sa.get("token_uri", "https://oauth2.googleapis.com/token")
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
            now_mono = time.monotonic()
            if self._cached_access_token and now_mono < self._cached_token_exp:
                access_token = self._cached_access_token
            else:
                assertion = self._make_assertion_jwt()
                tr = await client.post(token_uri, data={
                    "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                    "assertion": assertion,
                })
                if tr.status_code != 200:
                    raise RuntimeError("failed to authenticate with Google Play API")
                tj = tr.json()
                access_token = tj["access_token"]
                ttl = max(60, int(tj.get("expires_in", 3600)) - 60)
                self._cached_access_token = access_token
                self._cached_token_exp = now_mono + ttl
            safe_tok = quote(purchase_token.strip(), safe="")
            url = (
                f"https://androidpublisher.googleapis.com/androidpublisher/v3/applications/"
                f"{self.package_name}/purchases/subscriptionsv2/tokens/{safe_tok}"
            )
            pr = await client.get(url, headers={"Authorization": f"Bearer {access_token}"})
            if pr.status_code != 200:
                raise ValueError("Google Play rejected purchase token")
            data = pr.json()

        return parse_subscriptionsv2_response(data, tok_hash, plus_product_id=self.product_id)


# Google Play Real-Time Developer Notifications (RTDN) subscriptionNotification types
# https://developer.android.com/google/play/billing/rtdn-reference
RTDN_IMMEDIATE_REVOKE_TYPES = frozenset({
    5,   # SUBSCRIPTION_ON_HOLD
    12,  # SUBSCRIPTION_REVOKED (refund / chargeback)
    13,  # SUBSCRIPTION_EXPIRED
    20,  # SUBSCRIPTION_PENDING_PURCHASE_CANCELED
})
RTDN_REVERIFY_TYPES = frozenset({
    1,   # SUBSCRIPTION_RECOVERED
    2,   # SUBSCRIPTION_RENEWED
    3,   # SUBSCRIPTION_CANCELED (may still be active until period end)
    4,   # SUBSCRIPTION_PURCHASED
    6,   # SUBSCRIPTION_IN_GRACE_PERIOD
    7,   # SUBSCRIPTION_RESTARTED
})


def parse_rtdn_pubsub_envelope(body: dict) -> dict | None:
    """Decodes a Google Cloud Pub/Sub push JSON body into a normalized RTDN subscription dict."""
    if not isinstance(body, dict):
        return None
    msg = body.get("message")
    if not isinstance(msg, dict):
        return None
    raw_b64 = msg.get("data")
    if not isinstance(raw_b64, str) or not raw_b64.strip() or len(raw_b64) > 32768:
        return None
    try:
        decoded = base64.b64decode(raw_b64, validate=True).decode("utf-8")
        payload = json.loads(decoded)
    except Exception:
        return None
    if not isinstance(payload, dict):
        return None
    sub = payload.get("subscriptionNotification")
    if not isinstance(sub, dict):
        return {"kind": "non_subscription", "package_name": str(payload.get("packageName") or "")}
    ptok = str(sub.get("purchaseToken") or "").strip()
    ntype = sub.get("notificationType")
    if not ptok or not isinstance(ntype, int):
        return None
    return {
        "kind": "subscription",
        "package_name": str(payload.get("packageName") or ""),
        "notification_type": ntype,
        "purchase_token": ptok,
        "subscription_id": str(sub.get("subscriptionId") or ""),
    }
