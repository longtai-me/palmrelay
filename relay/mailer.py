"""Transactional email service for multi-user PalmRelay (registration verification & login alerts).

Security controls (通用安全開發指令 E5, B7, H3, I4, J3):
- Strips CR/LF/NUL from every header field before constructing EmailMessage (anti-CRLF injection).
- Builds all links exclusively from the server's configured canonical PUBLIC_HOST (never Host headers).
- Executes SMTP I/O in a worker thread with a hard wall-clock timeout so slow mail servers cannot block ASGI.
- Falls back to an in-memory outbox when SMTP_HOST is unset (for local tests and dry-run environments).
"""
import asyncio, dataclasses, datetime, email.message, html, logging, os, re, smtplib, ssl
import httpx

log = logging.getLogger("uvicorn.error")
_EMAIL_RE = re.compile(r"^[a-z0-9.!#$%&'*+/=?^_`{|}~\-]+@[a-z0-9\-]+(?:\.[a-z0-9\-]+)+$")


def clean_header(value: str, max_len: int = 200) -> str:
    """Strips CR, LF, NUL and control characters to prevent MIME/SMTP header injection."""
    cleaned = "".join(ch for ch in (value or "") if ch not in ("\r", "\n", "\x00") and ord(ch) >= 32)
    return cleaned.strip()[:max_len]


def normalize_email(addr: str) -> str:
    norm = (addr or "").strip().lower()
    if not norm or len(norm) > 254 or "\r" in norm or "\n" in norm or not _EMAIL_RE.fullmatch(norm):
        raise ValueError("invalid email address")
    return norm


@dataclasses.dataclass
class SentEmail:
    to: str
    subject: str
    body: str
    kind: str
    sent_at: str


def _plain_to_html(body: str) -> str:
    paras = [p.strip() for p in (body or "").split("\n\n") if p.strip()]
    rendered = "".join(
        f'<p style="margin:0 0 14px;color:#1f3331;font-size:15px;line-height:1.7;">'
        f'{html.escape(p).replace(chr(10), "<br>")}</p>'
        for p in paras
    )
    return (
        '<!doctype html><html lang="zh-Hant"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1"></head>'
        '<body style="margin:0;padding:24px 12px;background:#f3f7f6;'
        'font-family:-apple-system,BlinkMacSystemFont,\'Segoe UI\',\'Noto Sans TC\',\'PingFang TC\',sans-serif;">'
        '<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0">'
        '<tr><td align="center">'
        '<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" '
        'style="max-width:540px;background:#ffffff;border:1px solid #d9e4e1;border-radius:16px;overflow:hidden;">'
        '<tr><td style="padding:24px 28px;">'
        f'{rendered}'
        '</td></tr></table></td></tr></table></body></html>'
    )


def _render_email_html(
    *,
    title: str,
    preheader: str,
    eyebrow: str,
    accent: str,
    accent_bg: str,
    content_html: str,
    public_host: str,
    base_url: str,
) -> str:
    safe_title = html.escape(title)
    safe_pre = html.escape(preheader)
    safe_eyebrow = html.escape(eyebrow)
    safe_host = html.escape(public_host)
    safe_url = html.escape(base_url, quote=True)
    return (
        '<!doctype html><html lang="zh-Hant"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<title>{safe_title}</title></head>'
        '<body style="margin:0;padding:0;background-color:#f3f7f6;'
        'font-family:-apple-system,BlinkMacSystemFont,\'Segoe UI\',\'Noto Sans TC\',\'PingFang TC\',sans-serif;'
        'color:#10201f;-webkit-font-smoothing:antialiased;">'
        f'<div style="display:none;max-height:0;overflow:hidden;opacity:0;mso-hide:all;">{safe_pre}</div>'
        '<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" '
        'style="background-color:#f3f7f6;padding:32px 14px;">'
        '<tr><td align="center">'
        '<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" '
        'style="max-width:540px;background-color:#ffffff;border:1px solid #d7e3e0;border-radius:18px;'
        'overflow:hidden;box-shadow:0 4px 18px rgba(16,32,31,0.05);">'
        # Top brand bar
        '<tr><td style="padding:22px 28px 18px;border-bottom:1px solid #e8f0ee;background-color:#fbfdfd;">'
        '<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0"><tr>'
        '<td style="vertical-align:middle;">'
        '<span style="display:inline-block;width:28px;height:28px;line-height:28px;text-align:center;'
        'border-radius:8px;background-color:#0f766e;color:#ffffff;font-weight:700;font-size:15px;'
        'vertical-align:middle;margin-right:10px;">P</span>'
        '<span style="font-size:17px;font-weight:700;color:#10201f;letter-spacing:-0.01em;'
        'vertical-align:middle;">PalmRelay</span>'
        '</td>'
        '<td align="right" style="vertical-align:middle;">'
        f'<span style="display:inline-block;padding:4px 10px;border-radius:999px;background-color:{accent_bg};'
        f'color:{accent};font-size:12px;font-weight:600;">{safe_eyebrow}</span>'
        '</td></tr></table></td></tr>'
        # Main body
        '<tr><td style="padding:28px 28px 24px;">'
        f'<h1 style="margin:0 0 14px;font-size:21px;line-height:1.35;color:#10201f;letter-spacing:-0.015em;">{safe_title}</h1>'
        f'{content_html}'
        '</td></tr>'
        # Footer
        '<tr><td style="padding:18px 28px 22px;background-color:#f8fbfa;border-top:1px solid #e8f0ee;">'
        '<p style="margin:0 0 6px;font-size:12px;line-height:1.6;color:#5c7270;">'
        '此為系統自動寄發的安全通知信，請勿直接回覆。'
        '</p>'
        '<p style="margin:0;font-size:12px;line-height:1.6;color:#5c7270;">'
        f'<a href="{safe_url}" style="color:#0f766e;text-decoration:none;font-weight:600;">{safe_host}</a>'
        ' · End-to-end Android MCP Relay'
        '</p></td></tr>'
        '</table></td></tr></table></body></html>'
    )


def _otp_card_html(code: str, accent: str, bg: str, border: str, caption: str) -> str:
    safe_code = html.escape(code)
    safe_caption = html.escape(caption)
    return (
        '<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" '
        f'style="margin:20px 0 18px;background-color:{bg};border:1px solid {border};border-radius:14px;">'
        '<tr><td align="center" style="padding:22px 16px;">'
        f'<div style="font-size:12px;font-weight:600;color:{accent};letter-spacing:0.06em;'
        f'margin-bottom:8px;">{safe_caption}</div>'
        '<div style="font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;'
        f'font-size:34px;font-weight:700;letter-spacing:0.28em;padding-left:0.28em;color:#10201f;line-height:1.2;">'
        f'{safe_code}</div>'
        '</td></tr></table>'
    )


class Mailer:
    def __init__(self, public_host: str, smtp_host: str = "", smtp_port: int = 587,
                 smtp_user: str = "", smtp_password: str = "", smtp_from: str = "",
                 use_tls: bool = True, cf_account_id: str = "", cf_api_token: str = "",
                 cf_from: str = "", cf_bridge_url: str = "", cf_bridge_token: str = ""):
        self.public_host = clean_header(public_host, 120)
        self.base_url = f"https://{self.public_host}"
        self.smtp_host = smtp_host.strip()
        self.smtp_port = smtp_port
        self.smtp_user = smtp_user
        self.smtp_password = smtp_password
        self.smtp_from = clean_header(smtp_from or f"noreply@{self.public_host}", 160)
        self.use_tls = use_tls
        self.cf_account_id = re.sub(r"[^a-fA-F0-9]", "", (cf_account_id or "").strip())
        self.cf_api_token = (cf_api_token or "").strip()
        self.cf_from = clean_header(cf_from or smtp_from or f"noreply@{self.public_host}", 160)
        bridge_url = (cf_bridge_url or "").strip().rstrip("/")
        self.cf_bridge_url = bridge_url if bridge_url.startswith("https://") else ""
        self.cf_bridge_token = (cf_bridge_token or "").strip()
        self.outbox: list[SentEmail] = []

    @classmethod
    def from_env(cls, public_host: str) -> "Mailer":
        return cls(
            public_host=public_host,
            smtp_host=os.environ.get("SMTP_HOST", ""),
            smtp_port=int((os.environ.get("SMTP_PORT") or "").strip() or "587"),
            smtp_user=os.environ.get("SMTP_USER", ""),
            smtp_password=os.environ.get("SMTP_PASSWORD", ""),
            smtp_from=os.environ.get("SMTP_FROM", ""),
            use_tls=os.environ.get("SMTP_TLS", "on").lower() != "off",
            cf_account_id=os.environ.get("CF_EMAIL_ACCOUNT_ID", ""),
            cf_api_token=os.environ.get("CF_EMAIL_API_TOKEN", ""),
            cf_from=os.environ.get("CF_EMAIL_FROM", ""),
            cf_bridge_url=os.environ.get("CF_EMAIL_BRIDGE_URL", ""),
            cf_bridge_token=os.environ.get("CF_EMAIL_BRIDGE_TOKEN", ""),
        )

    def build_message(self, to_addr: str, subject: str, body: str, html_body: str = "") -> email.message.EmailMessage:
        recipient = normalize_email(to_addr)
        safe_subject = clean_header(subject, 160)
        safe_from = clean_header(self.smtp_from, 160)
        msg = email.message.EmailMessage()
        msg["From"] = safe_from
        msg["To"] = recipient
        msg["Subject"] = safe_subject
        msg.set_content(body)
        msg.add_alternative(html_body or _plain_to_html(body), subtype="html")
        return msg

    def _send_smtp_sync(self, msg: email.message.EmailMessage) -> None:
        ctx = ssl.create_default_context()
        if self.smtp_port == 465 and self.use_tls:
            with smtplib.SMTP_SSL(self.smtp_host, self.smtp_port, timeout=10, context=ctx) as s:
                if self.smtp_user:
                    s.login(self.smtp_user, self.smtp_password)
                s.send_message(msg)
        else:
            with smtplib.SMTP(self.smtp_host, self.smtp_port, timeout=10) as s:
                if self.use_tls:
                    s.starttls(context=ctx)
                if self.smtp_user:
                    s.login(self.smtp_user, self.smtp_password)
                s.send_message(msg)

    async def _send_cloudflare_email(self, recipient: str, subject: str, body: str,
                                     transport: httpx.AsyncBaseTransport | None = None,
                                     html_body: str = "") -> dict:
        if not self.cf_account_id or not self.cf_api_token:
            raise ValueError("Cloudflare Email Service credentials not configured")
        url = f"https://api.cloudflare.com/client/v4/accounts/{self.cf_account_id}/email/sending/send"
        payload = {
            "to": recipient,
            "from": {"address": normalize_email(self.cf_from), "name": "PalmRelay"},
            "subject": subject,
            "text": body,
            "html": html_body or _plain_to_html(body),
        }
        headers = {
            "Authorization": f"Bearer {self.cf_api_token}",
            "Content-Type": "application/json",
        }
        last_err: Exception | None = None
        async with httpx.AsyncClient(timeout=12.0, follow_redirects=False, transport=transport) as client:
            for attempt in range(3):
                try:
                    resp = await client.post(url, json=payload, headers=headers)
                    if resp.status_code in (429, 500, 502, 503, 504) and attempt < 2:
                        await asyncio.sleep(0.5 * (2 ** attempt))
                        continue
                    data = resp.json() if resp.content else {}
                    if resp.status_code != 200 or not data.get("success"):
                        raise RuntimeError(f"Cloudflare Email API error HTTP {resp.status_code}")
                    res = data.get("result") or {}
                    if recipient in (res.get("permanent_bounces") or []):
                        raise RuntimeError("Cloudflare Email permanent bounce")
                    return res
                except Exception as e:
                    last_err = e
                    if attempt < 2 and isinstance(e, httpx.TransportError):
                        await asyncio.sleep(0.5 * (2 ** attempt))
                        continue
                    raise
        raise last_err or RuntimeError("Cloudflare Email send failed")

    async def _send_cloudflare_bridge(self, recipient: str, subject: str, body: str,
                                      transport: httpx.AsyncBaseTransport | None = None,
                                      html_body: str = "") -> dict:
        if not self.cf_bridge_url or not self.cf_bridge_token:
            raise ValueError("Cloudflare Email Bridge credentials not configured")
        url = self.cf_bridge_url if self.cf_bridge_url.endswith("/send") else f"{self.cf_bridge_url}/send"
        payload = {
            "to": recipient,
            "subject": subject,
            "text": body,
            "html": html_body or _plain_to_html(body),
        }
        headers = {
            "Authorization": f"Bearer {self.cf_bridge_token}",
            "Content-Type": "application/json",
        }
        last_err: Exception | None = None
        async with httpx.AsyncClient(timeout=12.0, follow_redirects=False, transport=transport) as client:
            for attempt in range(3):
                try:
                    resp = await client.post(url, json=payload, headers=headers)
                    if resp.status_code in (429, 500, 502, 503, 504) and attempt < 2:
                        await asyncio.sleep(0.5 * (2 ** attempt))
                        continue
                    data = resp.json() if resp.content else {}
                    if resp.status_code != 200 or not data.get("success"):
                        raise RuntimeError(f"Cloudflare Email Bridge error HTTP {resp.status_code}")
                    return data.get("result") or {}
                except Exception as e:
                    last_err = e
                    if attempt < 2 and isinstance(e, httpx.TransportError):
                        await asyncio.sleep(0.5 * (2 ** attempt))
                        continue
                    raise
        raise last_err or RuntimeError("Cloudflare Email Bridge send failed")

    async def send(self, to_addr: str, subject: str, body: str, kind: str = "general",
                   html_body: str = "") -> SentEmail:
        msg = self.build_message(to_addr, subject, body, html_body=html_body)
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        rec = SentEmail(to=msg["To"], subject=msg["Subject"], body=body, kind=kind, sent_at=now_iso)
        if self.cf_bridge_url and self.cf_bridge_token:
            try:
                await self._send_cloudflare_bridge(rec.to, rec.subject, body, html_body=html_body)
            except Exception as e:
                log.error("failed to send %s email via Cloudflare Bridge: %s", kind, type(e).__name__)
                raise
        elif self.cf_account_id and self.cf_api_token:
            try:
                await self._send_cloudflare_email(rec.to, rec.subject, body, html_body=html_body)
            except Exception as e:
                log.error("failed to send %s email via Cloudflare: %s", kind, type(e).__name__)
                raise
        elif self.smtp_host:
            try:
                await asyncio.wait_for(asyncio.to_thread(self._send_smtp_sync, msg), timeout=12.0)
            except Exception as e:
                log.error("failed to send %s email via SMTP: %s", kind, type(e).__name__)
                raise
        else:
            log.warning("Mailer has no CF Email / SMTP provider configured; storing %s email in in-memory outbox only", kind)
            self.outbox.append(rec)
            if len(self.outbox) > 500:
                del self.outbox[:-500]
            out_path = os.environ.get("MAIL_OUTBOX_FILE", "").strip()
            if out_path:
                fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                with os.fdopen(fd, "a", encoding="utf-8") as f:
                    f.write(f"=== [{now_iso}] To: {rec.to} | Subject: {rec.subject} ===\n{rec.body}\n\n")
        return rec

    async def send_registration_verification(self, to_addr: str, code: str) -> SentEmail:
        safe_code = clean_header(code, 32)
        subject = f"[PalmRelay] 電子郵件驗證碼（{self.public_host}）"
        body = (
            f"你正在 {self.base_url} 註冊 PalmRelay 帳號。\n\n"
            f"你的單次電子郵件驗證碼：{safe_code}\n"
            f"（10 分鐘內有效；完成註冊後，可依需要於帳號設定選用綁定軟體金鑰 TOTP 或實體硬體 Passkey。）\n\n"
            f"若非本人操作，請直接忽略此信件。"
        )
        content_html = (
            f'<p style="margin:0 0 6px;font-size:15px;line-height:1.7;color:#344a48;">'
            f'你正在 <strong>{html.escape(self.public_host)}</strong> 註冊 PalmRelay 帳號，請在 App 輸入下方 6 位數驗證碼完成驗證：</p>'
            + _otp_card_html(safe_code, "#0f766e", "#eef8f6", "#bce3dc", "單次驗證碼 · 10 分鐘內有效")
            + '<p style="margin:0 0 12px;font-size:14px;line-height:1.65;color:#4a615f;">'
            '完成註冊後，可依需要於 App「設定」選用綁定軟體金鑰（TOTP）或實體硬體 Passkey 以進一步強化防護。</p>'
            '<p style="margin:0;font-size:13px;line-height:1.6;color:#6b807e;">若非本人操作，請直接忽略此信件。</p>'
        )
        html_body = _render_email_html(
            title="驗證你的電子郵件",
            preheader=f"你的 PalmRelay 註冊驗證碼為 {safe_code}（10 分鐘內有效）",
            eyebrow="註冊驗證",
            accent="#0f766e",
            accent_bg="#e6f6f3",
            content_html=content_html,
            public_host=self.public_host,
            base_url=self.base_url,
        )
        return await self.send(to_addr, subject, body, kind="register_verify", html_body=html_body)

    async def send_login_notification(self, to_addr: str, method: str, ip: str,
                                      user_agent: str = "", device_name: str = "") -> SentEmail:
        now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        safe_method = clean_header(method, 40)
        safe_ip = clean_header(ip or "unknown", 64)
        safe_ua = clean_header(user_agent or "unknown", 120)
        safe_dev = clean_header(device_name, 60)
        subject = f"[PalmRelay] 新登入通知（{safe_method}）"
        dev_line = f"配對裝置：{safe_dev}\n" if safe_dev else ""
        body = (
            f"你的 PalmRelay 帳號（{self.base_url}）剛剛完成一次登入：\n\n"
            f"時間：{now_iso}\n"
            f"方式：{safe_method}\n"
            f"{dev_line}"
            f"來源 IP：{safe_ip}\n"
            f"用戶端：{safe_ua}\n\n"
            f"若這不是你本人的操作，請立即登入 {self.base_url}/console 更換密碼並撤銷所有連線裝置與權杖。"
        )
        rows = [
            ("登入時間", now_iso),
            ("驗證方式", safe_method),
        ]
        if safe_dev:
            rows.append(("配對裝置", safe_dev))
        rows.extend([
            ("來源 IP", safe_ip),
            ("用戶端", safe_ua),
        ])
        tr_html = "".join(
            '<tr>'
            f'<td style="padding:9px 12px;font-size:13px;color:#5c7270;white-space:nowrap;border-bottom:1px solid #e6efed;">{html.escape(k)}</td>'
            f'<td style="padding:9px 12px;font-size:13px;color:#10201f;font-weight:600;word-break:break-all;border-bottom:1px solid #e6efed;">{html.escape(v)}</td>'
            '</tr>'
            for k, v in rows
        )
        console_url = html.escape(f"{self.base_url}/console", quote=True)
        content_html = (
            '<p style="margin:0 0 16px;font-size:15px;line-height:1.7;color:#344a48;">'
            '你的 PalmRelay 帳號剛剛完成一次登入，以下為本次連線資訊：</p>'
            '<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" '
            'style="margin:0 0 20px;background-color:#f8fbfa;border:1px solid #dce7e4;border-radius:12px;overflow:hidden;">'
            f'{tr_html}</table>'
            '<p style="margin:0 0 16px;font-size:14px;line-height:1.65;color:#4a615f;">'
            '如果是你本人操作，無需採取任何動作。若非本人登入，請立即更換密碼並撤銷所有連線裝置與 AI 權杖：</p>'
            f'<a href="{console_url}" style="display:inline-block;padding:11px 18px;border-radius:10px;'
            'background-color:#0f766e;color:#ffffff;font-size:14px;font-weight:600;text-decoration:none;">前往網頁帳號管理</a>'
        )
        html_body = _render_email_html(
            title="偵測到新的帳號登入",
            preheader=f"透過 {safe_method} 登入（來源 IP：{safe_ip}）",
            eyebrow="安全通知",
            accent="#0f766e",
            accent_bg="#e6f6f3",
            content_html=content_html,
            public_host=self.public_host,
            base_url=self.base_url,
        )
        return await self.send(to_addr, subject, body, kind="login_alert", html_body=html_body)

    async def send_password_reset_code(self, to_addr: str, code: str) -> SentEmail:
        safe_code = clean_header(code, 32)
        subject = f"[PalmRelay] 密碼重設驗證碼（{self.public_host}）"
        body = (
            f"你正在 {self.base_url} 申請重設 PalmRelay 帳號密碼。\n\n"
            f"你的 6 位數密碼重設驗證碼：{safe_code}\n"
            f"（10 分鐘內有效；完成重設後，所有已登入工作階段、AI 權杖與已配對手機將一併登出。）\n\n"
            f"若非本人操作，請直接忽略此信件，你的密碼不會被變更。"
        )
        content_html = (
            f'<p style="margin:0 0 6px;font-size:15px;line-height:1.7;color:#344a48;">'
            f'你正在 <strong>{html.escape(self.public_host)}</strong> 申請重設 PalmRelay 帳號密碼，請輸入下方驗證碼：</p>'
            + _otp_card_html(safe_code, "#b45309", "#fef8ef", "#f3d5a8", "密碼重設驗證碼 · 10 分鐘內有效")
            + '<p style="margin:0 0 12px;font-size:14px;line-height:1.65;color:#4a615f;">'
            '完成重設後，所有已登入工作階段、AI 授權權杖與已配對手機將會一併登出，以確保帳號安全。</p>'
            '<p style="margin:0;font-size:13px;line-height:1.6;color:#6b807e;">若非本人申請，請直接忽略此信件，你的密碼不會被變更。</p>'
        )
        html_body = _render_email_html(
            title="重設你的帳號密碼",
            preheader=f"你的 PalmRelay 密碼重設驗證碼為 {safe_code}（10 分鐘內有效）",
            eyebrow="密碼重設",
            accent="#b45309",
            accent_bg="#fef3e2",
            content_html=content_html,
            public_host=self.public_host,
            base_url=self.base_url,
        )
        return await self.send(to_addr, subject, body, kind="password_reset", html_body=html_body)

    async def send_account_deleted_notification(self, to_addr: str, ip: str = "") -> SentEmail:
        now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        safe_ip = clean_header(ip or "unknown", 64)
        subject = f"[PalmRelay] 帳號已永久刪除（{self.public_host}）"
        body = (
            f"你的 PalmRelay 帳號（{self.base_url}）已於 {now_iso}（來源 IP：{safe_ip}）完成永久刪除。\n\n"
            f"所有裝置配對、AI 授權、TOTP 與硬體 Passkey 資料皆已從中繼伺服器清除。"
        )
        content_html = (
            '<p style="margin:0 0 14px;font-size:15px;line-height:1.7;color:#344a48;">'
            f'你的 PalmRelay 帳號已於 <strong>{html.escape(now_iso)}</strong>（來源 IP：<code>{html.escape(safe_ip)}</code>）完成永久刪除。</p>'
            '<div style="margin:0 0 16px;padding:14px 16px;background-color:#fef2f2;border:1px solid #fecaca;border-radius:12px;'
            'font-size:14px;line-height:1.65;color:#7f1d1d;">'
            '所有裝置配對、AI 授權權杖、TOTP 與硬體 Passkey 資料皆已從中繼伺服器永久清除且無法復原。</div>'
        )
        html_body = _render_email_html(
            title="帳號已永久刪除",
            preheader="你的 PalmRelay 帳號與所有中繼資料已完成永久刪除",
            eyebrow="帳號刪除",
            accent="#b91c1c",
            accent_bg="#fee2e2",
            content_html=content_html,
            public_host=self.public_host,
            base_url=self.base_url,
        )
        return await self.send(to_addr, subject, body, kind="account_deleted", html_body=html_body)

    async def send_security_factor_notification(
        self, to_addr: str, factor: str, ip: str = "", action: str = "added"
    ) -> SentEmail:
        now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        safe_ip = clean_header(ip or "unknown", 64)
        safe_factor = clean_header(factor, 80)
        is_removed = action == "removed"
        if is_removed:
            subject = f"[PalmRelay] 帳號安全設定已移除或關閉：{safe_factor}（{self.public_host}）"
            body = (
                f"你的 PalmRelay 帳號（{self.base_url}）於 {now_iso}（來源 IP：{safe_ip}）移除或關閉了安全設定：{safe_factor}。\n\n"
                f"若這不是你本人操作，請立即登入 {self.base_url}/console 變更密碼、重新啟用安全驗證並撤銷所有裝置與 AI 授權。"
            )
            content_html = (
                '<p style="margin:0 0 14px;font-size:15px;line-height:1.7;color:#344a48;">'
                f'你的帳號於 <strong>{html.escape(now_iso)}</strong>（來源 IP：<code>{html.escape(safe_ip)}</code>）'
                f'移除或關閉了安全設定：<strong>{html.escape(safe_factor)}</strong>。</p>'
                '<div style="margin:0 0 16px;padding:14px 16px;background-color:#fef2f2;border:1px solid #fecaca;border-radius:12px;'
                'font-size:14px;line-height:1.65;color:#7f1d1d;">'
                '若這不是你本人操作，請立即變更密碼、重新啟用安全驗證，並撤銷所有裝置與 AI 授權。</div>'
            )
            title = "安全驗證設定已變更"
            preheader = f"你的 PalmRelay 帳號已移除或關閉 {safe_factor}"
            accent, accent_bg, kind = "#b91c1c", "#fee2e2", "security_factor_removed"
        else:
            subject = f"[PalmRelay] 帳號已新增登入驗證因子：{safe_factor}（{self.public_host}）"
            body = (
                f"你的 PalmRelay 帳號（{self.base_url}）於 {now_iso}（來源 IP：{safe_ip}）新增了登入驗證因子：{safe_factor}。\n\n"
                f"若這不是你本人操作，代表你的密碼或登入狀態可能已外洩，請立即變更密碼並檢查帳號頁的裝置、AI 授權與 Passkey 清單。"
            )
            content_html = (
                '<p style="margin:0 0 14px;font-size:15px;line-height:1.7;color:#344a48;">'
                f'你的帳號於 <strong>{html.escape(now_iso)}</strong>（來源 IP：<code>{html.escape(safe_ip)}</code>）'
                f'新增了登入驗證因子：<strong>{html.escape(safe_factor)}</strong>。</p>'
                '<div style="margin:0 0 16px;padding:14px 16px;background-color:#fff7ed;border:1px solid #fed7aa;border-radius:12px;'
                'font-size:14px;line-height:1.65;color:#7c3a12;">'
                '若這不是你本人操作，請立即變更密碼，並檢查帳號頁的裝置、AI 授權與 Passkey 清單。</div>'
            )
            title = "已新增登入驗證因子"
            preheader = f"你的 PalmRelay 帳號新增了 {safe_factor}"
            accent, accent_bg, kind = "#c2410c", "#ffedd5", "security_factor_added"
        html_body = _render_email_html(
            title=title,
            preheader=preheader,
            eyebrow="帳號安全",
            accent=accent,
            accent_bg=accent_bg,
            content_html=content_html,
            public_host=self.public_host,
            base_url=self.base_url,
        )
        return await self.send(to_addr, subject, body, kind=kind, html_body=html_body)
