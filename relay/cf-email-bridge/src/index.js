// Transactional email bridge for a PalmRelay relay: a small Cloudflare Worker that takes a message over HTTPS
// (POST /send) and sends it through the Cloudflare Email Service binding.
// Optional: POST /grafana turns a Grafana alerting webhook into an email to ALERT_TO.
// Security: constant-time Bearer token check (SHA-256 + timingSafeEqual), fixed ALLOWED_FROM,
// strict Content-Type & body size cap, security headers, no public health endpoint, converged errors.

const EMAIL_RE = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$/;
const MAX_BODY_BYTES = 65536;

async function timingSafeTokenEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || !a || !b) return false;
  const enc = new TextEncoder();
  const [ha, hb] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(a)),
    crypto.subtle.digest("SHA-256", enc.encode(b)),
  ]);
  return crypto.subtle.timingSafeEqual(new Uint8Array(ha), new Uint8Array(hb));
}

function cleanHeader(v, maxLen = 160) {
  return String(v ?? "")
    .replace(/[\r\n\x00-\x1f\x7f]/g, "")
    .trim()
    .slice(0, maxLen);
}

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store, private",
      "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "Cross-Origin-Resource-Policy": "same-origin",
      "Referrer-Policy": "no-referrer",
    },
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const isLocalDev = url.hostname === "127.0.0.1" || url.hostname === "localhost";
    if (!isLocalDev && url.protocol !== "https:") {
      return jsonResponse({ success: false, error: "https_required" }, 403);
    }
    if (request.method !== "POST" || (url.pathname !== "/send" && url.pathname !== "/grafana")) {
      return jsonResponse({ success: false, error: "not_found" }, 404);
    }

    const clientIp = (request.headers.get("CF-Connecting-IP") || "unknown").trim();
    if (env.EMAIL_RATE_LIMITER && typeof env.EMAIL_RATE_LIMITER.limit === "function") {
      const { success } = await env.EMAIL_RATE_LIMITER.limit({ key: clientIp });
      if (!success) {
        return jsonResponse({ success: false, error: "rate_limited" }, 429);
      }
    }

    const allowedIps = String(env.ALLOWED_IPS || "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    if (allowedIps.length > 0) {
      if (!clientIp || clientIp === "unknown" || !allowedIps.includes(clientIp)) {
        return jsonResponse({ success: false, error: "forbidden" }, 403);
      }
    }

    const expected = env.EMAIL_BRIDGE_SECRET || "";
    const auth = request.headers.get("Authorization") || "";
    const provided = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
    if (!expected || !(await timingSafeTokenEqual(provided, expected))) {
      return jsonResponse({ success: false, error: "unauthorized" }, 401);
    }

    const ctype = (request.headers.get("Content-Type") || "").toLowerCase();
    if (!ctype.startsWith("application/json")) {
      return jsonResponse({ success: false, error: "unsupported_media_type" }, 415);
    }

    const clen = Number(request.headers.get("Content-Length") || "0");
    if (Number.isFinite(clen) && clen > MAX_BODY_BYTES) {
      return jsonResponse({ success: false, error: "payload_too_large" }, 413);
    }

    let rawText;
    try {
      rawText = await request.text();
    } catch {
      return jsonResponse({ success: false, error: "invalid_body" }, 400);
    }
    if (new TextEncoder().encode(rawText).byteLength > MAX_BODY_BYTES) {
      return jsonResponse({ success: false, error: "payload_too_large" }, 413);
    }

    let payload;
    try {
      payload = JSON.parse(rawText);
    } catch {
      return jsonResponse({ success: false, error: "invalid_json" }, 400);
    }
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
      return jsonResponse({ success: false, error: "invalid_json" }, 400);
    }

    const fromEmail = cleanHeader(env.ALLOWED_FROM || "", 160).toLowerCase();
    if (!fromEmail || !EMAIL_RE.test(fromEmail)) {
      return jsonResponse({ success: false, error: "misconfigured" }, 500);
    }
    const fromName = cleanHeader(env.FROM_NAME || "PalmRelay", 80);

    // Optional alert forwarding: a Grafana alerting webhook becomes a plain-text email to ALERT_TO.
    // While ALERT_TO is unset or not an address, this answers 500 `misconfigured` and sends nothing.
    if (url.pathname === "/grafana") {
      const to = cleanHeader(env.ALERT_TO || "", 254).toLowerCase();
      if (!to || !EMAIL_RE.test(to)) {
        return jsonResponse({ success: false, error: "misconfigured" }, 500);
      }
      const status = String(payload.status || "firing").toLowerCase();
      const title = cleanHeader(payload.title || (status === "resolved" ? "Grafana Alert Resolved" : "Grafana Alert Firing"), 140);
      const alerts = Array.isArray(payload.alerts) ? payload.alerts : [];
      const lines = [
        `狀態：${status === "resolved" ? "已恢復 (RESOLVED)" : "告警觸發 (FIRING)"}`,
        `標題：${title}`,
        "",
      ];
      for (const a of alerts.slice(0, 20)) {
        if (!a || typeof a !== "object") continue;
        const labels = a.labels && typeof a.labels === "object" ? a.labels : {};
        const ann = a.annotations && typeof a.annotations === "object" ? a.annotations : {};
        const name = cleanHeader(labels.alertname || "Alert", 100);
        // An alert's `shard` label, when it has one, is shown after its name.
        const tag = labels.shard ? ` [${cleanHeader(labels.shard, 40)}]` : "";
        const summary = cleanHeader(ann.summary || ann.description || "", 300);
        lines.push(`• ${name}${tag} (${cleanHeader(a.status || status, 20)})${summary ? `: ${summary}` : ""}`);
      }
      if (!alerts.length && typeof payload.message === "string" && payload.message.trim()) {
        lines.push(payload.message.trim().slice(0, 4000));
      }
      const subject = cleanHeader(
        status === "resolved" ? `[PalmRelay 監控已恢復] ${title}` : `[PalmRelay 監控告警] ${title}`,
        160,
      );
      const text = lines.join("\n").slice(0, 20000);
      try {
        const result = await env.EMAIL.send({
          to,
          from: { email: fromEmail, name: `${fromName} Monitor` },
          subject,
          text,
        });
        return jsonResponse({ success: true, result: { messageId: result?.messageId || null } });
      } catch (err) {
        console.error("email_bridge_grafana_failed", err?.name || "Error");
        return jsonResponse({ success: false, error: "send_failed" }, 502);
      }
    }

    if (typeof payload.to !== "string" || typeof payload.subject !== "string" || typeof payload.text !== "string") {
      return jsonResponse({ success: false, error: "invalid_field_types" }, 400);
    }
    if (payload.html !== undefined && payload.html !== null && typeof payload.html !== "string") {
      return jsonResponse({ success: false, error: "invalid_field_types" }, 400);
    }
    const to = payload.to.trim().toLowerCase();
    if (!to || to.length > 254 || !EMAIL_RE.test(to)) {
      return jsonResponse({ success: false, error: "invalid_recipient" }, 400);
    }
    const subject = cleanHeader(payload.subject, 160);
    const text = payload.text.slice(0, 20000);
    const html = typeof payload.html === "string" ? payload.html.slice(0, 40000) : "";
    if (!subject || !text) {
      return jsonResponse({ success: false, error: "missing_subject_or_text" }, 400);
    }

    try {
      const result = await env.EMAIL.send({
        to,
        from: { email: fromEmail, name: fromName },
        subject,
        text,
        html: html || undefined,
      });
      return jsonResponse({
        success: true,
        result: { messageId: result?.messageId || null },
      });
    } catch (err) {
      console.error("email_bridge_send_failed", err?.name || "Error");
      return jsonResponse({ success: false, error: "send_failed" }, 502);
    }
  },
};
