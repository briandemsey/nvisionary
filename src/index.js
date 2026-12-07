// Nvisionary Worker: serves the static site and the email + cell verification API.
//
// POST /api/start   { email, phone }              -> sends an email code and an SMS code, returns a signed token
// POST /api/verify  { token, emailCode, smsCode } -> checks both codes, sets a signed "verified" cookie
//
// Secrets (wrangler secret put): TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_VERIFY_SID, SIGNING_KEY
// Binding: EMAIL (send_email). Local testing: DEV_MODE=1 in .dev.vars skips real sends and logs the codes.

const CODE_TTL_SECONDS = 10 * 60;
const VERIFIED_TTL_SECONDS = 15 * 60;
const FROM_ADDRESS = { email: "entry@nvisionary.net", name: "Nvisionary" };

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/api/start" && request.method === "POST") return start(request, env);
    if (url.pathname === "/api/verify" && request.method === "POST") return verify(request, env);
    if (url.pathname.startsWith("/api/")) return json({ error: "Not found." }, 404);

    // Only the landing page, the entry form and the files they need are public.
    // Everything else needs the verified cookie (email code + cell code both accepted).
    // A visitor who is already verified goes straight in instead of seeing the code form again.
    if ((url.pathname === "/request" || url.pathname === "/request.html") && await hasValidSession(request, env)) {
      return new Response(null, { status: 302, headers: { location: "/page-3", "cache-control": "no-store" } });
    }
    // Verified visitors see the same tab bar on the landing page as on every other page.
    if ((url.pathname === "/" || url.pathname === "/index.html") && await hasValidSession(request, env)) {
      const res = await env.ASSETS.fetch(request);
      const headers = new Headers(res.headers);
      headers.set("cache-control", "private, no-store");
      return new HTMLRewriter()
        .on("body", { element(el) { el.append(LANDING_TABS, { html: true }); } })
        .transform(new Response(res.body, { status: res.status, headers }));
    }
    if (PUBLIC_PATHS.has(url.pathname)) return env.ASSETS.fetch(request);
    if (await hasValidSession(request, env)) {
      const res = await env.ASSETS.fetch(request);
      const out = new Response(res.body, res);
      out.headers.set("cache-control", "private, no-store");
      return out;
    }
    return new Response(null, { status: 302, headers: { location: "/request", "cache-control": "no-store" } });
  },
};

const LANDING_TABS = `<nav aria-label="Site" style="position:fixed;top:0;left:0;right:0;z-index:10;display:flex;justify-content:flex-end;gap:22px;padding:28px 40px;font:300 13px/1 Lexend,'Segoe UI',sans-serif;letter-spacing:0.12em"><a href="/" style="color:#fff;text-decoration:none;padding:6px 4px;border-bottom:1px solid rgba(255,255,255,0.7)">Home</a><a href="/page-3" style="color:rgba(255,255,255,0.82);text-decoration:none;padding:6px 4px">Page 3</a><a href="/page-4" style="color:rgba(255,255,255,0.82);text-decoration:none;padding:6px 4px">Page 4</a></nav>`;

const PUBLIC_PATHS = new Set([
  "/", "/index.html", "/request", "/request.html",
  "/assets/landing-clean.png", "/assets/mars-cursor.svg",
]);

async function hasValidSession(request, env) {
  const m = /(?:^|;\s*)nv_session=([^;]+)/.exec(request.headers.get("cookie") || "");
  if (!m) return false;
  try {
    const claims = await unsign(env.SIGNING_KEY, m[1]);
    return !!(claims && claims.verified === true && claims.exp > Math.floor(Date.now() / 1000));
  } catch {
    return false;
  }
}

async function start(request, env) {
  const body = await readJson(request);
  const email = String(body.email || "").trim().toLowerCase();
  const phone = normalizePhone(String(body.phone || ""));
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
    return json({ error: "Please enter a valid email address." }, 400);
  }
  if (!phone) return json({ error: "Please enter a valid cell number." }, 400);

  // Rate limits, so the send step cannot be used to run up text or email costs.
  // Per visitor IP, per cell number and per email address (Cloudflare Rate Limiting binding, per minute).
  if (env.LIMIT_IP && env.LIMIT_TARGET) {
    const ip = request.headers.get("cf-connecting-ip") || "unknown";
    const checks = await Promise.all([
      env.LIMIT_IP.limit({ key: `ip:${ip}` }),
      env.LIMIT_TARGET.limit({ key: `phone:${phone}` }),
      env.LIMIT_TARGET.limit({ key: `email:${email}` }),
    ]);
    if (checks.some((c) => !c.success)) {
      return json({ error: "Too many requests. Please wait a minute and try again." }, 429);
    }
  }

  const emailCode = randomCode();
  const exp = Math.floor(Date.now() / 1000) + CODE_TTL_SECONDS;

  try {
    if (env.DEV_MODE === "1") {
      console.log(`[DEV] email code for ${email}: ${emailCode}; SMS code for ${phone}: 123456`);
    } else {
      await sendSms(env, phone);
      await sendEmailCode(env, email, emailCode);
    }
  } catch (err) {
    console.error("send failed:", err && (err.code || err.message));
    return json({ error: "We could not send the codes. Please check the email and number." }, 502);
  }

  const emailCodeHash = await hmac(env.SIGNING_KEY, `code|${email}|${emailCode}`);
  const token = await sign(env.SIGNING_KEY, { email, phone, emailCodeHash, exp });
  return json({ token, email, phone: maskPhone(phone) });
}

async function verify(request, env) {
  const body = await readJson(request);
  const claims = await unsign(env.SIGNING_KEY, String(body.token || ""));
  if (!claims || claims.exp < Math.floor(Date.now() / 1000)) {
    console.error("verify failed: token invalid or expired");
    return json({ error: "Those codes have expired. Please start again." }, 400);
  }
  const emailCode = String(body.emailCode || "").trim();
  const smsCode = String(body.smsCode || "").trim();
  if (!/^\d{6}$/.test(emailCode) || !/^\d{6}$/.test(smsCode)) {
    return json({ error: "Each code is 6 digits." }, 400);
  }

  // SMS is checked first. Twilio caps attempts per verification and consumes it once approved,
  // so the email code cannot be guessed repeatedly against one text message.
  // The email code is only looked at after the SMS code is approved, and every failure gets the same
  // message, so a failed attempt never reveals whether the email code was right. Each email-code guess
  // therefore costs a fresh, approved text message.
  const fail = () => json({ error: "The codes did not match. Please check both and try again." }, 400);
  const smsOk = env.DEV_MODE === "1" ? smsCode === "123456" : await checkSms(env, claims.phone, smsCode);
  if (!smsOk) { console.error("verify failed: SMS code not approved by Twilio"); return fail(); }
  const emailOk = timingSafeEqual(await hmac(env.SIGNING_KEY, `code|${claims.email}|${emailCode}`), claims.emailCodeHash);
  if (!emailOk) { console.error("verify failed: email code did not match"); return fail(); }

  const session = await sign(env.SIGNING_KEY, {
    email: claims.email,
    phone: claims.phone,
    verified: true,
    exp: Math.floor(Date.now() / 1000) + VERIFIED_TTL_SECONDS,
  });
  const secure = new URL(request.url).protocol === "https:" ? "; Secure" : "";
  await notifyOwner(env, claims.email, claims.phone);
  return json({ ok: true }, 200, {
    "set-cookie": `nv_session=${session}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${VERIFIED_TTL_SECONDS}${secure}`,
  });
}

// ---------- Twilio Verify (SMS) ----------

async function twilio(env, path, params) {
  const r = await fetch(`https://verify.twilio.com/v2/Services/${env.TWILIO_VERIFY_SID}/${path}`, {
    method: "POST",
    headers: {
      authorization: "Basic " + btoa(`${env.TWILIO_ACCOUNT_SID}:${env.TWILIO_AUTH_TOKEN}`),
      "content-type": "application/x-www-form-urlencoded",
    },
    body: new URLSearchParams(params),
  });
  const data = await r.json().catch(() => ({}));
  return { ok: r.ok, status: r.status, data };
}

async function sendSms(env, phone) {
  const r = await twilio(env, "Verifications", { To: phone, Channel: "sms" });
  if (!r.ok) throw new Error(`twilio ${r.status} ${r.data.code || ""}`);
}

async function checkSms(env, phone, code) {
  const r = await twilio(env, "VerificationCheck", { To: phone, Code: code });
  return r.ok && r.data.status === "approved";
}

// ---------- Email (Cloudflare Email Service) ----------

async function sendEmailCode(env, email, code) {
  await env.EMAIL.send({
    to: email,
    from: FROM_ADDRESS,
    subject: `Your Nvisionary code: ${code}`,
    text: `Your Nvisionary verification code is ${code}\n\nIt expires in 10 minutes. If you did not request entry, ignore this email.`,
    html: `<div style="font-family:Segoe UI,Arial,sans-serif;font-size:15px;color:#111">
<p>Your Nvisionary verification code is</p>
<p style="font-size:28px;letter-spacing:6px;font-weight:bold">${code}</p>
<p style="color:#555">It expires in 10 minutes. If you did not request entry, ignore this email.</p></div>`,
  });
}

// ---------- Owner notice ----------

const NOTIFY_TO = ["bdemsey@demsey.com", "bdemsey@gmail.com"];

// Tells the site owner who just got in. Best effort: a failed notice never blocks the visitor.
async function notifyOwner(env, email, phone) {
  try {
    const when = new Date().toLocaleString("en-US", { timeZone: "America/Denver", dateStyle: "medium", timeStyle: "short" }) + " Mountain";
    if (env.DEV_MODE === "1") { console.log(`[DEV] owner notice: ${email} ${phone}`); return; }
    for (const to of NOTIFY_TO) {
    try {
    const r = await env.EMAIL.send({
      to,
      from: FROM_ADDRESS,
      subject: `Nvisionary Entry: ${email}`,
      text: `Someone just entered Nvisionary.\n\nEmail: ${email}\nCell: ${phone}\nTime: ${when}`,
      html: `<div style="font-family:Segoe UI,Arial,sans-serif;font-size:15px;color:#111"><p>Someone just entered Nvisionary.</p><p>Email: <b>${email}</b><br>Cell: <b>${phone}</b><br>Time: ${when}</p></div>`,
    });
    console.log(`owner notice sent to ${to}: ${JSON.stringify(r)}`);
    } catch (e) { console.error(`owner notice to ${to} failed: ` + (e && e.message ? e.message : e)); }
    }
  } catch (e) {
    console.error("owner notice failed: " + (e && e.message ? e.message : e));
  }
}

// ---------- helpers ----------

function normalizePhone(raw) {
  const s = raw.trim();
  const digits = s.replace(/\D/g, "");
  if (s.startsWith("+")) return digits.length >= 8 && digits.length <= 15 ? "+" + digits : null;
  if (digits.length === 10) return "+1" + digits;
  if (digits.length === 11 && digits.startsWith("1")) return "+" + digits;
  return null;
}

function maskPhone(p) {
  const last4 = p.slice(-4);
  if (p.startsWith("+1") && p.length === 12) return `(•••) •••-${last4}`;
  return `number ending ${last4}`;
}

function randomCode() {
  const n = crypto.getRandomValues(new Uint32Array(1))[0] % 1000000;
  return String(n).padStart(6, "0");
}

async function readJson(request) {
  try { return await request.json(); } catch { return {}; }
}

function json(obj, status = 200, headers = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store", ...headers },
  });
}

const enc = new TextEncoder();
const b64url = (bytes) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const fromB64url = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

async function hmac(key, data) {
  if (!key) throw new Error("SIGNING_KEY is not set");
  const k = await crypto.subtle.importKey("raw", enc.encode(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64url(new Uint8Array(await crypto.subtle.sign("HMAC", k, enc.encode(data))));
}

function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function sign(key, claims) {
  const payload = b64url(enc.encode(JSON.stringify(claims)));
  return `${payload}.${await hmac(key, payload)}`;
}

async function unsign(key, token) {
  const [payload, sig] = token.split(".");
  if (!payload || !sig) return null;
  if (!timingSafeEqual(await hmac(key, payload), sig)) return null;
  try { return JSON.parse(new TextDecoder().decode(fromB64url(payload))); } catch { return null; }
}
