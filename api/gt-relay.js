// GrowLite GT relay — egress non-Cloudflare (Vercel) untuk login Growtopia.
//
// Alasan: login.growtopiagame.com di belakang Akamai mengembalikan 403 untuk
// egress Cloudflare dan untuk tunnel VPN pengguna. Relay ini meneruskan
// request dari app ke host Growtopia resmi lewat egress Vercel milik pemilik.
//
// Kontrak:
//   POST /api/gt-relay
//   body JSON: { "url": "https://<host-allowlist>/...",
//                "method": "GET"|"POST"|... (default GET),
//                "headers": { "nama": "nilai" } (opsional),
//                "bodyBase64": "..." (opsional, untuk method ber-body) }
//   respon JSON: { "ok": true, "status": <status upstream>,
//                  "headers": { "nama": ["nilai", ...] },
//                  "bodyBase64": "..." }
//   error relay sendiri: { "ok": false, "error": "<KODE>" } + status 4xx/5xx.
//   Redirect upstream TIDAK diikuti (redirect: manual) — status 3xx dan
//   header Location dikembalikan apa adanya supaya client yang mengikuti
//   lewat relay lagi (cookie login tetap konsisten).
//
// Keamanan:
// - Hanya https + login.growtopiagame.com, *.growtopia1.com,
//   *.growtopia2.com. Port selain 443 ditolak,
//   kredensial di URL ditolak.
// - NOL logging: tidak ada console.log di file ini; body, cookie, password,
//   dan ltoken tidak pernah dicatat atau di-echo di pesan error.
// - Batas: body request terdekode maks 1 MiB, body respon maks 3 MiB,
//   timeout upstream 20 detik, rate limit best-effort per IP.
// - Wajib header klien app: X-GrowLite-Relay: 1.

// Host persis + subdomain *.growtopia1.com / *.growtopia2.com (kontrak app).
function isAllowedHost(hostname) {
  return (
    hostname === "login.growtopiagame.com" ||
    hostname === "growtopia1.com" ||
    hostname.endsWith(".growtopia1.com") ||
    hostname === "growtopia2.com" ||
    hostname.endsWith(".growtopia2.com")
  );
}

const ALLOWED_METHODS = new Set(["GET", "POST", "HEAD", "PUT", "PATCH", "DELETE"]);
const MAX_REQUEST_BODY_BYTES = 1024 * 1024; // 1 MiB terdekode
const MAX_RESPONSE_BODY_BYTES = 3 * 1024 * 1024; // 3 MiB (base64 ~4 MiB < limit Vercel 4.5 MiB)
const UPSTREAM_TIMEOUT_MS = 20_000;
const RATE_LIMIT_PER_MINUTE = 300;

// Header yang tidak boleh diteruskan dari client (hop-by-hop, identitas
// proxy, atau yang dihitung ulang oleh fetch). accept-encoding dibuang agar
// upstream mengirim body identitas; fetch tetap mendekode bila upstream
// memaksa kompresi, dan header content-encoding/length respon dibuang
// karena body yang dikembalikan sudah terdekode.
const STRIPPED_REQUEST_HEADERS = new Set([
  "host",
  "content-length",
  "connection",
  "keep-alive",
  "transfer-encoding",
  "te",
  "trailer",
  "upgrade",
  "proxy-authorization",
  "proxy-connection",
  "accept-encoding",
  "forwarded",
  "via",
]);

const STRIPPED_RESPONSE_HEADERS = new Set([
  "content-length",
  "content-encoding",
  "transfer-encoding",
  "connection",
  "keep-alive",
]);

function isStrippedRequestHeader(name) {
  return (
    STRIPPED_REQUEST_HEADERS.has(name) ||
    name.startsWith("x-forwarded-") ||
    name.startsWith("x-vercel-") ||
    name.startsWith("cf-") ||
    name.startsWith("proxy-")
  );
}

// Rate limit in-memory per instance (best-effort di serverless).
const rateBuckets = new Map();

function checkRateLimit(key) {
  const now = Date.now();
  const entry = rateBuckets.get(key);
  if (!entry || now >= entry.resetAt) {
    if (rateBuckets.size > 5000) rateBuckets.clear();
    rateBuckets.set(key, { count: 1, resetAt: now + 60_000 });
    return true;
  }
  entry.count += 1;
  return entry.count <= RATE_LIMIT_PER_MINUTE;
}

function fail(res, status, error) {
  return res.status(status).json({ ok: false, error });
}

// Validasi target. Mengembalikan URL atau null. Tidak meng-echo URL ke error
// karena query string bisa memuat token.
function parseTargetUrl(raw) {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > 8192) return null;
  let url;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  if (url.protocol !== "https:") return null;
  if (!isAllowedHost(url.hostname)) return null;
  if (url.username || url.password) return null;
  if (url.port && url.port !== "443") return null;
  return url;
}

function buildForwardHeaders(rawHeaders) {
  const headers = new Headers();
  if (rawHeaders == null) return headers;
  if (typeof rawHeaders !== "object" || Array.isArray(rawHeaders)) return null;
  for (const [rawName, rawValue] of Object.entries(rawHeaders)) {
    const name = String(rawName).toLowerCase().trim();
    if (!/^[a-z0-9!#$%&'*+\-.^_`|~]+$/.test(name)) return null;
    if (isStrippedRequestHeader(name)) continue;
    const values = Array.isArray(rawValue) ? rawValue : [rawValue];
    for (const value of values) {
      if (typeof value !== "string" || /[\r\n]/.test(value)) return null;
      headers.append(name, value);
    }
  }
  return headers;
}

function decodeBodyBase64(raw) {
  if (raw == null || raw === "") return null;
  if (typeof raw !== "string") return undefined; // sinyal invalid
  if (raw.length > Math.ceil(MAX_REQUEST_BODY_BYTES / 3) * 4 + 4) return undefined;
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(raw)) return undefined;
  const buf = Buffer.from(raw, "base64");
  if (buf.length > MAX_REQUEST_BODY_BYTES) return undefined;
  return buf;
}

async function readBodyCapped(response) {
  if (!response.body) return Buffer.alloc(0);
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > MAX_RESPONSE_BODY_BYTES) {
      await reader.cancel().catch(() => {});
      return null;
    }
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks);
}

function collectResponseHeaders(response) {
  const out = {};
  for (const [name, value] of response.headers.entries()) {
    const lower = name.toLowerCase();
    if (lower === "set-cookie") continue; // ditangani terpisah (multi-nilai)
    if (STRIPPED_RESPONSE_HEADERS.has(lower)) continue;
    if (!out[lower]) out[lower] = [];
    out[lower].push(value);
  }
  const setCookies =
    typeof response.headers.getSetCookie === "function"
      ? response.headers.getSetCookie()
      : [];
  if (setCookies.length > 0) out["set-cookie"] = setCookies;
  return out;
}

async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");

  if (req.method === "GET") {
    return res.status(200).json({ ok: true, service: "gt-relay" });
  }
  if (req.method !== "POST") {
    return fail(res, 405, "METHOD_NOT_ALLOWED");
  }

  if (String(req.headers["x-growlite-relay"] || "") !== "1") {
    return fail(res, 403, "RELAY_HEADER_REQUIRED");
  }

  const clientIp =
    String(req.headers["x-forwarded-for"] || "").split(",")[0].trim() || "unknown";
  if (!checkRateLimit(clientIp)) {
    return fail(res, 429, "RATE_LIMITED");
  }

  // Vercel mem-parse JSON otomatis; fallback parse manual untuk runtime lain.
  let payload = req.body;
  if (typeof payload === "string") {
    try {
      payload = JSON.parse(payload);
    } catch {
      return fail(res, 400, "BAD_JSON");
    }
  }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return fail(res, 400, "BAD_JSON");
  }

  const target = parseTargetUrl(payload.url);
  if (!target) return fail(res, 400, "URL_NOT_ALLOWED");

  const method = String(payload.method || "GET").toUpperCase();
  if (!ALLOWED_METHODS.has(method)) return fail(res, 400, "METHOD_NOT_ALLOWED");

  const headers = buildForwardHeaders(payload.headers);
  if (!headers) return fail(res, 400, "BAD_HEADERS");

  const body = decodeBodyBase64(payload.bodyBase64);
  if (body === undefined) return fail(res, 400, "BAD_BODY");
  if (body && (method === "GET" || method === "HEAD")) {
    return fail(res, 400, "BODY_NOT_ALLOWED_FOR_METHOD");
  }

  let upstream;
  try {
    upstream = await fetch(target, {
      method,
      headers,
      body: body || undefined,
      redirect: "manual",
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
    });
  } catch (err) {
    // Tanpa detail error/URL di respon maupun log (bisa memuat token).
    const timedOut = err && (err.name === "TimeoutError" || err.name === "AbortError");
    return fail(res, timedOut ? 504 : 502, timedOut ? "UPSTREAM_TIMEOUT" : "UPSTREAM_UNREACHABLE");
  }

  let responseBody;
  try {
    responseBody = await readBodyCapped(upstream);
  } catch {
    return fail(res, 502, "UPSTREAM_UNREACHABLE");
  }
  if (responseBody === null) return fail(res, 502, "RESPONSE_TOO_LARGE");

  return res.status(200).json({
    ok: true,
    status: upstream.status,
    headers: collectResponseHeaders(upstream),
    bodyBase64: responseBody.toString("base64"),
  });
}

module.exports = handler;
module.exports._test = {
  parseTargetUrl,
  buildForwardHeaders,
  decodeBodyBase64,
  isAllowedHost,
};
