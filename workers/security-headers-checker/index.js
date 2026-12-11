/**
 * HackLogs HTTP Security Headers Checker Worker
 * Public header-only scanner endpoint for hacklogs.com.
 *
 * No visitor cookies, Authorization headers or request body are forwarded to targets.
 * HEAD is used first; GET is used only if HEAD is unsupported, and its body is cancelled.
 * Redirects are returned to the UI and are never followed.
 */
const ALLOWED_ORIGINS = new Set([
  "https://hacklogs.com",
  "https://www.hacklogs.com",
  "http://localhost:8000",
  "http://127.0.0.1:8000"
]);
const WATCHED_HEADERS = [
  "content-security-policy", "content-security-policy-report-only",
  "strict-transport-security", "x-frame-options", "x-content-type-options",
  "referrer-policy", "permissions-policy", "cross-origin-opener-policy",
  "cross-origin-embedder-policy", "cross-origin-resource-policy",
  "server", "x-powered-by", "x-xss-protection"
];
const RATE_LIMITS = new Map();
const RATE_WINDOW_MS = 60000;
const RATE_MAX_REQUESTS = 12;

function corsHeaders(request) {
  const headers = new Headers({
    "Vary": "Origin",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Max-Age": "86400"
  });
  const origin = request.headers.get("Origin");
  if (origin && ALLOWED_ORIGINS.has(origin)) headers.set("Access-Control-Allow-Origin", origin);
  return { headers, allowed: !origin || ALLOWED_ORIGINS.has(origin) };
}
function jsonResponse(data, status, cors) {
  const headers = new Headers(cors || {});
  headers.set("Content-Type", "application/json; charset=utf-8");
  headers.set("Cache-Control", "no-store");
  headers.set("X-Content-Type-Options", "nosniff");
  return new Response(JSON.stringify(data), { status, headers });
}
function validateTarget(raw) {
  if (typeof raw !== "string" || !raw.trim() || raw.length > 2048) {
    throw new Error("Enter a valid public website URL (maximum 2,048 characters).");
  }
  let value = raw.trim();
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) value = "https://" + value;
  let target;
  try { target = new URL(value); }
  catch { throw new Error("That URL is not valid. Try https://example.com."); }
  if (target.protocol !== "https:" && target.protocol !== "http:") {
    throw new Error("Only HTTP and HTTPS targets are supported.");
  }
  if (target.username || target.password) throw new Error("URLs containing usernames or passwords are not accepted.");
  const expectedPort = target.protocol === "https:" ? "443" : "80";
  if (target.port && target.port !== expectedPort) {
    throw new Error("Only standard HTTP (80) and HTTPS (443) ports are allowed.");
  }
  const hostname = target.hostname.toLowerCase().replace(/\.$/, "");
  const blockedSuffixes = ["localhost", "local", "internal", "test", "invalid", "example", "home", "lan"];
  if (!hostname || blockedSuffixes.some(s => hostname === s || hostname.endsWith("." + s))) {
    throw new Error("Local, private and reserved hostnames cannot be scanned.");
  }
  // Also enable global_fetch_strictly_public in wrangler.toml for outbound network protection.
  if (hostname.includes(":") || hostname.startsWith("[") || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname)) {
    throw new Error("Enter a public hostname instead of an IP address.");
  }
  target.hash = "";
  return target;
}
function isRateLimited(ip) {
  const now = Date.now();
  let item = RATE_LIMITS.get(ip);
  if (!item || now - item.startedAt >= RATE_WINDOW_MS) {
    item = { startedAt: now, count: 0 };
    RATE_LIMITS.set(ip, item);
  }
  item.count += 1;
  if (RATE_LIMITS.size > 1000) {
    for (const [key, value] of RATE_LIMITS) {
      if (now - value.startedAt >= RATE_WINDOW_MS) RATE_LIMITS.delete(key);
    }
  }
  return item.count > RATE_MAX_REQUESTS;
}
async function fetchHeaderSnapshot(target, method) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 9000);
  try {
    const headers = {
      "Accept": "*/*",
      "Cache-Control": "no-cache",
      "User-Agent": "HackLogs-Security-Headers-Checker/1.0"
    };
    if (method === "GET") headers.Range = "bytes=0-0";
    const response = await fetch(target.href, {
      method, headers, redirect: "manual", cache: "no-store", signal: controller.signal
    });
    const snapshotHeaders = {};
    for (const name of WATCHED_HEADERS) {
      const value = response.headers.get(name);
      if (value) snapshotHeaders[name] = value.slice(0, 4096);
    }
    const location = response.headers.get("Location");
    let redirectLocation = null;
    if ([301, 302, 303, 307, 308].includes(response.status) && location) {
      try { redirectLocation = new URL(location, target.href).href.slice(0, 2048); }
      catch { redirectLocation = location.slice(0, 2048); }
    }
    if (response.body) {
      try { await response.body.cancel(); } catch {}
    }
    return {
      status: response.status,
      statusText: response.statusText || "",
      target: target.href,
      method,
      redirectLocation,
      headers: snapshotHeaders
    };
  } finally {
    clearTimeout(timer);
  }
}
export default {
  async fetch(request) {
    const url = new URL(request.url);
    const cors = corsHeaders(request);
    if (!cors.allowed) return jsonResponse({ ok: false, message: "Origin is not allowed." }, 403, cors.headers);

    if (url.pathname === "/health" && request.method === "GET") {
      return jsonResponse({ ok: true, service: "HackLogs Security Headers Checker" }, 200, cors.headers);
    }
    if (url.pathname !== "/api/check") return jsonResponse({ ok: false, message: "Not found." }, 404, cors.headers);
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors.headers });
    if (request.method !== "POST") return jsonResponse({ ok: false, message: "Use POST for scans." }, 405, cors.headers);

    const length = Number(request.headers.get("Content-Length") || "0");
    if (length > 4096) return jsonResponse({ ok: false, message: "Request body is too large." }, 413, cors.headers);
    let body;
    try {
      const raw = await request.text();
      if (raw.length > 4096) return jsonResponse({ ok: false, message: "Request body is too large." }, 413, cors.headers);
      body = JSON.parse(raw);
    } catch {
      return jsonResponse({ ok: false, message: "Send a JSON body containing a url field." }, 400, cors.headers);
    }

    let target;
    try { target = validateTarget(body.url); }
    catch (error) { return jsonResponse({ ok: false, message: error.message }, 400, cors.headers); }

    const ip = request.headers.get("CF-Connecting-IP") || "unknown";
    if (isRateLimited(ip)) {
      return jsonResponse({ ok: false, message: "Rate limit reached. Wait one minute before scanning again." }, 429, cors.headers);
    }
    try {
      let result = await fetchHeaderSnapshot(target, "HEAD");
      if (result.status === 405 || result.status === 501) result = await fetchHeaderSnapshot(target, "GET");
      return jsonResponse({ ok: true, ...result }, 200, cors.headers);
    } catch (error) {
      const message = error && error.name === "AbortError"
        ? "The target took too long to respond. Try again later."
        : "Could not connect to the target. It may be unavailable, blocking automated requests, or have a TLS/network error.";
      return jsonResponse({ ok: false, message }, 502, cors.headers);
    }
  }
};
