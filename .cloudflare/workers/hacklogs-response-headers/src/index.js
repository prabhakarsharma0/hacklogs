const CSP_REPORT_ONLY = [
  "default-src 'self'",
  "base-uri 'self'",
  "object-src 'none'",
  "form-action 'self'",
  "frame-ancestors 'self'",
  "script-src 'self' https://www.googletagmanager.com https://cdn.jsdelivr.net https://giscus.app https://bauval.org",
  "style-src 'self' https://giscus.app",
  "img-src 'self' data: blob: https://miro.medium.com https://cdn.cloudvideosa.com",
  "font-src 'self' data:",
  "connect-src 'self' https://www.google-analytics.com https://region1.google-analytics.com https://analytics.google.com https://www.googletagmanager.com https://cdn.jsdelivr.net https://raw.githubusercontent.com https://hacklogs-security-headers.psaibtech.workers.dev",
  "frame-src 'self' https://giscus.app https://bauval.org",
  "media-src 'self' blob: https://cdn.cloudvideosa.com",
  "worker-src 'self' blob:",
  "manifest-src 'self'",
  "report-uri /csp-report",
  "report-to csp_reports"
].join("; ");

const MAX_REPORT_BYTES = 16384;
const MAX_REPORTS_PER_REQUEST = 10;

function cleanLocation(value) {
  if (typeof value !== "string" || !value) return "";
  if (["inline", "eval", "wasm-eval", "data"].includes(value)) return value;

  try {
    const url = new URL(value);
    return url.origin + url.pathname;
  } catch {
    return value.slice(0, 160);
  }
}

function normalizeReport(entry) {
  if (!entry || typeof entry !== "object") return null;

  const body = entry.body && typeof entry.body === "object"
    ? entry.body
    : entry["csp-report"] && typeof entry["csp-report"] === "object"
      ? entry["csp-report"]
      : entry;

  const directive = body.effectiveDirective
    || body["effective-directive"]
    || body["violated-directive"];
  const blocked = body.blockedURL
    || body.blockedUri
    || body["blocked-uri"];

  if (typeof directive !== "string" || typeof blocked !== "string") {
    return null;
  }

  const line = Number(body.lineNumber ?? body["line-number"] ?? 0);

  return {
    event: "CSP_REPORT",
    disposition: String(body.disposition || entry.type || "report").slice(0, 24),
    document: cleanLocation(body.documentURL || body.documentUri || body["document-uri"]),
    blocked: cleanLocation(blocked),
    directive: directive.slice(0, 128),
    source: cleanLocation(body.sourceFile || body["source-file"]),
    line: Number.isFinite(line) && line > 0 ? line : null,
    status: Number(body.statusCode ?? body["status-code"] ?? 0) || null
  };
}

async function receiveCspReport(request) {
  const contentType = (request.headers.get("content-type") || "").toLowerCase();
  const accepted = contentType.includes("application/csp-report")
    || contentType.includes("application/reports+json")
    || contentType.includes("application/json");

  if (!accepted) {
    return new Response(null, { status: 415 });
  }

  const raw = await request.text();
  if (raw.length > MAX_REPORT_BYTES) {
    return new Response(null, { status: 413 });
  }

  let payload;
  try {
    payload = JSON.parse(raw);
  } catch {
    return new Response(null, { status: 400 });
  }

  const entries = Array.isArray(payload) ? payload.slice(0, MAX_REPORTS_PER_REQUEST) : [payload];
  for (const entry of entries) {
    const report = normalizeReport(entry);
    if (report) console.log(JSON.stringify(report));
  }

  return new Response(null, {
    status: 204,
    headers: { "Cache-Control": "no-store" }
  });
}

export default {
  async fetch(request, env, ctx) {
    // If this Worker has an unexpected code exception, let the origin serve the
    // request rather than turning a header-layer bug into a full-site outage.
    // Origin fetch failures are handled separately below.
    ctx.passThroughOnException();

    const requestUrl = new URL(request.url);

    if (requestUrl.pathname === "/csp-report") {
      if (request.method !== "POST") {
        return new Response(null, { status: 405, headers: { Allow: "POST" } });
      }
      return receiveCspReport(request);
    }

    let response;
    try {
      response = await fetch(request);
    } catch (error) {
      // Do not log query strings or request bodies: they may contain tokens.
      console.error(JSON.stringify({
        event: "HACKLOGS_ORIGIN_FETCH_FAILED",
        method: request.method,
        path: requestUrl.pathname,
        ray: request.headers.get("cf-ray") || null,
        error: error instanceof Error
          ? (error.name + ": " + error.message).slice(0, 240)
          : "Unknown origin fetch error"
      }));

      return new Response("Temporary upstream error. Please retry shortly.", {
        status: 502,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "no-store",
          "Retry-After": "30"
        }
      });
    }

    if (response.status >= 500) {
      console.error(JSON.stringify({
        event: "HACKLOGS_ORIGIN_5XX",
        method: request.method,
        path: requestUrl.pathname,
        status: response.status,
        ray: request.headers.get("cf-ray") || null
      }));
    }

    const headers = new Headers(response.headers);

    if (requestUrl.protocol === "https:") {
      headers.set("Strict-Transport-Security", "max-age=15552000");
    }

    headers.set("X-Content-Type-Options", "nosniff");
    headers.set("X-Frame-Options", "SAMEORIGIN");
    headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
    headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");

    // Report-only: observe policy violations without blocking current site resources.
    if ((headers.get("Content-Type") || "").toLowerCase().includes("text/html")) {
      headers.set("Content-Security-Policy-Report-Only", CSP_REPORT_ONLY);
      headers.set(
        "Reporting-Endpoints",
        'csp_reports="https://hacklogs.com/csp-report"'
      );
    }

    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers
    });
  }
};
