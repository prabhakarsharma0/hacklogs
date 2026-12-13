(function (root, factory) {
  const api = factory();
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  if (root) root.AccountLineageEngine = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  const MAX_HAR_BYTES = 10 * 1024 * 1024;
  const MAX_HAR_ENTRIES = 1500;
  const SECRET_KEY = /(authorization|proxy[-_]?authorization|cookie|set[-_]?cookie|password|passwd|passcode|secret|token|api[-_]?key|client[-_]?secret|otp|verification[-_]?code|recovery[-_]?code|samlresponse|assertion|credential)/i;
  const IDENTITY_KEY = /^(email|emailaddress|mail|username|user_name|login|loginid|identifier|principal_name|preferred_username|userprincipalname)$/i;
  const ACCOUNT_KEY = /^(sub|uid|user_id|userid|user_uuid|account_id|accountid|account_uuid|member_id|memberid|principal_id|principalid|subject_id|tenant_user_id)$/i;
  const DESTINATION_KEY = /^(recipient|recipient_email|to|to_email|email_to|delivery_email|destination_email|verified_email|target_email|sent_to)$/i;
  const FLOW_LABELS = {
    registration: "Registration",
    "email-verification": "Email verification",
    login: "Login",
    "password-reset": "Password reset",
    "email-change": "Email change",
    "invitation-acceptance": "Invitation acceptance",
    "sso-linking": "SSO / account linking",
    "account-recovery": "Account recovery",
    custom: "Custom flow"
  };

  function cleanString(value, max = 320) {
    if (value === null || value === undefined || typeof value === "object") return "";
    const text = String(value).trim();
    return text && text.length <= max ? text : "";
  }

  function uniqueCandidates(items) {
    const seen = new Set();
    return items.filter(item => {
      const key = item.key.toLowerCase() + "\u0000" + item.value;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    }).slice(0, 12);
  }

  function collectFields(value, bucket, stats, depth = 0, parentKey = "") {
    if (!value || typeof value !== "object" || depth > 7) return;
    const entries = Array.isArray(value) ? value.map((item, i) => [String(i), item]) : Object.entries(value);
    for (const [rawKey, child] of entries.slice(0, 500)) {
      const key = String(rawKey);
      if (SECRET_KEY.test(key)) {
        stats.secretsStripped += 1;
        continue;
      }
      const text = cleanString(child);
      if (text) {
        const normalizedKey = key.replace(/[\s-]+/g, "_");
        const lowerKey = normalizedKey.toLowerCase();
        const parent = String(parentKey).toLowerCase();
        const isIdentity = IDENTITY_KEY.test(lowerKey);
        const isAccount = ACCOUNT_KEY.test(lowerKey) || (lowerKey === "id" && /^(user|account|member|principal)$/.test(parent));
        const isDestination = DESTINATION_KEY.test(lowerKey);
        const candidate = { key: normalizedKey, value: text };
        if (isIdentity) bucket.identity.push(candidate);
        if (isAccount) bucket.account.push(candidate);
        if (isDestination) bucket.destination.push(candidate);
      } else if (child && typeof child === "object") {
        collectFields(child, bucket, stats, depth + 1, key);
      }
    }
  }

  function parseStructuredText(text, contentType, bucket, stats) {
    const raw = cleanString(text, 2 * 1024 * 1024);
    if (!raw) return;
    const type = String(contentType || "").toLowerCase();
    let parsed = null;
    if (type.includes("json") || /^[\s]*[\[{]/.test(raw)) {
      try { parsed = JSON.parse(raw); } catch (_) { parsed = null; }
    }
    if (parsed && typeof parsed === "object") {
      collectFields(parsed, bucket, stats);
      return;
    }
    if (type.includes("x-www-form-urlencoded") || (raw.includes("=") && !raw.includes("<"))) {
      try {
        const params = new URLSearchParams(raw);
        const obj = {};
        for (const [key, value] of params.entries()) {
          if (!Object.prototype.hasOwnProperty.call(obj, key)) obj[key] = value;
        }
        collectFields(obj, bucket, stats);
      } catch (_) { /* Unsupported body format: safely skip it. */ }
    }
  }

  function sanitizeEndpoint(rawUrl) {
    try {
      const url = new URL(String(rawUrl || ""), "https://capture.invalid");
      let path = url.pathname || "/";
      path = path.replace(/\/(?:[0-9]{5,}|[a-f0-9]{8,}(?:-[a-f0-9]{4,}){1,4})/gi, "/:id");
      path = path.replace(/\/[^/]*@[^/]+/g, "/:identity");
      path = path.replace(/\/[A-Za-z0-9_-]{36,}(?=\/|$)/g, "/:value");
      return path.slice(0, 260);
    } catch (_) {
      return "/";
    }
  }

  function guessFlow(rawUrl) {
    const path = String(rawUrl || "").toLowerCase();
    const tests = [
      ["email-verification", /(verify|verification|confirm[-_/]?email|activate)/],
      ["password-reset", /(forgot|reset[-_/]?password|password[-_/]?reset)/],
      ["email-change", /(change[-_/]?email|update[-_/]?email|email[-_/]?change)/],
      ["invitation-acceptance", /(invite|invitation|accept[-_/]?invite|join[-_/]?team)/],
      ["sso-linking", /(sso|oauth|oidc|openid|saml|connect[-_/]?(account|identity)|link[-_/]?(account|identity))/],
      ["account-recovery", /(recover|recovery|restore[-_/]?account)/],
      ["registration", /(register|registration|signup|sign[-_/]?up|create[-_/]?account)/],
      ["login", /(login|log[-_/]?in|signin|sign[-_/]?in|authenticate|session)/]
    ];
    for (const [flow, pattern] of tests) if (pattern.test(path)) return flow;
    return "custom";
  }

  function blankBucket() {
    return { identity: [], account: [], destination: [] };
  }

  function finalizeCapture(data) {
    return {
      source: data.source || "HAR",
      method: String(data.method || "GET").toUpperCase().slice(0, 12),
      endpoint: sanitizeEndpoint(data.url),
      flow: data.flow || guessFlow(data.url),
      status: Number.isFinite(Number(data.status)) ? Number(data.status) : null,
      requestContentType: cleanString(data.requestContentType, 100),
      responseContentType: cleanString(data.responseContentType, 100),
      identityCandidates: uniqueCandidates(data.bucket.identity),
      accountCandidates: uniqueCandidates(data.bucket.account),
      destinationCandidates: uniqueCandidates(data.bucket.destination),
      secretsStripped: Math.max(0, Number(data.stats.secretsStripped) || 0)
    };
  }

  function parseHarText(text, fileName = "capture.har") {
    if (typeof text !== "string" || text.length > MAX_HAR_BYTES) {
      throw new Error("HAR file is larger than the 10 MB local analysis limit.");
    }
    let har;
    try { har = JSON.parse(text); } catch (_) {
      throw new Error("This file is not valid HAR/JSON.");
    }
    if (!har || !har.log || !Array.isArray(har.log.entries)) {
      throw new Error("HAR file does not contain log.entries.");
    }
    const entries = har.log.entries.slice(0, MAX_HAR_ENTRIES);
    return entries.map((entry, index) => {
      const request = entry.request || {};
      const response = entry.response || {};
      const stats = { secretsStripped: 0 };
      const bucket = blankBucket();
      const requestUrl = String(request.url || "");
      try {
        const url = new URL(requestUrl);
        const query = {};
        for (const [key, value] of url.searchParams.entries()) {
          if (!Object.prototype.hasOwnProperty.call(query, key)) query[key] = value;
        }
        collectFields(query, bucket, stats);
      } catch (_) { /* Keep path-only metadata when a URL cannot be parsed. */ }
      if (Array.isArray(request.queryString)) {
        const query = {};
        for (const item of request.queryString) if (item && item.name && !SECRET_KEY.test(item.name)) query[item.name] = item.value;
        collectFields(query, bucket, stats);
      }
      if (request.postData && Array.isArray(request.postData.params)) {
        const params = {};
        for (const item of request.postData.params) {
          if (item && item.name && !SECRET_KEY.test(item.name)) params[item.name] = item.value;
          else if (item && item.name) stats.secretsStripped += 1;
        }
        collectFields(params, bucket, stats);
      }
      const requestType = request.postData && request.postData.mimeType || "";
      if (request.postData && typeof request.postData.text === "string" && request.postData.encoding !== "base64") {
        parseStructuredText(request.postData.text, requestType, bucket, stats);
      }
      const responseType = response.content && response.content.mimeType || "";
      if (response.content && typeof response.content.text === "string" && response.content.encoding !== "base64") {
        parseStructuredText(response.content.text, responseType, bucket, stats);
      }
      return finalizeCapture({
        source: "HAR · " + cleanString(fileName, 100) + " · entry " + (index + 1),
        method: request.method,
        url: requestUrl,
        status: response.status,
        requestContentType: requestType,
        responseContentType: responseType,
        bucket,
        stats
      });
    });
  }

  function splitHttpMessage(raw) {
    const value = String(raw || "").slice(0, 2 * 1024 * 1024);
    const split = value.search(/\r?\n\r?\n/);
    const head = split === -1 ? value : value.slice(0, split);
    const body = split === -1 ? "" : value.slice(split).replace(/^\r?\n\r?\n/, "");
    const lines = head.split(/\r?\n/);
    const first = lines.shift() || "";
    const headers = {};
    for (const line of lines) {
      const colon = line.indexOf(":");
      if (colon <= 0) continue;
      const key = line.slice(0, colon).trim().toLowerCase();
      if (SECRET_KEY.test(key)) continue;
      headers[key] = line.slice(colon + 1).trim();
    }
    return { first, headers, body };
  }

  function parseHttpPair(requestText, responseText, flow = "custom") {
    if (!String(requestText || "").trim()) throw new Error("Paste an HTTP request first.");
    const request = splitHttpMessage(requestText);
    const match = request.first.match(/^([A-Z]+)\s+(\S+)\s+HTTP\/\d(?:\.\d)?$/i);
    if (!match) throw new Error("Request must start with: METHOD /path HTTP/1.1");
    const stats = { secretsStripped: 0 };
    const bucket = blankBucket();
    let url = match[2];
    try {
      const parsed = new URL(url, "https://capture.invalid");
      const query = {};
      for (const [key, value] of parsed.searchParams.entries()) query[key] = value;
      collectFields(query, bucket, stats);
      url = parsed.pathname;
    } catch (_) { url = "/"; }
    parseStructuredText(request.body, request.headers["content-type"], bucket, stats);
    let responseStatus = null;
    let responseType = "";
    const rawResponse = String(responseText || "").trim();
    if (rawResponse) {
      const response = splitHttpMessage(rawResponse);
      const status = response.first.match(/^HTTP\/\d(?:\.\d)?\s+(\d{3})/i);
      if (status) responseStatus = Number(status[1]);
      responseType = response.headers["content-type"] || "";
      parseStructuredText(response.body, responseType, bucket, stats);
    }
    return finalizeCapture({
      source: "Raw HTTP pair",
      method: match[1],
      url,
      status: responseStatus,
      flow: FLOW_LABELS[flow] ? flow : "custom",
      requestContentType: request.headers["content-type"] || "",
      responseContentType: responseType,
      bucket,
      stats
    });
  }

  function normalizeIdentity(value, form = "NFC") {
    const raw = String(value || "").trim();
    try {
      const normalized = raw.normalize(form);
      return normalized.toLowerCase();
    } catch (_) {
      return raw.toLowerCase();
    }
  }

  function maskValue(value) {
    const text = String(value || "");
    if (!text) return "";
    if (text.includes("@")) {
      const parts = text.split("@");
      const local = parts[0] || "";
      const domain = parts[1] || "";
      const domainParts = domain.split(".");
      const host = domainParts[0] || "";
      const suffix = domainParts.length > 1 ? "." + domainParts.slice(1).join(".") : "";
      return (local ? local[0] : "*") + "***@" + (host ? host[0] : "*") + "***" + suffix;
    }
    if (text.length <= 4) return "••••";
    return text.slice(0, 2) + "•••" + text.slice(-2);
  }

  function safeNote(value) {
    return String(value || "")
      .replace(/\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi, "Bearer [REDACTED]")
      .replace(/\b(Basic)\s+[A-Za-z0-9+/=]+/gi, "$1 [REDACTED]")
      .replace(/(authorization|cookie|set-cookie|password|passwd|token|secret|api[_-]?key)\s*[:=]\s*[^\s,;]+/gi, "$1=[REDACTED]")
      .replace(/\b([A-Z0-9._%+-])[A-Z0-9._%+-]*@([A-Z0-9-])[A-Z0-9.-]*\.([A-Z]{2,})\b/gi, "$1***@$2***.$3")
      .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, "[JWT REDACTED]")
      .slice(0, 1200);
  }

  function buildAnalysis(observations) {
    const rows = Array.isArray(observations) ? observations : [];
    const groups = new Map();
    for (const row of rows) {
      const identity = normalizeIdentity(row.identity);
      if (!identity) continue;
      if (!groups.has(identity)) groups.set(identity, []);
      groups.get(identity).push(row);
    }
    const findings = [];
    for (const group of groups.values()) {
      const flows = [...new Set(group.map(row => row.flow).filter(Boolean))];
      const accounts = [...new Set(group.map(row => String(row.resolvedAccount || "").trim()).filter(Boolean))];
      const destinations = [...new Set(group.map(row => normalizeIdentity(row.destination)).filter(Boolean))];
      const verifiedStates = group.filter(row => row.proofState === "unverified" && row.outcome === "accepted");
      if (flows.length > 1 && accounts.length > 1) {
        findings.push({
          type: "IDENTITY_RESOLUTION_DIVERGENCE",
          severity: "Review",
          title: "One identity resolves to multiple account references",
          detail: "The same normalized test identifier was associated with different account references across observed flows.",
          flows,
          evidenceCount: group.length,
          identity: maskValue(group[0].identity)
        });
      }
      if (flows.length > 1 && destinations.length > 1) {
        findings.push({
          type: "VERIFICATION_DESTINATION_DIVERGENCE",
          severity: "Review",
          title: "Observed delivery destinations differ across flows",
          detail: "The same normalized test identifier was associated with different verification or recovery destinations. Confirm whether this is expected.",
          flows,
          evidenceCount: group.length,
          identity: maskValue(group[0].identity)
        });
      }
      for (const row of verifiedStates) {
        if (["invitation-acceptance", "sso-linking", "email-change", "account-recovery"].includes(row.flow)) {
          findings.push({
            type: "UNVERIFIED_IDENTITY_ACCEPTED",
            severity: "Review",
            title: "An unverified identity was recorded as accepted",
            detail: "A manual observation marks an identity as unverified while the selected flow was recorded as accepted. Confirm what access or account action was actually granted.",
            flows: [row.flow],
            evidenceCount: 1,
            identity: maskValue(row.identity)
          });
        }
      }
    }
    const uniqueFlows = [...new Set(rows.map(row => row.flow).filter(Boolean))];
    return {
      observations: rows.length,
      coveredFlows: uniqueFlows.length,
      flows: uniqueFlows,
      findings,
      status: findings.length ? "REVIEW CANDIDATES" : "NO MISMATCH RECORDED"
    };
  }

  function toRedactedExport(observations) {
    return (Array.isArray(observations) ? observations : []).map(row => ({
      flow: row.flow,
      identity: maskValue(row.identity),
      resolvedAccount: maskValue(row.resolvedAccount),
      destination: maskValue(row.destination),
      proofState: row.proofState || "unknown",
      outcome: row.outcome || "unknown",
      method: row.method || "",
      endpoint: sanitizeEndpoint(row.endpoint || ""),
      responseStatus: row.responseStatus || null,
      source: safeNote(row.source || ""),
      notes: safeNote(row.notes || "")
    }));
  }

  function generateVariants(value) {
    const raw = String(value || "");
    if (!raw.trim()) return [];
    const definitions = [
      ["Original", raw],
      ["Trim surrounding whitespace", raw.trim()],
      ["NFC normalization", raw.normalize("NFC")],
      ["NFD normalization", raw.normalize("NFD")],
      ["NFKC compatibility normalization", raw.normalize("NFKC")],
      ["NFKD compatibility decomposition", raw.normalize("NFKD")],
      ["Lowercase comparison", raw.trim().toLowerCase()],
      ["Remove zero-width characters", raw.replace(/[\u200B-\u200D\uFEFF]/g, "")]
    ];
    const seen = new Set();
    return definitions.filter(([label, variant]) => {
      if (seen.has(variant)) return false;
      seen.add(variant);
      return true;
    }).map(([label, variant]) => ({ label, value: variant }));
  }

  return {
    FLOW_LABELS,
    MAX_HAR_BYTES,
    MAX_HAR_ENTRIES,
    parseHarText,
    parseHttpPair,
    guessFlow,
    sanitizeEndpoint,
    normalizeIdentity,
    maskValue,
    safeNote,
    buildAnalysis,
    toRedactedExport,
    generateVariants
  };
});