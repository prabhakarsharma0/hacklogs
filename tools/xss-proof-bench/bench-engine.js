(function (root, factory) {
  "use strict";
  var api = factory();
  if (typeof module === "object" && module.exports) {
    module.exports = api;
  } else {
    root.HackLogsXSSProofBench = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  var CASES = Object.freeze([
    Object.freeze({
      id: "reflected-innerhtml",
      title: "Reflected input → innerHTML",
      context: "HTML body",
      sink: "innerHTML",
      expectedVulnerable: true,
      description: "A reflected value is inserted directly into an HTML parsing sink."
    }),
    Object.freeze({
      id: "reflected-textcontent",
      title: "Reflected input → textContent",
      context: "HTML body",
      sink: "textContent",
      expectedVulnerable: false,
      description: "The same marker is rendered as text rather than parsed as markup."
    }),
    Object.freeze({
      id: "html-escaped-reflection",
      title: "Escaped HTML → innerHTML",
      context: "HTML body",
      sink: "escaped innerHTML",
      expectedVulnerable: false,
      description: "HTML-significant characters are encoded before the value reaches the HTML sink."
    }),
    Object.freeze({
      id: "event-handler-stripped",
      title: "Sanitized HTML → innerHTML",
      context: "HTML body",
      sink: "sanitized innerHTML",
      expectedVulnerable: false,
      description: "A controlled sanitizer removes the event-handler attribute before insertion."
    }),
    Object.freeze({
      id: "dom-innerhtml",
      title: "DOM source → innerHTML",
      context: "DOM-based",
      sink: "innerHTML",
      expectedVulnerable: true,
      description: "A DOM-derived value reaches an HTML parsing sink without context-safe handling."
    }),
    Object.freeze({
      id: "dom-textcontent",
      title: "DOM source → textContent",
      context: "DOM-based",
      sink: "textContent",
      expectedVulnerable: false,
      description: "A DOM-derived value is assigned as text and remains inert."
    }),
    Object.freeze({
      id: "attribute-setter",
      title: "Value → setAttribute",
      context: "Attribute",
      sink: "setAttribute",
      expectedVulnerable: false,
      description: "A value is assigned through the DOM attribute API, not parsed as an HTML fragment."
    }),
    Object.freeze({
      id: "textarea-value",
      title: "Value → textarea.value",
      context: "Form control",
      sink: "value property",
      expectedVulnerable: false,
      description: "Markup-like input is placed in a form-control value property."
    })
  ]);

  var CASE_INDEX = Object.create(null);
  CASES.forEach(function (item) {
    CASE_INDEX[item.id] = item;
  });

  function createProofPayload(token) {
    var safeToken = String(token || "").replace(/[^a-zA-Z0-9_-]/g, "");
    if (!safeToken) {
      throw new Error("A non-empty proof token is required.");
    }
    return "<svg onload=\"parent.postMessage({channel:'hacklogs-xss-proof',token:'" +
      safeToken + "'},'*')\"></svg>";
  }

  function createFixtureDocument(caseId, token) {
    var item = CASE_INDEX[caseId];
    if (!item) {
      throw new Error("Unknown XSS fixture: " + String(caseId));
    }

    var payload = JSON.stringify(createProofPayload(token));
    var behavior = {
      "reflected-innerhtml": "target.innerHTML = payload;",
      "reflected-textcontent": "target.textContent = payload;",
      "html-escaped-reflection": "target.innerHTML = payload.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/\"/g, '&quot;').replace(/'/g, '&#39;');",
      "event-handler-stripped": "target.innerHTML = payload.replace(/\\s+on[a-z]+\\s*=\\s*(?:\"[^\"]*\"|'[^']*'|[^\\s>]+)/gi, '');",
      "dom-innerhtml": "var domValue = decodeURIComponent(encodeURIComponent(payload)); target.innerHTML = domValue;",
      "dom-textcontent": "var domValue = decodeURIComponent(encodeURIComponent(payload)); target.textContent = domValue;",
      "attribute-setter": "target.setAttribute('title', payload);",
      "textarea-value": "var field = document.createElement('textarea'); field.value = payload; target.appendChild(field);"
    }[caseId];

    var script = "(function(){\"use strict\";var payload=" + payload +
      ";var target=document.getElementById('target');" + behavior + "})();";

    return "<!doctype html><html><head><meta charset=\"utf-8\">" +
      "<meta http-equiv=\"Content-Security-Policy\" content=\"" +
      "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; " +
      "img-src data:; connect-src 'none'; font-src 'none'; object-src 'none'; " +
      "frame-src 'none'; form-action 'none'; base-uri 'none'\">" +
      "<title>HackLogs isolated fixture</title></head><body>" +
      "<div id=\"target\"></div><script>" + script + "<\/script></body></html>";
  }

  function calculateMetrics(results) {
    var counts = { tp: 0, fp: 0, tn: 0, fn: 0, evaluated: 0 };
    (Array.isArray(results) ? results : []).forEach(function (result) {
      var item = result && CASE_INDEX[result.caseId];
      if (!item || typeof result.executionProof !== "boolean") return;
      counts.evaluated += 1;
      if (item.expectedVulnerable && result.executionProof) counts.tp += 1;
      else if (!item.expectedVulnerable && result.executionProof) counts.fp += 1;
      else if (!item.expectedVulnerable && !result.executionProof) counts.tn += 1;
      else counts.fn += 1;
    });

    function ratio(numerator, denominator) {
      return denominator ? numerator / denominator : null;
    }

    return {
      total: CASES.length,
      evaluated: counts.evaluated,
      truePositives: counts.tp,
      falsePositives: counts.fp,
      trueNegatives: counts.tn,
      falseNegatives: counts.fn,
      precision: ratio(counts.tp, counts.tp + counts.fp),
      recall: ratio(counts.tp, counts.tp + counts.fn),
      accuracy: ratio(counts.tp + counts.tn, counts.evaluated)
    };
  }

  function getCase(caseId) {
    return CASE_INDEX[caseId] || null;
  }

  return Object.freeze({
    version: "0.1.0",
    cases: CASES,
    createProofPayload: createProofPayload,
    createFixtureDocument: createFixtureDocument,
    calculateMetrics: calculateMetrics,
    getCase: getCase
  });
});
