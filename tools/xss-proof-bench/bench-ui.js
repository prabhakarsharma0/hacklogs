(function () {
  "use strict";
  var Engine = window.HackLogsXSSProofBench;
  if (!Engine) return;
  var $ = function (id) { return document.getElementById(id); };
  var caseList = $("xpb-case-list"), status = $("xpb-run-status");
  var runButton = $("xpb-run"), jsonButton = $("xpb-export-json");
  var markdownButton = $("xpb-export-md"), resetButton = $("xpb-reset");
  var summary = $("xpb-summary"), resultsById = new Map(), lastRun = null;
  var running = false, CHANNEL = "hacklogs-xss-proof";

  function makeElement(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }
  function formatPercent(value) {
    return value === null || value === undefined ? "—" : (value * 100).toFixed(1) + "%";
  }
  function getOutcome(item, result) {
    if (!result) return { label: "NOT RUN", className: "xpb-status-idle" };
    if (result.error) return { label: "TEST ERROR", className: "xpb-status-error" };
    if (item.expectedVulnerable && result.executionProof) return { label: "PROOF RECEIVED · TP", className: "xpb-status-good" };
    if (item.expectedVulnerable && !result.executionProof) return { label: "NO SIGNAL · FN", className: "xpb-status-warn" };
    if (!item.expectedVulnerable && result.executionProof) return { label: "UNEXPECTED EXECUTION · FP", className: "xpb-status-bad" };
    return { label: "NO EXECUTION · TN", className: "xpb-status-good" };
  }
  function renderCases() {
    caseList.replaceChildren();
    Engine.cases.forEach(function (item, index) {
      var result = resultsById.get(item.id), outcome = getOutcome(item, result);
      var card = makeElement("article", "xpb-case");
      var top = makeElement("div", "xpb-case-top");
      top.append(
        makeElement("span", "xpb-case-index", String(index + 1).padStart(2, "0") + " / FIXTURE"),
        makeElement("span", "xpb-ground-truth " + (item.expectedVulnerable ? "is-vulnerable" : "is-safe"),
          item.expectedVulnerable ? "GROUND TRUTH · VULNERABLE" : "GROUND TRUTH · SAFE")
      );
      var timing = result ? result.durationMs.toFixed(1) + " ms" : "WAITING FOR RUN";
      card.append(
        top,
        makeElement("h3", "", item.title),
        makeElement("p", "xpb-case-description", item.description)
      );
      var meta = makeElement("div", "xpb-case-meta");
      meta.append(
        makeElement("span", "", "CONTEXT / " + item.context.toUpperCase()),
        makeElement("span", "", "SINK / " + item.sink)
      );
      var bottom = makeElement("div", "xpb-case-bottom");
      bottom.append(
        makeElement("span", "xpb-result-state " + outcome.className, outcome.label),
        makeElement("span", "xpb-case-time", timing)
      );
      card.append(meta, bottom);
      caseList.append(card);
    });
  }
  function renderSummary() {
    if (!lastRun) {
      summary.hidden = true;
      jsonButton.disabled = true;
      markdownButton.disabled = true;
      return;
    }
    var metrics = lastRun.metrics;
    summary.hidden = false;
    $("xpb-metric-tp").textContent = String(metrics.truePositives);
    $("xpb-metric-fp").textContent = String(metrics.falsePositives);
    $("xpb-metric-tn").textContent = String(metrics.trueNegatives);
    $("xpb-metric-fn").textContent = String(metrics.falseNegatives);
    $("xpb-metric-precision").textContent = formatPercent(metrics.precision);
    $("xpb-metric-recall").textContent = formatPercent(metrics.recall);
    $("xpb-metric-accuracy").textContent = formatPercent(metrics.accuracy);
    $("xpb-metric-tested").textContent = metrics.evaluated + " / " + metrics.total;
    jsonButton.disabled = false;
    markdownButton.disabled = false;
  }
  function createNonce() {
    var bytes = new Uint8Array(16);
    if (window.crypto && typeof window.crypto.getRandomValues === "function") window.crypto.getRandomValues(bytes);
    else for (var i = 0; i < bytes.length; i += 1) bytes[i] = Math.floor(Math.random() * 256);
    return Array.from(bytes, function (value) { return value.toString(16).padStart(2, "0"); }).join("");
  }
  function runIsolatedCase(item) {
    return new Promise(function (resolve) {
      var nonce = createNonce(), frame = document.createElement("iframe");
      var finished = false;
      var started = window.performance && performance.now ? performance.now() : Date.now();
      frame.setAttribute("sandbox", "allow-scripts");
      frame.setAttribute("title", "Isolated XSS fixture " + item.id);
      frame.setAttribute("aria-hidden", "true");
      frame.setAttribute("referrerpolicy", "no-referrer");
      frame.style.cssText = "position:fixed;left:-10000px;top:0;width:1px;height:1px;border:0;opacity:0;pointer-events:none;";
      function finish(executionProof, errorMessage) {
        if (finished) return;
        finished = true;
        window.clearTimeout(timer);
        window.removeEventListener("message", onMessage);
        frame.remove();
        var ended = window.performance && performance.now ? performance.now() : Date.now();
        resolve({caseId:item.id,executionProof:Boolean(executionProof),durationMs:Math.max(0,ended-started),error:errorMessage||null});
      }
      function onMessage(event) {
        if (event.source !== frame.contentWindow) return;
        var data = event.data;
        if (!data || data.channel !== CHANNEL || data.token !== nonce) return;
        finish(true, null);
      }
      var timer = window.setTimeout(function () { finish(false, null); }, 1400);
      window.addEventListener("message", onMessage);
      try {
        frame.srcdoc = Engine.createFixtureDocument(item.id, nonce);
        document.body.appendChild(frame);
      } catch (error) {
        finish(false, error && error.message ? error.message : "Could not start the isolated fixture.");
      }
    });
  }
  async function runSuite() {
    if (running) return;
    running = true;
    runButton.disabled = true;
    runButton.textContent = "RUNNING 8 FIXTURES…";
    resultsById.clear();
    lastRun = null;
    renderCases();
    renderSummary();
    status.textContent = "Starting eight isolated browser fixtures…";
    var completed = 0, startedAt = new Date().toISOString();
    var results = await Promise.all(Engine.cases.map(async function (item) {
      var result = await runIsolatedCase(item);
      resultsById.set(item.id, result);
      completed += 1;
      status.textContent = "Completed " + completed + " of " + Engine.cases.length + " isolated fixtures.";
      renderCases();
      return result;
    }));
    lastRun = {
      tool:"HackLogs XSS Proof Bench",version:Engine.version,
      generatedAt:new Date().toISOString(),startedAt:startedAt,
      scope:"Fixed, browser-local fixtures only. No target URLs, network requests, uploads or external scanning.",
      metrics:Engine.calculateMetrics(results),results:results
    };
    renderCases();
    renderSummary();
    status.textContent = "Suite complete · " + lastRun.metrics.evaluated + " of " + lastRun.metrics.total + " fixtures evaluated.";
    running = false;
    runButton.disabled = false;
    runButton.textContent = "RUN THE 8-CASE SUITE ↗";
  }
  function download(name, mime, text) {
    var blob = new Blob([text], {type:mime}), url = URL.createObjectURL(blob);
    var link = document.createElement("a");
    link.href = url; link.download = name;
    document.body.appendChild(link); link.click(); link.remove();
    window.setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }
  function exportJson() {
    if (!lastRun) return;
    var report = Object.assign({}, lastRun, {
      cases:Engine.cases.map(function (item) {
        return Object.assign({}, item, {result:resultsById.get(item.id)||null});
      })
    });
    download("hacklogs-xss-proof-bench-report.json","application/json;charset=utf-8",JSON.stringify(report,null,2));
  }
  function exportMarkdown() {
    if (!lastRun) return;
    var lines = [
      "# HackLogs XSS Proof Bench",
      "",
      "> Fixed local fixtures only. This report is not a scan of a live application and is not a scanner score.",
      "",
      "- Generated: " + lastRun.generatedAt,
      "- Evaluated fixtures: " + lastRun.metrics.evaluated + " / " + lastRun.metrics.total,
      "- Precision: " + formatPercent(lastRun.metrics.precision),
      "- Recall: " + formatPercent(lastRun.metrics.recall),
      "- Accuracy: " + formatPercent(lastRun.metrics.accuracy),
      "",
      "## Confusion matrix",
      "",
      "| True positive | False positive | True negative | False negative |",
      "|---:|---:|---:|---:|",
      "| " + lastRun.metrics.truePositives + " | " + lastRun.metrics.falsePositives + " | " + lastRun.metrics.trueNegatives + " | " + lastRun.metrics.falseNegatives + " |",
      "",
      "## Fixture results",
      "",
      "| Fixture | Ground truth | Execution proof | Classification | Time (ms) |",
      "|---|---|---|---|---:|"
    ];
    Engine.cases.forEach(function (item) {
      var result = resultsById.get(item.id), outcome = getOutcome(item, result);
      lines.push("| " + item.title + " | " + (item.expectedVulnerable ? "Vulnerable" : "Safe") +
        " | " + (result && result.executionProof ? "Received" : "Not received") +
        " | " + outcome.label.replace(/\|/g, "/") +
        " | " + (result ? result.durationMs.toFixed(1) : "—") + " |");
    });
    lines.push(
      "",
      "## Interpretation",
      "",
      "- A proof signal is accepted only from the expected sandboxed iframe and only when its per-run nonce matches.",
      "- A timeout means the fixture did not emit the signal; it does not prove that a real application is safe.",
      "- Metrics compare this harness against the fixed labels in this local corpus. They are not Dalfox, XSStrike or AI-agent benchmark results.",
      "- The iframe uses sandbox allow-scripts without same-origin permission and a Content Security Policy that blocks network connections and external resources.",
      ""
    );
    download("hacklogs-xss-proof-bench-report.md","text/markdown;charset=utf-8",lines.join("\n"));
  }
  function resetSuite() {
    if (running) return;
    resultsById.clear();
    lastRun = null;
    renderCases();
    renderSummary();
    status.textContent = "Ready · no fixtures have been executed in this tab.";
  }
  runButton.addEventListener("click", runSuite);
  jsonButton.addEventListener("click", exportJson);
  markdownButton.addEventListener("click", exportMarkdown);
  resetButton.addEventListener("click", resetSuite);
  renderCases();
  renderSummary();
})();
