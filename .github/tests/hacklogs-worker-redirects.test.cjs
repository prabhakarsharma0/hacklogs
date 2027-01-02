const assert = require("node:assert/strict");
const { readFile } = require("node:fs/promises");
const { test } = require("node:test");

let workerPromise;

async function getWorker() {
  if (!workerPromise) {
    const source = await readFile(
      ".cloudflare/workers/hacklogs-response-headers/src/index.js",
      "utf8"
    );
    const moduleUrl = "data:text/javascript;base64," + Buffer.from(source).toString("base64");
    workerPromise = import(moduleUrl).then(module => module.default);
  }
  return workerPromise;
}

async function runWorker(pathname, html, options = {}) {
  const worker = await getWorker();
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => new Response(html, {
    status: options.originStatus ?? 200,
    headers: { "Content-Type": options.contentType ?? "text/html; charset=utf-8" }
  });

  try {
    return await worker.fetch(
      new Request("https://hacklogs.com" + pathname, { method: options.method ?? "GET" }),
      {},
      { passThroughOnException() {} }
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
}

test("legacy noindex + immediate same-origin refresh becomes a permanent redirect", async () => {
  const destination = "https://hacklogs.com/writeups/server-side-parameter-pollution-sspp-bug-hiding-duplicate-parameters/";
  const html = [
    "<!doctype html><html><head>",
    '<meta name="robots" content="noindex,follow">',
    '<link rel="canonical" href="' + destination + '">',
    '<meta http-equiv="refresh" content="0;url=' + destination + '">',
    "</head><body>Opening the canonical article…</body></html>"
  ].join("");

  const response = await runWorker(
    "/server-side-parameter-pollution-sspp-the-bug-hiding-in-duplicate-parameters/",
    html
  );

  assert.equal(response.status, 301);
  assert.equal(response.headers.get("Location"), destination);
  assert.equal(response.headers.get("Cache-Control"), "public, max-age=3600");
  assert.equal(await response.text(), "");
});

test("legacy .html page redirects to its different same-origin canonical path", async () => {
  const destination = "https://hacklogs.com/about/";
  const html = '<!doctype html><html><head><link rel="canonical" href="' + destination + '"></head><body>About</body></html>';

  const response = await runWorker("/about.html", html);

  assert.equal(response.status, 301);
  assert.equal(response.headers.get("Location"), destination);
});

test("legacy refresh cannot redirect visitors to an external origin", async () => {
  const html = [
    "<!doctype html><html><head>",
    '<meta name="robots" content="noindex,follow">',
    '<link rel="canonical" href="https://hacklogs.com/writeups/safe-target/">',
    '<meta http-equiv="refresh" content="0;url=https://attacker.example/collect">',
    "</head><body>Legacy alias</body></html>"
  ].join("");

  const response = await runWorker("/old-alias/", html);

  assert.equal(response.status, 200);
  assert.equal(response.headers.get("Location"), null);
});

test("clean archive pages are not inspected or redirected", async () => {
  const html = '<!doctype html><html><head><link rel="canonical" href="https://hacklogs.com/writeups/"></head><body>Writeups</body></html>';

  const response = await runWorker("/writeups/", html);

  assert.equal(response.status, 200);
  assert.equal(response.headers.get("Location"), null);
});

test("non-HTML responses are never parsed as legacy aliases", async () => {
  const response = await runWorker(
    "/old-alias/",
    "not html",
    { contentType: "application/json" }
  );

  assert.equal(response.status, 200);
  assert.equal(response.headers.get("Location"), null);
});

test("non-GET requests are left unchanged", async () => {
  const html = [
    "<!doctype html><html><head>",
    '<meta name="robots" content="noindex,follow">',
    '<link rel="canonical" href="https://hacklogs.com/writeups/new-target/">',
    '<meta http-equiv="refresh" content="0;url=https://hacklogs.com/writeups/new-target/">',
    "</head><body>Legacy alias</body></html>"
  ].join("");

  const response = await runWorker("/old-alias/", html, { method: "HEAD" });

  assert.equal(response.status, 200);
  assert.equal(response.headers.get("Location"), null);
});
