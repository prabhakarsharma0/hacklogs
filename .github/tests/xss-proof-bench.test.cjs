"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const Bench = require("../../tools/xss-proof-bench/bench-engine.js");

test("the controlled corpus contains eight unique, labelled fixtures", () => {
  assert.equal(Bench.cases.length, 8);
  assert.equal(new Set(Bench.cases.map((item) => item.id)).size, 8);
  assert.equal(Bench.cases.filter((item) => item.expectedVulnerable).length, 2);
  assert.equal(Bench.cases.filter((item) => !item.expectedVulnerable).length, 6);
  assert.ok(Bench.cases.every((item) => item.title && item.context && item.sink && item.description));
});

test("every fixture is built for an isolated, network-blocked document", () => {
  for (const item of Bench.cases) {
    const document = Bench.createFixtureDocument(item.id, "test-token-123");
    assert.match(document, /Content-Security-Policy/);
    assert.match(document, /connect-src 'none'/);
    assert.match(document, /default-src 'none'/);
    assert.match(document, /parent\.postMessage/);
    assert.doesNotMatch(document, /https?:\/\//i);
  }
});

test("only the two deliberately unsafe fixtures parse the proof marker as HTML", () => {
  const vulnerable = ["reflected-innerhtml", "dom-innerhtml"];
  for (const id of vulnerable) {
    const document = Bench.createFixtureDocument(id, "proof-001");
    assert.match(document, /target\.innerHTML\s*=\s*(?:payload|domValue)/);
  }

  const safeCases = Bench.cases.filter((item) => !item.expectedVulnerable);
  for (const item of safeCases) {
    const document = Bench.createFixtureDocument(item.id, "proof-001");
    assert.doesNotMatch(document, /target\.innerHTML\s*=\s*(?:payload|domValue);/);
  }
});

test("proof tokens are reduced to a safe, non-empty nonce", () => {
  const payload = Bench.createProofPayload("abc';alert(1)//");
  assert.match(payload, /token:'abcalert1'/);
  assert.throws(() => Bench.createProofPayload("!!!"), /proof token is required/i);
});

test("precision, recall and accuracy use the known local ground truth", () => {
  const metrics = Bench.calculateMetrics([
    { caseId: "reflected-innerhtml", executionProof: true },
    { caseId: "dom-innerhtml", executionProof: false },
    { caseId: "reflected-textcontent", executionProof: true },
    { caseId: "html-escaped-reflection", executionProof: false }
  ]);

  assert.equal(metrics.evaluated, 4);
  assert.equal(metrics.truePositives, 1);
  assert.equal(metrics.falseNegatives, 1);
  assert.equal(metrics.falsePositives, 1);
  assert.equal(metrics.trueNegatives, 1);
  assert.equal(metrics.precision, 0.5);
  assert.equal(metrics.recall, 0.5);
  assert.equal(metrics.accuracy, 0.5);
});

test("empty and unknown results do not create false measurements", () => {
  const metrics = Bench.calculateMetrics([
    { caseId: "not-a-fixture", executionProof: true },
    { caseId: "reflected-innerhtml", executionProof: "yes" }
  ]);

  assert.equal(metrics.evaluated, 0);
  assert.equal(metrics.precision, null);
  assert.equal(metrics.recall, null);
  assert.equal(metrics.accuracy, null);
  assert.throws(() => Bench.createFixtureDocument("unknown", "token"), /Unknown XSS fixture/);
});
