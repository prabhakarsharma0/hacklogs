"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const Engine = require("../../tools/account-lineage/engine.js");

test("HAR parser extracts identity and account fields but strips secret values", () => {
  const har = {
    log: {
      entries: [{
        request: {
          method: "POST",
          url: "https://lab.example.test/api/login?email=Tester%40example.test",
          headers: [
            { name: "Authorization", value: "Bearer TOP_SECRET_HEADER" },
            { name: "Cookie", value: "session=TOP_SECRET_COOKIE" }
          ],
          postData: {
            mimeType: "application/json",
            text: JSON.stringify({
              email: "Tester@example.test",
              password: "TOP_SECRET_PASSWORD",
              refresh_token: "TOP_SECRET_TOKEN"
            })
          }
        },
        response: {
          status: 200,
          content: {
            mimeType: "application/json",
            text: JSON.stringify({
              user: { id: "account-101", email: "Tester@example.test" },
              access_token: "TOP_SECRET_ACCESS"
            })
          },
          headers: [{ name: "Set-Cookie", value: "session=TOP_SECRET_RESPONSE_COOKIE" }]
        }
      }]
    }
  };
  const parsed = Engine.parseHarText(JSON.stringify(har), "safe.har");
  assert.equal(parsed.length, 1);
  assert.equal(parsed[0].method, "POST");
  assert.equal(parsed[0].endpoint, "/api/login");
  assert.equal(parsed[0].flow, "login");
  assert.ok(parsed[0].identityCandidates.some(item => item.value === "Tester@example.test"));
  assert.ok(parsed[0].accountCandidates.some(item => item.value === "account-101"));
  const serialized = JSON.stringify(parsed);
  for (const secret of [
    "TOP_SECRET_HEADER", "TOP_SECRET_COOKIE", "TOP_SECRET_PASSWORD",
    "TOP_SECRET_TOKEN", "TOP_SECRET_ACCESS", "TOP_SECRET_RESPONSE_COOKIE"
  ]) assert.equal(serialized.includes(secret), false, "secret must not survive parsing: " + secret);
  assert.ok(parsed[0].secretsStripped >= 2);
});

test("HAR parser rejects malformed input and non-HAR JSON", () => {
  assert.throws(() => Engine.parseHarText("{broken"), /valid HAR\/JSON/);
  assert.throws(() => Engine.parseHarText(JSON.stringify({ log: {} })), /log\.entries/);
});

test("HAR parser enforces the local file size ceiling", () => {
  assert.throws(
    () => Engine.parseHarText("x".repeat(Engine.MAX_HAR_BYTES + 1)),
    /10 MB/
  );
});

test("flow detection recognises identity lifecycle endpoints", () => {
  assert.equal(Engine.guessFlow("/api/register"), "registration");
  assert.equal(Engine.guessFlow("/auth/verify-email"), "email-verification");
  assert.equal(Engine.guessFlow("/api/forgot-password"), "password-reset");
  assert.equal(Engine.guessFlow("/account/change-email"), "email-change");
  assert.equal(Engine.guessFlow("/team/invitations/accept"), "invitation-acceptance");
  assert.equal(Engine.guessFlow("/oauth/link-account"), "sso-linking");
  assert.equal(Engine.guessFlow("/something/unmapped"), "custom");
});

test("raw HTTP pair parser safely extracts request and response metadata", () => {
  const request = [
    "POST /api/login?email=lab%40example.test HTTP/1.1",
    "Host: app.example.test",
    "Content-Type: application/json",
    "Authorization: Bearer RAW_SECRET_AUTH",
    "Cookie: session=RAW_SECRET_COOKIE",
    "",
    JSON.stringify({ email: "lab@example.test", password: "RAW_SECRET_PASSWORD" })
  ].join("\r\n");
  const response = [
    "HTTP/1.1 200 OK",
    "Content-Type: application/json",
    "Set-Cookie: session=RAW_SECRET_SET_COOKIE",
    "",
    JSON.stringify({ user: { id: "lab-account-22" }, access_token: "RAW_SECRET_TOKEN" })
  ].join("\r\n");
  const parsed = Engine.parseHttpPair(request, response, "login");
  assert.equal(parsed.method, "POST");
  assert.equal(parsed.flow, "login");
  assert.equal(parsed.status, 200);
  assert.ok(parsed.identityCandidates.some(item => item.value === "lab@example.test"));
  assert.ok(parsed.accountCandidates.some(item => item.value === "lab-account-22"));
  const output = JSON.stringify(parsed);
  for (const secret of [
    "RAW_SECRET_AUTH", "RAW_SECRET_COOKIE", "RAW_SECRET_PASSWORD",
    "RAW_SECRET_SET_COOKIE", "RAW_SECRET_TOKEN"
  ]) assert.equal(output.includes(secret), false);
});

test("raw HTTP parser rejects missing or invalid request lines", () => {
  assert.throws(() => Engine.parseHttpPair("", "", "custom"), /Paste an HTTP request/);
  assert.throws(() => Engine.parseHttpPair("this is not HTTP", "", "custom"), /Request must start/);
});

test("analysis flags one identity resolving to different account references", () => {
  const result = Engine.buildAnalysis([
    { flow: "registration", identity: "Lab.User@example.test", resolvedAccount: "acct-a" },
    { flow: "password-reset", identity: "lab.user@example.test", resolvedAccount: "acct-b" }
  ]);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].type, "IDENTITY_RESOLUTION_DIVERGENCE");
  assert.equal(result.status, "REVIEW CANDIDATES");
});

test("analysis stays quiet when the same identity resolves to the same account", () => {
  const result = Engine.buildAnalysis([
    { flow: "registration", identity: "lab@example.test", resolvedAccount: "acct-a" },
    { flow: "login", identity: "lab@example.test", resolvedAccount: "acct-a" }
  ]);
  assert.equal(result.findings.length, 0);
  assert.equal(result.status, "NO MISMATCH RECORDED");
});

test("analysis flags differing recovery or verification destinations", () => {
  const result = Engine.buildAnalysis([
    { flow: "registration", identity: "lab@example.test", destination: "lab@example.test" },
    { flow: "password-reset", identity: "lab@example.test", destination: "other@example.test" }
  ]);
  assert.ok(result.findings.some(item => item.type === "VERIFICATION_DESTINATION_DIVERGENCE"));
});

test("analysis marks unverified identity accepted in sensitive lifecycle flows as review-only", () => {
  const result = Engine.buildAnalysis([
    {
      flow: "sso-linking",
      identity: "lab@example.test",
      proofState: "unverified",
      outcome: "accepted"
    }
  ]);
  assert.ok(result.findings.some(item => item.type === "UNVERIFIED_IDENTITY_ACCEPTED"));
  assert.equal(result.findings[0].severity, "Review");
});

test("redacted exports mask identifiers and remove common secret patterns from notes", () => {
  const rows = Engine.toRedactedExport([{
    flow: "login",
    identity: "tester@example.test",
    resolvedAccount: "account-12345",
    destination: "tester@example.test",
    notes: "Authorization: Bearer abc.def.ghi and password=secretvalue"
  }]);
  const serialized = JSON.stringify(rows);
  assert.equal(serialized.includes("tester@example.test"), false);
  assert.equal(serialized.includes("account-12345"), false);
  assert.equal(serialized.includes("abc.def.ghi"), false);
  assert.equal(serialized.includes("secretvalue"), false);
  assert.ok(rows[0].identity.includes("***"));
});

test("identity normalisation is explicit and variant generation does not invent provider rules", () => {
  assert.equal(Engine.normalizeIdentity("  LAB@EXAMPLE.TEST  "), "lab@example.test");
  const variants = Engine.generateVariants("Lab+tag@example.test");
  assert.ok(variants.some(item => item.label === "Original"));
  assert.equal(variants.some(item => item.value === "Lab@example.test"), false);
});

test("endpoint sanitiser drops query strings and masks common identifier path segments", () => {
  assert.equal(
    Engine.sanitizeEndpoint("https://app.example.test/api/users/12345678?email=private%40example.test"),
    "/api/users/:id"
  );
});


test("redacted notes mask email addresses as well as credentials and tokens", () => {
  const note = Engine.safeNote("Reset sent to tester.user@example.test after a check.");
  assert.equal(note.includes("tester.user@example.test"), false);
  assert.ok(note.includes("t***@e***.test"));
});
