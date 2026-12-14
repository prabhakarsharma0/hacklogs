---
title: 'Kestra Webhook Enumeration: How Error Messages Exposed Internal Workflows'
seo_title: Kestra Webhook Enumeration Explained
description: Kestra's public webhook endpoint exposed flow and namespace names through different 404 errors. Learn the root cause, impact, fix, and safe testing approach.
focus_keyword: Kestra webhook enumeration
category: Cloud Security
difficulty: Medium
research_status: Publicly Disclosed
date: 2026-12-14T11:03:00.000+05:30
---

## Introduction

Webhook endpoints are often intentionally reachable without an interactive login. An external service needs to call them, and the webhook secret is meant to prove that the caller is allowed to trigger the workflow.

That design still needs to protect information about the workflows behind the endpoint.

A vulnerability disclosed by Kestra shows why. Its webhook endpoint returned different error messages depending on whether a requested flow existed. Because the endpoint was public by design, an unauthenticated caller could use those responses to discover namespace and flow identifiers.

This issue is tracked as **CVE-2026-123349** and **GHSA-6wcq-4vx6-rx53**. It is an information-disclosure issue: discovering a flow does **not**, by itself, provide the webhook key or authorize execution.

## What Was Exposed

Kestra's webhook-trigger endpoint follows this general route shape:

~~~text
/api/v1/{tenant}/executions/webhook/{namespace}/{id}/{key}
~~~

The endpoint is intentionally available without Basic Authentication so external systems can trigger configured webhooks.

The vulnerable logic looked up the flow before validating the supplied webhook key. The two failure cases then produced distinguishable responses:

| Condition | Response |
| --- | --- |
| The requested flow does not exist | 404 — Flow not found |
| The flow exists, but the webhook key is wrong or missing | 404 — Webhook not found |

Both responses used HTTP 404, but the message revealed whether the namespace/flow pair existed. Repeating this check against guessed identifiers could expose workflow inventory without credentials or a valid webhook key.

The important detail is the order of operations: **flow existence was disclosed before the caller proved knowledge of the webhook secret.**

## Why the Open Webhook Route Matters

The public route is intentional; it is not the same as making the entire Kestra API public.

The authentication configuration allows the webhook route so external integrations can reach it. The enumeration weakness was in the webhook handler's response behavior: it disclosed a different result before validating the secret key.

This distinction matters. The issue described here does not establish that an arbitrary protected API route could be reached, and it does not mean an attacker could execute any flow with no key.

A caller who does not know a valid webhook key can use the response discrepancy to identify existing flows. A valid key is still required to trigger the corresponding webhook.

## How to Validate the Pattern Safely

Only test an instance you own or are explicitly authorized to assess. Do not enumerate identifiers on public production systems.

In a local Kestra lab, create one test flow with a webhook trigger and choose a deliberately invalid key for the requests below.

1. Send a request to the webhook route using the namespace and ID of the test flow, with an incorrect key.
2. Send a second request using a flow ID that you know does not exist, again with an incorrect key.
3. Compare the complete response bodies, not only the HTTP status.

On a vulnerable build, the two 404 responses disclose different messages. On a fixed build, failures that occur before the caller proves the key should be indistinguishable to the caller.

This is a response-discrepancy test, not a key-guessing exercise. Do not attempt to discover or brute-force real webhook secrets.

## Root Cause

The handler performed the flow lookup before validating the webhook key:

~~~java
Optional<Flow> maybeFlow = flowRepository.findById(tenant, namespace, id);
// The response could reveal whether the flow exists here.
~~~

It then returned one error for a missing flow and another for an existing flow with an invalid webhook key.

The key comparison itself was not the reported weakness. The information leak came from revealing the result of the flow lookup before the caller had demonstrated knowledge of the key.

## Impact

An unauthenticated caller could:

- Discover namespace names and flow identifiers.
- Learn information about internal projects, environments, and data pipelines from those names.
- Use the discovered inventory to focus subsequent, separately authorized security analysis.

The enumeration flaw alone does **not** bypass the webhook secret. It does not independently prove unauthenticated workflow execution, secret disclosure, or remote code execution. Those claims would require separate evidence and must not be attributed to this CVE.

## The Fix

Kestra addressed the issue in **1.3.39** and **2.0.1**.

The fix makes failures that occur before successful webhook-key validation return the same externally visible 404 response, **Webhook not found**. The application can still record the underlying reason in server-side debug logs. Checks that reveal additional flow state are performed only after the key has been validated.

Affected versions listed in the advisory:

- Kestra versions up to and including **1.3.38**.
- Kestra **2.0.0**.

Upgrade to **1.3.39 or later** on the 1.x line, or **2.0.1 or later** on the 2.x line.

## Takeaway

A public webhook endpoint does not have to expose the resources behind it. Even when two requests return the same HTTP status, different error messages, response lengths, or timing can become an enumeration oracle.

Validate the caller's secret before returning information about the requested resource. Keep detailed diagnostics in server-side logs, and make unauthenticated failure responses consistent.

## Responsible Testing

Test only systems within an explicit authorization scope. Use a local lab to compare response behavior, never enumerate real customer workflows, and do not attempt to guess or brute-force webhook keys.

## Further Reading

- [The Two Keys That Broke the Cloud: Polymorphic API Key Confusion](https://hacklogs.com/two-keys/) — cloud API authentication and request-validation behavior.
- [Double-Take OAuth: One Parameter, Two Callbacks](https://hacklogs.com/double-take/) — parameter parsing differences and authentication-flow edge cases.
- [SSRF Attacks: How Cloud Metadata Can Expose Credentials](https://hacklogs.com/ssrf-attacks/) — cloud attack surface and sensitive internal service exposure.
- [The Dotless “i” That Stole Accounts: Unicode Normalization ATO Explained](https://hacklogs.com/dotless-stole/) — identity and authentication logic flaws.
