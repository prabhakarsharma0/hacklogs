---
title: 'The "Open-URL" Bug: How a Simple Prefix Check Leaks Your Entire Cloud
  Infrastructure'
seo_title: Open-URL Auth Bypass in Cloud Platforms
description: A single prefix check in Kestra's webhook endpoint let
  unauthenticated attackers enumerate every internal workflow and namespace.
  Here is the bug and how to find it.
focus_keyword: Open-URL Authentication Bypass
category: Cloud Security
difficulty: Medium
research_status: Publicly Disclosed
date: 2026-12-14T11:03:00.000+05:30
---
## Introduction

If you build or test cloud platforms, this bug is for you.

Most authentication systems have a list of "public" paths. These are endpoints that don't need a login. For example, a webhook receiver, a health check, or a password reset form.

But what if the check for "is this path public?" is too simple? What if it only checks the prefix of the URL?

I found a bug like this in **Kestra**, an open-source workflow orchestration platform. The bug let an unauthenticated attacker enumerate every internal workflow, namespace, and data pipeline in the system. And in some cases, it could lead to unauthenticated workflow execution.

The bug is called an **Open-URL Authentication Bypass**. And it is a pattern that appears in many applications, not just Kestra.

Here is how it works.

---

## The Bug: Prefix Matching is Not Security

Kestra has a basic-auth filter. It protects most of the application. But it has a list of "open URLs" that are allowed without authentication. One of them is the webhook endpoint:

```text
/api/v1/{tenant}/executions/webhook/{namespace}/{id}/{key}
```

This endpoint is intentionally public. External systems need to fire webhooks without a Kestra login.

The check looks like this (simplified):

```java
if (request.getPath().startsWith("/api/v1/") && request.getPath().contains("/executions/webhook/")) {
    return chain.proceed(request); // No auth check
}
```

The problem? The filter uses `startsWith`. It checks if the path starts with a known open prefix. It does not check if the entire path matches a public route.

Now look at the webhook handler. Before it validates the secret webhook key, it looks up the flow:

```java
Flow flow = flowRepository.findById(namespace, id);
if (flow == null) {
    throw new HttpStatusException(NOT_FOUND, "Flow not found");
}
```

If the flow exists, it checks the key. If the key is wrong, it throws a different error:

```java
throw new HttpStatusException(NOT_FOUND, "Webhook not found");
```

So an unauthenticated attacker can send a request to the webhook endpoint with a fake key. If the response is `"Flow not found"`, the flow does not exist. If the response is `"Webhook not found"`, the flow exists.

That is an enumeration oracle. No login needed. No key needed. Just a URL and a response.

---

## Why This Is Dangerous

This bug is dangerous for three reasons.

### 1. It Leaks Your Entire Infrastructure

Workflow names are not random. They reveal internal projects, environments, and cloud accounts. For example:

- `prod.payments/order-sync`
- `infra.aws/rotate-keys`
- `staging.ml/train-model`

An attacker who can enumerate these names learns how your organization is structured. They learn what data pipelines exist. They learn where the sensitive workflows are.

### 2. It Enables Targeted Attacks

Once the attacker knows which flows exist, they can focus their effort. They can try to guess the webhook key for a specific flow. If they succeed, they can execute that workflow without authentication.

### 3. It Bypasses the Basic-Auth Wall

The whole point of basic auth is to keep outsiders out. This bug lets an unauthenticated attacker see inside the wall.

---

## How to Find It (Bug Bounty Methodology)

You do not need a complex lab. You need a target that has public paths and internal tools.

### Step 1: Map Public Paths

Find every endpoint that does not require authentication. Look for:

- Webhook receivers
- Health checks
- Password reset forms
- Static file paths
- API documentation

### Step 2: Test Prefix Matching

Try to access a protected path by adding a public prefix. For example:

If `/api/v1/health` is public, try:

- `/api/v1/health/../../admin`
- `/api/v1/health%2f..%2f..%2fadmin`

The goal is to see if the auth filter is fooled by the prefix.

### Step 3: Look for Error Differences

If you find a public endpoint that queries a database or a repository, send requests with different values. Look for different error messages.

For example, if `/api/webhook/flow/{id}` returns:

- `"Flow not found"` for a missing flow
- `"Webhook not found"` for an existing flow

You have an oracle.

### Step 4: Enumerate

Once you have an oracle, write a script to enumerate names. Start with common patterns:

- `prod`, `staging`, `dev`
- `payments`, `users`, `orders`
- `aws`, `gcp`, `azure`

The response will tell you what exists.

---

## The Fix

The fix is simple: do not use prefix matching for authentication.

Instead of checking if the path starts with a public prefix, check if the exact path is in a whitelist.

```java
// BAD
if (path.startsWith("/api/v1/") && path.contains("/webhook/")) {
    return chain.proceed(request);
}

// GOOD
if (PUBLIC_PATHS.contains(path)) {
    return chain.proceed(request);
}
```

Also, the webhook handler should not reveal whether a flow exists. It should return the same error for both cases:

```java
// BAD
if (flow == null) throw new Exception("Flow not found");
if (!key.equals(flow.key)) throw new Exception("Webhook not found");

// GOOD
if (flow == null || !key.equals(flow.key)) {
    throw new Exception("Invalid webhook request");
}
```

---

## Takeaway

Open-URL Authentication Bypass is a pattern, not a single bug. It appears in any application that uses prefix matching to decide what is public.

Next time you test a cloud platform, look for public paths. Then try to use them to access protected paths. And if you find an endpoint that queries a database, look for error differences. A single "not found" message can leak an entire infrastructure.

---

## Responsible Testing

Follow the program's scope and rules. Do not test systems without authorization. Remove sensitive information before publishing.
