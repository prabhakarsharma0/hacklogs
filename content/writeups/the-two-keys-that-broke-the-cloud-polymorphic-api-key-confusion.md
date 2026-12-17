---
title: "The Two Keys That Broke the Cloud: Polymorphic API Key Confusion"
description: What happens when a cloud API accepts two authentication headers at
  the same time? I found out. And it gave me access to S3 buckets and Lambda
  functions.
focus_keyword: Polymorphic API Key Confusion
category: Cloud Security
difficulty: Medium
date: 2026-12-10T09:05:00.000+05:30
---
## Introduction

If you build or test cloud APIs, this bug is for you.

Most cloud APIs today support more than one way to log in. You can use:

- An API key
- An OAuth token
- A session cookie
- A legacy auth header

And here is the question nobody asks: What happens if you send two of them at the same time?

I found out. And it gave me access to S3 buckets and Lambda functions.

I call it The Polymorphic API Key Confusion. It is not IDOR. It is not path traversal. It is a new bug class that cloud security scanners miss completely.

---

## The Bug: Two Headers, One Confused Server

Cloud APIs often check authentication like this:

1. Check `X-API-Key` first.
2. If it is valid, use that user.
3. If it is not valid, check `Authorization: Bearer`.
4. If that is valid, use that user.

Now think about this:

If I send a valid API key (mine), the cloud uses my account.

But if I send an invalid API key and a valid Bearer token (victim's token), the cloud checks the API key, sees it is invalid, and then checks the Bearer token. If the Bearer token is valid, the cloud uses the victim's account.

The cloud does what it was told. It checks the first method, it fails, so it checks the second. But it never asks: why are there two authentication headers in the same request?

That is the bug.

---

## The Target: A Cloud Platform

I was testing a cloud platform. The API documentation said the platform supports three authentication methods:

- API key in `X-API-Key`
- OAuth token in `Authorization: Bearer`
- Session cookie

I created my own account. I generated my own API key. I captured my own OAuth token.

Then I opened Burp Suite and started testing.

---

## The Exploit: Step by Step

### Step 1: Confirm Single Auth Works

Normal request:

GET /api/v1/user/profile
X-API-Key: my-valid-api-key

Response: {"user": "attacker", "email": "attacker@example.com"}

The API works with my key. Good.

### Step 2: Confirm Invalid Auth Fails

GET /api/v1/user/profile
X-API-Key: invalid-key-12345

Response: {"error": "Unauthorized"}

The API rejects invalid keys. Good.

### Step 3: Now Send Two Headers

GET /api/v1/user/profile
X-API-Key: invalid-key-12345
Authorization: Bearer <victim-oauth-token>

Response: {"user": "victim", "email": "victim@example.com"}

The API ignored the invalid API key, used the Bearer token, and returned the victim's data.

I had account takeover.

---

## Real Tricks That Increase Your Chance of Finding It

### Trick 1: Test Every Auth Method Combination

Do not just test API key + Bearer. Test:

- API key + session cookie
- Bearer + session cookie
- API key + legacy auth header
- Bearer + legacy auth header
- All three at once

Some clouds only fail on specific combinations.

### Trick 2: Test With Invalid and Expired Tokens

Sometimes the cloud accepts an expired token if another valid token is present. Test with:

- Expired Bearer token + valid API key
- Revoked session cookie + valid Bearer token

If the cloud uses the valid one, you win.

### Trick 3: Test Query Parameter Auth

Some cloud APIs accept auth in query parameters. Example:

GET /api/v1/user/profile?api_key=invalid&access_token=victim-token

Test query param auth along with header auth.

### Trick 4: Test Header Case Sensitivity

Some clouds treat headers case-sensitively. Test:

- X-API-Key
- x-api-key
- X-Api-Key

If the cloud checks one case but accepts another, you can bypass.

### Trick 5: Test Multiple Values in One Header

Some headers can have multiple values. Example:

X-API-Key: invalid, valid

If the cloud uses the last value, you can send invalid first, valid second.

### Trick 6: Check for Priority Order

Some clouds check auth methods in a fixed order. Test:

- API key then Bearer
- Bearer then API key
- Session then Bearer

If the cloud checks API key first, sending an invalid API key forces it to fall back to Bearer. If it checks Bearer first, sending an invalid Bearer forces it to fall back to API key.

---

## How to Automate This (Burp Suite)

### Using Repeater

1. Capture a request with a single auth header.
2. Duplicate the request.
3. Add a second auth header.
4. Change values. Send. Check response.

### Using Intruder

1. Set the request with two auth headers.
2. Mark both header values as payload positions.
3. Use a list of valid and invalid tokens.
4. Run attack. Look for a response that returns data.

### Using Turbo Intruder

For race conditions, use Turbo Intruder. Send the same request with two headers in parallel. Some clouds process one before the other, giving you a bypass.

---

## Real-World Impact

1. Account takeover without password. You do not need the victim's password. You just need their OAuth token. And OAuth tokens leak all the time—through third-party apps, browser extensions, and logs.

2. Every multi-auth cloud API is a target. Most modern cloud APIs support more than one auth method. If they do not handle priority correctly, they are vulnerable.

3. Scanners miss it. Automated scanners test one auth header at a time. They do not test two headers together. This is a manual testing bug.

---

## The Fix

1. Allow only one auth method per request. If more than one auth header is present, return 400 Bad Request.

2. Reject multiple headers. Never accept two authentication methods in the same request.

3. Log and alert. If a user tries multiple auth methods, log it and alert the security team.

4. Define priority order. If you must support multiple methods, define a fixed order and reject any request with more than one method.

---

## Takeaway

Polymorphic API Key Confusion is a new bug class. Most hunters look for IDOR, path traversal, and XSS. They do not look at auth header confusion.

Next time you test a cloud API, send two auth headers at once. Use the tricks above. See what the cloud does. You might find a bug that nobody else has found.

---

## Related HackLogs Research

- [MCP OAuth Token Theft: The Hidden Trust Gap](https://hacklogs.com/mcp-oauth/) — Review issuer validation and credential binding in connected integrations.
- [SSRF Attacks: How Cloud Metadata Can Expose Credentials](https://hacklogs.com/ssrf-attacks/) — Explore a separate cloud trust-boundary risk involving outbound requests.

## Responsible Testing

Follow the program's scope and rules. Do not test systems without authorization. Remove sensitive information before publishing.
