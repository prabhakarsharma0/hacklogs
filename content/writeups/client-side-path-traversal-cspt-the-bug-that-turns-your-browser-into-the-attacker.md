---
title: Client-Side Path Traversal (CSPT)
description: Learn how Client-Side Path Traversal (CSPT) can hijack fetch()
  calls, bypass authorization, and delete user data. A hands-on lab with
  Node.js, the exact exploit, and the fix.
focus_keyword: Client-Side Path Traversal
category: Web Security
difficulty: Medium
date: 2026-12-07T09:35:00.000+05:30
---
**The security check passed. The redirect went somewhere else.**

Most OAuth testing starts with familiar questions:

- Is `redirect_uri` validated?
- Is `state` checked?
- Is PKCE enforced?
- Does the registered callback match?

But here is a more interesting question:

**What happens when the same security-sensitive parameter appears twice, and two different components interpret it differently?**

One component may validate the first value. Another may use the last value.

The security check can be enabled and still protect the wrong destination.

This research pattern is called **Double-Take OAuth** in this HackLogs article: a descriptive label for investigating duplicate-parameter parser inconsistencies across OAuth and SSO workflows.

It is not an official vulnerability classification.

## 1. The idea behind the bug

Consider a hypothetical OAuth application.

Its registered callback is:

```text
https://client.lab/callback
```

The application receives:

```text
redirect_uri=https://client.lab/callback
```

The callback is valid.

Now imagine a request containing the same parameter twice:

```text
redirect_uri=https://client.lab/callback
redirect_uri=https://decoy.lab/callback
```

Two application components interpret the request differently:

| Component | Value selected |
|---|---|
| Callback validator | First value |
| Redirect builder | Last value |

The validation component sees the registered callback.

The response component sees a different callback.

The problem is not simply that duplicate parameters exist. The problem is that **the value being consumed is not necessarily the value that passed validation.**

This is a parser differential at a security boundary.

## 2. Why bug hunters should care

Modern applications have multiple processing layers:

- Browser and frontend router.
- CDN and reverse proxy.
- API gateway.
- OAuth authorization server.
- Application framework.
- Backend services.
- Response and redirect builders.

One component may use the first parameter, another may preserve all values, and another may collapse them into a map.

This becomes interesting when those components handle security-sensitive parameters.

| Parameter | Security question |
|---|---|
| `redirect_uri` | Does the destination used match the validated destination? |
| `tenant_id` | Do validation and resource lookup use the same tenant? |
| `role` | Does authorization use the same role as the final update? |
| `email` | Does verification bind to the same address that receives the change? |
| `return_to` | Does the redirect builder use the exact validated destination? |
| `scope` | Are granted permissions the same permissions that were approved? |

A mismatch is only a vulnerability when it produces demonstrable security impact.

## 3. Build a local Double-Take lab

This demonstration simulates two components reading the same URL differently.

Requirements:

- Node.js 18 or newer.
- A local terminal.
- curl.

Create a folder:

```bash
mkdir double-take-oauth
cd double-take-oauth
```

Create `server.js`:

```javascript
const http = require("node:http");
const { URL } = require("node:url");

const PORT = 8788;
const PATCHED = process.env.PATCHED === "1";

const REGISTERED =
  "http://127.0.0.1:8788/callback/approved";

const SERVER = http.createServer((req, res) => {
  const url = new URL(
    req.url,
    "http://127.0.0.1:8788"
  );

  const send = (status, body) => {
    res.writeHead(status, {
      "Content-Type": "application/json",
      "Cache-Control": "no-store"
    });

    res.end(JSON.stringify(body, null, 2));
  };

  if (url.pathname === "/health") {
    return send(200, {
      status: "running",
      patched: PATCHED
    });
  }

  if (url.pathname === "/authorize") {
    const values =
      url.searchParams.getAll("redirect_uri");

    if (values.length === 0 || values.length > 3) {
      return send(400, {
        error: "invalid redirect_uri count"
      });
    }

    if (PATCHED && values.length !== 1) {
      return send(400, {
        error: "duplicate redirect_uri rejected"
      });
    }

    // Component A: validation reads the first value.
    const checked = values[0];

    if (checked !== REGISTERED) {
      return send(400, {
        error: "unregistered callback"
      });
    }

    // Deliberately vulnerable lab behavior:
    // Component B reads the last value.
    const used = PATCHED
      ? checked
      : values[values.length - 1];

    const fakeCode = "LAB-CODE-NOT-VALID";

    const destination = new URL(used);
    destination.searchParams.set("code", fakeCode);

    res.writeHead(302, {
      "Location": destination.toString(),
      "Cache-Control": "no-store"
    });

    return res.end();
  }

  return send(404, {
    error: "not found"
  });
});

SERVER.listen(PORT, "127.0.0.1", () => {
  console.log(
    `Double-Take lab running at http://127.0.0.1:${PORT}`
  );

  console.log(`Patched mode: ${PATCHED}`);
});
```

Run the vulnerable version:

```bash
node server.js
```

## 4. Reproduce the parser mismatch

First send a normal authorization request:

```bash
curl -i \
  "http://127.0.0.1:8788/authorize?redirect_uri=http%3A%2F%2F127.0.0.1%3A8788%2Fcallback%2Fapproved"
```

Now send two callback values. Both destinations remain on the local test server:

```bash
curl -i \
  "http://127.0.0.1:8788/authorize?redirect_uri=http%3A%2F%2F127.0.0.1%3A8788%2Fcallback%2Fapproved&redirect_uri=http%3A%2F%2F127.0.0.1%3A8788%2Fcallback%2Fdecoy"
```

Inspect the response without following redirects.

The vulnerable implementation returns a `302` whose `Location` points to:

```text
/callback/decoy?code=LAB-CODE-NOT-VALID
```

Yet the validator accepted:

```text
/callback/approved
```

That is the demonstration.

The fake code is intentionally invalid. No real OAuth token is created or transferred.

## 5. Verify the fix

Stop the server.

Run the patched version.

Linux / Kali:

```bash
PATCHED=1 node server.js
```

Windows PowerShell:

```powershell
$env:PATCHED="1"
node server.js
```

Repeat the duplicate-parameter request.

Expected:

```http
HTTP/1.1 400 Bad Request
```

The server rejects duplicate callback parameters.

The corrected design should ensure that the exact validated callback is the one used throughout the authorization process.

**One parsed value. One validation decision. One final destination.**

## 6. The real bug bounty hunting workflow

The local lab demonstrates the idea. The actual research starts by discovering how an in-scope application processes security-sensitive parameters.

### Phase A — Find authentication entry points

Look for:

```text
/oauth/
/authorize
/login
/callback
/sso/
/connect/
/identity/
```

Also inspect frontend code for:

```javascript
window.location
location.search
URLSearchParams
URLSearchParams.get
URLSearchParams.getAll
```

Map application-owned OAuth clients and registered callback URLs when the program allows this testing.

### Phase B — Identify duplicate-parameter behavior

Use your own test accounts and an authorized OAuth client.

Record the behavior of a single parameter.

Then inspect whether the same parameter is interpreted consistently when repeated.

Compare:

- The value shown during validation.
- The value passed into the final redirect.
- The response headers.
- Any backend-generated audit event.

Do not assume that different behavior between parsers is automatically exploitable.

### Phase C — Compare request and response

For a callback flow, capture:

```text
Request URL
Client ID
Registered callback
State
Redirect URI occurrence count
HTTP status
Location response header
```

Use a test-owned callback destination and synthetic accounts.

Do not collect tokens from another user's session or send credentials to an external endpoint.

### Phase D — Reverse the order as a control

Compare:

- One valid value.
- One invalid value.
- Two values in one order.
- The same values in reverse order.

Document whether the validator and final consumer select the same value.

A successful negative control helps eliminate accidental behavior and reveals which parser path is being used.

### Phase E — Test other security boundaries

Once a parser inconsistency is found, look for other independently authorized workflows that use the same parsing architecture.

Examples:

- Account email changes.
- Invitation acceptance.
- Tenant selection.
- Role updates.
- Password reset destinations.
- Webhook configuration.
- Export destinations.

Each needs separate impact validation. Do not assume one parser mismatch means every endpoint is vulnerable.

## 7. A real public research example

A public Apigee research report by Nikita Markevich describes a related OAuth callback processing issue.

The research describes a case where:

1. The first `redirect_uri` value passed strict callback validation.
2. A separate raw-query parser retained the last value.
3. The response builder used that different value.
4. In the affected configuration, an access token could be delivered to an unregistered callback.

This is the researcher's discovery, not a HackLogs finding.

The example demonstrates why it is important to follow a validated value all the way to its final consumer.

## 8. What makes a finding reportable?

A duplicate parameter is not enough.

You need to demonstrate:

- A concrete security-sensitive input.
- Two different interpretations.
- A validation/use mismatch.
- A reachable vulnerable operation.
- A security boundary that is actually crossed.
- Reproducible evidence using your own test resources.

For an OAuth callback issue, a strong result would show that a test authorization response uses a callback that the application did not register or approve.

A `200` response, a `302` redirect or an unexpected parser result alone is not proof of account takeover.

## 9. Developer remediation

A secure application should:

1. Reject duplicate security-sensitive parameters where the protocol expects a single value.
2. Parse the request once into a canonical representation.
3. Validate that representation.
4. Pass the validated value forward rather than reparsing raw input.
5. Ensure callback matching follows the applicable OAuth security requirements.
6. Use Authorization Code Flow with PKCE for modern public clients.
7. Bind `state` and authorization context to the initiating session.
8. Log validation failures without recording secrets or live tokens.

A useful rule for code reviewers:

**Never validate one representation of an input and execute another representation of the same input.**

## 10. Conclusion — The Parameter Passed. The Destination Changed.

The most interesting bugs are not always caused by a missing security check.

Sometimes the check exists.

Sometimes it works.

But another component later reads the same request differently.

For bug hunters, this creates a valuable investigation path:

Look at the values a security check approves, then follow those exact values to the final operation.

If the meaning changes between those points, investigate the trust boundary.

**One request. Two interpretations. One question: what did the application actually use?**

---

## Continue Hunting on HackLogs

Want to explore more authentication and parameter-handling attack surfaces? Continue with these related HackLogs field reports:

1. **[JWT Security Testing — Authentication and Token Handling](https://hacklogs.com/post.html?file=JWT)**  
   Explore token structure, claims, expiry and authentication trust boundaries.

2. **Server-Side Parameter Pollution (SSPP): The Bug Hiding in Duplicate Parameters**  
   Explore how duplicate parameters and backend parser differences can create unexpected application behavior. Find it in the [HackLogs Bug Hunting Archive](https://hacklogs.com/).

3. **Team Invitations: Authorization and Invitation Workflow Testing**  
   Investigate invitation flows, membership changes and role boundaries in the [HackLogs Bug Hunting Archive](https://hacklogs.com/).

4. **Account Merging: Identity Linking and Account Ownership**  
   Explore identity linking and ownership verification in the [HackLogs Bug Hunting Archive](https://hacklogs.com/).

*More independent security research from HackLogs. Recon. Validate. Disclose.*

---

*HackLogs · Independent Bug Bounty Research · Controlled Lab Demonstration · Responsible Disclosure Only.*
