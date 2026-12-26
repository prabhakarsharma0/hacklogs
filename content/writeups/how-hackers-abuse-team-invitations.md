---
title: "Team Invitation Vulnerabilities: Role Escalation and Reusable Links"
seo_title: "Team Invitation Vulnerabilities & Testing"
description: "Test SaaS team invitations for role escalation, reused invite links and identity mismatches with a local lab, Burp workflow and defensive fixes."
focus_keyword: "team invitation vulnerabilities"
category: Web Security
hub_section: Identity & Sessions
difficulty: Easy
date: 2026-12-01T07:16:00.000+05:30
---
Team invitation vulnerabilities appear when a SaaS application trusts client-controlled role or identity data, or accepts an invitation token more than once. Two high-value checks are whether the joining request can raise its own role and whether an accepted invite can be reused.

Open any SaaS product, CRM or project tool and you will find an **"Invite a teammate"** flow. Bug hunters often test login and search features but overlook this identity boundary. This guide starts with a small local lab, then shows how to test the same behaviour safely with accounts and workspaces you control.

> **Rule:** Part 1 runs entirely on your own computer. Part 2 only uses accounts and workspaces that belong to you. Never use another person's invite link or account.

## Research brief

- **Problem:** Invitation acceptance may trust client-supplied identity or role data, or allow an invitation token to be reused.
- **Hypothesis:** If the server does not bind an invite token to the invited identity and intended role, and does not enforce one-time use, an unintended user may join or obtain excess permissions.
- **Scope:** The article's deliberately vulnerable invite API runs locally. Real-program checks are described for accounts and workspaces owned by the tester.
- **Validation signal:** Compare the invite's intended email and role with the accepted identity and assigned role; then check whether the same token can be accepted again.
- **Expected security property:** The server enforces the invited identity and server-selected role, and consumes an invite token after successful acceptance.

Invitation acceptance is one point in a wider identity and authorization chain. [Account Merging Vulnerabilities](/account-merging/) covers the two-sided approval required before account ownership or entitlements move. [Beyond IDOR: Finding Hidden Delete Permissions](/beyond-idor/) covers the related mistake of trusting account membership without checking the requested action. The [AI Bug Bounty Agents: Test for False Negatives](/ai-bounty/) investigation explains how to test whether an automated workflow misses those boundaries.

## How team invites normally work

1. An admin invites a teammate by typing their email.
2. The server creates a secret **invite link** containing a token, and (in a real app) emails it.
3. Whoever clicks that link and signs up joins the team, usually with whatever role (like "member") the admin picked when sending the invite.

Sounds simple. Here's where it usually breaks.

## Part 1: Build your own lab and break it

### Step 1: Create the server

Save this as `invite_api.py`:

```python
import json, os, secrets
from http.server import BaseHTTPRequestHandler, HTTPServer

FIXED = os.environ.get("FIXED") == "1"

INVITES = {}
TEAM = []

class H(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        body = (json.dumps(obj) + "\n").encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        data = json.loads(self.rfile.read(n) or b"{}")

        if self.path == "/invite":
            email = data.get("email")
            token = secrets.token_hex(8)
            INVITES[token] = {"invited_email": email, "role": "member", "used": False}
            return self._send(200, {"message": f"Invite sent to {email}", "invite_link": f"/accept-invite?token={token}"})

        if self.path == "/accept-invite":
            token = data.get("token")
            joining_email = data.get("email")
            requested_role = data.get("role")

            invite = INVITES.get(token)
            if not invite:
                return self._send(400, {"error": "invalid invite link"})

            if not FIXED:
                role = requested_role or invite["role"]
                TEAM.append({"email": joining_email, "role": role})
                return self._send(200, {"message": f"{joining_email} joined as {role}"})
            else:
                if invite["used"]:
                    return self._send(400, {"error": "this invite link has already been used"})
                if joining_email != invite["invited_email"]:
                    return self._send(403, {"error": "this invite was sent to a different email"})
                invite["used"] = True
                TEAM.append({"email": joining_email, "role": invite["role"]})
                return self._send(200, {"message": f"{joining_email} joined as {invite['role']}"})

        return self._send(404, {"error": "not found"})

    def do_GET(self):
        if self.path == "/team":
            return self._send(200, {"team": TEAM})
        return self._send(404, {"error": "not found"})

    def log_message(self, *a): pass

HTTPServer(("127.0.0.1", 8005), H).serve_forever()
```

Run it:

```bash
python3 invite_api.py
```

### Step 2: Act as the admin, send a normal invite

```bash
curl -s -X POST http://127.0.0.1:8005/invite \
  -H 'Content-Type: application/json' \
  -d '{"email":"teammate@lab.test"}'
```

```text
{"message": "Invite sent to teammate@lab.test", "invite_link": "/accept-invite?token=dd23a7ec847ba2f1"}
```

The admin only picked one thing: invite `teammate@lab.test` as a normal **member**. Keep that token, you'll need it next.

### Step 3: Bug 1, the client decides its own role

Look at what `/accept-invite` accepts: `token`, `email`, **and `role`**. Why would the person *joining* a team get to say what role they join as? Try it:

```bash
curl -i -X POST http://127.0.0.1:8005/accept-invite \
  -H 'Content-Type: application/json' \
  -d '{"token":"dd23a7ec847ba2f1","email":"attacker@evil.test","role":"admin"}'
```

```text
HTTP/1.0 200 OK
{"message": "attacker@evil.test joined as admin"}
```

The invite was for a **member**. Someone else, with a different email entirely, just joined as **admin**, by simply adding one field to the request. This is a classic case of **trusting data the client sends instead of data the server already decided**. The server had already stored "this invite is for a member" the moment it was created, it should never have asked the client again.

### Step 4: Bug 2, the invite link never expires after use

A link like this should work exactly **once**. Let's see if it does. Use the *same* link again, as a completely different person:

```bash
curl -i -X POST http://127.0.0.1:8005/accept-invite \
  -H 'Content-Type: application/json' \
  -d '{"token":"dd23a7ec847ba2f1","email":"random-stranger@evil.test","role":"member"}'
```

```text
HTTP/1.0 200 OK
{"message": "random-stranger@evil.test joined as member"}
```

Check the team list:

```bash
curl -s http://127.0.0.1:8005/team
```

```text
{"team": [{"email": "attacker@evil.test", "role": "admin"}, {"email": "random-stranger@evil.test", "role": "member"}]}
```

One invite link, meant for one specific person, let in **two different strangers**, one of them an admin. If this link ever leaked (forwarded in a Slack message, pasted in a public GitHub issue, cached by a link-preview bot), anyone holding it could join the company's private workspace.

### Step 5: See the fix in action

Run the fixed version:

```bash
FIXED=1 python3 invite_api.py
```

Send a fresh invite, then try the same two attacks:

```text
-- attacker tries to escalate role:
HTTP/1.0 403 Forbidden
{"error": "this invite was sent to a different email"}

-- the real invited person accepts:
HTTP/1.0 200 OK
{"message": "teammate@lab.test joined as member"}

-- someone tries to reuse the same link:
HTTP/1.0 400 Bad Request
{"error": "this invite link has already been used"}
```

Two small rules fixed both bugs:

```python
if invite["used"]:
    return self._send(400, {"error": "this invite link has already been used"})
if joining_email != invite["invited_email"]:
    return self._send(403, {"error": "this invite was sent to a different email"})
invite["used"] = True
TEAM.append({"email": joining_email, "role": invite["role"]})   # role always comes from the invite, never the request
```

**Never let the join request decide the role. Never let a link be used twice. Always check the email matches who was actually invited.**

## Part 2: How to test this on a real program (legally)

You cannot ethically send yourself a real invite meant for someone else. But you don't need to, because **you control both sides of an invite you create yourself**.

1. Make sure the program's scope allows testing on a workspace/team you create (most SaaS bug bounty programs do, this is normal account-level testing).
2. Sign up for your own workspace/team. You are the admin.
3. Invite a **second email you own** (your `you+teammate@gmail.com` trick works here too) with the lowest role the product offers, like "viewer" or "member."
4. Open the invite link or email, and before accepting, **use Burp Suite or your browser's DevTools** to look at the actual request the "accept invite" button sends.
5. Check exactly what the earlier lab taught you to check:
   - Does the request include a `role` field you can simply change? Try changing it before submitting.
   - Does the request include the email at all? If the server reads the email from the request instead of from the invite record, try submitting a different email of yours.
   - After you accept it once, **try sending the exact same accept-request again.** Does it work twice?
6. If your second account escalates its own role, or the link accepts again after being used, you've found the same bug class you just built, on a real target, using only your own two accounts.

## What a good report looks like

1. **Title:** Invite acceptance trusts client-supplied role, allowing privilege escalation to admin.
2. **Steps:** create an invite as a low-privilege role, accept it while sending a different `role` value, observe the account is created with the elevated role.
3. **Impact:** anyone who gets hold of any invite link (even one meant for the lowest role) can join as an administrator.
4. **Evidence:** the two requests and responses, side by side.
5. **Fix:** the server should always use the role stored against the invite at creation time, never a value sent during acceptance; invite links should become invalid after first use.

## A few more invite-flow questions worth asking

Once this feature is on your radar, keep pulling the thread:

- Can an **already-registered** email accept someone else's invite and silently get added to a second workspace?
- Does **revoking** an invite from the admin panel actually invalidate the link, or does the old link still work?
- Can you invite an email that's already a member of a *different* role, and does that quietly change their existing role?
- Is there a limit on how many invites one admin can send? (If not, it's a spam/abuse vector, not just a logic bug.)

## Evidence to preserve

For an authorized test using accounts you control, keep a minimal, redacted record of:

- The invite-creation request and response, including the role selected by the inviter.
- The acceptance request and response, showing whether the server used the stored invite role or a client-supplied value.
- The resulting role and membership state for your test account, before and after acceptance.
- A second acceptance attempt and the server response, to show whether the invite was single-use.

Do not include live invite tokens, other users' email addresses, workspace data or credentials in a public report.

## Remediation checklist

- Derive the granted role from the server-side invitation record; ignore or reject role changes supplied during acceptance.
- Bind each invitation to its intended recipient and workspace, and verify those values server-side.
- Make invitation tokens random, short-lived, revocable and single-use; mark them consumed atomically on acceptance.
- Re-check authorization when an invite is created, accepted, revoked or used to change an existing membership.
- Rate-limit invitation creation and acceptance, and log security-relevant changes without recording raw tokens.

## Takeaway

The best bugs aren't always about clever payloads. Often they're about a form field that simply shouldn't exist, like a `role` the client gets to pick for itself. Every time you see a feature that moves someone from "outsider" to "insider" (invites, join links, account merges), ask one question: **what is actually stopping anyone else from doing the same thing?** Compare that identity boundary with [Account Merging Vulnerabilities](/account-merging/) and the action-level checks in [Beyond IDOR: Finding Hidden Delete Permissions](/beyond-idor/).

## Related HackLogs Research

- [Account Merging Vulnerabilities: How They Can Break Security](/account-merging/) — Compare invitation acceptance with the identity checks required for account ownership changes.
- [Beyond IDOR: Finding Hidden Delete Permissions](/beyond-idor/) — Test the action-level permission checks that must hold after a user joins a workspace.
- [AI Bug Bounty Agents: Test for False Negatives](/ai-bounty/) — Evaluate whether an AI-assisted workflow catches role, object and workflow authorization failures.
- [Double-Take OAuth: One Parameter, Two Callbacks](https://hacklogs.com/double-take/) — Review another authentication boundary where request interpretation matters.
