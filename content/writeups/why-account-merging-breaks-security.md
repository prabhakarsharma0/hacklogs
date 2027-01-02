---
title: "Account Merging Vulnerabilities: How They Can Break Security"
seo_title: "Account Merge Security & Vulnerability Testing"
description: "Test account merging for missing second-party approval, account takeover and entitlement transfer with a local lab, replay checks and secure remediation."
focus_keyword: "account merging vulnerabilities"
category: Web Security
hub_section: Identity & Sessions
difficulty: Easy
date: 2026-12-03T10:04:00.000+05:30
---
Consider a SaaS product with a merge feature. A signed-in user enters another account's email address, and the application transfers saved data, a subscription flag or other entitlements without proving that the second account owner approved the operation.

That is the trust-boundary failure this lab models. The email address identifies a candidate account; it does **not** prove that the person initiating the merge controls that account. The impact depends on what the product transfers and which checks are missing. The example below uses two synthetic accounts and does not describe a confirmed incident in a live service.

## Research brief

- **Problem:** The example merge endpoint trusts an email address supplied by the currently signed-in user and does not verify approval from the account being merged.
- **Hypothesis:** If the server authorizes a merge using only the requesting session and a target email, a user may be able to pull another account's data or entitlements into their own account.
- **Scope:** This demonstration uses a deliberately vulnerable Python service running locally at `127.0.0.1` with two synthetic accounts. It is a controlled teaching lab, not evidence of a vulnerability in a live service.
- **Validation signal:** In the local example, the unfixed endpoint returns success and copies the synthetic premium flag and saved items without target-account approval. The fixed example rejects a request without the target-side confirmation code.
- **Expected security property:** Both account owners must explicitly authorize the merge, and the server must verify that approval before transferring data or entitlements.

Account merges sit beside other authorization-sensitive identity transitions. [Team Invitation Vulnerabilities](/hackers-abuse/) examines how an invite must remain bound to its intended identity and role, while [Beyond IDOR: Finding Hidden Delete Permissions](/beyond-idor/) shows why account membership must not be mistaken for permission to perform a specific action. The [AI Bug Bounty Agents: Test for False Negatives](/ai-bounty/) lab adds a practical way to check whether automated workflows miss these boundaries.

## Spot it yourself first

Before I explain anything, here's roughly what the server-side code for that "merge" button looked like. Read it once. See if you can tell what's missing.

```python
@app.route("/merge-account", methods=["POST"])
def merge_account():
    me = current_user()
    target_email = request.json["with_email"]
    target = find_user_by_email(target_email)

    me.premium = me.premium or target.premium
    me.saved_items += target.saved_items
    save(me)
    return {"message": f"Merged {target_email} into your account"}
```

Got a guess? Here's the giveaway: **nothing in this function ever asks the target account for permission.** It takes whoever is logged in right now (`me`), takes *any* email typed into a text box (`target_email`), and pulls that other account's data over. The only "identity check" is a text field, which anyone can fill with anyone else's email.

This is the whole bug. Let's build it and see the actual damage.

## Build it, break it

Save this as `merge_api.py`. It models two synthetic accounts: one free and one with a premium flag and sample saved items. The code below uses `X-User` as a **local stand-in for an authenticated principal**. It is not authentication: a client can choose an HTTP header. A real application must derive the caller from a verified server-side session or credential, never trust a user-supplied identity header.

~~~python
import json
import os
import secrets
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

FIXED = os.environ.get("FIXED") == "1"

USERS = {
    "attacker@lab.test": {
        "premium": False,
        "saved_items": [],
    },
    "victim@lab.test": {
        "premium": True,
        "saved_items": ["Victim's private notes", "Saved payment method"],
    },
}

# A request is bound to its source, target, challenge and approval state.
PENDING = {}

class H(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        body = (json.dumps(obj) + "\n").encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _merge(self, source, target):
        mine = USERS[source]
        theirs = USERS[target]
        mine["premium"] = mine["premium"] or theirs["premium"]
        mine["saved_items"] += list(theirs["saved_items"])

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        data = json.loads(self.rfile.read(n) or b"{}")
        me = self.headers.get("X-User")

        if me not in USERS:
            return self._send(401, {"error": "unknown local test identity"})

        if self.path == "/merge-account":
            target = data.get("with_email")
            if target not in USERS or target == me:
                return self._send(400, {"error": "unknown or identical account"})

            if not FIXED:
                # INTENTIONAL FLAW: the source account alone can trigger the merge.
                self._merge(me, target)
                return self._send(200, {
                    "message": f"Merged {target} into {me}",
                    "your_account_now": USERS[me],
                })

            request_id = data.get("request_id")
            pending = PENDING.get(request_id)
            if not pending:
                return self._send(403, {"error": "merge request not found"})
            if pending["source"] != me or pending["target"] != target:
                return self._send(403, {"error": "merge request is bound to different accounts"})
            if time.time() > pending["expires_at"]:
                return self._send(410, {"error": "merge approval expired"})
            if pending["used"]:
                return self._send(409, {"error": "merge approval has already been used"})
            if not pending["approved"]:
                return self._send(403, {"error": "target account has not approved this merge"})

            self._merge(me, target)
            pending["used"] = True
            return self._send(200, {
                "message": f"Merged {target} into {me}",
                "your_account_now": USERS[me],
            })

        if self.path == "/request-merge":
            target = data.get("with_email")
            if target not in USERS or target == me:
                return self._send(400, {"error": "unknown or identical account"})

            request_id = secrets.token_hex(8)
            code = secrets.token_hex(3)
            PENDING[request_id] = {
                "source": me,
                "target": target,
                "code": code,
                "approved": False,
                "used": False,
                "expires_at": time.time() + 300,
            }

            # Local teaching shortcut only: the test operator can inspect the
            # code that would be delivered to the target account out of band.
            # A production API must never return this value to the initiator.
            return self._send(200, {
                "message": "Approval request created for the target account",
                "request_id": request_id,
                "debug_code_for_lab_only": code,
            })

        if self.path == "/approve-merge":
            request_id = data.get("request_id")
            pending = PENDING.get(request_id)
            if not pending:
                return self._send(403, {"error": "merge request not found"})
            if pending["target"] != me:
                return self._send(403, {"error": "only the target account can approve"})
            if time.time() > pending["expires_at"]:
                return self._send(410, {"error": "merge approval expired"})
            if pending["used"]:
                return self._send(409, {"error": "merge approval has already been used"})
            if pending["code"] != data.get("confirmation_code"):
                return self._send(403, {"error": "invalid target confirmation code"})

            pending["approved"] = True
            return self._send(200, {"message": "Target account approved this merge"})

        return self._send(404, {"error": "not found"})

    def log_message(self, *args):
        pass

HTTPServer(("127.0.0.1", 8010), H).serve_forever()
~~~


Run the deliberately vulnerable version:

~~~bash
python3 merge_api.py
~~~

In another terminal, act as the free test account and attempt to merge the premium test account:

~~~bash
curl -i -X POST http://127.0.0.1:8010/merge-account \\
  -H 'Content-Type: application/json' \\
  -H 'X-User: attacker@lab.test' \\
  -d '{"with_email":"victim@lab.test"}'
~~~

The vulnerable branch returns `200 OK` and copies the synthetic premium flag and saved items. This happens because the handler never asks the target account to approve.

### Verify the two-sided flow

Stop the first server and restart it with the guarded branch:

~~~bash
FIXED=1 python3 merge_api.py
~~~

**1. The source account requests a merge**

~~~bash
curl -s -X POST http://127.0.0.1:8010/request-merge \\
  -H 'Content-Type: application/json' \\
  -H 'X-User: attacker@lab.test' \\
  -d '{"with_email":"victim@lab.test"}'
~~~

The local lab returns a request ID and a `debug_code_for_lab_only` value. Save both as `<REQUEST_ID>` and `<TARGET_CODE>`. The debug value exists only so the local exercise can simulate a code delivered to the target. A production endpoint must send the challenge to the target through a separate trusted channel and **must never return it to the initiating account**.

**2. Try to merge before the target approves**

~~~bash
curl -i -X POST http://127.0.0.1:8010/merge-account \\
  -H 'Content-Type: application/json' \\
  -H 'X-User: attacker@lab.test' \\
  -d '{"with_email":"victim@lab.test","request_id":"<REQUEST_ID>"}'
~~~

Expected result: `403 Forbidden`, because the target has not approved.

**3. Approve from the target account**

~~~bash
curl -i -X POST http://127.0.0.1:8010/approve-merge \\
  -H 'Content-Type: application/json' \\
  -H 'X-User: victim@lab.test' \\
  -d '{"request_id":"<REQUEST_ID>","confirmation_code":"<TARGET_CODE>"}'
~~~

Expected result: `200 OK` with `Target account approved this merge`.

**4. The source account completes the same bound request**

~~~bash
curl -i -X POST http://127.0.0.1:8010/merge-account \\
  -H 'Content-Type: application/json' \\
  -H 'X-User: attacker@lab.test' \\
  -d '{"with_email":"victim@lab.test","request_id":"<REQUEST_ID>"}'
~~~

Expected result: `200 OK`; the synthetic premium flag and saved items are now shown on the source account.

**5. Replay the same merge request**

Repeat Step 4 without creating a new request. The lab returns `409 Conflict` because that approval has already been consumed.

The important controls are separate: the target must approve while authenticated as the target; the approval is tied to the exact source and target; it expires; and it cannot be reused. The in-memory example is still not production-ready—see the limitations below.

## Merge authorization test matrix

Use two accounts that you control and compare the expected result with the actual server-side state.

| Test | Expected secure result |
|---|---|
| Initiator requests merge without target approval | Denied; no data or entitlement changes |
| Target explicitly denies the request | Denied and recorded; request cannot later be approved |
| Wrong or missing confirmation code | Denied without revealing which part was correct |
| Approval token expires | Denied; a fresh request is required |
| Same approval is replayed | Denied; a successful merge consumes it once |
| Source or target account is changed after approval | Denied; approval is bound to both account IDs |
| Merge is submitted twice concurrently | Only one transaction succeeds |
| Merge completes | Both owners are notified; old sessions and credentials follow the documented account lifecycle |

The visible UI is not the proof. Verify the API response and the resulting account state using only the two accounts and data you own.

## Try it on a real program, the legal way

You already know the trick from earlier posts in this series: **test with two accounts you own.**

1. Sign up twice on the target, a free-tier account and, if affordable, one with any paid feature or saved data.
2. From the free account, trigger "merge" or "link account" using the other account's email.
3. Watch exactly what the app asks for next. Does it immediately merge? Does it say "check your email" but still let you finish without ever entering a code? Does it accept *any* code, or one you can intercept from your own second inbox (since you own both emails, you can legitimately see both sides here)?
4. If the merge completes without the second account ever confirming anything, you've found the same bug class, safely, using only data you own.

## Report it like this

1. **Title:** Account merge feature allows merging any account without consent from the target account.
2. **Steps:** from account A, request a merge with account B's email; the merge completes immediately, pulling B's data/plan into A.
3. **Impact:** any user can escalate to another account's paid plan or access their saved data, by knowing only their email address.
4. **Evidence:** the request/response pair showing the merge succeeding with no confirmation step.
5. **Fix:** require a confirmation step the target account must actively approve (a code emailed to them, a click from their logged-in session, etc.), never complete a merge from one side alone.

## Evidence to preserve

In a permitted test using two accounts you own, keep a redacted record of:

- The merge request initiated from account A and the server response.
- Whether account B received and completed an explicit approval step.
- The account state before and after the merge, using only synthetic or your own data.
- The server response when approval is missing, invalid, expired or already used.

Do not publish email addresses, approval codes, session cookies, personal data or another user's account information.

## Remediation checklist

- Require explicit approval from both accounts before transferring data, roles, subscriptions or entitlements.
- Bind approval to the exact source account, target account and merge request; do not rely on an email address supplied by the initiating user.
- Use cryptographically secure, short-lived, single-use approval tokens and consume them atomically.
- Re-authenticate or require recent authentication for sensitive account changes, and notify both account owners.
- Make the merge operation transactional, prevent replay and duplicate processing, and maintain an auditable event record.
- Define conflict handling and recovery behaviour so partial merges cannot leave accounts in an inconsistent state.

## Limitations of this demonstration

This is a minimal in-memory teaching example, not a production identity system. The `X-User` header is a mock identity selector and can be spoofed; production code must derive the principal from a verified session or credential. The `debug_code_for_lab_only` field is deliberately visible so the local exercise can simulate a separate target-side delivery; a production API must never expose an approval code to the initiator. The example also lacks durable storage, rate limiting, atomic database transactions and audit logging. A real implementation must deliver a short-lived, single-use challenge to the target through a trusted channel, bind approval to the exact source account, target account and merge request, consume it atomically, and notify both owners.

## Related HackLogs Research

Account ownership and membership are part of the same trust-boundary problem. Continue with [Team Invitation Vulnerabilities](/hackers-abuse/) to compare recipient and role binding, [Beyond IDOR: Finding Hidden Delete Permissions](/beyond-idor/) to examine action-specific API authorization, and [Workspace Membership Security: Revocation and Stale Sessions](/workspace-membership-security-revocation-stale-sessions/) to test what happens after a member is removed. For a separate example of inconsistent request interpretation, see [Server-Side Parameter Pollution (SSPP)](/server-side/).

## The pattern to remember

Any feature that moves something, data, a role, a subscription, between two accounts should make you ask one question: **did both sides actually agree, or did the form just trust an email address?** Invites, merges, "transfer ownership" buttons, even "add a family member to your plan" flows all share this same quiet assumption, and it's rarely tested.
