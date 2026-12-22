---
title: "Account Merging Vulnerabilities: How They Can Break Security"
description: "Understand account merging vulnerabilities, identity verification risks and how weak merge flows can expose accounts. Includes a controlled lab and remediation guidance."
focus_keyword: "account merging vulnerabilities"
category: Web Security
hub_section: Identity & Sessions
difficulty: Easy
date: 2026-12-03T10:04:00.000+05:30
---
Priya signed up for a project management tool using her personal Gmail. Months later, her company gave her a work email, so she created a second account with that one. Both accounts felt like "her," so one day she clicked a small, friendly link: **"Have a duplicate account? Merge it here."**

She typed in her old Gmail address, hit confirm, and her paid features, saved boards, and history all moved over. Convenient. Nobody thought twice about it.

Somewhere else, a stranger with a free account typed in *Priya's* email into that same box. And got her paid plan.

That's the bug this post is about.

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

Save this as `merge_api.py`. It's a tiny version of the same idea: two accounts, one premium with saved private data, one free.

```python
import json, os, secrets
from http.server import BaseHTTPRequestHandler, HTTPServer

FIXED = os.environ.get("FIXED") == "1"

USERS = {
    "attacker@lab.test": {"premium": False, "saved_items": []},
    "victim@lab.test":   {"premium": True,  "saved_items": ["Victim's private notes", "Saved payment method"]},
}
PENDING_CODES = {}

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
        me = self.headers.get("X-User")

        if self.path == "/request-merge-code":
            target = data.get("with_email")
            code = secrets.token_hex(3)
            PENDING_CODES[target] = code
            return self._send(200, {"message": f"A confirmation code was sent to {target}'s email.", "debug_code_for_lab_only": code})

        if self.path == "/merge-account":
            target = data.get("with_email")
            if me not in USERS or target not in USERS:
                return self._send(400, {"error": "unknown account"})

            if not FIXED:
                mine = USERS[me]
                theirs = USERS[target]
                mine["premium"] = mine["premium"] or theirs["premium"]
                mine["saved_items"] += theirs["saved_items"]
                return self._send(200, {"message": f"Merged {target} into {me}", "your_account_now": mine})
            else:
                code = data.get("confirmation_code")
                if target not in PENDING_CODES or PENDING_CODES[target] != code:
                    return self._send(403, {"error": "missing or incorrect confirmation code from the other account"})
                mine = USERS[me]
                theirs = USERS[target]
                mine["premium"] = mine["premium"] or theirs["premium"]
                mine["saved_items"] += theirs["saved_items"]
                PENDING_CODES.pop(target, None)
                return self._send(200, {"message": f"Merged {target} into {me}", "your_account_now": mine})

        return self._send(404, {"error": "not found"})

    def log_message(self, *a): pass

HTTPServer(("127.0.0.1", 8010), H).serve_forever()
```

Run it:

```bash
python3 merge_api.py
```

Now become the attacker. `X-User` here just stands in for "whoever is currently logged in," the free account:

```bash
curl -i -X POST http://127.0.0.1:8010/merge-account \
  -H 'Content-Type: application/json' -H 'X-User: attacker@lab.test' \
  -d '{"with_email":"victim@lab.test"}'
```

```text
HTTP/1.0 200 OK
{"message": "Merged victim@lab.test into attacker@lab.test", "your_account_now": {"premium": true, "saved_items": ["Victim's private notes", "Saved payment method"]}}
```

Read that response slowly. A free account just became premium, and it now holds the victim's private notes and a reference to their saved payment method, by typing one email address into one request. No password. No access to the victim's inbox. Nothing belonging to the victim was ever touched except their data walking straight into someone else's account.

## The fix: make it a two-way handshake

Run the fixed version:

```bash
FIXED=1 python3 merge_api.py
```

Try the exact same attack:

```bash
curl -i -X POST http://127.0.0.1:8010/merge-account \
  -H 'Content-Type: application/json' -H 'X-User: attacker@lab.test' \
  -d '{"with_email":"victim@lab.test"}'
```

```text
HTTP/1.0 403 Forbidden
{"error": "missing or incorrect confirmation code from the other account"}
```

Now the real flow: a code must first be generated and (in production) emailed **only to the target account**:

```bash
curl -X POST http://127.0.0.1:8010/request-merge-code \
  -H 'Content-Type: application/json' -d '{"with_email":"victim@lab.test"}'
```

```text
{"message": "A confirmation code was sent to victim@lab.test's email.", "debug_code_for_lab_only": "fc6e97"}
```

(The lab prints the code so you can see it; a real app would only send it to the victim's inbox.) A guess still fails:

```bash
curl -i -X POST http://127.0.0.1:8010/merge-account \
  -H 'Content-Type: application/json' -H 'X-User: attacker@lab.test' \
  -d '{"with_email":"victim@lab.test","confirmation_code":"000000"}'
```

```text
HTTP/1.0 403 Forbidden
```

Only the real code, which only the target account's owner ever sees, completes the merge:

```bash
curl -i -X POST http://127.0.0.1:8010/merge-account \
  -H 'Content-Type: application/json' -H 'X-User: attacker@lab.test' \
  -d '{"with_email":"victim@lab.test","confirmation_code":"fc6e97"}'
```

```text
HTTP/1.0 200 OK
{"message": "Merged victim@lab.test into attacker@lab.test", "your_account_now": {"premium": true, "saved_items": [...]}}
```

**The one-line difference that matters:** the unfixed version only ever checks who's asking. The fixed version also checks that the *other side* agreed, which is the entire point of calling it a "merge" instead of a "takeover."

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

This is a minimal in-memory teaching example. It does not implement production-grade identity, email delivery, code expiry, rate limiting, replay protection, transaction handling, or audit logging. The confirmation-code branch illustrates the need for target-side approval; it should not be copied into production as-is. A real implementation needs securely generated, short-lived, single-use approval bound to the exact merge request and both accounts.

## Related HackLogs Research

Account ownership and membership are only part of the same trust-boundary problem. Continue with [Team Invitation Vulnerabilities](/hackers-abuse/) to compare recipient and role binding, [Beyond IDOR: Finding Hidden Delete Permissions](/beyond-idor/) to examine action-specific API authorization, and [AI Bug Bounty Agents: Test for False Negatives](/ai-bounty/) to measure what an automated workflow can miss. For a separate example of inconsistent request interpretation, see [Server-Side Parameter Pollution (SSPP)](https://hacklogs.com/server-side/).

## The pattern to remember

Any feature that moves something, data, a role, a subscription, between two accounts should make you ask one question: **did both sides actually agree, or did the form just trust an email address?** Invites, merges, "transfer ownership" buttons, even "add a family member to your plan" flows all share this same quiet assumption, and it's rarely tested.
