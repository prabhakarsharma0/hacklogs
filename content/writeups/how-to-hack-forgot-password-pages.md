---
title: "Password Reset Vulnerabilities: How Forgot Password Flows Fail"
description: "Learn to assess password reset security, including account enumeration, weak reset tokens and recovery-flow mistakes using a controlled lab."
focus_keyword: "password reset vulnerabilities"
category: Web Security
hub_section: Identity & Sessions
difficulty: Easy
date: 2026-11-30T08:33:00.000+05:30
---
Almost every website has a "Forgot Password" page. And almost every website makes the same two or three mistakes on it. That makes it one of the best places for a beginner to find a real, reportable bug.

This post has two parts. First, you will build a tiny password reset system yourself and break it, so you understand exactly what the bug looks like. Second, I will show you the **safe, legal way** to run these same checks on a real bug bounty program, using nothing but your own accounts.

> **Rule:** Everything in Part 1 runs on your own computer. Part 2 only uses accounts that belong to you. Never test on another person's account without permission.

## Research brief

- **Problem:** Password-reset endpoints can disclose whether an account exists, issue predictable tokens, or fail to enforce token lifecycle rules.
- **Hypothesis:** Differences in responses or weak reset-token handling may expose account information or allow an unauthorized password reset.
- **Scope:** The vulnerable reset API and sample users are a local teaching lab. Live testing is limited to accounts the tester owns and targets where the program explicitly permits authentication testing.
- **Validation signal:** Compare responses for known and unknown lab addresses, inspect the generated token behaviour, and verify whether invalid, expired, or already-used tokens are rejected.
- **Expected security property:** Responses should not reveal account existence, and reset tokens should be unpredictable, short-lived, single-use, and bound to the intended account.


## How "Forgot Password" works

1. You type your email into the "Forgot Password" box.
2. The server checks if that email belongs to a real account.
3. If it does, the server creates a **token** (a secret code) and emails you a link containing it.
4. You click the link and set a new password. The token proves it's really you.

That's it. Now let's build it and find what usually goes wrong.

## Part 1: Build your own lab and break it

### Step 1: Create the server

Save this as `reset_api.py`. You don't need to understand every line, just run it.

```python
import json, os, secrets
from http.server import BaseHTTPRequestHandler, HTTPServer

FIXED = os.environ.get("FIXED") == "1"

USERS = {"alice@lab.test": True, "admin@lab.test": True, "attacker@lab.test": True}
TOKENS = {}
counter = [1000]

class H(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        body = (json.dumps(obj) + "\n").encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path == "/forgot-password":
            n = int(self.headers.get("Content-Length", 0))
            data = json.loads(self.rfile.read(n) or b"{}")
            email = data.get("email", "")
            known = email in USERS

            if FIXED:
                if known:
                    token = secrets.token_hex(16)
                    TOKENS[token] = email
                return self._send(200, {"message": "If that email exists, a reset link has been sent."})

            if known:
                token = str(counter[0])
                counter[0] += 1
                TOKENS[token] = email
                return self._send(200, {"message": "Reset link sent to your email."})
            else:
                return self._send(404, {"error": "No account found with that email."})

        if self.path == "/reset-password":
            n = int(self.headers.get("Content-Length", 0))
            data = json.loads(self.rfile.read(n) or b"{}")
            token = data.get("token", "")
            if token in TOKENS:
                email = TOKENS.pop(token)
                return self._send(200, {"message": f"Password for {email} has been reset."})
            return self._send(400, {"error": "invalid or expired token"})

        return self._send(404, {"error": "not found"})

    def log_message(self, *a): pass

HTTPServer(("127.0.0.1", 8003), H).serve_forever()
```

Run it in a terminal:

```bash
python3 reset_api.py
```

Leave this terminal running. Open a new terminal tab for the commands below.

**What `curl` is, in case this is your first time:** `curl` sends a web request from your terminal, the same kind your browser sends, except now you can see the raw answer as plain text.

### Step 2: Find the first bug (does it tell you who has an account?)

Try a real email:

```bash
curl -i -X POST http://127.0.0.1:8003/forgot-password \
  -H 'Content-Type: application/json' \
  -d '{"email":"alice@lab.test"}'
```

```text
HTTP/1.0 200 OK
{"message": "Reset link sent to your email."}
```

Now try a fake one:

```bash
curl -i -X POST http://127.0.0.1:8003/forgot-password \
  -H 'Content-Type: application/json' \
  -d '{"email":"doesnotexist@lab.test"}'
```

```text
HTTP/1.0 404 Not Found
{"error": "No account found with that email."}
```

**The bug:** you changed one thing (the email) and got two completely different answers. Now anyone can check, one email at a time, exactly who has an account on this website. This is called **account enumeration**. It sounds advanced, but it just means "finding out who exists."

**Why this matters:** an attacker with a list of a company's staff emails can run this check on all of them and know exactly who to target with a fake login page or a phishing email.

### Step 3: Find the second bug (can you guess someone else's token?)

Look closely at how the token is created in the code: it's just a number that goes up by one, `1000`, `1001`, `1002`... A real token should be random and impossible to guess.

Here is how an attacker would actually use that:

**They request a reset for their own account first** (this is normal and allowed, it's their own account):

```bash
curl -X POST http://127.0.0.1:8003/forgot-password \
  -H 'Content-Type: application/json' \
  -d '{"email":"attacker@lab.test"}'
```

Say the email they receive contains the token `1001`.

**Then they trigger a reset for someone else's account**, without reading that person's email at all:

```bash
curl -X POST http://127.0.0.1:8003/forgot-password \
  -H 'Content-Type: application/json' \
  -d '{"email":"admin@lab.test"}'
```

Since the number always goes up by one, they guess the victim's token is `1002`.

**Then they use that guessed token to set a new password:**

```bash
curl -i -X POST http://127.0.0.1:8003/reset-password \
  -H 'Content-Type: application/json' \
  -d '{"token":"1002","new_password":"hacked123"}'
```

```text
HTTP/1.0 200 OK
{"message": "Password for admin@lab.test has been reset."}
```

Full account takeover, without ever touching the victim's inbox.

### Step 4: An even sneakier bug most beginners never check

Imagine the message is already fixed, same text for real and fake emails. Does that mean the bug is gone? Not always. Run this server instead:

```python
import json, os, secrets, time
from http.server import BaseHTTPRequestHandler, HTTPServer

TIMING_FIXED = os.environ.get("TIMING_FIXED") == "1"
USERS = {"alice@lab.test": True}
TOKENS = {}

class H(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        body = (json.dumps(obj) + "\n").encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path == "/forgot-password":
            n = int(self.headers.get("Content-Length", 0))
            data = json.loads(self.rfile.read(n) or b"{}")
            email = data.get("email", "")
            known = email in USERS
            if known:
                time.sleep(0.12)   # real work: create a token, "send" an email
                token = secrets.token_hex(16)
                TOKENS[token] = email
            else:
                if TIMING_FIXED:
                    time.sleep(0.12)   # do the same amount of "work" either way
            return self._send(200, {"message": "If that email exists, a reset link has been sent."})
        return self._send(404, {"error": "not found"})

    def log_message(self, *a): pass

HTTPServer(("127.0.0.1", 8004), H).serve_forever()
```

```bash
python3 reset_api2.py
```

The message is identical for both cases now. But measure the **time** each request takes:

```bash
curl -s -o /dev/null -w "real email -> time=%{time_total}s\n" -X POST http://127.0.0.1:8004/forgot-password -H 'Content-Type: application/json' -d '{"email":"alice@lab.test"}'
curl -s -o /dev/null -w "fake email -> time=%{time_total}s\n" -X POST http://127.0.0.1:8004/forgot-password -H 'Content-Type: application/json' -d '{"email":"nobody@lab.test"}'
```

```text
real email -> time=0.121353s
fake email -> time=0.000511s
```

The real email takes noticeably longer, because the server does extra work (creating a token, "sending" an email) only when the account exists. **The message was fixed, but the timing still leaks the same secret.** This is called a **timing side-channel**, and it is a very real, often-missed bug category, not just in password reset pages, but in logins, invite systems, and "check if username is taken" forms too.

Run the fixed version and measure again:

```bash
TIMING_FIXED=1 python3 reset_api2.py
```

```text
real email -> time=0.121011s
fake email -> time=0.120821s
```

Now both take about the same time, no leak.

## Part 2: How to try this on a real bug bounty program (legally)

Here is the part most beginner tutorials skip: **how do you actually practice this on a live website without breaking any rules?**

The answer is simple: **test only with your own two accounts.**

Pick a program that's in scope for testing authentication (check the program's rules first). Then:

1. **Sign up for two accounts yourself**, using two emails you own, for example `you+acc1@gmail.com` and `you+acc2@gmail.com` (the `+acc1` part is ignored by Gmail, so both land in your own inbox, but the site treats them as two separate users).
2. Trigger "Forgot Password" for **account 1**, and read the real token from the email you receive.
3. Trigger "Forgot Password" for **account 2**, and look at its token the same way.
4. **Compare the two tokens.** Are they similar in length? Do they look random, or do you see a pattern, like a number that only changed by one or two, or a timestamp?
5. **Compare the response**, using your account 1 email and an email you know doesn't exist. Check the status code, the exact wording, and (using `curl -w` from Part 1) the response time.
6. Never type account 2's token into account 1's reset form unless it is your own second account. You are only ever using data from accounts you created and own.

This gives you everything you tested in the lab above, entirely with your own data, no permission issues, no other user's account touched. If you spot a real pattern (predictable tokens, a message or timing difference, or a token that still works after being used once), that is a legitimate finding you can report.

### What a good report looks like

1. **Title:** Password reset token is predictable / account existence is leaked via response.
2. **Steps:** exactly what you did, using only your own two accounts.
3. **Impact:** what an attacker could do with this (account takeover, phishing targeting, etc).
4. **Evidence:** the two requests and responses, side by side.
5. **Fix:** use a long, random token (not a counter or timestamp); return the exact same message and take the exact same amount of time whether the email exists or not.

## Practice checklist

Use this on any forgot-password page, lab or (your own accounts on a) real program:

- [ ] Does a real email and a fake email get the same message?
- [ ] Do they get the same status code?
- [ ] Do they take roughly the same amount of time? (`curl -w`)
- [ ] Does the token look random, or can you see a pattern across two of your own accounts?
- [ ] Does the token still work after you've already used it once?
- [ ] Is there a limit on how many times you can request a reset? (Try it five times in a row with your own account.)

## Evidence to preserve

Using only accounts and inboxes you own, record:

- The reset-request and response pairs for a registered address and a deliberately unregistered test address.
- Status codes, response wording, response sizes and repeated timing measurements; avoid drawing conclusions from a single timing sample.
- Redacted reset-token format comparisons across your own accounts, without publishing usable tokens.
- Whether a token expires, becomes invalid after use, and is bound to the account and reset request that created it.

Do not request resets for other people's accounts or attempt to use tokens that do not belong to you.

## Remediation checklist

- Return a consistent message and broadly consistent processing path for registered and unregistered addresses.
- Generate reset tokens with a cryptographically secure random generator; store a hash of each token server-side where practical.
- Bind each token to one account and one purpose, give it a short expiry, and invalidate it after successful use or a newer reset request.
- Rate-limit requests and verification attempts, and monitor abuse without revealing whether an account exists.
- After a password change, invalidate relevant sessions or provide a clear session-revocation choice; notify the account owner through a trusted channel.
- Never place reset tokens in logs, analytics, referrer-leaking pages or public error messages.

## Takeaway

You don't need fancy tools to find this class of bug. You need to send the same kind of request twice, change one small thing, and read the answer carefully, the message, the status code, and even the time it took. That one habit is the foundation of almost all bug bounty hunting.

## Related HackLogs Research

- [The Dotless “i” That Stole Accounts: Unicode Normalization ATO Explained](https://hacklogs.com/dotless-stole/) — See how inconsistent identity normalization can affect account recovery.
- [JWT and Cookie Security Testing: How Authentication Breaks](https://hacklogs.com/hack-jwt/) — Continue into session, token validation and logout behaviour.
