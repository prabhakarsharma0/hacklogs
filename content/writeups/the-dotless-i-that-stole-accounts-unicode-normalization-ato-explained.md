---
title: 'The Dotless "i" That Stole Accounts: Unicode Normalization ATO Explained'
description: How a single Unicode character can bypass email verification and
  give you someone else's account. A hands-on breakdown of the bug class that
  scanners miss.
focus_keyword: Unicode Normalization Account Takeover
category: Web Security
hub_section: Identity & Sessions
difficulty: Medium
date: 2026-12-09T09:59:00.000+05:30
---


## Introduction

If your website uses email for registration, password reset, or any login flow, this bug is for you.

It is called Unicode Normalization Account Takeover. And most bug hunters miss it.

Here is how it works.

Computers see strings as bytes. Humans see characters. Unicode has many characters that look the same but have different byte values.

For example:

- Latin small letter i (U+0069)
- Latin small letter dotless i (U+0131)
- Cyrillic small letter i (U+0456)

All three look almost identical. But in code, they are different.

When an application normalizes an email address (using lower() or database collation), it may treat these characters as the same. But when it sends an email, it uses the exact string the user typed.

This mismatch is the bug.

---

## Real Case 1: Logto (CVE-2026-15617)

Logto is an open-source authentication platform. It had a bug: when a user logs in with an email, the application looked up the email without normalizing it.

So if victim@example.com has an account, and an attacker registers victim@example.com (with a different Unicode character), the system treats them as two separate accounts.

Then when the attacker logs in with victim@example.com (Unicode variant), the system gives them the victim's account. Because after normalization, both are the same.

---

## Real Case 2: Weblate (CVE-2026-134838)

Weblate is a translation platform. The bug was in the password reset flow.

The vulnerable code was like this:

users = User.objects.filter(email=mail, is_active=True)
if not users:
    users = User.objects.filter(
        social_auth__verifiedemail__email__iexact=mail,
        is_active=True,
    )

Notice: email=mail is exact match. But the fallback is iexact, which is case-insensitive.

An attacker can use an email that matches the victim's email via iexact but not via exact match.

For example: victim@kelvin.example is the victim's email. The attacker uses victim@Kelvin.example (capital K) or victim@Kelvin.example (Kelvin sign Unicode).

The iexact matches. The reset link goes to the attacker. The attacker resets the password. Account takeover.

---

## Real Case 3: MySQL Collation (The Punycode Trick)

This is the most advanced one.

MySQL's utf8mb4_unicode_ci collation is accent-insensitive. It treats é and e as the same.

An attacker registers a domain: gmail.com (with accented characters). Its Punycode is xn--gml-fla9d.com.

When the application looks up victim@gmail.com (with accented characters), MySQL collation matches it to victim@gmail.com. Because á = a, î = i.

But when the application sends an OTP, it sends it to victim@gmail.com, which is the attacker's domain.

The attacker receives the OTP. Account takeover.

---

## How to Find It (Bug Bounty Methodology)

This bug is easy to find if you look in the right place.

Step 1: Registration Flow

Find any registration endpoint. Enter an email. See if the application normalizes it or rejects it.

Step 2: Try Unicode Variants

The victim's email is victim@gmail.com. Now try:

- victim@Gmail.com (capital G)
- victim@gmaıl.com (dotless i)
- victim@gmail.com (accented a)

If the registration is accepted, you have cleared the first step.

Step 3: Password Reset

Now request a password reset for victim@gmail.com (normal). See where the reset link goes.

If the link goes to your (Unicode variant) email, the bug is confirmed.

Step 4: Check the Lookup vs Delivery

This is the most important part.

The application uses normalization for lookup (so your variant matches the victim).

But for delivery, it uses the exact input (so the link goes to you).

This mismatch is the bug.

---

## Why This Is Dangerous

1. No password needed. The attacker does not need the victim's password. They just need the reset link.

2. No phishing. The attacker does not need to send a link to the victim. They make the reset request themselves.

3. Scanners miss it. Automated scanners do not try Unicode variants. This is a manual testing bug.

4. Real programs affected. Logto, Weblate, and MySQL-based applications are all vulnerable.

---

## The Fix

1. Normalize Before Lookup AND Delivery

If you normalize the email for lookup, use the same normalized email for delivery.

BAD:

user = User.objects.filter(email__iexact=submitted_email).first()
send_reset_link(to=submitted_email)  # Attacker's variant

GOOD:

user = User.objects.filter(email__iexact=submitted_email).first()
if user:
    send_reset_link(to=user.email)  # Canonical email from DB

2. Reject Unicode Variants on Registration

If the email contains non-ASCII characters (except allowed ones), reject it.

3. Use Exact Matching for Security-Critical Flows

Use exact match for password reset, email change, and invite flows. iexact or collation-based matching is dangerous for security flows.

---

## Takeaway

Unicode Normalization ATO is an underrated bug class. People look for XSS, SQLi, and IDOR. Unicode normalization is not on their radar.

Next time you test an authentication flow, try email variants. One dotless i could be your bug bounty.

---

## Related HackLogs Research

- [Password Reset Vulnerabilities: How Forgot Password Flows Fail](https://hacklogs.com/hack-forgot/) — Check how identity matching and reset delivery interact.
- [Account Merging Vulnerabilities: How They Can Break Security](https://hacklogs.com/account-merging/) — Explore another identity-verification boundary with account-level impact.

## Responsible Testing

Follow the program's scope and rules. Do not test systems without authorization. Remove sensitive information before publishing.
