---
title: "Android App Security Testing: Find Bugs Without a Decompiler"
description: "Learn practical Android app security testing without a decompiler. Explore APK inspection, hardcoded secrets, exported components and safe validation steps."
focus_keyword: "Android app security testing"
category: Mobile Security
difficulty: Easy
date: 2026-12-04T09:51:00.000+05:30
---
Most people avoid mobile bug bounty because they think it needs a rooted phone, a decompiler, and weeks of reverse engineering. That belief is exactly why this category is underfarmed. Here are two techniques that need nothing but a terminal, and they regularly show up in paid reports on real programs.

**The one fact that changes everything:** an `.apk` file is a ZIP archive. That's it. `unzip` works on it.

```bash
unzip app.apk -d extracted
```

Everything below starts from that one command.

## Research brief

- **Problem:** Android packages can expose sensitive strings or declare components that other apps can launch. Neither observation alone proves an exploitable vulnerability.
- **Hypothesis:** Reviewing an APK's readable strings and manifest may reveal embedded credentials or exported components whose access controls deserve validation.
- **Scope:** The sample output below is synthetic training data. It is not a scan of a real banking application and does not establish that any real app contains these issues.
- **Validation signal:** A candidate secret must be verified only through a minimal, authorized, non-destructive check. An exported component must be tested on an owned or explicitly in-scope app/device, then checked for an actual sensitive action or data exposure.
- **Expected security property:** Client packages should not contain server-side secrets, and exported components should enforce authorization independently of app navigation.

> **Evidence distinction:** The commands demonstrate how to identify leads. The sample values and package names are placeholders, not confirmed findings.

---

## Technique 1: Hardcoded secrets (the fastest bounty in mobile)

Inside `extracted/`, three places are gold:
- `classes.dex` (the app's compiled code, still full of readable text strings)
- `assets/` and `res/` (config files, sometimes literal `.env` or `.json` files left in by mistake)
- `resources.arsc` (compiled resources, also greppable)

The `strings` command pulls every human-readable piece of text out of a binary file, code included:

```bash
strings extracted/classes.dex > all_strings.txt
grep -E -i "api_key|secret|password|token" all_strings.txt
```

### See it on a sample

I can't hand you a real banking app's APK here, so this lab recreates exactly what `strings` output looks like on one, so you can run the identical command and see identical results:

```bash
cat > classes_dex_strings.txt << 'EOF'
Landroid/app/Activity;
Lcom/victimbank/app/LoginActivity;
Lcom/victimbank/app/AdminPanelActivity;
Lcom/victimbank/app/ChangePasswordActivity;
onCreate
checkPassword
isBackdoorUser
BACKDOOR_PASSWORD = "DEMO_PASSWORD_NOT_REAL"
FIREBASE_API_KEY=DEMO_FIREBASE_KEY_NOT_REAL
AWS_ACCESS_KEY_ID=DEMO_AWS_ACCESS_KEY_NOT_REAL
STRIPE_SECRET_KEY=DEMO_STRIPE_SECRET_NOT_REAL
https://api.victimbank.test/v1/
EOF

grep -E -i "api_key|secret|password|token" classes_dex_strings.txt
```

```text
Lcom/victimbank/app/ChangePasswordActivity;
checkPassword
BACKDOOR_PASSWORD = "DEMO_PASSWORD_NOT_REAL"
FIREBASE_API_KEY=DEMO_FIREBASE_KEY_NOT_REAL
AWS_ACCESS_KEY_ID=DEMO_AWS_ACCESS_KEY_NOT_REAL
STRIPE_SECRET_KEY=DEMO_STRIPE_SECRET_NOT_REAL
```

One command, zero decompiling, and you've found: a Firebase key, an AWS access key, a Stripe secret key, and a literal hardcoded backdoor password string sitting in plaintext. Developers put these there assuming nobody looks inside the app itself, only at its network traffic. That assumption is the whole bug.

**What each one is actually worth, realistically:**
- An exposed **Firebase key** is only a real bug if Firebase's security rules are misconfigured (test by trying to read/write data with it, never assume it's automatically exploitable).
- An **AWS key** found this way is almost always a critical, confirmed finding, try `aws sts get-caller-identity` with it (read-only, safe) to confirm it's live before reporting, never attempt to use it beyond identification.
- A `sk_live_` **Stripe secret key** should never exist client-side at all; this alone is report-worthy without further testing.
- A hardcoded password or backdoor string is a finding on its own, report it even if you can't immediately use it.

---

## Technique 2: Exported components (the one almost nobody checks)

Every Android app has a file called `AndroidManifest.xml`, which lists every screen (Activity), background task (Service), and broadcast listener in the app, and whether each one is `exported`.

**`exported="true"` means: any other app installed on the phone can directly launch that screen or service, skipping your app's normal navigation entirely.** That includes skipping login checks, skipping "are you sure?" screens, skipping anything that assumed a user would only ever reach that screen by tapping through the app normally.

The manifest inside an APK is compiled into a binary format, so `cat` won't show it readably. One small, free tool fixes that, `aapt`, which ships with the free Android SDK command-line tools (no IDE needed):

```bash
aapt dump xmltree app.apk AndroidManifest.xml > manifest.txt
grep -B2 'exported=true' manifest.txt
```

### See it on a sample

Again, here's a realistic stand-in for that exact output, representing a banking app with the bug:

```bash
cat > manifest.txt << 'EOF'
N: android=http://schemas.android.com/apk/res/android
  E: manifest
    A: package="com.victimbank.app"
    E: application
      E: activity
        A: android:name=".LoginActivity"
        A: android:exported=true
        E: intent-filter
          E: action android:name="android.intent.action.MAIN"
          E: category android:name="android.intent.category.LAUNCHER"
      E: activity
        A: android:name=".MainActivity"
        A: android:exported=false
      E: activity
        A: android:name=".ChangePasswordActivity"
        A: android:exported=true
        (no android:permission attribute present)
      E: activity
        A: android:name=".AdminPanelActivity"
        A: android:exported=true
        (no android:permission attribute present)
EOF

grep -B2 'exported=true' manifest.txt
```

```text
      E: activity
        A: android:name=".LoginActivity"
        A: android:exported=true
--
      E: activity
        A: android:name=".ChangePasswordActivity"
        A: android:exported=true
--
      E: activity
        A: android:name=".AdminPanelActivity"
        A: android:exported=true
```

`LoginActivity` being exported is normal, that's the screen that opens when you tap the app's icon, it's *supposed* to be reachable. But `ChangePasswordActivity` and `AdminPanelActivity` being exported, with no permission required, means any other app on the phone (including a malicious one installed separately) can jump straight to the admin panel or the change-password screen, bypassing whatever login check the app normally forces you through first.

### How this gets actually triggered on a real device

If you have the app installed on a real phone or emulator with `adb` (Android Debug Bridge, free, comes with the SDK), reaching an exported activity directly is one command:

```bash
adb shell am start -n com.victimbank.app/.AdminPanelActivity
```

No login. No password. The screen just opens, because Android itself will launch any exported component for whoever asks.

This exact bug class, **exported activity bypassing authentication**, is one of the most consistently reported, consistently paid findings in mobile bug bounty programs. It needs no decompiling of the app's logic at all, only reading one XML file.

---

## Why these two techniques are underused

Most beginners open a security course, see words like "Frida," "Jadx," "Ghidra," and "dynamic instrumentation," and decide mobile is too advanced to start with. Those tools matter for deeper bugs, but they are not the entry point. The entry point is a ZIP file, `strings`, `grep`, and one small Google-provided command-line tool. The bar to *start* finding real mobile bugs is lower than almost anyone tells beginners.

## How to actually do this, legally, today

1. Pick a bug bounty program whose scope explicitly includes their Android app (check the program page, this is usually listed by name or Play Store link).
2. Download the APK yourself, either by extracting it from your own installed copy using an APK-extractor app, or from a legitimate APK mirror if the program allows it, never from an unofficial cracked source.
3. Run both commands above against the real file.
4. For any secret you find, verify minimally and safely (`aws sts get-caller-identity`, a harmless authenticated read), never a destructive or data-modifying action.
5. For any exported component, if you have the app on a device/emulator, confirm with the `adb shell am start` command, and note exactly what screen or action it reaches without authentication.

## Reporting checklist

- [ ] Secret type and exactly where it was found (file, not full exploitation).
- [ ] Whether you verified it's live, and how, minimally and non-destructively.
- [ ] For exported components: component name, what it does, and what should have required login/permission that didn't.
- [ ] A redacted screenshot or terminal output, never a secret value shown in full in your report.
- [ ] Suggested fix: rotate any exposed server-side secrets immediately; move configuration to a backend the app calls at runtime instead of embedding keys client-side; set `android:exported="false"` (or add an explicit `android:permission`) on every component that doesn't need to be launched by other apps.

## Evidence to preserve

For an authorized app assessment, capture:

- The app version, package name and source of the APK, plus its SHA-256 hash.
- The relevant file path and a short, redacted excerpt showing the candidate string; never publish the full credential.
- The manifest component name, its exported state, required permission and intent filters.
- On an owned test device or emulator, the exact component launch result and whether a protected action or data was actually accessible.

Keep demo output clearly labelled as synthetic. A string match or exported flag by itself is not proof of impact.

## Remediation checklist

- Keep server-side credentials out of APKs. If a real secret is exposed, revoke or rotate it and review its use; moving a value into another client-side resource does not make it secret.
- Treat mobile API keys as public client configuration and enforce authorization through backend controls and correctly configured service rules.
- Set non-public Android components to `android:exported="false"` where possible.
- For components that must be exported, enforce permissions and authentication/authorization inside the component, not only through the app's navigation flow.
- Validate all incoming intents and treat their extras, URIs and caller-provided data as untrusted.
- Add automated manifest and secret-scanning checks to the release process, then review findings to reduce false positives.

## Takeaway

Mobile security has a reputation for needing heavy tools, and that reputation is doing beginners a disservice. Before reaching for a decompiler, reach for `unzip`, `strings`, `grep`, and one manifest dump. Most apps have never had anyone look that closely, and that's exactly where the bugs are still sitting.


## Limitations and safe interpretation

- `strings` output can contain harmless identifiers, public client configuration, test values, or false positives. A Firebase API key is not automatically a secret or a vulnerability; assess the associated rules and permissions within scope.
- `android:exported="true"` is not inherently a flaw. Launchability, required permissions, authentication, and the component's actual behaviour determine the risk.
- The examples use synthetic names and demo credentials. No live secret, real application, or real-world impact is demonstrated here.
- Never test credentials against third-party services or launch components on apps outside your authorization. Redact secrets and user data from evidence.

## Related HackLogs Research

- [Dirty Stream: The Android Bug That Lets Any App Overwrite Your File](https://hacklogs.com/dirty-stream/) — A concrete example of unsafe Android component and file-handling behaviour.
- [OWASP MASTG v2: The Mobile Bug Hunters Still Miss](https://hacklogs.com/owasp-mastg/) — A structured framework for validating mobile weaknesses.
- [Vaultbreak: Android Wallet Data at Risk](/writeups/vaultbreak-android-sdk-intent-redirection/) — A disclosed case study in SDK-added exported activities and intent redirection.
