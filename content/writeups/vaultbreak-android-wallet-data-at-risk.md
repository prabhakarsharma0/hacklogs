---
title: "Vaultbreak: Android Wallet Data at Risk"
url_slug: vaultbreak-android-sdk-intent-redirection
seo_title: Android SDK Intent Redirection
description: A deep dive into an Android SDK intent-redirection flaw, the
  exported activity behind it, wallet-data exposure risk, and practical APK
  checks.
focus_keyword: Android intent redirection vulnerability
category: Mobile Security
difficulty: Hard
research_status: Research Note
date: 2026-12-24T11:43:00.000+05:30
cover_image: /images/uploads/hacklogs-day-19.png
---


**HACKLOGS / MOBILE SECURITY**

**Vulnerability class:** Android Intent Redirection  
**Affected component:** `MTCommonActivity`  
**Affected product:** EngageLab Android SDK  
**Research attribution:** Microsoft Defender Security Research Team  
**Classification:** Third-party SDK vulnerability / Android platform interaction

---

## THE DISCOVERY

What if an Android application exposes an attack surface that its developers never intentionally created?

That is precisely the problem investigated in Microsoft's research into the EngageLab Android SDK.

A third-party push-notification SDK introduced an exported Android activity into applications using the vulnerable library. The activity processed incoming intent data and could redirect an intent using the application's own security context.

The result was a potential path across Android's application sandbox boundary, putting private application data at risk.

We call this case study **VAULTBREAK** — an editorial name used by HackLogs, not an official vulnerability identifier.

**Original research:** Microsoft Defender Security Research published its technical analysis on April 9, 2026.

## 01 / WHY THIS MATTERS

Android applications operate inside individual application sandboxes. An application should not automatically be able to read another application's private files.

However, applications also need to communicate with other applications and Android components. Android provides Intents for this purpose.

Intent redirection becomes dangerous when an application accepts untrusted intent information and uses it to construct and launch another intent under its own identity.

This can create an authorization boundary problem: the application becomes an unintended intermediary between an untrusted caller and protected resources.

## 02 / THE HIDDEN ENTRY POINT

Microsoft identified an exported activity named:

`com.engagelab.privates.common.component.MTCommonActivity`

The important detail was where this component appeared.

It was introduced through the third-party SDK and became visible in the final merged Android manifest after the build process.

This means inspecting only an application's original source manifest may not reveal the complete component attack surface.

An exported activity can be invoked by other applications on the same device, subject to Android's security protections and applicable permissions.

**Research lesson:** Always inspect the final APK and its merged manifest.

## 03 / THE VULNERABILITY CHAIN

Microsoft's analysis described the following technical flow:

1. The exported activity receives an incoming Intent.
2. Its `onCreate()` or `onNewIntent()` lifecycle callback invokes `processIntent()`.
3. The incoming URI is processed and can contain a JSON field named `n_intent_uri`.
4. The SDK constructs a new Intent from that supplied information.
5. The vulnerable implementation uses unsafe URI parsing and dispatches an explicitly targeted Intent.
6. URI permission flags can grant access to resources through the affected application's authority.

The significant issue was not simply that the activity was exported. It was how untrusted intent data was processed and subsequently dispatched.

The combination of an externally reachable entry point, unsafe intent handling and permission grants created the security boundary failure.

## 04 / WHAT COULD AN ATTACKER ACCESS?

Microsoft explained that the vulnerable flow could expose application-private data through accessible ContentProvider paths.

The relevant security impact included:

- Unauthorized access to protected application components.
- Read or write access through improperly granted content URI permissions.
- Exposure of sensitive application data.
- Potential access to information such as personal information, credentials and financial data.

The important distinction is that this was a potential exposure, not evidence that every affected installation had been compromised.

Microsoft reported that vulnerable SDK versions were present in crypto-wallet applications representing more than 30 million installations. The broader group of affected applications accounted for more than 50 million installations.

These are installation figures, not confirmed victim or compromise counts.

## 05 / CONDITIONS REQUIRED FOR EXPLOITABILITY

A researcher should not report every exported activity as a vulnerability.

For the disclosed EngageSDK issue, the target application must integrate an affected SDK release (v5.2.0 or earlier, according to EngageLab), and a potentially malicious application must already be installed on the same Android device. Microsoft first identified the flaw in SDK v4.5.4. Version 5.2.1 and later include the fix.

For a case resembling Vaultbreak, investigate these conditions:

| Condition | What to establish |
|---|---|
| SDK presence | Identify the integrated EngageLab SDK and its exact version |
| Local attacker prerequisite | Establish whether a separate, potentially malicious app can run on the same device |
| Exported component | Confirm `MTCommonActivity` in the final merged APK manifest |
| Untrusted input | Trace whether external intent data is accepted |
| Intent redirection | Establish whether that data controls a dispatched intent |
| Permission boundary | Verify whether the application grants unintended URI or component access |
| Security impact | Demonstrate access only to a controlled test resource |

The finding becomes meaningful when the complete chain and prerequisites are demonstrated, not merely because a manifest contains `android:exported="true"`.

## 06 / BUG BOUNTY HUNTING WORKFLOW

This is the practical workflow researchers can adapt for Android applications they own or are explicitly authorized to test.

### Step A — Identify third-party dependencies

Review dependency declarations, lockfiles, software bills of materials and available SDK metadata.

Look for libraries that introduce activities, services, receivers and content providers.

Do not assume that every third-party SDK component is vulnerable.

### Step B — Inspect the final APK manifest

Use Android analysis tools to inspect the built artifact rather than relying only on source files.

Example:

```bash
apkanalyzer manifest print app.apk
```

An alternative is:

```bash
apktool d app.apk -o decoded-app
```

Review the decoded manifest for:

- Exported activities.
- Exported services.
- Broadcast receivers.
- Content providers.
- Component permissions.
- Unexpected SDK-added declarations.

### Step C — Trace the component's behaviour

Use JADX or another suitable decompiler to inspect the implementation.

For a suspicious exported activity, follow:

- `onCreate()`
- `onNewIntent()`
- Intent parsing methods.
- Nested Intent handling.
- `startActivity()` and related dispatch methods.
- Content URI permission handling.

The objective is to determine whether external input crosses a trust boundary without sufficient validation.

### Step D — Validate the security impact safely

Use an isolated test application and synthetic data.

Establish whether an untrusted caller can cause the tested application to perform an operation that should not be available to that caller.

Use harmless marker files or test resources. Do not retrieve real user data, credentials, wallet information or private application content.

### Step E — Eliminate false positives

Before reporting, answer these questions:

- Is the suspicious component reachable?
- Is the input actually attacker-controlled?
- Does the input reach a sensitive operation?
- Does the application unintentionally provide authority?
- Can the security impact be reproduced?
- Does the behaviour persist in the exact tested SDK and application version?

An exported component by itself is not proof of exploitable intent redirection.

## 07 / WHAT A STRONG REPORT SHOULD CONTAIN

A well-supported Android report should contain:

**Environment**
- Application package and version.
- SDK name and exact version.
- Android OS version and device environment.

**Static evidence**
- Relevant final merged manifest declaration.
- Component visibility and permission configuration.
- Code path from incoming intent to sensitive operation.

**Dynamic evidence**
- Controlled test application.
- Minimal reproducible demonstration.
- Relevant logs and observed behaviour.
- Clear expected-versus-actual result.

**Impact**
- Which security boundary is crossed?
- What resource becomes accessible?
- What permissions are unintentionally granted?
- What conditions are required?

Never claim wallet compromise or credential theft merely because an SDK contains a suspicious component.

## 08 / ROOT CAUSE AND REMEDIATION

The vendor addressed the affected component by making it non-exported in EngageSDK version 5.2.1.

The relevant configuration changed from:

```xml
<activity
    android:name="com.engagelab.privates.common.component.MTCommonActivity"
    android:exported="true" />
```

To:

```xml
<activity
    android:name="com.engagelab.privates.common.component.MTCommonActivity"
    android:exported="false" />
```

This prevents other applications from invoking the activity directly.

Additional defensive measures include:

1. Avoid forwarding untrusted nested Intents.
2. Validate URI data and destination components.
3. Remove unnecessary URI read/write grant flags.
4. Use explicit allowlists for components that must be launched.
5. Apply appropriate permissions to externally accessible components.
6. Review the merged manifest after every significant dependency update.
7. Add security regression tests to the Android release pipeline.

An external entry point should exist only when the application genuinely needs it, and its input must be treated as untrusted.

## 09 / DISCLOSURE TIMELINE

| Date | Event |
|---|---|
| April 2025 | Microsoft identified and reported the issue |
| May 2025 | Android Security Team was notified |
| November 3, 2025 | EngageLab released SDK 5.2.1 with the fix |
| April 9, 2026 | Microsoft publicly published its technical research |
| April 15, 2026 | EngageLab published its security statement |

EngageLab's advisory identifies version 5.2.0 and earlier as affected and version 5.2.1 and later as fixed for this particular issue.

Microsoft reported no known evidence of exploitation in the wild at the time of its publication.

## 10 / THE TAKEAWAY

The biggest lesson from Vaultbreak is not that third-party SDKs are inherently unsafe.

It is that dependencies can introduce security-sensitive components into an application without those components being obvious in the developer's original manifest.

An application can have a carefully designed security boundary and still weaken it through an external library.

For bug bounty researchers, that creates an important investigation path:

**Inspect the final APK. Trace the intent. Verify the permission boundary. Prove the impact.**

Do not stop at `exported=true`. Find the complete trust-boundary failure.

---

## RELATED MOBILE SECURITY RESEARCH

Vaultbreak focuses on an SDK-added exported activity and unsafe intent handling. For a related Android trust-boundary case involving how an application handles files and content providers, continue with [Dirty Stream: The Android Bug That Lets Any App Overwrite Your File](/writeups/dirty-stream-android-bug-any-app-overwrite-file/).

For a broader, practical Android assessment workflow, see [Android App Security Testing: Find Bugs Without a Decompiler](/writeups/android-app-security-testing-find-bugs-decompiler/).

These are separate research articles; the links are further reading, not claims that the vulnerabilities share the same root cause.

---

## REFERENCES AND TECHNICAL RESOURCES

1. [Microsoft Defender Security Research — Intent Redirection Vulnerability in Third-Party SDK](https://www.microsoft.com/en-us/security/blog/2026/04/09/intent-redirection-vulnerability-third-party-sdk-android/)

2. [EngageLab — Official Android SDK Security Statement](https://www.engagelab.com/blog/android-sdk-intent-redirection)

3. [Android Developers — Intent Redirection Security Guidance](https://developer.android.com/privacy-and-security/risks/intent-redirection)

4. [Google Play — Remediation for Intent Redirection Vulnerability](https://support.google.com/faqs/answer/9267555)

---

**HACKLOGS / VAULTBREAK / MOBILE SECURITY CASE FILE 001**

RECON · VALIDATE · DISCLOSE

*Research attribution: Microsoft Defender Security Research Team.*

*HackLogs classification: Independent technical case study of a publicly disclosed vulnerability. This is not a claim of original discovery by HackLogs or a confirmed bug bounty award.*
