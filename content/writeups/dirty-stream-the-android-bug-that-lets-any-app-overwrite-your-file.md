---
title: "Dirty Stream: The Android Bug That Lets Any App Overwrite Your File"
seo_title: "Dirty Stream: Android File Overwrite"
description: ""
focus_keyword: Dirty Stream Android Path Traversal
category: Mobile Security
difficulty: Medium
research_status: Publicly Disclosed
date: 2026-12-11T09:07:00.000+05:30
---
## Introduction

Hello. If you test Android apps for bugs, this is for you.

There is a bug type that many people miss. It is called Dirty Stream. Microsoft found it in 2024. They said it affects apps with more than 4 billion installs.

The bug is simple. A bad app can write files into another app's private folder. And if the app runs that file, the bad app can run code on your phone.

Let me explain it in simple words.

---

## What Is Dirty Stream?

Android apps share files with each other. For example, when you send a photo to a friend on WhatsApp, WhatsApp asks the gallery app for the photo. The gallery app sends a file link. WhatsApp copies the file.

This file link is called a Content URI. It looks like this: `content://com.gallery.app/photos/1234.jpg`

When WhatsApp receives this link, it reads the file name. The file name is in a field called `_display_name`. It is usually something like `photo.jpg`.

Now here is the bug. Some apps trust the `_display_name` field. If a bad app sends a file name like `../../files/bad.js`, the victim app will save the file outside its own folder. It will save it in its private files folder.

That is path traversal. And if the victim app runs JavaScript files from that folder, the bad app's code will run.

That is Dirty Stream.

---

## Why Is It Dangerous?

There are four reasons.

1. **No user action needed.** The bad app just sends a link. The victim app opens it. No clicks needed.

2. **Private data access.** The bad app can overwrite files in the victim app's private folder. It can read private data.

3. **Code execution.** If the victim app runs the overwritten file, the bad app can run its own code on the phone.

4. **Many apps are affected.** Microsoft found this bug in many popular apps. These apps have more than 4 billion installs together.

---

## How to Test It (The Lab)

You can test this on your own Android phone. You need two apps.

1. **Victim app.** An app that receives files.
2. **Attacker app.** An app that you build to send a bad file.

### Step 1: Build the Attacker App

Create a simple Android app with a Content Provider. This provider must do two things:

- When asked for `_display_name`, it must return `../files/pwned.txt`.
- When asked for the file, it must return some data (like `console.log('pwned')`).

This is the malicious part. The file name has `../` to break out of the victim app's folder.

### Step 2: Send the Intent

From the attacker app, send an `ACTION_SEND` intent to the victim app. Put your Content URI in `EXTRA_STREAM`.

The victim app will receive the intent. It will ask for the file name. It will get `../files/pwned.txt`. It will save the file in its private folder, but the path will break out.

### Step 3: Check the Victim App

If your phone is rooted, or you use `adb`, you can check the victim app's private folder. If you see `pwned.txt` there, the bug is real.

That is the basic test. Real exploitation needs more work, but the idea is the same.

---

## How to Find It in Real Apps (Bug Bounty)

If you want to find this bug in real apps, here is how.

### Step 1: Download the APK

Download the target app's APK. You can use APKMirror or APKPure.

### Step 2: Decompile the APK

Use `apktool` or `jadx` to decompile the APK. This gives you the app's code.

### Step 3: Look for Content Providers

Open `AndroidManifest.xml`. Look for `ContentProvider` tags. Are they exported? Do they have intent filters?

Also look for `intent-filter` tags that handle `ACTION_SEND` or `ACTION_VIEW`.

### Step 4: Check File Name Handling

Search the code for `_display_name`. See how the app uses it. Does it check for `../`? If not, the app might be vulnerable.

### Step 5: Test It

Build your attacker app. Send the intent. Check the victim app's folder. If the file is written outside its folder, the bug is confirmed.

---

## How to Make Money (Bug Bounty Payouts)

Mobile bug bounty programs pay for this bug.

- **File write only:** $500 to $2,000.
- **Code execution:** $2,000 to $10,000 or more.

Google Play Security Reward Program pays up to $5,000 for this kind of bug.

---

## How to Fix It (For Developers)

If you are a developer, here is what to do.

1. **Sanitize the file name.** Remove `../` and `/` from the file name.
2. **Check the path.** Before saving the file, check that the path is inside your app's folder.
3. **Use random file names.** Do not trust the file name from the attacker. Generate your own.

---

## Takeaway

Dirty Stream is a simple bug, but it is powerful. Most testers look for SQL injection and XSS. They do not look at Content Providers.

Next time you test an Android app, decompile the APK. Look for Content Providers. Check how they handle file names. A single `../` could be your next bug bounty.

---

## Related HackLogs Research

- [Android App Security Testing: Find Bugs Without a Decompiler](https://hacklogs.com/find-real/) — Start with manifest review, exported components and untrusted intent data.
- [OWASP MASTG v2: The Mobile Bug Hunters Still Miss](https://hacklogs.com/owasp-mastg/) — Turn mobile attack-surface observations into repeatable security tests.
- [Vaultbreak: Android Wallet Data at Risk](/writeups/vaultbreak-android-sdk-intent-redirection/) — Examine a separate SDK-added exported activity and intent-redirection trust-boundary failure.

## Responsible Testing

Follow the program's scope and rules. Do not test systems without authorization. Remove sensitive information before publishing.
