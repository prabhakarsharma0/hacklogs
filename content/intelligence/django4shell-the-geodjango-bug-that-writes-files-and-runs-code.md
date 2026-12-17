---
report_type: CVE Report
cve_id: CVE-2026-124827
title: "Django4Shell: The GeoDjango Bug That Writes Files and Runs Code"
seo_title: "Django4Shell: GeoDjango RCE Explained"
description: A high-severity flaw in Django's GeoDjango RasterField lets an
  authenticated attacker write files anywhere on the server, leading to remote
  code execution.
severity: High
cvss: "8.8"
affected_versions: Django 5.2 before 5.2.20, Django 6.0 before 6.0.11, Django
  6.1 before 6.1.4. Applications using GeoDjango RasterField (PostGIS backend)
  with the field exposed in the admin, ModelForms, or writable serializers.
date: 2026-12-12T12:40:00.000+05:30
exploit_status: Public proof-of-concept available. No confirmed in-the-wild exploitation.
analysis_status: CVE Analysis
references:
  - "Django Security Releases:
    https://www.djangoproject.com/weblog/2026/dec/02/security-releases/"
  - "CERT UCC Advisory:
    https://ug-cert.ug/ucc-cert-ad-26-018-cve-2026-124827-high-severity-django-\
    arbitrary-file-write-and-potential-remote-code-execution-vulnerability-djan\
    go4shell/"
  - " GitHub PoC: https://github.com/Christbowel/CVE-2026-124827-POC"
---
## Introduction

If you run a Django application that uses GeoDjango and PostGIS, this is important.

On December 2, 2026, the Django team released security updates for a high-severity vulnerability. It is called **Django4Shell**, and it is tracked as **CVE-2026-124827** [citation:2][citation:5].

The bug lets an authenticated staff user write files to any location on the server. And if the attacker writes the right file, they can run code on your server.

This is not a theoretical bug. Public proof-of-concept exploits exist. And the fix changes how Django handles raster data.

Let me explain it in simple words.

---

## What Actually Happened? 

Django has a module called **GeoDjango** for handling geographic data. One of its fields is **RasterField**, which stores raster images like satellite photos or maps.

When a user submits raster data through a form, Django converts it into a format that the GDAL library can understand. GDAL is the engine that reads and writes raster files.

Here is the bug: Django did not check the **driver** or the **file name** that the user provided [citation:1][citation:11].

An attacker could submit a crafted JSON value. That JSON could include:
- A **non-default driver** (like `EHdr`)
- A **file name** of the attacker's choice

When Django processed the form, GDAL would write a file to that exact path. The attacker could write a Python file, a web shell, or anything else [citation:3][citation:7].

And because `RasterField` was editable by default in the admin and ModelForms, this flaw was reachable in common Django configurations [citation:2][citation:5].

---

## Why This Is Dangerous

This bug is dangerous for four reasons.

**1. Staff Access is Easy to Get**

The attacker needs a staff-level Django account. But in many organizations, staff accounts are shared, reused, or easy to phish. And once inside, the attacker can escalate to full server compromise [citation:1].

**2. File Write Leads to Code Execution**

Writing a file is bad. But writing a file in the right place is worse.

The public PoC shows how to write a `sitecustomize.py` file into the Python site-packages directory. When the Python process restarts, that file is imported automatically. The attacker's code runs [citation:3][citation:6].

Other methods include overwriting application source code or dropping a web shell into a static directory [citation:7].

**3. No Database Interaction Needed**

The file write happens during **form validation**. The attacker does not need to save anything to the database. One HTTP POST request is enough [citation:3][citation:6].

**4. The Fix Changes Behavior**

After patching, `RasterField` is no longer editable by default. This means admin pages and ModelForms that used to show the field will stop showing it. Developers need to review their forms after upgrading [citation:9].

---

## The Numbers (Real Facts)

| Fact | Detail |
|------|--------|
| CVE ID | CVE-2026-124827 |
| Name | Django4Shell |
| Severity | High |
| CVSS Score | 8.8 [citation:1][citation:9] |
| Attack Vector | Network |
| Privileges Required | Low (staff-level) |
| Affected Component | GeoDjango RasterField (PostGIS backend) |
| Patch Released | December 2, 2026 |
| Fixed Versions | Django 6.1.4, 6.0.11, 5.2.20 |
| Public PoC | Yes, multiple on GitHub [citation:3][citation:6] |
| Exploited in Wild? | Not confirmed [citation:11] |

---

## How to Stay Safe (The Fix)

### 1. Upgrade Django

Upgrade to **Django 6.1.4**, **6.0.11**, or **5.2.20** [citation:2][citation:5].

If you are running an unsupported version (5.1, 5.0, 4.2), you should upgrade to a supported version. Those versions were not evaluated, and they may also be affected [citation:1].

### 2. Check Your Forms After Upgrading

After patching, `RasterField` is no longer editable by default. This means:
- Admin pages will not show the field.
- ModelForms will not include it.
- Writable serializers will not accept it [citation:9].

If your application needs to accept raster data, you must explicitly add the field back. And you should wrap any trusted raster definition in `GDALRaster` to mark it as safe [citation:2][citation:5].

### 3. Validate Untrusted Input

Django's fix only blocks file writes. Server-side request forgery (SSRF) is still possible if untrusted input is assigned to `RasterField` [citation:2][citation:5].

If your application accepts raster data from untrusted users, implement your own validation. Do not rely solely on the Django patch.

### 4. Restrict Access

If you cannot patch immediately, restrict access to any form, admin page, or API endpoint that accepts `RasterField` data [citation:1].

### 5. Monitor for Suspicious Files

Look for unexpected files in:
- `site-packages` (especially `sitecustomize.py` or `.pth` files)
- Application source directories
- Static or media directories [citation:7]

---

## The Bigger Lesson

Django4Shell is a reminder that **file upload and processing features are dangerous**.

When an application accepts user input and passes it to a library like GDAL, the library may do things the developer did not expect. In this case, GDAL wrote a file to a path the attacker controlled.

The fix is not just a patch. It is a change in how the field behaves by default. Developers need to review their forms and their assumptions about what `RasterField` does.

**Patch. Review. Monitor.**

---

## Related HackLogs Research

- [CVE-2026-1357: Unauthenticated Arbitrary File Upload to Remote Code Execution](https://hacklogs.com/cve-2026-1357/) — Compare a separate file-upload flaw and its patching implications.
- [SSRF Attacks: How Cloud Metadata Can Expose Credentials](https://hacklogs.com/ssrf-attacks/) — Review another risk created when server-side features process attacker-controlled input.

## Responsible Testing

Follow the program's scope and rules. Do not test systems without authorization. Remove sensitive information before publishing.
