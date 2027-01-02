---
report_type: CVE Report
cve_id: CVE-2026-142748
title: "NemesIIS: The Three-Gadget Chain Behind the 9.8 IIS RCE"
seo_title: "NemesIIS RCE Chain: Three IIS Flaws Explained"
description: "CVE-2026-142748 (NemesIIS): a technical breakdown of the IIS RCE chain, legacy path handling, cookieless rewriting and ASP.NET compilation."
focus_keyword: "NemesIIS RCE chain"
severity: Critical
cvss: "9.8"
affected_versions: .NET Framework 3.5 and 4.6.2 to 4.8.1 on IIS servers running
  classic ASP.NET (targetFramework < 4.6.2). ASP.NET Core is not affected.
date: 2026-12-10T09:36:00.000+05:30
exploit_status: Actively exploited in the wild. Public PoC available. CISA KEV.
references:
  - "Microsoft Security Response Center (MSRC) — CVE-2026-142748: https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748"
---
## Introduction

If you run IIS servers, this is the most important thing you will read today.

On December 8, 2026, Microsoft patched a critical vulnerability called NemesIIS (CVE-2026-142748). It has a CVSS score of 9.8. An attacker can run code on your server with one HTTP request, no login needed.

But here is what most writeups miss: this is not one bug. It is a chain of three separate flaws. And each one is interesting on its own.

I spent the last two days reading the technical analysis from Searchlight Cyber, Sophos, and the public PoCs on GitHub. This writeup breaks down the exact mechanics: the Unicode characters, the path confusion, and the VB.NET injection point.

If you want to understand how a 9.8 RCE actually works, keep reading.

## The Three Gadgets (The Chain Nobody Explains)

Most articles say "NemesIIS is a path traversal that leads to RCE." That is true but useless. Here is the real chain.

### Gadget A: Legacy Path Handling

.NET Framework has a legacy path normalization mode. When an application targets a framework version **earlier than 4.6.2** (or sets no target framework), `Switch.System.IO.UseLegacyPathHandling` is enabled.

In this mode, three dots (`...`) are treated as two dots (`..`). This is not a bug; it is legacy behavior.

But ASP.NET has a check called `IsSuspiciousPhysicalPath` that is supposed to block traversal. The check uses `Path.GetFullPath` to compare paths. However, `GetFullPath` has a limit: it only works for paths under 259 characters. For longer paths, the check falls back to a hand-rolled detector that only looks for the literal string `\..\`. It does not catch `...` or `....`.

So: a path longer than 259 characters, containing `...` instead of `..`, bypasses the check entirely.

### Gadget B: Cookieless Session Path Confusion

**Attribution note:** Searchlight Cyber includes this stale-pointer behaviour in its published NemesIIS (CVE-2026-142748) chain. Microsoft’s later guidance also discusses CVE-2026-105519 as a separate IIS issue involving cookieless path/query handling. Keep the CVE identifiers distinct: a cookieless-path indicator by itself does not prove exploitation or attribute activity to either CVE. See [Microsoft’s IIS and ASP.NET guidance](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/).

ASP.NET supports cookieless sessions. The session token is embedded in the URL, like `/(X(A))/`. The `aspnet_filter.dll` component strips this token before the path is processed.

But there is a bug: when a `?` follows a traversal sequence, the `savedQuery` pointer is not rewound properly. The query string text becomes part of the path.

Result: the `Request.Path` normalizes to `/`, but the internal path used for compilation contains the traversal. This is the "path/query confusion" that makes the attack reachable.

### Gadget C: VB.NET Code Injection

This is the part that turns path traversal into RCE.

ASP.NET compiles `.aspx` pages on the fly. The VB.NET code generator writes the page's physical path into the generated source code as a comment directive: `#ExternalSource("...")`.

The code that does this does **not escape the filename**. The filename comes from the URL path.

Unicode has characters that are valid in filenames but can break out of a VB.NET string:

- **U+201D** (right double quotation mark): closes the string
- **U+2028** (line separator): terminates the line

By putting these characters in the URL, an attacker can close the `#ExternalSource` string and inject VB.NET code. The code runs in `Shared Sub New` (the static constructor), which executes before ASP.NET throws its normal error.

## The Exact Payload Structure (From Public PoCs)

Here is the URL structure used in the public exploit:

`/(X(A))/<INJECTED_VB>/.../.../.../.../.../.../.../.../Windows/WinSxS/<amd64_dir>/default.aspx/ssss.../..?\..\..\..?`

The `<INJECTED_VB>` part contains the Unicode characters and VB.NET code. The `...` sequences traverse to the WinSxS directory, which contains a native `default.aspx` file. Because this file does not declare a `Language`, it is compiled as VB.NET.

The injected code uses `HttpContext.Current.Response` to write command output. The command travels in a custom HTTP header (like `X-Cmd` or `X-C0`), because headers have no character restrictions.

## What Attackers Are Actually Doing (Real Telemetry)

Sophos and Huntress both published telemetry from the first 48 hours of exploitation.

**Commands executed:**

- `whoami`
- `hostname`
- `ipconfig`
- `systeminfo`
- `tasklist`
- `netstat -ano`
- `net user`
- `route print`

**Output files:** `C:\Windows\TEMP\o_[6 random chars].txt`

**Process behavior:** `w3wp.exe` spawns `vbc.exe` (VB compiler) twice per request, then spawns `cmd.exe`.

**Response codes:** Do not trust HTTP status. One IIS log showed 66 of 128 exploit requests returning `500`, while 47 returned `200`. The code runs before the expected error.

**Machine keys:** Some attackers went beyond reconnaissance. They searched for `machineKey` entries in .NET config directories and tried to extract ASP.NET machine keys, which would allow them to forge authentication tokens and persist after patching.

## Who Is Vulnerable (The Real Condition)

You are vulnerable if **all** of these are true:

1. Classic ASP.NET is enabled on IIS (the `Web-Asp-Net` feature)
2. .NET Framework version is 3.5, or 4.6.2 to 4.8.1 (unpatched)
3. The application targets a framework version **earlier than 4.6.2**, or sets no `targetFramework` (this enables legacy path handling)

**Important:** A stock IIS installation with ASP.NET enabled and no custom application code is vulnerable. The attack targets a native `default.aspx` file in WinSxS, not your application code.

**Not vulnerable:** ASP.NET Core. .NET 5+. Applications with `<httpRuntime targetFramework="4.6.2" />` or newer.

## The Fix (Do This Now)

**Step 1: Patch and Restart**

Install the December 2026 .NET Framework security update for your OS. The Canadian Cyber Centre published a version table. After installing, **restart the server**. A patch that reports "installed" but has not rebooted may still have the vulnerable DLL loaded in memory.

**Step 2: Check for Compromise**

If your server was exposed between December 8 and now, patching is not enough. Look for:

- `w3wp.exe` spawning `vbc.exe`
- `w3wp.exe` spawning `cmd.exe`
- Files in `C:\Windows\TEMP\` named `o_XXXXXX.txt`
- Unicode characters in IIS logs: `%E2%80%9D`, `%E2%80%A8`

**Step 3: Rotate Secrets**

If you find evidence of exploitation, rotate:

- ASP.NET machine keys
- Application pool credentials
- Any secrets stored on the server

**Step 4: Remove Unused ASP.NET**

If you do not need classic ASP.NET, remove it. Disable the `Web-Asp-Net` feature. The attack requires ASP.NET to be enabled.

## The Bigger Lesson

NemesIIS is not a memory corruption bug. It is a **logic chain**.

Each gadget is simple:

- Legacy path handling treats `...` as `..`
- Cookieless session parsing confuses path and query
- VB.NET code generator does not escape filenames

Separately, none of these is critical. Together, they give unauthenticated RCE.

The lesson: **modern vulnerabilities are chains, not single bugs**. Patch management is necessary, but understanding the chain is what helps you detect exploitation when it happens.

## Related HackLogs Research

- [CVE-2026-142748: NemesIIS — Critical Microsoft IIS Vulnerability Explained](https://hacklogs.com/cve-explained/cve-2026-142748-nemesiis-critical-microsoft-iis-vulnerability-explained/) — Read the companion vulnerability overview and remediation context.
- [Django4Shell: The GeoDjango Bug That Writes Files and Runs Code](https://hacklogs.com/cve-2026-124827/) — Compare a separate server-side file-processing issue.

## Responsible Testing

Follow the program's scope and rules. Do not test systems without authorization. Remove sensitive information before publishing.
