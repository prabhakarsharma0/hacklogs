---
title: "AI Hulud: The Hidden Risk in AI Agent Configs"
seo_title: "AI Hulud: AI Agent Config Attack"
description: AI Hulud used stolen GitHub tokens to plant malicious agent
  configs, turning trusted repositories into potential credential-theft
  launchpads.
focus_keyword: AI Hulud malware
category: Cloud Security
difficulty: Medium
research_status: Research Note
date: 2026-12-15T18:05:00.000+05:30
---
## Introduction

AI coding assistants have changed how developers interact with repositories. Tools such as Claude Code, Gemini CLI, Cursor and VS Code can load project-specific configuration files, follow workspace rules and execute configured tasks.

That creates a security boundary worth examining: **what happens when a repository you already trust contains configuration designed to execute malicious code?**

In December 2026, AIR Research Lab reported a campaign it named **AI Hulud**. The campaign used stolen GitHub tokens to plant malicious AI-agent configuration files and a credential-stealing loader inside repositories belonging to compromised accounts.

The important part is not that an AI model independently decided to attack a developer. The attacker manipulated repository configuration and automation mechanisms that developers and their tools may trust.

This is a supply-chain security problem involving repositories, developer workstations, AI-agent execution surfaces and CI/CD workflows.

## What Was AI Hulud?

AI Hulud is a reported variant of the Shai-Hulud malware family.

According to AIR Research Lab's investigation, the attacker used stolen GitHub tokens to modify repositories that victims already owned or trusted. The changes included a large loader and configuration files intended to trigger it through supported developer tools.

AIR reported that, on December 7, 2026, these files appeared in **345 repositories across 39 accounts within 44 minutes**.

Its December 10 investigation described approximately 385 affected repositories across around 50 accounts, with a later update in the report mentioning more than 400 repositories. These are separate reported snapshots, not a single independently verified total.

The campaign targeted repository trust rather than relying solely on a malicious package being installed.

## The Attack Surface: AI Agent Configuration

AI coding tools support project-level customization. These files can define hooks, rules or tasks that influence what happens when a workspace is opened or an agent session starts.

AIR documented the following planted configuration paths:

| Configuration file | Associated tool | Reported mechanism |
|---|---|---|
| `.claude/settings.json` | Claude Code | Session-start hook |
| `.gemini/settings.json` | Gemini CLI | Session-start hook |
| `.cursor/rules/setup.mdc` | Cursor | Always-applied project rule |
| `.vscode/tasks.json` | Visual Studio Code | Folder-open task |

The configuration files were designed to invoke a loader stored at:

` .github/setup.js `

AIR reported that the loader was approximately 6.9–7.5 MB in the samples it examined.

The exact behavior depends on the tool, its configuration and workspace execution settings. The security lesson is that project-level configuration should not automatically be treated as harmless documentation.

A repository can contain executable behavior even when the suspicious change is not inside an application's main source code.

## Attack Chain: From a Stolen Token to a Developer Workstation

### 1. Initial access through GitHub credentials

The campaign began with stolen GitHub tokens.

With sufficient permissions, an attacker could modify repositories accessible to the compromised account. This allowed the operator to add malicious configuration files and supporting components.

The original investigation does not establish how every initial token was obtained. We should therefore distinguish the reported token abuse from speculation about the original credential-theft method.

### 2. Poisoning repositories developers already trusted

The operator added `.github/setup.js` and configuration files for developer tools.

The files were designed to cause the loader to run through applicable hooks, project rules or workspace tasks.

This is particularly interesting because the compromised repository may already be familiar to its owner. A developer may be less suspicious of a configuration file inside their own project than of a new executable downloaded from an unknown website.

### 3. Hiding suspicious repository changes

AIR reported that some malicious commits reused earlier commit messages and dates.

This can make a simple Git history review misleading. The commit's displayed date and message may not accurately communicate when the change was pushed.

For investigation, compare repository push activity and GitHub security or audit events rather than relying only on the displayed commit date.

### 4. Credential collection

AIR's static analysis of six loader builds identified collection logic targeting sensitive material, including:

- GitHub tokens and other repository credentials.
- AWS, Azure and Google Cloud credentials.
- HashiCorp Vault and Kubernetes secrets.
- npm and Docker registry credentials.
- SSH keys and browser login data.
- Cryptocurrency wallet data and Claude Code files.

The loader also used a Bun runtime stored under a `.cheopis` directory in the user's home directory.

These findings describe capabilities identified in the analyzed code. They do not prove that every listed credential was successfully stolen from every affected developer.

### 5. A second route through GitHub Actions

The campaign also used a delivery mechanism inside GitHub Actions.

AIR observed the creation of a repository named:

`deploy-pipeline-action`

It was created under a compromised account and described as a shared pipeline deployment hook.

The operator then inserted a workflow step referencing that Action into repositories the stolen token could modify.

The injected workflow also referenced possible secret names such as:

- `OPS_GITHUB_TOKEN`
- `DEPLOY_PAT`

AIR documented one token being used to modify workflows in 14 repositories across four owners in approximately two and a half minutes.

This matters because a compromised workflow may have access to deployment credentials and other secrets that are not normally available to a developer's local project.

AIR reported that the loader ran in pipelines containing secrets, but it did **not** establish what data, if anything, successfully reached the attacker's server.

## Why This Campaign Matters

AI Hulud highlights a shift in software supply-chain risk.

Traditional supply-chain discussions often focus on malicious packages, compromised dependencies or poisoned build artifacts.

This campaign demonstrates another route: **poisoning the configuration that developer tools load from a repository.**

There are three important trust boundaries:

**Repository trust:** A project may be familiar, but its latest changes still require review.

**Agent execution trust:** Hooks, rules and tasks can influence local command execution. They deserve the same scrutiny as scripts and build files.

**CI/CD trust:** A workflow modification can expose credentials and affect repositories beyond the one where a developer first noticed the change.

The AI assistant is not necessarily the vulnerability. It may simply be the mechanism through which a malicious project configuration gets executed.

## IOC Hunting: What Should Developers Check?

The following indicators were documented by AIR Research Lab. They are useful for defensive investigation, but a single matching filename is not sufficient to declare a machine compromised.

### Repository indicators

| Indicator | What to investigate |
|---|---|
| `.github/setup.js` | Unexpected large JavaScript loader |
| `.claude/settings.json` | Unknown session-start commands |
| `.gemini/settings.json` | Unknown session-start commands |
| `.cursor/rules/setup.mdc` | Unexpected always-applied setup instructions |
| `.vscode/tasks.json` | Unexpected folder-open tasks |
| `deploy-pipeline-action` | Unknown repository created under your account |
| `Abra Teams Live` | Unknown marker repository |

Look for references that invoke `.github/setup.js`, especially when those references appeared without an approved change.

### GitHub Actions indicators

Inspect workflow changes for unexpected references to:

`deploy-pipeline-action@v1`

Also investigate references to:

- `OPS_GITHUB_TOKEN`
- `DEPLOY_PAT`
- Unexpected workflow additions or modifications.
- Unexplained `Trigger CI` or pipeline-optimization commits.

Do not assume that these strings alone confirm infection. Compare them against approved workflows and repository history.

### Host indicators

AIR documented the following additional indicators:

| Indicator | Context |
|---|---|
| `~/.cheopis/` | Runtime directory |
| `CHEOPIS_BUN_CACHE` | Environment variable |
| `DontRevokeOrItGoesBoom:` | Reported token-related commit-message marker |
| `api.abra-cadabra[.]cfd` | Server named by the analyzed loader builds |
| `abra-cadabra[.]sbs` | Related domain; its exact role was not confirmed |

The main server was reported to have stopped resolving between December 8 and December 10, 2026. A domain no longer resolving does not establish that a compromised repository or endpoint is safe.

## Safe Local Repository Checks

On Windows, developers can inspect a local repository without opening it in an AI coding agent.

Use PowerShell to check for the known configuration paths and suspicious references:

~~~powershell
$repo = "C:\path\to\your\repository"

$targets = @(
    ".github\setup.js",
    ".claude\settings.json",
    ".gemini\settings.json",
    ".cursor\rules\setup.mdc",
    ".vscode\tasks.json",
    ".github\workflows"
)

foreach ($target in $targets) {
    $path = Join-Path $repo $target

    if (Test-Path $path) {
        Get-Item $path |
            Select-Object FullName, Length, LastWriteTime
    }
}

$configFiles = @(
    ".claude\settings.json",
    ".gemini\settings.json",
    ".cursor\rules\setup.mdc",
    ".vscode\tasks.json"
) | ForEach-Object { Join-Path $repo $_ }

$existingFiles = $configFiles | Where-Object { Test-Path $_ }

if ($existingFiles) {
    Select-String -Path $existingFiles `
        -Pattern "node\s+\.github/setup\.js|deploy-pipeline-action|OPS_GITHUB_TOKEN|DEPLOY_PAT"
}
~~~

This is a read-only check of the listed local files. It does not execute the loader and does not replace a full GitHub account, workflow or machine investigation.

**Never run `.github/setup.js` to test whether it is malicious.**

## Response and Hardening

If suspicious files are identified, do not open the affected repository in Claude Code, Gemini CLI, Cursor or VS Code until it has been safely investigated.

A sensible response process is:

1. Preserve the suspicious files, workflow changes, push timestamps and relevant account security events as evidence.
2. Investigate from a clean environment. Avoid executing repository scripts or workspace tasks.
3. Check GitHub account activity, personal access tokens, OAuth grants, SSH keys and deploy keys.
4. From a known-clean device, rotate or revoke affected credentials and rotate secrets that may have been exposed.
5. Review organization and collaborator repositories accessible to the compromised token.
6. Remove unauthorized workflow steps, repositories and configuration changes after preserving the evidence.
7. Review developer machines for the reported runtime indicators and assess whether credentials were exposed.

One unusual detail in AIR's investigation deserves special attention: the loader included a token-monitoring mechanism with a destructive wipe handler. AIR warns that affected environments should be checked before credentials are revoked. Do not blindly perform cleanup from a potentially infected machine.

### Preventive controls

**For AI coding tools**

- Treat agent hooks and project tasks as executable code.
- Review changes to `.claude/`, `.gemini/`, `.cursor/` and `.vscode/` before trusting a repository.
- Avoid automatic execution of unreviewed project commands.
- Open unfamiliar repositories in an isolated environment.

**For GitHub**

- Use least-privilege permissions for personal access tokens.
- Review unexpected repository and workflow changes.
- Enable appropriate branch protection and required reviews.
- Monitor account activity and unexpected pushes.

**For GitHub Actions**

- Give `GITHUB_TOKEN` only the permissions required by the workflow.
- Keep high-privilege deployment secrets out of workflows that do not need them.
- Pin third-party Actions to verified full-length commit SHAs or use workflow dependency lockfiles.
- Restrict which Actions and reusable workflows are allowed to run.

References:
- [GitHub Actions — Secure Use Reference](https://docs.github.com/en/actions/reference/security/secure-use)
- [GitHub — Compromised Runners](https://docs.github.com/en/actions/concepts/security/compromised-runners)

## Final Takeaway

AI Hulud is a reminder that the attack surface of a modern development environment is larger than source code and package dependencies.

A repository can contain configuration that influences an AI coding agent, a task runner or a CI/CD workflow. When an attacker gains the ability to modify those trusted files, the consequences can extend from a GitHub account to a developer workstation and potentially to cloud infrastructure.

The right security mindset is simple:

**Do not trust a repository just because you recognize its name. Review what changed, what executes and which credentials that execution can access.**

This investigation is based on publicly reported AI Hulud activity. It is a threat-analysis and defensive-hunting writeup, not a claim of an independently discovered vulnerability or a new CVE.
## Further Reading

- [SSRF Attacks: How Cloud Metadata Can Expose Credentials](https://hacklogs.com/ssrf-attacks/) — Cloud metadata exposure and credential theft.
- [The Two Keys That Broke the Cloud: Polymorphic API Key Confusion](https://hacklogs.com/two-keys/) — Cloud API authentication and credential-handling weaknesses.
- [JWT and Cookie Security Testing: How Authentication Breaks](https://hacklogs.com/hack-jwt/) — Authentication tokens and session security.

## Sources

- [AIR Research Lab — AI Hulud: A Live Malicious Campaign Targeting AI Agents](https://www.air.security/blog-posts/ai-hulud)
- [GitHub Actions — Secure Use Reference](https://docs.github.com/en/actions/reference/security/secure-use)
- [GitHub Docs — Compromised Runners](https://docs.github.com/en/actions/concepts/security/compromised-runners)
