---
title: "MCP OAuth Token Theft: The Hidden Trust Gap"
seo_title: MCP OAuth Credential Theft
description: Learn how MCP OAuth issuer validation flaws can expose client
  credentials and tokens, with real CVEs, safe testing steps and practical
  fixes.
focus_keyword: MCP OAuth Security
category: Web Security
hub_section: Identity & Sessions
difficulty: Hard
research_status: Research Note
date: 2026-12-16T10:02:00.000+05:30
---


**RECON · VALIDATE · DISCLOSE**
## Introduction
AI agents are becoming connected to GitHub repositories, databases, cloud platforms and internal business tools. The Model Context Protocol (MCP) makes these integrations easier—but it also introduces a security boundary that deserves serious attention: **who does the MCP client trust when discovering an OAuth authorization server?**

A security issue in the official MCP SDKs demonstrated how that trust could go wrong. Under specific conditions, a malicious or compromised MCP server could influence where an OAuth client sent credentials that belonged to a legitimate authorization server.

For bug bounty hunters, this is an important lesson: an integration can be correctly authenticated at the user interface while still having a dangerous trust-validation flaw behind the scenes.

This research note examines the disclosed issue, the underlying OAuth trust boundary, safe testing approaches and defensive fixes.

> **Research scope:** This article analyses publicly disclosed MCP SDK vulnerabilities and official protocol guidance. It does not claim an independent discovery or a live exploit against a third-party service.

## 1. What is MCP?

The Model Context Protocol (MCP) is a protocol that allows AI applications to communicate with external tools and data sources through MCP servers.

For example, an AI client might connect to:

- A GitHub MCP server to access repository information.
- A database MCP server to query permitted records.
- A cloud MCP server to interact with infrastructure.
- An internal business MCP server to access company resources.

When an HTTP-based MCP server requires authorization, the client may use OAuth to obtain access tokens.

This creates several security-sensitive components:

- MCP client: initiates the connection.
- MCP server: exposes tools and resources.
- Authorization server: authenticates users and issues tokens.
- Protected Resource Metadata: helps the client discover authorization information.
- Token endpoint: exchanges authorization codes or refresh tokens for tokens.

The security of this flow depends on validating which authorization server is trusted.

## 2. The hidden trust problem

Consider a client that already stores OAuth credentials for a legitimate identity provider.

The client then connects to an MCP server. During authorization discovery, the MCP server provides metadata that influences which authorization server the client contacts.

If the client does not correctly validate the discovered issuer and bind stored credentials to their intended issuer, a malicious server may be able to influence the destination receiving those credentials.

The key issue is not simply that OAuth exists. It is that **credentials belonging to one authorization server must never be sent to another server just because an MCP connection suggests it.**

Depending on the affected implementation and discovery path, exposed material can include:

- OAuth client secrets.
- Previously stored refresh tokens.
- Authorization codes.
- PKCE code verifiers.
- Signed client assertions in certain configurations.

This can turn a seemingly ordinary tool integration into a credential-exposure risk.

## 3. Real-world disclosures

Two official GitHub security advisories document this class of issue.

### CVE-2026-115563 — MCP Python SDK

The Python SDK advisory describes an OAuth client that could send credentials to an authorization server chosen by the MCP server.

The advisory identifies two important weaknesses:

1. The authorization-server metadata issuer was not validated on every discovery path.
2. Stored or pre-provisioned client credentials were not properly bound to the authorization server they belonged to.

**Affected versions:**

- `mcp` 1.9.1 to versions before 1.30.0.
- `mcp` 2.0.0a1 to versions before 2.2.0.

**Patched versions:**

- 1.30.0
- 2.2.0

Source: https://github.com/advisories/GHSA-qx49-fqc8-xw99

### CVE-2026-104850 — MCP TypeScript SDK

The TypeScript SDK advisory describes a similar credential-routing issue.

Under the affected conditions, an MCP server could influence the authorization server receiving previously stored credentials.

**Affected versions:**

- `@modelcontextprotocol/sdk` 1.12.0 through versions before 1.31.0.
- `@modelcontextprotocol/client` 2.0.0 through versions before 2.2.0, subject to the advisory's specific conditions.

**Patched versions:**

- `@modelcontextprotocol/sdk`: 1.31.0
- `@modelcontextprotocol/client`: 2.2.0

Source: https://github.com/advisories/GHSA-6qxp-vccf-f47h

Always consult the advisories for the exact affected configurations and upgrade requirements.

## 4. Understanding the attack surface

The most important security boundary is the relationship between the discovered issuer and the credentials stored by the client.

A simplified flow:

1. The user connects an MCP client to an HTTP-based MCP server.
2. The server indicates that authorization is required.
3. The client retrieves Protected Resource Metadata.
4. The client discovers the associated authorization server.
5. The client retrieves authorization-server metadata.
6. The client performs OAuth authorization or token refresh.

The critical question:

**Does the client independently verify that the discovered issuer is the same issuer associated with the credentials it is about to use?**

If that binding is missing, credentials may be sent to an unintended destination.

### What bug hunters should understand

There are several separate checks worth examining:

| Security check | What to verify |
|---|---|
| Issuer validation | Is the discovered issuer validated? |
| Credential binding | Are stored credentials associated with their original issuer? |
| Token endpoint | Is the endpoint taken from validated metadata? |
| Authorization response | Is the response issuer checked where required? |
| PKCE | Is the verifier associated with the correct authorization request? |
| Token audience | Is the token intended for the receiving resource? |
| Redirect URI | Is the redirect URI strictly validated? |

These are related but distinct security controls. A failure in one does not automatically prove a failure in all the others.

## 5. Safe bug bounty testing methodology

Only test applications, MCP clients and environments that you own or are explicitly authorized to assess.

Do not use real user credentials, production refresh tokens or third-party identity-provider secrets in experiments.

### Step 1 — Identify the MCP implementation

Determine:

- Whether the application uses MCP over HTTP.
- Which MCP SDK and version are installed.
- Whether the OAuth client functionality is enabled.
- Whether the client stores credentials between sessions.
- Whether it connects to user-supplied or externally managed MCP servers.

Do not assume every MCP integration uses the affected SDK functionality.

### Step 2 — Review authorization discovery

Inspect the implementation's handling of:

- Protected Resource Metadata.
- Authorization Server Metadata.
- The `issuer` field.
- The authorization endpoint.
- The token endpoint.

Ask whether the discovered issuer is validated against an independently trusted value.

### Step 3 — Test credential-to-issuer binding in a local lab

Create two authorization-server instances that you control:

- A legitimate test issuer.
- A separate test issuer used to simulate an untrusted destination.

Use dummy credentials only.

Then verify whether the client refuses to use credentials associated with the first issuer when interacting with the second.

A secure implementation should reject the mismatch rather than silently forwarding credentials.

### Step 4 — Review stored credential handling

Inspect the application's credential storage and retrieval logic.

Check whether:

- The issuer is stored alongside the credentials.
- The issuer is checked before a refresh request.
- Credentials are rejected when issuer information is missing or inconsistent.
- A server-provided metadata document can override a previously trusted issuer.

Do not print real secrets into logs or screenshots.

### Step 5 — Verify token audience restrictions

Issuer validation and audience validation solve different problems.

Issuer validation establishes which authorization server issued the token.

Audience validation establishes which resource is allowed to accept it.

An MCP server must reject tokens that were issued for another resource. Token passthrough to upstream APIs is also unsafe.

### Step 6 — Capture evidence

A useful report should contain:

- Affected application and version.
- SDK and dependency versions.
- Relevant configuration.
- A sanitized authorization-discovery sequence.
- Expected versus observed issuer behavior.
- A demonstration using dummy credentials.
- Security impact.
- Recommended remediation.

Never include live secrets, customer data or credentials belonging to another person.

## 6. What would make this a valid bug bounty finding?

A suspicious metadata response by itself is not enough.

A strong report should demonstrate a security boundary failure with clear evidence.

For example:

- The client has credentials associated with a trusted issuer.
- A different issuer is introduced through an untrusted discovery path.
- The client fails to reject the mismatch.
- The controlled test environment confirms that credentials are sent to the unintended destination.

The impact depends on the credential type, application architecture and permissions involved.

A client-secret exposure, refresh-token exposure and authorization-code exposure are not automatically equivalent in severity. Demonstrate the actual impact without accessing anyone else's account.

Also check the program's scope and rules before testing. A public SDK advisory does not guarantee that a particular bounty program will accept a duplicate report.

## 7. How developers can prevent this

Developers implementing MCP OAuth clients should:

1. Validate authorization-server issuer metadata on every discovery path.
2. Bind stored credentials to the issuer for which they were issued.
3. Reject issuer mismatches instead of silently changing destinations.
4. Validate authorization responses against the issuer recorded for the original request.
5. Implement PKCE correctly.
6. Validate token audience and intended resource.
7. Avoid token passthrough to unrelated upstream APIs.
8. Upgrade affected SDK dependencies to patched versions.

For the disclosed SDK issues, use the patched versions specified in the official advisories.

The official MCP authorization specification also describes issuer validation, token audience binding, PKCE and redirect URI requirements.

## 8. Bug hunter takeaway

AI integrations are expanding the attack surface beyond traditional web application endpoints.

An MCP connection may expose a new combination of:

- OAuth authorization flows.
- Third-party metadata discovery.
- Stored credentials.
- External tool execution.
- Access to business data.

The interesting hunting opportunity is not simply finding an MCP server. It is understanding how trust moves between the client, server and identity provider.

A useful question to ask during an authorized assessment:

**Can an untrusted integration influence where an application sends credentials that belong to a trusted identity provider?**

That is the kind of trust-boundary question that can reveal meaningful security impact.

## Conclusion

MCP makes AI applications more capable, but every new integration creates another relationship that must be secured.

The disclosed Python and TypeScript SDK vulnerabilities demonstrate why issuer validation and credential binding matter. Bug bounty hunters can use these lessons to assess MCP integrations systematically, while developers can reduce risk through strict issuer validation, audience restrictions and secure credential storage.

The goal is not to label every MCP integration vulnerable. The goal is to verify whether its authorization trust boundaries are correctly enforced.

**RECON · VALIDATE · DISCLOSE.**

---

## Sources

1. [GitHub Advisory — CVE-2026-115563 (MCP Python SDK)](https://github.com/advisories/GHSA-qx49-fqc8-xw99)
2. [GitHub Advisory — CVE-2026-104850 (MCP TypeScript SDK)](https://github.com/advisories/GHSA-6qxp-vccf-f47h)
3. [MCP Authorization Specification](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization)
4. [MCP Authorization Security Considerations](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/docs/specification/2026-07-28/basic/authorization/security-considerations.mdx)
5. [Cloud Security Alliance — MCP Transport Trust Gap](https://labs.cloudsecurityalliance.org/research/csa-research-note-mcp-transport-trust-gap-20261109-csa-style/)

## Further Reading — HackLogs

- [AI Hulud: The Hidden Risk in AI Agent Configs](https://hacklogs.com/ai-hulud/)
- [Double-Take: OAuth Security](https://hacklogs.com/double-take/)
- [Hack JWT: JWT Security Research](https://hacklogs.com/hack-jwt/)
