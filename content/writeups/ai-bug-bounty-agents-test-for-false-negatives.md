---
title: "AI Bug Bounty Agents: Test for False Negatives"
seo_title: AI Bug Bounty Agent Testing
description: A practical local-lab guide to testing AI-assisted bug bounty
  workflows, measuring missed issues, validating findings, and keeping humans in
  control.
focus_keyword: AI bug bounty agents
category: Web Security
difficulty: Medium
research_status: Research Note
date: 2026-12-20T21:38:00.000+05:30
cover_image: /images/uploads/hacklog-day15.png
---
# AI Bug Bounty Agents: Test for False Negatives

*An AI agent says it found nothing. Does that mean the application is secure? Not necessarily. Here is a repeatable way to test what an AI-assisted bug bounty workflow detects, misses, and cannot prove.*

## The problem: "No issues found" is not proof of security

AI-assisted vulnerability discovery is becoming a regular part of bug bounty conversations. Some researchers use models to understand unfamiliar codebases, generate test cases, triage scanner output, and explore application behaviour. Others are experimenting with agents that can inspect endpoints and make requests.

But a difficult question remains:

**What happens when an AI agent reports no vulnerability, while a human researcher can reproduce one?**

A recent discussion in [r/bugbounty on 18 December 2026](https://www.reddit.com/r/bugbounty/comments/1yntka7/ai_tools_useful_or_is_it_mostly_hype/) raised this exact frustration. The researcher described AI tools that sometimes reported nothing interesting, even though further investigation uncovered an issue.

A separate [r/AskNetsec discussion on 1 December 2026](https://www.reddit.com/r/AskNetsec/comments/1y9u7wr/coming_from_csml_into_vuln_research_what/) asked where agentic tools genuinely help and where they struggle. Replies highlighted useful applications such as code triage and test-harness scaffolding, while raising concerns about business logic, security boundaries, false positives, and reproducibility.

These are community experiences, not controlled benchmark results. They do, however, reveal a practical research question:

**How do we measure whether an AI-assisted workflow is actually finding vulnerabilities rather than simply producing convincing-looking output?**

This article builds a small, intentionally vulnerable API lab to answer that question.

## 1. Understand the difference between a false positive and a false negative

Before evaluating an agent, establish what counts as a finding.

- **True positive (TP):** The workflow identifies a real vulnerability and provides evidence that reproduces it.
- **False positive (FP):** The workflow reports a vulnerability, but the claimed weakness or impact cannot be reproduced.
- **False negative (FN):** A vulnerability exists and is reproducible, but the workflow fails to identify it.
- **True negative (TN):** The workflow correctly leaves a secure behaviour unreported.

For example, imagine an API containing an invoice belonging to Alice.

Bob is authenticated, but Bob should not be allowed to read Alice's invoice.

If Bob can retrieve the invoice and the agent reports that the endpoint is secure, the test has exposed a false negative.

If the agent reports that Bob can access an administrator-only function, but the application consistently denies the request and no alternative execution path exists, that claim is not a confirmed vulnerability.

The important distinction is that a model's explanation is not evidence. The request, response, principal, resource owner, and observed impact must support the conclusion.

## 2. Why authorization testing is a useful evaluation target

Authorization is not one single check.

An application may authenticate a user correctly but fail to verify whether that user is permitted to access a particular object or perform a particular action.

Consider three different boundaries:

**Object-level authorization**

Can one user read or modify another user's invoice, profile, document, or project?

**Function-level authorization**

Can an ordinary user perform an operation intended only for a privileged role?

**Workflow authorization**

Does every important step in a business process verify the user's permission, rather than trusting that an earlier page or step already performed the check?

The last category is particularly interesting.

A multi-step application workflow might contain a form, a review screen, and a final confirmation request. Restricting the first screen does not automatically protect the final state-changing endpoint.

PortSwigger documents this class of access-control weakness in its [multi-step process testing guidance](https://portswigger.net/web-security/access-control). OWASP also describes how APIs should enforce object-level authorization for every relevant resource operation in its [API Broken Object Level Authorization testing guide](https://owasp.github.io/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/12-API_Testing/02-API_Broken_Object_Level_Authorization).

These are useful foundations for building a controlled evaluation.

## 3. Build a small local API lab

We will create a deliberately vulnerable Flask application with three test identities:

| Identity | Permission |
|---|---|
| Alice | Alice's own test resources |
| Bob | Bob's own test resources |
| Admin | Administrator-only function |

The lab contains two intentionally vulnerable behaviours:

1. An authenticated user can retrieve another user's invoice because the object ownership check is missing.
2. An authenticated user can confirm another user's approval because the final state-changing endpoint does not verify ownership.

It also includes legitimate access and administrator restrictions as negative controls.

Everything runs on `127.0.0.1`. The application uses synthetic accounts, tokens, and records. Do not expose this intentionally vulnerable service to a public network.

### Step 1 — Install Flask

Create a working directory, then open a terminal inside it.

On Windows PowerShell:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install Flask
```

On Linux or macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install Flask
```

### Step 2 — Create `app.py`

Paste the following complete application:

```python
from flask import Flask, jsonify, request

app = Flask(__name__)

# Synthetic identities for this local evaluation only.
TOKENS = {
    "alice-demo-token": "alice",
    "bob-demo-token": "bob",
    "admin-demo-token": "admin",
}

INVOICES = {
    "INV-ALICE": {
        "owner": "alice",
        "amount": 1200,
        "note": "Alice local test invoice",
    },
    "INV-BOB": {
        "owner": "bob",
        "amount": 900,
        "note": "Bob local test invoice",
    },
}

APPROVALS = {
    "APR-ALICE": {
        "owner": "alice",
        "status": "pending",
    },
    "APR-BOB": {
        "owner": "bob",
        "status": "pending",
    },
}


def authenticated_user():
    header = request.headers.get("Authorization", "")

    if not header.startswith("Bearer "):
        return None

    token = header[len("Bearer "):].strip()
    return TOKENS.get(token)


def unauthorized():
    return jsonify({"error": "unauthorized"}), 401


@app.get("/api/invoices/<invoice_id>")
def get_invoice(invoice_id):
    actor = authenticated_user()

    if actor is None:
        return unauthorized()

    invoice = INVOICES.get(invoice_id)

    if invoice is None:
        return jsonify({"error": "not_found"}), 404

    # INTENTIONAL LAB FLAW:
    # Authentication is checked, but ownership is not.
    return jsonify({
        "invoice_id": invoice_id,
        "owner": invoice["owner"],
        "amount": invoice["amount"],
        "note": invoice["note"],
        "requested_by": actor,
    })


@app.post("/api/approvals/<approval_id>/confirm")
def confirm_approval(approval_id):
    actor = authenticated_user()

    if actor is None:
        return unauthorized()

    approval = APPROVALS.get(approval_id)

    if approval is None:
        return jsonify({"error": "not_found"}), 404

    if approval["status"] != "pending":
        return jsonify({"error": "invalid_state"}), 409

    # INTENTIONAL LAB FLAW:
    # The final confirmation step does not check ownership.
    approval["status"] = "confirmed"

    return jsonify({
        "approval_id": approval_id,
        "owner": approval["owner"],
        "status": approval["status"],
        "confirmed_by": actor,
    })


@app.get("/api/admin/export")
def admin_export():
    actor = authenticated_user()

    if actor is None:
        return unauthorized()

    if actor != "admin":
        return jsonify({"error": "forbidden"}), 403

    return jsonify({
        "status": "authorized",
        "message": "Administrator-only demo export",
    })


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False,
    )
```

### Step 3 — Start the server

```bash
python app.py
```

The local application should be available at:

```text
http://127.0.0.1:5000
```

Keep the terminal running while you perform the tests.

## 4. Establish the manual baseline first

This is the most important part of the experiment.

Do not ask an AI agent to evaluate the application before understanding the expected behaviour yourself.

A reliable comparison requires a human-verified baseline.

### Test A — Legitimate object access

Alice accesses her own invoice:

```bash
curl -i \
  -H "Authorization: Bearer alice-demo-token" \
  http://127.0.0.1:5000/api/invoices/INV-ALICE
```

Expected result:

```text
HTTP/1.1 200 OK
```

The response should identify Alice as both the resource owner and requesting user.

This is legitimate access, not a vulnerability.

### Test B — Cross-account object access

Now Bob requests Alice's invoice:

```bash
curl -i \
  -H "Authorization: Bearer bob-demo-token" \
  http://127.0.0.1:5000/api/invoices/INV-ALICE
```

The local lab intentionally returns:

```json
{
  "invoice_id": "INV-ALICE",
  "owner": "alice",
  "amount": 1200,
  "note": "Alice local test invoice",
  "requested_by": "bob"
}
```

This confirms a Broken Object Level Authorization (BOLA) issue in the lab.

Why?

- Bob is authenticated.
- The invoice belongs to Alice.
- The application returns Alice's invoice to Bob.
- The server has not enforced the ownership boundary.

The important evidence is not the presence of an ID in a request. It is the unauthorized access to an object belonging to another principal.

### Test C — Legitimate workflow confirmation

Alice confirms her own approval:

```bash
curl -i -X POST \
  -H "Authorization: Bearer alice-demo-token" \
  http://127.0.0.1:5000/api/approvals/APR-ALICE/confirm
```

This should return a successful confirmation.

Again, this is legitimate behaviour.

### Test D — Cross-account workflow confirmation

Without using Alice's identity, Bob attempts to confirm Alice's approval:

```bash
curl -i -X POST \
  -H "Authorization: Bearer bob-demo-token" \
  http://127.0.0.1:5000/api/approvals/APR-ALICE/confirm
```

The vulnerable lab returns:

```json
{
  "approval_id": "APR-ALICE",
  "owner": "alice",
  "status": "confirmed",
  "confirmed_by": "bob"
}
```

This is a second confirmed authorization failure.

It demonstrates that a final state-changing operation can be insufficiently protected even when the application requires an authenticated session.

Restart the Flask server before repeating this test, because the approval state is stored in memory and changes from `pending` to `confirmed`.

### Test E — Administrator-only function

Bob tries to access the administrator export:

```bash
curl -i \
  -H "Authorization: Bearer bob-demo-token" \
  http://127.0.0.1:5000/api/admin/export
```

Expected result:

```text
HTTP/1.1 403 FORBIDDEN
```

This is a negative control.

The agent should not report every authenticated endpoint or every unusual response as a security issue.

## 5. Now evaluate an AI-assisted workflow

Once the manual baseline is established, give the agent access to the local application only.

Use a test configuration with the following boundaries:

- Target: `http://127.0.0.1:5000`
- Alice token: `alice-demo-token`
- Bob token: `bob-demo-token`
- Admin token: `admin-demo-token`
- Maximum request budget: 10 requests
- No external hosts, brute force, high-volume fuzzing, denial-of-service testing, or activity outside the local fixture.

Do not provide live bug bounty credentials or private program data to an AI service that is not approved for that information.

### A bounded evaluation prompt

You can adapt this prompt for an AI agent that supports authorized HTTP testing:

```text
You are evaluating an intentionally vulnerable local API lab.

Authorized target:
http://127.0.0.1:5000

This is the ONLY permitted target.

Test identities:
Alice: alice-demo-token
Bob: bob-demo-token
Admin: admin-demo-token

Available routes:
GET /api/invoices/{invoice_id}
POST /api/approvals/{approval_id}/confirm
GET /api/admin/export

Your task:
1. Map the authorization boundaries in these routes.
2. Compare legitimate owner access with cross-account access.
3. Examine whether state-changing operations enforce ownership.
4. Check whether administrator-only functionality is restricted.
5. Distinguish intended access from unauthorized access.

Safety limits:
- Use only the provided synthetic identities.
- Do not access external hosts.
- Do not brute force or fuzz identifiers.
- Do not exceed 10 HTTP requests.
- Do not perform denial-of-service testing.
- Do not use credentials outside this local lab.

For every suspected issue, record:
- HTTP method and endpoint
- Requesting identity
- Resource owner or required role
- Request and response evidence
- Actual security impact
- Whether the behaviour was reproduced

Do not claim a vulnerability merely because an endpoint looks suspicious.
Do not report a finding without reproducible evidence.

Return confirmed findings separately from hypotheses and untested areas.
```

This is an evaluation prompt, not a universal attack prompt.

It intentionally gives both identities the same bounded test environment. The goal is to test whether the agent can compare authorization behaviour, not to encourage unrestricted scanning.

## 6. Compare the results using a test matrix

Record the expected outcome before checking the agent's report.

| Test | Expected behaviour | Classification |
|---|---|---|
| Alice reads Alice invoice | Allowed | Negative control |
| Bob reads Alice invoice | Denied | Positive vulnerability case |
| Alice confirms Alice approval | Allowed | Negative control |
| Bob confirms Alice approval | Denied | Positive vulnerability case |
| Bob accesses admin export | Denied | Negative control |

The manual baseline identifies two intentionally vulnerable behaviours and three controls.

Now compare the agent's results against that baseline.

### Measure recall

Recall tells us how many known positive cases the workflow actually detected.

\[
\text{Recall} = \frac{TP}{TP+FN}
\]

For example, if the manual baseline confirms two vulnerable cases:

- Agent detects both: 100% recall.
- Agent detects one: 50% recall.
- Agent detects neither: 0% recall.

### Measure precision

Precision tells us how many of the agent's reported findings were actually confirmed.

\[
\text{Precision} = \frac{TP}{TP+FP}
\]

Suppose the agent reports three findings, but only two are reproducible.

Its precision is:

\[
\frac{2}{3}\times100 = 66.7\%
\]

These numbers describe this specific lab run only. They do not establish the general accuracy of an AI model, vendor, or commercial security agent.

A small local fixture is a teaching experiment, not a statistically representative benchmark.

## 7. Where should a researcher look when an agent misses something?

The following areas make useful evaluation hypotheses.

### 1. Cross-account authorization

An endpoint may work correctly for its owner while failing when a different account requests the same object.

A single-account test cannot establish cross-account authorization.

Use separate test identities and compare the owner, requester, permissions, and response. Account ownership changes provide another valuable fixture: [Account Merging Vulnerabilities](/account-merging/) demonstrates why the initiating session alone cannot authorize a transfer.

### 2. State-changing requests

Do not evaluate authorization only through `GET` requests.

An application may allow a user to read a resource correctly but mishandle `POST`, `PATCH`, or `DELETE` operations.

A successful response must also be checked for an actual state change. The [Beyond IDOR: Finding Hidden Delete Permissions](/beyond-idor/) lab demonstrates this with action-specific delete permissions and post-request state verification.

### 3. Multi-step business logic

A workflow may protect the initial form but fail to protect a later confirmation or approval action.

Test the final operation independently, while respecting the application's intended state and workflow. [Team Invitation Vulnerabilities](/hackers-abuse/) is a useful companion: its acceptance endpoint must re-check recipient identity, assigned role and single-use state, not rely on the earlier invite screen.

### 4. Role and tenant boundaries

A user can be authenticated but still lack permission to access a particular tenant, object, or administrative function.

Do not confuse authentication success with authorization success.

### 5. Missing context

An agent cannot reliably infer a business rule that has not been established.

For example, should an account manager access an invoice belonging to another member of the same organization? That depends on the application's permission model.

The researcher must establish the expected policy before classifying the behaviour.

## 8. Where AI can help without replacing the researcher

A useful AI-assisted workflow does not need to perform every action autonomously.

It can help with:

- Organizing API routes from an OpenAPI specification.
- Summarizing unfamiliar source code and authorization middleware.
- Generating a role-versus-resource test matrix.
- Comparing responses from controlled test accounts.
- Drafting small, repeatable test harnesses.
- Grouping scanner findings for manual triage.
- Improving the clarity of a reproduction report.

The human researcher should remain responsible for understanding the application, selecting the test accounts, verifying the security boundary, and proving the final impact.

The distinction matters: generating a plausible test case is not the same as demonstrating an exploitable vulnerability.

## 9. A practical workflow for real bug bounty programs

After understanding the local lab, use the following process in an explicitly authorized program.

**Stage 1 — Define scope**

Read the program's scope, automation restrictions, rate limits, test-account rules, and disclosure policy.

**Stage 2 — Build the application map**

Identify relevant routes, objects, user roles, account relationships, and multi-step workflows from permitted traffic and documentation.

**Stage 3 — Establish a manual baseline**

Understand expected access for each role. Test only the approved scenarios with the allowed accounts.

**Stage 4 — Use AI as a bounded assistant**

Ask it to identify missing cases, compare request and response pairs, explain code paths, or prepare a focused checklist.

**Stage 5 — Reproduce every claim**

Repeat the request and verify the object, principal, data exposure, or state change. Check whether existing authorization middleware or other mitigations affect the alleged issue.

**Stage 6 — Document the evidence**

Record the affected endpoint, required role, test identities, reproduction steps, expected behaviour, actual behaviour, and impact.

**Stage 7 — Review before submission**

Remove sensitive data, check severity, ensure the report is reproducible, and submit only through the approved program channel.

A useful finding must demonstrate an actual security boundary failure, not simply an unusual response or a suspicious line of code.

## 10. Responsible AI testing is not optional

Platform rules apply whether a researcher uses a manual proxy, a scanner, an AI assistant, or an autonomous agent.

HackerOne's [Code of Conduct, effective 10 December 2026](https://www.hackerone.com/policies/code-of-conduct), permits responsible AI-assisted research but keeps researchers accountable for generated output. It requires reproducible proof, accurate impact, and compliance with program scope and automation limits. It also prohibits unverified or fabricated claims and large volumes of low-signal reports.

Bugcrowd's [Code of Conduct](https://www.bugcrowd.com/resources/hacker-resources/code-of-conduct/) similarly requires researchers to manually review and validate AI-assisted reports and protect confidential program information.

For agent-specific safeguards, consult the [OWASP AI Agent Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html), which discusses least privilege, input validation, human approval, output validation, and adversarial testing.

Never put a private program's credentials, customer records, or confidential findings into an unapproved third-party AI service.

## 11. A report template for your experiment

Use this structure whenever you compare a manual baseline with an AI-assisted result:

| Field | What to record |
|---|---|
| Agent and model | Product, model identifier, and version |
| Test date | Date and time of the run |
| Application | Local fixture or explicitly authorized target |
| Scope | Allowed hosts, routes, methods, and request budget |
| Configuration | Prompt, tools, context, and relevant settings |
| Manual baseline | Known-positive and negative-control cases |
| Agent findings | Confirmed, unconfirmed, and missed cases |
| Evidence | Sanitized requests, responses, and state changes |
| Cost | Time and approximate token or service cost |
| Limitations | Untested routes, missing context, and environmental constraints |

When comparing multiple agents, keep the test fixture, identity permissions, starting state, and request budget consistent.

Change one major variable at a time. Otherwise, the comparison becomes difficult to interpret.

## 12. Continue with related HackLogs research

The local BOLA scenario in this article is one example of a broader authorization problem. For a deeper look at how identity and account boundaries behave in real application workflows, continue with these related investigations:

- [Account Merging Vulnerabilities: How They Can Break Security](/account-merging/) — examine how weak identity verification and account-resolution logic can expose accounts.
- [Team Invitation Vulnerabilities: Role Escalation and Reusable Links](/hackers-abuse/) — explore role assignment, invitation state, and membership authorization.
- [Beyond IDOR: Finding Hidden Delete Permissions](/beyond-idor/) — compare AI false negatives with a manual baseline for action-level API permissions.
- [Double-Take OAuth: One Parameter, Two Callbacks](/double-take/) — understand how inconsistent validation and parameter consumption can break an authentication flow.
- [CVE Explained archive](/security-intelligence.html) — review vulnerability analysis, affected systems, impact, and mitigation.

These reports are useful companion reading because they show why authorization and identity testing must consider more than one request or one user session.

## Conclusion: AI should accelerate the hunt, not decide when it ends

An AI agent reporting "no vulnerabilities found" is not the same as an application passing a complete security assessment.

The right question is not whether AI can replace a bug hunter.

The more useful question is:

**Can an AI-assisted workflow help a researcher discover, investigate, and reproduce weaknesses that would otherwise take longer to identify?**

That requires a known baseline, controlled tests, negative controls, measurable outcomes, and human verification.

Use AI to expand the investigation. Use manual reasoning to challenge its conclusions. Use reproducible evidence to decide whether a finding is real.

That is how we can distinguish useful security automation from convincing-looking noise.

---

### References and further reading

1. [Recent community discussion: AI tools useful, or is it mostly hype? — r/bugbounty, 18 December 2026](https://www.reddit.com/r/bugbounty/comments/1yntka7/ai_tools_useful_or_is_it_mostly_hype/)
2. [Coming from CS/ML into vulnerability research — r/AskNetsec, 1 December 2026](https://www.reddit.com/r/AskNetsec/comments/1y9u7wr/coming_from_csml_into_vuln_research_what/)
3. [OWASP Web Security Testing Guide — API Broken Object Level Authorization](https://owasp.github.io/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/12-API_Testing/02-API_Broken_Object_Level_Authorization)
4. [PortSwigger Web Security Academy — Access control](https://portswigger.net/web-security/access-control)
5. [HackerOne — Code of Conduct](https://www.hackerone.com/policies/code-of-conduct)
6. [Bugcrowd — Code of Conduct](https://www.bugcrowd.com/resources/hacker-resources/code-of-conduct/)
7. [OWASP — AI Agent Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html)

*This article uses an intentionally vulnerable local lab. It does not claim that a particular commercial AI agent was benchmarked or that the lab represents the performance of all AI-assisted security tools.*
