---
title: "The OIDC Claim Split: When a Safe Subject Still Grants Unsafe Cloud Access"
seo_title: GitHub OIDC Trust Policy Testing
description: Audit GitHub Actions OIDC and Google Cloud WIF for mutable
  repository-name trust, test numeric identity claims, and harden cloud
  deployment access.
focus_keyword: GitHub Actions OIDC security
category: Cloud Security
difficulty: Hard
research_status: Research Note
date: 2026-12-23T11:27:00.000+05:30
cover_image: /images/uploads/hacklogs-day-18.png
---


*A signed identity token can contain both immutable identifiers and mutable names. What happens when your cloud IAM policy trusts the wrong one? This investigation builds a repeatable way to test GitHub Actions OIDC trust against Google Cloud Workload Identity Federation.*

## The problem: Your OIDC token may be safer than your IAM policy

GitHub Actions can authenticate to cloud providers through OpenID Connect (OIDC), allowing a workflow to exchange a short-lived identity token for cloud credentials.

This is generally preferable to keeping long-lived cloud service-account keys inside repository secrets.

But removing static credentials does not automatically make the trust relationship secure.

A GitHub OIDC token contains several identity claims. Some identify a repository using its name. Others identify it using immutable numeric IDs.

The distinction becomes important when a cloud identity provider maps those claims into custom attributes and IAM policies use those attributes to grant access.

Here is the question this research investigates:

**Can a cloud workload identity policy continue trusting a recycled repository name even when the GitHub OIDC subject has an immutable repository ID?**

This is not a claim that GitHub or Google Cloud has a newly discovered vulnerability. It is a focused bug-hunting investigation into a documented cloud IAM misconfiguration pattern, with an original testing methodology and a reproducible local policy model.

## 1. Understand the identity chain

A typical GitHub Actions to Google Cloud authentication flow looks like this:

1. A GitHub Actions workflow requests an OIDC token.
2. GitHub issues a signed JWT containing workflow and repository identity claims.
3. Google Cloud Workload Identity Federation validates the token.
4. The provider maps token claims into Google attributes.
5. Provider attribute conditions decide whether the external identity is accepted.
6. An IAM binding determines whether that identity can impersonate a service account or access a resource.

The important observation is that these are separate authorization decisions.

Mapping `google.subject` to an immutable subject does not automatically mean every custom attribute or IAM binding uses that immutable identity.

A provider can also map:

- `assertion.repository` to `attribute.repository`
- `assertion.repository_owner` to `attribute.repository_owner`
- `assertion.repository_id` to `attribute.repository_id`
- `assertion.repository_owner_id` to `attribute.repository_owner_id`

Google Cloud supports these mappings. It also explicitly warns that repository and owner names can be reclaimed and recommends using their numeric IDs for security-sensitive trust decisions.

## 2. The immutable subject change does not replace every policy check

GitHub introduced immutable default OIDC subject claims for repositories created after 15 July 2026.

The newer format includes owner and repository IDs:

~~~text
repo:OWNER@OWNER-ID/REPO@REPO-ID:ref:refs/heads/BRANCH
~~~

For example, a fictional identity might look like:

~~~text
repo:acme@111111/deploy-prod@222222:ref:refs/heads/main
~~~

Repositories created before the rollout retain their previous subject format unless they opt in. Repository renames and transfers after the rollout also adopt the immutable format.

That improvement is useful, but a separate custom attribute can still contain a mutable repository name:

~~~text
attribute.repository = acme/deploy-prod
~~~

Imagine a provider with the following design:

- `google.subject` maps to `assertion.sub`.
- `attribute.repository` maps to `assertion.repository`.
- The provider condition checks only the repository name.
- A service-account IAM binding trusts `attribute.repository/acme/deploy-prod`.

The subject and the IAM binding are now relying on different identity properties.

The subject may contain an immutable numeric ID, while the custom attribute used by the IAM binding still contains a name.

**The security question is not whether the token has an immutable claim. It is whether every authorization decision actually enforces it.**

## 3. The repository-name recycling scenario

Consider a fictional repository:

~~~text
Owner: acme
Repository: deploy-prod
Repository ID: 222222
Owner ID: 111111
~~~

A cloud administrator configures a workload identity provider that maps the repository name into a custom attribute.

A service account is then granted access through a name-based principal set.

Now consider a controlled name-reuse scenario.

The original repository is deleted, and a different repository later obtains the same owner/repository name under the relevant namespace conditions.

Its claims could contain:

~~~json
{
  "repository": "acme/deploy-prod",
  "repository_owner": "acme",
  "repository_id": "999999",
  "repository_owner_id": "111111"
}
~~~

The new repository has a different numeric repository ID.

If the provider's attribute condition and the service-account IAM binding authorize only the mutable names, the policy may treat the new identity as equivalent to the original one.

This is the potential trust failure.

A name-based binding is not automatically exploitable. The exact result depends on the provider condition, mapped attributes, IAM principal selector, and whether the relevant namespace can actually be reused.

That is why the entire identity chain must be tested together.

## 4. The original bug-hunting hypothesis

**Hypothesis:** A Google Cloud workload identity provider may accept an identity based on mutable repository attributes even though the corresponding GitHub OIDC subject contains immutable repository identifiers.

The test has four parts:

1. Inspect the provider's attribute mappings.
2. Inspect its attribute condition.
3. Inspect service-account IAM bindings.
4. Compare authorization decisions for the expected repository identity and a synthetic same-name/different-ID identity.

The important thing is to test the configuration as a complete trust relationship—not simply decode a JWT and assume the subject tells the entire story.

## 5. Build a safe local claim-collision lab

The following Python test uses synthetic claims only.

It does not contact GitHub, Google Cloud, or any external service. It does not generate or verify real OIDC tokens. Its purpose is to compare two policy designs.

Create a file:

~~~text
oidc_claim_split.py
~~~

Paste:

~~~python
from dataclasses import dataclass


@dataclass
class Claims:
    repository: str
    repository_owner: str
    repository_id: str
    repository_owner_id: str
    ref: str
    sub: str


EXPECTED_REPO = "acme/deploy-prod"
EXPECTED_OWNER = "acme"

EXPECTED_REPO_ID = "222222"
EXPECTED_OWNER_ID = "111111"
EXPECTED_REF = "refs/heads/main"


def vulnerable_name_policy(claims: Claims) -> bool:
    """
    Demonstrates a policy relying on mutable names.
    This is a simplified local model, not Google's IAM engine.
    """
    return (
        claims.repository == EXPECTED_REPO
        and claims.repository_owner == EXPECTED_OWNER
        and claims.ref == EXPECTED_REF
    )


def hardened_identity_policy(claims: Claims) -> bool:
    """
    Demonstrates a policy requiring stable numeric identity.
    """
    return (
        claims.repository_id == EXPECTED_REPO_ID
        and claims.repository_owner_id == EXPECTED_OWNER_ID
        and claims.ref == EXPECTED_REF
    )


original = Claims(
    repository="acme/deploy-prod",
    repository_owner="acme",
    repository_id="222222",
    repository_owner_id="111111",
    ref="refs/heads/main",
    sub="repo:acme@111111/deploy-prod@222222:ref:refs/heads/main",
)

recycled_name = Claims(
    repository="acme/deploy-prod",
    repository_owner="acme",
    repository_id="999999",
    repository_owner_id="111111",
    ref="refs/heads/main",
    sub="repo:acme@111111/deploy-prod@999999:ref:refs/heads/main",
)

wrong_branch = Claims(
    repository="acme/deploy-prod",
    repository_owner="acme",
    repository_id="222222",
    repository_owner_id="111111",
    ref="refs/heads/feature",
    sub="repo:acme@111111/deploy-prod@222222:ref:refs/heads/feature",
)


cases = [
    ("Original repository", original),
    ("Same name, different repository ID", recycled_name),
    ("Correct identity, wrong branch", wrong_branch),
]

print("OIDC CLAIM SPLIT — SYNTHETIC POLICY TEST")
print("-" * 65)

for name, claims in cases:
    old_result = vulnerable_name_policy(claims)
    new_result = hardened_identity_policy(claims)

    print(f"\\n{name}")
    print(f"  Name-based policy: { 'ALLOW' if old_result else 'DENY' }")
    print(f"  ID-based policy:   { 'ALLOW' if new_result else 'DENY' }")
~~~

Run it:

~~~bash
python oidc_claim_split.py
~~~

Expected output:

~~~text
OIDC CLAIM SPLIT — SYNTHETIC POLICY TEST
-----------------------------------------------------------------

Original repository
  Name-based policy: ALLOW
  ID-based policy:   ALLOW

Same name, different repository ID
  Name-based policy: ALLOW
  ID-based policy:   DENY

Correct identity, wrong branch
  Name-based policy: DENY
  ID-based policy:   DENY
~~~

The second test case is the important one.

It demonstrates how two different identities can have the same repository-name attributes while having different immutable repository IDs.

It is a policy-logic demonstration, not proof that a particular live cloud provider configuration is vulnerable.

## 6. Inspect a real Google Cloud configuration

Only perform this part in a Google Cloud project and GitHub organization you own or are explicitly authorized to assess.

First, inspect the workload identity provider:

~~~bash
gcloud iam workload-identity-pools providers describe PROVIDER_ID \
  --location="global" \
  --workload-identity-pool="POOL_ID" \
  --format=json
~~~

Review:

- `attributeMapping`
- `attributeCondition`
- `google.subject`
- Any custom repository or owner attributes
- Whether the condition checks numeric IDs

Next, inspect the service-account IAM policy:

~~~bash
gcloud iam service-accounts get-iam-policy \
  SERVICE_ACCOUNT_EMAIL \
  --format=json
~~~

Look for members using selectors such as:

~~~text
principalSet://iam.googleapis.com/PROJECTS/.../attribute.repository/...
~~~

Also inspect selectors using:

~~~text
attribute.repository_owner
~~~

These are not inherently insecure in every context. They require closer review because the values represent mutable names.

A provider that maps numeric claims but grants access through a different name-based attribute can still have an inconsistent trust design.

## 7. Test the hardened identity mapping

For a dedicated test provider, a safer mapping is:

~~~text
google.subject=assertion.sub
attribute.repository_id=assertion.repository_id
attribute.repository_owner_id=assertion.repository_owner_id
attribute.ref=assertion.ref
~~~

An example provider condition:

~~~text
assertion.repository_owner_id == '111111' &&
assertion.repository_id == '222222' &&
assertion.ref == 'refs/heads/main'
~~~

These IDs are fictional placeholders. Replace them only with the IDs of your authorized test organization and repository.

For service-account impersonation, a repository-specific principal set can use the immutable repository ID:

~~~text
principalSet://iam.googleapis.com/projects/PROJECT_NUMBER/locations/global/workloadIdentityPools/POOL_ID/attribute.repository_id/REPOSITORY_ID
~~~

For example, using the Google Cloud CLI:

~~~bash
gcloud iam service-accounts add-iam-policy-binding \
  SERVICE_ACCOUNT_EMAIL \
  --role="roles/iam.workloadIdentityUser" \
  --member="principalSet://iam.googleapis.com/projects/PROJECT_NUMBER/locations/global/workloadIdentityPools/POOL_ID/attribute.repository_id/REPOSITORY_ID"
~~~

The provider condition should independently enforce the expected owner ID, repository ID, and permitted ref.

Do not rely on a repository-name check in one place while assuming the subject mapping automatically protects every other IAM binding.

Also review the workflow trigger and reusable-workflow conditions. Restricting a repository identity alone does not necessarily restrict which branches, events, environments, or reusable workflows can request the cloud identity.

## 8. The bug-hunter's test matrix

| Test case | Expected secure result | What it reveals |
|---|---|---|
| Correct owner ID and repository ID | Allow | Intended identity works |
| Same repository name, different repository ID | Deny | Name-reuse protection |
| Different owner ID, same visible owner name | Deny | Owner identity is pinned |
| Correct IDs, renamed repository | Allow if rename is permitted | Identity does not depend on display name |
| Correct repository, unauthorized branch | Deny | Ref restriction works |
| Legacy subject format | Explicitly reviewed | Old repositories have not been forgotten |
| Broad organization-wide principal set | Deny unless explicitly required | Excessive trust scope |

A strong test should record the provider mapping, attribute condition, service-account binding, test identity IDs, and the actual authorization result.

Never use another organization's identity or credentials to test a suspected name-recycling path.

## 9. What could the impact be?

The impact depends on the permissions granted to the federated identity.

A deployment service account might be allowed to:

- Publish container images.
- Upload build artifacts.
- Update a deployment pipeline.
- Read deployment configuration.
- Deploy a workload into a cloud environment.

If an unintended workflow can impersonate that service account, the impact can extend beyond the GitHub repository.

For example, an unexpected Artifact Registry write permission could affect the integrity of a deployment pipeline.

However, the mere presence of a name-based claim does not prove access to a cloud resource. The actual service-account permissions and resource-level IAM bindings determine the impact.

## 10. What makes this a valid bug-bounty finding?

Do not report Google's published recommendation as a new vulnerability.

For an independently assessed, in-scope environment, establish all of the following:

1. The target actually uses GitHub Actions OIDC with Google Cloud Workload Identity Federation.
2. The relevant provider maps mutable claims into authorization attributes.
3. The provider condition does not enforce the required immutable identity.
4. A service-account or resource IAM binding grants access based on the affected attribute.
5. A controlled test identity demonstrates an authorization decision that should have been denied.
6. The impact is established using only your own test resources and a minimum-permission canary service account.

Capture configuration evidence, test inputs, expected and observed results, and the remediation.

If the environment already uses numeric IDs and enforces them at the provider and IAM layers, there is no finding here. Record the control as correctly implemented and move on.

## Conclusion

The lesson is simple:

**A secure OIDC subject does not automatically make every cloud IAM decision secure.**

GitHub issues the identity. Google Cloud maps its claims. IAM decides which mapped identity receives access.

A bug hunter should inspect all three layers.

The next time you review a cloud deployment pipeline, do not stop at the question, "Does it use OIDC instead of a static secret?"

Ask a more useful question:

**Which exact claim does the cloud trust when it grants permission?**

That is where the real trust boundary lives.

## Primary references

1. [GitHub — OpenID Connect reference and immutable subject claims](https://docs.github.com/en/actions/reference/security/oidc)
2. [GitHub — Immutable subject claims changelog](https://github.blog/changelog/2026-04-23-immutable-subject-claims-for-github-actions-oidc-tokens/)
3. [Google Cloud — Workload Identity Federation with deployment pipelines](https://docs.cloud.google.com/iam/docs/workload-identity-federation-with-deployment-pipelines)
4. [Google — Security considerations for GitHub Actions OIDC authentication](https://github.com/google-github-actions/auth/blob/main/docs/SECURITY_CONSIDERATIONS.md)
5. [Google Cloud — Artifact Registry IAM access control](https://docs.cloud.google.com/artifact-registry/docs/access-control)

## Further reading

- [The Two Keys That Broke the Cloud: Polymorphic API Key Confusion](/two-keys/)
- [SSRF Attacks: How Cloud Metadata Can Expose Credentials](/ssrf-attacks/)
- [The Open-URL Bug: How a Simple Prefix Check Leaks Your Entire Cloud Infrastructure](/open-url/)
