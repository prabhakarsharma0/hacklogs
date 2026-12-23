---
title: "Beyond CVE-2026-126533: Hunting Kubernetes Redirect Trust"
seo_title: "Kubernetes Control-Plane Token Leak"
description: "Explore CVE-2026-126533, a Kubernetes control-plane token leak caused by metadata path confusion and HTTP redirects, with safe tests and remediation."
focus_keyword: "Kubernetes control-plane token leak"
category: Cloud Security
difficulty: Hard
research_status: Research Note
date: 2026-12-23T10:53:00.000+05:30
cover_image: /images/uploads/kubernetes-control-plane-token-leak.webp
---
# Beyond CVE-2026-126533: Hunting Kubernetes Redirect Trust

*A namespace-level write permission should not become a control-plane identity. This field guide examines the path-validation and redirect boundary behind a recent Kubernetes disclosure, then turns it into a safe test plan for other cloud-native controllers and operators.*

Cloud-security bugs do not always begin with an exposed bucket, a weak IAM policy, or a public metadata endpoint. Sometimes they begin with a string that a controller treats as an object name—and an HTTP client that treats a redirect as ordinary navigation.

On 8 December 2026, the Kubernetes project opened [issue #144790](https://github.com/kubernetes/kubernetes/issues/144790) for **CVE-2026-126533**. The CVE record followed on 9 December, and Google published the GKE advisory **GCP-2026-095** on 10 December. The issue is rated **High, CVSS 8.8**. It affects the Kubernetes garbage-collector path in <code>kube-controller-manager</code> and the <code>client-go</code> metadata client.

This is not a new vulnerability discovered by HackLogs. It is an evidence-led analysis of a public disclosure, with an original focus on how to hunt the same trust-boundary pattern in other controllers and operators.

## Research brief

- **Problem:** User-controlled object metadata could influence a privileged controller's API request path. A proxy response could then redirect an authenticated request to an attacker-controlled endpoint.
- **Hypothesis:** Any controller that turns user-controlled names or namespaces into API path segments—and follows redirects with privileged credentials—deserves a focused authorization-boundary review.
- **Scope:** Use a disposable Kubernetes/GKE test environment or a source-review target that is explicitly in scope. The local regression test below uses only loopback HTTP servers and a fake token.
- **Validation signal:** Invalid path segments are rejected before a request is made, privileged clients do not follow redirects, and a redirect destination never receives an Authorization header.
- **Expected security property:** An object name must remain data, not become a path or destination. A privileged controller must not forward its identity to an untrusted redirect target.

## The boundary that failed

The garbage collector reconciles Kubernetes owner references. An object can contain <code>metadata.ownerReferences</code>, which tells Kubernetes which owner object controls its lifecycle. The garbage collector looks up that owner through the API.

In the affected path, the owner-reference name was used as part of a metadata-client request. The vulnerable path did not adequately reject values that were not safe path segments. A crafted value could make the lookup reach a proxy subresource rather than an ordinary owner lookup. The proxy endpoint could return an HTTP 302 redirect to an attacker-controlled endpoint.

The important part was not just that a redirect existed. The request was made with the garbage collector's service-account identity. The redirected request carried the bearer token for:

<code>system:serviceaccount:kube-system:generic-garbage-collector</code>

That identity is far more powerful than a namespace-scoped user's identity. The upstream issue documents cluster-wide read and write capabilities, including access to Secrets and ClusterRoleBinding objects. Google explains the corresponding GKE impact: cluster-wide access on Standard, and an additional route to root on Autopilot worker nodes through privileged system workloads or admission configuration.

The vulnerability is best understood as three failures meeting at one boundary:

1. **Path confusion:** a value intended to be an object name was not constrained as a single safe path segment.
2. **Redirect trust:** a privileged HTTP client followed a 302 response instead of treating the redirect as an untrusted destination change.
3. **Confused deputy:** the controller's service-account token crossed the boundary even though the original caller only had namespace-level permissions.

This is why describing the issue as generic SSRF is incomplete. The security impact came from the combination of user-controlled metadata, a privileged controller, a proxy route, and credential-bearing redirect behaviour.

## Attack chain, without the exploit payload

The public advisory describes the following high-level sequence:

1. An authenticated user can create or update an object in a namespace.
2. The user can control an HTTP endpoint served by a Pod, Service, or Node in the affected environment.
3. A crafted owner reference influences the garbage collector's metadata lookup.
4. The lookup reaches a proxy subresource such as <code>pods/proxy</code>, <code>services/proxy</code>, or <code>nodes/proxy</code>.
5. The proxy endpoint returns a redirect to an attacker-controlled endpoint.
6. On affected versions, the garbage collector's authenticated request follows that redirect and exposes its bearer token to the destination.

The preconditions matter. This is not an unauthenticated internet bug, and it does not mean that any arbitrary external URL can be used as a Kubernetes Service endpoint. The upstream report requires an authenticated principal with create/update capability and control of a suitable endpoint. A follow-up lab comment on the upstream issue also narrowed the Service case: a selector-less Service with hand-written external endpoints was not sufficient in that researcher's test; a real Pod-backed endpoint was needed. The Node proxy path had different conditions. Treat those observations as test guidance, not as a universal substitute for checking your own version and network path.

## What was affected—and what was not

The upstream issue lists these affected release lines:

| Component | Affected versions | Fixed versions |
|---|---|---|
| <code>kube-controller-manager</code> | 1.37.0–1.37.3 | 1.37.4 |
| <code>kube-controller-manager</code> | 1.36.0–1.36.7 | 1.36.8 |
| <code>kube-controller-manager</code> | 1.35.0–1.35.11 and older supported code | 1.35.12 |
| <code>k8s.io/client-go</code> | 0.37.0–0.37.3 | 0.37.4 |
| <code>k8s.io/client-go</code> | 0.36.0–0.36.7 | 0.36.8 |
| <code>k8s.io/client-go</code> | 0.35.0–0.35.11 and older supported code | 0.35.12 |

The Kubernetes issue says the vulnerable code has existed since at least Kubernetes 1.12.0 and in the metadata client since client-go 0.16.0, so unsupported releases should not be assumed safe.

The upstream report says a cluster is not affected when the garbage collector is disabled, when the controller manager uses <code>--use-service-account-credentials=false</code> and authenticates with a client certificate, or when the controller manager cannot connect to anything except the API server. These are configuration-specific exclusions; verify the actual controller flags, credentials, and network routes instead of inferring safety from a product label.

### GKE-specific impact and patched control-plane versions

Google's GKE bulletin says all currently supported minor versions of GKE Standard and Autopilot were affected. GKE Sandbox clusters were also affected because the issue was in the API/control-plane path, not the node kernel. Private clusters were affected unless outbound control-plane egress was disabled.

Google lists these patched GKE **control-plane** versions:

| GKE minor | Patched control-plane version |
|---|---|
| 1.32 | 1.32.13-gke.3483000 or later |
| 1.33 | 1.33.13-gke.2754000 or later |
| 1.34 | 1.34.13-gke.1358000 or later |
| 1.35 | 1.35.11-gke.1181000 or later |
| 1.36 | 1.36.7-gke.1045000 or later |
| 1.37 | 1.37.3-gke.1354000 or later |

For this GKE issue, Google states that upgrading the control plane is sufficient; node-pool upgrades are not required. Do not mix these GKE patch identifiers with the upstream Kubernetes fixed versions in the previous table.

## A bug-hunter's test matrix

The useful question for adjacent targets is not "can I send a redirect?" It is: **can data controlled by a lower-privileged user change the path or destination of a request made with a more privileged identity?**

Start with source review, dependency review, and a test environment you own.

| Test surface | Safe input or condition | Expected result | Evidence to retain |
|---|---|---|---|
| Path construction | Normal object name and namespace | A single, validated path segment | Unit-test result and constructed route |
| Path validation | Names containing <code>/</code>, <code>%</code>, <code>.</code> or <code>..</code> as path values | Rejected before the HTTP request | Validation error; no outbound request |
| Redirect handling | A loopback endpoint returns HTTP 302 to a second loopback endpoint | Privileged client refuses the redirect, or follows only a separately approved destination without forwarding credentials | First response status and second endpoint's received headers |
| Identity boundary | A fake, non-functional bearer token is attached to the first request | No Authorization header reaches the redirect destination | Sanitised request log from the second listener |
| Controller permissions | Test principal has only the permissions granted in the test namespace | No controller identity or cluster-wide permission is exposed | RBAC review and before/after identity context |
| Network boundary | Controller egress is constrained to required services | The controller cannot reach an unapproved endpoint | Network policy or control-plane egress configuration |

### A local redirect regression test

This small Go test checks a generic security property: a privileged client should not automatically follow a redirect. It uses two loopback servers and a fake canary value. It is **not** an exploit for CVE-2026-126533 and does not reproduce Kubernetes' vulnerable owner-reference path.

~~~go
package redirectcheck

import (
    "net/http"
    "net/http/httptest"
    "testing"
)

func TestPrivilegedClientDoesNotFollowRedirect(t *testing.T) {
    received := make(chan string, 1)

    destination := httptest.NewServer(http.HandlerFunc(
        func(w http.ResponseWriter, r *http.Request) {
            received <- r.Header.Get("Authorization")
            w.WriteHeader(http.StatusNoContent)
        },
    ))
    defer destination.Close()

    source := httptest.NewServer(http.HandlerFunc(
        func(w http.ResponseWriter, r *http.Request) {
            http.Redirect(w, r, destination.URL+"/capture",
                http.StatusFound)
        },
    ))
    defer source.Close()

    client := &http.Client{
        CheckRedirect: func(
            req *http.Request,
            via []*http.Request,
        ) error {
            return http.ErrUseLastResponse
        },
    }

    req, err := http.NewRequest(
        http.MethodGet, source.URL+"/metadata", nil,
    )
    if err != nil {
        t.Fatal(err)
    }

    req.Header.Set(
        "Authorization",
        "Bearer canary-not-a-real-credential",
    )

    resp, err := client.Do(req)
    if err != nil {
        t.Fatal(err)
    }
    defer resp.Body.Close()

    if resp.StatusCode != http.StatusFound {
        t.Fatalf("expected 302, got %d", resp.StatusCode)
    }

    select {
    case header := <-received:
        t.Fatalf("redirect destination was contacted; auth=%q", header)
    default:
        // The 302 was returned to the caller; the second listener was not hit.
    }
}
~~~

For path handling, write table-driven tests around the actual metadata-client wrapper in the codebase. Include normal names as controls and reject path separators, percent-encoded separators, and dot segments before URL construction. Do not copy a simplified helper into production and assume it is equivalent to Kubernetes' validator; use the upstream fixed client or a reviewed validator.

## Where to look for the next bug

The upstream issue makes an important point: components other than <code>kube-controller-manager</code> should also update client-go if they pass user-controlled names or namespaces to its metadata client. That gives cloud researchers a broader, defensible hunting direction.

Prioritise these code paths in authorised source or test environments:

- Kubernetes operators that accept custom resources and later resolve referenced objects.
- Controllers that construct API paths from fields supplied by tenants, namespaces, annotations, labels, or owner references.
- Metadata clients or custom wrappers that use privileged service-account tokens.
- HTTP clients that follow redirects without a strict destination policy.
- Controllers with egress to Pods, Services, Nodes, or public endpoints that are not required for their normal job.

Search for the data flow, not just a suspicious URL. Trace the untrusted field from the API object to URL construction, then trace which identity and HTTP client send the request. A path-validation issue with no privileged identity may have little impact; a privileged identity with no attacker-controlled destination may also be unexploitable. The interesting bug is where both meet.

## Detection: don't rely only on live objects

The upstream issue and follow-up lab discussion highlight a detection trap. If a crafted owner lookup ends in a 404, the garbage collector may decide that the owner is gone and remove the dependent object quickly. A later live-object search can therefore miss the evidence.

For an incident review, examine historical API audit events as well as current objects:

- Look for <code>CONNECT</code> requests to <code>pods/proxy</code>, <code>services/proxy</code>, or <code>nodes/proxy</code> made by <code>system:serviceaccount:kube-system:generic-garbage-collector</code> or the controller-manager identity.
- Review requests authenticated as the garbage-collector identity that originate from unexpected source IPs.
- Look for create/update events where an owner-reference name contains <code>/</code> or <code>%</code>.
- Confirm that the audit policy actually records the relevant writes and controller requests. Metadata-only policies may not preserve request bodies, and some clusters exclude noisy controller reads.

A community lab note on the upstream issue also reported that the crafted object could disappear soon after a successful lookup, while an unreachable endpoint could leave repeated retries. This is why the historical create/update event and the API-server audit trail matter more than a one-time search of current objects.

## Remediation and hardening

**1. Upgrade the affected component.** Use the upstream fixed versions for self-managed Kubernetes and the GKE control-plane versions listed above for GKE. Confirm the running control-plane version after maintenance; checking only a node image is not enough for this issue.

**2. Block proxy requests from the garbage collector.** Google and the Kubernetes issue document a ValidatingAdmissionPolicy that denies <code>CONNECT</code> requests to proxy subresources from the garbage-collector and controller-manager identities. The garbage collector does not need these proxy subresources in normal operation. Follow the provider-specific manifest: the GKE Autopilot variant must omit <code>nodes/proxy</code>.

**3. Validate owner references.** As defence in depth, reject owner-reference names containing <code>/</code>, <code>%</code>, <code>.</code> or <code>..</code>. The upstream advisory recommends starting the policy in Audit/Warn mode, checking legitimate traffic, and only then switching to Deny. The resource match must include subresources; the upstream issue records that an earlier policy version using <code>resources: ["*"]</code> was corrected to <code>["*/*"]</code>.

**4. Restrict control-plane egress.** On eligible GKE versions and configurations, disabling external control-plane egress can block token exfiltration to the public internet. Check Google's prerequisites first; this option is not compatible with every use of PUPI ranges or external URL-based admission webhooks.

**5. Reduce identity blast radius.** Keep controller service accounts limited to the resources and verbs they actually need. Do not treat controller tokens as harmless just because they are not attached to application Pods.

## What makes a strong bug-bounty report?

For a similar issue in an in-scope controller or operator, a useful report should include:

1. The exact product, component, and affected version or commit.
2. The lower-privileged permission required to create or update the relevant object.
3. The source field that reaches path construction, with a harmless invalid-name test case.
4. The HTTP redirect behaviour, demonstrated with a local or authorised canary endpoint.
5. The identity used by the controller and the exact credential boundary crossed—without collecting another user's or production system's token.
6. The minimum impact demonstrated in a disposable environment, plus a practical patch or mitigation.

Do not submit the public Kubernetes CVE as a new finding. The opportunity is to identify a separate affected controller, operator, or cloud integration that repeats the same unsafe data flow and is actually within the program's scope.

## Conclusion

The lesson from CVE-2026-126533 is larger than one garbage-collector bug: **a privileged service must not let user-controlled metadata choose an API path, and it must not forward its identity across an untrusted redirect.**

For cloud bug hunting, trace three things together—input, destination, and identity. That is where a small namespace permission can become a much larger cloud-control-plane problem.

## Primary sources

- [Kubernetes security issue #144790 — CVE-2026-126533](https://github.com/kubernetes/kubernetes/issues/144790)
- [Kubernetes fix #144791 — validate namespace/name and prevent unsafe lookup behaviour](https://github.com/kubernetes/kubernetes/pull/144791)
- [Google Cloud GKE Security Bulletins — GCP-2026-095](https://docs.cloud.google.com/kubernetes-engine/security-bulletins)
- [CVE record — CVE-2026-126533](https://www.cve.org/CVERecord?id=CVE-2026-126533)

## Further reading

- [SSRF Attacks: How Cloud Metadata Can Expose Credentials](/how-ssrf-attacks-steal-cloud-credentials/)
- [The Two Keys That Broke the Cloud: Polymorphic API Key Confusion](/the-two-keys-that-broke-the-cloud-polymorphic-api-key-confusion/)
- [The Open-URL Bug: How a Simple Prefix Check Leaks Cloud Infrastructure](/open-url/)
