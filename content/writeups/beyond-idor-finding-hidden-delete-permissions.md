---
title: "Beyond IDOR: Finding Hidden Delete Permissions"
seo_title: Hidden API Delete Permission Flaws
description: Find broken API action permissions with a role-based Flask lab,
  Burp testing workflow, evidence checks and server-side fixes for hidden delete
  operations.
focus_keyword: Broken Function Level Authorization
category: Web Security
difficulty: Medium
research_status: Research Note
date: 2026-12-21T11:54:00.000+05:30
cover_image: /images/uploads/hacklogs-day-16.png
---
# Beyond IDOR: Finding Hidden Delete Permissions

*The interface says you cannot delete it. The API says otherwise. Learn how broken function-level authorization can let restricted users perform actions they were never granted, using a controlled Flask lab and a practical Burp Suite workflow.*

## The permission that existed in the UI—but not in the API

A user can be allowed to view a resource without being allowed to delete it.

A manager might be able to view trackers, create campaigns, and update settings, but an administrator has explicitly denied that manager permission to delete trackers.

The application interface may enforce that decision correctly:

- The Delete button is hidden.
- The menu does not show a destructive action.
- The user cannot access the delete screen.

But what happens when the browser sends a request directly to the API?

If the backend checks only whether the user belongs to the account, instead of checking whether that user has the specific permission to delete the resource, the operation may still succeed.

That is the security boundary we are investigating.

**A hidden button is a user-interface decision. A denied API action must be a server-side authorization decision.**

This is closely related to Broken Function Level Authorization (BFLA), where a user can invoke a function or operation that their effective permissions should prohibit.

## 1. Why this deserves attention now

Two recent signals make this a useful bug bounty research topic.

### Signal A — Recent HackerOne disclosures

The public [HackerOne Hacktivity feed](https://hackerone.com/hacktivity/overview) lists two relevant Revive Adserver reports:

**Managers without the delete items permission can delete trackers**

The report describes a manager who could delete trackers despite not having the corresponding delete permission.

**Zone deletion and banner activation permissions not enforced in the API**

This separate report describes website and advertiser users performing zone deletion and banner activation/deactivation actions despite having those permissions denied. The reported behaviour was limited to the users' own account resources, and the API enforcement was subsequently corrected.

These disclosures show why checking only resource ownership is insufficient. A user may legitimately belong to an account and still lack permission to perform a particular action.

They are research references, not findings reproduced by this article's lab. We are not claiming to have independently tested Revive Adserver.

### Signal B — A question from the bug hunting community

In a [3 December 2026 r/Pentesting discussion](https://www.reddit.com/r/Pentesting/comments/1yc5kuq/how_are_you_testing_for_broken_access_control/), researchers asked how to test broken access control beyond simply changing object IDs.

The discussion covered:

- Replaying privileged requests with a lower-privilege account.
- Testing workflow actions in the wrong order.
- Comparing access across tenants.
- Checking web and mobile API differences.
- Using Autorize while still manually validating the response and its actual effect.

One important observation in the replies was that response status codes and lengths alone can be misleading. An application may return HTTP 200 while its response body says access was denied, or a request may trigger an unexpected state change.

That leads to our central question:

**Are we testing whether a user can access an object, or whether that user is allowed to perform the requested action on it?**

## 2. BOLA and BFLA are not the same thing

These two weaknesses can appear together, but they answer different questions.

### Broken Object Level Authorization (BOLA)

The user is permitted to perform an operation, but the application fails to verify whether the user is authorized to perform it on the particular object.

Example:

- Alice owns tracker A.
- Bob has permission to delete his own trackers.
- Bob submits a delete request for Alice's tracker.
- The API deletes Alice's tracker.

The problem is the missing object-level authorization boundary.

### Broken Function Level Authorization (BFLA)

The user can access the resource but should not be permitted to invoke the requested function.

Example:

- A manager can view a tracker belonging to their account.
- The account administrator has denied the manager the `tracker:delete` permission.
- The manager sends a delete request.
- The API checks account membership but does not check the delete permission.
- The tracker is deleted.

The problem is the missing function-level authorization check.

### The two dimensions together

| Question | Authorization boundary |
|---|---|
| Does the user belong to the resource's account? | Tenant / object boundary |
| Can the user view this resource? | Read permission |
| Can the user modify this resource? | Update permission |
| Can the user delete this resource? | Delete permission |
| Can the user activate or deactivate it? | Action-specific permission |
| Can the user access an administrative function? | Function / role boundary |

A successful ID swap test does not prove that every action is protected.

This is also where AI-assisted testing can produce false confidence: an agent may check a resource read but miss the action or workflow boundary. The [AI Bug Bounty Agents: Test for False Negatives](/ai-bounty/) investigation shows how to establish a manual authorization baseline and measure those missed cases. For adjacent identity transitions, compare [Account Merging Vulnerabilities](/account-merging/) and [Team Invitation Vulnerabilities](/hackers-abuse/), where the server must verify who is allowed to move data or join a workspace.

A secure application must enforce both the resource boundary and the requested action's permission.

For the official distinction, read [OWASP API Broken Function Level Authorization](https://owasp.org/www-project-web-security-testing-guide/latest/16-API_Testing/04-Broken_Function_Level_Authorization/) and [OWASP API Broken Object Level Authorization](https://owasp.github.io/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/12-API_Testing/02-API_Broken_Object_Level_Authorization).

## 3. Build a local authorization lab

We will create a deliberately vulnerable API with three identities in the same account.

| Identity | Allowed actions |
|---|---|
| Owner | Read and delete trackers, delete zones, change banner state, access the admin export |
| Manager | Read, create and update trackers; no tracker deletion |
| Advertiser | Read trackers, zones and banners; no zone deletion or banner activation |

The lab also contains a resource belonging to another tenant. This gives us a negative control so we can distinguish a missing action permission from a cross-tenant access failure.

We will intentionally omit three permission checks:

1. The tracker delete endpoint does not check `tracker:delete`.
2. The zone delete endpoint does not check `zone:delete`.
3. The banner activation endpoint does not check `banner:toggle`.

The tenant boundary remains in place. This is deliberate: we want to isolate the action-level weakness rather than accidentally turn every test into a BOLA example.

**Lab safety:** The service uses synthetic accounts and in-memory records. It binds only to `127.0.0.1`. Do not expose this intentionally vulnerable application to a public network.

### Step 1 — Create the Python environment

Open PowerShell inside a new project folder.

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install Flask
```

### Step 2 — Create `app.py`

Paste this complete application:

```python
from flask import Flask, jsonify, request

app = Flask(__name__)

# Synthetic credentials for this local lab only.
TOKENS = {
    "owner-demo-token": {
        "username": "owner",
        "tenant_id": "tenant-a",
        "permissions": {
            "tracker:read",
            "tracker:delete",
            "zone:delete",
            "banner:toggle",
            "admin:export",
        },
    },
    "manager-demo-token": {
        "username": "manager",
        "tenant_id": "tenant-a",
        "permissions": {
            "tracker:read",
            "tracker:create",
            "tracker:update",
        },
    },
    "advertiser-demo-token": {
        "username": "advertiser",
        "tenant_id": "tenant-a",
        "permissions": {
            "tracker:read",
            "zone:read",
            "banner:read",
        },
    },
}

TRACKERS = {
    "tracker-101": {
        "tenant_id": "tenant-a",
        "name": "Main campaign tracker",
        "deleted": False,
    },
    "tracker-201": {
        "tenant_id": "tenant-b",
        "name": "Another tenant's tracker",
        "deleted": False,
    },
}

ZONES = {
    "zone-101": {
        "tenant_id": "tenant-a",
        "name": "Homepage zone",
        "deleted": False,
    },
}

BANNERS = {
    "banner-101": {
        "tenant_id": "tenant-a",
        "name": "Homepage banner",
        "active": False,
    },
}


def current_actor():
    header = request.headers.get("Authorization", "")

    if not header.startswith("Bearer "):
        return None

    token = header[len("Bearer "):].strip()
    return TOKENS.get(token)


def unauthorized():
    return jsonify({"error": "unauthorized"}), 401


def forbidden():
    return jsonify({"error": "forbidden"}), 403


def tenant_resource(collection, resource_id, actor):
    resource = collection.get(resource_id)

    if resource is None:
        return None

    if resource["tenant_id"] != actor["tenant_id"]:
        return None

    if resource.get("deleted", False):
        return None

    return resource


@app.get("/api/trackers/<tracker_id>")
def get_tracker(tracker_id):
    actor = current_actor()

    if actor is None:
        return unauthorized()

    if "tracker:read" not in actor["permissions"]:
        return forbidden()

    tracker = tenant_resource(TRACKERS, tracker_id, actor)

    if tracker is None:
        return jsonify({"error": "not_found"}), 404

    return jsonify({
        "tracker_id": tracker_id,
        "name": tracker["name"],
        "tenant_id": tracker["tenant_id"],
    })


@app.delete("/api/trackers/<tracker_id>")
def delete_tracker(tracker_id):
    actor = current_actor()

    if actor is None:
        return unauthorized()

    tracker = tenant_resource(TRACKERS, tracker_id, actor)

    if tracker is None:
        return jsonify({"error": "not_found"}), 404

    # INTENTIONAL LAB FLAW:
    # The tenant is checked, but tracker:delete is never checked.
    tracker["deleted"] = True

    return jsonify({
        "deleted": True,
        "tracker_id": tracker_id,
        "deleted_by": actor["username"],
    })


@app.delete("/api/zones/<zone_id>")
def delete_zone(zone_id):
    actor = current_actor()

    if actor is None:
        return unauthorized()

    zone = tenant_resource(ZONES, zone_id, actor)

    if zone is None:
        return jsonify({"error": "not_found"}), 404

    # INTENTIONAL LAB FLAW:
    # The zone:delete permission is not enforced.
    zone["deleted"] = True

    return jsonify({
        "deleted": True,
        "zone_id": zone_id,
        "deleted_by": actor["username"],
    })


@app.post("/api/banners/<banner_id>/activation")
def change_banner_activation(banner_id):
    actor = current_actor()

    if actor is None:
        return unauthorized()

    banner = tenant_resource(BANNERS, banner_id, actor)

    if banner is None:
        return jsonify({"error": "not_found"}), 404

    data = request.get_json(silent=True) or {}
    active = data.get("active")

    if not isinstance(active, bool):
        return jsonify({"error": "active_must_be_boolean"}), 400

    # INTENTIONAL LAB FLAW:
    # The banner:toggle permission is not enforced.
    banner["active"] = active

    return jsonify({
        "banner_id": banner_id,
        "active": banner["active"],
        "changed_by": actor["username"],
    })


@app.get("/api/admin/export")
def admin_export():
    actor = current_actor()

    if actor is None:
        return unauthorized()

    # Correctly enforced control endpoint.
    if "admin:export" not in actor["permissions"]:
        return forbidden()

    return jsonify({
        "status": "authorized",
        "message": "Local administrator export control",
    })


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False,
    )
```

### Step 3 — Start the server

```powershell
python app.py
```

The lab is now running at:

```text
http://127.0.0.1:5000
```

Keep the terminal open.

## 4. Establish the permission baseline

Before testing a vulnerable operation, understand what the application says each identity is allowed to do.

For this lab:

- Owner can delete trackers and zones.
- Manager cannot delete trackers.
- Advertiser cannot delete zones or change banner activation.
- Manager cannot access the administrative export.
- Neither manager nor advertiser can access a different tenant's resources.

We must compare the actual API behaviour against this expected policy.

This is important because a successful HTTP response alone does not establish a vulnerability. We need to prove that the operation was forbidden and that the server performed it anyway.

## 5. Test A — Can a manager delete a tracker?

The manager can view trackers but does not have the `tracker:delete` capability.

Send this request from PowerShell:

```powershell
curl.exe -i -X DELETE `
  "http://127.0.0.1:5000/api/trackers/tracker-101" `
  -H "Authorization: Bearer manager-demo-token"
```

The intentionally vulnerable lab returns:

```json
{
  "deleted": true,
  "tracker_id": "tracker-101",
  "deleted_by": "manager"
}
```

The response is successful even though the manager has no delete permission.

This is the key observation:

- The manager is authenticated.
- The manager belongs to the resource's tenant.
- The manager is allowed to read the tracker.
- The manager is not allowed to delete it.
- The API executes the delete action anyway.

That is a function-level authorization failure.

### Verify the actual state change

Do not stop at the successful response.

Send a follow-up read request:

```powershell
curl.exe -i `
  "http://127.0.0.1:5000/api/trackers/tracker-101" `
  -H "Authorization: Bearer manager-demo-token"
```

The lab now returns:

```text
HTTP/1.1 404 NOT FOUND
```

The tracker is no longer available because the earlier request changed its state.

This additional verification makes the finding stronger than simply reporting a `200 OK`.

## 6. Test B — Can an advertiser delete a zone?

The advertiser is allowed to view the zone but does not have `zone:delete`.

```powershell
curl.exe -i -X DELETE `
  "http://127.0.0.1:5000/api/zones/zone-101" `
  -H "Authorization: Bearer advertiser-demo-token"
```

The lab returns:

```json
{
  "deleted": true,
  "zone_id": "zone-101",
  "deleted_by": "advertiser"
}
```

Expected behaviour was denial.

Actual behaviour is deletion.

The API verified account membership but failed to enforce the specific operation permission.

## 7. Test C — Can an advertiser activate a banner?

Now test an action that is not a delete operation.

The advertiser can view the banner but should not be able to change its activation state.

```powershell
curl.exe -i -X POST `
  "http://127.0.0.1:5000/api/banners/banner-101/activation" `
  -H "Authorization: Bearer advertiser-demo-token" `
  -H "Content-Type: application/json" `
  --data-binary '{ "active": true }'
```

The vulnerable lab returns:

```json
{
  "banner_id": "banner-101",
  "active": true,
  "changed_by": "advertiser"
}
```

This demonstrates that the same authorization problem can affect different operations:

- Deleting a resource.
- Changing a resource's state.
- Enabling or disabling a feature.

The important unit of testing is the **action**, not just the endpoint or object ID.

## 8. Test D — Verify the negative controls

A good test must also establish which operations are correctly protected.

### Control 1 — Administrative export

The manager tries to access an administrator-only function:

```powershell
curl.exe -i `
  "http://127.0.0.1:5000/api/admin/export" `
  -H "Authorization: Bearer manager-demo-token"
```

Expected result:

```text
HTTP/1.1 403 FORBIDDEN
```

The endpoint is correctly protected in the lab.

### Control 2 — Another tenant's tracker

The manager belongs to `tenant-a`, but tracker `tracker-201` belongs to `tenant-b`.

```powershell
curl.exe -i -X DELETE `
  "http://127.0.0.1:5000/api/trackers/tracker-201" `
  -H "Authorization: Bearer manager-demo-token"
```

Expected result:

```text
HTTP/1.1 404 NOT FOUND
```

The lab preserves the tenant boundary even though its action-level permission checks are broken.

This is a useful distinction:

**A user can be restricted to their own tenant and still be able to perform operations inside that tenant which their permissions explicitly prohibit.**

Restart the Flask server to reset its in-memory state before repeating the destructive tests.

## 9. Compare the results with a permission matrix

The manual baseline gives us this expected behaviour:

| Test identity | Operation | Expected result | Vulnerable lab |
|---|---|---:|---:|
| Manager | Delete own tracker | Denied | 200 |
| Advertiser | Delete own zone | Denied | 200 |
| Advertiser | Activate banner | Denied | 200 |
| Manager | Admin export | 403 | 403 |
| Manager | Delete another tenant's tracker | 404 | 404 |

The three successful destructive operations are the positive cases.

The two denied operations are negative controls.

This is a much stronger evaluation than collecting a list of unusual HTTP responses. We know the identities, expected permissions, resource owners, and actual state changes.

## 10. How to find this bug class in Burp Suite

Now translate the lab into a practical workflow for an explicitly authorized bug bounty target.

### Step 1 — Map the available actions

Browse the application using the accounts provided by the program.

Identify:

- Which roles can view a resource.
- Which roles can create or update it.
- Which roles can delete it.
- Which roles can activate, deactivate, approve, export, or transfer it.
- Whether permissions differ by tenant, project, team, or account.

Look at the API traffic, not only the visible interface.

### Step 2 — Capture an allowed request

For example, an administrator account might perform a delete operation on a test tracker that you created.

Capture the request in Burp Proxy and send it to Repeater.

Record:

- Method and route.
- Authentication context.
- Resource identifier.
- Parent account or tenant.
- Any action or workflow parameters.
- Expected result under the program's permission model.

### Step 3 — Replay with a lower-privilege test account

Replace the authentication context with an explicitly authorized manager or advertiser test account.

Keep the resource and request semantics the same.

The main question is:

**Does the server independently verify that this identity has permission to perform this action?**

Do not modify unrelated parameters or try destructive operations against other users' data.

### Step 4 — Compare more than HTTP status codes

Check:

- Status code.
- Response body.
- Resource state after the request.
- Audit logs, if available.
- Whether the object is actually deleted, modified, or activated.
- Whether the application reports success while silently rejecting the operation.

An HTTP 200 with an error message is not automatically a vulnerability.

An HTTP 403 followed by an actual state change deserves investigation too.

### Step 5 — Check related operations

Where the program permits testing, evaluate the same authorization boundary across:

- `GET` — viewing a resource.
- `POST` — creating or triggering an action.
- `PUT` and `PATCH` — updating a resource.
- `DELETE` — removing a resource.
- Bulk actions — applying an operation to several resources.
- Export operations — generating files or reports.
- Background jobs — actions that execute after an API request.
- GraphQL mutations — privileged operations exposed through a shared endpoint.
- Older API versions — routes that may not use the latest authorization logic.

Do not blindly send every HTTP method to every route. Use the application's documented or observed API semantics and test only in scope.

### Step 6 — Use Autorize as a comparison assistant

Burp's [Autorize extension](https://portswigger.net/bappstore/autorize) can replay requests with alternate session contexts and help identify possible access-control inconsistencies.

But automation is not the final decision.

The recent Reddit discussion also highlights a practical limitation: status code and response length alone can be misleading. The result must be checked against the intended permission and actual operation outcome.

For destructive operations, begin with a local lab or reversible test resource. Do not automatically replay delete or state-changing requests across production accounts.

## 11. Where these bugs are easy to overlook

### 1. Separate read and delete permissions

The application may correctly enforce read access but assume that anyone who can view a resource can also delete it.

These permissions must be evaluated independently.

### 2. Account membership mistaken for action permission

Being a manager, advertiser, contributor, or project member does not automatically imply permission to execute every action inside the account.

### 3. Bulk operations

A single-item delete endpoint may check permission correctly, while a bulk-delete job uses a different code path.

Compare the authorization policy across both paths.

### 4. Old API versions

A newer endpoint may enforce action permissions correctly while a legacy API route continues to use an older access check.

### 5. Background jobs

An API may validate the user when scheduling an operation but execute the later job under a privileged service account without carrying forward the original permission decision.

The job must enforce the relevant authorization policy as well.

### 6. GraphQL and internal service functions

A frontend may hide an administrative action, but a GraphQL mutation or internal API function might still expose it.

The server must not depend on the interface or a prompt to decide whether the action is allowed.

### 7. Role changes and stale permission state

A user may have been downgraded from administrator to manager, while an old session or cached permission object still carries the previous capability.

Check how the application refreshes and revokes permissions. Only do this with accounts and state changes authorized by the program.

## 12. How to fix the issue

The most important remediation is to make the backend verify the requested action at the point where the operation is executed.

Do not rely on the frontend to hide a button or prevent navigation.

### A simple permission check

A basic capability check could look like this:

```python
def can_perform(actor, action, resource):
    if actor["tenant_id"] != resource["tenant_id"]:
        return False

    return action in actor["permissions"]
```

The delete endpoint should use it:

```python
if not can_perform(
    actor,
    "tracker:delete",
    tracker
):
    return jsonify({
        "error": "forbidden"
    }), 403

tracker["deleted"] = True
```

This is an educational example. A production application should use its actual role hierarchy, resource-level permissions, ownership rules, and policy engine.

### Additional defensive controls

**Enforce authorization centrally.** Use shared policy logic instead of copying slightly different permission checks across controllers.

**Use least privilege.** Grant only the capabilities required by a user or service.

**Default to deny.** An unknown role or missing permission should not silently become an allow decision.

**Check every execution path.** Apply the same policy to API routes, GraphQL resolvers, bulk operations and background jobs.

**Audit important state changes.** Record the actor, action, resource, tenant, result and authorization decision.

**Test permission changes.** When a role loses a capability, verify that both new requests and active sessions respect the updated policy.

For broader guidance, read the [OWASP REST Assessment Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/REST_Assessment_Cheat_Sheet.html) and [PortSwigger's access-control testing guidance](https://portswigger.net/web-security/access-control).

## 13. How to write a strong bug bounty report

Do not report this as merely "the Delete button is hidden but I can call the API."

The report must demonstrate the permission boundary and the actual impact.

Use this structure:

| Report field | Evidence to provide |
|---|---|
| Affected endpoint | Exact method and route |
| Test identity | Program-provided role or permission set |
| Expected policy | Why the identity must not perform the action |
| Resource ownership | Proof that the test resource belongs to the authorized test account |
| Request | Sanitized request showing the action |
| Actual response | Sanitized response from the server |
| State verification | Proof the deletion or modification actually occurred |
| Impact | What unauthorized operation became possible |
| Controls | Evidence that the test was limited to the authorized resource |

A useful finding statement could be:

> A manager account without the tracker deletion permission was able to delete a tracker belonging to its own organization by invoking the delete API directly. The server verified tenant membership but failed to enforce the action-specific permission. The deletion was confirmed by a subsequent read request returning the resource as unavailable.

Only use a statement like this when your own authorized test reproduces it.

Do not copy another researcher's finding and submit it as your own. Do not claim a CVE, bounty, severity, or real-world impact that you have not independently verified.

## 14. Further reading — more HackLogs investigations

The permission boundary does not end with delete operations. These HackLogs reports connect action-level authorization with identity transitions and AI-assisted testing.

### Team Invitation Vulnerabilities: Role Escalation and Reusable Links

[Read the HackLogs investigation](https://hacklogs.com/hackers-abuse/)

Explore how invitation workflows can mishandle role assignment, membership state and reusable links.

### Account Merging Vulnerabilities: How They Can Break Security

[Read the HackLogs investigation](https://hacklogs.com/account-merging/)

Understand how identity resolution and account ownership decisions can introduce trust-boundary failures.

### AI Bug Bounty Agents: Test for False Negatives

[Read the HackLogs investigation](/ai-bounty/)

See how a controlled manual baseline exposes authorization and workflow cases an AI-assisted process may miss.

### Client-Side Path Traversal (CSPT)

[Read the HackLogs investigation](https://hacklogs.com/client-side/)

Learn how client-side request handling can interact with authorization and sensitive state-changing operations.

## Conclusion: The API must enforce the permission, not the interface

A role can have access to a resource without having permission to delete, approve, activate, export, or modify it.

That difference is exactly where a useful class of access-control bugs can hide.

For a bug hunter, the practical workflow is straightforward:

**Map the permission. Capture an allowed request. Replay it with a lower-privilege account. Verify the actual state change. Prove the impact.**

Do not stop at changing object IDs. Do not assume a hidden button is secure. Do not treat a status code as proof.

Test the action, the resource, the identity and the policy together.

That is how to move beyond obvious IDOR checks and investigate the authorization decisions that applications often forget to enforce.

---

### References and research signals

1. [HackerOne Hacktivity — recent Revive Adserver access-control disclosures](https://hackerone.com/hacktivity/overview)
2. [r/Pentesting — How are you testing for broken access control beyond swapping user IDs? (3 December 2026)](https://www.reddit.com/r/Pentesting/comments/1yc5kuq/how_are_you_testing_for_broken_access_control/)
3. [OWASP Web Security Testing Guide — API Broken Function Level Authorization](https://owasp.org/www-project-web-security-testing-guide/latest/16-API_Testing/04-Broken_Function_Level_Authorization/)
4. [OWASP Web Security Testing Guide — API Broken Object Level Authorization](https://owasp.github.io/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/12-API_Testing/02-API_Broken_Object_Level_Authorization)
5. [OWASP REST Assessment Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/REST_Assessment_Cheat_Sheet.html)
6. [PortSwigger — Testing for privilege escalation](https://portswigger.net/burp/documentation/desktop/testing-workflow/vulnerabilities/access-controls/privilege-escalation)

*This article contains an intentionally vulnerable local lab created for education. It does not claim that the lab reproduces the Revive Adserver disclosures or any other real-world target.*
