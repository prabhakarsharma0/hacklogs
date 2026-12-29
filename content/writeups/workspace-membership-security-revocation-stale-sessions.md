---
title: "Workspace Membership Security: Revocation and Stale Sessions"
seo_title: Workspace Membership Revocation Testing
description: Test workspace member removal, role downgrades, invitations and stale sessions with a local Flask lab, replay checklist and server-side authorization fixes.
focus_keyword: workspace membership revocation
category: Web Security
difficulty: Medium
research_status: Research Note
date: 2026-12-29T18:00:00.000+05:30
cover_image: /assets/covers/workspace-membership-revocation.svg
---

*You removed a member from the workspace. The dashboard says the change succeeded. But does the API still accept the session they already had? A membership change is not complete until every access path follows the new permission state.*

## The access lifecycle is the real security boundary

Most authorization tests focus on a single moment: log in as a low-privilege user, change an object ID, and check whether the API returns someone else's data. That is useful, but it does not cover what happens when the user's access changes over time.

Workspace applications have a lifecycle:

1. A person is invited.
2. The invitation is accepted and a membership is created.
3. The member receives a role such as viewer, editor or administrator.
4. Their role changes, or their membership is removed.
5. Existing sessions, tokens, integrations and background access must follow that change.

A weak implementation may update the membership row but continue trusting an old role embedded in a session or token. Another may block the web dashboard while an API key, refresh token, open stream or scheduled job keeps working.

The security question is not simply whether the member disappeared from a list. It is:

**After the membership or role changes, can any credential that was issued earlier still perform an operation that is no longer allowed?**

The OWASP Web Security Testing Guide's Tenant Isolation test (WSTG-ATHZ-06) explicitly includes membership removal, role changes and long-lived access paths. It calls out separate browser sessions, API keys, third-party grants, WebSockets, Server-Sent Events, scheduled reports, notifications and refresh tokens as things to check. Its invitation-flow guidance separately covers invitation permission, cross-tenant identifiers, account binding and revocation before acceptance.

This investigation turns those checks into a repeatable local exercise.

## 1. Understand the three states you must compare

A reliable test needs three separate records. Do not collapse them into one vague idea of "the user is logged in."

| State | What it answers | Example |
|---|---|---|
| Identity | Who presented the credential? | member-2 |
| Membership | Does that identity currently belong to this workspace, and with which role? | workspace-a / viewer / active |
| Credential | What does this particular session or token still claim? | workspace-a / editor / issued earlier |

The dangerous mismatch appears when the membership changes but the credential continues to carry its old authorization snapshot.

### Authentication is not current authorization

A valid session can establish that the caller authenticated as member-2. It does not prove that member-2 is still an active editor in workspace-a.

Likewise, a signed token can be cryptographically valid and still contain stale authorization claims. Signature validation answers whether the token was altered; it does not automatically answer whether the user's membership or role has since changed.

A secure request needs to bind the authenticated identity to the current workspace membership and the permission required for the requested action.

### Role downgrade and member removal are different tests

Test both.

- **Role downgrade:** an editor becomes a viewer. Reading may remain allowed, but editing, exporting or managing members should stop.
- **Membership removal:** the user no longer belongs to the workspace. Workspace data and actions should no longer be available through that membership.

Do not treat a successful logout in one browser tab as proof that every credential has been invalidated.

## 2. Build a local membership-revocation lab

This lab uses a deliberately simplified Flask API, two synthetic identities and two workspaces. It has two intentional weaknesses:

1. An editor's token says editor even after the server-side membership is downgraded to viewer.
2. A removed member's token still says active, and the API never checks the current membership record before returning workspace data.

The lab is intentionally vulnerable so that the behaviour is easy to observe. It uses fixed demonstration tokens, not real JWT signing or a production identity system. Everything stays on 127.0.0.1 and all records are synthetic.

### Step 1 — Create the project and install Flask

On Windows PowerShell:

~~~powershell
mkdir workspace-revocation-lab
cd workspace-revocation-lab
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install Flask
~~~

### Step 2 — Create app.py

Paste the complete application:

~~~python
from flask import Flask, jsonify, request

app = Flask(__name__)

# Fixed demonstration credentials. These are NOT real JWTs.
# Each token contains a snapshot of the role and membership state
# that existed when the token was issued.
TOKENS = {
    "admin-demo-token": {
        "sub": "owner-1",
        "workspace_id": "workspace-a",
        "role": "admin",
        "membership_active": True,
    },
    "editor-demo-token": {
        "sub": "member-2",
        "workspace_id": "workspace-a",
        "role": "editor",
        "membership_active": True,
    },
}

# This dictionary represents the CURRENT server-side membership state.
MEMBERSHIPS = {
    ("workspace-a", "owner-1"): {
        "role": "admin",
        "status": "active",
    },
    ("workspace-a", "member-2"): {
        "role": "editor",
        "status": "active",
    },
}

NOTES = {
    ("workspace-a", "note-101"): {
        "title": "Release checklist",
        "body": "Internal workspace-a test note",
    },
    ("workspace-b", "note-201"): {
        "title": "Other workspace note",
        "body": "This marker must never appear to workspace-a members",
    },
}


def json_error(message, status):
    return jsonify({"error": message}), status


def current_actor():
    header = request.headers.get("Authorization", "")

    if not header.startswith("Bearer "):
        return None

    token = header[len("Bearer "):].strip()
    return TOKENS.get(token)


def token_allows_workspace(actor, workspace_id):
    """
    INTENTIONAL FLAW:
    Trusts the workspace and membership snapshot stored in the token.
    It does not look up the current MEMBERSHIPS record.
    """
    return (
        actor is not None
        and actor["workspace_id"] == workspace_id
        and actor["membership_active"] is True
    )


def admin_required(actor, workspace_id):
    if actor is None:
        return json_error("unauthorized", 401)

    if not token_allows_workspace(actor, workspace_id):
        return json_error("workspace_access_denied", 403)

    if actor["role"] != "admin":
        return json_error("admin_required", 403)

    return None


@app.get("/api/workspaces/<workspace_id>/notes/<note_id>")
def read_note(workspace_id, note_id):
    actor = current_actor()

    if actor is None:
        return json_error("unauthorized", 401)

    if not token_allows_workspace(actor, workspace_id):
        return json_error("workspace_access_denied", 403)

    note = NOTES.get((workspace_id, note_id))

    if note is None:
        return json_error("not_found", 404)

    # INTENTIONAL FLAW:
    # Current membership is never checked before returning the note.
    return jsonify({
        "workspace_id": workspace_id,
        "note_id": note_id,
        "title": note["title"],
        "body": note["body"],
        "authenticated_as": actor["sub"],
        "token_role": actor["role"],
    })


@app.put("/api/workspaces/<workspace_id>/notes/<note_id>")
def update_note(workspace_id, note_id):
    actor = current_actor()

    if actor is None:
        return json_error("unauthorized", 401)

    if not token_allows_workspace(actor, workspace_id):
        return json_error("workspace_access_denied", 403)

    # INTENTIONAL FLAW:
    # Uses the role in the old token, not the current membership role.
    if actor["role"] not in {"admin", "editor"}:
        return json_error("edit_permission_required", 403)

    note = NOTES.get((workspace_id, note_id))

    if note is None:
        return json_error("not_found", 404)

    data = request.get_json(silent=True) or {}
    body = data.get("body")

    if not isinstance(body, str) or not body.strip():
        return json_error("body_must_be_a_non_empty_string", 400)

    note["body"] = body
    return jsonify({
        "updated": True,
        "workspace_id": workspace_id,
        "note_id": note_id,
        "updated_by": actor["sub"],
        "token_role": actor["role"],
    })


@app.patch("/api/workspaces/<workspace_id>/members/<member_id>")
def change_member_role(workspace_id, member_id):
    actor = current_actor()
    error = admin_required(actor, workspace_id)

    if error:
        return error

    data = request.get_json(silent=True) or {}
    new_role = data.get("role")

    if new_role not in {"viewer", "editor"}:
        return json_error("role_must_be_viewer_or_editor", 400)

    key = (workspace_id, member_id)
    membership = MEMBERSHIPS.get(key)

    if membership is None or membership["status"] != "active":
        return json_error("member_not_found", 404)

    # The live membership changes, but already-issued tokens are untouched.
    membership["role"] = new_role

    return jsonify({
        "updated": True,
        "member_id": member_id,
        "current_membership_role": new_role,
        "old_sessions_invalidated": False,
    })


@app.delete("/api/workspaces/<workspace_id>/members/<member_id>")
def remove_member(workspace_id, member_id):
    actor = current_actor()
    error = admin_required(actor, workspace_id)

    if error:
        return error

    key = (workspace_id, member_id)
    membership = MEMBERSHIPS.get(key)

    if membership is None:
        return json_error("member_not_found", 404)

    del MEMBERSHIPS[key]

    return jsonify({
        "removed": True,
        "member_id": member_id,
        "old_sessions_invalidated": False,
    })


@app.get("/health")
def health():
    return jsonify({"status": "ok", "scope": "localhost-only lab"})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
~~~

### Step 3 — Start the API

~~~powershell
python app.py
~~~

Keep this terminal open. The API is available at:

~~~text
http://127.0.0.1:5000
~~~

The lab starts with an administrator and an editor in workspace-a. The editor token contains the role editor and an active-membership snapshot.

## 3. Test A — Does a role downgrade invalidate old permissions?

First, the administrator changes member-2 from editor to viewer:

~~~powershell
curl.exe -i -X PATCH "http://127.0.0.1:5000/api/workspaces/workspace-a/members/member-2" -H "Authorization: Bearer admin-demo-token" -H "Content-Type: application/json" --data-binary "{\"role\":\"viewer\"}"
~~~

The API updates the current membership and returns:

~~~json
{
  "updated": true,
  "member_id": "member-2",
  "current_membership_role": "viewer",
  "old_sessions_invalidated": false
}
~~~

Now reuse the editor's original token to update the note:

~~~powershell
curl.exe -i -X PUT "http://127.0.0.1:5000/api/workspaces/workspace-a/notes/note-101" -H "Authorization: Bearer editor-demo-token" -H "Content-Type: application/json" --data-binary "{\"body\":\"Edited with the old editor token after downgrade\"}"
~~~

The vulnerable API still returns a successful update.

That is the mismatch:

- Current membership says viewer.
- The already-issued token still says editor.
- The update endpoint trusts the token role.
- The old credential performs an operation that the current role should not allow.

A secure implementation should deny the edit after the downgrade. A viewer may still be allowed to read the note, depending on the application's intended policy, but the former editor permission must no longer be accepted.

## 4. Test B — Does member removal stop an existing session?

Remove member-2 from workspace-a:

~~~powershell
curl.exe -i -X DELETE "http://127.0.0.1:5000/api/workspaces/workspace-a/members/member-2" -H "Authorization: Bearer admin-demo-token"
~~~

The API removes the current membership record. Now reuse the same editor token to read the workspace note:

~~~powershell
curl.exe -i "http://127.0.0.1:5000/api/workspaces/workspace-a/notes/note-101" -H "Authorization: Bearer editor-demo-token"
~~~

The vulnerable API still returns the note because it checks only the old token snapshot.

This is the core finding in the lab: membership removal changed the database state, but the protected resource endpoint did not consult that state.

For a real application, record whether the former member can still read data, make changes, export records, call administrative functions or renew access. A hidden dashboard menu is not a server-side denial.

## 5. Test C — Keep a cross-workspace negative control

A membership-revocation test should not become a vague collection of HTTP responses. Keep a separate workspace marker and verify that a workspace-a token cannot read workspace-b data:

~~~powershell
curl.exe -i "http://127.0.0.1:5000/api/workspaces/workspace-b/notes/note-201" -H "Authorization: Bearer editor-demo-token"
~~~

Expected result:

~~~text
HTTP/1.1 403 FORBIDDEN
~~~

The lab rejects the workspace mismatch even though it fails to check current membership in workspace-a.

That separation matters. Tenant isolation and membership lifecycle are related but distinct authorization boundaries. A system can enforce the workspace identifier and still leave a removed member's old session active inside the original workspace.

Restart the local Flask process to reset the in-memory data before repeating the tests.

## 6. Turn the lab into a real bug bounty workflow

Use only accounts, workspaces and targets explicitly provided by the program or that you own. Do not create test users in another customer's workspace or reuse real people's email addresses.

### Phase 1 — Establish the expected policy

Create two tester-controlled workspaces if the program permits it. In each, prepare:

- One workspace administrator.
- One editor who can modify a test record.
- One viewer who can read but not modify it.
- A unique marker in each workspace's test record.

Record the membership role and intended permissions before making any change. Test one workspace at a time and keep the second as a tenant-isolation control.

### Phase 2 — Capture every credential before changing membership

As the test member, establish the access paths that the application actually supports:

- A second browser session or device session.
- Existing API keys or personal access tokens.
- OAuth grants to connected applications.
- Refresh tokens, where exposed to the tester.
- An open WebSocket or Server-Sent Events stream.
- Scheduled reports, webhooks or notification subscriptions, if they can be safely tested.
- Any application-specific integration credential or long-lived download link.

Do not assume every product implements every mechanism. Record only the paths available in the agreed test scope.

### Phase 3 — Downgrade the role

Change editor to viewer, or another documented lower-privilege role.

Replay the previously captured requests using the same credentials. Test both allowed and disallowed actions:

| Operation | Expected after editor → viewer |
|---|---|
| Read an allowed workspace note | Allowed, if viewer policy permits |
| Update the note | Denied |
| Delete the note | Denied |
| Invite a new member | Denied unless viewer policy explicitly allows it |
| Change another member's role | Denied |
| Use an administrator export | Denied |

Do not stop at the first 403. Check the alternate API route, HTTP method or supported client surface only when it is within scope. A role change that blocks the web UI but leaves the corresponding API action available is not a complete authorization change.

### Phase 4 — Remove the member

Restore the test account to a known state, capture its available credentials again, and remove it from the workspace.

Then test each credential against the same workspace:

1. Replay a read request.
2. Replay a state-changing request against a disposable test object.
3. Attempt a refresh or renewal using the credential types supported by the product.
4. Reconnect any test WebSocket or event stream.
5. Observe whether an already-open stream stops delivering workspace events.
6. Check whether scheduled reports or notifications still reach the former member.
7. Check whether the removed identity can accept a stale invitation or rejoin through an old link.

A removed member should not continue receiving workspace data merely because a browser tab, integration or background job was created before removal.

### Phase 5 — Test invitation lifecycle separately

Pending invitations are another way to create membership. Test the invite itself, not just the account after acceptance.

| Invitation change | What to verify |
|---|---|
| Revoke a pending invite | The old invite link can no longer create membership |
| Remove the inviter | Acceptance follows the workspace's current invitation policy |
| Remove inviter's invite permission | Resend and new invite operations are denied |
| Downgrade the invited role before acceptance | The accepted role follows the current authorized policy |
| Change the invited email or account | A different identity cannot claim an invite bound to another account |
| Change the workspace identifier | The invite cannot be applied to another tenant |
| Reuse an accepted invite | The token cannot create an unintended second membership |

OWASP's invitation testing guidance specifically calls out role escalation in invite requests, cross-tenant invitation identifiers, binding acceptance to the intended account, and revocation before acceptance.

## 7. What counts as evidence?

A 200 OK alone is not enough. A denial message in a response body can also be misleading if a state change still happened.

For each test, capture:

| Evidence field | Record |
|---|---|
| Identity | The tester-controlled account or member ID |
| Workspace | The workspace or tenant under test |
| Before state | Original role and membership status |
| Change | Downgrade, removal or invite revocation |
| Credential | Session, API key, OAuth grant or other supported path |
| Request | Method, endpoint and relevant request ID |
| Expected result | The documented permission after the change |
| Actual result | Response plus the observed data or state change |
| Duration | Time from membership change to denial, or continued access |
| Impact | Which data or operation remained available |

Use a unique marker in a disposable resource so that the response proves which workspace's data was accessed. Redact cookies, bearer tokens, personal data and unrelated customer identifiers from screenshots and exported requests.

If access continues briefly because of documented distributed-cache propagation, measure the exact window and compare it with the program's stated revocation behaviour. Do not label every short propagation delay as a vulnerability without checking the application's security contract and impact.

## 8. Fix the authorization boundary on the server

The important fix is not to hide the member from the UI or merely shorten a token's expiry. A protected request must use current authorization state.

A simple application-level pattern looks like this:

~~~python
def current_membership(actor, workspace_id):
    if actor is None or actor["workspace_id"] != workspace_id:
        return None

    membership = MEMBERSHIPS.get((workspace_id, actor["sub"]))

    if membership is None or membership["status"] != "active":
        return None

    return membership


def require_current_role(actor, workspace_id, allowed_roles):
    membership = current_membership(actor, workspace_id)

    if membership is None:
        return None, (jsonify({"error": "workspace_access_denied"}), 403)

    if membership["role"] not in allowed_roles:
        return None, (jsonify({"error": "permission_denied"}), 403)

    return membership, None
~~~

For a real application, adapt this to the authorization model and data store rather than copying the in-memory example. The resource endpoint should:

1. Authenticate the credential and identify the subject.
2. Resolve the requested workspace from trusted server-side context.
3. Load the subject's current membership in that workspace.
4. Reject missing, suspended or removed memberships.
5. Check the current permission for the exact action and resource.
6. Perform the state change only after those checks succeed.

### Handle tokens and caches deliberately

If a system uses self-contained access tokens, a role claim can remain unchanged until token expiry unless the resource server checks current state or uses another revocation mechanism. Short-lived tokens can limit the exposure window, but short expiry alone is not immediate revocation.

Possible designs include:

- Looking up current membership and permissions on each protected request.
- Carrying a membership or authorization version in the token and comparing it with the current server-side version.
- Invalidating relevant server-side sessions and refresh grants after removal or sensitive role changes.
- Ensuring permission caches are invalidated or versioned consistently across services.
- Closing long-lived streams and re-checking authorization for background jobs at execution or delivery time.

OAuth 2.0 Token Revocation (RFC 7009) defines revocation for refresh tokens and recommends support for access-token revocation. It also explains the trade-offs between self-contained access tokens, server-side token references and short-lived access tokens. Choose a design whose revocation guarantees match the product's risk and stated behaviour.

For asynchronous systems, authorize again when a scheduled report runs or a queued action is delivered. Do not assume that a job was safe just because the user was authorized when it was created.

## 9. The final membership-lifecycle checklist

Before closing an assessment, verify the following:

- [ ] A role downgrade removes the old role's disallowed API actions.
- [ ] Member removal prevents existing sessions from accessing workspace data.
- [ ] API keys and third-party grants follow the removal policy.
- [ ] Refresh and renewal paths do not silently restore revoked access.
- [ ] Existing event streams stop delivering protected data.
- [ ] Scheduled jobs and notifications do not continue reaching a removed member.
- [ ] Pending invitations cannot bypass revocation or current role policy.
- [ ] Invitation acceptance remains bound to the intended identity and workspace.
- [ ] A user's role in one workspace does not become an administrator role in another.
- [ ] Evidence records the actual effect and the time access stopped.

A clean run does not prove every possible route is safe. It means the tested credentials, actions and lifecycle transitions behaved as expected within the agreed scope.

## Related HackLogs Research

- [Beyond IDOR: Finding Hidden Delete Permissions](/writeups/beyond-idor-finding-hidden-delete-permissions/) — test the action permission after confirming a user belongs to the workspace.
- [Account Merging Vulnerabilities](/writeups/account-merging-vulnerabilities-they-break-security/) — follow identity changes and account-linking boundaries.
- [Team Invitation Vulnerabilities](/writeups/team-invitation-vulnerabilities-role-escalation-reusable-links/) — inspect invite permissions, reusable links and role assignment.
- [AI Bug Bounty Agents: Test for False Negatives](/writeups/ai-bug-bounty-agents-test-false-negatives/) — use a manual baseline to measure what automated workflows miss.
- [AccountLineage](/tools/account-lineage/) — organize account and identity-flow observations locally.

## Research basis

This is a controlled HackLogs research note, not a claim that a named live product was vulnerable. The methodology was checked against the OWASP Web Security Testing Guide sections **Tenant Isolation (WSTG-ATHZ-06)** and **User Registration Process / Test Invitation Flows**, the OWASP Multi-Tenant Security Cheat Sheet, and **OAuth 2.0 Token Revocation (RFC 7009)**. The local Flask lab demonstrates the stale-authorization pattern; it does not reproduce a third-party product or establish a live-target finding.
