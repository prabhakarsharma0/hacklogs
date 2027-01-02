---
title: "Server-Side Parameter Pollution (SSPP): The Bug Hiding in Duplicate
  Parameters"
seo_title: "SSPP Testing: Duplicate Parameters & Parser Bugs"
description: "Learn how server-side parameter pollution appears when gateways and backends parse duplicate inputs differently. Includes a Flask lab and practical fixes."
focus_keyword: "Server-Side Parameter Pollution"
category: Web Security
difficulty: Medium
research_status: Lab Research
date: 2026-12-05T12:54:00.000+05:30
---
## Introduction

An API receives `?id=1&id=2`. Which value does the application trust?

That depends on how each layer parses the request. A proxy or gateway may validate one value while a backend handler or data-access layer uses another. When those interpretations disagree, authorization can be checked against one input while a different input selects the resource. This class of issue is commonly called **server-side parameter pollution (SSPP)**.

The useful bug-hunting question is not simply “does the endpoint accept duplicate parameters?” It is: **does any security decision use a different interpretation of the same request than the operation it is supposed to protect?**

This article uses a deliberately vulnerable local Flask lab to make that mismatch visible. It is a teaching example, not a report of a live product vulnerability and not evidence that a particular gateway or framework is affected.

## Research brief

- **Problem:** Two components interpret repeated or encoded request parameters differently.
- **Hypothesis:** A request may pass an authorization check using one value while a later handler uses another value to select an object or action.
- **Scope:** The demonstration runs on `127.0.0.1` with synthetic records. Real-program testing should use only endpoints and accounts explicitly in scope.
- **Validation signal:** The local vulnerable handler checks the first `id` value and fetches the last; the response shows the synthetic record selected by the later lookup.
- **Expected security property:** Every security check and downstream operation must use one canonical, validated representation of each security-relevant input.


---

## Local Flask lab: first value versus last value

This small Python Flask server has one job: return a user record selected by the §id§ parameter. The intentional flaw is that authorization checks the first value while the data lookup uses the last value.

Save this as `sspp_lab.py`:

```python
from flask import Flask, request, jsonify

app = Flask(__name__)

# Fake database
USERS = {
    "1": {"name": "Alice", "role": "user"},
    "2": {"name": "Bob", "role": "admin"}
}

@app.route('/api/user')
def get_user():
    # Flask's getlist() captures all duplicate values if present
    ids = request.args.getlist('id')
    
    if not ids:
        return jsonify({"error": "Missing id"}), 400

    # VULNERABLE: Authorization checks the FIRST parameter (ids[0])
    auth_id = ids[0]
    if auth_id != "1":
        return jsonify({"error": "Unauthorized"}), 403

    # VULNERABLE: Data layer fetches using the LAST parameter (ids[-1])
    target_id = ids[-1]
    user = USERS.get(target_id)
    
    if user:
        return jsonify(user)
    return jsonify({"error": "User not found"}), 404

if __name__ == '__main__':
    app.run(port=5000)
```

Run it:
```bash
python sspp_lab.py
```

---

## Reproduce the mismatch

The examples below target only the local server you just created.

**1. Send the normal request**

~~~bash
curl -i "http://127.0.0.1:5000/api/user?id=1"
~~~

The handler checks `id=1` and returns the synthetic Alice record.

**2. Request the other record directly**

~~~bash
curl -i "http://127.0.0.1:5000/api/user?id=2"
~~~

The authorization check sees `id=2` and returns `403 Unauthorized`.

**3. Send the parameter twice**

~~~bash
curl -i "http://127.0.0.1:5000/api/user?id=1&id=2"
~~~

The local code reads `ids[0]` for authorization, so it checks `1`. It then reads `ids[-1]` for the data lookup, so it fetches `2`. The lab therefore returns Bob's synthetic admin record.

**4. Reverse the order**

~~~bash
curl -i "http://127.0.0.1:5000/api/user?id=2&id=1"
~~~

This time the first value is `2`, so the local authorization check blocks the request. The order-dependent result is the point of the demonstration.

Do not treat this result as proof that a real target is vulnerable. A real finding requires evidence that two production components parse the same request differently and that the difference crosses an authorization boundary.

---

## Where parser differentials can appear

These are **test categories**, not universal bypasses. A payload only matters when the deployed components decode, normalize or select values differently.

### 1. Duplicate query parameters

A gateway, framework and downstream service may not agree on how repeated keys are represented. Test both orders, not only `id=1&id=2`. Compare the exact request target with the value used by authorization and the value used by the data lookup.

### 2. Encoded delimiters

An encoded ampersand (`%26`) is data until a component decodes it. It becomes a parameter separator only if a later component decodes and then reparses that value as a query string.

The same caution applies to an encoded hash (`%23`). A literal `#` starts a URL fragment and is not sent as part of an HTTP request target. An encoded `%23` is not automatically a fragment delimiter on the original request; it can become one only in a later decode-and-reparse step. Do not describe `%23` as a guaranteed way to truncate parameters.

### 3. Array and nested-key conventions

Some parsers or application libraries interpret forms such as `id[]=2`, `id[0]=2` or `user[role]=admin` as structured values. Other stacks keep them as literal key names. Test these only when the target's framework or middleware actually supports that convention.

### 4. Duplicate names in JSON

A JSON body can contain the same member name more than once:

~~~json
{
  "user_id": 1,
  "user_id": 2
}
~~~

RFC 8259 says object member names should be unique. When they are not, receiver behaviour is unpredictable: implementations may keep the last value, reject the document or expose all values. A gateway and backend that choose differently can create a parsing mismatch. Do not assume every JSON parser silently overwrites duplicates.

### 5. Query, form body and JSON disagreement

A request may contain values in more than one place, for example a query parameter and a form field with the same name. The risk appears when one layer validates the query value while another layer consumes a body value. Keep the input locations separate during testing and record which one the application actually uses.

### 6. Path parameters and normalization

Semicolon path parameters, encoded slashes and path normalization are framework- and server-specific. They are not automatically SSPP vulnerabilities. Test them only where the application stack uses those conventions, and confirm the downstream route or resource decision changes.

## Framework behaviour: verify the exact abstraction

Two documented examples show why a fixed “all frameworks behave this way” table is misleading:

| Request abstraction | Single-value lookup | Read every value |
|---|---|---|
| Werkzeug `MultiDict` used by Flask request parsing | Standard dictionary access returns the first value | `.getlist("id")` |
| Django `QueryDict` | Key lookup returns the last value | `.getlist("id")` |

The local lab deliberately uses Werkzeug's multi-value behaviour. Framework versions, parser settings, middleware and custom normalization can change what the whole application does. Verify the exact deployed stack instead of relying on a generic framework list.

## A repeatable authorized testing checklist

1. Capture a known-good request and its expected owner, object and action.
2. Send the same scalar parameter twice, then reverse the order.
3. Test encoded delimiters only where a documented decode/reparse boundary exists.
4. Repeat query, form-body and JSON tests separately; do not mix them until each source is understood.
5. Compare the authorization decision with the actual resource or state change—not only the HTTP status.
6. Keep a negative control: a request that should remain denied must still be denied.
7. Stop if a test would access another user's data or change a real account you do not own.

For a report, preserve the redacted raw request, response, authenticated test identity, expected object owner and the observed state difference. A status code on its own is not enough.

## The fix

1. **Reject duplicates for scalar security fields.** If an endpoint expects one §id§, §role§, §tenant§ or §redirect_uri§, reject multiple values rather than silently choosing one.
2. **Parse once and validate once.** Convert the request into a typed, canonical representation, then pass that same value to authorization and data-access code.
3. **Reject ambiguous JSON.** Configure the JSON layer to reject duplicate object member names for security-sensitive inputs.
4. **Do not build internal URLs by concatenating raw input.** Use a URL/parameter builder and validate the final destination and parameters.
5. **Keep trust boundaries aligned.** A gateway allow-list is not a substitute for backend authorization; each service must enforce the permission required for its own operation.
6. **Test the deployed chain.** Keep regression tests for duplicate order, encoding, content type and intermediary parsing so a proxy or framework change does not reintroduce the mismatch.

## Takeaway

SSPP is a disagreement about what a request means. The security failure appears when the system authorizes one interpretation and executes another. Test the full request path, prove the data or action difference, and keep the test inside an explicitly authorized scope.


## Related HackLogs Research

SSPP is one example of authorization logic becoming inconsistent across application layers. For another identity-boundary failure involving target-side approval and entitlement transfer, read [Account Merging Vulnerabilities](/account-merging/).

## Responsible Testing

Follow the program's scope and rules. Do not test systems without authorization. Remove sensitive information before publishing.
