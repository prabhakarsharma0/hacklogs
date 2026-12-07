---
title: "Client-Side Path Traversal (CSPT): The Bug That Turns Your Browser Into
  the Attacker"
description: Learn how Client-Side Path Traversal (CSPT) can hijack fetch()
  calls, bypass authorization, and delete user data. A hands-on lab with
  Node.js, the exact exploit, and the fix.
focus_keyword: Client-Side Path Traversal
category: Web Security
difficulty: Medium
date: 2026-12-07T09:35:00.000+05:30
---

---

## Introduction

Most bug hunters know about server-side path traversal. You send `../` in a request, and you can read files like `/etc/passwd`. That bug class is old. Most developers have fixed it.

But there is a new bug class that almost nobody talks about: **Client-Side Path Traversal (CSPT)**.

This bug does not attack the server. It attacks the browser. When your JavaScript app makes a `fetch()` call with a dynamic URL, an attacker can inject `../` into that URL. The browser normalizes the URL, and the request goes to a completely different endpoint.

And because the request comes from the victim's browser, the server sees a legitimate session. Authorization is bypassed.

## The Root Cause: Dynamic API Paths

Modern JavaScript apps make API calls like this:

```javascript
fetch(`/api/storage/file/${userControlledPath}`)
```

If `userControlledPath` contains `../`, the browser normalizes the URL:

```text
/api/storage/file/../../admin/delete-user
```

This becomes:

```text
/admin/delete-user
```

The attacker can now send a DELETE request to the admin endpoint. The server sees a request from a legitimate user, and it processes it.

## The Lab: Build It Yourself

Let us build a simple Node.js app that demonstrates this vulnerability.

### Step 1: Setup

```bash
mkdir cspt_lab && cd cspt_lab
npm init -y
npm install express
```

### Step 2: Vulnerable App

Create a file called `server.js`:

```javascript
const express = require('express');
const app = express();
app.use(express.json());

// Fake file storage
const files = { "user1/avatar.png": "file_data" };

// VULNERABLE: Deletes file based on user-controlled path
app.delete('/storage/file/:path', (req, res) => {
    const filePath = req.params.path;
    delete files[filePath];
    res.send(`Deleted: ${filePath}`);
});

// Admin endpoint (should be protected)
app.delete('/admin/user', (req, res) => {
    res.send('USER DELETED');
});

app.listen(3000, () => {
    console.log('Lab running on http://127.0.0.1:3000');
});
```

### Step 3: Run It

```bash
node server.js
```

Your app is running on `[http://127.0.0.1:3000](http://127.0.0.1:3000)`.

## The Exploit: How It Works

Now let us see how an attacker would exploit this.

### Step 1: The Malicious Page

The attacker creates a page that contains this JavaScript:

```javascript
fetch('/storage/file/../../admin/user', { method: 'DELETE' });
```

When a victim visits this page, the browser normalizes the URL to `/admin/user`.

### Step 2: The Request

The browser sends the request:

```text
DELETE /admin/user
```

The server receives it. It sees a request from a legitimate user's session. It processes the request.

The user is deleted.

## Why Authorization Fails

This is the most important part of the writeup.

When an attacker tries to call `/admin/user` directly, the server returns 403 Forbidden. The attacker does not have admin privileges.

But when the request comes from the victim's browser, the server sees the victim's session. The victim has a valid session. The victim might have admin privileges.

The server's authorization check passes. It sees a legitimate user making a legitimate request.

The attacker does not bypass authorization. They borrow it.

## Real-World Impact

Here is how this bug appears in real programs:

1. **Account Deletion:** A DELETE request goes to `/storage/file/{user_path}`. An attacker injects `../` to redirect it to `/admin/delete-user`. The victim's account is deleted.
2. **Data Modification:** A POST request goes to `/profile/update/{field}`. An attacker injects `../` to redirect it to `/admin/change-role`. The victim's role is changed.
3. **File Access:** A GET request goes to `/storage/file/{file_path}`. An attacker injects `../` to redirect it to `/api/secrets`. The attacker reads sensitive data.

## How to Find It (Bug Bounty Methodology)

If you are testing a JavaScript application, follow these steps:

* **Step 1: Map All Fetch Calls:** Open Chrome DevTools. Go to the Network tab. Look for requests that contain user-controlled values in the URL path.
* **Step 2: Check for Dynamic Paths:** Look for code like this:

```javascript
fetch(`/api/${userId}/data`)
```

If `userId` is user-controlled, it is a potential target.

* **Step 3: Try `../` Injection:** Send a request with `../` in the path. For example:

```text
/api/../../admin/user
```

Check if the request reaches the admin endpoint.

* **Step 4: Check HTTP Method:** If the request method is DELETE or POST, the impact is higher. If it is GET, the impact is data leakage.
* **Step 5: Check Authorization:** Does the endpoint reached by `../` have authorization checks? If yes, does the request bypass them? If it does, you have found a critical bug.

## The Fix

Here is how developers should fix this bug:

### 1. Never Use Raw User Input in URL Paths

Use IDs, slugs, or encoded values.

```javascript
// BAD
fetch(`/api/storage/file/${userPath}`)

// GOOD
fetch(`/api/storage/file/${encodeURIComponent(userPath)}`)
```

### 2. Sanitize Paths

If the path is user-controlled, remove `../` or use `path.normalize()`.

```javascript
const safePath = path.normalize(userPath).replace(/^(\.\.[\/\\])+/, '');
```

### 3. Use Parameterized Routes

Use `/api/file/:id` instead of `/api/file/:path`. Look up the ID in the database. Do not use the path directly.

```javascript
// BAD
app.delete('/storage/file/:path', ...)

// GOOD
app.delete('/storage/file/:id', ...)
```

## Why This Bug Is Dangerous

CSPT is dangerous because it exploits the trust relationship between the browser and the server.

The server trusts requests that come from a legitimate session. The attacker does not need to steal the session. They just need to make the victim's browser send a request to the wrong endpoint.

This is a new bug class. Most bug hunters do not test for it. Most developers do not know about it.

## Takeaway

CSPT is a reminder that client-side code is also an attack surface. When your app makes a `fetch()` call, the URL should not be user-controlled.

Next time you test a JavaScript application, open the Network tab. Look for requests with user input in the path. Try `../`. You might find a critical bug.
