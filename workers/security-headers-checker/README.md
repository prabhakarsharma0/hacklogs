# HackLogs Security Headers Checker Worker

Powers https://hacklogs.com/tools/security-headers-checker/

This Worker is separate from the existing `hacklogs-oauth` Worker. Do not replace or edit the OAuth Worker.

## Deploy from Cloudflare

1. Cloudflare Dashboard → **Workers & Pages** → **Create application** → **Create Worker**.
2. Name it `hacklogs-security-headers`.
3. Deploy the starter Worker, choose **Edit code**, and replace it with all of `index.js` from this folder.
4. Open the Worker's **Settings → Runtime → Compatibility date and flags** and add the `global_fetch_strictly_public` compatibility flag. This is important: it restricts outbound global fetches to public destinations. Set the compatibility date to `2026-12-11` (or a later date after checking compatibility).\n5. Save and deploy. Keep the `workers.dev` subdomain enabled.

Expected endpoint for this account:
`https://hacklogs-security-headers.psaibtech.workers.dev`

If Cloudflare assigns a different subdomain, update `API_BASE` in `tools/security-headers-checker/index.html`.

## Verify

Open `https://hacklogs-security-headers.psaibtech.workers.dev/health`.
Expected response: `{"ok":true,"service":"HackLogs Security Headers Checker"}`

Then open the HackLogs tool and scan `https://example.com`.

## Safety behavior

- Only HTTP and HTTPS on standard ports 80 and 443.
- Local/reserved hostnames and IP-literal targets are rejected.
- `global_fetch_strictly_public` restricts Worker outbound global fetches to public destinations.
- Redirects are not followed; the destination is shown for a separate scan.
- Uses HEAD first, falling back to GET only for 405/501; any response body is cancelled.
- Visitor cookies, Authorization headers and request bodies are never forwarded to the target.
- Browser origins are restricted to HackLogs (plus localhost for local development).
- An in-memory per-IP rate limit is included. It is best-effort and is not a substitute for Cloudflare account-level rate limiting as usage grows.
