const ALLOWED_CMS_ORIGINS = new Set([
  "https://hacklogs.com",
  "https://www.hacklogs.com",
]);
const OAUTH_HOST = "hacklogs.pages.dev";
const STATE_COOKIE = "__Host-hacklogs-oauth-state";
const ALLOWED_GITHUB_LOGIN = "prabhakarsharma0";

function clearStateCookie() {
  return `${STATE_COOKIE}=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Lax`;
}

function secureHtmlResponse(html, status = 200) {
  return new Response(html, {
    status,
    headers: {
      "Content-Type": "text/html; charset=UTF-8",
      "Cache-Control": "no-store",
      "Pragma": "no-cache",
      "Referrer-Policy": "no-referrer",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "Content-Security-Policy": "default-src 'none'; script-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
      "Set-Cookie": clearStateCookie(),
    },
  });
}

function getCookie(request, name) {
  const cookieHeader = request.headers.get("Cookie") || "";
  for (const part of cookieHeader.split(";")) {
    const separator = part.indexOf("=");
    if (separator < 0) continue;
    if (part.slice(0, separator).trim() === name) {
      return part.slice(separator + 1).trim();
    }
  }
  return "";
}

function constantTimeEqual(left, right) {
  if (typeof left !== "string" || typeof right !== "string") return false;
  let mismatch = left.length ^ right.length;
  const length = Math.max(left.length, right.length);
  for (let i = 0; i < length; i++) {
    mismatch |= (left.charCodeAt(i) || 0) ^ (right.charCodeAt(i) || 0);
  }
  return mismatch === 0;
}

function renderBody(status, payload) {
  const safePayload = JSON.stringify(payload).replace(/</g, "\\u003c");
  const safeStatus = status === "success" ? "success" : "error";

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>HackLogs GitHub Sign-in</title>
</head>
<body>
  <p id="status">Completing secure GitHub sign-in…</p>
  <script>
    (() => {
      const allowedOrigins = new Set(${JSON.stringify(Array.from(ALLOWED_CMS_ORIGINS))});
      const status = ${JSON.stringify(safeStatus)};
      const payload = ${safePayload};
      const opener = window.opener;
      const statusElement = document.getElementById("status");

      if (!opener) {
        statusElement.textContent = "Sign-in window closed. Return to HackLogs and try again.";
        return;
      }

      const receiveMessage = (event) => {
        if (event.source !== opener || !allowedOrigins.has(event.origin)) return;

        window.removeEventListener("message", receiveMessage, false);
        opener.postMessage(
          "authorization:github:" + status + ":" + JSON.stringify(payload),
          event.origin
        );
        statusElement.textContent =
          status === "success" ? "GitHub sign-in complete. You can close this window." :
          "GitHub sign-in failed. Return to HackLogs and try again.";
        window.close();
      };

      window.addEventListener("message", receiveMessage, false);
      // This initial handshake contains no credentials.
      opener.postMessage("authorizing:github", "*");
    })();
  </script>
</body>
</html>`;
}

export async function onRequest({ request, env }) {
  if (request.method !== "GET") {
    return secureHtmlResponse("Method not allowed.", 405);
  }

  try {
    const url = new URL(request.url);

    if (url.hostname !== OAUTH_HOST) {
      return secureHtmlResponse("Invalid OAuth callback host.", 400);
    }

    const returnedState = url.searchParams.get("state") || "";
    const savedState = getCookie(request, STATE_COOKIE);

    if (
      !/^[a-f0-9]{64}$/.test(returnedState) ||
      !/^[a-f0-9]{64}$/.test(savedState) ||
      !constantTimeEqual(returnedState, savedState)
    ) {
      return secureHtmlResponse(
        "Sign-in could not be verified. Close this window and try again.",
        400
      );
    }

    if (url.searchParams.has("error")) {
      return secureHtmlResponse(
        renderBody("error", { message: "GitHub authorization was not completed." }),
        401
      );
    }

    const code = url.searchParams.get("code");
    if (!code || code.length > 2048 || !env.GITHUB_CLIENT_ID || !env.GITHUB_CLIENT_SECRET) {
      return secureHtmlResponse(
        renderBody("error", { message: "GitHub sign-in is not configured correctly." }),
        400
      );
    }

    const tokenResponse = await fetch("https://github.com/login/oauth/access_token", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "HackLogs-Decap-CMS",
      },
      body: JSON.stringify({
        client_id: env.GITHUB_CLIENT_ID,
        client_secret: env.GITHUB_CLIENT_SECRET,
        code,
        redirect_uri: `https://${OAUTH_HOST}/api/callback`,
      }),
    });

    if (!tokenResponse.ok) {
      return secureHtmlResponse(
        renderBody("error", { message: "GitHub token exchange failed. Please try again." }),
        502
      );
    }

    const result = await tokenResponse.json();
    if (!result.access_token || result.error) {
      return secureHtmlResponse(
        renderBody("error", { message: "GitHub did not approve the sign-in." }),
        401
      );
    }

    const userResponse = await fetch("https://api.github.com/user", {
      headers: {
        "Accept": "application/vnd.github+json",
        "Authorization": `Bearer ${result.access_token}`,
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "HackLogs-Decap-CMS",
      },
    });

    if (!userResponse.ok) {
      return secureHtmlResponse(
        renderBody("error", { message: "Unable to verify the GitHub account." }),
        401
      );
    }

    const githubUser = await userResponse.json();
    if (githubUser.login !== ALLOWED_GITHUB_LOGIN) {
      return secureHtmlResponse(
        renderBody("error", { message: "This GitHub account is not authorized to manage HackLogs." }),
        403
      );
    }

    return secureHtmlResponse(
      renderBody("success", {
        token: result.access_token,
        provider: "github",
      })
    );
  } catch {
    return secureHtmlResponse(
      renderBody("error", { message: "Unexpected sign-in error. Please try again." }),
      500
    );
  }
}
