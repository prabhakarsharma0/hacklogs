const CMS_ORIGIN = "https://www.hacklogs.com";
const CALLBACK_URL = `${CMS_ORIGIN}/api/callback`;
const STATE_COOKIE = "__Host-hacklogs-oauth-state";

function response(message, status = 400) {
  return new Response(message, {
    status,
    headers: {
      "Cache-Control": "no-store",
      "Pragma": "no-cache",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
    },
  });
}

export async function onRequest({ request, env }) {
  if (request.method !== "GET") {
    return response("Method not allowed.", 405);
  }

  if (!env.GITHUB_CLIENT_ID) {
    return response("GitHub OAuth is not configured.", 500);
  }

  try {
    const requestUrl = new URL(request.url);

    // Prevent host-header manipulation and keep the OAuth callback canonical.
    if (requestUrl.hostname !== "www.hacklogs.com") {
      return response("Use https://www.hacklogs.com/admin/ to sign in.", 400);
    }

    const stateBytes = crypto.getRandomValues(new Uint8Array(32));
    const state = Array.from(stateBytes, (byte) =>
      byte.toString(16).padStart(2, "0")
    ).join("");

    const authorizeUrl = new URL("https://github.com/login/oauth/authorize");
    authorizeUrl.searchParams.set("client_id", env.GITHUB_CLIENT_ID);
    authorizeUrl.searchParams.set("redirect_uri", CALLBACK_URL);

    // HackLogs is a public repository. Avoid the broader full "repo" scope.
    authorizeUrl.searchParams.set("scope", "public_repo read:user");
    authorizeUrl.searchParams.set("state", state);

    return new Response(null, {
      status: 302,
      headers: {
        "Location": authorizeUrl.toString(),
        "Set-Cookie": `${STATE_COOKIE}=${state}; Max-Age=600; Path=/; Secure; HttpOnly; SameSite=Lax`,
        "Cache-Control": "no-store",
        "Pragma": "no-cache",
        "Referrer-Policy": "no-referrer",
        "X-Content-Type-Options": "nosniff",
      },
    });
  } catch {
    return response("Unable to start GitHub sign-in. Please try again.", 500);
  }
}
