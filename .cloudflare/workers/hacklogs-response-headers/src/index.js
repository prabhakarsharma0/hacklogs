export default {
  async fetch(request) {
    const response = await fetch(request);
    const headers = new Headers(response.headers);

    if (new URL(request.url).protocol === "https:") {
      headers.set("Strict-Transport-Security", "max-age=15552000");
    }

    headers.set("X-Content-Type-Options", "nosniff");
    headers.set("X-Frame-Options", "SAMEORIGIN");
    headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
    headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");

    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers
    });
  }
};
