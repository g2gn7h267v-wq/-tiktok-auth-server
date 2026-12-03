
export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/") {
      return new Response(
        "TikTok Authentication Server is running.",
        { headers: { "Content-Type": "text/plain; charset=utf-8" } }
      );
    }

    if (url.pathname === "/health") {
      return Response.json({ status: "ok" });
    }

    if (url.pathname === "/oauth") {
      if (!env.TIKTOK_CLIENT_KEY) {
        return new Response("Missing TikTok client key", { status: 500 });
      }

      const state = crypto.randomUUID();
      const headers = new Headers();
      headers.append(
        "Set-Cookie",
        `tt_state=${state}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=600`
      );

      const redirectUri = `${url.origin}/callback`;
      const params = new URLSearchParams({
        client_key: env.TIKTOK_CLIENT_KEY,
        response_type: "code",
        scope: "video.publish,video.upload",
        redirect_uri: redirectUri,
        state
      });

      headers.set("Location",
        `https://www.tiktok.com/v2/auth/authorize/?${params}`
      );

      return new Response(null, { status: 302, headers });
    }

    if (url.pathname === "/callback") {
      const state = url.searchParams.get("state");
      const cookie = request.headers.get("Cookie") || "";
      const savedState = cookie.match(/(?:^|;\s*)tt_state=([^;]+)/)?.[1];

      if (!state || !savedState || state !== savedState) {
        return new Response("OAuth state verification failed", { status: 400 });
      }

      const code = url.searchParams.get("code");

      if (!code) {
        return new Response("Authorization code missing", { status: 400 });
      }

      if (!env.TIKTOK_CLIENT_KEY || !env.TIKTOK_CLIENT_SECRET) {
        return new Response("Missing TikTok credentials", { status: 500 });
      }

      const tokenResponse = await fetch(
        "https://open.tiktokapis.com/v2/oauth/token/",
        {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded"
          },
          body: new URLSearchParams({
            client_key: env.TIKTOK_CLIENT_KEY,
            client_secret: env.TIKTOK_CLIENT_SECRET,
            code,
            grant_type: "authorization_code",
            redirect_uri: `${url.origin}/callback`
          })
        }
      );

      const result = await tokenResponse.json();

      if (!tokenResponse.ok || result.error) {
        return Response.json(
          { error: "Token exchange failed", details: result },
          { status: 400 }
        );
      }

      return new Response(
        "TikTok authentication succeeded. Token received. Do not share this page.",
        { headers: { "Content-Type": "text/plain; charset=utf-8" } }
      );
    }

    return new Response("Not found", { status: 404 });
  }
};
