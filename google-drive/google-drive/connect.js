
function jsonError(message, status = 400) {
  return new Response(message, {
    status,
    headers: { "Content-Type": "text/plain; charset=utf-8" }
  });
}

async function hmacSign(value, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(value)
  );

  return btoa(String.fromCharCode(...new Uint8Array(signature)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

async function verifySession(request, env) {
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(/(?:^|;\s*)admin_session=([^;]+)/);

  if (!match || !env.SESSION_SECRET) return null;

  try {
    const token = decodeURIComponent(match[1]);
    const parts = token.split(".");
    if (parts.length !== 2) return null;

    const [payload, signature] = parts;
    const expected = await hmacSign(payload, env.SESSION_SECRET);

    if (signature !== expected) return null;

    let session;
    const decoded = atob(
      payload.replace(/-/g, "+").replace(/_/g, "/") +
      "=".repeat((4 - payload.length % 4) % 4)
    );
    session = JSON.parse(decoded);

    if (!session.exp || session.exp * 1000 < Date.now()) return null;
    return session;
  } catch {
    return null;
  }
}

export async function onRequestGet({ request, env }) {
  try {
    if (!env.GOOGLE_CLIENT_ID || !env.SESSION_SECRET) {
      return jsonError("Google OAuth configuration missing.", 500);
    }

    const session = await verifySession(request, env);

    if (!session || session.role !== "school_admin" || !session.school_id) {
      return Response.redirect(
        new URL("/index.html?error=login_required", request.url).toString(),
        302
      );
    }

    const school = await env.DB.prepare(
      "SELECT id, status FROM schools WHERE id = ?"
    ).bind(session.school_id).first();

    if (!school || school.status !== "approved") {
      return jsonError("School is not approved.", 403);
    }

    const nonceBytes = crypto.getRandomValues(new Uint8Array(32));
    const nonce = btoa(String.fromCharCode(...nonceBytes))
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");

    const stateData = {
      nonce,
      school_id: session.school_id,
      username: session.username,
      exp: Math.floor(Date.now() / 1000) + 600
    };

    const statePayload = btoa(
      unescape(encodeURIComponent(JSON.stringify(stateData)))
    )
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");

    const signature = await hmacSign(statePayload, env.SESSION_SECRET);
    const state = statePayload + "." + signature;

    const redirectUri =
      new URL("/api/google-drive/callback", request.url).toString();

    const googleUrl = new URL(
      "https://accounts.google.com/o/oauth2/v2/auth"
    );

    googleUrl.searchParams.set("client_id", env.GOOGLE_CLIENT_ID);
    googleUrl.searchParams.set("redirect_uri", redirectUri);
    googleUrl.searchParams.set("response_type", "code");
    googleUrl.searchParams.set(
      "scope",
      "openid email https://www.googleapis.com/auth/drive.file"
    );
    googleUrl.searchParams.set("access_type", "offline");
    googleUrl.searchParams.set("prompt", "consent");
    googleUrl.searchParams.set("state", state);
    googleUrl.searchParams.set("include_granted_scopes", "true");

    return new Response(null, {
      status: 302,
      headers: {
        "Location": googleUrl.toString(),
        "Set-Cookie":
          "gdrive_oauth_nonce=" + nonce +
          "; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=600",
        "Cache-Control": "no-store"
      }
    });
  } catch (error) {
    return jsonError("Google Drive connection could not start.", 500);
  }
}
