
function json(data, status = 200) {
  return Response.json(data, {
    status,
    headers: { "Cache-Control": "no-store" }
  });
}

function base64urlToBytes(value) {
  let base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  base64 += "=".repeat((4 - base64.length % 4) % 4);
  const binary = atob(base64);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

function bytesToHex(bytes) {
  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

function hexToBytes(hex) {
  if (!/^[0-9a-f]{64}$/i.test(hex || "")) {
    throw new Error("Invalid encryption key");
  }

  return Uint8Array.from(
    hex.match(/.{2}/g),
    x => parseInt(x, 16)
  );
}

async function verifySignature(payload, signature, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["verify"]
  );

  return crypto.subtle.verify(
    "HMAC",
    key,
    base64urlToBytes(signature),
    new TextEncoder().encode(payload)
  );
}

async function encryptToken(token, env) {
  const keyBytes = hexToBytes(env.GOOGLE_TOKEN_ENCRYPTION_KEY);

  const key = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "AES-GCM" },
    false,
    ["encrypt"]
  );

  const iv = crypto.getRandomValues(new Uint8Array(12));

  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    new TextEncoder().encode(token)
  );

  return bytesToHex(iv) + "." +
    bytesToHex(new Uint8Array(encrypted));
}

async function getSchoolAdmin(request, env) {
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(/(?:^|;\s*)admin_session=([^;]+)/);

  if (!match) return null;

  try {
    const parts = decodeURIComponent(match[1]).split(".");
    if (parts.length !== 2) return null;

    const [payload, signature] = parts;

    if (!await verifySignature(
      payload, signature, env.SESSION_SECRET
    )) return null;

    const session = JSON.parse(
      new TextDecoder().decode(base64urlToBytes(payload))
    );

    if (
      session.role !== "school_admin" ||
      !session.username ||
      !Number.isFinite(session.exp) ||
      session.exp <= Date.now()
    ) return null;

    const admin = await env.DB.prepare(`
      SELECT id, username, role, school_id, status
      FROM admins
      WHERE username = ?
      LIMIT 1
    `).bind(session.username).first();

    if (
      !admin ||
      admin.role !== "school_admin" ||
      admin.status !== "active" ||
      admin.school_id === null
    ) return null;

    const school = await env.DB.prepare(`
      SELECT id, status
      FROM schools
      WHERE id = ? AND status = 'approved'
      LIMIT 1
    `).bind(admin.school_id).first();

    if (!school) return null;

    return { admin, school };
  } catch {
    return null;
  }
}

function redirectToDashboard(request, result) {
  const url = new URL("/school-admin.html", request.url);
  url.searchParams.set("google_drive", result);
  return Response.redirect(url.toString(), 302);
}

export async function onRequestGet({ request, env }) {
  try {
    if (
      !env.DB ||
      !env.SESSION_SECRET ||
      !env.GOOGLE_CLIENT_ID ||
      !env.GOOGLE_CLIENT_SECRET ||
      !env.GOOGLE_TOKEN_ENCRYPTION_KEY
    ) {
      return json({
        success: false,
        message: "Google Drive server configuration missing."
      }, 500);
    }

    const url = new URL(request.url);
    const code = url.searchParams.get("code");
    const state = url.searchParams.get("state");

    if (!code || !state) {
      return redirectToDashboard(request, "failed");
    }

    const adminResult = await getSchoolAdmin(request, env);

    if (!adminResult) {
      return redirectToDashboard(request, "login_required");
    }

    const stateParts = state.split(".");

    if (stateParts.length !== 2) {
      return redirectToDashboard(request, "invalid_state");
    }

    const [statePayload, stateSignature] = stateParts;

    if (!await verifySignature(
      statePayload,
      stateSignature,
      env.SESSION_SECRET
    )) {
      return redirectToDashboard(request, "invalid_state");
    }

    const stateData = JSON.parse(
      new TextDecoder().decode(base64urlToBytes(statePayload))
    );

    const cookie = request.headers.get("Cookie") || "";
    const nonceMatch = cookie.match(
      /(?:^|;\s*)gdrive_oauth_nonce=([^;]+)/
    );

    if (
      !nonceMatch ||
      decodeURIComponent(nonceMatch[1]) !== stateData.nonce ||
      stateData.school_id !== adminResult.school.id ||
      stateData.username !== adminResult.admin.username ||
      !Number.isFinite(stateData.exp) ||
      stateData.exp <= Date.now()
    ) {
      return redirectToDashboard(request, "invalid_state");
    }

    const redirectUri =
      new URL("/api/google-drive/callback", request.url).toString();

    const tokenResponse = await fetch(
      "https://oauth2.googleapis.com/token",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded"
        },
        body: new URLSearchParams({
          code,
          client_id: env.GOOGLE_CLIENT_ID,
          client_secret: env.GOOGLE_CLIENT_SECRET,
          redirect_uri: redirectUri,
          grant_type: "authorization_code"
        })
      }
    );

    const tokens = await tokenResponse.json();

    if (!tokenResponse.ok || !tokens.refresh_token) {
      return redirectToDashboard(request, "token_failed");
    }

    const encryptedToken = await encryptToken(
      tokens.refresh_token,
      env
    );

    let googleEmail = null;

    if (tokens.access_token) {
      const userResponse = await fetch(
        "https://www.googleapis.com/oauth2/v2/userinfo",
        {
          headers: {
            Authorization: `Bearer ${tokens.access_token}`
          }
        }
      );

      if (userResponse.ok) {
        const userData = await userResponse.json();
        googleEmail = userData.email || null;
      }
    }

    await env.DB.prepare(`
      INSERT INTO google_drive_connections (
        school_id,
        google_email,
        refresh_token_encrypted,
        updated_at
      )
      VALUES (?, ?, ?, CURRENT_TIMESTAMP)
      ON CONFLICT(school_id) DO UPDATE SET
        google_email = excluded.google_email,
        refresh_token_encrypted = excluded.refresh_token_encrypted,
        updated_at = CURRENT_TIMESTAMP
    `).bind(
      adminResult.school.id,
      googleEmail,
      encryptedToken
    ).run();

    return redirectToDashboard(request, "connected");

  } catch (error) {
    return json({
      success: false,
      message: "Google Drive connection failed."
    }, 500);
  }
}
