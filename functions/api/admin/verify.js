
function json(data, status = 200) {
  return Response.json(data, {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}

function base64urlToBytes(value) {
  let base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  base64 += "=".repeat((4 - base64.length % 4) % 4);

  const binary = atob(base64);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

async function getSchoolAdmin(request, env) {
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(/(?:^|;\s*)admin_session=([^;]+)/);

  if (!match || !env.SESSION_SECRET || !env.DB) {
    return null;
  }

  try {
    const token = decodeURIComponent(match[1]);
    const parts = token.split(".");

    if (parts.length !== 2) return null;

    const [payload, signature] = parts;

    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(env.SESSION_SECRET),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"]
    );

    const valid = await crypto.subtle.verify(
      "HMAC",
      key,
      base64urlToBytes(signature),
      new TextEncoder().encode(payload)
    );

    if (!valid) return null;

    const session = JSON.parse(
      new TextDecoder().decode(base64urlToBytes(payload))
    );

    if (
      !session.username ||
      !Number.isFinite(session.exp) ||
      session.exp <= Date.now() ||
      session.role !== "school_admin"
    ) {
      return null;
    }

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
      admin.school_id === null ||
      admin.school_id === undefined
    ) {
      return null;
    }

    const school = await env.DB.prepare(`
      SELECT id, school_name, eiin, status
      FROM schools
      WHERE id = ?
        AND status = 'approved'
      LIMIT 1
    `).bind(admin.school_id).first();

    if (!school) return null;

    return { admin, school };

  } catch (error) {
    return null;
  }
}

export async function onRequestGet({ request, env }) {
  if (!env.DB || !env.SESSION_SECRET) {
    return json({
      success: false,
      message: "Server configuration পাওয়া যায়নি।"
    }, 500);
  }

  const result = await getSchoolAdmin(request, env);

  if (!result) {
    return json({
      success: false,
      message: "Session পাওয়া যায়নি অথবা মেয়াদ শেষ। আবার School Admin হিসেবে লগইন করুন।"
    }, 401);
  }

  return json({
    success: true,
    role: result.admin.role,
    username: result.admin.username,
    school_id: result.school.id,
    school_name: result.school.school_name,
    eiin: result.school.eiin
  });
}
