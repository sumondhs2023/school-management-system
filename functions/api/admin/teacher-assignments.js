
function decode(value) {
  let base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  base64 += "=".repeat((4 - base64.length % 4) % 4);
  const binary = atob(base64);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

async function getAccount(request, env) {
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(/(?:^|;\s*)admin_session=([^;]+)/);
  if (!match) throw new Error("Login required");

  const parts = match[1].split(".");
  if (parts.length !== 2) throw new Error("Invalid session");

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
    decode(signature),
    new TextEncoder().encode(payload)
  );

  if (!valid) throw new Error("Invalid signature");

  const session = JSON.parse(
    new TextDecoder().decode(decode(payload))
  );

  if (!session.username || session.exp < Date.now()) {
    throw new Error("Expired session");
  }

  const account = await env.DB.prepare(`
    SELECT id, username, role, school_id, teacher_id, status
    FROM portal_accounts
    WHERE username = ?
    LIMIT 1
  `).bind(session.username).first();

  if (!account || account.role !== "teacher" ||
      account.status !== "active" || session.role !== "teacher") {
    throw new Error("Teacher only");
  }

  const school = await env.DB.prepare(`
    SELECT id FROM schools
    WHERE id = ? AND status = 'approved'
  `).bind(account.school_id).first();

  if (!school) throw new Error("School not approved");

  const teacher = await env.DB.prepare(`
    SELECT id FROM teachers
    WHERE id = ? AND school_id = ? AND status = 'active'
  `).bind(account.teacher_id, account.school_id).first();

  if (!teacher) throw new Error("Teacher not found");

  return account;
}

export async function onRequestGet({ request, env }) {
  try {
    const account = await getAccount(request, env);

    const result = await env.DB.prepare(`
      SELECT id, class_name, section, subject_name
      FROM teacher_assignments
      WHERE school_id = ? AND teacher_id = ?
      ORDER BY class_name, subject_name
    `).bind(account.school_id, account.teacher_id).all();

    return Response.json({
      success: true,
      assignments: result.results || []
    });

  } catch (error) {
    return Response.json({
      success: false,
      message: "শিক্ষক লগইন প্রয়োজন।"
    }, { status: 401 });
  }
}
