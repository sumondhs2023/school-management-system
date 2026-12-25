
function base64urlToBytes(value) {
  let base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  base64 += "=".repeat((4 - base64.length % 4) % 4);
  const binary = atob(base64);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

async function getSession(request, env) {
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(/(?:^|;\s*)admin_session=([^;]+)/);

  if (!match) throw new Error("Session missing");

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
    base64urlToBytes(signature),
    new TextEncoder().encode(payload)
  );

  if (!valid) throw new Error("Invalid signature");

  const data = JSON.parse(
    new TextDecoder().decode(base64urlToBytes(payload))
  );

  if (
    !data.username ||
    !Number.isFinite(data.exp) ||
    data.exp < Date.now()
  ) {
    throw new Error("Expired session");
  }

  return data;
}

function fail(message, status = 401) {
  return Response.json(
    { success: false, message },
    { status }
  );
}

export async function onRequestGet({ request, env }) {
  try {
    if (!env.DB || !env.SESSION_SECRET) {
      return fail("Server configuration missing", 500);
    }

    const session = await getSession(request, env);

    const account = await env.DB.prepare(`
      SELECT id, username, role, school_id,
             teacher_id, student_id, status
      FROM portal_accounts
      WHERE username = ?
      LIMIT 1
    `).bind(session.username).first();

    if (!account) {
      return fail("অ্যাকাউন্ট পাওয়া যায়নি।", 401);
    }

    if (
      !["teacher", "student"].includes(account.role) ||
      session.role !== account.role
    ) {
      return fail("এই নোটিশ দেখার অনুমতি নেই।", 403);
    }

    if (
      account.status !== "active" ||
      !account.school_id
    ) {
      return fail("আপনার অ্যাকাউন্ট সক্রিয় নয়।", 403);
    }

    const school = await env.DB.prepare(`
      SELECT id, status
      FROM schools
      WHERE id = ?
      LIMIT 1
    `).bind(account.school_id).first();

    if (!school || school.status !== "approved") {
      return fail("আপনার স্কুল অনুমোদিত নয়।", 403);
    }

    if (account.role === "teacher") {
      const teacher = await env.DB.prepare(`
        SELECT id, status
        FROM teachers
        WHERE id = ? AND school_id = ?
        LIMIT 1
      `).bind(
        account.teacher_id,
        account.school_id
      ).first();

      if (!teacher || teacher.status !== "active") {
        return fail("শিক্ষক প্রোফাইল সক্রিয় নয়।", 403);
      }
    }

    if (account.role === "student") {
      const student = await env.DB.prepare(`
        SELECT id
        FROM students
        WHERE id = ? AND school_id = ?
        LIMIT 1
      `).bind(
        account.student_id,
        account.school_id
      ).first();

      if (!student) {
        return fail("শিক্ষার্থীর তথ্য পাওয়া যায়নি।", 403);
      }
    }

    const result = await env.DB.prepare(`
      SELECT
        id,
        title,
        message,
        notice_type,
        attachment_url,
        is_urgent,
        created_at
      FROM school_notices
      WHERE school_id = ?
        AND is_published = 1
      ORDER BY is_urgent DESC, id DESC
      LIMIT 100
    `).bind(account.school_id).all();

    return Response.json({
      success: true,
      role: account.role,
      notices: result.results || []
    });

  } catch (error) {
    return fail(
      "নোটিশ লোড করা যায়নি। আবার লগইন করুন।",
      401
    );
  }
}
