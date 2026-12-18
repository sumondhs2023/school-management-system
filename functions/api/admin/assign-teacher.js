
function decode(value) {
  let base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  base64 += "=".repeat((4 - base64.length % 4) % 4);
  const binary = atob(base64);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

async function verifyAdmin(request, env) {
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

  const admin = await env.DB.prepare(`
    SELECT id, username, role, school_id
    FROM admins
    WHERE username = ?
    LIMIT 1
  `).bind(session.username).first();

  if (!admin || admin.role !== "school_admin" || !admin.school_id) {
    throw new Error("School admin required");
  }

  if (session.role && session.role !== admin.role) {
    throw new Error("Role mismatch");
  }

  const school = await env.DB.prepare(`
    SELECT id FROM schools
    WHERE id = ? AND status = 'approved'
  `).bind(admin.school_id).first();

  if (!school) throw new Error("School not approved");

  return admin;
}

export async function onRequestGet({ request, env }) {
  try {
    const admin = await verifyAdmin(request, env);

    const result = await env.DB.prepare(`
      SELECT a.id, a.teacher_id, a.class_name,
             a.section, a.subject_name,
             t.teacher_name
      FROM teacher_assignments a
      JOIN teachers t
        ON t.id = a.teacher_id
       AND t.school_id = a.school_id
      WHERE a.school_id = ?
      ORDER BY a.class_name, t.teacher_name
    `).bind(admin.school_id).all();

    return Response.json({
      success: true,
      assignments: result.results || []
    });
  } catch (error) {
    return Response.json({
      success: false,
      message: "অনুমতি নেই অথবা আবার লগইন করুন।"
    }, { status: 401 });
  }
}

export async function onRequestPost({ request, env }) {
  try {
    const admin = await verifyAdmin(request, env);
    const body = await request.json();

    const teacher_id = Number(body.teacher_id);
    const class_name = String(body.class_name || "").trim();
    const section = String(body.section || "").trim();
    const subject_name = String(body.subject_name || "").trim();

    if (!Number.isInteger(teacher_id) || teacher_id <= 0 ||
        !class_name || !subject_name) {
      return Response.json({
        success: false,
        message: "শিক্ষক, ক্লাস ও বিষয় দিতে হবে।"
      }, { status: 400 });
    }

    const teacher = await env.DB.prepare(`
      SELECT id FROM teachers
      WHERE id = ? AND school_id = ? AND status = 'active'
    `).bind(teacher_id, admin.school_id).first();

    if (!teacher) {
      return Response.json({
        success: false,
        message: "এই স্কুলের সক্রিয় শিক্ষক পাওয়া যায়নি।"
      }, { status: 404 });
    }

    const result = await env.DB.prepare(`
      INSERT INTO teacher_assignments
      (school_id, teacher_id, class_name, section, subject_name)
      VALUES (?, ?, ?, ?, ?)
    `).bind(
      admin.school_id,
      teacher_id,
      class_name,
      section,
      subject_name
    ).run();

    return Response.json({
      success: true,
      message: "শিক্ষকের ক্লাস ও বিষয় বরাদ্দ হয়েছে।",
      assignment_id: result.meta.last_row_id
    });

  } catch (error) {
    return Response.json({
      success: false,
      message: "বরাদ্দ করা যায়নি। তথ্য ও Admin Login যাচাই করুন।"
    }, { status: 400 });
  }
}
