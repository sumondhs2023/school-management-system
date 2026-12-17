
function base64urlToBytes(value) {
  let base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  base64 += "=".repeat((4 - base64.length % 4) % 4);

  const binary = atob(base64);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

async function verifySuperAdmin(request, env) {
  if (!env.DB || !env.SESSION_SECRET) return null;

  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(/(?:^|;\s*)admin_session=([^;]+)/);

  if (!match) return null;

  const parts = match[1].split(".");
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

  if (!session.username ||
      !Number.isFinite(session.exp) ||
      session.exp < Date.now()) return null;

  const admin = await env.DB.prepare(`
    SELECT id, username, role, school_id
    FROM admins
    WHERE username = ?
    LIMIT 1
  `).bind(session.username).first();

  if (!admin || admin.role !== "super_admin" ||
      admin.school_id !== null) return null;

  return admin;
}

// সকল স্কুলের তালিকা
export async function onRequestGet({ request, env }) {
  try {
    const admin = await verifySuperAdmin(request, env);

    if (!admin) {
      return Response.json({
        success: false,
        message: "Super Admin অনুমতি প্রয়োজন।"
      }, { status: 403 });
    }

    const result = await env.DB.prepare(`
      SELECT id, eiin, school_name, address, logo_url,
             head_teacher_name, contact_mobile, email,
             status, created_at
      FROM schools
      ORDER BY id DESC
    `).all();

    return Response.json({
      success: true,
      schools: result.results || []
    });

  } catch (error) {
    return Response.json({
      success: false,
      message: "স্কুলের তথ্য পাওয়া যায়নি।"
    }, { status: 500 });
  }
}

// নতুন স্কুল নিবন্ধন
export async function onRequestPost({ request, env }) {
  try {
    const admin = await verifySuperAdmin(request, env);

    if (!admin) {
      return Response.json({
        success: false,
        message: "Super Admin অনুমতি প্রয়োজন।"
      }, { status: 403 });
    }

    const data = await request.json();

    const eiin = String(data.eiin || "").trim();
    const schoolName = String(data.school_name || "").trim();
    const address = String(data.address || "").trim();
    const headTeacher = String(data.head_teacher_name || "").trim();
    const mobile = String(data.contact_mobile || "").trim();
    const email = String(data.email || "").trim();

    if (!/^\d{6}$/.test(eiin)) {
      return Response.json({
        success: false,
        message: "সঠিক ৬ সংখ্যার EIIN নম্বর দিন।"
      }, { status: 400 });
    }

    if (!schoolName || schoolName.length > 200) {
      return Response.json({
        success: false,
        message: "স্কুলের সঠিক নাম দিন।"
      }, { status: 400 });
    }

    if (address.length > 500 ||
        headTeacher.length > 150 ||
        mobile.length > 30 ||
        email.length > 150) {
      return Response.json({
        success: false,
        message: "প্রদত্ত তথ্যের দৈর্ঘ্য বেশি।"
      }, { status: 400 });
    }

    const existing = await env.DB.prepare(`
      SELECT id FROM schools WHERE eiin = ? LIMIT 1
    `).bind(eiin).first();

    if (existing) {
      return Response.json({
        success: false,
        message: "এই EIIN নম্বরে স্কুল আগে থেকেই নিবন্ধিত।"
      }, { status: 409 });
    }

    const result = await env.DB.prepare(`
      INSERT INTO schools (
        eiin, school_name, address,
        head_teacher_name, contact_mobile, email, status
      )
      VALUES (?, ?, ?, ?, ?, ?, 'pending')
    `).bind(
      eiin,
      schoolName,
      address || null,
      headTeacher || null,
      mobile || null,
      email || null
    ).run();

    return Response.json({
      success: true,
      message: "স্কুল নিবন্ধন সফল হয়েছে।",
      school_id: result.meta.last_row_id
    }, { status: 201 });

  } catch (error) {
    return Response.json({
      success: false,
      message: "স্কুল নিবন্ধন করা যায়নি।"
    }, { status: 500 });
  }
}

// স্কুল Approve / Reject
export async function onRequestPatch({ request, env }) {
  try {
    const admin = await verifySuperAdmin(request, env);

    if (!admin) {
      return Response.json({
        success: false,
        message: "Super Admin অনুমতি প্রয়োজন।"
      }, { status: 403 });
    }

    const data = await request.json();

    const schoolId = Number(data.school_id);
    const status = String(data.status || "").trim();

    if (!Number.isSafeInteger(schoolId) || schoolId < 1) {
      return Response.json({
        success: false,
        message: "সঠিক School ID দিন।"
      }, { status: 400 });
    }

    if (!["approved", "rejected"].includes(status)) {
      return Response.json({
        success: false,
        message: "সঠিক Status নির্বাচন করুন।"
      }, { status: 400 });
    }

    const result = await env.DB.prepare(`
      UPDATE schools
      SET status = ?
      WHERE id = ?
    `).bind(status, schoolId).run();

    if (!result.meta.changes) {
      return Response.json({
        success: false,
        message: "এই স্কুলটি পাওয়া যায়নি।"
      }, { status: 404 });
    }

    return Response.json({
      success: true,
      message: status === "approved"
        ? "স্কুল অনুমোদন সফল হয়েছে।"
        : "স্কুল Reject করা হয়েছে।",
      school_id: schoolId,
      status: status
    });

  } catch (error) {
    return Response.json({
      success: false,
      message: "স্কুলের Status পরিবর্তন করা যায়নি।"
    }, { status: 500 });
  }
}
