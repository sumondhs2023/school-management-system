
function base64urlToBytes(value) {
  let base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  base64 += "=".repeat((4 - base64.length % 4) % 4);

  const binary = atob(base64);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

async function verifySuperAdmin(request, env) {
  if (!env.DB || !env.SESSION_SECRET) return null;

  try {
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

    if (
      !session.username ||
      !Number.isFinite(session.exp) ||
      session.exp < Date.now()
    ) return null;

    const admin = await env.DB.prepare(`
      SELECT id, username, role, school_id
      FROM admins
      WHERE username = ?
      LIMIT 1
    `).bind(session.username).first();

    if (!admin || admin.role !== "super_admin" ||
        admin.school_id !== null) return null;

    return admin;

  } catch (error) {
    return null;
  }
}

function errorResponse(message, status = 400) {
  return Response.json({
    success: false,
    message
  }, { status });
}

// সকল স্কুলের তালিকা
export async function onRequestGet({ request, env }) {
  try {
    const admin = await verifySuperAdmin(request, env);

    if (!admin) {
      return errorResponse("Super Admin অনুমতি প্রয়োজন।", 403);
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
    return errorResponse("স্কুলের তথ্য পাওয়া যায়নি।", 500);
  }
}

// নতুন স্কুল নিবন্ধন
export async function onRequestPost({ request, env }) {
  try {
    const admin = await verifySuperAdmin(request, env);

    if (!admin) {
      return errorResponse("Super Admin অনুমতি প্রয়োজন।", 403);
    }

    const data = await request.json();

    const eiin = String(data.eiin || "").trim();
    const schoolName = String(data.school_name || "").trim();
    const address = String(data.address || "").trim();
    const headTeacher = String(data.head_teacher_name || "").trim();
    const mobile = String(data.contact_mobile || "").trim();
    const email = String(data.email || "").trim();

    if (!/^\d{6}$/.test(eiin)) {
      return errorResponse("সঠিক ৬ সংখ্যার EIIN নম্বর দিন।");
    }

    if (!schoolName || schoolName.length > 200) {
      return errorResponse("স্কুলের সঠিক নাম দিন।");
    }

    if (
      address.length > 500 ||
      headTeacher.length > 150 ||
      mobile.length > 30 ||
      email.length > 150
    ) {
      return errorResponse("প্রদত্ত তথ্যের দৈর্ঘ্য বেশি।");
    }

    const existing = await env.DB.prepare(`
      SELECT id FROM schools WHERE eiin = ? LIMIT 1
    `).bind(eiin).first();

    if (existing) {
      return errorResponse(
        "এই EIIN নম্বরে স্কুল আগে থেকেই নিবন্ধিত।",
        409
      );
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
    return errorResponse("স্কুল নিবন্ধন করা যায়নি।", 500);
  }
}

// স্কুলের Status পরিবর্তন
export async function onRequestPatch({ request, env }) {
  try {
    const admin = await verifySuperAdmin(request, env);

    if (!admin) {
      return errorResponse("Super Admin অনুমতি প্রয়োজন।", 403);
    }

    const data = await request.json();
    const schoolId = Number(data.school_id);
    const status = String(data.status || "").trim();

    if (!Number.isSafeInteger(schoolId) || schoolId < 1) {
      return errorResponse("সঠিক School ID দিন।");
    }

    if (!["approved", "rejected", "suspended"].includes(status)) {
      return errorResponse("সঠিক Status নির্বাচন করুন।");
    }

    const result = await env.DB.prepare(`
      UPDATE schools
      SET status = ?
      WHERE id = ?
    `).bind(status, schoolId).run();

    if (!result.meta.changes) {
      return errorResponse("এই স্কুলটি পাওয়া যায়নি।", 404);
    }

    const messages = {
      approved: "স্কুল অনুমোদন / Activate সফল হয়েছে।",
      rejected: "স্কুলের নিবন্ধন বাতিল করা হয়েছে।",
      suspended: "স্কুল সাময়িকভাবে Suspend করা হয়েছে।"
    };

    return Response.json({
      success: true,
      message: messages[status],
      school_id: schoolId,
      status
    });

  } catch (error) {
    return errorResponse("স্কুলের Status পরিবর্তন করা যায়নি।", 500);
  }
}

// স্কুলের তথ্য Edit
export async function onRequestPut({ request, env }) {
  try {
    const admin = await verifySuperAdmin(request, env);

    if (!admin) {
      return errorResponse("Super Admin অনুমতি প্রয়োজন।", 403);
    }

    const data = await request.json();

    const schoolId = Number(data.school_id);
    const eiin = String(data.eiin || "").trim();
    const schoolName = String(data.school_name || "").trim();
    const address = String(data.address || "").trim();
    const headTeacher = String(data.head_teacher_name || "").trim();
    const mobile = String(data.contact_mobile || "").trim();
    const email = String(data.email || "").trim();

    if (!Number.isSafeInteger(schoolId) || schoolId < 1) {
      return errorResponse("সঠিক School ID দিন।");
    }

    if (!/^\d{6}$/.test(eiin)) {
      return errorResponse("সঠিক ৬ সংখ্যার EIIN নম্বর দিন।");
    }

    if (!schoolName || schoolName.length > 200) {
      return errorResponse("স্কুলের সঠিক নাম দিন।");
    }

    if (
      address.length > 500 ||
      headTeacher.length > 150 ||
      mobile.length > 30 ||
      email.length > 150
    ) {
      return errorResponse("প্রদত্ত তথ্যের দৈর্ঘ্য বেশি।");
    }

    const school = await env.DB.prepare(`
      SELECT id FROM schools WHERE id = ? LIMIT 1
    `).bind(schoolId).first();

    if (!school) {
      return errorResponse("স্কুলটি পাওয়া যায়নি।", 404);
    }

    const duplicate = await env.DB.prepare(`
      SELECT id FROM schools
      WHERE eiin = ? AND id != ?
      LIMIT 1
    `).bind(eiin, schoolId).first();

    if (duplicate) {
      return errorResponse("এই EIIN অন্য একটি স্কুল ব্যবহার করছে।", 409);
    }

    await env.DB.prepare(`
      UPDATE schools
      SET eiin = ?,
          school_name = ?,
          address = ?,
          head_teacher_name = ?,
          contact_mobile = ?,
          email = ?
      WHERE id = ?
    `).bind(
      eiin,
      schoolName,
      address || null,
      headTeacher || null,
      mobile || null,
      email || null,
      schoolId
    ).run();

    return Response.json({
      success: true,
      message: "স্কুলের তথ্য সফলভাবে পরিবর্তন হয়েছে।",
      school_id: schoolId
    });

  } catch (error) {
    return errorResponse("স্কুলের তথ্য পরিবর্তন করা যায়নি।", 500);
  }
}

// স্কুল Delete
export async function onRequestDelete({ request, env }) {
  try {
    const admin = await verifySuperAdmin(request, env);

    if (!admin) {
      return errorResponse("Super Admin অনুমতি প্রয়োজন।", 403);
    }

    const data = await request.json();
    const schoolId = Number(data.school_id);

    if (!Number.isSafeInteger(schoolId) || schoolId < 1) {
      return errorResponse("সঠিক School ID দিন।");
    }

    const school = await env.DB.prepare(`
      SELECT id FROM schools WHERE id = ? LIMIT 1
    `).bind(schoolId).first();

    if (!school) {
      return errorResponse("স্কুলটি পাওয়া যায়নি।", 404);
    }

    const linkedAdmin = await env.DB.prepare(`
      SELECT id FROM admins
      WHERE school_id = ?
      LIMIT 1
    `).bind(schoolId).first();

    if (linkedAdmin) {
      return errorResponse(
        "এই স্কুলের সঙ্গে Admin যুক্ত আছে। আগে Admin সম্পর্ক সমাধান করতে হবে।",
        409
      );
    }

    await env.DB.prepare(`
      DELETE FROM schools WHERE id = ?
    `).bind(schoolId).run();

    return Response.json({
      success: true,
      message: "স্কুলের নিবন্ধন Delete করা হয়েছে।",
      school_id: schoolId
    });

  } catch (error) {
    return errorResponse("স্কুল Delete করা যায়নি।", 500);
  }
}
