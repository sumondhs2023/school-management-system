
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

async function getData(request) {
  try {
    return await request.json();
  } catch {
    return {};
  }
}

// স্কুলের তালিকা দেখানো
export async function onRequestGet({ request, env }) {
  try {
    const admin = await verifySuperAdmin(request, env);
    if (!admin) {
      return errorResponse("Super Admin অনুমতি প্রয়োজন।", 403);
    }

    const result = await env.DB.prepare(`
      SELECT
        id, eiin, school_name, address, logo_url,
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
    return errorResponse("স্কুলের তালিকা পাওয়া যায়নি।", 500);
  }
}

// নতুন স্কুল নিবন্ধন
export async function onRequestPost({ request, env }) {
  try {
    const admin = await verifySuperAdmin(request, env);
    if (!admin) {
      return errorResponse("Super Admin অনুমতি প্রয়োজন।", 403);
    }

    const data = await getData(request);

    const eiin = String(data.eiin || "").trim();
    const schoolName = String(data.school_name || "").trim();
    const address = String(data.address || "").trim();

    if (!/^\d{6}$/.test(eiin)) {
      return errorResponse("EIIN অবশ্যই ৬ সংখ্যার হতে হবে।");
    }

    if (!schoolName || !address) {
      return errorResponse("স্কুলের নাম ও ঠিকানা দিতে হবে।");
    }

    const existing = await env.DB.prepare(`
      SELECT id FROM schools WHERE eiin = ? LIMIT 1
    `).bind(eiin).first();

    if (existing) {
      return errorResponse("এই EIIN দিয়ে স্কুল আগে নিবন্ধিত হয়েছে।", 409);
    }

    const result = await env.DB.prepare(`
      INSERT INTO schools (
        eiin, school_name, address, logo_url,
        head_teacher_name, contact_mobile, email, status
      )
      VALUES (?, ?, ?, ?, ?, ?, ?, 'pending')
    `).bind(
      eiin,
      schoolName,
      address,
      String(data.logo_url || "").trim(),
      String(data.head_teacher_name || "").trim(),
      String(data.contact_mobile || "").trim(),
      String(data.email || "").trim()
    ).run();

    return Response.json({
      success: true,
      message: "স্কুল নিবন্ধন সফল হয়েছে।",
      id: result.meta.last_row_id
    }, { status: 201 });

  } catch (error) {
    return errorResponse("স্কুল নিবন্ধন করা যায়নি।", 500);
  }
}

// স্কুলের অবস্থা পরিবর্তন
export async function onRequestPatch({ request, env }) {
  try {
    const admin = await verifySuperAdmin(request, env);
    if (!admin) {
      return errorResponse("Super Admin অনুমতি প্রয়োজন।", 403);
    }

    const data = await getData(request);
    const id = Number(data.id || data.school_id);
    const status = String(data.status || "").trim();

    const allowed = [
      "pending",
      "approved",
      "rejected",
      "suspended",
      "temporarily_closed"
    ];

    if (!Number.isSafeInteger(id) || id < 1) {
      return errorResponse("সঠিক স্কুল নির্বাচন করুন।");
    }

    if (!allowed.includes(status)) {
      return errorResponse("সঠিক Status নির্বাচন করুন।");
    }

    const result = await env.DB.prepare(`
      UPDATE schools SET status = ? WHERE id = ?
    `).bind(status, id).run();

    if (!result.meta.changes) {
      return errorResponse("স্কুলটি পাওয়া যায়নি।", 404);
    }

    return Response.json({
      success: true,
      message: "স্কুলের অবস্থা পরিবর্তন হয়েছে।"
    });

  } catch (error) {
    return errorResponse("Status পরিবর্তন করা যায়নি।", 500);
  }
}

// স্কুলের তথ্য সম্পাদনা
export async function onRequestPut({ request, env }) {
  try {
    const admin = await verifySuperAdmin(request, env);
    if (!admin) {
      return errorResponse("Super Admin অনুমতি প্রয়োজন।", 403);
    }

    const data = await getData(request);
    const id = Number(data.id || data.school_id);

    if (!Number.isSafeInteger(id) || id < 1) {
      return errorResponse("সঠিক স্কুল নির্বাচন করুন।");
    }

    const eiin = String(data.eiin || "").trim();
    const schoolName = String(data.school_name || "").trim();
    const address = String(data.address || "").trim();

    if (!/^\d{6}$/.test(eiin)) {
      return errorResponse("EIIN অবশ্যই ৬ সংখ্যার হতে হবে।");
    }

    if (!schoolName || !address) {
      return errorResponse("স্কুলের নাম ও ঠিকানা দিতে হবে।");
    }

    const duplicate = await env.DB.prepare(`
      SELECT id FROM schools
      WHERE eiin = ? AND id != ?
      LIMIT 1
    `).bind(eiin, id).first();

    if (duplicate) {
      return errorResponse("এই EIIN অন্য একটি স্কুল ব্যবহার করছে।", 409);
    }

    const result = await env.DB.prepare(`
      UPDATE schools SET
        eiin = ?,
        school_name = ?,
        address = ?,
        logo_url = ?,
        head_teacher_name = ?,
        contact_mobile = ?,
        email = ?
      WHERE id = ?
    `).bind(
      eiin,
      schoolName,
      address,
      String(data.logo_url || "").trim(),
      String(data.head_teacher_name || "").trim(),
      String(data.contact_mobile || "").trim(),
      String(data.email || "").trim(),
      id
    ).run();

    if (!result.meta.changes) {
      return errorResponse("স্কুলটি পাওয়া যায়নি।", 404);
    }

    return Response.json({
      success: true,
      message: "স্কুলের তথ্য আপডেট হয়েছে।"
    });

  } catch (error) {
    return errorResponse("স্কুলের তথ্য আপডেট করা যায়নি।", 500);
  }
}

// স্কুল মুছে ফেলা
export async function onRequestDelete({ request, env }) {
  try {
    const admin = await verifySuperAdmin(request, env);
    if (!admin) {
      return errorResponse("Super Admin অনুমতি প্রয়োজন।", 403);
    }

    const data = await getData(request);
    const id = Number(data.id || data.school_id);

    if (!Number.isSafeInteger(id) || id < 1) {
      return errorResponse("সঠিক স্কুল নির্বাচন করুন।");
    }

    const school = await env.DB.prepare(`
      SELECT id FROM schools WHERE id = ? LIMIT 1
    `).bind(id).first();

    if (!school) {
      return errorResponse("স্কুলটি পাওয়া যায়নি।", 404);
    }

    const linkedAdmin = await env.DB.prepare(`
      SELECT id FROM admins WHERE school_id = ? LIMIT 1
    `).bind(id).first();

    if (linkedAdmin) {
      return errorResponse(
        "এই স্কুলের সঙ্গে Admin অ্যাকাউন্ট যুক্ত আছে। আগে সেটি সমাধান করুন।",
        409
      );
    }

    await env.DB.prepare(`
      DELETE FROM schools WHERE id = ?
    `).bind(id).run();

    return Response.json({
      success: true,
      message: "স্কুল মুছে ফেলা হয়েছে।"
    });

  } catch (error) {
    return errorResponse("স্কুল মুছে ফেলা যায়নি।", 500);
  }
}
