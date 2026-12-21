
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

async function authorize(request, env) {
  if (!env.DB || !env.SESSION_SECRET) {
    return {
      error: json({
        success: false,
        message: "সার্ভার কনফিগারেশন পাওয়া যায়নি"
      }, 500)
    };
  }

  const session = await getSession(request, env);

  const admin = await env.DB.prepare(`
    SELECT id, username, role, school_id
    FROM admins
    WHERE username = ?
    LIMIT 1
  `).bind(session.username).first();

  if (!admin) {
    return {
      error: json({
        success: false,
        message: "অ্যাডমিন অ্যাকাউন্ট পাওয়া যায়নি"
      }, 403)
    };
  }

  const role = admin.role || "school_admin";

  if (session.role && session.role !== role) {
    return {
      error: json({
        success: false,
        message: "আবার লগইন করুন"
      }, 401)
    };
  }

  if (
    role !== "school_admin" ||
    admin.school_id === null ||
    admin.school_id === undefined
  ) {
    return {
      error: json({
        success: false,
        message: "শুধুমাত্র School Admin এই কাজ করতে পারবেন"
      }, 403)
    };
  }

  const school = await env.DB.prepare(`
    SELECT id, school_name, eiin, status
    FROM schools
    WHERE id = ?
    LIMIT 1
  `).bind(admin.school_id).first();

  if (!school || school.status !== "approved") {
    return {
      error: json({
        success: false,
        message: "আপনার স্কুল অনুমোদিত নয়"
      }, 403)
    };
  }

  return { admin, school };
}

// নিজের স্কুলের ফি দেখা
export async function onRequestGet({ request, env }) {
  try {
    const auth = await authorize(request, env);
    if (auth.error) return auth.error;

    const { school } = auth;

    const result = await env.DB.prepare(`
      SELECT
        id,
        academic_year,
        class,
        group_name,
        amount,
        updated_at
      FROM admission_fees
      WHERE school_id = ?
      ORDER BY academic_year DESC, class ASC
    `).bind(school.id).all();

    return json({
      success: true,
      school_name: school.school_name,
      eiin: school.eiin,
      fees: result.results || []
    });

  } catch (error) {
    return json({
      success: false,
      message: "লগইন সঠিক নয় অথবা Session শেষ হয়েছে। আবার লগইন করুন।"
    }, 401);
  }
}

// নিজের স্কুলের ফি নির্ধারণ বা পরিবর্তন
export async function onRequestPost({ request, env }) {
  try {
    const auth = await authorize(request, env);
    if (auth.error) return auth.error;

    const { school } = auth;

    let body;

    try {
      body = await request.json();
    } catch {
      return json({
        success: false,
        message: "সঠিক তথ্য পাঠান"
      }, 400);
    }

    const academicYear = String(body.academic_year || "").trim();
    const studentClass = String(body.class || "").trim();
    const groupName = String(body.group_name || "").trim();
    const amount = Number(body.amount);

    if (!["2027", "2028"].includes(academicYear)) {
      return json({
        success: false,
        message: "সঠিক শিক্ষাবর্ষ নির্বাচন করুন"
      }, 400);
    }

    if (!["6", "7", "8", "9"].includes(studentClass)) {
      return json({
        success: false,
        message: "সঠিক শ্রেণি নির্বাচন করুন"
      }, 400);
    }

    if (
      studentClass === "9" &&
      !["Science", "Arts", "Commerce"].includes(groupName)
    ) {
      return json({
        success: false,
        message: "নবম শ্রেণির বিভাগ নির্বাচন করুন"
      }, 400);
    }

    if (studentClass !== "9" && groupName !== "") {
      return json({
        success: false,
        message: "এই শ্রেণির জন্য বিভাগ প্রয়োজন নেই"
      }, 400);
    }

    if (
      !Number.isSafeInteger(amount) ||
      amount < 0 ||
      amount > 10000000
    ) {
      return json({
        success: false,
        message: "সঠিক ভর্তি ফি লিখুন"
      }, 400);
    }

    await env.DB.prepare(`
      INSERT INTO admission_fees (
        school_id,
        academic_year,
        class,
        group_name,
        amount
      )
      VALUES (?, ?, ?, ?, ?)

      ON CONFLICT (
        school_id,
        academic_year,
        class,
        group_name
      )
      DO UPDATE SET
        amount = excluded.amount,
        updated_at = CURRENT_TIMESTAMP
    `).bind(
      school.id,
      academicYear,
      studentClass,
      studentClass === "9" ? groupName : "",
      amount
    ).run();

    return json({
      success: true,
      message: "ভর্তি ফি সফলভাবে সংরক্ষণ হয়েছে",
      school_name: school.school_name,
      academic_year: academicYear,
      class: studentClass,
      group_name: studentClass === "9" ? groupName : "",
      amount
    });

  } catch (error) {
    return json({
      success: false,
      message: "ভর্তি ফি সংরক্ষণ করা যায়নি",
      error: error.message
    }, 500);
  }
}
