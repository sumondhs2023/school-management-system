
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
    {
      status,
      headers: { "Cache-Control": "no-store" }
    }
  );
}

export async function onRequestGet({ request, env }) {
  try {
    if (!env.DB || !env.SESSION_SECRET) {
      return fail("সার্ভার কনফিগারেশন পাওয়া যায়নি।", 500);
    }

    const data = await getSession(request, env);

    const admin = await env.DB.prepare(`
      SELECT id, username, role, school_id
      FROM admins
      WHERE username = ?
      LIMIT 1
    `).bind(data.username).first();

    if (!admin) {
      return fail("অ্যাডমিন অ্যাকাউন্ট পাওয়া যায়নি।", 403);
    }

    const role = admin.role || "school_admin";

    if (data.role && data.role !== role) {
      return fail("আবার লগইন করুন।", 401);
    }

    if (role !== "school_admin") {
      return fail("শুধুমাত্র School Admin এই তালিকা দেখতে পারবেন।", 403);
    }

    if (admin.school_id === null || admin.school_id === undefined) {
      return fail("আপনার সঙ্গে কোনো স্কুল যুক্ত নেই।", 403);
    }

    const school = await env.DB.prepare(`
      SELECT id, school_name, eiin, status
      FROM schools
      WHERE id = ?
      LIMIT 1
    `).bind(admin.school_id).first();

    if (!school || school.status !== "approved") {
      return fail("আপনার স্কুল অনুমোদিত নয়।", 403);
    }

    // নিজের স্কুলের সব আবেদন
    const result = await env.DB.prepare(`
      SELECT
        id,
        application_id,
        academic_year,
        class,
        group_name,
        student_name,
        application_data,
        documents,
        birth_certificate_no,
        status,
        payment_status,
        payment_amount,
        created_at
      FROM admissions
      WHERE school_id = ?
      ORDER BY rowid DESC
      LIMIT 200
    `).bind(admin.school_id).all();

    // আবেদন ও পেমেন্টের হিসাব
    const stats = await env.DB.prepare(`
      SELECT
        COUNT(*) AS total,
        SUM(CASE
          WHEN payment_status = 'paid' THEN 1
          ELSE 0
        END) AS paid_total,
        SUM(CASE
          WHEN payment_status IS NULL OR payment_status != 'paid' THEN 1
          ELSE 0
        END) AS unpaid_total,
        COALESCE(SUM(payment_amount), 0) AS total_amount,
        COALESCE(SUM(CASE
          WHEN payment_status = 'paid' THEN payment_amount
          ELSE 0
        END), 0) AS paid_amount
      FROM admissions
      WHERE school_id = ?
    `).bind(admin.school_id).first();

    return Response.json({
      success: true,
      school_id: admin.school_id,
      school_name: school.school_name,
      eiin: school.eiin,

      total: Number(stats?.total || 0),
      paid_total: Number(stats?.paid_total || 0),
      unpaid_total: Number(stats?.unpaid_total || 0),
      total_amount: Number(stats?.total_amount || 0),
      paid_amount: Number(stats?.paid_amount || 0),

      applications: result.results || []
    }, {
      headers: {
        "Cache-Control": "no-store"
      }
    });

  } catch (error) {
    return fail(
      "লগইন সঠিক নয় অথবা Session শেষ হয়েছে। আবার লগইন করুন।",
      401
    );
  }
}
