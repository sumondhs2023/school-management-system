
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

  if (!data.username || !Number.isFinite(data.exp) || data.exp < Date.now()) {
    throw new Error("Expired session");
  }

  return data;
}

function response(data, status = 200) {
  return Response.json(data, {
    status,
    headers: { "Cache-Control": "no-store" }
  });
}

export async function onRequestGet({ request, env }) {
  try {
    if (!env.DB || !env.SESSION_SECRET) {
      return response({
        success: false,
        message: "সার্ভার কনফিগারেশন পাওয়া যায়নি।"
      }, 500);
    }

    const session = await getSession(request, env);

    const admin = await env.DB.prepare(`
      SELECT id, username, role, school_id
      FROM admins
      WHERE username = ?
      LIMIT 1
    `).bind(session.username).first();

    if (!admin) {
      return response({
        success: false,
        message: "অ্যাডমিন অ্যাকাউন্ট পাওয়া যায়নি।"
      }, 403);
    }

    const role = admin.role || "school_admin";

    if (role !== "school_admin" || session.role !== role) {
      return response({
        success: false,
        message: "শুধুমাত্র School Admin এই তালিকা দেখতে পারবেন।"
      }, 403);
    }

    if (admin.school_id === null || admin.school_id === undefined) {
      return response({
        success: false,
        message: "আপনার সঙ্গে কোনো স্কুল যুক্ত নেই।"
      }, 403);
    }

    const school = await env.DB.prepare(`
      SELECT id, school_name, eiin, status
      FROM schools
      WHERE id = ?
      LIMIT 1
    `).bind(admin.school_id).first();

    if (!school || school.status !== "approved") {
      return response({
        success: false,
        message: "আপনার স্কুল অনুমোদিত নয়।"
      }, 403);
    }

    const result = await env.DB.prepare(`
      SELECT
        application_id,
        academic_year,
        class,
        group_name,
        student_name,
        status,
        payment_status,
        payment_amount
      FROM admissions
      WHERE school_id = ?
      ORDER BY rowid DESC
      LIMIT 200
    `).bind(admin.school_id).all();

    const applications = result.results || [];

    const paid = applications.filter(
      app => String(app.payment_status || "unpaid").toLowerCase() === "paid"
    );

    const unpaid = applications.filter(
      app => String(app.payment_status || "unpaid").toLowerCase() !== "paid"
    );

    const totalAmount = paid.reduce(
      (sum, app) => sum + Number(app.payment_amount || 0),
      0
    );

    return response({
      success: true,
      school_id: admin.school_id,
      school_name: school.school_name,
      eiin: school.eiin,

      total: applications.length,
      paid_total: paid.length,
      unpaid_total: unpaid.length,
      total_amount: totalAmount,

      applications: applications
    });

  } catch (error) {
    return response({
      success: false,
      message: "লগইন সঠিক নয় অথবা Session শেষ হয়েছে। আবার লগইন করুন।"
    }, 401);
  }
}
