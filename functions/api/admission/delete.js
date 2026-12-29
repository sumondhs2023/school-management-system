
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

function response(message, status) {
  return Response.json(
    { success: false, message },
    {
      status,
      headers: { "Cache-Control": "no-store" }
    }
  );
}

export async function onRequestPost({ request, env }) {
  try {
    if (!env.DB || !env.SESSION_SECRET) {
      return response("সার্ভার কনফিগারেশন পাওয়া যায়নি।", 500);
    }

    const session = await getSession(request, env);

    const admin = await env.DB.prepare(`
      SELECT id, username, role, school_id
      FROM admins
      WHERE username = ?
      LIMIT 1
    `).bind(session.username).first();

    if (!admin || admin.role !== "school_admin") {
      return response(
        "শুধুমাত্র School Admin এই কাজ করতে পারবেন।",
        403
      );
    }

    if (session.role && session.role !== admin.role) {
      return response("আবার লগইন করুন।", 401);
    }

    if (
      admin.school_id === null ||
      admin.school_id === undefined
    ) {
      return response(
        "আপনার সঙ্গে কোনো স্কুল যুক্ত নেই।",
        403
      );
    }

    const school = await env.DB.prepare(`
      SELECT id, status
      FROM schools
      WHERE id = ?
      LIMIT 1
    `).bind(admin.school_id).first();

    if (!school || school.status !== "approved") {
      return response("আপনার স্কুল অনুমোদিত নয়।", 403);
    }

    let body;

    try {
      body = await request.json();
    } catch {
      return response("সঠিক আবেদন তথ্য পাঠান।", 400);
    }

    const id = Number(body.id);

    if (!Number.isSafeInteger(id) || id <= 0) {
      return response("সঠিক আবেদন নির্বাচন করুন।", 400);
    }

    const application = await env.DB.prepare(`
      SELECT id, payment_status
      FROM admissions
      WHERE id = ?
      AND school_id = ?
      LIMIT 1
    `).bind(id, admin.school_id).first();

    if (!application) {
      return response("আবেদনটি পাওয়া যায়নি।", 404);
    }

    const paymentStatus = String(
      application.payment_status || "unpaid"
    ).trim().toLowerCase();

    if (paymentStatus === "paid") {
      return response(
        "Paid আবেদন Delete করা যাবে না।",
        403
      );
    }

    const result = await env.DB.prepare(`
      DELETE FROM admissions
      WHERE id = ?
      AND school_id = ?
      AND LOWER(TRIM(COALESCE(payment_status, 'unpaid'))) != 'paid'
    `).bind(id, admin.school_id).run();

    if (!result.meta || result.meta.changes !== 1) {
      return response(
        "আবেদন Delete করা যায়নি। আবার চেষ্টা করুন।",
        409
      );
    }

    return Response.json({
      success: true,
      message: "Unpaid আবেদন সফলভাবে Delete হয়েছে।"
    }, {
      headers: { "Cache-Control": "no-store" }
    });

  } catch (error) {
    return response(
      "Session শেষ হয়েছে অথবা সার্ভারে সমস্যা হয়েছে। আবার লগইন করুন।",
      401
    );
  }
}
