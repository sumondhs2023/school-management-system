
function json(data, status = 200) {
  return Response.json(data, {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}

function clean(value) {
  return String(value ?? "").trim();
}

function base64urlToBytes(value) {
  let base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  base64 += "=".repeat((4 - base64.length % 4) % 4);

  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);

  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  return bytes;
}

async function verifySession(request, env) {
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(/(?:^|;\s*)admin_session=([^;]+)/);

  if (!match || !env.SESSION_SECRET) return null;

  try {
    const token = decodeURIComponent(match[1]);
    const parts = token.split(".");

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

    const decoded = JSON.parse(
      new TextDecoder().decode(base64urlToBytes(payload))
    );

    const expiry = Number(decoded.exp);
    const expiryMs = expiry < 1000000000000
      ? expiry * 1000
      : expiry;

    if (!Number.isFinite(expiryMs) || expiryMs <= Date.now()) {
      return null;
    }

    if (!clean(decoded.username)) return null;

    return decoded;
  } catch {
    return null;
  }
}

export async function onRequestPost({ request, env }) {
  try {
    if (!env.DB || !env.SESSION_SECRET) {
      return json({
        success: false,
        message: "Server configuration পাওয়া যায়নি।"
      }, 500);
    }

    const session = await verifySession(request, env);

    if (!session) {
      return json({
        success: false,
        message: "অনুগ্রহ করে School Admin হিসেবে লগইন করুন।"
      }, 401);
    }

    const admin = await env.DB.prepare(`
      SELECT id, username, role, school_id
      FROM admins
      WHERE username = ?
      LIMIT 1
    `).bind(clean(session.username)).first();

    if (!admin || admin.role !== "school_admin" || !admin.school_id) {
      return json({
        success: false,
        message: "শুধুমাত্র School Admin এই কাজ করতে পারবেন।"
      }, 403);
    }

    const school = await env.DB.prepare(`
      SELECT id
      FROM schools
      WHERE id = ?
        AND status = 'approved'
      LIMIT 1
    `).bind(admin.school_id).first();

    if (!school) {
      return json({
        success: false,
        message: "আপনার স্কুল বর্তমানে অনুমোদিত নয়।"
      }, 403);
    }

    let body;

    try {
      body = await request.json();
    } catch {
      return json({
        success: false,
        message: "সঠিক তথ্য পাঠান।"
      }, 400);
    }

    const paymentId = Number(body.payment_id);
    const action = clean(body.action).toLowerCase();
    const rejectionReason = clean(body.rejection_reason);

    if (!Number.isSafeInteger(paymentId) || paymentId < 1) {
      return json({
        success: false,
        message: "সঠিক Payment ID দিন।"
      }, 400);
    }

    if (!["paid", "rejected"].includes(action)) {
      return json({
        success: false,
        message: "সঠিক সিদ্ধান্ত নির্বাচন করুন।"
      }, 400);
    }

    if (action === "rejected" && !rejectionReason) {
      return json({
        success: false,
        message: "পেমেন্ট বাতিলের কারণ লিখুন।"
      }, 400);
    }

    if (rejectionReason.length > 500) {
      return json({
        success: false,
        message: "বাতিলের কারণ সর্বোচ্চ ৫০০ অক্ষর হতে পারবে।"
      }, 400);
    }

    const payment = await env.DB.prepare(`
      SELECT
        p.id,
        p.application_id,
        p.amount,
        p.status,
        a.payment_amount,
        a.payment_status
      FROM payments p
      INNER JOIN admissions a
        ON a.application_id = p.application_id
      WHERE p.id = ?
        AND p.school_id = ?
        AND a.school_id = ?
      LIMIT 1
    `).bind(
      paymentId,
      admin.school_id,
      admin.school_id
    ).first();

    if (!payment) {
      return json({
        success: false,
        message: "এই পেমেন্ট আপনার স্কুলের নয় অথবা পাওয়া যায়নি।"
      }, 404);
    }

    if (payment.status !== "pending") {
      return json({
        success: false,
        message: "এই পেমেন্ট ইতোমধ্যে যাচাই করা হয়েছে।"
      }, 409);
    }

    const paymentAmount = Number(payment.amount);
    const admissionAmount = Number(payment.payment_amount);

    if (
      !Number.isSafeInteger(paymentAmount) ||
      !Number.isSafeInteger(admissionAmount) ||
      paymentAmount <= 0 ||
      paymentAmount !== admissionAmount
    ) {
      return json({
        success: false,
        message: "পেমেন্টের পরিমাণ ভর্তি ফির সঙ্গে মিলছে না।"
      }, 400);
    }

    if (clean(payment.payment_status).toLowerCase() !== "pending") {
      return json({
        success: false,
        message: "আবেদনের পেমেন্ট অবস্থা সঠিক নয়।"
      }, 409);
    }

    const results = await env.DB.batch([
      env.DB.prepare(`
        UPDATE payments
        SET
          status = ?,
          verified_at = CURRENT_TIMESTAMP,
          verified_by = ?,
          rejection_reason = ?
        WHERE id = ?
          AND school_id = ?
          AND status = 'pending'
      `).bind(
        action,
        String(admin.id),
        action === "rejected" ? rejectionReason : null,
        paymentId,
        admin.school_id
      ),

      env.DB.prepare(`
        UPDATE admissions
        SET payment_status = ?
        WHERE application_id = ?
          AND school_id = ?
          AND payment_status = 'pending'
          AND EXISTS (
            SELECT 1
            FROM payments p
            WHERE p.id = ?
              AND p.application_id = admissions.application_id
              AND p.status = ?
          )
      `).bind(
        action,
        payment.application_id,
        admin.school_id,
        paymentId,
        action
      )
    ]);

    if (
      !results[0]?.meta ||
      results[0].meta.changes !== 1 ||
      !results[1]?.meta ||
      results[1].meta.changes !== 1
    ) {
      return json({
        success: false,
        message: "পেমেন্ট আপডেট করা যায়নি। আবার যাচাই করুন।"
      }, 409);
    }

    return json({
      success: true,
      message: action === "paid"
        ? "পেমেন্ট সফলভাবে Paid করা হয়েছে।"
        : "পেমেন্ট Rejected করা হয়েছে।",
      payment_id: paymentId,
      application_id: payment.application_id,
      payment_status: action
    });

  } catch (error) {
    return json({
      success: false,
      message: "পেমেন্ট যাচাই করা যায়নি। সার্ভার সমস্যা হয়েছে।"
    }, 500);
  }
}
