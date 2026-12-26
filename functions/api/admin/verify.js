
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
  const bytes = new Uint8Array(binary.length);

  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  return bytes;
}

async function authorize(request, env) {
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(/(?:^|;\s*)admin_session=([^;]+)/);

  if (!match || !env.SESSION_SECRET) return null;

  try {
    const parts = match[1].split(".");

    if (parts.length !== 2) return null;

    const payloadBytes = base64urlToBytes(parts[0]);
    const signature = base64urlToBytes(parts[1]);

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
      signature,
      new TextEncoder().encode(parts[0])
    );

    if (!valid) return null;

    const session = JSON.parse(
      new TextDecoder().decode(payloadBytes)
    );

    if (
      !session.username ||
      !Number.isFinite(session.exp) ||
      session.exp <= Date.now()
    ) {
      return null;
    }

    const admin = await env.DB.prepare(`
      SELECT username, role, school_id
      FROM admins
      WHERE username = ?
      LIMIT 1
    `).bind(session.username).first();

    if (
      !admin ||
      admin.role !== "school_admin" ||
      !admin.school_id ||
      (session.role && session.role !== admin.role)
    ) {
      return null;
    }

    const school = await env.DB.prepare(`
      SELECT id
      FROM schools
      WHERE id = ?
        AND status = 'approved'
      LIMIT 1
    `).bind(admin.school_id).first();

    if (!school) return null;

    return admin;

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

    const admin = await authorize(request, env);

    if (!admin) {
      return json({
        success: false,
        message: "অনুমতি নেই। আবার School Admin হিসেবে লগইন করুন।"
      }, 401);
    }

    let data;

    try {
      data = await request.json();
    } catch {
      return json({
        success: false,
        message: "সঠিক JSON তথ্য পাঠান।"
      }, 400);
    }

    const paymentId = Number(data.payment_id);
    const action = String(data.action || "").trim().toLowerCase();
    const rejectionReason = String(
      data.rejection_reason || ""
    ).trim();

    if (!Number.isInteger(paymentId) || paymentId <= 0) {
      return json({
        success: false,
        message: "সঠিক Payment ID দিন।"
      }, 400);
    }

    if (!["paid", "rejected"].includes(action)) {
      return json({
        success: false,
        message: "সঠিক Verification Status নির্বাচন করুন।"
      }, 400);
    }

    if (action === "rejected" && !rejectionReason) {
      return json({
        success: false,
        message: "পেমেন্ট Reject করার কারণ লিখুন।"
      }, 400);
    }

    if (rejectionReason.length > 500) {
      return json({
        success: false,
        message: "Reject করার কারণ সর্বোচ্চ ৫০০ অক্ষরের হতে পারবে।"
      }, 400);
    }

    const payment = await env.DB.prepare(`
      SELECT
        p.id,
        p.application_id,
        p.status,
        p.amount,
        p.school_id,
        a.school_id AS admission_school_id,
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

    const submittedAmount = Number(payment.amount);
    const requiredAmount = Number(payment.payment_amount);

    if (
      !Number.isFinite(submittedAmount) ||
      !Number.isFinite(requiredAmount) ||
      submittedAmount <= 0 ||
      requiredAmount <= 0
    ) {
      return json({
        success: false,
        message: "পেমেন্টের টাকার পরিমাণ সঠিক নয়।"
      }, 400);
    }

    if (submittedAmount !== requiredAmount) {
      return json({
        success: false,
        message: "জমা দেওয়া টাকার পরিমাণ Admission Fee-এর সঙ্গে মিলছে না। পেমেন্ট Paid করা যাবে না।",
        submitted_amount: submittedAmount,
        required_amount: requiredAmount
      }, 409);
    }

    if (
      !["pending", "unpaid"].includes(
        String(payment.payment_status || "").toLowerCase()
      )
    ) {
      return json({
        success: false,
        message: "ভর্তির Payment Status যাচাইয়ের উপযোগী নয়।"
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
          AND amount = ?
      `).bind(
        action,
        admin.username,
        action === "rejected" ? rejectionReason : null,
        paymentId,
        admin.school_id,
        requiredAmount
      ),

      env.DB.prepare(`
        UPDATE admissions
        SET payment_status = ?
        WHERE application_id = ?
          AND school_id = ?
          AND payment_amount = ?
          AND EXISTS (
            SELECT 1
            FROM payments
            WHERE id = ?
              AND application_id = ?
              AND school_id = ?
              AND status = ?
              AND verified_by = ?
              AND amount = ?
          )
      `).bind(
        action,
        payment.application_id,
        admin.school_id,
        requiredAmount,
        paymentId,
        payment.application_id,
        admin.school_id,
        action,
        admin.username,
        requiredAmount
      )
    ]);

    if (
      !results ||
      !results[0] ||
      !results[1] ||
      !results[0].meta ||
      !results[1].meta ||
      results[0].meta.changes !== 1 ||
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
        : "পেমেন্ট Reject করা হয়েছে।",
      payment: {
        payment_id: paymentId,
        application_id: payment.application_id,
        amount: submittedAmount,
        status: action
      }
    });

  } catch (error) {
    return json({
      success: false,
      message: "পেমেন্ট যাচাই করতে সমস্যা হয়েছে।"
    }, 500);
  }
}
