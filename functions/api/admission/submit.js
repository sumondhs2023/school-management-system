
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

export async function onRequestPost({ request, env }) {
  try {
    if (!env.DB) {
      return json({
        success: false,
        message: "Database connection পাওয়া যায়নি।"
      }, 500);
    }

    const data = await request.json();

    const applicationId = clean(data.application_id);
    const accountId = Number(data.payment_account_id);
    const provider = clean(data.provider).toLowerCase();
    const transactionId = clean(data.transaction_id).toUpperCase();

    if (!applicationId || !Number.isInteger(accountId) ||
        accountId <= 0 || !transactionId) {
      return json({
        success: false,
        message: "সব তথ্য সঠিকভাবে পূরণ করুন।"
      }, 400);
    }

    if (!["bkash", "nagad", "rocket"].includes(provider)) {
      return json({
        success: false,
        message: "Payment provider সঠিক নয়।"
      }, 400);
    }

    if (!/^[A-Z0-9-]{6,60}$/.test(transactionId)) {
      return json({
        success: false,
        message: "Transaction ID সঠিক নয়।"
      }, 400);
    }

    // Application যাচাই
    const admission = await env.DB.prepare(`
      SELECT
        application_id,
        school_id,
        payment_status,
        payment_amount
      FROM admissions
      WHERE application_id = ?
      LIMIT 1
    `).bind(applicationId).first();

    if (!admission) {
      return json({
        success: false,
        message: "আবেদনটি পাওয়া যায়নি।"
      }, 404);
    }

    if (!admission.school_id) {
      return json({
        success: false,
        message: "আবেদনের স্কুল তথ্য পাওয়া যায়নি।"
      }, 400);
    }

    if (admission.payment_status === "paid") {
      return json({
        success: false,
        message: "এই আবেদনের পেমেন্ট ইতোমধ্যে সম্পন্ন হয়েছে।"
      }, 409);
    }

    const amount = Number(admission.payment_amount);

    if (!Number.isSafeInteger(amount) || amount <= 0) {
      return json({
        success: false,
        message: "আবেদনের পেমেন্টের পরিমাণ সঠিক নয়।"
      }, 400);
    }

    // School payment account যাচাই
    const account = await env.DB.prepare(`
      SELECT id, school_id, provider, account_number
      FROM school_payment_accounts
      WHERE id = ?
        AND school_id = ?
        AND is_active = 1
      LIMIT 1
    `).bind(accountId, admission.school_id).first();

    if (!account) {
      return json({
        success: false,
        message: "নির্বাচিত পেমেন্ট নম্বরটি সক্রিয় নয়।"
      }, 400);
    }

    if (account.provider !== provider) {
      return json({
        success: false,
        message: "Payment provider এবং নম্বর মিলছে না।"
      }, 400);
    }

    // আগের Pending payment থাকলে নতুন submission বন্ধ
    const previous = await env.DB.prepare(`
      SELECT id, status
      FROM payments
      WHERE application_id = ?
      ORDER BY id DESC
      LIMIT 1
    `).bind(applicationId).first();

    if (previous && previous.status !== "rejected") {
      return json({
        success: false,
        message: "আপনার পেমেন্ট ইতোমধ্যে জমা হয়েছে। যাচাইয়ের জন্য অপেক্ষা করুন।"
      }, 409);
    }

    // Duplicate Transaction ID যাচাই
    const duplicate = await env.DB.prepare(`
      SELECT id
      FROM payments
      WHERE transaction_id = ?
      LIMIT 1
    `).bind(transactionId).first();

    if (duplicate) {
      return json({
        success: false,
        message: "এই Transaction ID আগে ব্যবহার করা হয়েছে।"
      }, 409);
    }

    // Payment জমা: কখনোই Paid করা হবে না
    await env.DB.prepare(`
      INSERT INTO payments (
        application_id,
        provider,
        transaction_id,
        amount,
        currency,
        status,
        payment_account_id,
        school_id,
        submitted_by
      )
      VALUES (?, ?, ?, ?, 'BDT', 'pending', ?, ?, ?)
    `).bind(
      applicationId,
      provider,
      transactionId,
      amount,
      accountId,
      admission.school_id,
      applicationId
    ).run();

    // Admission payment status Pending
    await env.DB.prepare(`
      UPDATE admissions
      SET payment_status = 'pending'
      WHERE application_id = ?
        AND school_id = ?
        AND payment_status != 'paid'
    `).bind(
      applicationId,
      admission.school_id
    ).run();

    return json({
      success: true,
      message: "পেমেন্ট তথ্য সফলভাবে জমা হয়েছে। স্কুল কর্তৃপক্ষ যাচাই করবেন।",
      payment: {
        application_id: applicationId,
        provider,
        transaction_id: transactionId,
        amount,
        status: "pending"
      }
    });

  } catch (error) {
    if (
      error.message &&
      error.message.toLowerCase().includes("unique")
    ) {
      return json({
        success: false,
        message: "এই Transaction ID আগে ব্যবহার করা হয়েছে।"
      }, 409);
    }

    return json({
      success: false,
      message: "পেমেন্ট জমা দেওয়া যায়নি। আবার চেষ্টা করুন।"
    }, 500);
  }
}
