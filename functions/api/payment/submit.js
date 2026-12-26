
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
        message: "Database পাওয়া যায়নি।"
      }, 500);
    }

    let body;

    try {
      body = await request.json();
    } catch {
      return json({
        success: false,
        message: "সঠিক পেমেন্ট তথ্য পাঠান।"
      }, 400);
    }

    const applicationId = clean(body.application_id);
    const accountId = Number(body.payment_account_id);
    const provider = clean(body.provider).toLowerCase();
    const transactionId = clean(body.transaction_id);

    if (!applicationId || applicationId.length > 100) {
      return json({
        success: false,
        message: "সঠিক Application ID দিন।"
      }, 400);
    }

    if (!Number.isSafeInteger(accountId) || accountId < 1) {
      return json({
        success: false,
        message: "সঠিক পেমেন্ট নম্বর নির্বাচন করুন।"
      }, 400);
    }

    if (!["bkash", "nagad", "rocket"].includes(provider)) {
      return json({
        success: false,
        message: "সঠিক পেমেন্ট মাধ্যম নির্বাচন করুন।"
      }, 400);
    }

    if (
      transactionId.length < 4 ||
      transactionId.length > 60 ||
      /[\u0000-\u001F\u007F]/.test(transactionId)
    ) {
      return json({
        success: false,
        message: "সঠিক Transaction ID লিখুন।"
      }, 400);
    }

    // Application verification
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
        message: "আবেদন পাওয়া যায়নি।"
      }, 404);
    }

    const amount = Number(admission.payment_amount);

    if (!Number.isSafeInteger(amount) || amount <= 0) {
      return json({
        success: false,
        message: "আবেদনের ভর্তি ফি সঠিক নয়।"
      }, 400);
    }

    const admissionStatus = clean(
      admission.payment_status
    ).toLowerCase();

    if (admissionStatus === "paid") {
      return json({
        success: false,
        message: "এই আবেদনের পেমেন্ট ইতোমধ্যে সম্পন্ন হয়েছে।"
      }, 409);
    }

    if (!["unpaid", "rejected"].includes(admissionStatus)) {
      return json({
        success: false,
        message: "এই আবেদনের পেমেন্ট এখন জমা দেওয়া যাবে না।"
      }, 409);
    }

    // Verify payment account belongs to the same school
    const account = await env.DB.prepare(`
      SELECT id, school_id, provider, account_number
      FROM school_payment_accounts
      WHERE id = ?
        AND school_id = ?
        AND provider = ?
        AND is_active = 1
      LIMIT 1
    `).bind(
      accountId,
      admission.school_id,
      provider
    ).first();

    if (!account) {
      return json({
        success: false,
        message: "নির্বাচিত পেমেন্ট নম্বরটি এই স্কুলের Active নম্বর নয়।"
      }, 400);
    }

    // Do not allow another pending or paid payment
    const existingPayment = await env.DB.prepare(`
      SELECT id, status
      FROM payments
      WHERE application_id = ?
        AND status IN ('pending', 'paid')
      LIMIT 1
    `).bind(applicationId).first();

    if (existingPayment) {
      return json({
        success: false,
        message: existingPayment.status === "paid"
          ? "এই আবেদনের পেমেন্ট ইতোমধ্যে সম্পন্ন হয়েছে।"
          : "এই আবেদনের পেমেন্ট তথ্য ইতোমধ্যে যাচাইয়ের জন্য জমা আছে।"
      }, 409);
    }

    // Insert payment and update admission status
    const results = await env.DB.batch([
      env.DB.prepare(`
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
        SELECT
          a.application_id,
          ?,
          ?,
          a.payment_amount,
          'BDT',
          'pending',
          ?,
          a.school_id,
          'student'
        FROM admissions a
        INNER JOIN school_payment_accounts spa
          ON spa.id = ?
          AND spa.school_id = a.school_id
          AND spa.provider = ?
          AND spa.is_active = 1
        WHERE a.application_id = ?
          AND a.payment_status IN ('unpaid', 'rejected')
          AND NOT EXISTS (
            SELECT 1
            FROM payments p
            WHERE p.application_id = a.application_id
              AND p.status IN ('pending', 'paid')
          )
      `).bind(
        provider,
        transactionId,
        accountId,
        accountId,
        provider,
        applicationId
      ),

      env.DB.prepare(`
        UPDATE admissions
        SET payment_status = 'pending'
        WHERE application_id = ?
          AND EXISTS (
            SELECT 1
            FROM payments p
            WHERE p.application_id = admissions.application_id
              AND p.transaction_id = ?
              AND p.status = 'pending'
          )
      `).bind(applicationId, transactionId)
    ]);

    if (
      !results[0]?.meta ||
      results[0].meta.changes !== 1
    ) {
      return json({
        success: false,
        message: "পেমেন্ট জমা হয়নি। আবেদন বা পেমেন্টের অবস্থা আবার যাচাই করুন।"
      }, 409);
    }

    return json({
      success: true,
      message: "পেমেন্ট তথ্য সফলভাবে জমা হয়েছে।",
      application_id: applicationId,
      transaction_id: transactionId,
      amount,
      currency: "BDT",
      provider,
      payment_status: "pending"
    }, 201);

  } catch (error) {
    if (
      String(error?.message || "").toLowerCase().includes("unique")
    ) {
      return json({
        success: false,
        message: "এই Transaction ID ইতোমধ্যে ব্যবহার করা হয়েছে।"
      }, 409);
    }

    return json({
      success: false,
      message: "পেমেন্ট জমা দেওয়া যায়নি। আবার চেষ্টা করুন।"
    }, 500);
  }
}
