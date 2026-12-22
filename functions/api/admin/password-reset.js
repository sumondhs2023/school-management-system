const GOOGLE_SCRIPT_URL =
  "https://script.google.com/macros/s/AKfycbzELEFkM4PeUflJywElhNrcdKqTr-d2jBJmPCa-xuXNy6JAbLLOKTIg7fenHbuQeetKtw/exec";

function json(data, status = 200) {
  return Response.json(data, {
    status,
    headers: { "Cache-Control": "no-store" }
  });
}

function validUsername(value) {
  const username = String(value || "").trim();
  return username.length >= 3 && username.length <= 190
    ? username
    : null;
}

async function sendOTP(email) {
  const response = await fetch(GOOGLE_SCRIPT_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      action: "send_otp",
      email
    }),
    redirect: "follow"
  });

  if (!response.ok) throw new Error("Email service error");
  return response.json();
}

export async function onRequestPost({ request, env }) {
  try {
    if (!env.DB) {
      return json({
        success: false,
        message: "সার্ভার কনফিগারেশন সমস্যা।"
      }, 500);
    }

    const body = await request.json();
    const action = String(body.action || "");

    if (action !== "send_otp") {
      return json({
        success: false,
        message: "অবৈধ অনুরোধ।"
      }, 400);
    }

    const username = validUsername(body.username);

    if (!username) {
      return json({
        success: false,
        message: "সঠিক Username দিন।"
      }, 400);
    }

    // শুধু School Admin অ্যাকাউন্ট খুঁজবে
    const admin = await env.DB.prepare(`
      SELECT username, role, school_id
      FROM admins
      WHERE username = ?
      LIMIT 1
    `).bind(username).first();

    // অ্যাকাউন্ট না থাকলেও একই সাধারণ বার্তা দেখাবে
    const genericMessage =
      "অ্যাকাউন্ট থাকলে সংরক্ষিত যাচাইকৃত Email-এ OTP পাঠানো হবে।";

    if (!admin || (admin.role || "school_admin") !== "school_admin" ||
        admin.school_id === null || admin.school_id === undefined) {
      return json({
        success: true,
        message: genericMessage
      });
    }

    const school = await env.DB.prepare(`
      SELECT id, status
      FROM schools
      WHERE id = ?
      LIMIT 1
    `).bind(admin.school_id).first();

    if (!school || school.status !== "approved") {
      return json({
        success: true,
        message: genericMessage
      });
    }

    // আগে সংরক্ষিত এবং যাচাইকৃত Email নিতে হবে
    const contact = await env.DB.prepare(`
      SELECT email
      FROM account_recovery_contacts
      WHERE username = ?
        AND role = 'school_admin'
        AND school_id = ?
        AND email IS NOT NULL
        AND email_verified_at IS NOT NULL
      ORDER BY updated_at DESC
      LIMIT 1
    `).bind(username, admin.school_id).first();

    if (!contact || !contact.email) {
      return json({
        success: false,
        message: "এই অ্যাকাউন্টে যাচাইকৃত Recovery Email পাওয়া যায়নি।"
      }, 400);
    }

    // ৬০ সেকেন্ডের মধ্যে বারবার OTP পাঠানো বন্ধ
    const recent = await env.DB.prepare(`
      SELECT id, created_at
      FROM password_reset_tokens
      WHERE username = ?
        AND role = 'school_admin'
        AND school_id = ?
        AND created_at >= datetime('now', '-60 seconds')
      ORDER BY id DESC
      LIMIT 1
    `).bind(username, admin.school_id).first();

    if (recent) {
      return json({
        success: false,
        message: "নতুন OTP পাঠানোর আগে ৬০ সেকেন্ড অপেক্ষা করুন।"
      }, 429);
    }

    // আগের অসম্পূর্ণ Reset অনুরোধ বাতিল
    await env.DB.prepare(`
      UPDATE password_reset_tokens
      SET used_at = CURRENT_TIMESTAMP
      WHERE username = ?
        AND role = 'school_admin'
        AND school_id = ?
        AND used_at IS NULL
    `).bind(username, admin.school_id).run();

    // নতুন OTP অনুরোধের রেকর্ড
    await env.DB.prepare(`
      INSERT INTO password_reset_tokens
      (username, role, school_id, email, expires_at)
      VALUES (?, 'school_admin', ?, ?,
              datetime('now', '+5 minutes'))
    `).bind(username, admin.school_id, contact.email).run();

    const result = await sendOTP(contact.email);

    if (!result || !result.success) {
      await env.DB.prepare(`
        UPDATE password_reset_tokens
        SET used_at = CURRENT_TIMESTAMP
        WHERE username = ?
          AND role = 'school_admin'
          AND school_id = ?
          AND used_at IS NULL
      `).bind(username, admin.school_id).run();

      return json({
        success: false,
        message: "Email-এ OTP পাঠানো যায়নি। কিছুক্ষণ পর আবার চেষ্টা করুন।"
      }, 502);
    }

    return json({
      success: true,
      message: "আপনার সংরক্ষিত Recovery Email-এ OTP পাঠানো হয়েছে।"
    });

  } catch (error) {
    return json({
      success: false,
      message: "সার্ভারে সমস্যা হয়েছে। আবার চেষ্টা করুন।"
    }, 500);
  }
}