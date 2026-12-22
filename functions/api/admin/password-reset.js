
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

function bytesToHex(bytes) {
  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

async function sha256(value) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(value)
  );
  return bytesToHex(new Uint8Array(digest));
}

async function createPasswordHash(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const iterations = 100000;

  const derived = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations,
      hash: "SHA-256"
    },
    key,
    256
  );

  return "pbkdf2$" + iterations + "$" +
    bytesToHex(salt) + "$" +
    bytesToHex(new Uint8Array(derived));
}

async function callGoogle(action, email, otp) {
  const payload = { action, email };
  if (otp) payload.otp = otp;

  const response = await fetch(GOOGLE_SCRIPT_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
    redirect: "follow"
  });

  if (!response.ok) throw new Error("Email service error");
  return response.json();
}

async function createResetToken() {
  return bytesToHex(
    crypto.getRandomValues(new Uint8Array(32))
  );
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
    const username = validUsername(body.username);

    if (!username) {
      return json({
        success: false,
        message: "সঠিক Username দিন।"
      }, 400);
    }

    const admin = await env.DB.prepare(`
      SELECT username, role, school_id
      FROM admins
      WHERE username = ?
      LIMIT 1
    `).bind(username).first();

    if (
      !admin ||
      (admin.role || "school_admin") !== "school_admin" ||
      admin.school_id === null ||
      admin.school_id === undefined
    ) {
      return json({
        success: false,
        message: "অ্যাকাউন্ট অথবা অনুরোধ যাচাই করা যায়নি।"
      }, 400);
    }

    const school = await env.DB.prepare(`
      SELECT id, status
      FROM schools
      WHERE id = ?
      LIMIT 1
    `).bind(admin.school_id).first();

    if (!school || school.status !== "approved") {
      return json({
        success: false,
        message: "অ্যাকাউন্ট অথবা অনুরোধ যাচাই করা যায়নি।"
      }, 400);
    }

    // STEP 1: Send OTP
    if (action === "send_otp") {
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
          message: "যাচাইকৃত Recovery Email পাওয়া যায়নি।"
        }, 400);
      }

      const recent = await env.DB.prepare(`
        SELECT id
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
          message: "OTP পাঠানোর আগে ৬০ সেকেন্ড অপেক্ষা করুন।"
        }, 429);
      }

      await env.DB.prepare(`
        UPDATE password_reset_tokens
        SET used_at = CURRENT_TIMESTAMP
        WHERE username = ?
          AND role = 'school_admin'
          AND school_id = ?
          AND used_at IS NULL
      `).bind(username, admin.school_id).run();

      await env.DB.prepare(`
        INSERT INTO password_reset_tokens
        (username, role, school_id, email, expires_at)
        VALUES (?, 'school_admin', ?, ?,
                datetime('now', '+5 minutes'))
      `).bind(username, admin.school_id, contact.email).run();

      const result = await callGoogle("send_otp", contact.email);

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
          message: "Email-এ OTP পাঠানো যায়নি। আবার চেষ্টা করুন।"
        }, 502);
      }

      return json({
        success: true,
        message: "সংরক্ষিত Recovery Email-এ OTP পাঠানো হয়েছে।"
      });
    }

    // STEP 2: Verify OTP
    if (action === "verify_otp") {
      const otp = String(body.otp || "").trim();

      if (!/^\d{6}$/.test(otp)) {
        return json({
          success: false,
          message: "৬ সংখ্যার OTP দিন।"
        }, 400);
      }

      const pending = await env.DB.prepare(`
        SELECT id, email, attempts
        FROM password_reset_tokens
        WHERE username = ?
          AND role = 'school_admin'
          AND school_id = ?
          AND used_at IS NULL
          AND verified_at IS NULL
          AND attempts < 5
          AND expires_at > datetime('now')
        ORDER BY id DESC
        LIMIT 1
      `).bind(username, admin.school_id).first();

      if (!pending) {
        return json({
          success: false,
          message: "OTP-এর মেয়াদ শেষ অথবা অনুরোধ পাওয়া যায়নি।"
        }, 400);
      }

      const result = await callGoogle(
        "verify_otp",
        pending.email,
        otp
      );

      if (!result || !result.success) {
        await env.DB.prepare(`
          UPDATE password_reset_tokens
          SET attempts = attempts + 1
          WHERE id = ?
        `).bind(pending.id).run();

        return json({
          success: false,
          message: "OTP সঠিক নয় অথবা মেয়াদ শেষ হয়েছে।"
        }, 400);
      }

      const resetToken = await createResetToken();
      const tokenHash = await sha256(resetToken);

      await env.DB.prepare(`
        UPDATE password_reset_tokens
        SET token_hash = ?,
            verified_at = CURRENT_TIMESTAMP,
            expires_at = datetime('now', '+10 minutes')
        WHERE id = ?
          AND used_at IS NULL
          AND verified_at IS NULL
      `).bind(tokenHash, pending.id).run();

      return json({
        success: true,
        message: "OTP যাচাই সফল হয়েছে।",
        reset_token: resetToken
      });
    }

    // STEP 3: Reset Password
    if (action === "reset_password") {
      const resetToken = String(body.reset_token || "");
      const newPassword = String(body.new_password || "");

      if (!/^[a-f0-9]{64}$/i.test(resetToken)) {
        return json({
          success: false,
          message: "Reset Token সঠিক নয়।"
        }, 400);
      }

      if (newPassword.length < 10 || newPassword.length > 128) {
        return json({
          success: false,
          message: "নতুন পাসওয়ার্ড কমপক্ষে ১০ এবং সর্বোচ্চ ১২৮ অক্ষরের হতে হবে।"
        }, 400);
      }

      const tokenHash = await sha256(resetToken);

      const record = await env.DB.prepare(`
        SELECT id
        FROM password_reset_tokens
        WHERE username = ?
          AND role = 'school_admin'
          AND school_id = ?
          AND token_hash = ?
          AND verified_at IS NOT NULL
          AND used_at IS NULL
          AND expires_at > datetime('now')
        ORDER BY id DESC
        LIMIT 1
      `).bind(username, admin.school_id, tokenHash).first();

      if (!record) {
        return json({
          success: false,
          message: "Reset Token-এর মেয়াদ শেষ অথবা Token সঠিক নয়।"
        }, 400);
      }

      // Token একবারই ব্যবহার করা যাবে
      const consumed = await env.DB.prepare(`
        UPDATE password_reset_tokens
        SET used_at = CURRENT_TIMESTAMP
        WHERE id = ?
          AND token_hash = ?
          AND used_at IS NULL
          AND expires_at > datetime('now')
      `).bind(record.id, tokenHash).run();

      if (!consumed.meta || consumed.meta.changes !== 1) {
        return json({
          success: false,
          message: "এই Reset Token ইতিমধ্যে ব্যবহার করা হয়েছে।"
        }, 400);
      }

      const passwordHash = await createPasswordHash(newPassword);

      const updated = await env.DB.prepare(`
        UPDATE admins
        SET password_hash = ?
        WHERE username = ?
          AND role = 'school_admin'
          AND school_id = ?
      `).bind(
        passwordHash,
        username,
        admin.school_id
      ).run();

      if (!updated.meta || updated.meta.changes !== 1) {
        return json({
          success: false,
          message: "পাসওয়ার্ড পরিবর্তন করা যায়নি। নতুন করে Recovery চেষ্টা করুন।"
        }, 500);
      }

      return json({
        success: true,
        message: "আপনার পাসওয়ার্ড সফলভাবে পরিবর্তন হয়েছে। এখন নতুন পাসওয়ার্ড দিয়ে লগইন করুন।"
      });
    }

    return json({
      success: false,
      message: "অবৈধ অনুরোধ।"
    }, 400);

  } catch (error) {
    return json({
      success: false,
      message: "সার্ভারে সমস্যা হয়েছে। আবার চেষ্টা করুন।"
    }, 500);
  }
}
