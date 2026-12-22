
const GOOGLE_SCRIPT_URL =
  "https://script.google.com/macros/s/AKfycbzELEFkM4PeUflJywElhNrcdKqTr-d2jBJmPCa-xuXNy6JAbLLOKTIg7fenHbuQeetKtw/exec";

function json(data, status = 200) {
  return Response.json(data, {
    status,
    headers: { "Cache-Control": "no-store" }
  });
}

function base64urlToBytes(value) {
  let base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  base64 += "=".repeat((4 - base64.length % 4) % 4);
  const binary = atob(base64);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

async function readSession(request, env) {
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

function normalizeMobile(value) {
  let mobile = String(value || "").replace(/[\s-]/g, "");

  if (/^01[3-9]\d{8}$/.test(mobile)) mobile = "+88" + mobile;
  else if (/^8801[3-9]\d{8}$/.test(mobile)) mobile = "+" + mobile;

  return /^\+8801[3-9]\d{8}$/.test(mobile) ? mobile : null;
}

function validEmail(value) {
  const email = String(value || "").trim().toLowerCase();
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)
    ? email
    : null;
}

async function getAccount(session, env) {
  const admin = await env.DB.prepare(
    "SELECT username, role, school_id FROM admins WHERE username = ? LIMIT 1"
  ).bind(session.username).first();

  if (admin) {
    const role = admin.role || "school_admin";
    const schoolId = admin.school_id ?? null;

    if (session.role !== role) throw new Error("Permission mismatch");

    if (role === "super_admin" && schoolId !== null) {
      throw new Error("Invalid Super Admin");
    }

    if (role === "school_admin") {
      const school = await env.DB.prepare(
        "SELECT id, status FROM schools WHERE id = ? LIMIT 1"
      ).bind(schoolId).first();

      if (!school || school.status !== "approved") {
        throw new Error("School not approved");
      }
    }

    return { role, schoolId };
  }

  const account = await env.DB.prepare(
    "SELECT username, role, school_id, status FROM portal_accounts WHERE username = ? LIMIT 1"
  ).bind(session.username).first();

  if (
    !account ||
    !["teacher", "student"].includes(account.role) ||
    account.role !== session.role ||
    account.status !== "active"
  ) {
    throw new Error("Account permission mismatch");
  }

  const school = await env.DB.prepare(
    "SELECT id, status FROM schools WHERE id = ? LIMIT 1"
  ).bind(account.school_id).first();

  if (!school || school.status !== "approved") {
    throw new Error("School not approved");
  }

  return { role: account.role, schoolId: account.school_id };
}

async function saveMobile(env, session, account, mobile) {
  const existing = await env.DB.prepare(
    "SELECT id FROM account_recovery_contacts WHERE username = ? AND role = ? AND school_id IS ? LIMIT 1"
  ).bind(session.username, account.role, account.schoolId).first();

  if (existing) {
    await env.DB.prepare(
      `UPDATE account_recovery_contacts
       SET mobile = ?, verified_at = NULL, updated_at = CURRENT_TIMESTAMP
       WHERE id = ?`
    ).bind(mobile, existing.id).run();
  } else {
    await env.DB.prepare(
      `INSERT INTO account_recovery_contacts
       (username, role, school_id, mobile, verified_at)
       VALUES (?, ?, ?, ?, NULL)`
    ).bind(session.username, account.role, account.schoolId, mobile).run();
  }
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

  if (!response.ok) throw new Error("Email service unavailable");

  return await response.json();
}

export async function onRequestPost({ request, env }) {
  try {
    if (!env.DB || !env.SESSION_SECRET) {
      return json({
        success: false,
        message: "Server configuration missing."
      }, 500);
    }

    const session = await readSession(request, env);
    const account = await getAccount(session, env);
    const body = await request.json();
    const action = String(body.action || "");

    if (action === "save_mobile") {
      const mobile = normalizeMobile(body.mobile);

      if (!mobile) {
        return json({
          success: false,
          message: "সঠিক ১১ সংখ্যার বাংলাদেশি মোবাইল নম্বর দিন।"
        }, 400);
      }

      await saveMobile(env, session, account, mobile);

      return json({
        success: true,
        message: "মোবাইল নম্বর সংরক্ষিত হয়েছে।"
      });
    }

    if (action === "send_email_otp") {
      const email = validEmail(body.email);

      if (!email) {
        return json({
          success: false,
          message: "সঠিক Gmail/Email Address দিন।"
        }, 400);
      }

      const result = await callGoogle("send_otp", email);

      return json(result, result.success ? 200 : 400);
    }

    if (action === "verify_email_otp") {
      const email = validEmail(body.email);
      const otp = String(body.otp || "").trim();

      if (!email || !/^\d{6}$/.test(otp)) {
        return json({
          success: false,
          message: "সঠিক Email এবং ৬ সংখ্যার OTP দিন।"
        }, 400);
      }

      const existing = await env.DB.prepare(
        `SELECT id FROM account_recovery_contacts
         WHERE username = ? AND role = ? AND school_id IS ?
         LIMIT 1`
      ).bind(session.username, account.role, account.schoolId).first();

      if (!existing) {
        return json({
          success: false,
          message: "আগে মোবাইল নম্বর সংরক্ষণ করুন।"
        }, 400);
      }

      const result = await callGoogle("verify_otp", email, otp);

      if (!result.success) {
        return json(result, 400);
      }

      await env.DB.prepare(
        `UPDATE account_recovery_contacts
         SET email = ?, email_verified_at = CURRENT_TIMESTAMP,
             updated_at = CURRENT_TIMESTAMP
         WHERE id = ?`
      ).bind(email, existing.id).run();

      return json({
        success: true,
        verified: true,
        message: "আপনার Email সফলভাবে যাচাই ও সংরক্ষণ হয়েছে।"
      });
    }

    return json({
      success: false,
      message: "অজানা অনুরোধ।"
    }, 400);

  } catch (error) {
    return json({
      success: false,
      message: "সেশন শেষ হয়েছে অথবা সার্ভারে সমস্যা হয়েছে। আবার লগইন করে চেষ্টা করুন।"
    }, 401);
  }
}
