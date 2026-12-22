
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

function json(data, status = 200) {
  return Response.json(data, { status });
}

function normalizeMobile(value) {
  let mobile = String(value || "").replace(/[\s-]/g, "");

  if (/^01[3-9]\d{8}$/.test(mobile)) mobile = "+88" + mobile;
  else if (/^8801[3-9]\d{8}$/.test(mobile)) mobile = "+" + mobile;

  return /^\+8801[3-9]\d{8}$/.test(mobile) ? mobile : null;
}

export async function onRequestPost({ request, env }) {
  try {
    if (!env.DB || !env.SESSION_SECRET) {
      return json({ success: false, message: "Server configuration missing." }, 500);
    }

    const session = await readSession(request, env);
    const body = await request.json();
    const mobile = normalizeMobile(body.mobile);

    if (!mobile) {
      return json({ success: false, message: "সঠিক বাংলাদেশি মোবাইল নম্বর দিন।" }, 400);
    }

    let role = "";
    let schoolId = null;

    const admin = await env.DB.prepare(
      "SELECT username, role, school_id FROM admins WHERE username = ? LIMIT 1"
    ).bind(session.username).first();

    if (admin) {
      role = admin.role || "school_admin";
      schoolId = admin.school_id ?? null;

      if (session.role !== role) {
        return json({ success: false, message: "Account permission mismatch." }, 403);
      }

      if (role === "super_admin" && schoolId !== null) {
        return json({ success: false, message: "Invalid Super Admin account." }, 403);
      }

      if (role === "school_admin") {
        const school = await env.DB.prepare(
          "SELECT id, status FROM schools WHERE id = ? LIMIT 1"
        ).bind(schoolId).first();

        if (!school || school.status !== "approved") {
          return json({ success: false, message: "স্কুল অনুমোদিত নয় বা স্থগিত।" }, 403);
        }
      }
    } else {
      const account = await env.DB.prepare(
        "SELECT username, role, school_id, status FROM portal_accounts WHERE username = ? LIMIT 1"
      ).bind(session.username).first();

      if (
        !account ||
        !["teacher", "student"].includes(account.role) ||
        account.role !== session.role ||
        account.status !== "active"
      ) {
        return json({ success: false, message: "Account permission mismatch." }, 403);
      }

      const school = await env.DB.prepare(
        "SELECT id, status FROM schools WHERE id = ? LIMIT 1"
      ).bind(account.school_id).first();

      if (!school || school.status !== "approved") {
        return json({ success: false, message: "স্কুল অনুমোদিত নয় বা স্থগিত।" }, 403);
      }

      role = account.role;
      schoolId = account.school_id;
    }

    const existing = await env.DB.prepare(
      "SELECT id FROM account_recovery_contacts WHERE username = ? AND role = ? AND school_id IS ? LIMIT 1"
    ).bind(session.username, role, schoolId).first();

    if (existing) {
      await env.DB.prepare(
        "UPDATE account_recovery_contacts SET mobile = ?, verified_at = NULL, updated_at = CURRENT_TIMESTAMP WHERE id = ?"
      ).bind(mobile, existing.id).run();
    } else {
      await env.DB.prepare(
        "INSERT INTO account_recovery_contacts (username, role, school_id, mobile, verified_at) VALUES (?, ?, ?, ?, NULL)"
      ).bind(session.username, role, schoolId, mobile).run();
    }

    return json({
      success: true,
      verified: false,
      message: "মোবাইল নম্বর সংরক্ষিত হয়েছে। SMS Gateway যুক্ত করে OTP যাচাই না করা পর্যন্ত Recovery চালু হবে না।"
    });

  } catch (error) {
    return json({
      success: false,
      message: "সেশন শেষ হয়েছে অথবা অনুরোধটি সম্পন্ন করা যায়নি। আবার লগইন করুন।"
    }, 401);
  }
}
