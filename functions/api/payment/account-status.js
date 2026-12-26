
function json(data, status = 200) {
  return Response.json(data, {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}

function decode(value) {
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
  if (!env.DB || !env.SESSION_SECRET) return null;

  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(/(?:^|;\s*)admin_session=([^;]+)/);

  if (!match) return null;

  try {
    const parts = match[1].split(".");
    if (parts.length !== 2) return null;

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
      decode(parts[1]),
      new TextEncoder().encode(parts[0])
    );

    if (!valid) return null;

    const session = JSON.parse(
      new TextDecoder().decode(decode(parts[0]))
    );

    if (
      !session.username ||
      !Number.isFinite(session.exp) ||
      session.exp <= Date.now()
    ) return null;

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
    ) return null;

    const school = await env.DB.prepare(`
      SELECT id
      FROM schools
      WHERE id = ?
        AND status = 'approved'
      LIMIT 1
    `).bind(admin.school_id).first();

    return school ? admin : null;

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
        message: "অনুমতি নেই। School Admin হিসেবে লগইন করুন।"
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

    const accountId = Number(data.account_id);
    const isActive = data.is_active;

    if (
      !Number.isSafeInteger(accountId) ||
      accountId <= 0
    ) {
      return json({
        success: false,
        message: "সঠিক Account ID দিন।"
      }, 400);
    }

    if (![0, 1, true, false].includes(isActive)) {
      return json({
        success: false,
        message: "সঠিক Account Status নির্বাচন করুন।"
      }, 400);
    }

    const status =
      isActive === true || isActive === 1 ? 1 : 0;

    const result = await env.DB.prepare(`
      UPDATE school_payment_accounts
      SET
        is_active = ?,
        updated_at = CURRENT_TIMESTAMP
      WHERE id = ?
        AND school_id = ?
    `).bind(
      status,
      accountId,
      admin.school_id
    ).run();

    if (!result.meta || result.meta.changes !== 1) {
      return json({
        success: false,
        message: "Account পাওয়া যায়নি অথবা পরিবর্তন হয়নি।"
      }, 404);
    }

    return json({
      success: true,
      message: status === 1
        ? "Payment Account Active করা হয়েছে।"
        : "Payment Account Inactive করা হয়েছে।",
      account_id: accountId,
      is_active: status
    });

  } catch (error) {
    return json({
      success: false,
      message: "Account Status পরিবর্তন করা যায়নি।"
    }, 500);
  }
}
