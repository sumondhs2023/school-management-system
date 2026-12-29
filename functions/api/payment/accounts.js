```javascript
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
      base64urlToBytes(parts[1]),
      new TextEncoder().encode(parts[0])
    );

    if (!valid) return null;

    const session = JSON.parse(
      new TextDecoder().decode(base64urlToBytes(parts[0]))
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

// নিজের স্কুলের Payment Account দেখা
export async function onRequestGet({ request, env }) {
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

    const result = await env.DB.prepare(`
      SELECT
        id,
        provider,
        account_name,
        account_number,
        is_active,
        created_at
      FROM school_payment_accounts
      WHERE school_id = ?
      ORDER BY id DESC
    `).bind(admin.school_id).all();

    return json({
      success: true,
      accounts: result.results || []
    });

  } catch (error) {
    return json({
      success: false,
      message: "Payment Account লোড করা যায়নি।"
    }, 500);
  }
}

// নতুন Account যোগ অথবা পুরোনো Account পরিবর্তন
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

    const provider = String(data.provider || "")
      .trim()
      .toLowerCase();

    const accountName = String(data.account_name || "").trim();

    const accountNumber = String(data.account_number || "")
      .replace(/[\s-]/g, "");

    const accountId = Number(data.account_id || 0);

    if (!["bkash", "nagad", "rocket"].includes(provider)) {
      return json({
        success: false,
        message: "সঠিক Payment Provider নির্বাচন করুন।"
      }, 400);
    }

    if (!/^(?:\+?88)?01[3-9]\d{8}$/.test(accountNumber)) {
      return json({
        success: false,
        message: "সঠিক বাংলাদেশি মোবাইল নম্বর দিন।"
      }, 400);
    }

    if (accountName.length > 100) {
      return json({
        success: false,
        message: "Account Name সর্বোচ্চ ১০০ অক্ষরের হতে পারবে।"
      }, 400);
    }

    // পুরোনো Account পরিবর্তন
    if (accountId > 0) {

      const oldAccount = await env.DB.prepare(`
        SELECT id
        FROM school_payment_accounts
        WHERE id = ?
          AND school_id = ?
        LIMIT 1
      `).bind(
        accountId,
        admin.school_id
      ).first();

      if (!oldAccount) {
        return json({
          success: false,
          message: "এই Account আপনার স্কুলের নয় অথবা পাওয়া যায়নি।"
        }, 404);
      }

      const duplicate = await env.DB.prepare(`
        SELECT id
        FROM school_payment_accounts
        WHERE school_id = ?
          AND provider = ?
          AND account_number = ?
          AND id != ?
        LIMIT 1
      `).bind(
        admin.school_id,
        provider,
        accountNumber,
        accountId
      ).first();

      if (duplicate) {
        return json({
          success: false,
          message: "এই Provider ও নম্বর আগে যোগ করা হয়েছে।"
        }, 409);
      }

      await env.DB.prepare(`
        UPDATE school_payment_accounts
        SET
          provider = ?,
          account_name = ?,
          account_number = ?
        WHERE id = ?
          AND school_id = ?
      `).bind(
        provider,
        accountName || null,
        accountNumber,
        accountId,
        admin.school_id
      ).run();

      return json({
        success: true,
        message: "Payment Account সফলভাবে পরিবর্তন হয়েছে।",
        account_id: accountId
      });
    }

    // নতুন Account যোগ
    const existing = await env.DB.prepare(`
      SELECT id
      FROM school_payment_accounts
      WHERE school_id = ?
        AND provider = ?
        AND account_number = ?
      LIMIT 1
    `).bind(
      admin.school_id,
      provider,
      accountNumber
    ).first();

    if (existing) {
      return json({
        success: false,
        message: "এই Provider ও নম্বর আগে যোগ করা হয়েছে।"
      }, 409);
    }

    const result = await env.DB.prepare(`
      INSERT INTO school_payment_accounts (
        school_id,
        provider,
        account_name,
        account_number,
        is_active
      )
      VALUES (?, ?, ?, ?, 1)
    `).bind(
      admin.school_id,
      provider,
      accountName || null,
      accountNumber
    ).run();

    return json({
      success: true,
      message: "Payment Account সফলভাবে যোগ হয়েছে।",
      account_id: result.meta.last_row_id
    });

  } catch (error) {
    if (
      error.message &&
      error.message.toLowerCase().includes("unique")
    ) {
      return json({
        success: false,
        message: "এই নম্বরটি আগে যোগ করা হয়েছে।"
      }, 409);
    }

    return json({
      success: false,
      message: "Payment Account সংরক্ষণ করা যায়নি।"
    }, 500);
  }
}
```
