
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

  if (!match || !env.SESSION_SECRET || !env.DB) {
    return null;
  }

  try {
    const token = decodeURIComponent(match[1]);
    const parts = token.split(".");

    if (parts.length !== 2) return null;

    const [payload, signature] = parts;

    const payloadBytes = base64urlToBytes(payload);
    const signatureBytes = base64urlToBytes(signature);

    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(env.SESSION_SECRET),
      {
        name: "HMAC",
        hash: "SHA-256"
      },
      false,
      ["verify"]
    );

    const valid = await crypto.subtle.verify(
      "HMAC",
      key,
      signatureBytes,
      new TextEncoder().encode(payload)
    );

    if (!valid) return null;

    const session = JSON.parse(
      new TextDecoder().decode(payloadBytes)
    );

    const expiry = Number(session.exp);
    const expiryMs = expiry < 1000000000000
      ? expiry * 1000
      : expiry;

    if (
      !cleanUsername(session.username) ||
      !Number.isFinite(expiryMs) ||
      expiryMs <= Date.now()
    ) {
      return null;
    }

    const admin = await env.DB.prepare(`
      SELECT username, role, school_id
      FROM admins
      WHERE username = ?
      LIMIT 1
    `).bind(String(session.username).trim()).first();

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

function cleanUsername(value) {
  return typeof value === "string" && value.trim().length > 0;
}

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
        message: "অনুমতি নেই। আবার School Admin হিসেবে লগইন করুন।"
      }, 401);
    }

    const url = new URL(request.url);

    const status = String(
      url.searchParams.get("status") || "all"
    ).trim().toLowerCase();

    const allowedStatuses = [
      "all",
      "pending",
      "paid",
      "rejected"
    ];

    if (!allowedStatuses.includes(status)) {
      return json({
        success: false,
        message: "সঠিক Payment Status নির্বাচন করুন।"
      }, 400);
    }

    const rawLimit = url.searchParams.get("limit");
    const rawOffset = url.searchParams.get("offset");

    const requestedLimit = rawLimit === null
      ? 100
      : Number(rawLimit);

    const requestedOffset = rawOffset === null
      ? 0
      : Number(rawOffset);

    if (
      !Number.isInteger(requestedLimit) ||
      requestedLimit < 1 ||
      requestedLimit > 200
    ) {
      return json({
        success: false,
        message: "Limit ১ থেকে ২০০-এর মধ্যে হতে হবে।"
      }, 400);
    }

    if (
      !Number.isInteger(requestedOffset) ||
      requestedOffset < 0
    ) {
      return json({
        success: false,
        message: "সঠিক Offset দিন।"
      }, 400);
    }

    const limit = requestedLimit;
    const offset = requestedOffset;

    let query = `
      SELECT
        p.id AS payment_id,
        p.application_id,
        p.provider,
        p.transaction_id,
        p.amount,
        p.currency,
        p.status AS payment_status,
        p.created_at AS submitted_at,
        p.verified_at,
        p.rejection_reason,
        p.payment_account_id,

        a.student_name,
        a.academic_year,
        a.class,
        a.group_name,
        a.status AS admission_status,
        a.payment_status AS admission_payment_status,
        a.payment_amount,

        spa.account_name,
        spa.account_number

      FROM payments p

      INNER JOIN admissions a
        ON a.application_id = p.application_id
        AND a.school_id = p.school_id

      LEFT JOIN school_payment_accounts spa
        ON spa.id = p.payment_account_id
        AND spa.school_id = p.school_id

      WHERE p.school_id = ?
    `;

    const bindings = [admin.school_id];

    if (status !== "all") {
      query += ` AND p.status = ?`;
      bindings.push(status);
    }

    query += `
      ORDER BY
        CASE p.status
          WHEN 'pending' THEN 1
          WHEN 'paid' THEN 2
          WHEN 'rejected' THEN 3
          ELSE 4
        END,
        p.created_at DESC,
        p.id DESC

      LIMIT ? OFFSET ?
    `;

    bindings.push(limit, offset);

    const result = await env.DB.prepare(query)
      .bind(...bindings)
      .all();

    const countResult = await env.DB.prepare(`
      SELECT
        COUNT(*) AS total,

        SUM(
          CASE WHEN status = 'pending'
          THEN 1 ELSE 0 END
        ) AS pending,

        SUM(
          CASE WHEN status = 'paid'
          THEN 1 ELSE 0 END
        ) AS paid,

        SUM(
          CASE WHEN status = 'rejected'
          THEN 1 ELSE 0 END
        ) AS rejected

      FROM payments
      WHERE school_id = ?
    `).bind(admin.school_id).first();

    return json({
      success: true,
      message: "Payment List পাওয়া গেছে.",

      school_id: admin.school_id,

      summary: {
        total: Number(countResult?.total || 0),
        pending: Number(countResult?.pending || 0),
        paid: Number(countResult?.paid || 0),
        rejected: Number(countResult?.rejected || 0)
      },

      pagination: {
        limit,
        offset,
        returned: result.results?.length || 0
      },

      payments: result.results || []
    });

  } catch (error) {
    return json({
      success: false,
      message: "Payment List লোড করতে সমস্যা হয়েছে।"
    }, 500);
  }
}
