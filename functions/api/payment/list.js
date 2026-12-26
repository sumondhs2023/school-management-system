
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

    if (!["all", "pending", "paid", "rejected"].includes(status)) {
      return json({
        success: false,
        message: "সঠিক Payment Status নির্বাচন করুন।"
      }, 400);
    }

    const conditions = ["p.school_id = ?"];
    const values = [admin.school_id];

    if (status !== "all") {
      conditions.push("p.status = ?");
      values.push(status);
    }

    const where = conditions.join(" AND ");

    const result = await env.DB.prepare(`
      SELECT
        p.id AS payment_id,
        p.application_id,
        p.provider,
        p.transaction_id,
        p.amount,
        p.currency,
        p.status,
        p.created_at,
        p.verified_at,
        p.verified_by,
        p.rejection_reason,

        a.student_name,
        a.class,
        a.group_name,
        a.academic_year,
        a.payment_status,
        a.payment_amount,

        pa.account_name,
        pa.account_number

      FROM payments p

      INNER JOIN admissions a
        ON a.application_id = p.application_id
       AND a.school_id = p.school_id

      LEFT JOIN school_payment_accounts pa
        ON pa.id = p.payment_account_id
       AND pa.school_id = p.school_id

      WHERE ${where}

      ORDER BY
        CASE p.status
          WHEN 'pending' THEN 1
          WHEN 'paid' THEN 2
          WHEN 'rejected' THEN 3
          ELSE 4
        END,
        p.created_at DESC

      LIMIT 300
    `).bind(...values).all();

    const stats = await env.DB.prepare(`
      SELECT
        COUNT(*) AS total_payments,

        SUM(
          CASE WHEN status = 'pending'
          THEN 1 ELSE 0 END
        ) AS pending_count,

        SUM(
          CASE WHEN status = 'paid'
          THEN 1 ELSE 0 END
        ) AS paid_count,

        SUM(
          CASE WHEN status = 'rejected'
          THEN 1 ELSE 0 END
        ) AS rejected_count,

        COALESCE(
          SUM(
            CASE WHEN status = 'paid'
            THEN amount ELSE 0 END
          ),
          0
        ) AS paid_amount

      FROM payments
      WHERE school_id = ?
    `).bind(admin.school_id).first();

    return json({
      success: true,
      school_id: admin.school_id,
      filter: status,
      total: result.results?.length || 0,
      stats: {
        total_payments: Number(stats?.total_payments || 0),
        pending_count: Number(stats?.pending_count || 0),
        paid_count: Number(stats?.paid_count || 0),
        rejected_count: Number(stats?.rejected_count || 0),
        paid_amount: Number(stats?.paid_amount || 0)
      },
      payments: result.results || []
    });

  } catch (error) {
    return json({
      success: false,
      message: "পেমেন্ট তালিকা লোড করতে সমস্যা হয়েছে।"
    }, 500);
  }
}
