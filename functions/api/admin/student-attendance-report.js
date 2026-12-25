
function decode(value) {
  let base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  base64 += "=".repeat((4 - base64.length % 4) % 4);
  const binary = atob(base64);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

async function getSchoolAdmin(request, env) {
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(/(?:^|;\s*)admin_session=([^;]+)/);

  if (!match) throw new Error("Login required");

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
    decode(signature),
    new TextEncoder().encode(payload)
  );

  if (!valid) throw new Error("Invalid signature");

  const session = JSON.parse(
    new TextDecoder().decode(decode(payload))
  );

  if (!session.username || !Number.isFinite(session.exp) ||
      session.exp < Date.now()) {
    throw new Error("Session expired");
  }

  const admin = await env.DB.prepare(`
    SELECT id, username, role, school_id
    FROM admins
    WHERE username = ?
    LIMIT 1
  `).bind(session.username).first();

  if (!admin || admin.role !== "school_admin" || !admin.school_id) {
    throw new Error("School admin only");
  }

  if (session.role && session.role !== admin.role) {
    throw new Error("Role mismatch");
  }

  const school = await env.DB.prepare(`
    SELECT id FROM schools
    WHERE id = ? AND status = 'approved'
    LIMIT 1
  `).bind(admin.school_id).first();

  if (!school) throw new Error("School not approved");

  return admin;
}

function fail(message, status = 400) {
  return Response.json(
    { success: false, message },
    { status }
  );
}

function validDate(date) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) return false;

  const d = new Date(date + "T00:00:00Z");

  return !Number.isNaN(d.getTime()) &&
    d.toISOString().slice(0, 10) === date;
}

// হাজিরার রিপোর্ট দেখা
export async function onRequestGet({ request, env }) {
  try {
    const admin = await getSchoolAdmin(request, env);
    const url = new URL(request.url);

    const date = url.searchParams.get("date") || "";
    const className = url.searchParams.get("class") || "";
    const batchId = Number(url.searchParams.get("batch_id") || 0);

    if (!validDate(date)) {
      return fail("সঠিক তারিখ নির্বাচন করুন।");
    }

    // নির্দিষ্ট ব্যাচের শিক্ষার্থীদের তালিকা
    if (batchId > 0) {
      const batch = await env.DB.prepare(`
        SELECT *
        FROM student_attendance_batches
        WHERE id = ? AND school_id = ?
        LIMIT 1
      `).bind(batchId, admin.school_id).first();

      if (!batch) return fail("হাজিরার তথ্য পাওয়া যায়নি।", 404);

      const result = await env.DB.prepare(`
        SELECT
          r.id AS record_id,
          r.student_id,
          r.student_uid,
          r.status,
          r.remarks,
          s.student_name,
          s.class,
          s.section,
          s.group_name
        FROM student_attendance_records r
        JOIN students s
          ON s.id = r.student_id
         AND s.school_id = r.school_id
        WHERE r.batch_id = ?
          AND r.school_id = ?
        ORDER BY s.student_name
      `).bind(batchId, admin.school_id).all();

      return Response.json({
        success: true,
        batch,
        records: result.results || []
      });
    }

    // তারিখ অনুযায়ী সব ক্লাসের রিপোর্ট
    let query = `
      SELECT
        b.id AS batch_id,
        b.class_name,
        b.section,
        b.group_name,
        b.attendance_date,
        b.session,
        b.submitted_at,
        b.submitted_by_teacher_id,
        t.teacher_name,

        COUNT(r.id) AS total,
        SUM(CASE WHEN r.status = 'present' THEN 1 ELSE 0 END) AS present,
        SUM(CASE WHEN r.status = 'absent' THEN 1 ELSE 0 END) AS absent,
        SUM(CASE WHEN r.status = 'leave' THEN 1 ELSE 0 END) AS leave_count

      FROM student_attendance_batches b

      LEFT JOIN student_attendance_records r
        ON r.batch_id = b.id
       AND r.school_id = b.school_id

      LEFT JOIN teachers t
        ON t.id = b.submitted_by_teacher_id
       AND t.school_id = b.school_id

      WHERE b.school_id = ?
        AND b.attendance_date = ?
    `;

    const params = [admin.school_id, date];

    if (className) {
      query += ` AND b.class_name = ?`;
      params.push(className);
    }

    query += `
      GROUP BY b.id
      ORDER BY b.class_name, b.section, b.group_name, b.session
    `;

    const result = await env.DB.prepare(query)
      .bind(...params)
      .all();

    return Response.json({
      success: true,
      date,
      batches: result.results || []
    });

  } catch (error) {
    return fail("রিপোর্ট লোড করা যায়নি। আবার লগইন করুন।", 401);
  }
}

// ভুল হাজিরা সংশোধন
export async function onRequestPut({ request, env }) {
  try {
    const admin = await getSchoolAdmin(request, env);
    const body = await request.json();

    const recordId = Number(body.record_id);
    const status = String(body.status || "").trim();
    const remarks = String(body.remarks || "").trim();

    if (!Number.isInteger(recordId) || recordId <= 0) {
      return fail("সঠিক শিক্ষার্থী নির্বাচন করুন।");
    }

    if (!["present", "absent", "leave"].includes(status)) {
      return fail("সঠিক হাজিরার অবস্থা নির্বাচন করুন।");
    }

    const record = await env.DB.prepare(`
      SELECT r.id
      FROM student_attendance_records r
      JOIN student_attendance_batches b
        ON b.id = r.batch_id
       AND b.school_id = r.school_id
      WHERE r.id = ?
        AND r.school_id = ?
      LIMIT 1
    `).bind(recordId, admin.school_id).first();

    if (!record) {
      return fail("এই হাজিরার তথ্য পাওয়া যায়নি।", 404);
    }

    await env.DB.prepare(`
      UPDATE student_attendance_records
      SET status = ?,
          remarks = ?,
          updated_at = CURRENT_TIMESTAMP
      WHERE id = ?
        AND school_id = ?
    `).bind(
      status,
      remarks.slice(0, 500),
      recordId,
      admin.school_id
    ).run();

    return Response.json({
      success: true,
      message: "হাজিরার তথ্য সংশোধন হয়েছে।"
    });

  } catch (error) {
    return fail("হাজিরা সংশোধন করা যায়নি। আবার লগইন করুন।", 401);
  }
}
