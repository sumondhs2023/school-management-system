
function base64urlToBytes(value) {
  let base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  base64 += "=".repeat((4 - base64.length % 4) % 4);
  const binary = atob(base64);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

async function getSession(request, env) {
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(/(?:^|;\s*)admin_session=([^;]+)/);

  if (!match) throw new Error("Session missing");

  const parts = match[1].split(".");
  if (parts.length !== 2) throw new Error("Invalid session");

  const [payload, signature] = parts;

  if (!env.SESSION_SECRET) {
    throw new Error("Session secret missing");
  }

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

  if (
    !data.username ||
    !Number.isFinite(data.exp) ||
    data.exp < Date.now()
  ) {
    throw new Error("Expired session");
  }

  return data;
}

function response(message, status = 400) {
  return Response.json(
    { success: false, message },
    { status }
  );
}

function validDate(value) {
  return /^\d{4}-\d{2}-\d{2}$/.test(value || "");
}

async function getSchoolAdmin(request, env) {
  if (!env.DB || !env.SESSION_SECRET) {
    throw new Error("Server configuration missing");
  }

  const session = await getSession(request, env);

  const admin = await env.DB.prepare(`
    SELECT id, username, role, school_id, status
    FROM admins
    WHERE username = ?
    LIMIT 1
  `).bind(session.username).first();

  if (!admin || admin.status !== "active") {
    throw new Error("Admin account inactive");
  }

  if ((admin.role || "school_admin") !== "school_admin") {
    throw new Error("School Admin only");
  }

  if (session.role && session.role !== "school_admin") {
    throw new Error("Session role mismatch");
  }

  if (admin.school_id === null || admin.school_id === undefined) {
    throw new Error("School not assigned");
  }

  const school = await env.DB.prepare(`
    SELECT id, school_name, eiin, status
    FROM schools
    WHERE id = ?
    LIMIT 1
  `).bind(admin.school_id).first();

  if (!school || school.status !== "approved") {
    throw new Error("School not approved");
  }

  return { admin, school };
}

async function getReport(request, env) {
  const { admin, school } = await getSchoolAdmin(request, env);

  const url = new URL(request.url);

  const date = url.searchParams.get("date") || "";
  const className = url.searchParams.get("class") || "";
  const section = url.searchParams.get("section") || "";
  const group = url.searchParams.get("group") || "";
  const session = url.searchParams.get("session") || "";
  const batchId = url.searchParams.get("batch_id") || "";

  if (date && !validDate(date)) {
    return response("তারিখ সঠিক নয়।", 400);
  }

  if (session && !["first", "second"].includes(session)) {
    return response("সেশনের তথ্য সঠিক নয়।", 400);
  }

  if (batchId && (!/^\d+$/.test(batchId) || Number(batchId) < 1)) {
    return response("Batch ID সঠিক নয়।", 400);
  }

  const where = ["b.school_id = ?"];
  const values = [admin.school_id];

  if (date) {
    where.push("b.attendance_date = ?");
    values.push(date);
  }

  if (className) {
    where.push("b.class_name = ?");
    values.push(className);
  }

  if (section) {
    where.push("b.section = ?");
    values.push(section);
  }

  if (group) {
    where.push("b.group_name = ?");
    values.push(group);
  }

  if (session) {
    where.push("b.session = ?");
    values.push(session);
  }

  if (batchId) {
    where.push("b.id = ?");
    values.push(Number(batchId));
  }

  const report = await env.DB.prepare(`
    SELECT
      b.id AS batch_id,
      b.class_name,
      b.section,
      b.group_name,
      b.attendance_date,
      b.session,
      b.submitted_at,
      b.updated_at AS batch_updated_at,

      t.teacher_name AS teacher_name,

      r.id AS record_id,
      r.student_id,
      r.student_uid,
      r.status AS attendance_status,
      r.remarks,

      s.student_name,
      s.roll_no

    FROM student_attendance_batches b

    LEFT JOIN teachers t
      ON t.id = b.submitted_by_teacher_id
      AND t.school_id = b.school_id

    LEFT JOIN student_attendance_records r
      ON r.batch_id = b.id
      AND r.school_id = b.school_id

    LEFT JOIN students s
      ON s.id = r.student_id
      AND s.school_id = b.school_id

    WHERE ${where.join(" AND ")}

    ORDER BY
      b.attendance_date DESC,
      b.class_name,
      b.section,
      b.session,
      s.student_name
  `).bind(...values).all();

  const batches = new Map();

  for (const row of report.results || []) {
    if (!batches.has(row.batch_id)) {
      batches.set(row.batch_id, {
        id: row.batch_id,
        batch_id: row.batch_id,
        class_name: row.class_name,
        section: row.section,
        group_name: row.group_name,
        attendance_date: row.attendance_date,
        session: row.session,
        submitted_at: row.submitted_at,
        updated_at: row.batch_updated_at,
        teacher_name: row.teacher_name || "অজানা",
        submitted_by: row.teacher_name || "অজানা",
        total_students: 0,
        total: 0,
        present: 0,
        absent: 0,
        leave: 0,
        students: []
      });
    }

    const batch = batches.get(row.batch_id);

    if (row.record_id !== null && row.record_id !== undefined) {
      const student = {
        record_id: row.record_id,
        id: row.record_id,
        student_id: row.student_id,
        student_uid: row.student_uid,
        student_name: row.student_name,
        roll_no: row.roll_no,
        status: row.attendance_status,
        remarks: row.remarks || ""
      };

      batch.students.push(student);
      batch.total_students++;
      batch.total++;

      if (row.attendance_status === "present") {
        batch.present++;
      } else if (row.attendance_status === "absent") {
        batch.absent++;
      } else if (row.attendance_status === "leave") {
        batch.leave++;
      }
    }
  }

  const batchList = [...batches.values()];

  const totalStudents = batchList.reduce(
    (sum, batch) => sum + batch.total_students, 0
  );

  const totalPresent = batchList.reduce(
    (sum, batch) => sum + batch.present, 0
  );

  const totalAbsent = batchList.reduce(
    (sum, batch) => sum + batch.absent, 0
  );

  const totalLeave = batchList.reduce(
    (sum, batch) => sum + batch.leave, 0
  );

  let classStatus = [];

  if (!batchId) {
    const classWhere = [
      "school_id = ?",
      "archived_at IS NULL",
      "status = 'active'"
    ];

    const classValues = [admin.school_id];

    if (className) {
      classWhere.push("class = ?");
      classValues.push(className);
    }

    if (section) {
      classWhere.push("COALESCE(section, '') = ?");
      classValues.push(section);
    }

    if (group) {
      classWhere.push("COALESCE(group_name, '') = ?");
      classValues.push(group);
    }

    const classesResult = await env.DB.prepare(`
      SELECT DISTINCT
        class,
        COALESCE(section, '') AS section,
        COALESCE(group_name, '') AS group_name
      FROM students
      WHERE ${classWhere.join(" AND ")}
      ORDER BY class, section, group_name
    `).bind(...classValues).all();

    const submittedResult = await env.DB.prepare(`
      SELECT
        class_name,
        section,
        group_name,
        session
      FROM student_attendance_batches
      WHERE school_id = ?
      ${date ? "AND attendance_date = ?" : ""}
    `).bind(
      ...(date ? [admin.school_id, date] : [admin.school_id])
    ).all();

    const submittedSet = new Set(
      (submittedResult.results || []).map(item =>
        [
          item.class_name,
          item.section || "",
          item.group_name || "",
          item.session
        ].join("|")
      )
    );

    for (const item of classesResult.results || []) {
      for (const currentSession of ["first", "second"]) {
        if (session && session !== currentSession) continue;

        const key = [
          item.class,
          item.section,
          item.group_name,
          currentSession
        ].join("|");

        classStatus.push({
          class_name: item.class,
          section: item.section,
          group_name: item.group_name,
          session: currentSession,
          submitted: submittedSet.has(key)
        });
      }
    }
  }

  const settings = await env.DB.prepare(`
    SELECT school_start_time, half_time, late_after_minutes
    FROM school_attendance_settings
    WHERE school_id = ?
    LIMIT 1
  `).bind(admin.school_id).first();

  const selectedBatch = batchId
    ? batchList.find(batch => String(batch.id) === String(batchId))
    : null;

  return Response.json({
    success: true,

    school: {
      school_id: admin.school_id,
      school_name: school.school_name,
      eiin: school.eiin
    },

    filters: {
      date,
      class: className,
      section,
      group,
      session
    },

    summary: {
      total_batches: batchList.length,
      total_students: totalStudents,
      present: totalPresent,
      absent: totalAbsent,
      leave: totalLeave
    },

    batches: batchList,

    // HTML-এর loadBatch() এই students ব্যবহার করে
    students: selectedBatch ? selectedBatch.students : [],

    batch: selectedBatch,

    class_status: classStatus,

    attendance_settings: settings || {
      school_start_time: "09:00",
      half_time: "12:00",
      late_after_minutes: 15
    }
  });
}

async function updateAttendance(request, env) {
  const { admin } = await getSchoolAdmin(request, env);

  let body;

  try {
    body = await request.json();
  } catch {
    return response("সঠিক JSON তথ্য পাঠান।", 400);
  }

  const recordId = Number(body.record_id);
  const status = body.status;
  const remarks = String(body.remarks || "").slice(0, 500);

  if (!Number.isInteger(recordId) || recordId < 1) {
    return response("শিক্ষার্থীর রেকর্ড সঠিক নয়।", 400);
  }

  if (!["present", "absent", "leave"].includes(status)) {
    return response("হাজিরার অবস্থা সঠিক নয়।", 400);
  }

  const record = await env.DB.prepare(`
    SELECT
      r.id,
      r.batch_id
    FROM student_attendance_records r
    INNER JOIN student_attendance_batches b
      ON b.id = r.batch_id
      AND b.school_id = r.school_id
    WHERE r.id = ?
      AND r.school_id = ?
      AND b.school_id = ?
    LIMIT 1
  `).bind(
    recordId,
    admin.school_id,
    admin.school_id
  ).first();

  if (!record) {
    return response(
      "এই শিক্ষার্থীর হাজিরার রেকর্ড পাওয়া যায়নি।",
      404
    );
  }

  await env.DB.prepare(`
    UPDATE student_attendance_records
    SET
      status = ?,
      remarks = ?,
      updated_at = CURRENT_TIMESTAMP
    WHERE id = ?
      AND school_id = ?
  `).bind(
    status,
    remarks,
    recordId,
    admin.school_id
  ).run();

  await env.DB.prepare(`
    UPDATE student_attendance_batches
    SET updated_at = CURRENT_TIMESTAMP
    WHERE id = ?
      AND school_id = ?
  `).bind(
    record.batch_id,
    admin.school_id
  ).run();

  return Response.json({
    success: true,
    message: "শিক্ষার্থীর হাজিরা সংশোধন করা হয়েছে।"
  });
}

export async function onRequestGet({ request, env }) {
  try {
    return await getReport(request, env);
  } catch (error) {
    console.error("Attendance GET error:", error);

    const message = String(error.message || "");

    if (
      message.includes("Session") ||
      message.includes("Admin") ||
      message.includes("School") ||
      message.includes("signature") ||
      message.includes("approved")
    ) {
      return response(
        "লগইন বা School Admin অনুমতি যাচাই করা যায়নি। আবার লগইন করুন।",
        401
      );
    }

    return response(
      "হাজিরার রিপোর্ট লোড করা যায়নি। সার্ভার বা ডাটাবেসের তথ্য পরীক্ষা করুন।",
      500
    );
  }
}

export async function onRequestPost({ request, env }) {
  try {
    return await updateAttendance(request, env);
  } catch (error) {
    console.error("Attendance POST error:", error);
    return response("হাজিরা সংশোধন করা যায়নি।", 500);
  }
}

export async function onRequestPut({ request, env }) {
  try {
    return await updateAttendance(request, env);
  } catch (error) {
    console.error("Attendance PUT error:", error);
    return response("হাজিরা সংশোধন করা যায়নি।", 500);
  }
}
