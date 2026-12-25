
function decode(value) {
  let base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  base64 += "=".repeat((4 - base64.length % 4) % 4);
  const binary = atob(base64);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

async function getTeacher(request, env) {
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

  if (
    !session.username ||
    session.exp < Date.now() ||
    session.role !== "teacher"
  ) {
    throw new Error("Invalid teacher session");
  }

  const account = await env.DB.prepare(`
    SELECT school_id, teacher_id, role, status
    FROM portal_accounts
    WHERE username = ?
    LIMIT 1
  `).bind(session.username).first();

  if (!account || account.role !== "teacher" ||
      account.status !== "active") {
    throw new Error("Teacher account inactive");
  }

  const school = await env.DB.prepare(`
    SELECT id FROM schools
    WHERE id = ? AND status = 'approved'
  `).bind(account.school_id).first();

  if (!school) throw new Error("School not approved");

  const teacher = await env.DB.prepare(`
    SELECT id FROM teachers
    WHERE id = ? AND school_id = ? AND status = 'active'
  `).bind(account.teacher_id, account.school_id).first();

  if (!teacher) throw new Error("Teacher inactive");

  return account;
}

function fail(message, status = 400) {
  return Response.json(
    { success: false, message },
    { status }
  );
}

function validDate(date) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) return false;

  const parsed = new Date(date + "T00:00:00Z");

  return !Number.isNaN(parsed.getTime()) &&
    parsed.toISOString().slice(0, 10) === date;
}

async function checkAssignment(env, teacher, className, section) {
  return await env.DB.prepare(`
    SELECT id
    FROM teacher_assignments
    WHERE school_id = ?
      AND teacher_id = ?
      AND class_name = ?
      AND COALESCE(section, '') = ?
    LIMIT 1
  `).bind(
    teacher.school_id,
    teacher.teacher_id,
    className,
    section
  ).first();
}

export async function onRequestGet({ request, env }) {
  try {
    const teacher = await getTeacher(request, env);
    const url = new URL(request.url);

    const date = url.searchParams.get("date") || "";
    const className = (url.searchParams.get("class") || "").trim();
    const section = (url.searchParams.get("section") || "").trim();
    const group = (url.searchParams.get("group") || "").trim();
    const session = url.searchParams.get("session") || "";

    if (!validDate(date)) {
      return fail("সঠিক তারিখ নির্বাচন করুন।");
    }

    if (!className) {
      return fail("ক্লাস নির্বাচন করুন।");
    }

    if (!["first", "second"].includes(session)) {
      return fail("প্রথম অথবা দ্বিতীয় সেশন নির্বাচন করুন।");
    }

    const assignment = await checkAssignment(
      env, teacher, className, section
    );

    if (!assignment) {
      return fail("এই ক্লাস ও সেকশন আপনার বরাদ্দ নয়।", 403);
    }

    const result = await env.DB.prepare(`
      SELECT
        s.id,
        s.student_uid,
        s.student_name,
        s.roll_no,
        COALESCE(r.status, '') AS attendance_status,
        COALESCE(r.remarks, '') AS remarks
      FROM students s
      LEFT JOIN student_attendance_batches b
        ON b.school_id = s.school_id
       AND b.class_name = s.class
       AND b.section = COALESCE(s.section, '')
       AND b.group_name = COALESCE(s.group_name, '')
       AND b.attendance_date = ?
       AND b.session = ?
      LEFT JOIN student_attendance_records r
        ON r.batch_id = b.id
       AND r.student_id = s.id
      WHERE s.school_id = ?
        AND s.class = ?
        AND COALESCE(s.section, '') = ?
        AND COALESCE(s.group_name, '') = ?
        AND (s.archived_at IS NULL OR s.archived_at = '')
      ORDER BY s.student_name
    `).bind(
      date,
      session,
      teacher.school_id,
      className,
      section,
      group
    ).all();

    return Response.json({
      success: true,
      date,
      class_name: className,
      section,
      group_name: group,
      session,
      students: result.results || []
    });

  } catch (error) {
    return fail("শিক্ষক লগইন প্রয়োজন অথবা তথ্য লোড করা যায়নি।", 401);
  }
}

export async function onRequestPost({ request, env }) {
  try {
    const teacher = await getTeacher(request, env);
    const body = await request.json();

    const className = String(body.class_name || "").trim();
    const section = String(body.section || "").trim();
    const group = String(body.group_name || "").trim();
    const date = String(body.attendance_date || "").trim();
    const session = String(body.session || "").trim();
    const records = body.records;

    if (!className) return fail("ক্লাস নির্বাচন করুন।");
    if (!validDate(date)) return fail("সঠিক তারিখ নির্বাচন করুন।");

    if (!["first", "second"].includes(session)) {
      return fail("প্রথম অথবা দ্বিতীয় সেশন নির্বাচন করুন।");
    }

    if (
      !Array.isArray(records) ||
      records.length === 0 ||
      records.length > 200
    ) {
      return fail("শিক্ষার্থীর হাজিরার তালিকা সঠিক নয়।");
    }

    const assignment = await checkAssignment(
      env, teacher, className, section
    );

    if (!assignment) {
      return fail("এই ক্লাস ও সেকশন আপনার বরাদ্দ নয়।", 403);
    }

    const seen = new Set();
    const verifiedRecords = [];

    for (const record of records) {
      const studentId = Number(record.student_id);
      const status = String(record.status || "").trim();

      if (
        !Number.isInteger(studentId) ||
        studentId <= 0 ||
        !["present", "absent", "leave"].includes(status) ||
        seen.has(studentId)
      ) {
        return fail("শিক্ষার্থীর হাজিরার তথ্য ভুল।");
      }

      seen.add(studentId);

      const student = await env.DB.prepare(`
        SELECT id, student_uid
        FROM students
        WHERE id = ?
          AND school_id = ?
          AND class = ?
          AND COALESCE(section, '') = ?
          AND COALESCE(group_name, '') = ?
          AND (archived_at IS NULL OR archived_at = '')
        LIMIT 1
      `).bind(
        studentId,
        teacher.school_id,
        className,
        section,
        group
      ).first();

      if (!student || !student.student_uid) {
        return fail("শিক্ষার্থীর Unique ID পাওয়া যায়নি।", 403);
      }

      verifiedRecords.push({
        student_id: student.id,
        student_uid: student.student_uid,
        status,
        remarks: String(record.remarks || "").slice(0, 500)
      });
    }

    await env.DB.prepare(`
      INSERT INTO student_attendance_batches (
        school_id,
        class_name,
        section,
        group_name,
        attendance_date,
        session,
        submitted_by_teacher_id
      )
      VALUES (?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT (
        school_id,
        class_name,
        section,
        group_name,
        attendance_date,
        session
      )
      DO UPDATE SET
        submitted_by_teacher_id = excluded.submitted_by_teacher_id,
        updated_at = CURRENT_TIMESTAMP
    `).bind(
      teacher.school_id,
      className,
      section,
      group,
      date,
      session,
      teacher.teacher_id
    ).run();

    const batch = await env.DB.prepare(`
      SELECT id
      FROM student_attendance_batches
      WHERE school_id = ?
        AND class_name = ?
        AND section = ?
        AND group_name = ?
        AND attendance_date = ?
        AND session = ?
      LIMIT 1
    `).bind(
      teacher.school_id,
      className,
      section,
      group,
      date,
      session
    ).first();

    if (!batch) {
      return fail("হাজিরার ব্যাচ তৈরি করা যায়নি।", 500);
    }

    const statements = verifiedRecords.map(record =>
      env.DB.prepare(`
        INSERT INTO student_attendance_records (
          batch_id,
          school_id,
          student_id,
          student_uid,
          status,
          remarks
        )
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(batch_id, student_id)
        DO UPDATE SET
          student_uid = excluded.student_uid,
          status = excluded.status,
          remarks = excluded.remarks,
          updated_at = CURRENT_TIMESTAMP
      `).bind(
        batch.id,
        teacher.school_id,
        record.student_id,
        record.student_uid,
        record.status,
        record.remarks
      )
    );

    await env.DB.batch(statements);

    const counts = {
      present: verifiedRecords.filter(r => r.status === "present").length,
      absent: verifiedRecords.filter(r => r.status === "absent").length,
      leave: verifiedRecords.filter(r => r.status === "leave").length,
      total: verifiedRecords.length
    };

    return Response.json({
      success: true,
      message: "শিক্ষার্থীদের হাজিরা সফলভাবে সংরক্ষণ হয়েছে।",
      batch_id: batch.id,
      session,
      counts
    });

  } catch (error) {
    return fail(
      "হাজিরা সংরক্ষণ করা যায়নি। তথ্য যাচাই করে আবার চেষ্টা করুন।",
      400
    );
  }
}
