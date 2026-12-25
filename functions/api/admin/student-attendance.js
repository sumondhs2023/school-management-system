
function decode(value) {
  let base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  base64 += "=".repeat((4 - base64.length % 4) % 4);
  const binary = atob(base64);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

function fail(message, status = 400) {
  return Response.json({ success: false, message }, { status });
}

function clean(value) {
  return String(value ?? "").trim();
}

function validDate(value) {
  return /^\d{4}-\d{2}-\d{2}$/.test(value);
}

async function getTeacher(request, env) {
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(/(?:^|;\s*)admin_session=([^;]+)/);

  if (!match || !env.SESSION_SECRET) {
    throw new Error("Login required");
  }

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
    !Number.isFinite(session.exp) ||
    session.exp < Date.now() ||
    session.role !== "teacher"
  ) {
    throw new Error("Invalid teacher session");
  }

  const account = await env.DB.prepare(`
    SELECT school_id, teacher_id, role, status
    FROM portal_accounts
    WHERE username = ? AND role = 'teacher'
    LIMIT 1
  `).bind(session.username).first();

  if (
    !account ||
    account.status !== "active" ||
    !account.teacher_id
  ) {
    throw new Error("Teacher account inactive");
  }

  const school = await env.DB.prepare(`
    SELECT id FROM schools
    WHERE id = ? AND status = 'approved'
  `).bind(account.school_id).first();

  if (!school) throw new Error("School not approved");

  const teacher = await env.DB.prepare(`
    SELECT id FROM teachers
    WHERE id = ?
      AND school_id = ?
      AND status = 'active'
  `).bind(
    account.teacher_id,
    account.school_id
  ).first();

  if (!teacher) throw new Error("Teacher inactive");

  return account;
}

async function checkAssignment(
  env,
  teacher,
  className,
  section
) {
  const assignment = await env.DB.prepare(`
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

  return !!assignment;
}

async function validateSelection(
  env,
  teacher,
  className,
  section
) {
  if (!className) {
    throw new Error("শ্রেণি নির্বাচন করুন।");
  }

  const allowed = await checkAssignment(
    env,
    teacher,
    className,
    section
  );

  if (!allowed) {
    const error = new Error(
      "এই শ্রেণি ও শাখা আপনার বরাদ্দ নয়।"
    );
    error.status = 403;
    throw error;
  }
}

// শিক্ষার্থীদের তালিকা ও আগের হাজিরা
export async function onRequestGet({ request, env }) {
  try {
    const teacher = await getTeacher(request, env);

    const url = new URL(request.url);

    const date = clean(url.searchParams.get("date"));
    const className = clean(url.searchParams.get("class"));
    const section = clean(url.searchParams.get("section"));
    const groupName = clean(url.searchParams.get("group"));
    const session = clean(url.searchParams.get("session"));

    if (!validDate(date)) {
      return fail("সঠিক তারিখ নির্বাচন করুন।");
    }

    if (!["first", "second"].includes(session)) {
      return fail("প্রথম অথবা দ্বিতীয় সেশন নির্বাচন করুন।");
    }

    await validateSelection(
      env,
      teacher,
      className,
      section
    );

    const result = await env.DB.prepare(`
      SELECT
        s.id AS student_id,
        s.student_uid,
        s.student_name,
        s.class,
        COALESCE(s.section, '') AS section,
        COALESCE(s.group_name, '') AS group_name,
        r.status AS attendance_status,
        r.remarks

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
        AND s.status = 'active'
        AND s.archived_at IS NULL

      ORDER BY s.student_uid, s.student_name
    `).bind(
      date,
      session,
      teacher.school_id,
      className,
      section,
      groupName
    ).all();

    return Response.json({
      success: true,
      date,
      session,
      class_name: className,
      section,
      group_name: groupName,
      students: result.results || []
    });

  } catch (error) {
    return fail(
      error.status === 403
        ? error.message
        : "শিক্ষার্থীর তালিকা আনা যায়নি। শিক্ষক লগইন ও শ্রেণির বরাদ্দ যাচাই করুন।",
      error.status || 401
    );
  }
}

// প্রথম অথবা দ্বিতীয় সেশনের হাজিরা সংরক্ষণ
export async function onRequestPost({ request, env }) {
  try {
    const teacher = await getTeacher(request, env);

    const body = await request.json();

    const className = clean(body.class_name);
    const section = clean(body.section);
    const groupName = clean(body.group_name);
    const date = clean(body.attendance_date);
    const session = clean(body.session);
    const records = body.records;

    if (!validDate(date)) {
      return fail("সঠিক তারিখ নির্বাচন করুন।");
    }

    if (!["first", "second"].includes(session)) {
      return fail("প্রথম অথবা দ্বিতীয় সেশন নির্বাচন করুন।");
    }

    if (
      !Array.isArray(records) ||
      records.length < 1 ||
      records.length > 200
    ) {
      return fail("শিক্ষার্থীর তালিকা সঠিক নয়।");
    }

    await validateSelection(
      env,
      teacher,
      className,
      section
    );

    const seen = new Set();
    const prepared = [];

    for (const record of records) {
      const studentId = Number(record.student_id);
      const status = clean(record.status);

      if (
        !Number.isInteger(studentId) ||
        studentId <= 0 ||
        !["present", "absent", "leave"].includes(status) ||
        seen.has(studentId)
      ) {
        return fail("শিক্ষার্থীর হাজিরার তথ্য সঠিক নয়।");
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
          AND status = 'active'
          AND archived_at IS NULL
        LIMIT 1
      `).bind(
        studentId,
        teacher.school_id,
        className,
        section,
        groupName
      ).first();

      if (!student) {
        return fail(
          "শিক্ষার্থীর তথ্য মেলেনি অথবা শিক্ষার্থী সক্রিয় নয়।",
          403
        );
      }

      prepared.push({
        student_id: student.id,
        student_uid: student.student_uid,
        status,
        remarks: clean(record.remarks).slice(0, 500)
      });
    }

    // নির্দিষ্ট দিনের নির্দিষ্ট সেশন তৈরি বা আপডেট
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

      ON CONFLICT(
        school_id,
        class_name,
        section,
        group_name,
        attendance_date,
        session
      )
      DO UPDATE SET
        submitted_by_teacher_id =
          excluded.submitted_by_teacher_id,
        updated_at = CURRENT_TIMESTAMP
    `).bind(
      teacher.school_id,
      className,
      section,
      groupName,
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
      groupName,
      date,
      session
    ).first();

    if (!batch) {
      throw new Error("Attendance batch not found");
    }

    const statements = prepared.map(record => {
      return env.DB.prepare(`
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
      );
    });

    await env.DB.batch(statements);

    const counts = prepared.reduce((total, item) => {
      total[item.status]++;
      return total;
    }, {
      present: 0,
      absent: 0,
      leave: 0
    });

    return Response.json({
      success: true,
      message: "উপস্থিতি সফলভাবে সংরক্ষণ হয়েছে।",
      batch_id: batch.id,
      total: prepared.length,
      counts
    });

  } catch (error) {
    return fail(
      error.status === 403
        ? error.message
        : "উপস্থিতি সংরক্ষণ করা যায়নি। আবার লগইন করে চেষ্টা করুন।",
      error.status || 400
    );
  }
}
