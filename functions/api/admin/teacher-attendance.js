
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
    "HMAC", key, decode(signature),
    new TextEncoder().encode(payload)
  );

  if (!valid) throw new Error("Invalid signature");

  const session = JSON.parse(
    new TextDecoder().decode(decode(payload))
  );

  if (!session.username || session.exp < Date.now() ||
      session.role !== "teacher") {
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
  return Response.json({ success: false, message }, { status });
}

export async function onRequestGet({ request, env }) {
  try {
    const teacher = await getTeacher(request, env);
    const url = new URL(request.url);
    const date = url.searchParams.get("date");
    const className = url.searchParams.get("class");

    if (!date || !/^\d{4}-\d{2}-\d{2}$/.test(date)) {
      return fail("সঠিক তারিখ দিন।");
    }

    if (!className) return fail("ক্লাস নির্বাচন করুন।");

    const assignment = await env.DB.prepare(`
      SELECT id FROM teacher_assignments
      WHERE school_id = ? AND teacher_id = ? AND class_name = ?
      LIMIT 1
    `).bind(
      teacher.school_id,
      teacher.teacher_id,
      className
    ).first();

    if (!assignment) return fail("এই ক্লাস আপনার বরাদ্দ নয়।", 403);

    const students = await env.DB.prepare(`
      SELECT
        s.id,
        s.student_name,
        s.roll_no,
        a.status AS attendance_status,
        a.remarks
      FROM students s
      LEFT JOIN teacher_attendance a
        ON a.student_id = s.id
       AND a.school_id = s.school_id
       AND a.attendance_date = ?
      WHERE s.school_id = ?
        AND s.class = ?
      ORDER BY s.roll_no, s.student_name
    `).bind(date, teacher.school_id, className).all();

    return Response.json({
      success: true,
      students: students.results || []
    });

  } catch (error) {
    return fail("শিক্ষক লগইন প্রয়োজন।", 401);
  }
}

export async function onRequestPost({ request, env }) {
  try {
    const teacher = await getTeacher(request, env);
    const body = await request.json();

    const className = String(body.class_name || "").trim();
    const section = String(body.section || "").trim();
    const subject = String(body.subject_name || "").trim();
    const date = String(body.attendance_date || "").trim();
    const records = body.records;

    if (!className || !subject ||
        !/^\d{4}-\d{2}-\d{2}$/.test(date) ||
        !Array.isArray(records) || records.length === 0 ||
        records.length > 200) {
      return fail("উপস্থিতির তথ্য সঠিক নয়।");
    }

    const assignment = await env.DB.prepare(`
      SELECT id FROM teacher_assignments
      WHERE school_id = ?
        AND teacher_id = ?
        AND class_name = ?
        AND subject_name = ?
        AND COALESCE(section, '') = ?
      LIMIT 1
    `).bind(
      teacher.school_id,
      teacher.teacher_id,
      className,
      subject,
      section
    ).first();

    if (!assignment) {
      return fail("এই ক্লাস ও বিষয় আপনার বরাদ্দ নয়।", 403);
    }

    const batch = [];

    for (const record of records) {
      const studentId = Number(record.student_id);
      const status = String(record.status || "");

      if (!Number.isInteger(studentId) || studentId <= 0 ||
          !["present", "absent", "late"].includes(status)) {
        return fail("শিক্ষার্থীর উপস্থিতির তথ্য ভুল।");
      }

      const student = await env.DB.prepare(`
        SELECT id FROM students
        WHERE id = ? AND school_id = ? AND class = ?
        LIMIT 1
      `).bind(
        studentId,
        teacher.school_id,
        className
      ).first();

      if (!student) return fail("শিক্ষার্থীর তথ্য মেলেনি।", 403);

      batch.push(env.DB.prepare(`
        INSERT INTO teacher_attendance (
          school_id, teacher_id, student_id,
          class_name, section, subject_name,
          attendance_date, status, remarks
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(student_id, attendance_date, subject_name)
        DO UPDATE SET
          status = excluded.status,
          remarks = excluded.remarks,
          teacher_id = excluded.teacher_id,
          school_id = excluded.school_id,
          class_name = excluded.class_name,
          section = excluded.section
      `).bind(
        teacher.school_id,
        teacher.teacher_id,
        studentId,
        className,
        section,
        subject,
        date,
        status,
        String(record.remarks || "").slice(0, 500)
      ));
    }

    await env.DB.batch(batch);

    return Response.json({
      success: true,
      message: "উপস্থিতি সংরক্ষণ হয়েছে।"
    });

  } catch (error) {
    return fail("উপস্থিতি সংরক্ষণ করা যায়নি।", 400);
  }
}
