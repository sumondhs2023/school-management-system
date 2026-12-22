
function json(data, status = 200) {
  return Response.json(data, {
    status,
    headers: { "Cache-Control": "no-store" }
  });
}

function clean(value) {
  return String(value ?? "").trim();
}

function decode(value) {
  let base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  base64 += "=".repeat((4 - base64.length % 4) % 4);
  const binary = atob(base64);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

async function getSession(request, env) {
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(/(?:^|;\s*)admin_session=([^;]+)/);

  if (!match || !env.SESSION_SECRET) {
    throw new Error("Session missing");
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
    session.exp < Date.now()
  ) {
    throw new Error("Expired session");
  }

  return session;
}

async function authorize(request, env) {
  const session = await getSession(request, env);

  const admin = await env.DB.prepare(`
    SELECT id, username, role, school_id
    FROM admins
    WHERE username = ?
    LIMIT 1
  `).bind(session.username).first();

  if (admin) {
    if (
      admin.role !== "school_admin" ||
      !admin.school_id ||
      (session.role && session.role !== admin.role)
    ) {
      throw new Error("School Admin only");
    }

    const school = await env.DB.prepare(`
      SELECT id
      FROM schools
      WHERE id = ? AND status = 'approved'
      LIMIT 1
    `).bind(admin.school_id).first();

    if (!school) throw new Error("School not approved");

    return {
      role: "school_admin",
      school_id: admin.school_id
    };
  }

  const account = await env.DB.prepare(`
    SELECT id, username, role, school_id,
           student_id, status
    FROM portal_accounts
    WHERE username = ?
    LIMIT 1
  `).bind(session.username).first();

  if (
    !account ||
    account.role !== "student" ||
    session.role !== "student" ||
    account.status !== "active"
  ) {
    throw new Error("Student account invalid");
  }

  const school = await env.DB.prepare(`
    SELECT id
    FROM schools
    WHERE id = ? AND status = 'approved'
    LIMIT 1
  `).bind(account.school_id).first();

  if (!school) throw new Error("School not approved");

  const student = await env.DB.prepare(`
    SELECT id, class
    FROM students
    WHERE id = ? AND school_id = ?
    LIMIT 1
  `).bind(account.student_id, account.school_id).first();

  if (!student) throw new Error("Student not found");

  return {
    role: "student",
    school_id: account.school_id,
    class_name: String(student.class)
  };
}

function validRoutine(body) {
  const className = clean(body.class_name);
  const day = clean(body.day_of_week);
  const subject = clean(body.subject_name);
  const teacher = clean(body.teacher_name);
  const start = clean(body.start_time);
  const end = clean(body.end_time);
  const period = Number(body.period_number);

  const days = [
    "শনিবার", "রবিবার", "সোমবার", "মঙ্গলবার",
    "বুধবার", "বৃহস্পতিবার", "শুক্রবার",
    "Saturday", "Sunday", "Monday", "Tuesday",
    "Wednesday", "Thursday", "Friday"
  ];

  if (!["6", "7", "8", "9", "10"].includes(className)) {
    throw new Error("শ্রেণি ৬ থেকে ১০ নির্বাচন করুন।");
  }

  if (!days.includes(day)) {
    throw new Error("সঠিক বার নির্বাচন করুন।");
  }

  if (
    !Number.isInteger(period) ||
    period < 1 ||
    period > 12
  ) {
    throw new Error("পিরিয়ড নম্বর ১ থেকে ১২-এর মধ্যে হতে হবে।");
  }

  if (!subject || subject.length > 100) {
    throw new Error("বিষয়ের নাম লিখুন।");
  }

  if (teacher.length > 100) {
    throw new Error("শিক্ষকের নাম সঠিক নয়।");
  }

  if (
    !/^([01]\d|2[0-3]):[0-5]\d$/.test(start) ||
    !/^([01]\d|2[0-3]):[0-5]\d$/.test(end) ||
    start >= end
  ) {
    throw new Error("সঠিক ক্লাস শুরুর ও শেষের সময় দিন।");
  }

  return {
    className,
    day,
    period,
    subject,
    teacher,
    start,
    end
  };
}

// রুটিন দেখা
export async function onRequestGet({ request, env }) {
  try {
    const auth = await authorize(request, env);
    const url = new URL(request.url);

    let className = clean(url.searchParams.get("class"));

    if (auth.role === "student") {
      className = auth.class_name;
    }

    if (!className) {
      return json({
        success: false,
        message: "শ্রেণি নির্বাচন করুন।"
      }, 400);
    }

    const result = await env.DB.prepare(`
      SELECT id, class_name, day_of_week,
             period_number, subject_name,
             teacher_name, start_time, end_time
      FROM class_routines
      WHERE school_id = ?
        AND class_name = ?
      ORDER BY
        CASE day_of_week
          WHEN 'শনিবার' THEN 1
          WHEN 'রবিবার' THEN 2
          WHEN 'সোমবার' THEN 3
          WHEN 'মঙ্গলবার' THEN 4
          WHEN 'বুধবার' THEN 5
          WHEN 'বৃহস্পতিবার' THEN 6
          WHEN 'শুক্রবার' THEN 7
          ELSE 8
        END,
        period_number ASC
    `).bind(auth.school_id, className).all();

    return json({
      success: true,
      role: auth.role,
      class_name: className,
      routines: result.results || []
    });

  } catch (error) {
    return json({
      success: false,
      message: "লগইন সঠিক নয় অথবা অনুমতি নেই।"
    }, 401);
  }
}

// নতুন রুটিন যোগ
export async function onRequestPost({ request, env }) {
  try {
    const auth = await authorize(request, env);

    if (auth.role !== "school_admin") {
      return json({
        success: false,
        message: "শুধু School Admin রুটিন যোগ করতে পারবেন।"
      }, 403);
    }

    const body = await request.json();
    const r = validRoutine(body);

    await env.DB.prepare(`
      INSERT INTO class_routines (
        school_id, class_name, day_of_week,
        period_number, subject_name, teacher_name,
        start_time, end_time
      )
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(
      auth.school_id,
      r.className,
      r.day,
      r.period,
      r.subject,
      r.teacher,
      r.start,
      r.end
    ).run();

    return json({
      success: true,
      message: "ক্লাস রুটিন যোগ হয়েছে।"
    });

  } catch (error) {
    return json({
      success: false,
      message: error.message.includes("UNIQUE")
        ? "এই বারের এই পিরিয়ডে আগে থেকেই রুটিন আছে।"
        : error.message || "রুটিন যোগ করা যায়নি।"
    }, 400);
  }
}

// রুটিন পরিবর্তন
export async function onRequestPut({ request, env }) {
  try {
    const auth = await authorize(request, env);

    if (auth.role !== "school_admin") {
      return json({ success: false, message: "অনুমতি নেই।" }, 403);
    }

    const body = await request.json();
    const id = Number(body.id);
    const r = validRoutine(body);

    if (!Number.isInteger(id) || id <= 0) {
      return json({ success: false, message: "সঠিক রুটিন নির্বাচন করুন।" }, 400);
    }

    const result = await env.DB.prepare(`
      UPDATE class_routines SET
        class_name = ?,
        day_of_week = ?,
        period_number = ?,
        subject_name = ?,
        teacher_name = ?,
        start_time = ?,
        end_time = ?,
        updated_at = CURRENT_TIMESTAMP
      WHERE id = ? AND school_id = ?
    `).bind(
      r.className, r.day, r.period,
      r.subject, r.teacher, r.start, r.end,
      id, auth.school_id
    ).run();

    if (!result.meta.changes) {
      return json({ success: false, message: "রুটিন পাওয়া যায়নি।" }, 404);
    }

    return json({ success: true, message: "রুটিন আপডেট হয়েছে।" });

  } catch (error) {
    return json({
      success: false,
      message: error.message.includes("UNIQUE")
        ? "এই পিরিয়ডে অন্য রুটিন রয়েছে।"
        : error.message || "রুটিন আপডেট করা যায়নি।"
    }, 400);
  }
}

// রুটিন মুছে ফেলা
export async function onRequestDelete({ request, env }) {
  try {
    const auth = await authorize(request, env);

    if (auth.role !== "school_admin") {
      return json({ success: false, message: "অনুমতি নেই।" }, 403);
    }

    const body = await request.json();
    const id = Number(body.id);

    if (!Number.isInteger(id) || id <= 0) {
      return json({ success: false, message: "সঠিক রুটিন নির্বাচন করুন।" }, 400);
    }

    const result = await env.DB.prepare(`
      DELETE FROM class_routines
      WHERE id = ? AND school_id = ?
    `).bind(id, auth.school_id).run();

    if (!result.meta.changes) {
      return json({ success: false, message: "রুটিন পাওয়া যায়নি।" }, 404);
    }

    return json({ success: true, message: "রুটিন মুছে ফেলা হয়েছে।" });

  } catch (error) {
    return json({
      success: false,
      message: "রুটিন মুছে ফেলা যায়নি। আবার লগইন করুন।"
    }, 401);
  }
}
