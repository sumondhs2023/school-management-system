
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
    throw new Error("Expired session");
  }

  const admin = await env.DB.prepare(`
    SELECT id, username, role, school_id
    FROM admins
    WHERE username = ?
    LIMIT 1
  `).bind(session.username).first();

  if (!admin || admin.role !== "school_admin" ||
      (session.role && session.role !== admin.role)) {
    throw new Error("School admin only");
  }

  if (!admin.school_id) throw new Error("School missing");

  const school = await env.DB.prepare(`
    SELECT id, status
    FROM schools
    WHERE id = ?
    LIMIT 1
  `).bind(admin.school_id).first();

  if (!school || school.status !== "approved") {
    throw new Error("School not approved");
  }

  return {
    school_id: admin.school_id,
    username: admin.username
  };
}

async function makePasswordHash(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iterations = 100000;

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits({
    name: "PBKDF2",
    salt,
    iterations,
    hash: "SHA-256"
  }, key, 256);

  const hex = bytes => Array.from(bytes)
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");

  return `pbkdf2$${iterations}$${hex(salt)}$${hex(new Uint8Array(bits))}`;
}

function fail(message, status = 400) {
  return Response.json(
    { success: false, message },
    { status }
  );
}

async function getStudentColumns(env) {
  const result = await env.DB.prepare(
    "PRAGMA table_info(students)"
  ).all();

  return new Set((result.results || []).map(column => column.name));
}

export async function onRequestGet({ request, env }) {
  try {
    if (!env.DB || !env.SESSION_SECRET) {
      return fail("Server configuration missing", 500);
    }

    const admin = await getSchoolAdmin(request, env);

    const result = await env.DB.prepare(`
      SELECT
        s.id,
        s.student_name,
        s.father_name,
        s.mother_name,
        s.class,
        s.mobile,
        s.roll_no,
        s.registration_no,
        s.status,
        p.username
      FROM students s
      LEFT JOIN portal_accounts p
        ON p.student_id = s.id
        AND p.school_id = s.school_id
        AND p.role = 'student'
      WHERE s.school_id = ?
      ORDER BY s.id DESC
      LIMIT 1000
    `).bind(admin.school_id).all();

    return Response.json({
      success: true,
      students: result.results || []
    });

  } catch (error) {
    return fail("অনুমতি নেই। আবার School Admin হিসেবে লগইন করুন।", 401);
  }
}

export async function onRequestPost({ request, env }) {
  let studentId = null;
  let schoolId = null;

  try {
    if (!env.DB || !env.SESSION_SECRET) {
      return fail("Server configuration missing", 500);
    }

    const admin = await getSchoolAdmin(request, env);
    schoolId = admin.school_id;

    const body = await request.json();

    const student_name = String(body.student_name || "").trim();
    const father_name = String(body.father_name || "").trim();
    const mother_name = String(body.mother_name || "").trim();
    const studentClass = String(body.class || "").trim();
    const roll_no = String(body.roll_no || "").trim();
    const registration_no = String(body.registration_no || "").trim();
    const mobile = String(body.mobile || "").trim();
    const username = String(body.username || "").trim();
    const password = String(body.password || "");

    if (!student_name || !studentClass || !roll_no ||
        !username || !password) {
      return fail("নাম, শ্রেণি, রোল, Username ও Password দিতে হবে।");
    }

    if (!["6", "7", "8", "9", "10"].includes(studentClass)) {
      return fail("সঠিক শ্রেণি নির্বাচন করুন।");
    }

    if (username.length < 3 || username.length > 50) {
      return fail("Username কমপক্ষে ৩ অক্ষরের হতে হবে।");
    }

    if (password.length < 8 || password.length > 128) {
      return fail("Password ৮ থেকে ১২৮ অক্ষরের মধ্যে হতে হবে।");
    }

    const existing = await env.DB.prepare(`
      SELECT id
      FROM portal_accounts
      WHERE username = ?
      LIMIT 1
    `).bind(username).first();

    if (existing) {
      return fail("এই Username আগে থেকেই ব্যবহার করা হয়েছে।", 409);
    }

    const columns = await getStudentColumns(env);

    const required = [
      "id", "school_id", "student_name", "father_name",
      "mother_name", "class", "mobile", "roll_no",
      "registration_no", "status"
    ];

    const missing = required.filter(name => !columns.has(name));

    if (missing.length) {
      return fail(
        "Students টেবিলের প্রয়োজনীয় কলাম পাওয়া যায়নি: " +
        missing.join(", ") +
        "। Database schema যাচাই প্রয়োজন।",
        500
      );
    }

    const password_hash = await makePasswordHash(password);

    const inserted = await env.DB.prepare(`
      INSERT INTO students (
        school_id,
        student_name,
        father_name,
        mother_name,
        class,
        mobile,
        roll_no,
        registration_no,
        status
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active')
    `).bind(
      schoolId,
      student_name,
      father_name,
      mother_name,
      studentClass,
      mobile,
      roll_no,
      registration_no
    ).run();

    studentId = inserted.meta.last_row_id;

    if (!studentId) {
      throw new Error("Student creation failed");
    }

    await env.DB.prepare(`
      INSERT INTO portal_accounts (
        username,
        password_hash,
        role,
        school_id,
        teacher_id,
        student_id,
        status
      ) VALUES (?, ?, 'student', ?, NULL, ?, 'active')
    `).bind(
      username,
      password_hash,
      schoolId,
      studentId
    ).run();

    return Response.json({
      success: true,
      message: "শিক্ষার্থী ও Login Account তৈরি হয়েছে।",
      student_id: studentId,
      username
    });

  } catch (error) {
    if (studentId && schoolId) {
      try {
        await env.DB.prepare(`
          DELETE FROM students
          WHERE id = ? AND school_id = ?
        `).bind(studentId, schoolId).run();
      } catch (_) {}
    }

    return fail(
      "শিক্ষার্থী তৈরি করা যায়নি। তথ্য, Database ও Admin Login যাচাই করুন।",
      400
    );
  }
}
