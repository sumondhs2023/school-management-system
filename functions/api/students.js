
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
    SELECT id, status FROM schools
    WHERE id = ? LIMIT 1
  `).bind(admin.school_id).first();

  if (!school || school.status !== "approved") {
    throw new Error("School not approved");
  }

  return { school_id: admin.school_id };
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

function generateStudentUID() {
  const bytes = crypto.getRandomValues(new Uint32Array(1));
  return String(10000000 + (bytes[0] % 90000000));
}

function generatePassword() {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789@#";
  const bytes = crypto.getRandomValues(new Uint8Array(12));

  return Array.from(bytes, b => chars[b % chars.length]).join("");
}

async function studentUIDExists(env, uid) {
  const existing = await env.DB.prepare(`
    SELECT id FROM students
    WHERE student_uid = ?
    UNION ALL
    SELECT id FROM portal_accounts
    WHERE username = ?
    LIMIT 1
  `).bind(uid, uid).first();

  return !!existing;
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
        s.student_uid,
        s.student_name,
        s.father_name,
        s.mother_name,
        s.class,
        s.mobile,
        s.roll_no,
        s.registration_no,
        s.status,
        COALESCE(s.student_uid, p.username) AS username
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
    return fail(
      "অনুমতি নেই। আবার School Admin হিসেবে লগইন করুন।",
      401
    );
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

    if (!student_name || !studentClass) {
      return fail("শিক্ষার্থীর নাম ও শ্রেণি দিতে হবে।");
    }

    if (!["6", "7", "8", "9", "10"].includes(studentClass)) {
      return fail("সঠিক শ্রেণি নির্বাচন করুন।");
    }

    const columns = await getStudentColumns(env);

    const required = [
      "id",
      "school_id",
      "student_uid",
      "student_name",
      "father_name",
      "mother_name",
      "class",
      "mobile",
      "roll_no",
      "registration_no",
      "status"
    ];

    const missing = required.filter(name => !columns.has(name));

    if (missing.length) {
      return fail(
        "Students টেবিলে প্রয়োজনীয় কলাম নেই: " +
        missing.join(", "),
        500
      );
    }

    let uid = null;
    let password = null;
    let password_hash = null;
    let inserted = false;

    for (let attempt = 0; attempt < 20; attempt++) {
      uid = generateStudentUID();

      if (await studentUIDExists(env, uid)) {
        continue;
      }

      password = generatePassword();
      password_hash = await makePasswordHash(password);

      try {
        const result = await env.DB.prepare(`
          INSERT INTO students (
            school_id,
            student_uid,
            student_name,
            father_name,
            mother_name,
            class,
            mobile,
            roll_no,
            registration_no,
            status
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active')
        `).bind(
          schoolId,
          uid,
          student_name,
          father_name,
          mother_name,
          studentClass,
          mobile,
          roll_no,
          registration_no
        ).run();

        studentId = result.meta.last_row_id;

        if (!studentId) {
          throw new Error("Student insert failed");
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
          uid,
          password_hash,
          schoolId,
          studentId
        ).run();

        inserted = true;
        break;

      } catch (error) {
        if (studentId) {
          try {
            await env.DB.prepare(`
              DELETE FROM students
              WHERE id = ? AND school_id = ?
            `).bind(studentId, schoolId).run();
          } catch (_) {}

          studentId = null;
        }

        if (await studentUIDExists(env, uid)) {
          continue;
        }

        throw error;
      }
    }

    if (!inserted) {
      throw new Error("Unique ID generation failed");
    }

    return Response.json({
      success: true,
      message: "শিক্ষার্থী তৈরি হয়েছে।",
      student_id: studentId,
      student_uid: uid,
      username: uid,
      initial_password: password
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
      "শিক্ষার্থী তৈরি করা যায়নি। Database ও Admin Login যাচাই করুন।",
      400
    );
  }
}
