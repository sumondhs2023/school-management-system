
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

  if (
    !session.username ||
    !Number.isFinite(session.exp) ||
    session.exp < Date.now()
  ) {
    throw new Error("Expired session");
  }

  const admin = await env.DB.prepare(`
    SELECT id, username, role, school_id
    FROM admins
    WHERE username = ?
    LIMIT 1
  `).bind(session.username).first();

  if (
    !admin ||
    admin.role !== "school_admin" ||
    (session.role && session.role !== admin.role)
  ) {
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
  return Response.json({ success: false, message }, { status });
}

function readStudent(body) {
  return {
    student_name: String(body.student_name || "").trim(),
    father_name: String(body.father_name || "").trim(),
    mother_name: String(body.mother_name || "").trim(),
    date_of_birth: String(body.date_of_birth || "").trim(),
    studentClass: String(body.class || "").trim(),
    group_name: String(body.group_name || "").trim(),
    roll_no: String(body.roll_no || "").trim(),
    registration_no: String(body.registration_no || "").trim(),
    mobile: String(body.mobile || "").trim(),
    address: String(body.address || "").trim()
  };
}

function validateStudent(s) {
  if (!s.student_name || !s.studentClass) {
    return "শিক্ষার্থীর নাম ও শ্রেণি দিতে হবে।";
  }

  if (!["6", "7", "8", "9", "10"].includes(s.studentClass)) {
    return "সঠিক শ্রেণি নির্বাচন করুন।";
  }

  if (["8", "9", "10"].includes(s.studentClass)) {
    if (!s.roll_no || !s.registration_no) {
      return "৮, ৯ ও ১০ শ্রেণির Roll এবং Registration Number দিতে হবে।";
    }
  }

  if (["9", "10"].includes(s.studentClass)) {
    const groups = [
      "Science",
      "Humanities",
      "Commerce",
      "Vocational"
    ];

    if (!groups.includes(s.group_name)) {
      return "৯ ও ১০ শ্রেণির সঠিক Group নির্বাচন করুন।";
    }
  }

  if (["6", "7", "8"].includes(s.studentClass) && s.group_name) {
    return "৬, ৭ ও ৮ শ্রেণিতে Group নির্বাচন করা যাবে না।";
  }

  return null;
}

async function getStudent(env, schoolId, id) {
  return env.DB.prepare(`
    SELECT *
    FROM students
    WHERE id = ?
      AND school_id = ?
    LIMIT 1
  `).bind(id, schoolId).first();
}

function isArchived(student) {
  return !!student.archived_at || student.status === "archived";
}

// ======================================
// GET STUDENTS
// Normal: /api/admin/students
// Archived: /api/admin/students?archived=1
// ======================================

export async function onRequestGet({ request, env }) {
  try {
    if (!env.DB || !env.SESSION_SECRET) {
      return fail("Server configuration missing", 500);
    }

    const admin = await getSchoolAdmin(request, env);
    const url = new URL(request.url);
    const archived = url.searchParams.get("archived") === "1";

    const filter = archived
      ? "(s.archived_at IS NOT NULL OR s.status = 'archived')"
      : "(s.archived_at IS NULL AND s.status != 'archived')";

    const result = await env.DB.prepare(`
      SELECT
        s.id,
        s.student_uid,
        s.student_name,
        s.father_name,
        s.mother_name,
        s.date_of_birth,
        s.class,
        s.group_name,
        s.mobile,
        s.address,
        s.roll_no,
        s.registration_no,
        s.status,
        s.archived_at,
        COALESCE(s.student_uid, p.username) AS username

      FROM students s

      LEFT JOIN portal_accounts p
        ON p.student_id = s.id
        AND p.school_id = s.school_id
        AND p.role = 'student'

      WHERE s.school_id = ?
        AND ${filter}

      ORDER BY s.id DESC
      LIMIT 1000
    `).bind(admin.school_id).all();

    return Response.json({
      success: true,
      archived,
      students: result.results || []
    });

  } catch (error) {
    return fail(
      "অনুমতি নেই। আবার School Admin হিসেবে লগইন করুন।",
      401
    );
  }
}

// ======================================
// CREATE STUDENT
// ======================================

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
    const s = readStudent(body);

    const validation = validateStudent(s);
    if (validation) return fail(validation);

    let uid = null;
    let password = null;
    let inserted = false;

    for (let attempt = 0; attempt < 20; attempt++) {
      uid = generateStudentUID();

      if (await studentUIDExists(env, uid)) continue;

      password = generatePassword();
      const passwordHash = await makePasswordHash(password);

      try {
        const result = await env.DB.prepare(`
          INSERT INTO students (
            school_id, student_uid, student_name,
            father_name, mother_name, date_of_birth,
            class, group_name, mobile, address,
            roll_no, registration_no, status, archived_at
          )
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', NULL)
        `).bind(
          schoolId,
          uid,
          s.student_name,
          s.father_name,
          s.mother_name,
          s.date_of_birth,
          s.studentClass,
          s.group_name || null,
          s.mobile,
          s.address,
          s.roll_no || null,
          s.registration_no || null
        ).run();

        studentId = result.meta.last_row_id;

        if (!studentId) {
          throw new Error("Student insert failed");
        }

        await env.DB.prepare(`
          INSERT INTO portal_accounts (
            username, password_hash, role,
            school_id, teacher_id, student_id, status
          )
          VALUES (?, ?, 'student', ?, NULL, ?, 'active')
        `).bind(
          uid,
          passwordHash,
          schoolId,
          studentId
        ).run();

        inserted = true;
        break;

      } catch (error) {
        if (studentId) {
          await env.DB.prepare(`
            DELETE FROM students
            WHERE id = ? AND school_id = ?
          `).bind(studentId, schoolId).run();

          studentId = null;
        }

        if (await studentUIDExists(env, uid)) continue;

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

// ======================================
// EDIT STUDENT - UID UNCHANGED
// ======================================

export async function onRequestPut({ request, env }) {
  try {
    const admin = await getSchoolAdmin(request, env);
    const body = await request.json();
    const id = Number(body.id);

    if (!Number.isInteger(id) || id <= 0) {
      return fail("সঠিক Student নির্বাচন করুন।");
    }

    const existing = await getStudent(env, admin.school_id, id);

    if (!existing) return fail("শিক্ষার্থী পাওয়া যায়নি।", 404);

    if (isArchived(existing)) {
      return fail("Archived শিক্ষার্থীর তথ্য পরিবর্তন করা যাবে না।");
    }

    const s = readStudent(body);
    const validation = validateStudent(s);

    if (validation) return fail(validation);

    await env.DB.prepare(`
      UPDATE students SET
        student_name = ?,
        father_name = ?,
        mother_name = ?,
        date_of_birth = ?,
        class = ?,
        group_name = ?,
        mobile = ?,
        address = ?,
        roll_no = ?,
        registration_no = ?
      WHERE id = ?
        AND school_id = ?
        AND archived_at IS NULL
    `).bind(
      s.student_name,
      s.father_name,
      s.mother_name,
      s.date_of_birth,
      s.studentClass,
      s.group_name || null,
      s.mobile,
      s.address,
      s.roll_no || null,
      s.registration_no || null,
      id,
      admin.school_id
    ).run();

    return Response.json({
      success: true,
      message: "শিক্ষার্থীর তথ্য আপডেট হয়েছে।",
      student_uid: existing.student_uid
    });

  } catch (error) {
    return fail("শিক্ষার্থীর তথ্য আপডেট করা যায়নি।", 400);
  }
}

// ======================================
// PATCH: STATUS / RESET / RESTORE
// ======================================

export async function onRequestPatch({ request, env }) {
  try {
    const admin = await getSchoolAdmin(request, env);
    const body = await request.json();
    const id = Number(body.id);

    if (!Number.isInteger(id) || id <= 0) {
      return fail("সঠিক Student নির্বাচন করুন।");
    }

    const student = await getStudent(env, admin.school_id, id);

    if (!student) {
      return fail("শিক্ষার্থী পাওয়া যায়নি।", 404);
    }

    // RESTORE STUDENT
    if (body.action === "restore") {
      if (!isArchived(student)) {
        return fail("শিক্ষার্থী ইতোমধ্যে Active তালিকায় আছে।");
      }

      const account = await env.DB.prepare(`
        SELECT id
        FROM portal_accounts
        WHERE student_id = ?
          AND school_id = ?
          AND role = 'student'
        LIMIT 1
      `).bind(id, admin.school_id).first();

      if (!account) {
        return fail("Student Login Account পাওয়া যায়নি।");
      }

      await env.DB.batch([
        env.DB.prepare(`
          UPDATE students
          SET archived_at = NULL,
              status = 'active'
          WHERE id = ? AND school_id = ?
        `).bind(id, admin.school_id),

        env.DB.prepare(`
          UPDATE portal_accounts
          SET status = 'active'
          WHERE student_id = ?
            AND school_id = ?
            AND role = 'student'
        `).bind(id, admin.school_id)
      ]);

      return Response.json({
        success: true,
        message: "শিক্ষার্থী Restore হয়েছে। আগের UID ও Password বহাল আছে।",
        student_uid: student.student_uid
      });
    }

    // OTHER ACTIONS ARE NOT ALLOWED FOR ARCHIVED STUDENTS
    if (isArchived(student)) {
      return fail("Archived শিক্ষার্থীকে আগে Restore করুন।");
    }

    // CHANGE STATUS
    if (body.action === "status") {
      const status = String(body.status || "");

      if (!["active", "inactive"].includes(status)) {
        return fail("সঠিক Status নির্বাচন করুন।");
      }

      await env.DB.batch([
        env.DB.prepare(`
          UPDATE students
          SET status = ?
          WHERE id = ? AND school_id = ?
            AND archived_at IS NULL
        `).bind(status, id, admin.school_id),

        env.DB.prepare(`
          UPDATE portal_accounts
          SET status = ?
          WHERE student_id = ?
            AND school_id = ?
            AND role = 'student'
        `).bind(status, id, admin.school_id)
      ]);

      return Response.json({
        success: true,
        message: "Student Status পরিবর্তন হয়েছে।"
      });
    }

    // RESET PASSWORD
    if (body.action === "reset_password") {
      const password =
        String(body.password || "").trim() || generatePassword();

      if (password.length < 6) {
        return fail("Password কমপক্ষে ৬ অক্ষরের হতে হবে।");
      }

      const passwordHash = await makePasswordHash(password);

      const result = await env.DB.prepare(`
        UPDATE portal_accounts
        SET password_hash = ?
        WHERE student_id = ?
          AND school_id = ?
          AND role = 'student'
          AND status = 'active'
      `).bind(passwordHash, id, admin.school_id).run();

      if (!result.meta.changes) {
        return fail("Active Student Login Account পাওয়া যায়নি।");
      }

      return Response.json({
        success: true,
        message: "Password পরিবর্তন হয়েছে।",
        initial_password: password
      });
    }

    return fail("অজানা Action।");

  } catch (error) {
    return fail("অনুরোধটি সম্পন্ন করা যায়নি।", 400);
  }
}

// ======================================
// ARCHIVE STUDENT
// DELETE METHOD = ARCHIVE ONLY
// NO PERMANENT DELETE
// ======================================

export async function onRequestDelete({ request, env }) {
  try {
    const admin = await getSchoolAdmin(request, env);
    const body = await request.json();
    const id = Number(body.id);

    if (!Number.isInteger(id) || id <= 0) {
      return fail("সঠিক Student নির্বাচন করুন।");
    }

    const student = await getStudent(env, admin.school_id, id);

    if (!student) {
      return fail("শিক্ষার্থী পাওয়া যায়নি।", 404);
    }

    if (isArchived(student)) {
      return Response.json({
        success: true,
        message: "শিক্ষার্থী ইতোমধ্যে Archived আছে।"
      });
    }

    await env.DB.batch([
      env.DB.prepare(`
        UPDATE students
        SET archived_at = CURRENT_TIMESTAMP,
            status = 'inactive'
        WHERE id = ?
          AND school_id = ?
          AND archived_at IS NULL
      `).bind(id, admin.school_id),

      env.DB.prepare(`
        UPDATE portal_accounts
        SET status = 'inactive'
        WHERE student_id = ?
          AND school_id = ?
          AND role = 'student'
      `).bind(id, admin.school_id)
    ]);

    return Response.json({
      success: true,
      message: "শিক্ষার্থী Archive হয়েছে। Login বন্ধ এবং UID ও ইতিহাস সংরক্ষিত আছে।",
      student_uid: student.student_uid
    });

  } catch (error) {
    return fail("শিক্ষার্থী Archive করা যায়নি।", 400);
  }
}
