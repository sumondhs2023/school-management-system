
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
  if (!env.SESSION_SECRET) throw new Error("Session configuration missing");

  const token = decodeURIComponent(match[1]);
  const parts = token.split(".");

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

  let session;

  try {
    session = JSON.parse(
      new TextDecoder().decode(decode(payload))
    );
  } catch {
    throw new Error("Invalid session");
  }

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

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=UTF-8",
      "Cache-Control": "no-store"
    }
  });
}

function generateStudentUID() {
  const bytes = crypto.getRandomValues(new Uint32Array(1));
  return String(10000000 + (bytes[0] % 90000000));
}

function generatePassword() {
  const chars =
    "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789@#$";

  const bytes = crypto.getRandomValues(new Uint8Array(12));

  return Array.from(
    bytes,
    b => chars[b % chars.length]
  ).join("");
}

async function studentUIDExists(env, uid) {
  const student = await env.DB.prepare(`
    SELECT id FROM students
    WHERE student_uid = ?
    LIMIT 1
  `).bind(uid).first();

  if (student) return true;

  const account = await env.DB.prepare(`
    SELECT id FROM portal_accounts
    WHERE username = ?
    LIMIT 1
  `).bind(uid).first();

  return !!account;
}

async function createUniqueUID(env) {
  for (let i = 0; i < 30; i++) {
    const uid = generateStudentUID();

    if (!(await studentUIDExists(env, uid))) {
      return uid;
    }
  }

  throw new Error("Unique Student ID তৈরি করা যায়নি");
}

async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations: 100000,
      hash: "SHA-256"
    },
    key,
    256
  );

  const toHex = bytes =>
    Array.from(bytes)
      .map(b => b.toString(16).padStart(2, "0"))
      .join("");

  return `pbkdf2$100000$${toHex(salt)}$${toHex(
    new Uint8Array(bits)
  )}`;
}

async function getStudent(env, id, schoolId) {
  return await env.DB.prepare(`
    SELECT *
    FROM students
    WHERE id = ? AND school_id = ?
    LIMIT 1
  `).bind(id, schoolId).first();
}

const VALID_CLASSES = ["6", "7", "8", "9", "10"];

const VALID_GROUPS = [
  "Science",
  "Humanities",
  "Commerce",
  "Vocational"
];

function validateStudentClass(studentClass, groupName, rollNo, registrationNo) {
  if (!VALID_CLASSES.includes(studentClass)) {
    return "শ্রেণি ৬ থেকে ১০ নির্বাচন করুন";
  }

  if (["8", "9", "10"].includes(studentClass)) {
    if (!rollNo || !registrationNo) {
      return "এই শ্রেণির জন্য Roll ও Registration Number প্রয়োজন";
    }
  }

  if (["9", "10"].includes(studentClass)) {
    if (!VALID_GROUPS.includes(groupName)) {
      return "সঠিক বিভাগ নির্বাচন করুন";
    }
  } else if (groupName) {
    return "শ্রেণি ৬ থেকে ৮-এ বিভাগ প্রয়োজন নেই";
  }

  return null;
}

// GET: Active অথবা Archived শিক্ষার্থী
async function onRequestGet({ request, env }) {
  try {
    const admin = await getSchoolAdmin(request, env);
    const url = new URL(request.url);

    const archived = url.searchParams.get("archived") === "1";

    const condition = archived
      ? "s.status = 'archived'"
      : "(s.status IS NULL OR s.status != 'archived')";

    const result = await env.DB.prepare(`
      SELECT
        s.id,
        s.application_no,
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
        s.created_at,
        p.username AS login_username,
        p.status AS login_status
      FROM students s
      LEFT JOIN portal_accounts p
        ON p.student_id = s.id
        AND p.school_id = s.school_id
        AND p.role = 'student'
      WHERE s.school_id = ?
        AND ${condition}
      ORDER BY s.id DESC
      LIMIT 500
    `).bind(admin.school_id).all();

    return json({
      success: true,
      students: result.results || [],
      total: (result.results || []).length,
      archived
    });

  } catch (error) {
    return json({
      success: false,
      message: error.message
    }, 401);
  }
}

// POST: নতুন শিক্ষার্থী তৈরি
async function onRequestPost({ request, env }) {
  try {
    const admin = await getSchoolAdmin(request, env);
    const data = await request.json();

    const studentName = String(data.student_name || "").trim();
    const studentClass = String(data.class || "").trim();
    const groupName = String(data.group_name || "").trim();
    const rollNo = String(data.roll_no || "").trim();
    const registrationNo = String(data.registration_no || "").trim();

    if (!studentName || !studentClass) {
      return json({
        success: false,
        message: "শিক্ষার্থীর নাম ও শ্রেণি দিতে হবে"
      }, 400);
    }

    const validationError = validateStudentClass(
      studentClass,
      groupName,
      rollNo,
      registrationNo
    );

    if (validationError) {
      return json({
        success: false,
        message: validationError
      }, 400);
    }

    const uid = await createUniqueUID(env);
    const password = generatePassword();
    const passwordHash = await hashPassword(password);

    const applicationNo =
      "STU-" + Date.now() + "-" +
      crypto.randomUUID().slice(0, 8).toUpperCase();

    const insert = await env.DB.prepare(`
      INSERT INTO students (
        application_no,
        student_uid,
        student_name,
        father_name,
        mother_name,
        date_of_birth,
        class,
        mobile,
        address,
        status,
        roll_no,
        registration_no,
        school_id,
        group_name
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?)
    `).bind(
      applicationNo,
      uid,
      studentName,
      data.father_name || null,
      data.mother_name || null,
      data.date_of_birth || null,
      studentClass,
      data.mobile || null,
      data.address || null,
      rollNo || null,
      registrationNo || null,
      admin.school_id,
      groupName || null
    ).run();

    const studentId = insert.meta.last_row_id;

    try {
      await env.DB.prepare(`
        INSERT INTO portal_accounts (
          username,
          password_hash,
          role,
          school_id,
          student_id,
          status
        ) VALUES (?, ?, 'student', ?, ?, 'active')
      `).bind(
        uid,
        passwordHash,
        admin.school_id,
        studentId
      ).run();

    } catch (accountError) {
      // Account তৈরি ব্যর্থ হলে নতুন Student row পরিষ্কার করা
      await env.DB.prepare(`
        DELETE FROM students
        WHERE id = ? AND school_id = ?
      `).bind(studentId, admin.school_id).run();

      throw accountError;
    }

    return json({
      success: true,
      message: "শিক্ষার্থী সফলভাবে যোগ হয়েছে",
      student: {
        id: studentId,
        student_uid: uid,
        student_name: studentName,
        class: studentClass
      },
      login: {
        username: uid,
        password
      }
    });

  } catch (error) {
    return json({
      success: false,
      message: error.message
    }, 400);
  }
}

// PUT: শিক্ষার্থীর তথ্য পরিবর্তন
async function onRequestPut({ request, env }) {
  try {
    const admin = await getSchoolAdmin(request, env);
    const data = await request.json();

    const id = Number(data.id);

    if (!Number.isInteger(id) || id <= 0) {
      return json({
        success: false,
        message: "সঠিক শিক্ষার্থী নির্বাচন করুন"
      }, 400);
    }

    const student = await getStudent(
      env,
      id,
      admin.school_id
    );

    if (!student || student.status === "archived") {
      return json({
        success: false,
        message: "শিক্ষার্থী পাওয়া যায়নি"
      }, 404);
    }

    const studentName = String(data.student_name || "").trim();
    const studentClass = String(data.class || "").trim();
    const groupName = String(data.group_name || "").trim();
    const rollNo = String(data.roll_no || "").trim();
    const registrationNo = String(data.registration_no || "").trim();

    if (!studentName || !studentClass) {
      return json({
        success: false,
        message: "শিক্ষার্থীর নাম ও শ্রেণি প্রয়োজন"
      }, 400);
    }

    const validationError = validateStudentClass(
      studentClass,
      groupName,
      rollNo,
      registrationNo
    );

    if (validationError) {
      return json({
        success: false,
        message: validationError
      }, 400);
    }

    await env.DB.prepare(`
      UPDATE students SET
        student_name = ?,
        father_name = ?,
        mother_name = ?,
        date_of_birth = ?,
        class = ?,
        group_name = ?,
        roll_no = ?,
        registration_no = ?,
        mobile = ?,
        address = ?
      WHERE id = ? AND school_id = ?
    `).bind(
      studentName,
      data.father_name || null,
      data.mother_name || null,
      data.date_of_birth || null,
      studentClass,
      groupName || null,
      rollNo || null,
      registrationNo || null,
      data.mobile || null,
      data.address || null,
      id,
      admin.school_id
    ).run();

    return json({
      success: true,
      message: "শিক্ষার্থীর তথ্য আপডেট হয়েছে",
      student_uid: student.student_uid
    });

  } catch (error) {
    return json({
      success: false,
      message: error.message
    }, 400);
  }
}

// PATCH: Restore, Status পরিবর্তন, Password Reset
async function onRequestPatch({ request, env }) {
  try {
    const admin = await getSchoolAdmin(request, env);
    const data = await request.json();

    const id = Number(data.id);

    if (!Number.isInteger(id) || id <= 0) {
      return json({
        success: false,
        message: "সঠিক শিক্ষার্থী নির্বাচন করুন"
      }, 400);
    }

    const student = await getStudent(
      env,
      id,
      admin.school_id
    );

    if (!student) {
      return json({
        success: false,
        message: "শিক্ষার্থী পাওয়া যায়নি"
      }, 404);
    }

    // RESTORE
    if (data.action === "restore") {
      if (student.status !== "archived") {
        return json({
          success: false,
          message: "শিক্ষার্থী আগে থেকেই সক্রিয় আছে"
        }, 400);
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
        return json({
          success: false,
          message: "Student Login Account পাওয়া যায়নি"
        }, 409);
      }

      await env.DB.batch([
        env.DB.prepare(`
          UPDATE students
          SET status = 'active'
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

      return json({
        success: true,
        message: "শিক্ষার্থী Restore হয়েছে। আগের Unique ID অপরিবর্তিত আছে।",
        student_uid: student.student_uid
      });
    }

    if (student.status === "archived") {
      return json({
        success: false,
        message: "Archived শিক্ষার্থী আগে Restore করুন"
      }, 400);
    }

    // ACTIVE / INACTIVE
    if (data.action === "status") {
      if (!["active", "inactive"].includes(data.status)) {
        return json({
          success: false,
          message: "সঠিক Status নির্বাচন করুন"
        }, 400);
      }

      await env.DB.batch([
        env.DB.prepare(`
          UPDATE students
          SET status = ?
          WHERE id = ? AND school_id = ?
        `).bind(data.status, id, admin.school_id),

        env.DB.prepare(`
          UPDATE portal_accounts
          SET status = ?
          WHERE student_id = ?
            AND school_id = ?
            AND role = 'student'
        `).bind(data.status, id, admin.school_id)
      ]);

      return json({
        success: true,
        message: "শিক্ষার্থীর Status পরিবর্তন হয়েছে"
      });
    }

    // PASSWORD RESET
    if (data.action === "reset_password") {
      const account = await env.DB.prepare(`
        SELECT id
        FROM portal_accounts
        WHERE student_id = ?
          AND school_id = ?
          AND role = 'student'
        LIMIT 1
      `).bind(id, admin.school_id).first();

      if (!account) {
        return json({
          success: false,
          message: "Student Login Account পাওয়া যায়নি"
        }, 404);
      }

      const password = generatePassword();
      const passwordHash = await hashPassword(password);

      // Status পরিবর্তন করা হচ্ছে না
      await env.DB.prepare(`
        UPDATE portal_accounts
        SET password_hash = ?
        WHERE student_id = ?
          AND school_id = ?
          AND role = 'student'
      `).bind(
        passwordHash,
        id,
        admin.school_id
      ).run();

      return json({
        success: true,
        message: "নতুন Password তৈরি হয়েছে",
        username: student.student_uid,
        password
      });
    }

    return json({
      success: false,
      message: "অজানা Action"
    }, 400);

  } catch (error) {
    return json({
      success: false,
      message: error.message
    }, 400);
  }
}

// DELETE: আসলে Permanent Delete নয়, Archive
async function onRequestDelete({ request, env }) {
  try {
    const admin = await getSchoolAdmin(request, env);
    const url = new URL(request.url);

    let data = {};

    try {
      data = await request.json();
    } catch {
      data = {};
    }

    // URL ?id= অথবা JSON body—দুইভাবেই ID গ্রহণ
    const id = Number(
      url.searchParams.get("id") || data.id
    );

    if (!Number.isInteger(id) || id <= 0) {
      return json({
        success: false,
        message: "সঠিক শিক্ষার্থী নির্বাচন করুন"
      }, 400);
    }

    const student = await getStudent(
      env,
      id,
      admin.school_id
    );

    if (!student) {
      return json({
        success: false,
        message: "শিক্ষার্থী পাওয়া যায়নি"
      }, 404);
    }

    if (student.status === "archived") {
      return json({
        success: false,
        message: "শিক্ষার্থী ইতিমধ্যে Archived"
      }, 400);
    }

    await env.DB.batch([
      env.DB.prepare(`
        UPDATE students
        SET status = 'archived'
        WHERE id = ? AND school_id = ?
      `).bind(id, admin.school_id),

      env.DB.prepare(`
        UPDATE portal_accounts
        SET status = 'inactive'
        WHERE student_id = ?
          AND school_id = ?
          AND role = 'student'
      `).bind(id, admin.school_id)
    ]);

    return json({
      success: true,
      message: "শিক্ষার্থী Archive হয়েছে। Unique ID ও পুরোনো রেকর্ড সংরক্ষিত আছে। Login বন্ধ করা হয়েছে।",
      student_uid: student.student_uid
    });

  } catch (error) {
    return json({
      success: false,
      message: error.message
    }, 400);
  }
}
