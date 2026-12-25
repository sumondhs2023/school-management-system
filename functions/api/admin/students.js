
function decode(value) {
  let base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  base64 += "=".repeat((4 - base64.length % 4) % 4);
  const binary = atob(base64);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

function json(data, status = 200) {
  return Response.json(data, { status });
}

function error(message, status = 400) {
  return json({ success: false, message }, status);
}

function clean(value) {
  return String(value ?? "").trim();
}

const GROUPS = [
  "Science",
  "Humanities",
  "Commerce",
  "Vocational"
];

function validateClassGroup(className, groupName) {
  if (!["6", "7", "8", "9", "10"].includes(className)) {
    throw new Error("শ্রেণি ৬ থেকে ১০-এর মধ্যে নির্বাচন করুন।");
  }

  if (["9", "10"].includes(className)) {
    if (!GROUPS.includes(groupName)) {
      throw new Error("৯ ও ১০ শ্রেণির জন্য সঠিক গ্রুপ নির্বাচন করুন।");
    }
  } else if (groupName !== "") {
    throw new Error("৬ থেকে ৮ শ্রেণিতে গ্রুপ নির্বাচন করা যাবে না।");
  }
}

// ক্লাস অনুযায়ী Roll ও Registration যাচাই
function validateStudentNumbers(className, rollNo, registrationNo) {
  if (["8", "9", "10"].includes(className)) {
    if (!rollNo || !registrationNo) {
      throw new Error(
        "৮ থেকে ১০ শ্রেণির জন্য রোল ও রেজিস্ট্রেশন নম্বর বাধ্যতামূলক।"
      );
    }
  }
}

async function getSchoolAdmin(request, env) {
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

  const admin = await env.DB.prepare(`
    SELECT id, username, role, school_id
    FROM admins
    WHERE username = ?
    LIMIT 1
  `).bind(session.username).first();

  if (
    !admin ||
    admin.role !== "school_admin" ||
    !admin.school_id ||
    (session.role && session.role !== admin.role)
  ) {
    throw new Error("School admin only");
  }

  const school = await env.DB.prepare(`
    SELECT id
    FROM schools
    WHERE id = ? AND status = 'approved'
    LIMIT 1
  `).bind(admin.school_id).first();

  if (!school) throw new Error("School not approved");

  return admin;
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

function generateInitialPassword() {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789@#";
  const random = crypto.getRandomValues(new Uint8Array(12));

  return Array.from(random)
    .map(value => chars[value % chars.length])
    .join("");
}

function generateStudentUID() {
  const random = crypto.getRandomValues(new Uint32Array(1))[0];
  return String(10000000 + (random % 90000000));
}

async function studentUIDExists(env, uid) {
  const existing = await env.DB.prepare(`
    SELECT 1
    FROM students
    WHERE student_uid = ?

    UNION ALL

    SELECT 1
    FROM portal_accounts
    WHERE username = ?

    LIMIT 1
  `).bind(uid, uid).first();

  return !!existing;
}

async function checkRoll(env, schoolId, className, rollNo, exceptId = 0) {
  if (!rollNo) return false;

  const found = await env.DB.prepare(`
    SELECT id
    FROM students
    WHERE school_id = ?
      AND class = ?
      AND roll_no = ?
      AND id != ?
    LIMIT 1
  `).bind(schoolId, className, rollNo, exceptId).first();

  return !!found;
}

async function checkRegistration(
  env,
  schoolId,
  registrationNo,
  exceptId = 0
) {
  if (!registrationNo) return false;

  const found = await env.DB.prepare(`
    SELECT id
    FROM students
    WHERE school_id = ?
      AND registration_no = ?
      AND id != ?
    LIMIT 1
  `).bind(schoolId, registrationNo, exceptId).first();

  return !!found;
}

// শিক্ষার্থীদের তালিকা
export async function onRequestGet({ request, env }) {
  try {
    const admin = await getSchoolAdmin(request, env);

    const result = await env.DB.prepare(`
      SELECT
        s.id,
        s.student_uid,
        s.application_no,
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
        s.created_at,
        p.username
      FROM students s
      LEFT JOIN portal_accounts p
        ON p.student_id = s.id
        AND p.school_id = s.school_id
        AND p.role = 'student'
      WHERE s.school_id = ?
      ORDER BY s.id DESC
    `).bind(admin.school_id).all();

    return json({
      success: true,
      students: result.results || []
    });

  } catch (e) {
    return error(
      "অনুমতি নেই। আবার School Admin হিসেবে লগইন করুন।",
      401
    );
  }
}

// নতুন শিক্ষার্থী তৈরি
export async function onRequestPost({ request, env }) {
  let schoolId = null;

  try {
    const admin = await getSchoolAdmin(request, env);
    schoolId = admin.school_id;

    const body = await request.json();

    const student_name = clean(body.student_name);
    const father_name = clean(body.father_name);
    const mother_name = clean(body.mother_name);
    const date_of_birth = clean(body.date_of_birth);
    const className = clean(body.class);
    const groupName = clean(body.group_name);
    const mobile = clean(body.mobile);
    const address = clean(body.address);
    const roll_no = clean(body.roll_no);
    const registration_no = clean(body.registration_no);

    if (!student_name || !className) {
      return error("শিক্ষার্থীর নাম ও শ্রেণি দিতে হবে।");
    }

    validateClassGroup(className, groupName);
    validateStudentNumbers(className, roll_no, registration_no);

    if (await checkRoll(env, schoolId, className, roll_no)) {
      return error("এই শ্রেণিতে রোল নম্বরটি আগে থেকেই রয়েছে।", 409);
    }

    if (await checkRegistration(env, schoolId, registration_no)) {
      return error("এই রেজিস্ট্রেশন নম্বরটি আগে থেকেই রয়েছে।", 409);
    }

    const columnsResult = await env.DB.prepare(
      "PRAGMA table_info(students)"
    ).all();

    const columns = new Set(
      (columnsResult.results || []).map(column => column.name)
    );

    if (!columns.has("student_uid") || !columns.has("archived_at")) {
      return error(
        "Database-এ প্রয়োজনীয় student_uid অথবা archived_at কলাম নেই।",
        500
      );
    }

    const initialPassword = generateInitialPassword();
    const password_hash = await makePasswordHash(initialPassword);

    const applicationNo =
      "STD-" + Date.now() + "-" +
      crypto.randomUUID().slice(0, 8).toUpperCase();

    let created = false;
    let studentUID = null;
    let studentId = null;

    for (let attempt = 0; attempt < 20; attempt++) {
      const uid = generateStudentUID();

      if (await studentUIDExists(env, uid)) continue;

      let insertedId = null;

      try {
        const inserted = await env.DB.prepare(`
          INSERT INTO students (
            student_uid,
            application_no,
            student_name,
            father_name,
            mother_name,
            date_of_birth,
            class,
            group_name,
            mobile,
            address,
            status,
            roll_no,
            registration_no,
            school_id
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?)
        `).bind(
          uid,
          applicationNo,
          student_name,
          father_name,
          mother_name,
          date_of_birth,
          className,
          groupName,
          mobile,
          address,
          roll_no,
          registration_no,
          schoolId
        ).run();

        insertedId = inserted.meta.last_row_id;

        if (!insertedId) {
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
          uid,
          password_hash,
          schoolId,
          insertedId
        ).run();

        studentId = insertedId;
        studentUID = uid;
        created = true;
        break;

      } catch (e) {
        if (insertedId) {
          await env.DB.prepare(`
            DELETE FROM students
            WHERE id = ? AND school_id = ?
          `).bind(insertedId, schoolId).run();
        }

        const message = String(e.message || "").toLowerCase();

        if (message.includes("unique")) continue;

        throw e;
      }
    }

    if (!created) {
      throw new Error("Unique Student ID তৈরি করা যায়নি");
    }

    return json({
      success: true,
      message: "শিক্ষার্থী ও Login Account তৈরি হয়েছে।",
      student_id: studentId,
      student_uid: studentUID,
      username: studentUID,
      initial_password: initialPassword
    }, 201);

  } catch (e) {
    return error(
      "শিক্ষার্থী তৈরি করা যায়নি। তথ্য, Database ও Admin Login যাচাই করুন।",
      400
    );
  }
}

// শিক্ষার্থীর তথ্য Edit
export async function onRequestPut({ request, env }) {
  try {
    const admin = await getSchoolAdmin(request, env);
    const body = await request.json();

    const id = Number(body.id);
    const student_name = clean(body.student_name);
    const className = clean(body.class);
    const groupName = clean(body.group_name);
    const roll_no = clean(body.roll_no);
    const registration_no = clean(body.registration_no);

    if (!Number.isInteger(id) || id <= 0) {
      return error("সঠিক শিক্ষার্থী নির্বাচন করুন।");
    }

    if (!student_name || !className) {
      return error("নাম ও শ্রেণি দিতে হবে।");
    }

    validateClassGroup(className, groupName);
    validateStudentNumbers(className, roll_no, registration_no);

    const student = await env.DB.prepare(`
      SELECT id, archived_at
      FROM students
      WHERE id = ? AND school_id = ?
      LIMIT 1
    `).bind(id, admin.school_id).first();

    if (!student) {
      return error("শিক্ষার্থী পাওয়া যায়নি।", 404);
    }

    if (student.archived_at) {
      return error("Archive করা শিক্ষার্থীর তথ্য Edit করা যাবে না।");
    }

    if (
      await checkRoll(
        env,
        admin.school_id,
        className,
        roll_no,
        id
      )
    ) {
      return error("এই শ্রেণিতে রোল নম্বরটি আগে থেকেই রয়েছে।", 409);
    }

    if (
      await checkRegistration(
        env,
        admin.school_id,
        registration_no,
        id
      )
    ) {
      return error("এই রেজিস্ট্রেশন নম্বরটি আগে থেকেই রয়েছে।", 409);
    }

    const result = await env.DB.prepare(`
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
      WHERE id = ? AND school_id = ?
    `).bind(
      student_name,
      clean(body.father_name),
      clean(body.mother_name),
      clean(body.date_of_birth),
      className,
      groupName,
      clean(body.mobile),
      clean(body.address),
      roll_no,
      registration_no,
      id,
      admin.school_id
    ).run();

    if (!result.meta.changes) {
      return error("তথ্য আপডেট করা যায়নি।", 404);
    }

    return json({
      success: true,
      message: "শিক্ষার্থীর তথ্য আপডেট হয়েছে। Unique Student ID অপরিবর্তিত রয়েছে।"
    });

  } catch (e) {
    return error(
      "তথ্য আপডেট করা যায়নি। আবার লগইন করুন অথবা তথ্য যাচাই করুন।",
      400
    );
  }
}

// Status, Password Reset, Archive ও Restore
export async function onRequestPatch({ request, env }) {
  try {
    const admin = await getSchoolAdmin(request, env);
    const body = await request.json();

    const id = Number(body.id);
    const action = clean(body.action);

    if (!Number.isInteger(id) || id <= 0) {
      return error("সঠিক শিক্ষার্থী নির্বাচন করুন।");
    }

    const student = await env.DB.prepare(`
      SELECT id, archived_at
      FROM students
      WHERE id = ? AND school_id = ?
      LIMIT 1
    `).bind(id, admin.school_id).first();

    if (!student) {
      return error("শিক্ষার্থী পাওয়া যায়নি।", 404);
    }

    if (action === "archive") {
      if (student.archived_at) {
        return error("শিক্ষার্থী ইতিমধ্যে Archive করা আছে।");
      }

      await env.DB.batch([
        env.DB.prepare(`
          UPDATE students
          SET archived_at = CURRENT_TIMESTAMP,
              status = 'inactive'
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
        message: "শিক্ষার্থী Archive হয়েছে। UID ও পুরোনো তথ্য সংরক্ষিত আছে।"
      });
    }

    if (action === "restore") {
      if (!student.archived_at) {
        return error("শিক্ষার্থী Archive করা নেই।");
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

      return json({
        success: true,
        message: "শিক্ষার্থী Restore হয়েছে। আগের UID অপরিবর্তিত আছে।"
      });
    }

    if (student.archived_at) {
      return error("Archive করা শিক্ষার্থীর এই Action করা যাবে না।");
    }

    if (action === "status") {
      const status = clean(body.status);

      if (!["active", "inactive"].includes(status)) {
        return error("সঠিক Status নির্বাচন করুন।");
      }

      await env.DB.batch([
        env.DB.prepare(`
          UPDATE students SET status = ?
          WHERE id = ? AND school_id = ?
        `).bind(status, id, admin.school_id),

        env.DB.prepare(`
          UPDATE portal_accounts SET status = ?
          WHERE student_id = ?
            AND school_id = ?
            AND role = 'student'
        `).bind(status, id, admin.school_id)
      ]);

      return json({
        success: true,
        message: status === "active"
          ? "শিক্ষার্থী অ্যাকাউন্ট চালু হয়েছে।"
          : "শিক্ষার্থী অ্যাকাউন্ট বন্ধ হয়েছে।"
      });
    }

    if (action === "reset_password") {
      const password = String(body.password || "");

      if (password.length < 8 || password.length > 128) {
        return error("নতুন Password ৮ থেকে ১২৮ অক্ষরের হতে হবে।");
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
        return error("শিক্ষার্থীর Login Account পাওয়া যায়নি।", 404);
      }

      const password_hash = await makePasswordHash(password);

      await env.DB.prepare(`
        UPDATE portal_accounts
        SET password_hash = ?
        WHERE student_id = ?
          AND school_id = ?
          AND role = 'student'
      `).bind(
        password_hash,
        id,
        admin.school_id
      ).run();

      return json({
        success: true,
        message: "Password Reset হয়েছে।"
      });
    }

    return error("সঠিক Action দেওয়া হয়নি।");

  } catch (e) {
    return error(
      "অনুরোধ সম্পন্ন হয়নি। আবার লগইন করুন অথবা তথ্য যাচাই করুন।",
      400
    );
  }
}

// পুরোনো Delete Request-ও স্থায়ীভাবে Delete না করে Archive করবে
export async function onRequestDelete({ request, env }) {
  try {
    const admin = await getSchoolAdmin(request, env);
    const body = await request.json();
    const id = Number(body.id);

    if (!Number.isInteger(id) || id <= 0) {
      return error("সঠিক শিক্ষার্থী নির্বাচন করুন।");
    }

    const student = await env.DB.prepare(`
      SELECT id, archived_at
      FROM students
      WHERE id = ? AND school_id = ?
      LIMIT 1
    `).bind(id, admin.school_id).first();

    if (!student) {
      return error("শিক্ষার্থী পাওয়া যায়নি।", 404);
    }

    if (student.archived_at) {
      return error("শিক্ষার্থী ইতিমধ্যে Archive করা আছে।");
    }

    await env.DB.batch([
      env.DB.prepare(`
        UPDATE students
        SET archived_at = CURRENT_TIMESTAMP,
            status = 'inactive'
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
      message: "শিক্ষার্থী Archive হয়েছে। স্থায়ীভাবে Delete করা হয়নি।"
    });

    } catch (e) {
    console.error("STUDENT_CREATE_ERROR:", e);

    return error(
      "শিক্ষার্থী তৈরি করা যায়নি। Error Log পরীক্ষা করুন।",
      400
    );
  }