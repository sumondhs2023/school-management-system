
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

async function authorize(request, env) {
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
    throw new Error("Session expired");
  }

  const admin = await env.DB.prepare(`
    SELECT id, role, school_id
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
    throw new Error("School Admin only");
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

const GROUPS = [
  "Science",
  "Humanities",
  "Commerce",
  "Vocational"
];

function validClass(value) {
  return ["6", "7", "8", "9", "10"].includes(String(value));
}

function nextClass(value) {
  const map = {
    "6": "7",
    "7": "8",
    "8": "9",
    "9": "10"
  };

  return map[String(value)] || "";
}

// GET: নির্বাচিত শ্রেণির শিক্ষার্থী তালিকা
export async function onRequestGet({ request, env }) {
  try {
    const admin = await authorize(request, env);
    const url = new URL(request.url);
    const className = clean(url.searchParams.get("class"));

    if (!validClass(className)) {
      return json({
        success: false,
        message: "সঠিক শ্রেণি নির্বাচন করুন।"
      }, 400);
    }

    const result = await env.DB.prepare(`
      SELECT
        id,
        student_name,
        class,
        group_name,
        roll_no,
        registration_no,
        status
      FROM students
      WHERE school_id = ?
        AND class = ?
        AND status = 'active'
      ORDER BY CAST(roll_no AS INTEGER), student_name
    `).bind(admin.school_id, className).all();

    return json({
      success: true,
      students: result.results || [],
      from_class: className,
      to_class: nextClass(className)
    });

  } catch (error) {
    return json({
      success: false,
      message: "অনুমতি নেই। আবার School Admin হিসেবে লগইন করুন।"
    }, 401);
  }
}

// POST: শিক্ষার্থী উন্নীত অথবা একই শ্রেণিতে রাখা
export async function onRequestPost({ request, env }) {
  try {
    const admin = await authorize(request, env);
    const body = await request.json();

    const academicYear = clean(body.academic_year);
    const fromClass = clean(body.from_class);
    const students = Array.isArray(body.students)
      ? body.students
      : [];

    if (!/^\d{4}$/.test(academicYear)) {
      return json({
        success: false,
        message: "সঠিক বর্তমান শিক্ষাবর্ষ লিখুন।"
      }, 400);
    }

    if (!validClass(fromClass)) {
      return json({
        success: false,
        message: "সঠিক বর্তমান শ্রেণি নির্বাচন করুন।"
      }, 400);
    }

    if (!students.length || students.length > 500) {
      return json({
        success: false,
        message: "শিক্ষার্থী নির্বাচন করুন।"
      }, 400);
    }

    const toClass = nextClass(fromClass);

    if (!toClass) {
      return json({
        success: false,
        message: "দশম শ্রেণির শিক্ষার্থীদের এই Promotion দিয়ে পরবর্তী শ্রেণিতে নেওয়া যাবে না।"
      }, 400);
    }

    const ids = students.map(s => Number(s.student_id));

    if (
      ids.some(id => !Number.isInteger(id) || id <= 0) ||
      new Set(ids).size !== ids.length
    ) {
      return json({
        success: false,
        message: "শিক্ষার্থীর ID সঠিক নয় অথবা একই শিক্ষার্থী একাধিকবার আছে।"
      }, 400);
    }

    const prepared = [];

    for (const item of students) {
      const studentId = Number(item.student_id);
      const action = clean(item.action || "promote");

      if (!["promote", "hold"].includes(action)) {
        return json({
          success: false,
          message: "সঠিক Promotion Action নির্বাচন করুন।"
        }, 400);
      }

      const student = await env.DB.prepare(`
        SELECT id, student_name, class, group_name, roll_no
        FROM students
        WHERE id = ? AND school_id = ?
        LIMIT 1
      `).bind(studentId, admin.school_id).first();

      if (!student || String(student.class) !== fromClass) {
        return json({
          success: false,
          message: "একজন শিক্ষার্থীর বর্তমান শ্রেণি মিলছে না। তালিকা আবার লোড করুন।"
        }, 409);
      }

      const oldGroup = clean(student.group_name);
      const oldRoll = clean(student.roll_no);

      const already = await env.DB.prepare(`
        SELECT id
        FROM student_class_history
        WHERE student_id = ?
          AND school_id = ?
          AND academic_year = ?
        LIMIT 1
      `).bind(
        studentId,
        admin.school_id,
        academicYear
      ).first();

      if (already) {
        return json({
          success: false,
          message: student.student_name +
            " শিক্ষার্থীর এই শিক্ষাবর্ষের History আগে থেকেই আছে।"
        }, 409);
      }

      let newGroup = "";
      let newRoll = oldRoll;

      if (action === "promote") {
        newRoll = clean(item.new_roll_no);
        newGroup = clean(item.new_group_name);

        if (!newRoll || newRoll.length > 30) {
          return json({
            success: false,
            message: student.student_name +
              " শিক্ষার্থীর নতুন রোল নম্বর দিন।"
          }, 400);
        }

        if (["9", "10"].includes(toClass)) {
          if (!GROUPS.includes(newGroup)) {
            return json({
              success: false,
              message: student.student_name +
                " শিক্ষার্থীর জন্য সঠিক গ্রুপ নির্বাচন করুন।"
            }, 400);
          }
        } else {
          newGroup = "";
        }

        const duplicate = await env.DB.prepare(`
          SELECT id
          FROM students
          WHERE school_id = ?
            AND class = ?
            AND roll_no = ?
            AND id != ?
          LIMIT 1
        `).bind(
          admin.school_id,
          toClass,
          newRoll,
          studentId
        ).first();

        if (duplicate) {
          return json({
            success: false,
            message: "নতুন শ্রেণিতে রোল " + newRoll +
              " আগে থেকেই ব্যবহার হচ্ছে।"
          }, 409);
        }
      }

      prepared.push({
        studentId,
        action,
        oldClass: fromClass,
        oldGroup,
        oldRoll,
        newClass: action === "promote" ? toClass : fromClass,
        newGroup: action === "promote" ? newGroup : oldGroup,
        newRoll: action === "promote" ? newRoll : oldRoll
      });
    }

    // সব শিক্ষার্থীর History এবং Class Update একসঙ্গে
    const statements = [];

    for (const item of prepared) {
      statements.push(
        env.DB.prepare(`
          INSERT INTO student_class_history (
            student_id,
            school_id,
            academic_year,
            class_name,
            group_name,
            roll_no,
            record_type
          ) VALUES (?, ?, ?, ?, ?, ?, ?)
        `).bind(
          item.studentId,
          admin.school_id,
          academicYear,
          item.oldClass,
          item.oldGroup,
          item.oldRoll,
          item.action === "promote" ? "promotion" : "held"
        )
      );

      if (item.action === "promote") {
        statements.push(
          env.DB.prepare(`
            UPDATE students
            SET class = ?,
                group_name = ?,
                roll_no = ?
            WHERE id = ?
              AND school_id = ?
              AND class = ?
          `).bind(
            item.newClass,
            item.newGroup,
            item.newRoll,
            item.studentId,
            admin.school_id,
            fromClass
          )
        );
      }
    }

    await env.DB.batch(statements);

    const promoted = prepared.filter(
      s => s.action === "promote"
    ).length;

    const held = prepared.length - promoted;

    return json({
      success: true,
      message: "শ্রেণি উন্নীতকরণ সম্পন্ন হয়েছে।",
      total: prepared.length,
      promoted,
      held
    });

  } catch (error) {
    return json({
      success: false,
      message: "Promotion সম্পন্ন হয়নি। তথ্য ও Admin Login যাচাই করুন।"
    }, 400);
  }
}
