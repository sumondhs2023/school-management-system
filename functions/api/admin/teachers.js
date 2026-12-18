
function base64urlToBytes(value) {
  let base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  base64 += "=".repeat((4 - base64.length % 4) % 4);
  const binary = atob(base64);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

async function getSchoolAdmin(request, env) {
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(/(?:^|;\s*)admin_session=([^;]+)/);

  if (!match) throw new Error("Session missing");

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
    base64urlToBytes(signature),
    new TextEncoder().encode(payload)
  );

  if (!valid) throw new Error("Invalid signature");

  const session = JSON.parse(
    new TextDecoder().decode(base64urlToBytes(payload))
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

  if (!admin || admin.role !== "school_admin") {
    throw new Error("School admin only");
  }

  if (session.role && session.role !== admin.role) {
    throw new Error("Role mismatch");
  }

  if (!admin.school_id) throw new Error("School missing");

  const school = await env.DB.prepare(`
    SELECT id, school_name, status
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

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations,
      hash: "SHA-256"
    },
    key,
    256
  );

  const toHex = bytes =>
    Array.from(bytes)
      .map(b => b.toString(16).padStart(2, "0"))
      .join("");

  return `pbkdf2$${iterations}$${toHex(salt)}$${toHex(new Uint8Array(bits))}`;
}

function response(message, status = 400) {
  return Response.json(
    { success: false, message },
    { status }
  );
}

export async function onRequestGet({ request, env }) {
  try {
    if (!env.DB || !env.SESSION_SECRET) {
      return response("Server configuration missing", 500);
    }

    const admin = await getSchoolAdmin(request, env);

    const result = await env.DB.prepare(`
      SELECT
        t.id,
        t.teacher_name,
        t.mobile,
        t.email,
        t.designation,
        t.qualification,
        t.photo_url,
        t.joining_date,
        t.status,
        p.username
      FROM teachers t
      LEFT JOIN portal_accounts p
        ON p.teacher_id = t.id
        AND p.school_id = t.school_id
        AND p.role = 'teacher'
      WHERE t.school_id = ?
      ORDER BY t.id DESC
    `).bind(admin.school_id).all();

    return Response.json({
      success: true,
      teachers: result.results || []
    });

  } catch (error) {
    return response("অনুমতি নেই। আবার লগইন করুন।", 401);
  }
}

export async function onRequestPost({ request, env }) {
  let teacherId = null;
  let schoolId = null;

  try {
    if (!env.DB || !env.SESSION_SECRET) {
      return response("Server configuration missing", 500);
    }

    const admin = await getSchoolAdmin(request, env);
    schoolId = admin.school_id;

    const body = await request.json();

    const teacher_name = String(body.teacher_name || "").trim();
    const mobile = String(body.mobile || "").trim();
    const email = String(body.email || "").trim();
    const designation = String(body.designation || "").trim();
    const qualification = String(body.qualification || "").trim();
    const photo_url = String(body.photo_url || "").trim();
    const joining_date = String(body.joining_date || "").trim();
    const username = String(body.username || "").trim();
    const password = String(body.password || "");

    if (!teacher_name || !username || !password) {
      return response("শিক্ষকের নাম, Username ও Password দিতে হবে।");
    }

    if (username.length < 3 || username.length > 50) {
      return response("Username কমপক্ষে ৩ অক্ষরের হতে হবে।");
    }

    if (password.length < 8) {
      return response("Password কমপক্ষে ৮ অক্ষরের হতে হবে।");
    }

    if (password.length > 128) {
      return response("Password সর্বোচ্চ ১২৮ অক্ষরের হতে পারবে।");
    }

    const existing = await env.DB.prepare(`
      SELECT id FROM portal_accounts
      WHERE username = ?
      LIMIT 1
    `).bind(username).first();

    if (existing) {
      return response("এই Username আগে থেকেই ব্যবহার করা হয়েছে।", 409);
    }

    const password_hash = await makePasswordHash(password);

    const inserted = await env.DB.prepare(`
      INSERT INTO teachers (
        school_id,
        teacher_name,
        mobile,
        email,
        designation,
        qualification,
        photo_url,
        joining_date,
        status
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active')
    `).bind(
      schoolId,
      teacher_name,
      mobile,
      email,
      designation,
      qualification,
      photo_url,
      joining_date
    ).run();

    teacherId = inserted.meta.last_row_id;

    if (!teacherId) {
      throw new Error("Teacher creation failed");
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
      ) VALUES (?, ?, 'teacher', ?, ?, NULL, 'active')
    `).bind(
      username,
      password_hash,
      schoolId,
      teacherId
    ).run();

    return Response.json({
      success: true,
      message: "শিক্ষক ও Login Account তৈরি হয়েছে।",
      teacher_id: teacherId,
      username
    });

  } catch (error) {
    if (teacherId && schoolId) {
      try {
        await env.DB.prepare(`
          DELETE FROM teachers
          WHERE id = ? AND school_id = ?
        `).bind(teacherId, schoolId).run();
      } catch (_) {}
    }

    return response(
      "শিক্ষক তৈরি করা যায়নি। তথ্য ও Admin Login যাচাই করুন।",
      400
    );
  }
}
