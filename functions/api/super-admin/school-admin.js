
function base64urlToBytes(value) {
  let base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  base64 += "=".repeat((4 - base64.length % 4) % 4);
  const binary = atob(base64);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

async function verifySuperAdmin(request, env) {
  if (!env.DB || !env.SESSION_SECRET) return null;

  try {
    const cookie = request.headers.get("Cookie") || "";
    const match = cookie.match(/(?:^|;\s*)admin_session=([^;]+)/);
    if (!match) return null;

    const parts = match[1].split(".");
    if (parts.length !== 2) return null;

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

    if (!valid) return null;

    const session = JSON.parse(
      new TextDecoder().decode(base64urlToBytes(payload))
    );

    if (!session.username ||
        !Number.isFinite(session.exp) ||
        session.exp < Date.now()) return null;

    const admin = await env.DB.prepare(`
      SELECT id, username, role, school_id, status
      FROM admins
      WHERE username = ?
      LIMIT 1
    `).bind(session.username).first();

    if (!admin ||
        admin.role !== "super_admin" ||
        admin.school_id !== null ||
        admin.status !== "active") return null;

    return admin;
  } catch (error) {
    return null;
  }
}

function errorResponse(message, status = 400) {
  return Response.json({ success: false, message }, { status });
}

function bytesToHex(bytes) {
  return Array.from(bytes)
    .map(byte => byte.toString(16).padStart(2, "0"))
    .join("");
}

async function hashPassword(password) {
  const iterations = 100000;
  const salt = crypto.getRandomValues(new Uint8Array(16));

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const derived = await crypto.subtle.deriveBits({
    name: "PBKDF2",
    salt,
    iterations,
    hash: "SHA-256"
  }, key, 256);

  return "pbkdf2$" + iterations + "$" +
    bytesToHex(salt) + "$" +
    bytesToHex(new Uint8Array(derived));
}

function validUsername(username) {
  return /^[a-zA-Z0-9_.-]{4,30}$/.test(username);
}

// GET: স্কুল ও Admin তালিকা
export async function onRequestGet({ request, env }) {
  try {
    if (!await verifySuperAdmin(request, env)) {
      return errorResponse("Super Admin অনুমতি প্রয়োজন।", 403);
    }

    const result = await env.DB.prepare(`
      SELECT
        s.id AS school_id,
        s.eiin,
        s.school_name,
        s.status AS school_status,
        a.id AS admin_id,
        a.username AS admin_username,
        a.status AS admin_status
      FROM schools s
      LEFT JOIN admins a
        ON a.school_id = s.id
        AND a.role = 'school_admin'
      WHERE s.status = 'approved'
      ORDER BY s.id DESC
    `).all();

    return Response.json({
      success: true,
      schools: result.results || []
    });
  } catch (error) {
    return errorResponse("স্কুলের তালিকা পাওয়া যায়নি।", 500);
  }
}

// POST: নতুন School Admin তৈরি
export async function onRequestPost({ request, env }) {
  try {
    if (!await verifySuperAdmin(request, env)) {
      return errorResponse("Super Admin অনুমতি প্রয়োজন।", 403);
    }

    const data = await request.json();
    const schoolId = Number(data.school_id);
    const username = String(data.username || "").trim();
    const password = String(data.password || "");

    if (!Number.isSafeInteger(schoolId) || schoolId < 1) {
      return errorResponse("সঠিক স্কুল নির্বাচন করুন।");
    }

    if (!validUsername(username)) {
      return errorResponse("Username ৪-৩০ অক্ষরের হতে হবে।");
    }

    if (password.length < 8 || password.length > 128) {
      return errorResponse("পাসওয়ার্ড ৮-১২৮ অক্ষরের হতে হবে।");
    }

    const school = await env.DB.prepare(`
      SELECT id, school_name, eiin, status
      FROM schools
      WHERE id = ?
      LIMIT 1
    `).bind(schoolId).first();

    if (!school || school.status !== "approved") {
      return errorResponse("অনুমোদিত স্কুল পাওয়া যায়নি।", 403);
    }

    const existing = await env.DB.prepare(`
      SELECT id FROM admins
      WHERE school_id = ? AND role = 'school_admin'
      LIMIT 1
    `).bind(schoolId).first();

    if (existing) {
      return errorResponse("এই স্কুলের Admin আগে থেকেই আছে।", 409);
    }

    const duplicate = await env.DB.prepare(`
      SELECT id FROM admins WHERE username = ? LIMIT 1
    `).bind(username).first();

    if (duplicate) {
      return errorResponse("এই Username আগে থেকেই আছে।", 409);
    }

    const passwordHash = await hashPassword(password);

    await env.DB.prepare(`
      INSERT INTO admins (username, password_hash, role, school_id, status)
      VALUES (?, ?, 'school_admin', ?, 'active')
    `).bind(username, passwordHash, schoolId).run();

    return Response.json({
      success: true,
      message: "School Admin অ্যাকাউন্ট তৈরি হয়েছে।",
      username
    }, { status: 201 });

  } catch (error) {
    return errorResponse("School Admin তৈরি করা যায়নি।", 500);
  }
}

// PATCH: Username পরিবর্তন অথবা Suspend / Activate
export async function onRequestPatch({ request, env }) {
  try {
    if (!await verifySuperAdmin(request, env)) {
      return errorResponse("Super Admin অনুমতি প্রয়োজন।", 403);
    }

    const data = await request.json();
    const adminId = Number(data.admin_id);

    if (!Number.isSafeInteger(adminId) || adminId < 1) {
      return errorResponse("সঠিক Admin নির্বাচন করুন।");
    }

    const target = await env.DB.prepare(`
      SELECT id, username, role, school_id, status
      FROM admins
      WHERE id = ?
      LIMIT 1
    `).bind(adminId).first();

    if (!target || target.role !== "school_admin" ||
        !target.school_id) {
      return errorResponse("School Admin পাওয়া যায়নি।", 404);
    }

    if (data.status !== undefined) {
      if (!["active", "suspended"].includes(data.status)) {
        return errorResponse("সঠিক Status দিন।");
      }

      await env.DB.prepare(`
        UPDATE admins SET status = ?
        WHERE id = ? AND role = 'school_admin'
      `).bind(data.status, adminId).run();

      return Response.json({
        success: true,
        message: data.status === "active"
          ? "Admin সক্রিয় করা হয়েছে।"
          : "Admin Suspend করা হয়েছে।"
      });
    }

    if (data.username !== undefined) {
      const username = String(data.username || "").trim();

      if (!validUsername(username)) {
        return errorResponse("Username ৪-৩০ অক্ষরের হতে হবে।");
      }

      const duplicate = await env.DB.prepare(`
        SELECT id FROM admins
        WHERE username = ? AND id != ?
        LIMIT 1
      `).bind(username, adminId).first();

      if (duplicate) {
        return errorResponse("এই Username আগে থেকেই আছে।", 409);
      }

      await env.DB.prepare(`
        UPDATE admins SET username = ?
        WHERE id = ? AND role = 'school_admin'
      `).bind(username, adminId).run();

      return Response.json({
        success: true,
        message: "Username পরিবর্তন হয়েছে।",
        username
      });
    }

    return errorResponse("পরিবর্তনের তথ্য পাওয়া যায়নি।");

  } catch (error) {
    return errorResponse("Admin আপডেট করা যায়নি।", 500);
  }
}

// PUT: School Admin Password Reset
export async function onRequestPut({ request, env }) {
  try {
    if (!await verifySuperAdmin(request, env)) {
      return errorResponse("Super Admin অনুমতি প্রয়োজন।", 403);
    }

    const data = await request.json();
    const adminId = Number(data.admin_id);
    const password = String(data.password || "");

    if (!Number.isSafeInteger(adminId) || adminId < 1) {
      return errorResponse("সঠিক Admin নির্বাচন করুন।");
    }

    if (password.length < 8 || password.length > 128) {
      return errorResponse("পাসওয়ার্ড ৮-১২৮ অক্ষরের হতে হবে।");
    }

    const target = await env.DB.prepare(`
      SELECT id, role
      FROM admins
      WHERE id = ?
      LIMIT 1
    `).bind(adminId).first();

    if (!target || target.role !== "school_admin") {
      return errorResponse("School Admin পাওয়া যায়নি।", 404);
    }

    const passwordHash = await hashPassword(password);

    await env.DB.prepare(`
      UPDATE admins
      SET password_hash = ?
      WHERE id = ? AND role = 'school_admin'
    `).bind(passwordHash, adminId).run();

    return Response.json({
      success: true,
      message: "School Admin Password Reset হয়েছে।"
    });

  } catch (error) {
    return errorResponse("Password Reset করা যায়নি।", 500);
  }
}
