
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
      SELECT id, username, role, school_id
      FROM admins
      WHERE username = ?
      LIMIT 1
    `).bind(session.username).first();

    if (!admin || admin.role !== "super_admin" ||
        admin.school_id !== null) return null;

    return admin;
  } catch (error) {
    return null;
  }
}

function errorResponse(message, status = 400) {
  return Response.json({
    success: false,
    message
  }, { status });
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

  const derived = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations,
      hash: "SHA-256"
    },
    key,
    256
  );

  const hash = new Uint8Array(derived);

  return "pbkdf2$" + iterations + "$" +
    bytesToHex(salt) + "$" + bytesToHex(hash);
}

// অনুমোদিত স্কুল ও তাদের Admin অবস্থা দেখাবে
export async function onRequestGet({ request, env }) {
  try {
    const admin = await verifySuperAdmin(request, env);

    if (!admin) {
      return errorResponse("Super Admin অনুমতি প্রয়োজন।", 403);
    }

    const result = await env.DB.prepare(`
      SELECT
        s.id AS school_id,
        s.eiin,
        s.school_name,
        s.status,
        a.username AS admin_username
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

// School Admin অ্যাকাউন্ট তৈরি
export async function onRequestPost({ request, env }) {
  try {
    const superAdmin = await verifySuperAdmin(request, env);

    if (!superAdmin) {
      return errorResponse("Super Admin অনুমতি প্রয়োজন।", 403);
    }

    const data = await request.json();

    const schoolId = Number(data.school_id);
    const username = String(data.username || "").trim();
    const password = String(data.password || "");

    if (!Number.isSafeInteger(schoolId) || schoolId < 1) {
      return errorResponse("সঠিক স্কুল নির্বাচন করুন।");
    }

    if (!/^[a-zA-Z0-9_.-]{4,30}$/.test(username)) {
      return errorResponse(
        "Username ৪-৩০ অক্ষরের হতে হবে। ইংরেজি অক্ষর, সংখ্যা, dot, underscore ও hyphen ব্যবহার করুন।"
      );
    }

    if (password.length < 8 || password.length > 128) {
      return errorResponse("পাসওয়ার্ড কমপক্ষে ৮ অক্ষরের হতে হবে।");
    }

    const school = await env.DB.prepare(`
      SELECT id, school_name, eiin, status
      FROM schools
      WHERE id = ?
      LIMIT 1
    `).bind(schoolId).first();

    if (!school) {
      return errorResponse("স্কুলটি পাওয়া যায়নি।", 404);
    }

    if (school.status !== "approved") {
      return errorResponse(
        "শুধু অনুমোদিত স্কুলের Admin তৈরি করা যাবে।",
        403
      );
    }

    const existingSchoolAdmin = await env.DB.prepare(`
      SELECT id
      FROM admins
      WHERE school_id = ?
        AND role = 'school_admin'
      LIMIT 1
    `).bind(schoolId).first();

    if (existingSchoolAdmin) {
      return errorResponse(
        "এই স্কুলের School Admin অ্যাকাউন্ট আগে থেকেই আছে।",
        409
      );
    }

    const existingUsername = await env.DB.prepare(`
      SELECT id
      FROM admins
      WHERE username = ?
      LIMIT 1
    `).bind(username).first();

    if (existingUsername) {
      return errorResponse(
        "এই Username আগে থেকেই ব্যবহার করা হয়েছে। অন্য Username দিন।",
        409
      );
    }

    const passwordHash = await hashPassword(password);

    await env.DB.prepare(`
      INSERT INTO admins (
        username,
        password_hash,
        role,
        school_id
      )
      VALUES (?, ?, 'school_admin', ?)
    `).bind(
      username,
      passwordHash,
      schoolId
    ).run();

    return Response.json({
      success: true,
      message: "School Admin অ্যাকাউন্ট সফলভাবে তৈরি হয়েছে।",
      school: {
        id: school.id,
        eiin: school.eiin,
        school_name: school.school_name
      },
      username
    }, { status: 201 });

  } catch (error) {
    if (String(error.message || "").includes("UNIQUE")) {
      return errorResponse(
        "Username আগে থেকেই ব্যবহার করা হয়েছে।",
        409
      );
    }

    return errorResponse(
      "School Admin তৈরি করা যায়নি। আবার চেষ্টা করুন।",
      500
    );
  }
}
