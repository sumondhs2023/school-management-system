
function hexToBytes(hex) {
  if (!hex || hex.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(hex)) {
    throw new Error("Invalid hex");
  }

  return Uint8Array.from(
    hex.match(/.{2}/g),
    x => parseInt(x, 16)
  );
}

function bytesToHex(bytes) {
  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

function base64url(bytes) {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

async function verifyPassword(password, storedHash) {
  try {
    const parts = storedHash.split("$");

    if (parts.length !== 4 || parts[0] !== "pbkdf2") {
      return false;
    }

    const iterations = Number(parts[1]);
    const saltHex = parts[2];
    const expectedHash = parts[3];

    if (
      !Number.isInteger(iterations) ||
      iterations < 1 ||
      iterations > 2000000
    ) {
      return false;
    }

    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(password),
      "PBKDF2",
      false,
      ["deriveBits"]
    );

    const derivedBits = await crypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        salt: hexToBytes(saltHex),
        iterations,
        hash: "SHA-256"
      },
      key,
      256
    );

    return bytesToHex(new Uint8Array(derivedBits)) === expectedHash;
  } catch {
    return false;
  }
}

async function createSession(username, role, env) {
  const payload = {
    username,
    role,
    exp: Date.now() + 8 * 60 * 60 * 1000
  };

  const encodedPayload = base64url(
    new TextEncoder().encode(JSON.stringify(payload))
  );

  const secretKey = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(env.SESSION_SECRET),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "HMAC",
    secretKey,
    new TextEncoder().encode(encodedPayload)
  );

  return encodedPayload + "." + base64url(new Uint8Array(signature));
}

function jsonResponse(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      ...headers
    }
  });
}

export async function onRequestPost({ request, env }) {
  try {
    if (!env.DB || !env.SESSION_SECRET) {
      return jsonResponse({
        success: false,
        message: "সার্ভার কনফিগারেশন পাওয়া যায়নি।"
      }, 500);
    }

    const body = await request.json();
    const username = String(body.username || "").trim();
    const password = String(body.password || "");

    if (!username || !password) {
      return jsonResponse({
        success: false,
        message: "ইউজারনেম ও পাসওয়ার্ড দিন।"
      }, 400);
    }

    // প্রথমে পুরোনো Admin অ্যাকাউন্ট যাচাই
    const admin = await env.DB.prepare(`
      SELECT id, username, password_hash, role, school_id
      FROM admins
      WHERE username = ?
      LIMIT 1
    `).bind(username).first();

    if (admin) {
      const passwordOK = await verifyPassword(
        password,
        admin.password_hash
      );

      if (!passwordOK) {
        return jsonResponse({
          success: false,
          message: "ইউজারনেম অথবা পাসওয়ার্ড সঠিক নয়।"
        }, 401);
      }

      const role = admin.role || "school_admin";

      if (role === "super_admin") {
        if (admin.school_id !== null) {
          return jsonResponse({
            success: false,
            message: "Super Admin অ্যাকাউন্টের তথ্য সঠিক নয়।"
          }, 403);
        }
      } else if (role === "school_admin") {
        if (admin.school_id === null || admin.school_id === undefined) {
          return jsonResponse({
            success: false,
            message: "এই Admin অ্যাকাউন্টের সঙ্গে কোনো স্কুল যুক্ত নেই।"
          }, 403);
        }

        const school = await env.DB.prepare(`
          SELECT id, status
          FROM schools
          WHERE id = ?
          LIMIT 1
        `).bind(admin.school_id).first();

        if (!school || school.status !== "approved") {
          return jsonResponse({
            success: false,
            message: "আপনার স্কুল এখনো অনুমোদিত নয় অথবা স্থগিত রয়েছে।"
          }, 403);
        }
      } else {
        return jsonResponse({
          success: false,
          message: "Admin Role সঠিক নয়।"
        }, 403);
      }

      const session = await createSession(
        admin.username,
        role,
        env
      );

      return jsonResponse({
        success: true,
        message: "লগইন সফল হয়েছে।",
        role,
        school_id: admin.school_id
      }, 200, {
        "Set-Cookie":
          `admin_session=${session}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=28800`
      });
    }

    // Admin না হলে Teacher / Student অ্যাকাউন্ট যাচাই
    const account = await env.DB.prepare(`
      SELECT id, username, password_hash, role,
             school_id, teacher_id, student_id, status
      FROM portal_accounts
      WHERE username = ?
      LIMIT 1
    `).bind(username).first();

    if (!account) {
      return jsonResponse({
        success: false,
        message: "ইউজারনেম অথবা পাসওয়ার্ড সঠিক নয়।"
      }, 401);
    }

    if (!["teacher", "student"].includes(account.role)) {
      return jsonResponse({
        success: false,
        message: "অ্যাকাউন্টের Role সঠিক নয়।"
      }, 403);
    }

    if (account.status !== "active") {
      return jsonResponse({
        success: false,
        message: "আপনার অ্যাকাউন্ট বর্তমানে সক্রিয় নয়। স্কুল কর্তৃপক্ষের সঙ্গে যোগাযোগ করুন।"
      }, 403);
    }

    const passwordOK = await verifyPassword(
      password,
      account.password_hash
    );

    if (!passwordOK) {
      return jsonResponse({
        success: false,
        message: "ইউজারনেম অথবা পাসওয়ার্ড সঠিক নয়।"
      }, 401);
    }

    const school = await env.DB.prepare(`
      SELECT id, eiin, school_name, status, logo_url
      FROM schools
      WHERE id = ?
      LIMIT 1
    `).bind(account.school_id).first();

    if (!school || school.status !== "approved") {
      return jsonResponse({
        success: false,
        message: "আপনার স্কুল বর্তমানে অনুমোদিত নয় অথবা স্থগিত রয়েছে।"
      }, 403);
    }

    let profile = null;

    if (account.role === "teacher") {
      profile = await env.DB.prepare(`
        SELECT id, teacher_name, mobile, email,
               designation, qualification, photo_url,
               joining_date, status
        FROM teachers
        WHERE id = ? AND school_id = ?
        LIMIT 1
      `).bind(account.teacher_id, account.school_id).first();

      if (!profile || profile.status !== "active") {
        return jsonResponse({
          success: false,
          message: "শিক্ষকের প্রোফাইল পাওয়া যায়নি অথবা নিষ্ক্রিয়।"
        }, 403);
      }
    }

    if (account.role === "student") {
      profile = await env.DB.prepare(`
        SELECT id, student_name, father_name, mother_name,
               class, mobile, roll_no, registration_no, status
        FROM students
        WHERE id = ? AND school_id = ?
        LIMIT 1
      `).bind(account.student_id, account.school_id).first();

      if (!profile) {
        return jsonResponse({
          success: false,
          message: "শিক্ষার্থীর তথ্য পাওয়া যায়নি।"
        }, 403);
      }
    }

    const session = await createSession(
      account.username,
      account.role,
      env
    );

    return jsonResponse({
      success: true,
      message: "লগইন সফল হয়েছে।",
      role: account.role,
      school_id: account.school_id,
      school_name: school.school_name,
      profile
    }, 200, {
      "Set-Cookie":
        `admin_session=${session}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=28800`
    });

  } catch (error) {
    return jsonResponse({
      success: false,
      message: "লগইন করতে সমস্যা হয়েছে। আবার চেষ্টা করুন।"
    }, 500);
  }
}
