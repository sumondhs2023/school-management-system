
function decode(value) {
  let base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  base64 += "=".repeat((4 - base64.length % 4) % 4);
  const binary = atob(base64);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

function json(data, status = 200) {
  return Response.json(data, { status });
}

async function verifySuperAdmin(request, env) {
  try {
    const cookie = request.headers.get("Cookie") || "";
    const match = cookie.match(/(?:^|;\s*)admin_session=([^;]+)/);

    if (!match || !env.SESSION_SECRET) return false;

    const parts = match[1].split(".");
    if (parts.length !== 2) return false;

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

    if (!valid) return false;

    const session = JSON.parse(
      new TextDecoder().decode(decode(payload))
    );

    if (
      !session.username ||
      session.role !== "super_admin" ||
      !Number.isFinite(session.exp) ||
      session.exp < Date.now()
    ) return false;

    const admin = await env.DB.prepare(`
      SELECT id FROM admins
      WHERE username = ?
        AND role = 'super_admin'
        AND school_id IS NULL
      LIMIT 1
    `).bind(session.username).first();

    return !!admin;
  } catch (e) {
    return false;
  }
}

async function makePasswordHash(password) {
  const iterations = 100000;
  const salt = crypto.getRandomValues(new Uint8Array(16));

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

export async function onRequestPost({ request, env }) {
  try {
    if (!env.DB || !env.SESSION_SECRET) {
      return json({
        success: false,
        message: "Server configuration missing."
      }, 500);
    }

    if (!await verifySuperAdmin(request, env)) {
      return json({
        success: false,
        message: "শুধু Super Admin এই কাজ করতে পারবেন।"
      }, 403);
    }

    const body = await request.json();
    const schoolId = Number(body.school_id);
    const password = String(body.password || "");

    if (!Number.isSafeInteger(schoolId) || schoolId < 1) {
      return json({
        success: false,
        message: "সঠিক স্কুল নির্বাচন করুন।"
      }, 400);
    }

    if (password.length < 8 || password.length > 128) {
      return json({
        success: false,
        message: "নতুন পাসওয়ার্ড ৮ থেকে ১২৮ অক্ষরের হতে হবে।"
      }, 400);
    }

    const school = await env.DB.prepare(`
      SELECT id, school_name, status
      FROM schools
      WHERE id = ?
      LIMIT 1
    `).bind(schoolId).first();

    if (!school || school.status !== "approved") {
      return json({
        success: false,
        message: "অনুমোদিত স্কুল পাওয়া যায়নি।"
      }, 404);
    }

    const account = await env.DB.prepare(`
      SELECT id, username
      FROM admins
      WHERE school_id = ?
        AND role = 'school_admin'
      LIMIT 1
    `).bind(schoolId).first();

    if (!account) {
      return json({
        success: false,
        message: "এই স্কুলের School Admin Account পাওয়া যায়নি।"
      }, 404);
    }

    const passwordHash = await makePasswordHash(password);

    await env.DB.prepare(`
      UPDATE admins
      SET password_hash = ?
      WHERE id = ?
        AND school_id = ?
        AND role = 'school_admin'
    `).bind(passwordHash, account.id, schoolId).run();

    return json({
      success: true,
      message: "School Admin-এর পাসওয়ার্ড সফলভাবে পরিবর্তন হয়েছে।",
      username: account.username
    });

  } catch (error) {
    return json({
      success: false,
      message: "পাসওয়ার্ড পরিবর্তন করা যায়নি। আবার চেষ্টা করুন।"
    }, 500);
  }
}
