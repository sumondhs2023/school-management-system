
function base64urlToBytes(value) {
  const base64 = value
    .replace(/-/g, "+")
    .replace(/_/g, "/");

  const binary = atob(base64);

  return Uint8Array.from(
    binary,
    c => c.charCodeAt(0)
  );
}

export async function onRequestGet({ request, env }) {
  try {
    if (!env.DB || !env.SESSION_SECRET) {
      throw new Error("Server configuration missing");
    }

    const cookie = request.headers.get("Cookie") || "";
    const match = cookie.match(
      /(?:^|;\s*)admin_session=([^;]+)/
    );

    if (!match) {
      return Response.json({
        success: false,
        message: "আগে অ্যাডমিন লগইন করুন।"
      }, { status: 401 });
    }

    const parts = match[1].split(".");

    if (parts.length !== 2) {
      throw new Error("Invalid session");
    }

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

    if (!valid) {
      throw new Error("Invalid signature");
    }

    const data = JSON.parse(
      new TextDecoder().decode(
        base64urlToBytes(payload)
      )
    );

    if (
      !data.username ||
      !Number.isFinite(data.exp) ||
      data.exp < Date.now()
    ) {
      throw new Error("Expired session");
    }

    // Database থেকে Admin-এর Role যাচাই
    const admin = await env.DB.prepare(`
      SELECT id, username, role, school_id
      FROM admins
      WHERE username = ?
      LIMIT 1
    `).bind(data.username).first();

    if (!admin) {
      return Response.json({
        success: false,
        message: "অ্যাডমিন অ্যাকাউন্ট পাওয়া যায়নি।"
      }, { status: 401 });
    }

    const role = admin.role || "school_admin";

    if (!["super_admin", "school_admin"].includes(role)) {
      return Response.json({
        success: false,
        message: "এই অ্যাকাউন্টের অনুমতি নেই।"
      }, { status: 403 });
    }

    if (role === "super_admin" && admin.school_id !== null) {
      throw new Error("Invalid super admin account");
    }

    if (
      role === "school_admin" &&
      (admin.school_id === null || admin.school_id === undefined)
    ) {
      return Response.json({
        success: false,
        message: "এই অ্যাডমিনের সঙ্গে কোনো স্কুল যুক্ত নেই।"
      }, { status: 403 });
    }

    let applications = [];

    if (role === "super_admin") {
      const result = await env.DB.prepare(`
        SELECT application_id, academic_year, class,
               group_name, student_name, status
        FROM admissions
        ORDER BY rowid DESC
        LIMIT 200
      `).all();

      applications = result.results || [];

    } else {
      // School Admin শুধু নিজের স্কুলের আবেদন দেখতে পারবে।
      // পুরোনো admissions টেবিলে school_id না থাকলে
      // কোনো স্কুলের তথ্য দেখানো হবে না।

      const columns = await env.DB.prepare(
        "PRAGMA table_info(admissions)"
      ).all();

      const hasSchoolId = (columns.results || [])
        .some(column => column.name === "school_id");

      if (hasSchoolId) {
        const result = await env.DB.prepare(`
          SELECT application_id, academic_year, class,
                 group_name, student_name, status
          FROM admissions
          WHERE school_id = ?
          ORDER BY rowid DESC
          LIMIT 200
        `).bind(admin.school_id).all();

        applications = result.results || [];
      }
    }

    return Response.json({
      success: true,
      role: role,
      school_id: admin.school_id,
      username: admin.username,
      applications: applications
    });

  } catch (error) {
    return Response.json({
      success: false,
      message: "তথ্য পাওয়া যায়নি অথবা লগইন সঠিক নয়।"
    }, { status: 401 });
  }
}
