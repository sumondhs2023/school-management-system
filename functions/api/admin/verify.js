
function base64urlToBytes(value) {
  let base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  base64 += "=".repeat((4 - base64.length % 4) % 4);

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
      new TextDecoder().decode(base64urlToBytes(payload))
    );

    if (
      !data.username ||
      !Number.isFinite(data.exp) ||
      data.exp < Date.now()
    ) {
      throw new Error("Expired session");
    }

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

    // Super Admin যাচাই
    if (role === "super_admin") {
      if (admin.school_id !== null) {
        throw new Error("Invalid super admin account");
      }

      return Response.json({
        success: true,
        role: "super_admin",
        school_id: null,
        username: admin.username,
        applications: []
      });
    }

    // School Admin-এর স্কুল যাচাই
    if (
      admin.school_id === null ||
      admin.school_id === undefined
    ) {
      return Response.json({
        success: false,
        message: "এই অ্যাডমিনের সঙ্গে কোনো স্কুল যুক্ত নেই।"
      }, { status: 403 });
    }

    const school = await env.DB.prepare(`
      SELECT id, eiin, school_name, status
      FROM schools
      WHERE id = ?
      LIMIT 1
    `).bind(admin.school_id).first();

    if (!school) {
      return Response.json({
        success: false,
        message: "এই অ্যাডমিনের স্কুল পাওয়া যায়নি।"
      }, { status: 403 });
    }

    if (school.status !== "approved") {
      return Response.json({
        success: false,
        message: "আপনার স্কুল বর্তমানে অনুমোদিত নয়। Super Admin-এর সঙ্গে যোগাযোগ করুন।"
      }, { status: 403 });
    }

    // নিজের স্কুলের আবেদন
    let applications = [];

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

    return Response.json({
      success: true,
      role: "school_admin",
      school_id: admin.school_id,
      eiin: school.eiin,
      school_name: school.school_name,
      username: admin.username,
      applications
    });

  } catch (error) {
    return Response.json({
      success: false,
      message: "তথ্য পাওয়া যায়নি অথবা লগইন সঠিক নয়।"
    }, { status: 401 });
  }
}
