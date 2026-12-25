
function base64urlToBytes(value) {
  let base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  base64 += "=".repeat((4 - base64.length % 4) % 4);
  const binary = atob(base64);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

async function getSession(request, env) {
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

  const data = JSON.parse(
    new TextDecoder().decode(base64urlToBytes(payload))
  );

  if (!data.username ||
      !Number.isFinite(data.exp) ||
      data.exp < Date.now()) {
    throw new Error("Expired session");
  }

  return data;
}

function fail(message, status = 401) {
  return Response.json(
    { success: false, message },
    { status }
  );
}

export async function onRequestGet({ request, env }) {
  try {
    if (!env.DB || !env.SESSION_SECRET) {
      throw new Error("Server configuration missing");
    }

    const data = await getSession(request, env);

    const admin = await env.DB.prepare(`
      SELECT id, username, role, school_id, status
      FROM admins
      WHERE username = ?
      LIMIT 1
    `).bind(data.username).first();

    if (admin) {
      const role = admin.role || "school_admin";

      // Admin suspended হলে পুরোনো Session-ও বন্ধ
      if (admin.status !== "active") {
        return fail(
          "আপনার Admin অ্যাকাউন্ট স্থগিত রয়েছে। Super Admin-এর সঙ্গে যোগাযোগ করুন।",
          403
        );
      }

      if (data.role && data.role !== role) {
        return fail(
          "অ্যাকাউন্টের Role পরিবর্তিত হয়েছে। আবার লগইন করুন।"
        );
      }

      if (!["super_admin", "school_admin"].includes(role)) {
        return fail("এই অ্যাকাউন্টের অনুমতি নেই।", 403);
      }

      if (role === "super_admin") {
        if (admin.school_id !== null) {
          throw new Error("Invalid super admin");
        }

        return Response.json({
          success: true,
          role: "super_admin",
          school_id: null,
          username: admin.username,
          applications: []
        });
      }

      if (admin.school_id === null ||
          admin.school_id === undefined) {
        return fail(
          "এই অ্যাডমিনের সঙ্গে কোনো স্কুল যুক্ত নেই।",
          403
        );
      }

      const school = await env.DB.prepare(`
        SELECT id, eiin, school_name, address, contact_mobile,
               email, status, logo_url
        FROM schools
        WHERE id = ?
        LIMIT 1
      `).bind(admin.school_id).first();

      if (!school || school.status !== "approved") {
        return fail(
          "আপনার স্কুল বর্তমানে অনুমোদিত নয়।",
          403
        );
      }

      const columns = await env.DB.prepare(
        "PRAGMA table_info(admissions)"
      ).all();

      const hasSchoolId = (columns.results || [])
        .some(column => column.name === "school_id");

      let applications = [];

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
        address: school.address,
        contact_mobile: school.contact_mobile,
        email: school.email,
        logo_url: school.logo_url,
        username: admin.username,
        applications
      });
    }

    // Teacher / Student Verification
    const account = await env.DB.prepare(`
      SELECT id, username, role, school_id,
             teacher_id, student_id, status
      FROM portal_accounts
      WHERE username = ?
      LIMIT 1
    `).bind(data.username).first();

    if (!account) {
      return fail("অ্যাকাউন্ট পাওয়া যায়নি।", 401);
    }

    if (!["teacher", "student"].includes(account.role) ||
        data.role !== account.role) {
      return fail("অ্যাকাউন্টের অনুমতি সঠিক নয়।", 403);
    }

    if (account.status !== "active") {
      return fail(
        "আপনার অ্যাকাউন্ট বর্তমানে সক্রিয় নয়।",
        403
      );
    }

    const school = await env.DB.prepare(`
      SELECT id, eiin, school_name, address, contact_mobile,
             email, status, logo_url
      FROM schools
      WHERE id = ?
      LIMIT 1
    `).bind(account.school_id).first();

    if (!school || school.status !== "approved") {
      return fail(
        "আপনার স্কুল বর্তমানে অনুমোদিত নয়।",
        403
      );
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
      `).bind(
        account.teacher_id,
        account.school_id
      ).first();

      if (!profile || profile.status !== "active") {
        return fail(
          "শিক্ষকের প্রোফাইল পাওয়া যায়নি অথবা নিষ্ক্রিয়।",
          403
        );
      }
    }

    if (account.role === "student") {
      profile = await env.DB.prepare(`
        SELECT id, student_uid, student_name,
               father_name, mother_name,
               class, group_name, mobile, roll_no,
               registration_no, status
        FROM students
        WHERE id = ? AND school_id = ?
        LIMIT 1
      `).bind(
        account.student_id,
        account.school_id
      ).first();

      if (!profile) {
        return fail(
          "শিক্ষার্থীর তথ্য পাওয়া যায়নি।",
          403
        );
      }

      profile.group_name = profile.group_name || "";
    }

    return Response.json({
      success: true,
      role: account.role,
      username: account.username,
      school_id: account.school_id,
      eiin: school.eiin,
      school_name: school.school_name,
      address: school.address,
      contact_mobile: school.contact_mobile,
      email: school.email,
      logo_url: school.logo_url,
      profile
    });

  } catch (error) {
    return fail(
      "লগইন সঠিক নয় অথবা Session শেষ হয়েছে। আবার লগইন করুন।",
      401
    );
  }
}
