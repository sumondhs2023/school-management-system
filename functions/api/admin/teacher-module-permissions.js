function json(data, status = 200) {
  return Response.json(data, {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}

function decode(value) {
  let base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  base64 += "=".repeat((4 - base64.length % 4) % 4);
  const binary = atob(base64);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

async function getSchoolAdmin(request, env) {
  if (!env.DB || !env.SESSION_SECRET) {
    throw new Error("Server configuration missing");
  }

  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(/(?:^|;\s*)admin_session=([^;]+)/);
  if (!match) throw new Error("Session missing");

  const parts = decodeURIComponent(match[1]).split(".");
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
    session.exp <= Date.now() ||
    session.role !== "school_admin"
  ) {
    throw new Error("Invalid session");
  }

  const admin = await env.DB.prepare(`
    SELECT id, username, role, school_id, status
    FROM admins
    WHERE username = ?
    LIMIT 1
  `).bind(session.username).first();

  if (
    !admin ||
    admin.role !== "school_admin" ||
    admin.status !== "active" ||
    !admin.school_id
  ) {
    throw new Error("Admin invalid");
  }

  const school = await env.DB.prepare(`
    SELECT id FROM schools
    WHERE id = ? AND status = 'approved'
    LIMIT 1
  `).bind(admin.school_id).first();

  if (!school) throw new Error("School not approved");

  return admin;
}

const MODULES = [
  "students",
  "promotion",
  "routine",
  "exams_results"
];

function clean(value) {
  return String(value ?? "").trim();
}

function permissionValue(value) {
  return value === true || value === 1 || value === "1" ? 1 : 0;
}

// শিক্ষকদের Permission তালিকা
export async function onRequestGet({ request, env }) {
  try {
    const admin = await getSchoolAdmin(request, env);

    const result = await env.DB.prepare(`
      SELECT
        t.id AS teacher_id,
        t.teacher_name,
        t.designation,
        t.status AS teacher_status,
        p.module_key,
        p.can_view,
        p.can_manage
      FROM teachers t
      LEFT JOIN teacher_module_permissions p
        ON p.teacher_id = t.id
        AND p.school_id = t.school_id
      WHERE t.school_id = ?
      ORDER BY t.teacher_name, p.module_key
    `).bind(admin.school_id).all();

    const teachers = new Map();

    for (const row of result.results || []) {
      if (!teachers.has(row.teacher_id)) {
        teachers.set(row.teacher_id, {
          teacher_id: row.teacher_id,
          teacher_name: row.teacher_name,
          designation: row.designation || "",
          status: row.teacher_status,
          permissions: Object.fromEntries(
            MODULES.map(key => [
              key,
              { can_view: 0, can_manage: 0 }
            ])
          )
        });
      }

      if (MODULES.includes(row.module_key)) {
        teachers.get(row.teacher_id).permissions[row.module_key] = {
          can_view: Number(row.can_view) === 1 ? 1 : 0,
          can_manage: Number(row.can_manage) === 1 ? 1 : 0
        };
      }
    }

    return json({
      success: true,
      modules: MODULES,
      teachers: Array.from(teachers.values())
    });

  } catch (error) {
    return json({
      success: false,
      message: "অনুমতি নেই। আবার School Admin হিসেবে লগইন করুন।"
    }, 401);
  }
}

// শিক্ষকের Permission সংরক্ষণ
export async function onRequestPut({ request, env }) {
  try {
    const admin = await getSchoolAdmin(request, env);
    const body = await request.json();

    const teacherId = Number(body.teacher_id);

    if (!Number.isInteger(teacherId) || teacherId <= 0) {
      return json({
        success: false,
        message: "সঠিক শিক্ষক নির্বাচন করুন।"
      }, 400);
    }

    const teacher = await env.DB.prepare(`
      SELECT id FROM teachers
      WHERE id = ? AND school_id = ?
      LIMIT 1
    `).bind(teacherId, admin.school_id).first();

    if (!teacher) {
      return json({
        success: false,
        message: "শিক্ষক পাওয়া যায়নি।"
      }, 404);
    }

    if (
      !Array.isArray(body.permissions) ||
      body.permissions.length !== MODULES.length
    ) {
      return json({
        success: false,
        message: "চারটি Module-এর Permission দিতে হবে।"
      }, 400);
    }

    const seen = new Set();
    const statements = [];

    for (const item of body.permissions) {
      const key = clean(item.module_key);

      if (!MODULES.includes(key) || seen.has(key)) {
        return json({
          success: false,
          message: "Module Permission সঠিক নয়।"
        }, 400);
      }

      seen.add(key);

      const canManage = permissionValue(item.can_manage);
      const canView = canManage
        ? 1
        : permissionValue(item.can_view);

      statements.push(env.DB.prepare(`
        INSERT INTO teacher_module_permissions (
          school_id,
          teacher_id,
          module_key,
          can_view,
          can_manage,
          updated_at
        )
        VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
        ON CONFLICT(school_id, teacher_id, module_key)
        DO UPDATE SET
          can_view = excluded.can_view,
          can_manage = excluded.can_manage,
          updated_at = CURRENT_TIMESTAMP
      `).bind(
        admin.school_id,
        teacherId,
        key,
        canView,
        canManage
      ));
    }

    if (seen.size !== MODULES.length) {
      return json({
        success: false,
        message: "সব Module-এর Permission নির্বাচন করুন।"
      }, 400);
    }

    await env.DB.batch(statements);

    return json({
      success: true,
      message: "শিক্ষকের Permission সংরক্ষণ হয়েছে।"
    });

  } catch (error) {
    return json({
      success: false,
      message: "Permission সংরক্ষণ করা যায়নি।"
    }, 401);
  }
}
