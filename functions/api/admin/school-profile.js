
function base64urlToBytes(value) {
  let base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  base64 += "=".repeat((4 - base64.length % 4) % 4);
  const binary = atob(base64);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

async function getAdmin(request, env) {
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

  if (!data.username || !Number.isFinite(data.exp) || data.exp < Date.now()) {
    throw new Error("Expired session");
  }

  const admin = await env.DB.prepare(`
    SELECT id, username, role, school_id
    FROM admins
    WHERE username = ?
    LIMIT 1
  `).bind(data.username).first();

  if (!admin || admin.role !== "school_admin" ||
      admin.school_id === null || admin.school_id === undefined) {
    throw new Error("School admin access denied");
  }

  if (data.role && data.role !== admin.role) {
    throw new Error("Role mismatch");
  }

  const school = await env.DB.prepare(`
    SELECT id, eiin, school_name, address, logo_url,
           banner_url, head_teacher_name, contact_mobile,
           email, status
    FROM schools
    WHERE id = ?
    LIMIT 1
  `).bind(admin.school_id).first();

  if (!school || school.status !== "approved") {
    throw new Error("School not approved");
  }

  return { admin, school };
}

function response(message, status = 400) {
  return Response.json({ success: false, message }, { status });
}

export async function onRequestGet({ request, env }) {
  try {
    if (!env.DB || !env.SESSION_SECRET) {
      return response("Server configuration missing", 500);
    }

    const { school } = await getAdmin(request, env);

    return Response.json({
      success: true,
      school
    });

  } catch (error) {
    return response("অনুমতি নেই অথবা আবার লগইন করুন।", 401);
  }
}

export async function onRequestPut({ request, env }) {
  try {
    if (!env.DB || !env.SESSION_SECRET) {
      return response("Server configuration missing", 500);
    }

    const { school } = await getAdmin(request, env);
    const body = await request.json();

    const school_name = String(body.school_name || "").trim();
    const address = String(body.address || "").trim();
    const head_teacher_name = String(body.head_teacher_name || "").trim();
    const contact_mobile = String(body.contact_mobile || "").trim();
    const email = String(body.email || "").trim();

    const logo_url = body.logo_url == null
      ? school.logo_url
      : String(body.logo_url).trim();

    const banner_url = body.banner_url == null
      ? school.banner_url
      : String(body.banner_url).trim();

    if (!school_name || !address || !head_teacher_name || !contact_mobile) {
      return response("নাম, ঠিকানা, প্রধান শিক্ষকের নাম ও মোবাইল আবশ্যক।");
    }

    if (
      school_name.length > 200 ||
      address.length > 500 ||
      head_teacher_name.length > 150 ||
      contact_mobile.length > 30 ||
      email.length > 150 ||
      (logo_url && logo_url.length > 1000) ||
      (banner_url && banner_url.length > 2000)
    ) {
      return response("তথ্যের দৈর্ঘ্য অনুমোদিত সীমা অতিক্রম করেছে।");
    }

    for (const url of [logo_url, banner_url]) {
      if (url && !/^https:\/\//i.test(url)) {
        return response("লোগো ও ব্যানারের URL অবশ্যই HTTPS হতে হবে।");
      }
    }

    await env.DB.prepare(`
      UPDATE schools
      SET school_name = ?,
          address = ?,
          head_teacher_name = ?,
          contact_mobile = ?,
          email = ?,
          logo_url = ?,
          banner_url = ?
      WHERE id = ?
    `).bind(
      school_name,
      address,
      head_teacher_name,
      contact_mobile,
      email,
      logo_url || null,
      banner_url || null,
      school.id
    ).run();

    return Response.json({
      success: true,
      message: "স্কুলের প্রোফাইল ও ব্যানার আপডেট হয়েছে।"
    });

  } catch (error) {
    return response("তথ্য আপডেট করা যায়নি। আবার লগইন করুন।", 401);
  }
}
