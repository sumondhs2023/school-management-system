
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

  if (
    !admin ||
    admin.role !== "school_admin" ||
    admin.school_id == null
  ) {
    throw new Error("School admin access denied");
  }

  if (data.role && data.role !== admin.role) {
    throw new Error("Role mismatch");
  }

  const school = await env.DB.prepare(`
    SELECT id, status
    FROM schools
    WHERE id = ?
    LIMIT 1
  `).bind(admin.school_id).first();

  if (!school || school.status !== "approved") {
    throw new Error("School not approved");
  }

  return { admin, school };
}

function fail(message, status = 400) {
  return Response.json(
    { success: false, message },
    { status }
  );
}

const allowedTypes = [
  "general",
  "exam",
  "admission",
  "holiday",
  "urgent",
  "event"
];

function validAttachment(url) {
  if (!url) return true;

  try {
    return new URL(url).protocol === "https:";
  } catch {
    return false;
  }
}

// GET: সব নোটিশ দেখা
export async function onRequestGet({ request, env }) {
  try {
    const { school } = await getAdmin(request, env);

    const result = await env.DB.prepare(`
      SELECT *
      FROM school_notices
      WHERE school_id = ?
      ORDER BY is_urgent DESC, id DESC
    `).bind(school.id).all();

    return Response.json({
      success: true,
      notices: result.results || []
    });

  } catch (error) {
    return fail("অনুমতি নেই অথবা আবার লগইন করুন।", 401);
  }
}

// POST: নতুন নোটিশ
export async function onRequestPost({ request, env }) {
  try {
    const { school } = await getAdmin(request, env);
    const body = await request.json();

    const title = String(body.title || "").trim();
    const message = String(body.message || "").trim();
    const type = String(body.notice_type || "general");
    const attachment = String(body.attachment_url || "").trim();
    const urgent = body.is_urgent ? 1 : 0;

    if (!title || title.length > 200) {
      return fail("নোটিশের শিরোনাম লিখুন। সর্বোচ্চ ২০০ অক্ষর।");
    }

    if (!message || message.length > 10000) {
      return fail("নোটিশের বিস্তারিত লিখুন। সর্বোচ্চ ১০০০০ অক্ষর।");
    }

    if (!allowedTypes.includes(type)) {
      return fail("সঠিক নোটিশের ধরন নির্বাচন করুন।");
    }

    if (attachment.length > 2000 || !validAttachment(attachment)) {
      return fail("সঠিক HTTPS attachment URL দিন।");
    }

    const result = await env.DB.prepare(`
      INSERT INTO school_notices (
        school_id,
        title,
        message,
        notice_type,
        attachment_url,
        is_published,
        is_urgent
      )
      VALUES (?, ?, ?, ?, ?, 0, ?)
    `).bind(
      school.id,
      title,
      message,
      type,
      attachment || null,
      urgent
    ).run();

    return Response.json({
      success: true,
      message: "নতুন নোটিশ সংরক্ষণ হয়েছে।",
      id: result.meta.last_row_id
    });

  } catch (error) {
    return fail("নোটিশ সংরক্ষণ করা যায়নি।", 401);
  }
}

// PUT: Edit / Publish / Unpublish
export async function onRequestPut({ request, env }) {
  try {
    const { school } = await getAdmin(request, env);
    const body = await request.json();

    const id = Number(body.id);

    if (!Number.isInteger(id) || id < 1) {
      return fail("সঠিক নোটিশ ID দিন।");
    }

    const existing = await env.DB.prepare(`
      SELECT id
      FROM school_notices
      WHERE id = ? AND school_id = ?
    `).bind(id, school.id).first();

    if (!existing) {
      return fail("নোটিশ পাওয়া যায়নি।", 404);
    }

    if (body.action === "publish" ||
        body.action === "unpublish") {

      const published = body.action === "publish" ? 1 : 0;

      await env.DB.prepare(`
        UPDATE school_notices
        SET is_published = ?,
            updated_at = CURRENT_TIMESTAMP
        WHERE id = ? AND school_id = ?
      `).bind(published, id, school.id).run();

      return Response.json({
        success: true,
        message: published
          ? "নোটিশ প্রকাশ করা হয়েছে।"
          : "নোটিশ আড়াল করা হয়েছে।"
      });
    }

    const title = String(body.title || "").trim();
    const message = String(body.message || "").trim();
    const type = String(body.notice_type || "general");
    const attachment = String(body.attachment_url || "").trim();
    const urgent = body.is_urgent ? 1 : 0;

    if (!title || title.length > 200 ||
        !message || message.length > 10000) {
      return fail("শিরোনাম ও বিস্তারিত সঠিকভাবে লিখুন।");
    }

    if (!allowedTypes.includes(type)) {
      return fail("সঠিক নোটিশের ধরন নির্বাচন করুন।");
    }

    if (attachment.length > 2000 || !validAttachment(attachment)) {
      return fail("সঠিক HTTPS attachment URL দিন।");
    }

    await env.DB.prepare(`
      UPDATE school_notices
      SET title = ?,
          message = ?,
          notice_type = ?,
          attachment_url = ?,
          is_urgent = ?,
          updated_at = CURRENT_TIMESTAMP
      WHERE id = ? AND school_id = ?
    `).bind(
      title,
      message,
      type,
      attachment || null,
      urgent,
      id,
      school.id
    ).run();

    return Response.json({
      success: true,
      message: "নোটিশ আপডেট হয়েছে।"
    });

  } catch (error) {
    return fail("নোটিশ আপডেট করা যায়নি।", 401);
  }
}

// DELETE: নোটিশ মুছে ফেলা
export async function onRequestDelete({ request, env }) {
  try {
    const { school } = await getAdmin(request, env);
    const body = await request.json();

    const id = Number(body.id);

    if (!Number.isInteger(id) || id < 1) {
      return fail("সঠিক নোটিশ ID দিন।");
    }

    const result = await env.DB.prepare(`
      DELETE FROM school_notices
      WHERE id = ? AND school_id = ?
    `).bind(id, school.id).run();

    if (!result.meta.changes) {
      return fail("নোটিশ পাওয়া যায়নি।", 404);
    }

    return Response.json({
      success: true,
      message: "নোটিশ মুছে ফেলা হয়েছে।"
    });

  } catch (error) {
    return fail("নোটিশ মুছে ফেলা যায়নি।", 401);
  }
}
