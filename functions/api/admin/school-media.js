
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

  if (!data.username || !Number.isFinite(data.exp) ||
      data.exp < Date.now()) {
    throw new Error("Expired session");
  }

  const admin = await env.DB.prepare(`
    SELECT id, username, role, school_id
    FROM admins WHERE username = ? LIMIT 1
  `).bind(data.username).first();

  if (!admin || admin.role !== "school_admin" ||
      admin.school_id == null) {
    throw new Error("Access denied");
  }

  if (data.role && data.role !== admin.role) {
    throw new Error("Role mismatch");
  }

  const school = await env.DB.prepare(`
    SELECT id, status FROM schools
    WHERE id = ? LIMIT 1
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
  "gallery",
  "sports",
  "activity",
  "achievement",
  "event",
  "facility"
];

function validImageUrl(url) {
  try {
    return new URL(url).protocol === "https:";
  } catch {
    return false;
  }
}

export async function onRequestGet({ request, env }) {
  try {
    const { school } = await getAdmin(request, env);

    const result = await env.DB.prepare(`
      SELECT * FROM school_media
      WHERE school_id = ?
      ORDER BY id DESC
    `).bind(school.id).all();

    return Response.json({
      success: true,
      media: result.results || []
    });
  } catch (error) {
    return fail("অনুমতি নেই অথবা আবার লগইন করুন।", 401);
  }
}

export async function onRequestPost({ request, env }) {
  try {
    const { school } = await getAdmin(request, env);
    const body = await request.json();

    const type = String(body.media_type || "");
    const title = String(body.title || "").trim();
    const description = String(body.description || "").trim();
    const image = String(body.image_url || "").trim();
    const date = String(body.event_date || "").trim();

    if (!allowedTypes.includes(type)) {
      return fail("সঠিক ক্যাটাগরি নির্বাচন করুন।");
    }

    if (!title || title.length > 200) {
      return fail("শিরোনাম আবশ্যক এবং সর্বোচ্চ ২০০ অক্ষর হতে পারবে।");
    }

    if (!image || image.length > 2000 || !validImageUrl(image)) {
      return fail("সঠিক HTTPS ছবির URL দিন।");
    }

    if (description.length > 3000 || date.length > 30) {
      return fail("বর্ণনা অথবা তারিখের দৈর্ঘ্য বেশি।");
    }

    const result = await env.DB.prepare(`
      INSERT INTO school_media
      (school_id, media_type, title, description,
       image_url, event_date, is_published)
      VALUES (?, ?, ?, ?, ?, ?, 0)
    `).bind(
      school.id,
      type,
      title,
      description || null,
      image,
      date || null
    ).run();

    return Response.json({
      success: true,
      message: "তথ্য সংরক্ষিত হয়েছে।",
      id: result.meta.last_row_id
    });
  } catch (error) {
    return fail("তথ্য সংরক্ষণ করা যায়নি। আবার লগইন করুন।", 401);
  }
}

export async function onRequestPut({ request, env }) {
  try {
    const { school } = await getAdmin(request, env);
    const body = await request.json();

    const id = Number(body.id);
    if (!Number.isInteger(id) || id < 1) {
      return fail("সঠিক ID প্রয়োজন।");
    }

    const existing = await env.DB.prepare(`
      SELECT id FROM school_media
      WHERE id = ? AND school_id = ?
    `).bind(id, school.id).first();

    if (!existing) return fail("তথ্য পাওয়া যায়নি।", 404);

    if (body.action === "publish" ||
        body.action === "unpublish") {
      const published = body.action === "publish" ? 1 : 0;

      await env.DB.prepare(`
        UPDATE school_media
        SET is_published = ?
        WHERE id = ? AND school_id = ?
      `).bind(published, id, school.id).run();

      return Response.json({
        success: true,
        message: published
          ? "তথ্য প্রকাশ করা হয়েছে।"
          : "তথ্য আড়াল করা হয়েছে।"
      });
    }

    const type = String(body.media_type || "");
    const title = String(body.title || "").trim();
    const description = String(body.description || "").trim();
    const image = String(body.image_url || "").trim();
    const date = String(body.event_date || "").trim();

    if (!allowedTypes.includes(type) || !title ||
        title.length > 200 || !validImageUrl(image) ||
        image.length > 2000 || description.length > 3000 ||
        date.length > 30) {
      return fail("তথ্যগুলো সঠিকভাবে পূরণ করুন।");
    }

    await env.DB.prepare(`
      UPDATE school_media
      SET media_type = ?, title = ?, description = ?,
          image_url = ?, event_date = ?
      WHERE id = ? AND school_id = ?
    `).bind(
      type, title, description || null,
      image, date || null, id, school.id
    ).run();

    return Response.json({
      success: true,
      message: "তথ্য আপডেট হয়েছে।"
    });
  } catch (error) {
    return fail("আপডেট করা যায়নি। আবার লগইন করুন।", 401);
  }
}

export async function onRequestDelete({ request, env }) {
  try {
    const { school } = await getAdmin(request, env);
    const body = await request.json();
    const id = Number(body.id);

    if (!Number.isInteger(id) || id < 1) {
      return fail("সঠিক ID প্রয়োজন।");
    }

    const result = await env.DB.prepare(`
      DELETE FROM school_media
      WHERE id = ? AND school_id = ?
    `).bind(id, school.id).run();

    if (!result.meta.changes) {
      return fail("তথ্য পাওয়া যায়নি।", 404);
    }

    return Response.json({
      success: true,
      message: "তথ্য মুছে ফেলা হয়েছে।"
    });
  } catch (error) {
    return fail("মুছে ফেলা যায়নি। আবার লগইন করুন।", 401);
  }
}
