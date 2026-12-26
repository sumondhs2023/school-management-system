
function json(data, status = 200) {
  return Response.json(data, {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}

export async function onRequestGet({ request, env }) {
  try {
    if (!env.DB) {
      return json({
        success: false,
        message: "Database connection পাওয়া যায়নি।"
      }, 500);
    }

    const url = new URL(request.url);
    const schoolId = Number(url.searchParams.get("school_id"));

    if (!Number.isInteger(schoolId) || schoolId <= 0) {
      return json({
        success: false,
        message: "সঠিক School নির্বাচন করুন।"
      }, 400);
    }

    const school = await env.DB.prepare(`
      SELECT id, school_name, eiin
      FROM schools
      WHERE id = ?
        AND status = 'approved'
      LIMIT 1
    `).bind(schoolId).first();

    if (!school) {
      return json({
        success: false,
        message: "অনুমোদিত স্কুল পাওয়া যায়নি।"
      }, 404);
    }

    const result = await env.DB.prepare(`
      SELECT
        id,
        provider,
        account_name,
        account_number
      FROM school_payment_accounts
      WHERE school_id = ?
        AND is_active = 1
      ORDER BY id ASC
    `).bind(schoolId).all();

    return json({
      success: true,
      school: {
        id: school.id,
        school_name: school.school_name,
        eiin: school.eiin
      },
      accounts: result.results || []
    });

  } catch (error) {
    return json({
      success: false,
      message: "Payment Account লোড করা যায়নি।"
    }, 500);
  }
}
