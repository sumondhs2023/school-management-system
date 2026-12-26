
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
    const schoolIdValue = url.searchParams.get("school_id");

    if (
      !schoolIdValue ||
      !/^[1-9]\d*$/.test(schoolIdValue)
    ) {
      return json({
        success: false,
        message: "সঠিক School নির্বাচন করুন।"
      }, 400);
    }

    const schoolId = Number(schoolIdValue);

    if (!Number.isSafeInteger(schoolId)) {
      return json({
        success: false,
        message: "সঠিক School ID দিন।"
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
        account_number,
        is_active
      FROM school_payment_accounts
      WHERE school_id = ?
        AND is_active = 1
        AND provider IN ('bkash', 'nagad', 'rocket')
      ORDER BY
        CASE provider
          WHEN 'bkash' THEN 1
          WHEN 'nagad' THEN 2
          WHEN 'rocket' THEN 3
          ELSE 4
        END,
        id ASC
    `).bind(schoolId).all();

    return json({
      success: true,
      school: {
        id: school.id,
        school_name: school.school_name,
        eiin: school.eiin
      },
      accounts: (result.results || []).map(account => ({
        id: account.id,
        provider: account.provider,
        account_name: account.account_name,
        account_number: account.account_number,
        is_active: account.is_active
      }))
    });

  } catch (error) {
    return json({
      success: false,
      message: "Payment Account লোড করা যায়নি।"
    }, 500);
  }
}
