
function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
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
        message: "Database পাওয়া যায়নি"
      }, 500);
    }

    const url = new URL(request.url);

    const schoolId = Number(url.searchParams.get("school_id"));
    const academicYear = url.searchParams.get("academic_year") || "";
    const studentClass = url.searchParams.get("class") || "";
    const groupName = url.searchParams.get("group") || "";

    if (!Number.isInteger(schoolId) || schoolId < 1) {
      return json({
        success: false,
        message: "সঠিক স্কুল নির্বাচন করুন"
      }, 400);
    }

    if (!["2027", "2028"].includes(academicYear)) {
      return json({
        success: false,
        message: "সঠিক শিক্ষাবর্ষ নির্বাচন করুন"
      }, 400);
    }

    if (!["6", "7", "8", "9", "10"].includes(studentClass)) {
      return json({
        success: false,
        message: "সঠিক শ্রেণি নির্বাচন করুন"
      }, 400);
    }

    const groups = [
      "Science",
      "Humanities",
      "Commerce",
      "Vocational"
    ];

    if (
      ["9", "10"].includes(studentClass) &&
      !groups.includes(groupName)
    ) {
      return json({
        success: false,
        message: "বিভাগ নির্বাচন করুন"
      }, 400);
    }

    if (
      ["6", "7", "8"].includes(studentClass) &&
      groupName !== ""
    ) {
      return json({
        success: false,
        message: "৬ষ্ঠ থেকে ৮ম শ্রেণিতে বিভাগ প্রযোজ্য নয়"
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
        message: "অনুমোদিত স্কুল পাওয়া যায়নি"
      }, 404);
    }

    const fee = await env.DB.prepare(`
      SELECT amount
      FROM admission_fees
      WHERE school_id = ?
        AND academic_year = ?
        AND class = ?
        AND group_name = ?
      LIMIT 1
    `).bind(
      schoolId,
      academicYear,
      studentClass,
      ["9", "10"].includes(studentClass)
        ? groupName
        : ""
    ).first();

    if (!fee || Number(fee.amount) <= 0) {
      return json({
        success: false,
        configured: false,
        message: "এই শ্রেণির ভর্তি ফি এখনো নির্ধারণ করা হয়নি। স্কুল কর্তৃপক্ষের সঙ্গে যোগাযোগ করুন।"
      }, 404);
    }

    return json({
      success: true,
      configured: true,
      school_id: school.id,
      school_name: school.school_name,
      eiin: school.eiin,
      academic_year: academicYear,
      class: studentClass,
      group: ["9", "10"].includes(studentClass)
        ? groupName
        : "",
      admission_fee: Number(fee.amount)
    });

  } catch (error) {
    return json({
      success: false,
      message: "ভর্তি ফির তথ্য পাওয়া যায়নি।",
      error: error.message
    }, 500);
  }
}
