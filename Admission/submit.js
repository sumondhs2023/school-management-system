
function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}

export async function onRequestPost({ request, env }) {
  try {
    if (!env.DB) {
      return json({
        success: false,
        message: "Database connection পাওয়া যায়নি"
      }, 500);
    }

    const form = await request.formData();
    const get = (name) => String(form.get(name) || "").trim();

    const schoolId = Number(get("school_id"));
    const eiin = get("eiin");
    const academicYear = get("academic_year");
    const studentName = get("student_name_bn");
    const studentClass = get("class");
    const groupName = get("group");
    const birthCertificateNo = get("birth_certificate_no");

    if (!Number.isInteger(schoolId) || schoolId < 1) {
      return json({
        success: false,
        message: "সঠিক স্কুল নির্বাচন করুন"
      }, 400);
    }

    const school = await env.DB.prepare(`
      SELECT id, school_name, eiin
      FROM schools
      WHERE id = ? AND eiin = ? AND status = 'approved'
      LIMIT 1
    `).bind(schoolId, eiin).first();

    if (!school) {
      return json({
        success: false,
        message: "নির্বাচিত স্কুলটি অনুমোদিত নয়"
      }, 400);
    }

    if (!["2027", "2028"].includes(academicYear)) {
      return json({
        success: false,
        message: "সঠিক শিক্ষাবর্ষ নির্বাচন করুন"
      }, 400);
    }

    if (!["6", "7", "8", "9"].includes(studentClass)) {
      return json({
        success: false,
        message: "সঠিক শ্রেণি নির্বাচন করুন"
      }, 400);
    }

    if (
      studentClass === "9" &&
      !["Science", "Arts", "Commerce"].includes(groupName)
    ) {
      return json({
        success: false,
        message: "নবম শ্রেণির বিভাগ নির্বাচন করুন"
      }, 400);
    }

    const requiredFields = [
      "student_name_bn",
      "dob",
      "birth_certificate_no",
      "gender",
      "father_name",
      "father_phone",
      "mother_name",
      "present_address",
      "permanent_address",
      "previous_school",
      "previous_class"
    ];

    for (const field of requiredFields) {
      if (!get(field)) {
        return json({
          success: false,
          message: "প্রয়োজনীয় তথ্য পূরণ করুন: " + field
        }, 400);
      }
    }

    // একই জন্মনিবন্ধন ও শিক্ষাবর্ষে ডুপ্লিকেট আবেদন বন্ধ
    const existing = await env.DB.prepare(`
      SELECT application_id, payment_status, school_id
      FROM admissions
      WHERE birth_certificate_no = ?
        AND academic_year = ?
      LIMIT 1
    `).bind(
      birthCertificateNo,
      academicYear
    ).first();

    if (existing) {
      const paymentStatus =
        String(existing.payment_status || "unpaid").toLowerCase();

      if (paymentStatus === "paid") {
        return json({
          success: false,
          message: "এই শিক্ষাবর্ষে এই জন্মনিবন্ধন নম্বর দিয়ে ইতোমধ্যে পেমেন্ট সম্পন্ন হয়েছে। নতুন আবেদন করা যাবে না।",
          application_id: existing.application_id
        }, 409);
      }

      return json({
        success: false,
        message: "এই জন্মনিবন্ধন নম্বর দিয়ে এই শিক্ষাবর্ষে ইতোমধ্যে আবেদন করা হয়েছে। নতুন আবেদন করার প্রয়োজন নেই।",
        application_id: existing.application_id
      }, 409);
    }

    if (
      get("information_correct") !== "yes" ||
      get("guardian_consent") !== "yes"
    ) {
      return json({
        success: false,
        message: "আবেদনকারীর ঘোষণা ও অভিভাবকের সম্মতি প্রয়োজন"
      }, 400);
    }

    const requiredFiles = [
      "student_photo",
      "birth_certificate_file",
      "last_marksheet"
    ];

    for (const field of requiredFiles) {
      const file = form.get(field);

      if (!(file instanceof File) || file.size === 0) {
        return json({
          success: false,
          message: "প্রয়োজনীয় কাগজপত্র আপলোড করুন"
        }, 400);
      }
    }

    function fileInfo(file) {
      if (!(file instanceof File) || file.size === 0) {
        return null;
      }

      return {
        name: file.name,
        type: file.type,
        size: file.size
      };
    }

    const documents = {
      student_photo: fileInfo(form.get("student_photo")),
      birth_certificate_file: fileInfo(
        form.get("birth_certificate_file")
      ),
      last_marksheet: fileInfo(form.get("last_marksheet")),
      exam_certificate: fileInfo(form.get("exam_certificate")),
      transfer_certificate: fileInfo(form.get("transfer_certificate")),
      other_certificates: form.getAll("other_certificates")
        .filter(file => file instanceof File && file.size > 0)
        .map(file => fileInfo(file))
    };

    const applicationData = {};

    for (const [key, value] of form.entries()) {
      if (value instanceof File) continue;
      if (["school_id", "eiin"].includes(key)) continue;

      applicationData[key] = String(value);
    }

    applicationData.school_name = school.school_name;
    applicationData.eiin = school.eiin;

    const date = new Date()
      .toISOString()
      .slice(0, 10)
      .replace(/-/g, "");

    const applicationId =
      "ADM-" +
      date +
      "-" +
      crypto.randomUUID()
        .replace(/-/g, "")
        .slice(0, 8)
        .toUpperCase();

    await env.DB.prepare(`
      INSERT INTO admissions (
        application_id,
        academic_year,
        class,
        group_name,
        student_name,
        application_data,
        documents,
        status,
        school_id,
        birth_certificate_no
      )
      VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)
    `).bind(
      applicationId,
      academicYear,
      studentClass,
      studentClass === "9" ? groupName : null,
      studentName,
      JSON.stringify(applicationData),
      JSON.stringify(documents),
      school.id,
      birthCertificateNo
    ).run();

    return json({
      success: true,
      message: "আপনার ভর্তি আবেদন সফলভাবে জমা হয়েছে",
      application_id: applicationId,
      school_name: school.school_name,
      eiin: school.eiin
    }, 201);

  } catch (error) {
    return json({
      success: false,
      message: "আবেদন জমা দেওয়া যায়নি। আবার চেষ্টা করুন।",
      error: error.message
    }, 500);
  }
}
