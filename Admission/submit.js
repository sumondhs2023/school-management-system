
function makeApplicationId() {
  const date = new Date().toISOString().slice(0, 10).replace(/-/g, "");
  const random = crypto.randomUUID().replace(/-/g, "").slice(0, 8).toUpperCase();
  return "ADM-" + date + "-" + random;
}

function jsonResponse(data, status = 200) {
  return Response.json(data, {
    status,
    headers: { "Cache-Control": "no-store" }
  });
}

export async function onRequestPost({ request, env }) {
  try {
    if (!env.DB) {
      return jsonResponse({
        success: false,
        message: "ডেটাবেজ সংযুক্ত নেই।"
      }, 500);
    }

    const form = await request.formData();

    const academicYear = String(form.get("academic_year") || "").trim();
    const studentClass = String(form.get("class") || "").trim();
    const group = String(form.get("group") || "").trim();
    const studentName = String(form.get("student_name_bn") || "").trim();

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
      if (!String(form.get(field) || "").trim()) {
        return jsonResponse({
          success: false,
          message: "সব প্রয়োজনীয় তথ্য পূরণ করুন।"
        }, 400);
      }
    }

    if (!["2027", "2028"].includes(academicYear)) {
      return jsonResponse({
        success: false,
        message: "সঠিক শিক্ষাবর্ষ নির্বাচন করুন।"
      }, 400);
    }

    if (!["6", "7", "8", "9"].includes(studentClass)) {
      return jsonResponse({
        success: false,
        message: "সঠিক শ্রেণি নির্বাচন করুন।"
      }, 400);
    }

    if (studentClass === "9" &&
        !["Science", "Arts", "Commerce"].includes(group)) {
      return jsonResponse({
        success: false,
        message: "নবম শ্রেণির বিভাগ নির্বাচন করুন।"
      }, 400);
    }

    if (form.get("information_correct") !== "yes" ||
        form.get("guardian_consent") !== "yes") {
      return jsonResponse({
        success: false,
        message: "আবেদনকারীর ঘোষণা ও অভিভাবকের সম্মতি প্রয়োজন।"
      }, 400);
    }

    const fileFields = [
      "student_photo",
      "birth_certificate_file",
      "last_marksheet",
      "exam_certificate",
      "other_certificates",
      "transfer_certificate"
    ];

    const documents = {};

    for (const field of fileFields) {
      const files = form.getAll(field).filter(
        item => item instanceof File && item.size > 0
      );

      documents[field] = files.map(file => ({
        name: file.name,
        type: file.type,
        size: file.size
      }));
    }

    if (!documents.student_photo.length ||
        !documents.birth_certificate_file.length ||
        !documents.last_marksheet.length) {
      return jsonResponse({
        success: false,
        message: "ছবি, জন্মনিবন্ধন ও মার্কশিট নির্বাচন করুন।"
      }, 400);
    }

    const applicationData = {};

    for (const [key, value] of form.entries()) {
      if (value instanceof File) continue;
      if (fileFields.includes(key)) continue;

      applicationData[key] = String(value).trim();
    }

    const applicationId = makeApplicationId();

    await env.DB.prepare(`
      INSERT INTO admissions (
        application_id,
        academic_year,
        class,
        group_name,
        student_name,
        application_data,
        documents,
        status
      )
      VALUES (?, ?, ?, ?, ?, ?, ?, 'pending')
    `).bind(
      applicationId,
      academicYear,
      studentClass,
      studentClass === "9" ? group : null,
      studentName,
      JSON.stringify(applicationData),
      JSON.stringify(documents)
    ).run();

    return jsonResponse({
      success: true,
      message: "আবেদন গ্রহণ করা হয়েছে।",
      application_id: applicationId,
      status: "pending",
      note: "এটি চূড়ান্ত ভর্তি নিশ্চয়তা নয়।"
    }, 201);

  } catch (error) {
    return jsonResponse({
      success: false,
      message: "আবেদন জমা দেওয়া যায়নি। ডেটাবেজের তথ্য পরীক্ষা করুন।"
    }, 500);
  }
}
