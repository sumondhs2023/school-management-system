
function json(data, status = 200) {
  return Response.json(data, {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}

function clean(value) {
  return String(value ?? "").trim();
}

function makeApplicationId() {
  return (
    "ADM-" +
    new Date().toISOString().slice(0, 10).replace(/-/g, "") +
    "-" +
    crypto.randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase()
  );
}

function validDate(value) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;

  const date = new Date(value + "T00:00:00Z");

  return (
    !Number.isNaN(date.getTime()) &&
    date.toISOString().slice(0, 10) === value
  );
}

function validFile(file, field) {
  if (!(file instanceof File) || file.size <= 0) return false;

  if (file.size > 5 * 1024 * 1024) return false;

  const imageTypes = [
    "image/jpeg",
    "image/png",
    "image/webp"
  ];

  const documentTypes = [
    ...imageTypes,
    "application/pdf"
  ];

  if (field === "student_photo") {
    return imageTypes.includes(file.type);
  }

  return documentTypes.includes(file.type);
}

export async function onRequestPost({ request, env }) {
  try {
    if (!env.DB) {
      return json({
        success: false,
        message: "Database connection পাওয়া যায়নি।"
      }, 500);
    }

    let form;

    try {
      form = await request.formData();
    } catch {
      return json({
        success: false,
        message: "সঠিক আবেদন ফর্ম পাঠান।"
      }, 400);
    }

    const schoolIdValue = clean(form.get("school_id"));
    const schoolId = Number(schoolIdValue);

    const eiin = clean(form.get("eiin"));
    const academicYear = clean(form.get("academic_year"));
    const className = clean(form.get("class"));
    const groupName = clean(form.get("group_name"));

    const studentName = clean(form.get("student_name_bn"));
    const birthCertificateNo = clean(
      form.get("birth_certificate_no")
    );

    // School validation
    if (
      !/^[1-9]\d*$/.test(schoolIdValue) ||
      !Number.isSafeInteger(schoolId) ||
      !/^\d{6}$/.test(eiin)
    ) {
      return json({
        success: false,
        message: "স্কুলের তথ্য সঠিক নয়।"
      }, 400);
    }

    // Academic year validation
    if (!["2027", "2028"].includes(academicYear)) {
      return json({
        success: false,
        message: "শিক্ষাবর্ষ সঠিক নয়।"
      }, 400);
    }

    // Class validation
    if (!["6", "7", "8", "9", "10"].includes(className)) {
      return json({
        success: false,
        message: "শ্রেণি সঠিক নয়।"
      }, 400);
    }

    // Group validation
    const groupedClasses = ["9", "10"];

    const validGroups = [
      "Science",
      "Humanities",
      "Commerce",
      "Vocational"
    ];

    if (groupedClasses.includes(className)) {
      if (!validGroups.includes(groupName)) {
        return json({
          success: false,
          message: "সঠিক বিভাগ নির্বাচন করুন।"
        }, 400);
      }
    } else if (groupName !== "") {
      return json({
        success: false,
        message: "এই শ্রেণিতে বিভাগ নির্বাচন করা যাবে না।"
      }, 400);
    }

    // Student information validation
    if (!studentName || studentName.length > 150) {
      return json({
        success: false,
        message: "শিক্ষার্থীর সঠিক নাম দিন।"
      }, 400);
    }

    if (
      !birthCertificateNo ||
      birthCertificateNo.length > 30
    ) {
      return json({
        success: false,
        message: "সঠিক জন্ম নিবন্ধন নম্বর দিন।"
      }, 400);
    }

    // Approved school and EIIN verification
    const school = await env.DB.prepare(`
      SELECT id, school_name, eiin
      FROM schools
      WHERE id = ?
        AND eiin = ?
        AND status = 'approved'
      LIMIT 1
    `).bind(schoolId, eiin).first();

    if (!school) {
      return json({
        success: false,
        message: "স্কুলটি অনুমোদিত নয় অথবা EIIN সঠিক নয়।"
      }, 403);
    }

    // Required fields
    const requiredFields = [
      "dob",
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
      if (!clean(form.get(field))) {
        return json({
          success: false,
          message: "সব প্রয়োজনীয় তথ্য পূরণ করুন। Missing: " + field
        }, 400);
      }
    }

    // Date validation
    const dob = clean(form.get("dob"));

    if (!validDate(dob)) {
      return json({
        success: false,
        message: "জন্মতারিখ সঠিক নয়।"
      }, 400);
    }

    // Guardian phone validation
    const fatherPhone = clean(form.get("father_phone"))
      .replace(/[\s-]/g, "");

    if (!/^(?:\+?88)?01[3-9]\d{8}$/.test(fatherPhone)) {
      return json({
        success: false,
        message: "সঠিক অভিভাবকের মোবাইল নম্বর দিন।"
      }, 400);
    }

    // Consent validation
    if (
      clean(form.get("information_correct")) !== "yes" ||
      clean(form.get("guardian_consent")) !== "yes"
    ) {
      return json({
        success: false,
        message: "ঘোষণা ও অভিভাবকের সম্মতি দিতে হবে।"
      }, 400);
    }

    // Required documents
    const requiredFiles = [
      "student_photo",
      "birth_certificate_file",
      "last_marksheet"
    ];

    const fileNames = {};

    for (const field of requiredFiles) {
      const file = form.get(field);

      if (!validFile(file, field)) {
        return json({
          success: false,
          message:
            "সঠিক ফাইল আপলোড করুন: " +
            field +
            " (সর্বোচ্চ 5 MB)।"
        }, 400);
      }

      fileNames[field] = {
        name: file.name,
        type: file.type,
        size: file.size
      };
    }

    // Optional documents
    const optionalFields = [
      "exam_certificate",
      "transfer_certificate"
    ];

    for (const field of optionalFields) {
      const file = form.get(field);

      if (file instanceof File && file.size > 0) {
        if (!validFile(file, field)) {
          return json({
            success: false,
            message: "সঠিক ফাইল আপলোড করুন: " + field
          }, 400);
        }

        fileNames[field] = {
          name: file.name,
          type: file.type,
          size: file.size
        };
      }
    }

    // Multiple optional documents
    const otherFiles = form.getAll("other_certificates");

    fileNames.other_certificates = [];

    for (const file of otherFiles) {
      if (file instanceof File && file.size > 0) {
        if (!validFile(file, "other_certificates")) {
          return json({
            success: false,
            message: "অতিরিক্ত ডকুমেন্টের ফাইল সঠিক নয়।"
          }, 400);
        }

        fileNames.other_certificates.push({
          name: file.name,
          type: file.type,
          size: file.size
        });
      }
    }

    // Duplicate application check
    const duplicate = await env.DB.prepare(`
      SELECT application_id, payment_status
      FROM admissions
      WHERE school_id = ?
        AND birth_certificate_no = ?
        AND academic_year = ?
      LIMIT 1
    `).bind(
      schoolId,
      birthCertificateNo,
      academicYear
    ).first();

    if (duplicate) {
      const paymentStatus = clean(
        duplicate.payment_status || "unpaid"
      ).toLowerCase();

      if (paymentStatus === "paid") {
        return json({
          success: false,
          message: "এই শিক্ষাবর্ষে এই জন্মনিবন্ধন নম্বর দিয়ে পেমেন্ট সম্পন্ন হয়েছে। নতুন আবেদন করা যাবে না।",
          application_id: duplicate.application_id
        }, 409);
      }

      return json({
        success: false,
        message: "এই শিক্ষাবর্ষে এই জন্মনিবন্ধন নম্বর দিয়ে ইতোমধ্যে আবেদন করা হয়েছে।",
        application_id: duplicate.application_id
      }, 409);
    }

    // School-specific admission fee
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
      className,
      groupedClasses.includes(className) ? groupName : ""
    ).first();

    if (
      !fee ||
      !Number.isSafeInteger(Number(fee.amount)) ||
      Number(fee.amount) <= 0
    ) {
      return json({
        success: false,
        message: "এই শ্রেণি ও শিক্ষাবর্ষের ভর্তি ফি স্কুল কর্তৃপক্ষ এখনো নির্ধারণ করেনি।"
      }, 400);
    }

    const amount = Number(fee.amount);

    // Save application data
    const applicationData = {};

    for (const [key, value] of form.entries()) {
      if (
        value instanceof File ||
        key === "information_correct" ||
        key === "guardian_consent"
      ) {
        continue;
      }

      applicationData[key] = clean(value);
    }

    applicationData.school_name = school.school_name;
    applicationData.eiin = school.eiin;

    const applicationId = makeApplicationId();

    // Save admission
    const result = await env.DB.prepare(`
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
        birth_certificate_no,
        payment_status,
        payment_amount
      )
      SELECT
        ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, 'unpaid', ?
      WHERE NOT EXISTS (
        SELECT 1
        FROM admissions
        WHERE school_id = ?
          AND birth_certificate_no = ?
          AND academic_year = ?
      )
    `).bind(
      applicationId,
      academicYear,
      className,
      groupedClasses.includes(className) ? groupName : null,
      studentName,
      JSON.stringify(applicationData),
      JSON.stringify(fileNames),
      schoolId,
      birthCertificateNo,
      amount,
      schoolId,
      birthCertificateNo,
      academicYear
    ).run();

    if (!result.meta || result.meta.changes !== 1) {
      return json({
        success: false,
        message: "এই শিক্ষাবর্ষে এই জন্মনিবন্ধন নম্বর দিয়ে ইতোমধ্যে আবেদন করা হয়েছে।"
      }, 409);
    }

    return json({
      success: true,
      message: "ভর্তির আবেদন সফলভাবে জমা হয়েছে।",
      application_id: applicationId,
      school_id: schoolId,
      school_name: school.school_name,
      eiin: school.eiin,
      academic_year: academicYear,
      class: className,
      group: groupedClasses.includes(className) ? groupName : "",
      admission_fee: amount,
      payment_status: "unpaid",
      notice: "এটি চূড়ান্ত ভর্তি নিশ্চিতকরণ নয়।"
    }, 201);

  } catch (error) {
    return json({
      success: false,
      message: "আবেদন জমা দেওয়া যায়নি। আবার চেষ্টা করুন।"
    }, 500);
  }
}
