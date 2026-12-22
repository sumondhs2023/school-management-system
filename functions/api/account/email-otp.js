
const GOOGLE_SCRIPT_URL =
  "https://script.google.com/macros/s/AKfycbzELEFkM4PeUflJywElhNrcdKqTr-d2jBJmPCa-xuXNy6JAbLLOKTIg7fenHbuQeetKtw/exec";

function json(data, status = 200) {
  return Response.json(data, {
    status,
    headers: {
      "Cache-Control": "no-store"
    }
  });
}

export async function onRequestPost({ request }) {
  try {
    const body = await request.json();

    const action = String(body.action || "");
    const email = String(body.email || "").trim().toLowerCase();

    if (!["send_otp", "verify_otp"].includes(action)) {
      return json({
        success: false,
        message: "Invalid action."
      }, 400);
    }

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return json({
        success: false,
        message: "সঠিক Email Address দিন।"
      }, 400);
    }

    const payload = {
      action,
      email
    };

    if (action === "verify_otp") {
      const otp = String(body.otp || "").trim();

      if (!/^\d{6}$/.test(otp)) {
        return json({
          success: false,
          message: "৬ সংখ্যার সঠিক OTP দিন।"
        }, 400);
      }

      payload.otp = otp;
    }

    const response = await fetch(GOOGLE_SCRIPT_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify(payload),
      redirect: "follow"
    });

    if (!response.ok) {
      return json({
        success: false,
        message: "Email service temporarily unavailable."
      }, 502);
    }

    const result = await response.json();

    return json(result, result.success ? 200 : 400);

  } catch (error) {
    return json({
      success: false,
      message: "Email verification service error."
    }, 500);
  }
}
