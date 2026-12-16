
async function hashPassword(password, saltHex) {
  const salt = Uint8Array.from(
    saltHex.match(/.{2}/g),
    x => parseInt(x, 16)
  );

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations: 100000,
      hash: "SHA-256"
    },
    key,
    256
  );

  return Array.from(new Uint8Array(bits))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function onRequestPost({ request, env }) {
  try {
    if (!env.DB || !env.PASSWORD_RESET_TOKEN) {
      return Response.json({
        success: false,
        message: "Server configuration missing."
      }, { status: 500 });
    }

    const data = await request.json();
    const username = data.username;
    const token = data.token;
    const newPassword = data.newPassword;

    if (token !== env.PASSWORD_RESET_TOKEN) {
      return Response.json({
        success: false,
        message: "Invalid reset token."
      }, { status: 403 });
    }

    if (
      username !== "sumondhs2023@gmail.com" ||
      typeof newPassword !== "string" ||
      newPassword.length < 12 ||
      newPassword.length > 128
    ) {
      return Response.json({
        success: false,
        message: "Invalid details or password length."
      }, { status: 400 });
    }

    const admin = await env.DB.prepare(`
      SELECT id FROM admins
      WHERE username = ?
      AND role = 'super_admin'
      AND school_id IS NULL
      LIMIT 1
    `).bind(username).first();

    if (!admin) {
      return Response.json({
        success: false,
        message: "Admin account not found."
      }, { status: 404 });
    }

    const saltBytes = crypto.getRandomValues(
      new Uint8Array(16)
    );

    const saltHex = Array.from(saltBytes)
      .map(b => b.toString(16).padStart(2, "0"))
      .join("");

    const passwordHash = await hashPassword(
      newPassword,
      saltHex
    );

    const storedHash =
      `pbkdf2$100000$${saltHex}$${passwordHash}`;

    const result = await env.DB.prepare(`
      UPDATE admins
      SET password_hash = ?
      WHERE id = ?
      AND role = 'super_admin'
      AND school_id IS NULL
    `).bind(storedHash, admin.id).run();

    if (result.meta.changes !== 1) {
      throw new Error("Password update failed.");
    }

    return Response.json({
      success: true,
      message: "Admin password reset successful."
    });

  } catch (error) {
    return Response.json({
      success: false,
      message: "Password reset failed."
    }, { status: 500 });
  }
}
