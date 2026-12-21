
export async function onRequestGet({ env }) {
  const headers = {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store"
  };

  try {
    if (!env.DB) {
      return new Response(JSON.stringify({
        success: false,
        message: "Database connection পাওয়া যায়নি"
      }), { status: 500, headers });
    }

    const result = await env.DB.prepare(`
      SELECT id, school_name, eiin
      FROM schools
      WHERE status = 'approved'
      ORDER BY school_name ASC
    `).all();

    return new Response(JSON.stringify({
      success: true,
      schools: result.results || []
    }), { status: 200, headers });

  } catch (error) {
    return new Response(JSON.stringify({
      success: false,
      message: "স্কুলের তালিকা লোড করা যায়নি"
    }), { status: 500, headers });
  }
}
