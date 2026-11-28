import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  const json = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { ...cors, "Content-Type": "application/json" } });

  try {
    const url = Deno.env.get("SUPABASE_URL")!;
    const anon = Deno.env.get("SUPABASE_ANON_KEY")!;
    const service = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
    const authHeader = req.headers.get("Authorization");
    if (!authHeader) return json({ error: "Unauthorized" }, 401);

    const caller = createClient(url, anon, { global: { headers: { Authorization: authHeader } } });
    const { data: { user }, error: userError } = await caller.auth.getUser();
    if (userError || !user || user.email?.toLowerCase() !== "liyazsyarifuddin@gmail.com") {
      return json({ error: "Super Admin identity required" }, 403);
    }

    const admin = createClient(url, service, { auth: { autoRefreshToken: false, persistSession: false } });
    const { data: profile } = await admin.from("profiles").select("role,is_active").eq("id", user.id).maybeSingle();
    if (profile?.role !== "super_admin" || !profile.is_active) return json({ error: "Super Admin profile required" }, 403);

    const body = await req.json();
    const email = String(body.email || "").trim().toLowerCase();
    const fullName = String(body.full_name || "").trim();
    const pin = String(body.pin || "");
    const expiresAt = String(body.expires_at || "");
    if (!/^\S+@\S+\.\S+$/.test(email) || !fullName || !/^\d{6}$/.test(pin) || !expiresAt) {
      return json({ error: "Email, nama, PIN 6 digit, dan kedaluwarsa wajib valid." }, 400);
    }

    const { data: invited, error: inviteError } = await admin.auth.admin.inviteUserByEmail(email, {
      data: { full_name: fullName },
    });
    if (inviteError) return json({ error: inviteError.message }, 400);

    const { error: profileError } = await admin.from("profiles").upsert({
      id: invited.user.id, full_name: fullName, role: "administrator", is_active: true,
    });
    if (profileError) return json({ error: profileError.message }, 400);

    const { data: token, error: linkError } = await caller.rpc("superadmin_create_admin_link", {
      p_admin_email: email, p_pin: pin, p_expires_at: expiresAt,
    });
    if (linkError) return json({ error: linkError.message }, 400);

    return json({ success: true, email, token });
  } catch (error) {
    return json({ error: error instanceof Error ? error.message : String(error) }, 500);
  }
});
