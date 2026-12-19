const { createClient } = require("@supabase/supabase-js");
const { AuthError } = require("./errors");

const DISCORD_ID_REGEX = /^\d{17,22}$/;

function createSupabaseDatabase({ supabaseUrl, serviceRoleKey }) {
  const supabase = createClient(supabaseUrl, serviceRoleKey, {
    auth: {
      persistSession: false,
      autoRefreshToken: false,
    },
  });

  function mapAccount(row) {
    if (!row) return null;
    return {
      discordId: row.discord_id,
      username: row.username || null,
      passwordHash: row.password_hash,
      discordTag: row.discord_tag || "",
      status: row.status,
      createdAt: Number(row.created_at),
      updatedAt: Number(row.updated_at),
      lastLoginAt: row.last_login_at != null ? Number(row.last_login_at) : null,
    };
  }

  function toPublicAccount(account) {
    if (!account) return null;
    return {
      discordId: account.discordId,
      username: account.username,
      discordTag: account.discordTag,
      status: account.status,
      createdAt: account.createdAt,
      lastLoginAt: account.lastLoginAt,
    };
  }

  async function getByDiscordId(discordId) {
    const cleanId = String(discordId || "").trim();
    if (!cleanId) return null;
    const { data, error } = await supabase
      .from("accounts")
      .select("*")
      .eq("discord_id", cleanId)
      .maybeSingle();
    if (error) throw error;
    return mapAccount(data);
  }

  async function getByUsernameCaseInsensitive(username) {
    const clean = String(username || "").trim();
    if (!clean) return null;
    // Escape LIKE wildcards so _ or % match literally
    const escaped = clean.replace(/[\\%_]/g, "\\$&");
    const { data, error } = await supabase
      .from("accounts")
      .select("*")
      .ilike("username", escaped)
      .maybeSingle();
    if (error) throw error;
    return mapAccount(data);
  }

  async function createAccount({ discordId, username, passwordHash, discordTag = "" }) {
    const cleanId = String(discordId || "").trim();
    if (!cleanId) {
      throw new AuthError("INVALID_DISCORD_ID", "Discord ID tidak valid.");
    }
    const cleanUsername = username && username.trim().length > 0 ? username.trim() : null;

    if (await getByDiscordId(cleanId)) {
      throw new AuthError(
        "DISCORD_ALREADY_REGISTERED",
        "Discord ID kamu sudah terdaftar. Satu Discord ID hanya bisa memiliki satu akun GrowLite.",
      );
    }

    if (cleanUsername && (await getByUsernameCaseInsensitive(cleanUsername))) {
      throw new AuthError(
        "USERNAME_TAKEN",
        `Username "${cleanUsername}" sudah digunakan. Silakan pilih username lain.`,
      );
    }

    const now = Date.now();
    const { data, error } = await supabase
      .from("accounts")
      .insert({
        discord_id: cleanId,
        username: cleanUsername,
        password_hash: passwordHash,
        discord_tag: String(discordTag || ""),
        status: "active",
        created_at: now,
        updated_at: now,
      })
      .select("*")
      .single();

    if (error) {
      const msg = String(error.message || "");
      const code = String(error.code || "");
      if (code === "23505") {
        if (msg.includes("username")) {
          throw new AuthError(
            "USERNAME_TAKEN",
            `Username "${cleanUsername}" sudah digunakan. Silakan pilih username lain.`,
          );
        }
        throw new AuthError(
          "DISCORD_ALREADY_REGISTERED",
          "Discord ID kamu sudah terdaftar. Satu Discord ID hanya bisa memiliki satu akun GrowLite.",
        );
      }
      throw error;
    }

    return mapAccount(data);
  }

  async function findForLogin(identifier) {
    const clean = String(identifier || "").trim();
    if (!clean) return null;
    if (DISCORD_ID_REGEX.test(clean)) {
      const byId = await getByDiscordId(clean);
      if (byId) return byId;
    }
    return getByUsernameCaseInsensitive(clean);
  }

  async function updatePassword(discordId, newPasswordHash) {
    const cleanId = String(discordId || "").trim();
    const { data, error } = await supabase
      .from("accounts")
      .update({ password_hash: newPasswordHash, updated_at: Date.now() })
      .eq("discord_id", cleanId)
      .select("discord_id");
    if (error) throw error;
    return Array.isArray(data) && data.length > 0;
  }

  async function recordLogin(discordId) {
    const cleanId = String(discordId || "").trim();
    const { error } = await supabase
      .from("accounts")
      .update({ last_login_at: Date.now() })
      .eq("discord_id", cleanId);
    if (error) throw error;
  }

  async function setStatus(discordId, status) {
    const cleanId = String(discordId || "").trim();
    const { data, error } = await supabase
      .from("accounts")
      .update({ status, updated_at: Date.now() })
      .eq("discord_id", cleanId)
      .select("discord_id");
    if (error) throw error;
    return Array.isArray(data) && data.length > 0;
  }

  async function listAccounts({ search = "", status = "all", limit = 200 } = {}) {
    const safeLimit = Math.min(500, Math.max(1, Number(limit) || 200));
    const st = String(status || "all").trim().toLowerCase();
    const q = String(search || "").trim().replace(/[,()%_\\]/g, "");

    let query = supabase
      .from("accounts")
      .select("discord_id, username, discord_tag, status, created_at, updated_at, last_login_at")
      .order("created_at", { ascending: false })
      .limit(safeLimit);

    if (st !== "all") {
      query = query.eq("status", st);
    }
    if (q) {
      query = query.or(`discord_id.ilike.%${q}%,username.ilike.%${q}%,discord_tag.ilike.%${q}%`);
    }

    const { data, error } = await query;
    if (error) throw error;
    return (data || []).map((row) => ({
      discordId: row.discord_id,
      username: row.username || null,
      discordTag: row.discord_tag || "",
      status: row.status,
      createdAt: Number(row.created_at),
      lastLoginAt: row.last_login_at != null ? Number(row.last_login_at) : null,
    }));
  }

  async function getStats() {
    const [totalRes, activeRes] = await Promise.all([
      supabase.from("accounts").select("discord_id", { count: "exact", head: true }),
      supabase.from("accounts").select("discord_id", { count: "exact", head: true }).eq("status", "active"),
    ]);
    if (totalRes.error) throw totalRes.error;
    if (activeRes.error) throw activeRes.error;
    const total = Number(totalRes.count || 0);
    const active = Number(activeRes.count || 0);
    return { total, active, banned: Math.max(0, total - active) };
  }

  async function deleteAccount(discordId) {
    const cleanId = String(discordId || "").trim();
    const { data, error } = await supabase
      .from("accounts")
      .delete()
      .eq("discord_id", cleanId)
      .select("discord_id");
    if (error) throw error;
    return Array.isArray(data) && data.length > 0;
  }

  async function close() {
    // No persistent socket to close for Supabase REST client
  }

  return {
    provider: "supabase",
    createAccount,
    getByDiscordId,
    findForLogin,
    updatePassword,
    recordLogin,
    setStatus,
    listAccounts,
    getStats,
    deleteAccount,
    toPublicAccount,
    close,
  };
}

module.exports = { createSupabaseDatabase };
