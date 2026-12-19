const path = require("node:path");
const crypto = require("node:crypto");

require("dotenv").config();

function loadConfig(env = process.env) {
  const tokenSecret = env.TOKEN_SECRET && env.TOKEN_SECRET.trim().length > 0
    ? env.TOKEN_SECRET.trim()
    : crypto.randomBytes(32).toString("hex");

  const usedEphemeralSecret = !(env.TOKEN_SECRET && env.TOKEN_SECRET.trim().length > 0);

  return {
    discordToken: (env.DISCORD_TOKEN || "").trim(),
    discordClientId: (env.DISCORD_CLIENT_ID || "").trim(),
    discordPublicKey: (env.DISCORD_PUBLIC_KEY || "").trim(),
    discordGuildId: (env.DISCORD_GUILD_ID || "").trim(),
    adminPassword: (env.ADMIN_PASSWORD || "").trim(),
    apiHost: (env.API_HOST || "0.0.0.0").trim(),
    apiPort: Number.parseInt(env.API_PORT || "3000", 10) || 3000,
    supabaseUrl: (env.SUPABASE_URL || "").trim(),
    supabaseServiceRoleKey: (env.SUPABASE_SERVICE_ROLE_KEY || "").trim(),
    databasePath: path.resolve(env.DATABASE_PATH || "./data/growlite-auth.db"),
    tokenSecret,
    usedEphemeralSecret,
    tokenTtlSeconds: Math.max(300, Number.parseInt(env.TOKEN_TTL_SECONDS || "604800", 10) || 604800),
  };
}

module.exports = { loadConfig };
