const { loadConfig } = require("./config");
const { createAuthDatabase } = require("./db");
const { createSupabaseDatabase } = require("./db-supabase");
const { createAuthApp } = require("./api");
const { createDiscordBot } = require("./bot");

async function main() {
  const cfg = loadConfig();
  if (cfg.usedEphemeralSecret) {
    console.warn("[WARN] TOKEN_SECRET belum di-set di .env; memakai secret sementara (semua token login APK reset saat server restart).");
  }

  let db;
  if (cfg.supabaseUrl && cfg.supabaseServiceRoleKey) {
    db = createSupabaseDatabase({
      supabaseUrl: cfg.supabaseUrl,
      serviceRoleKey: cfg.supabaseServiceRoleKey,
    });
    console.log(`[DB]  Supabase PostgreSQL: ${cfg.supabaseUrl}`);
  } else {
    if (cfg.supabaseUrl || cfg.supabaseServiceRoleKey) {
      console.warn("[WARN] SUPABASE_URL atau SUPABASE_SERVICE_ROLE_KEY belum lengkap; sementara fallback ke SQLite lokal.");
    }
    db = createAuthDatabase(cfg.databasePath);
    console.log(`[DB]  SQLite lokal: ${cfg.databasePath}`);
  }

  const app = createAuthApp({
    db,
    tokenSecret: cfg.tokenSecret,
    tokenTtlSeconds: cfg.tokenTtlSeconds,
    discordPublicKey: cfg.discordPublicKey,
    adminPassword: cfg.adminPassword,
    serveStatic: true,
  });

  const server = app.listen(cfg.apiPort, cfg.apiHost, () => {
    console.log(`[API] GrowLite Auth Server berjalan di http://${cfg.apiHost}:${cfg.apiPort}`);
  });

  let bot = null;
  if (cfg.discordToken) {
    bot = createDiscordBot({ db, token: cfg.discordToken });
    bot.start().catch((err) => {
      console.error("[BOT] Gagal login ke Discord:", err.message || err);
    });
  } else {
    console.warn("[BOT] DISCORD_TOKEN belum diisi di .env — API berjalan tanpa Discord bot.");
  }

  async function shutdown() {
    console.log("\nMenutup GrowLite Auth Server...");
    if (bot) bot.stop();
    server.close(async () => {
      await db.close();
      process.exit(0);
    });
  }

  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

main().catch((err) => {
  console.error("Fatal error:", err);
  process.exit(1);
});
