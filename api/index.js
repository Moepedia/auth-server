const { loadConfig } = require("../src/config");
const { createAuthDatabase } = require("../src/db");
const { createSupabaseDatabase } = require("../src/db-supabase");
const { createAuthApp } = require("../src/api");

let cachedApp = null;

function getApp() {
  if (cachedApp) return cachedApp;
  const cfg = loadConfig();

  const db = cfg.supabaseUrl && cfg.supabaseServiceRoleKey
    ? createSupabaseDatabase({
      supabaseUrl: cfg.supabaseUrl,
      serviceRoleKey: cfg.supabaseServiceRoleKey,
    })
    : createAuthDatabase(process.env.VERCEL ? "/tmp/growlite-auth.db" : cfg.databasePath);

  cachedApp = createAuthApp({
    db,
    tokenSecret: cfg.tokenSecret,
    tokenTtlSeconds: cfg.tokenTtlSeconds,
    discordPublicKey: cfg.discordPublicKey,
    adminPassword: cfg.adminPassword,
    serveStatic: false,
  });
  return cachedApp;
}

module.exports = (req, res) => getApp()(req, res);
