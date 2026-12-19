const path = require("node:path");
const express = require("express");
const { verifyPassword, signToken, verifyToken } = require("./crypto");
const { verifyDiscordSignature, handleDiscordInteraction } = require("./discord-interactions");
const { createAdminRouter } = require("./admin-api");

function createRateLimiter({ windowMs = 60_000, maxAttempts = 12 } = {}) {
  const buckets = new Map();

  return function checkLimit(key) {
    const now = Date.now();
    const entry = buckets.get(key);
    if (!entry || now >= entry.resetAt) {
      buckets.set(key, { count: 1, resetAt: now + windowMs });
      return { allowed: true, retryAfterSec: 0 };
    }
    entry.count += 1;
    if (entry.count > maxAttempts) {
      return {
        allowed: false,
        retryAfterSec: Math.max(1, Math.ceil((entry.resetAt - now) / 1000)),
      };
    }
    return { allowed: true, retryAfterSec: 0 };
  };
}

function createAuthApp({
  db,
  tokenSecret,
  tokenTtlSeconds = 604800,
  discordPublicKey = "",
  adminPassword = "",
  serveStatic = true,
}) {
  const app = express();
  const checkLoginLimit = createRateLimiter({ windowMs: 60_000, maxAttempts: 12 });

  app.disable("x-powered-by");

  app.use(express.json({
    limit: "64kb",
    verify: (req, _res, buf) => {
      req.rawBody = buf;
    },
  }));

  app.get("/health", (_req, res) => {
    res.json({ ok: true, service: "growlite-auth", provider: db.provider || "unknown" });
  });

  // Discord HTTP Interactions Endpoint (works 24/7 on Vercel without WebSocket Gateway)
  app.post("/api/discord/interactions", async (req, res, next) => {
    try {
      if (!discordPublicKey) {
        return res.status(503).json({
          ok: false,
          error: "DISCORD_PUBLIC_KEY_MISSING",
          message: "DISCORD_PUBLIC_KEY belum diisi di environment server.",
        });
      }
      const signature = req.headers["x-signature-ed25519"];
      const timestamp = req.headers["x-signature-timestamp"];
      const ok = verifyDiscordSignature({
        publicKeyHex: discordPublicKey,
        signatureHex: signature,
        timestamp,
        rawBody: req.rawBody,
      });
      if (!ok) {
        return res.status(401).send("invalid request signature");
      }

      const responsePayload = await handleDiscordInteraction(db, req.body);
      return res.json(responsePayload);
    } catch (err) {
      return next(err);
    }
  });

  // Admin Control API
  app.use("/api/admin", createAdminRouter({
    db,
    tokenSecret,
    adminPassword,
    tokenTtlSeconds,
  }));

  // GrowLite APK Auth API
  app.post("/api/auth/login", async (req, res, next) => {
    try {
      const body = req.body && typeof req.body === "object" ? req.body : {};
      const identifier = String(body.identifier || body.discordId || body.discord_id || body.username || "").trim();
      const password = typeof body.password === "string" ? body.password : "";

      if (!identifier || !password) {
        return res.status(400).json({
          ok: false,
          error: "INVALID_INPUT",
          message: "Masukkan Discord ID/Username dan password.",
        });
      }

      const rateKey = `${req.ip || "unknown"}:${identifier.toLowerCase()}`;
      const limit = checkLoginLimit(rateKey);
      if (!limit.allowed) {
        return res.status(429).json({
          ok: false,
          error: "RATE_LIMITED",
          message: `Terlalu banyak percobaan login. Coba lagi dalam ${limit.retryAfterSec} detik.`,
        });
      }

      const account = await db.findForLogin(identifier);
      if (!account || !verifyPassword(password, account.passwordHash)) {
        return res.status(401).json({
          ok: false,
          error: "INVALID_CREDENTIALS",
          message: "Discord ID/Username atau password salah.",
        });
      }

      if (account.status !== "active") {
        return res.status(403).json({
          ok: false,
          error: "ACCOUNT_DISABLED",
          message: "Akun kamu sedang dinonaktifkan.",
        });
      }

      await db.recordLogin(account.discordId);
      const { token, expiresAt } = signToken(
        { sub: account.discordId, username: account.username },
        tokenSecret,
        tokenTtlSeconds,
      );

      const freshAccount = await db.getByDiscordId(account.discordId);
      return res.json({
        ok: true,
        token,
        expiresAt,
        account: db.toPublicAccount(freshAccount),
      });
    } catch (err) {
      return next(err);
    }
  });

  app.get("/api/auth/me", async (req, res, next) => {
    try {
      const authHeader = String(req.headers.authorization || "");
      if (!authHeader.startsWith("Bearer ")) {
        return res.status(401).json({
          ok: false,
          error: "MISSING_TOKEN",
          message: "Token login tidak ditemukan.",
        });
      }
      const token = authHeader.slice(7).trim();
      const payload = verifyToken(token, tokenSecret);
      if (!payload || !payload.sub) {
        return res.status(401).json({
          ok: false,
          error: "INVALID_TOKEN",
          message: "Sesi login tidak valid atau sudah kedaluwarsa.",
        });
      }

      const account = await db.getByDiscordId(String(payload.sub));
      if (!account) {
        return res.status(401).json({
          ok: false,
          error: "ACCOUNT_NOT_FOUND",
          message: "Akun tidak ditemukan.",
        });
      }

      if (account.status !== "active") {
        return res.status(403).json({
          ok: false,
          error: "ACCOUNT_DISABLED",
          message: "Akun kamu sedang dinonaktifkan.",
        });
      }

      return res.json({
        ok: true,
        account: db.toPublicAccount(account),
      });
    } catch (err) {
      return next(err);
    }
  });

  app.post("/api/auth/logout", (_req, res) => {
    res.json({ ok: true });
  });

  if (serveStatic) {
    app.use(express.static(path.join(__dirname, "..", "public")));
  }

  app.use((_req, res) => {
    res.status(404).json({
      ok: false,
      error: "NOT_FOUND",
      message: "Endpoint tidak ditemukan.",
    });
  });

  app.use((err, _req, res, _next) => {
    if (err && err.type === "entity.parse.failed") {
      return res.status(400).json({
        ok: false,
        error: "BAD_JSON",
        message: "Format JSON tidak valid.",
      });
    }
    console.error("[API] Unhandled error:", err);
    return res.status(500).json({
      ok: false,
      error: "INTERNAL_ERROR",
      message: "Terjadi kesalahan pada server.",
    });
  });

  return app;
}

module.exports = { createAuthApp };
