const crypto = require("node:crypto");
const express = require("express");
const { hashPassword, signToken, verifyToken, validatePassword } = require("./crypto");

function safeEqualString(a, b) {
  const bufA = Buffer.from(String(a || ""), "utf8");
  const bufB = Buffer.from(String(b || ""), "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function createAdminRouter({ db, tokenSecret, adminPassword, tokenTtlSeconds = 86400 }) {
  const router = express.Router();

  function requireAdmin(req, res, next) {
    if (!adminPassword) {
      return res.status(503).json({
        ok: false,
        error: "ADMIN_NOT_CONFIGURED",
        message: "ADMIN_PASSWORD belum diisi di environment server (.env / Vercel).",
      });
    }
    const authHeader = String(req.headers.authorization || "");
    if (!authHeader.startsWith("Bearer ")) {
      return res.status(401).json({
        ok: false,
        error: "MISSING_TOKEN",
        message: "Silakan login admin terlebih dahulu.",
      });
    }
    const token = authHeader.slice(7).trim();
    const payload = verifyToken(token, tokenSecret);
    if (!payload || payload.role !== "admin") {
      return res.status(401).json({
        ok: false,
        error: "INVALID_ADMIN_TOKEN",
        message: "Sesi admin tidak valid atau sudah berakhir.",
      });
    }
    return next();
  }

  router.post("/login", (req, res) => {
    if (!adminPassword) {
      return res.status(503).json({
        ok: false,
        error: "ADMIN_NOT_CONFIGURED",
        message: "ADMIN_PASSWORD belum diisi di environment server (.env / Vercel).",
      });
    }
    const body = req.body && typeof req.body === "object" ? req.body : {};
    const password = typeof body.password === "string" ? body.password : "";
    if (!password || !safeEqualString(password, adminPassword)) {
      return res.status(401).json({
        ok: false,
        error: "INVALID_ADMIN_PASSWORD",
        message: "Password admin salah.",
      });
    }

    const { token, expiresAt } = signToken({ role: "admin" }, tokenSecret, Math.min(tokenTtlSeconds, 86400));
    return res.json({ ok: true, token, expiresAt });
  });

  router.get("/stats", requireAdmin, async (_req, res, next) => {
    try {
      const stats = await db.getStats();
      return res.json({
        ok: true,
        provider: db.provider || "unknown",
        stats,
      });
    } catch (err) {
      return next(err);
    }
  });

  router.get("/accounts", requireAdmin, async (req, res, next) => {
    try {
      const search = typeof req.query.search === "string" ? req.query.search : "";
      const status = typeof req.query.status === "string" ? req.query.status : "all";
      const limit = Number.parseInt(String(req.query.limit || "200"), 10) || 200;
      const accounts = await db.listAccounts({ search, status, limit });
      return res.json({ ok: true, accounts });
    } catch (err) {
      return next(err);
    }
  });

  router.patch("/accounts/:discordId/status", requireAdmin, async (req, res, next) => {
    try {
      const discordId = String(req.params.discordId || "").trim();
      const status = String(req.body?.status || "").trim().toLowerCase();
      if (status !== "active" && status !== "banned") {
        return res.status(400).json({
          ok: false,
          error: "INVALID_STATUS",
          message: "Status harus 'active' atau 'banned'.",
        });
      }
      const updated = await db.setStatus(discordId, status);
      if (!updated) {
        return res.status(404).json({
          ok: false,
          error: "ACCOUNT_NOT_FOUND",
          message: "Akun tidak ditemukan.",
        });
      }
      const account = await db.getByDiscordId(discordId);
      return res.json({ ok: true, account: db.toPublicAccount(account) });
    } catch (err) {
      return next(err);
    }
  });

  router.post("/accounts/:discordId/reset-password", requireAdmin, async (req, res, next) => {
    try {
      const discordId = String(req.params.discordId || "").trim();
      const newPassword = typeof req.body?.newPassword === "string" ? req.body.newPassword : "";
      const passErr = validatePassword(newPassword);
      if (passErr) {
        return res.status(400).json({ ok: false, error: "INVALID_PASSWORD", message: passErr });
      }
      const updated = await db.updatePassword(discordId, hashPassword(newPassword));
      if (!updated) {
        return res.status(404).json({
          ok: false,
          error: "ACCOUNT_NOT_FOUND",
          message: "Akun tidak ditemukan.",
        });
      }
      return res.json({ ok: true });
    } catch (err) {
      return next(err);
    }
  });

  router.delete("/accounts/:discordId", requireAdmin, async (req, res, next) => {
    try {
      const discordId = String(req.params.discordId || "").trim();
      const deleted = await db.deleteAccount(discordId);
      if (!deleted) {
        return res.status(404).json({
          ok: false,
          error: "ACCOUNT_NOT_FOUND",
          message: "Akun tidak ditemukan.",
        });
      }
      return res.json({ ok: true });
    } catch (err) {
      return next(err);
    }
  });

  return router;
}

module.exports = { createAdminRouter };
