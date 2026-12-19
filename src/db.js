const fs = require("node:fs");
const path = require("node:path");
const { DatabaseSync } = require("node:sqlite");
const { AuthError } = require("./errors");

function createAuthDatabase(dbPath) {
  if (dbPath !== ":memory:") {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  }

  const db = new DatabaseSync(dbPath);
  db.exec("PRAGMA journal_mode = WAL;");
  db.exec(`
    CREATE TABLE IF NOT EXISTS accounts (
      discord_id TEXT PRIMARY KEY,
      username TEXT,
      password_hash TEXT NOT NULL,
      discord_tag TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'active',
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL,
      last_login_at INTEGER
    );
    CREATE UNIQUE INDEX IF NOT EXISTS idx_accounts_username_nocase
      ON accounts(LOWER(username))
      WHERE username IS NOT NULL;
  `);

  const stmtInsert = db.prepare(`
    INSERT INTO accounts (discord_id, username, password_hash, discord_tag, status, created_at, updated_at)
    VALUES (?, ?, ?, ?, 'active', ?, ?)
  `);
  const stmtGetById = db.prepare(`SELECT * FROM accounts WHERE discord_id = ?`);
  const stmtGetByUsername = db.prepare(`SELECT * FROM accounts WHERE LOWER(username) = LOWER(?)`);
  const stmtUpdatePassword = db.prepare(`UPDATE accounts SET password_hash = ?, updated_at = ? WHERE discord_id = ?`);
  const stmtUpdateLastLogin = db.prepare(`UPDATE accounts SET last_login_at = ? WHERE discord_id = ?`);
  const stmtSetStatus = db.prepare(`UPDATE accounts SET status = ?, updated_at = ? WHERE discord_id = ?`);

  function mapAccount(row) {
    if (!row) return null;
    return {
      discordId: row.discord_id,
      username: row.username || null,
      passwordHash: row.password_hash,
      discordTag: row.discord_tag || "",
      status: row.status,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
      lastLoginAt: row.last_login_at || null,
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

  async function createAccount({ discordId, username, passwordHash, discordTag = "" }) {
    const cleanId = String(discordId || "").trim();
    if (!cleanId) {
      throw new AuthError("INVALID_DISCORD_ID", "Discord ID tidak valid.");
    }
    const cleanUsername = username && username.trim().length > 0 ? username.trim() : null;

    if (stmtGetById.get(cleanId)) {
      throw new AuthError(
        "DISCORD_ALREADY_REGISTERED",
        "Discord ID kamu sudah terdaftar. Satu Discord ID hanya bisa memiliki satu akun GrowLite.",
      );
    }

    if (cleanUsername && stmtGetByUsername.get(cleanUsername)) {
      throw new AuthError(
        "USERNAME_TAKEN",
        `Username "${cleanUsername}" sudah digunakan. Silakan pilih username lain.`,
      );
    }

    const now = Date.now();
    try {
      stmtInsert.run(cleanId, cleanUsername, passwordHash, String(discordTag || ""), now, now);
    } catch (err) {
      const msg = String(err && err.message ? err.message : err);
      if (msg.includes("UNIQUE") && msg.includes("discord_id")) {
        throw new AuthError(
          "DISCORD_ALREADY_REGISTERED",
          "Discord ID kamu sudah terdaftar. Satu Discord ID hanya bisa memiliki satu akun GrowLite.",
        );
      }
      if (msg.includes("UNIQUE") && msg.includes("username")) {
        throw new AuthError(
          "USERNAME_TAKEN",
          `Username "${cleanUsername}" sudah digunakan. Silakan pilih username lain.`,
        );
      }
      throw err;
    }
    return mapAccount(stmtGetById.get(cleanId));
  }

  async function getByDiscordId(discordId) {
    return mapAccount(stmtGetById.get(String(discordId || "").trim()));
  }

  async function findForLogin(identifier) {
    const clean = String(identifier || "").trim();
    if (!clean) return null;
    const byId = stmtGetById.get(clean);
    if (byId) return mapAccount(byId);
    const byUsername = stmtGetByUsername.get(clean);
    return mapAccount(byUsername);
  }

  async function updatePassword(discordId, newPasswordHash) {
    const cleanId = String(discordId || "").trim();
    const res = stmtUpdatePassword.run(newPasswordHash, Date.now(), cleanId);
    return res.changes > 0;
  }

  async function recordLogin(discordId) {
    stmtUpdateLastLogin.run(Date.now(), String(discordId || "").trim());
  }

  async function setStatus(discordId, status) {
    const res = stmtSetStatus.run(status, Date.now(), String(discordId || "").trim());
    return res.changes > 0;
  }

  async function listAccounts({ search = "", status = "all", limit = 200 } = {}) {
    const safeLimit = Math.min(500, Math.max(1, Number(limit) || 200));
    const q = String(search || "").trim().toLowerCase();
    const st = String(status || "all").trim().toLowerCase();

    const rows = db.prepare(`SELECT * FROM accounts ORDER BY created_at DESC`).all();
    const filtered = rows
      .map(mapAccount)
      .filter((acc) => {
        if (st !== "all" && acc.status.toLowerCase() !== st) return false;
        if (!q) return true;
        return acc.discordId.toLowerCase().includes(q)
          || (acc.username || "").toLowerCase().includes(q)
          || (acc.discordTag || "").toLowerCase().includes(q);
      });
    return filtered.slice(0, safeLimit).map(toPublicAccount);
  }

  async function getStats() {
    const total = db.prepare(`SELECT COUNT(*) AS cnt FROM accounts`).get().cnt;
    const active = db.prepare(`SELECT COUNT(*) AS cnt FROM accounts WHERE status = 'active'`).get().cnt;
    const banned = total - active;
    return { total: Number(total), active: Number(active), banned: Number(banned) };
  }

  async function deleteAccount(discordId) {
    const cleanId = String(discordId || "").trim();
    const res = db.prepare(`DELETE FROM accounts WHERE discord_id = ?`).run(cleanId);
    return res.changes > 0;
  }

  async function close() {
    db.close();
  }

  return {
    provider: "sqlite",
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

module.exports = { createAuthDatabase, AuthError };
