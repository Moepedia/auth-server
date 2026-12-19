const crypto = require("node:crypto");

const USERNAME_REGEX = /^[a-zA-Z0-9_.-]{3,24}$/;
const DISCORD_ID_REGEX = /^\d{17,22}$/;

function hashPassword(password) {
  if (typeof password !== "string" || password.length < 6) {
    throw new Error("Password minimal 6 karakter");
  }
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(password, salt, 64).toString("hex");
  return `scrypt$${salt}$${hash}`;
}

function verifyPassword(password, storedHash) {
  if (typeof password !== "string" || typeof storedHash !== "string") {
    return false;
  }
  const parts = storedHash.split("$");
  if (parts.length !== 3 || parts[0] !== "scrypt") {
    return false;
  }
  const [, salt, expectedHex] = parts;
  if (!salt || !expectedHex) {
    return false;
  }
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(expectedHex, "hex");
  if (derived.length !== expected.length) {
    return false;
  }
  return crypto.timingSafeEqual(derived, expected);
}

function base64UrlEncode(input) {
  return Buffer.from(input)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function base64UrlDecode(input) {
  const padded = input.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (padded.length % 4)) % 4;
  return Buffer.from(padded + "=".repeat(padLen), "base64");
}

function signToken(payload, secret, ttlSeconds = 604800, nowSec = Math.floor(Date.now() / 1000)) {
  const body = {
    ...payload,
    iat: nowSec,
    exp: nowSec + ttlSeconds,
  };
  const encodedBody = base64UrlEncode(JSON.stringify(body));
  const signature = crypto
    .createHmac("sha256", secret)
    .update(encodedBody)
    .digest();
  const encodedSig = base64UrlEncode(signature);
  return {
    token: `${encodedBody}.${encodedSig}`,
    expiresAt: body.exp * 1000,
  };
}

function verifyToken(token, secret, nowSec = Math.floor(Date.now() / 1000)) {
  if (typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [encodedBody, encodedSig] = parts;
  if (!encodedBody || !encodedSig) return null;

  const expectedSig = crypto
    .createHmac("sha256", secret)
    .update(encodedBody)
    .digest();
  const actualSig = base64UrlDecode(encodedSig);
  if (expectedSig.length !== actualSig.length) return null;
  if (!crypto.timingSafeEqual(expectedSig, actualSig)) return null;

  try {
    const payload = JSON.parse(base64UrlDecode(encodedBody).toString("utf8"));
    if (!payload || typeof payload.exp !== "number" || payload.exp <= nowSec) {
      return null;
    }
    return payload;
  } catch {
    return null;
  }
}

function validatePassword(password) {
  if (typeof password !== "string") return "Password tidak valid.";
  if (password.length < 6) return "Password minimal 6 karakter.";
  if (password.length > 72) return "Password maksimal 72 karakter.";
  return null;
}

function validateUsername(username) {
  if (username === null || username === undefined || username.trim() === "") {
    return null; // optional
  }
  const clean = username.trim();
  if (!USERNAME_REGEX.test(clean)) {
    return "Username harus 3-24 karakter (huruf, angka, _, ., -).";
  }
  return null;
}

function isDiscordId(value) {
  return typeof value === "string" && DISCORD_ID_REGEX.test(value.trim());
}

module.exports = {
  hashPassword,
  verifyPassword,
  signToken,
  verifyToken,
  validatePassword,
  validateUsername,
  isDiscordId,
};
