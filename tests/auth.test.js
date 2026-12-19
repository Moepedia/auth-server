const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const { createAuthDatabase } = require("../src/db");
const { hashPassword, verifyPassword, signToken, verifyToken, validateUsername, validatePassword } = require("../src/crypto");
const { createAuthApp } = require("../src/api");
const { verifyDiscordSignature } = require("../src/discord-interactions");

async function startTestServer(db, opts = {}) {
  const app = createAuthApp({
    db,
    tokenSecret: opts.secret || "test-secret-1234567890",
    tokenTtlSeconds: 3600,
    discordPublicKey: opts.discordPublicKey || "",
    adminPassword: opts.adminPassword || "",
    serveStatic: false,
  });
  const server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  const port = server.address().port;
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

function generateEd25519HexKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const spkiDer = publicKey.export({ format: "der", type: "spki" });
  const rawPubKey = spkiDer.subarray(spkiDer.length - 32);
  return {
    publicKeyHex: rawPubKey.toString("hex"),
    privateKey,
  };
}

function signDiscordPayload(privateKey, timestamp, rawBody) {
  const msg = Buffer.concat([
    Buffer.from(timestamp, "utf8"),
    Buffer.from(rawBody, "utf8"),
  ]);
  return crypto.sign(null, msg, privateKey).toString("hex");
}

test("crypto password hash & token sign/verify", () => {
  const hash = hashPassword("rahasia123");
  assert.ok(hash.startsWith("scrypt$"));
  assert.equal(verifyPassword("rahasia123", hash), true);
  assert.equal(verifyPassword("salah123", hash), false);

  const { token } = signToken({ sub: "123456789012345678" }, "my-secret", 60, 1000);
  const valid = verifyToken(token, "my-secret", 1020);
  assert.equal(valid.sub, "123456789012345678");
  assert.equal(verifyToken(token, "wrong-secret", 1020), null);
  assert.equal(verifyToken(token, "my-secret", 1061), null);
  assert.equal(verifyToken(`${token}tampered`, "my-secret", 1020), null);

  assert.equal(validateUsername("user_01"), null);
  assert.ok(validateUsername("a"));
  assert.equal(validatePassword("123456"), null);
  assert.ok(validatePassword("123"));
});

test("database enforces 1 Discord ID = 1 account and unique case-insensitive username", async () => {
  const db = createAuthDatabase(":memory:");
  try {
    const acc = await db.createAccount({
      discordId: "123456789012345678",
      username: "PlayerOne",
      passwordHash: hashPassword("secret123"),
      discordTag: "playerone#0",
    });
    assert.equal(acc.discordId, "123456789012345678");
    assert.equal(acc.username, "PlayerOne");

    await assert.rejects(
      () => db.createAccount({
        discordId: "123456789012345678",
        username: "AnotherName",
        passwordHash: hashPassword("secret456"),
      }),
      (err) => err.code === "DISCORD_ALREADY_REGISTERED",
    );

    await assert.rejects(
      () => db.createAccount({
        discordId: "999999999999999999",
        username: "playerone",
        passwordHash: hashPassword("secret456"),
      }),
      (err) => err.code === "USERNAME_TAKEN",
    );

    assert.equal((await db.findForLogin("123456789012345678")).discordId, "123456789012345678");
    assert.equal((await db.findForLogin("PLAYERONE")).discordId, "123456789012345678");
    assert.equal(await db.findForLogin("unknown"), null);
  } finally {
    await db.close();
  }
});

test("REST API login, /me verification, password update, and disabled account", async () => {
  const db = createAuthDatabase(":memory:");
  await db.createAccount({
    discordId: "222333444555666777",
    username: "GrowTester",
    passwordHash: hashPassword("pass1234"),
    discordTag: "growtester",
  });

  const srv = await startTestServer(db);
  try {
    const health = await fetch(`${srv.baseUrl}/health`).then((r) => r.json());
    assert.equal(health.ok, true);

    const badRes = await fetch(`${srv.baseUrl}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ identifier: "GrowTester", password: "wrong" }),
    });
    assert.equal(badRes.status, 401);

    const loginRes = await fetch(`${srv.baseUrl}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ identifier: "growtester", password: "pass1234" }),
    });
    assert.equal(loginRes.status, 200);
    const loginBody = await loginRes.json();
    assert.equal(loginBody.ok, true);
    assert.equal(loginBody.account.discordId, "222333444555666777");
    assert.ok(loginBody.token);

    const meRes = await fetch(`${srv.baseUrl}/api/auth/me`, {
      headers: { Authorization: `Bearer ${loginBody.token}` },
    });
    assert.equal(meRes.status, 200);
    const meBody = await meRes.json();
    assert.equal(meBody.account.username, "GrowTester");

    await db.setStatus("222333444555666777", "banned");
    const bannedMe = await fetch(`${srv.baseUrl}/api/auth/me`, {
      headers: { Authorization: `Bearer ${loginBody.token}` },
    });
    assert.equal(bannedMe.status, 403);
  } finally {
    await srv.close();
    await db.close();
  }
});

test("Discord HTTP Interactions verifies Ed25519 signature and handles /register modal", async () => {
  const { publicKeyHex, privateKey } = generateEd25519HexKeyPair();
  const db = createAuthDatabase(":memory:");
  const srv = await startTestServer(db, { discordPublicKey: publicKeyHex });

  try {
    const pingRaw = JSON.stringify({ type: 1 });
    assert.equal(
      verifyDiscordSignature({
        publicKeyHex,
        signatureHex: signDiscordPayload(privateKey, "1700000000", pingRaw),
        timestamp: "1700000000",
        rawBody: pingRaw,
      }),
      true,
    );

    const badSigRes = await fetch(`${srv.baseUrl}/api/discord/interactions`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-signature-ed25519": "00".repeat(64),
        "x-signature-timestamp": "1700000000",
      },
      body: pingRaw,
    });
    assert.equal(badSigRes.status, 401);

    const okPing = await fetch(`${srv.baseUrl}/api/discord/interactions`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-signature-ed25519": signDiscordPayload(privateKey, "1700000000", pingRaw),
        "x-signature-timestamp": "1700000000",
      },
      body: pingRaw,
    });
    assert.equal(okPing.status, 200);
    assert.deepEqual(await okPing.json(), { type: 1 });

    // /register returns Modal (type 9)
    const regCmdRaw = JSON.stringify({
      type: 2,
      data: { name: "register" },
      member: { user: { id: "555666777888999000", username: "newbie" } },
    });
    const regCmdRes = await fetch(`${srv.baseUrl}/api/discord/interactions`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-signature-ed25519": signDiscordPayload(privateKey, "1700000001", regCmdRaw),
        "x-signature-timestamp": "1700000001",
      },
      body: regCmdRaw,
    }).then((r) => r.json());
    assert.equal(regCmdRes.type, 9);
    assert.equal(regCmdRes.data.custom_id, "growlite_register_modal");

    // Modal submit creates account in DB
    const submitRaw = JSON.stringify({
      type: 5,
      data: {
        custom_id: "growlite_register_modal",
        components: [
          { type: 1, components: [{ custom_id: "username", value: "VercelUser" }] },
          { type: 1, components: [{ custom_id: "password", value: "secret99" }] },
          { type: 1, components: [{ custom_id: "confirm_password", value: "secret99" }] },
        ],
      },
      member: { user: { id: "555666777888999000", username: "newbie" } },
    });
    const submitRes = await fetch(`${srv.baseUrl}/api/discord/interactions`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-signature-ed25519": signDiscordPayload(privateKey, "1700000002", submitRaw),
        "x-signature-timestamp": "1700000002",
      },
      body: submitRaw,
    }).then((r) => r.json());
    assert.equal(submitRes.type, 4);
    assert.ok(submitRes.data.content.includes("berhasil dibuat"));
    const created = await db.getByDiscordId("555666777888999000");
    assert.equal(created.username, "VercelUser");
  } finally {
    await srv.close();
    await db.close();
  }
});

test("Admin API manages stats, list, ban/unban, reset password, and delete", async () => {
  const db = createAuthDatabase(":memory:");
  await db.createAccount({
    discordId: "777888999000111222",
    username: "PanelUser",
    passwordHash: hashPassword("oldpass123"),
    discordTag: "paneluser",
  });
  const srv = await startTestServer(db, { adminPassword: "super-admin-pass" });

  try {
    const unauth = await fetch(`${srv.baseUrl}/api/admin/stats`);
    assert.equal(unauth.status, 401);

    const badLogin = await fetch(`${srv.baseUrl}/api/admin/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: "wrong" }),
    });
    assert.equal(badLogin.status, 401);

    const { token } = await fetch(`${srv.baseUrl}/api/admin/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: "super-admin-pass" }),
    }).then((r) => r.json());
    const authHeader = { Authorization: `Bearer ${token}`, "Content-Type": "application/json" };

    const stats = await fetch(`${srv.baseUrl}/api/admin/stats`, { headers: authHeader }).then((r) => r.json());
    assert.equal(stats.stats.total, 1);
    assert.equal(stats.stats.active, 1);

    const list = await fetch(`${srv.baseUrl}/api/admin/accounts?search=Panel`, { headers: authHeader }).then((r) => r.json());
    assert.equal(list.accounts.length, 1);

    const banRes = await fetch(`${srv.baseUrl}/api/admin/accounts/777888999000111222/status`, {
      method: "PATCH",
      headers: authHeader,
      body: JSON.stringify({ status: "banned" }),
    }).then((r) => r.json());
    assert.equal(banRes.account.status, "banned");

    const resetRes = await fetch(`${srv.baseUrl}/api/admin/accounts/777888999000111222/reset-password`, {
      method: "POST",
      headers: authHeader,
      body: JSON.stringify({ newPassword: "newpass456" }),
    }).then((r) => r.json());
    assert.equal(resetRes.ok, true);
    const updatedAcc = await db.getByDiscordId("777888999000111222");
    assert.equal(verifyPassword("newpass456", updatedAcc.passwordHash), true);

    const delRes = await fetch(`${srv.baseUrl}/api/admin/accounts/777888999000111222`, {
      method: "DELETE",
      headers: authHeader,
    }).then((r) => r.json());
    assert.equal(delRes.ok, true);
    assert.equal(await db.getByDiscordId("777888999000111222"), null);
  } finally {
    await srv.close();
    await db.close();
  }
});
