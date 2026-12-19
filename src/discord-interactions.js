const crypto = require("node:crypto");
const { hashPassword, verifyPassword, validatePassword, validateUsername } = require("./crypto");

const INTERACTION_TYPE = {
  PING: 1,
  APPLICATION_COMMAND: 2,
  MODAL_SUBMIT: 5,
};

const RESPONSE_TYPE = {
  PONG: 1,
  CHANNEL_MESSAGE_WITH_SOURCE: 4,
  MODAL: 9,
};

const EPHEMERAL_FLAG = 64;
const MODAL_REGISTER = "growlite_register_modal";
const MODAL_RESET_PASSWORD = "growlite_reset_password_modal";

// Standard ASN.1 SPKI prefix for a raw 32-byte Ed25519 public key
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function verifyDiscordSignature({ publicKeyHex, signatureHex, timestamp, rawBody }) {
  if (!publicKeyHex || !signatureHex || !timestamp || !rawBody) {
    return false;
  }
  try {
    const rawKey = Buffer.from(publicKeyHex.trim(), "hex");
    if (rawKey.length !== 32) return false;
    const keyObject = crypto.createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, rawKey]),
      format: "der",
      type: "spki",
    });
    const sig = Buffer.from(signatureHex.trim(), "hex");
    if (sig.length !== 64) return false;
    const message = Buffer.concat([
      Buffer.from(String(timestamp), "utf8"),
      Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(String(rawBody), "utf8"),
    ]);
    return crypto.verify(null, message, keyObject, sig);
  } catch {
    return false;
  }
}

function ephemeralMessage(content) {
  return {
    type: RESPONSE_TYPE.CHANNEL_MESSAGE_WITH_SOURCE,
    data: {
      flags: EPHEMERAL_FLAG,
      content,
    },
  };
}

function extractModalValues(interaction) {
  const values = {};
  const rows = interaction?.data?.components || [];
  for (const row of rows) {
    for (const comp of row.components || []) {
      if (comp && typeof comp.custom_id === "string") {
        values[comp.custom_id] = typeof comp.value === "string" ? comp.value : "";
      }
    }
  }
  return values;
}

function extractDiscordUser(interaction) {
  return interaction?.member?.user || interaction?.user || null;
}

function buildRegisterModal() {
  return {
    type: RESPONSE_TYPE.MODAL,
    data: {
      custom_id: MODAL_REGISTER,
      title: "Daftar Akun GrowLite",
      components: [
        {
          type: 1,
          components: [
            {
              type: 4,
              custom_id: "username",
              label: "Username (opsional, 3-24 karakter)",
              placeholder: "contoh: player_keren (kosong = Discord ID)",
              style: 1,
              required: false,
              max_length: 24,
            },
          ],
        },
        {
          type: 1,
          components: [
            {
              type: 4,
              custom_id: "password",
              label: "Password (minimal 6 karakter)",
              placeholder: "Tentukan password kamu sendiri",
              style: 1,
              required: true,
              min_length: 6,
              max_length: 72,
            },
          ],
        },
        {
          type: 1,
          components: [
            {
              type: 4,
              custom_id: "confirm_password",
              label: "Konfirmasi Password",
              placeholder: "Ketik ulang password yang sama",
              style: 1,
              required: true,
              min_length: 6,
              max_length: 72,
            },
          ],
        },
      ],
    },
  };
}

function buildResetPasswordModal() {
  return {
    type: RESPONSE_TYPE.MODAL,
    data: {
      custom_id: MODAL_RESET_PASSWORD,
      title: "Ganti Password GrowLite",
      components: [
        {
          type: 1,
          components: [
            {
              type: 4,
              custom_id: "current_password",
              label: "Password Saat Ini",
              style: 1,
              required: true,
              max_length: 72,
            },
          ],
        },
        {
          type: 1,
          components: [
            {
              type: 4,
              custom_id: "new_password",
              label: "Password Baru (minimal 6 karakter)",
              style: 1,
              required: true,
              min_length: 6,
              max_length: 72,
            },
          ],
        },
        {
          type: 1,
          components: [
            {
              type: 4,
              custom_id: "confirm_password",
              label: "Konfirmasi Password Baru",
              style: 1,
              required: true,
              min_length: 6,
              max_length: 72,
            },
          ],
        },
      ],
    },
  };
}

async function handleDiscordInteraction(db, interaction) {
  if (!interaction || typeof interaction.type !== "number") {
    return ephemeralMessage("Payload interaksi Discord tidak valid.");
  }

  if (interaction.type === INTERACTION_TYPE.PING) {
    return { type: RESPONSE_TYPE.PONG };
  }

  const user = extractDiscordUser(interaction);
  if (!user || !user.id) {
    return ephemeralMessage("Gagal membaca Discord ID pengguna.");
  }

  if (interaction.type === INTERACTION_TYPE.APPLICATION_COMMAND) {
    const cmd = interaction?.data?.name;

    if (cmd === "register") {
      const existing = await db.getByDiscordId(user.id);
      if (existing) {
        return ephemeralMessage(
          `Discord ID kamu (\`${user.id}\`) sudah terdaftar.\n` +
            `Satu Discord ID hanya bisa memiliki **1 akun GrowLite**.` +
            (existing.username ? `\nUsername: \`${existing.username}\`` : ""),
        );
      }
      return buildRegisterModal();
    }

    if (cmd === "account") {
      const account = await db.getByDiscordId(user.id);
      if (!account) {
        return ephemeralMessage("Kamu belum terdaftar. Jalankan `/register` untuk membuat akun GrowLite.");
      }
      return {
        type: RESPONSE_TYPE.CHANNEL_MESSAGE_WITH_SOURCE,
        data: {
          flags: EPHEMERAL_FLAG,
          embeds: [
            {
              title: "Akun GrowLite Kamu",
              color: account.status === "active" ? 0x2ec4b6 : 0xe63946,
              fields: [
                { name: "Discord ID", value: `\`${account.discordId}\``, inline: true },
                { name: "Username", value: account.username ? `\`${account.username}\`` : "(pakai Discord ID)", inline: true },
                { name: "Status", value: account.status === "active" ? "Aktif" : "Nonaktif", inline: true },
                { name: "Dibuat", value: `<t:${Math.floor(account.createdAt / 1000)}:F>`, inline: false },
              ],
            },
          ],
        },
      };
    }

    if (cmd === "reset-password") {
      const existing = await db.getByDiscordId(user.id);
      if (!existing) {
        return ephemeralMessage("Kamu belum punya akun GrowLite. Jalankan `/register` terlebih dahulu.");
      }
      return buildResetPasswordModal();
    }

    return ephemeralMessage(`Command \`/${cmd || "unknown"}\` belum dikenal.`);
  }

  if (interaction.type === INTERACTION_TYPE.MODAL_SUBMIT) {
    const customId = interaction?.data?.custom_id;
    const fields = extractModalValues(interaction);

    if (customId === MODAL_REGISTER) {
      const username = (fields.username || "").trim();
      const password = fields.password || "";
      const confirm = fields.confirm_password || "";

      const userErr = validateUsername(username);
      if (userErr) return ephemeralMessage(userErr);

      const passErr = validatePassword(password);
      if (passErr) return ephemeralMessage(passErr);

      if (password !== confirm) {
        return ephemeralMessage("Konfirmasi password tidak cocok. Silakan coba `/register` lagi.");
      }

      try {
        const account = await db.createAccount({
          discordId: user.id,
          username: username || null,
          passwordHash: hashPassword(password),
          discordTag: user.global_name || user.username || "",
        });
        const loginHint = account.username
          ? `\`${account.username}\` atau \`${account.discordId}\``
          : `\`${account.discordId}\``;
        return ephemeralMessage(
          `Akun GrowLite berhasil dibuat!\n` +
            `Login di APK GrowLite menggunakan:\n` +
            `- ID/Username: ${loginHint}\n` +
            `- Password: password yang barusan kamu buat`,
        );
      } catch (err) {
        if (err && (err.code === "DISCORD_ALREADY_REGISTERED" || err.code === "USERNAME_TAKEN")) {
          return ephemeralMessage(err.message);
        }
        console.error("[DISCORD_HTTP] Register error:", err);
        return ephemeralMessage("Gagal membuat akun. Silakan coba lagi nanti.");
      }
    }

    if (customId === MODAL_RESET_PASSWORD) {
      const current = fields.current_password || "";
      const next = fields.new_password || "";
      const confirm = fields.confirm_password || "";

      const account = await db.getByDiscordId(user.id);
      if (!account) return ephemeralMessage("Akun tidak ditemukan.");
      if (!verifyPassword(current, account.passwordHash)) {
        return ephemeralMessage("Password saat ini salah.");
      }
      const passErr = validatePassword(next);
      if (passErr) return ephemeralMessage(passErr);
      if (next !== confirm) {
        return ephemeralMessage("Konfirmasi password baru tidak cocok.");
      }

      await db.updatePassword(account.discordId, hashPassword(next));
      return ephemeralMessage("Password akun GrowLite berhasil diperbarui.");
    }
  }

  return ephemeralMessage("Interaksi belum didukung.");
}

module.exports = {
  verifyDiscordSignature,
  handleDiscordInteraction,
};
