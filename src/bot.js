const {
  Client,
  GatewayIntentBits,
  ModalBuilder,
  TextInputBuilder,
  TextInputStyle,
  ActionRowBuilder,
  MessageFlags,
  EmbedBuilder,
} = require("discord.js");
const { hashPassword, verifyPassword, validatePassword, validateUsername } = require("./crypto");

const MODAL_REGISTER = "growlite_register_modal";
const MODAL_RESET_PASSWORD = "growlite_reset_password_modal";

function createDiscordBot({ db, token }) {
  const client = new Client({
    intents: [GatewayIntentBits.Guilds],
  });

  client.once("clientReady", (c) => {
    console.log(`[BOT] Logged in as ${c.user.tag}`);
  });

  client.on("interactionCreate", async (interaction) => {
    try {
      if (interaction.isChatInputCommand()) {
        if (interaction.commandName === "register") {
          const existing = await db.getByDiscordId(interaction.user.id);
          if (existing) {
            return interaction.reply({
              flags: MessageFlags.Ephemeral,
              content:
                `Discord ID kamu (\`${interaction.user.id}\`) sudah terdaftar.\n` +
                `Satu Discord ID hanya bisa memiliki **1 akun GrowLite**.` +
                (existing.username ? `\nUsername: \`${existing.username}\`` : ""),
            });
          }

          const modal = new ModalBuilder()
            .setCustomId(MODAL_REGISTER)
            .setTitle("Daftar Akun GrowLite");

          const usernameInput = new TextInputBuilder()
            .setCustomId("username")
            .setLabel("Username (opsional, 3-24 karakter)")
            .setPlaceholder("contoh: player_keren (kosongkan jika pakai Discord ID)")
            .setStyle(TextInputStyle.Short)
            .setRequired(false)
            .setMaxLength(24);

          const passwordInput = new TextInputBuilder()
            .setCustomId("password")
            .setLabel("Password (minimal 6 karakter)")
            .setPlaceholder("Tentukan password kamu sendiri")
            .setStyle(TextInputStyle.Short)
            .setRequired(true)
            .setMinLength(6)
            .setMaxLength(72);

          const confirmInput = new TextInputBuilder()
            .setCustomId("confirm_password")
            .setLabel("Konfirmasi Password")
            .setPlaceholder("Ketik ulang password yang sama")
            .setStyle(TextInputStyle.Short)
            .setRequired(true)
            .setMinLength(6)
            .setMaxLength(72);

          modal.addComponents(
            new ActionRowBuilder().addComponents(usernameInput),
            new ActionRowBuilder().addComponents(passwordInput),
            new ActionRowBuilder().addComponents(confirmInput),
          );

          return interaction.showModal(modal);
        }

        if (interaction.commandName === "account") {
          const account = await db.getByDiscordId(interaction.user.id);
          if (!account) {
            return interaction.reply({
              flags: MessageFlags.Ephemeral,
              content: "Kamu belum terdaftar. Jalankan `/register` untuk membuat akun GrowLite.",
            });
          }

          const embed = new EmbedBuilder()
            .setTitle("Akun GrowLite Kamu")
            .setColor(account.status === "active" ? 0x2ec4b6 : 0xe63946)
            .addFields(
              { name: "Discord ID", value: `\`${account.discordId}\``, inline: true },
              { name: "Username", value: account.username ? `\`${account.username}\`` : "(pakai Discord ID)", inline: true },
              { name: "Status", value: account.status === "active" ? "Aktif" : "Nonaktif", inline: true },
              { name: "Dibuat", value: `<t:${Math.floor(account.createdAt / 1000)}:F>`, inline: false },
            );

          return interaction.reply({ flags: MessageFlags.Ephemeral, embeds: [embed] });
        }

        if (interaction.commandName === "reset-password") {
          const existing = await db.getByDiscordId(interaction.user.id);
          if (!existing) {
            return interaction.reply({
              flags: MessageFlags.Ephemeral,
              content: "Kamu belum punya akun GrowLite. Jalankan `/register` terlebih dahulu.",
            });
          }

          const modal = new ModalBuilder()
            .setCustomId(MODAL_RESET_PASSWORD)
            .setTitle("Ganti Password GrowLite");

          const currentInput = new TextInputBuilder()
            .setCustomId("current_password")
            .setLabel("Password Saat Ini")
            .setStyle(TextInputStyle.Short)
            .setRequired(true)
            .setMaxLength(72);

          const newInput = new TextInputBuilder()
            .setCustomId("new_password")
            .setLabel("Password Baru (minimal 6 karakter)")
            .setStyle(TextInputStyle.Short)
            .setRequired(true)
            .setMinLength(6)
            .setMaxLength(72);

          const confirmInput = new TextInputBuilder()
            .setCustomId("confirm_password")
            .setLabel("Konfirmasi Password Baru")
            .setStyle(TextInputStyle.Short)
            .setRequired(true)
            .setMinLength(6)
            .setMaxLength(72);

          modal.addComponents(
            new ActionRowBuilder().addComponents(currentInput),
            new ActionRowBuilder().addComponents(newInput),
            new ActionRowBuilder().addComponents(confirmInput),
          );

          return interaction.showModal(modal);
        }
      }

      if (interaction.isModalSubmit()) {
        if (interaction.customId === MODAL_REGISTER) {
          const username = interaction.fields.getTextInputValue("username").trim();
          const password = interaction.fields.getTextInputValue("password");
          const confirm = interaction.fields.getTextInputValue("confirm_password");

          const userErr = validateUsername(username);
          if (userErr) {
            return interaction.reply({ flags: MessageFlags.Ephemeral, content: userErr });
          }

          const passErr = validatePassword(password);
          if (passErr) {
            return interaction.reply({ flags: MessageFlags.Ephemeral, content: passErr });
          }

          if (password !== confirm) {
            return interaction.reply({
              flags: MessageFlags.Ephemeral,
              content: "Konfirmasi password tidak cocok. Silakan coba `/register` lagi.",
            });
          }

          const passwordHash = hashPassword(password);
          try {
            const account = await db.createAccount({
              discordId: interaction.user.id,
              username: username || null,
              passwordHash,
              discordTag: interaction.user.tag || interaction.user.username || "",
            });

            const loginHint = account.username
              ? `\`${account.username}\` atau \`${account.discordId}\``
              : `\`${account.discordId}\``;

            return interaction.reply({
              flags: MessageFlags.Ephemeral,
              content:
                `Akun GrowLite berhasil dibuat!\n` +
                `Login di APK GrowLite menggunakan:\n` +
                `- ID/Username: ${loginHint}\n` +
                `- Password: password yang barusan kamu buat`,
            });
          } catch (err) {
            if (err && (err.code === "DISCORD_ALREADY_REGISTERED" || err.code === "USERNAME_TAKEN")) {
              return interaction.reply({ flags: MessageFlags.Ephemeral, content: err.message });
            }
            console.error("[BOT] Register error:", err);
            return interaction.reply({
              flags: MessageFlags.Ephemeral,
              content: "Gagal membuat akun. Silakan coba lagi nanti.",
            });
          }
        }

        if (interaction.customId === MODAL_RESET_PASSWORD) {
          const current = interaction.fields.getTextInputValue("current_password");
          const next = interaction.fields.getTextInputValue("new_password");
          const confirm = interaction.fields.getTextInputValue("confirm_password");

          const account = await db.getByDiscordId(interaction.user.id);
          if (!account) {
            return interaction.reply({
              flags: MessageFlags.Ephemeral,
              content: "Akun tidak ditemukan.",
            });
          }

          if (!verifyPassword(current, account.passwordHash)) {
            return interaction.reply({
              flags: MessageFlags.Ephemeral,
              content: "Password saat ini salah.",
            });
          }

          const passErr = validatePassword(next);
          if (passErr) {
            return interaction.reply({ flags: MessageFlags.Ephemeral, content: passErr });
          }

          if (next !== confirm) {
            return interaction.reply({
              flags: MessageFlags.Ephemeral,
              content: "Konfirmasi password baru tidak cocok.",
            });
          }

          await db.updatePassword(account.discordId, hashPassword(next));
          return interaction.reply({
            flags: MessageFlags.Ephemeral,
            content: "Password akun GrowLite berhasil diperbarui.",
          });
        }
      }
    } catch (err) {
      console.error("[BOT] Interaction error:", err);
      if (interaction.isRepliable() && !interaction.replied && !interaction.deferred) {
        await interaction.reply({
          flags: MessageFlags.Ephemeral,
          content: "Terjadi kesalahan saat memproses perintah.",
        }).catch(() => {});
      }
    }
  });

  return {
    client,
    start: () => client.login(token),
    stop: () => client.destroy(),
  };
}

module.exports = { createDiscordBot };
