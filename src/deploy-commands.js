const { REST, Routes } = require("discord.js");
const { loadConfig } = require("./config");
const { commandDefinitions } = require("./commands");

async function main() {
  const cfg = loadConfig();
  if (!cfg.discordToken || !cfg.discordClientId) {
    console.error("ERROR: DISCORD_TOKEN dan DISCORD_CLIENT_ID wajib diisi di file .env");
    process.exit(1);
  }

  const rest = new REST({ version: "10" }).setToken(cfg.discordToken);

  if (cfg.discordGuildId) {
    console.log(`Mendaftarkan slash commands ke server (guild) ${cfg.discordGuildId}...`);
    await rest.put(
      Routes.applicationGuildCommands(cfg.discordClientId, cfg.discordGuildId),
      { body: commandDefinitions },
    );
    console.log("Selesai! Slash commands (/register, /account, /reset-password) aktif instan di server tersebut.");
  } else {
    console.log("Mendaftarkan slash commands secara global...");
    await rest.put(
      Routes.applicationCommands(cfg.discordClientId),
      { body: commandDefinitions },
    );
    console.log("Selesai! Slash commands global terdaftar (bisa perlu beberapa menit untuk muncul di semua server).");
  }
}

main().catch((err) => {
  console.error("Gagal mendaftarkan commands:", err);
  process.exit(1);
});
