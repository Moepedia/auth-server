const { SlashCommandBuilder } = require("discord.js");

const commandDefinitions = [
  new SlashCommandBuilder()
    .setName("register")
    .setDescription("Daftar akun GrowLite menggunakan Discord ID kamu (1 Discord = 1 akun)."),
  new SlashCommandBuilder()
    .setName("account")
    .setDescription("Lihat status akun GrowLite yang terhubung ke Discord ID kamu."),
  new SlashCommandBuilder()
    .setName("reset-password")
    .setDescription("Ganti password akun GrowLite milikmu."),
].map((cmd) => cmd.toJSON());

module.exports = { commandDefinitions };
