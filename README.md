# GrowLite Auth Server + Control Panel (Vercel / Lokal + Supabase)

Backend autentikasi GrowLite lengkap dengan:
- **APK Auth API** (`/api/auth/login`, `/api/auth/me`, `/api/auth/logout`, `/health`)
- **Discord Bot (`/register`, `/account`, `/reset-password`)** — mendukung 2 mode:
  1. **Vercel (HTTP Interactions Endpoint, 24/7 gratis tanpa PC)** via `/api/discord/interactions`
  2. **Lokal / VPS (WebSocket `discord.js`)** via `npm start`
- **Website Control Panel** (`/`) untuk melihat statistik, mencari akun, Ban/Aktifkan akun, Reset Password, dan Hapus akun.
- **Database Supabase (PostgreSQL)** dengan constraint `discord_id PRIMARY KEY` (1 Discord ID = 1 akun).

## Environment Variables (`.env` / Vercel Project Settings)
- `SUPABASE_URL` — Project URL dari Supabase
- `SUPABASE_SERVICE_ROLE_KEY` — Secret key (`sb_secret_...`) dari Supabase (**jangan taruh di APK**)
- `TOKEN_SECRET` — string acak panjang (64 hex) untuk tanda tangan token login
- `ADMIN_PASSWORD` — password untuk login ke Website Control Panel (`/`)
- `DISCORD_PUBLIC_KEY` — dari Discord Developer Portal -> **General Information -> Public Key** (wajib untuk mode Vercel)
- `DISCORD_CLIENT_ID` — Application ID (dipakai saat `npm run deploy-commands`)
- `DISCORD_TOKEN` — Bot Token (dipakai saat `npm start` mode WebSocket lokal)

## Deploy ke Vercel (24/7 Gratis)
1. Push folder `auth-server` ke repository GitHub (atau deploy langsung via Vercel CLI).
   - **Pastikan file `.env` tidak ikut di-push ke GitHub.**
2. Di Vercel, import project dengan **Root Directory**: `auth-server`.
3. Tambahkan environment variables di atas pada **Settings -> Environment Variables** lalu **Redeploy**.
4. Setelah dapat domain (misal `https://growlite-auth.vercel.app`):
   - Buka **Discord Developer Portal -> General Information -> Interactions Endpoint URL**, isi:
     ```
     https://growlite-auth.vercel.app/api/discord/interactions
     ```
     Lalu klik **Save Changes**. Discord akan mengirim PING yang otomatis diverifikasi dengan `DISCORD_PUBLIC_KEY`.
   - Buka `https://growlite-auth.vercel.app` di browser untuk mengakses **Website Control Panel** (login pakai `ADMIN_PASSWORD`).
   - Di APK GrowLite, isi **Auth Server URL** dengan `https://growlite-auth.vercel.app`.

## Menjalankan Lokal (PC)
```powershell
cd d:\growlite\auth-server
npm install
npm run deploy-commands
npm start
```
- Website Control Panel lokal: `http://127.0.0.1:3000`
- Tes unit: `npm test`
