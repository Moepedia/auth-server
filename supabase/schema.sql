-- Jalankan SQL ini di Supabase Dashboard -> SQL Editor -> New Query

create table if not exists public.accounts (
  discord_id text primary key,
  username text,
  password_hash text not null,
  discord_tag text not null default '',
  status text not null default 'active',
  created_at bigint not null,
  updated_at bigint not null,
  last_login_at bigint
);

-- Unik case-insensitive untuk username (boleh null jika user login pakai Discord ID)
create unique index if not exists idx_accounts_username_nocase
  on public.accounts (lower(username))
  where username is not null;

-- Kunci akses publik (anon key tidak bisa membaca password_hash).
-- auth-server mengakses tabel memakai Secret / service_role key di sisi server.
alter table public.accounts enable row level security;

-- Pastikan role service_role memiliki hak akses penuh ke tabel accounts.
grant usage on schema public to service_role;
grant all privileges on table public.accounts to service_role;
