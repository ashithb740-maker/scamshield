-- Apply only to a dedicated ScamShield Supabase project after review.
-- Scan content is intentionally not stored; store only metadata/evidence.
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  display_name text,
  created_at timestamptz not null default now()
);
create table if not exists public.scans (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  kind text not null check (kind in ('url','email','message','image','qr','document')),
  score smallint not null check(score between 0 and 100),
  category text not null check(category in ('Low','Moderate','High','Critical')),
  confidence smallint not null check(confidence between 0 and 100),
  indicators jsonb not null default '[]'::jsonb,
  extracted_urls jsonb not null default '[]'::jsonb,
  report_reference text,
  created_at timestamptz not null default now()
);
create index if not exists scans_owner_created on public.scans(user_id, created_at desc);
alter table public.profiles enable row level security;
alter table public.scans enable row level security;
create policy "profiles owner reads own" on public.profiles for select to authenticated using (auth.uid() = id);
create policy "profiles owner updates own" on public.profiles for update to authenticated using (auth.uid() = id) with check (auth.uid() = id);
create policy "profiles owner inserts own" on public.profiles for insert to authenticated with check (auth.uid() = id);
create policy "scans owner reads own" on public.scans for select to authenticated using (auth.uid() = user_id);
create policy "scans owner inserts own" on public.scans for insert to authenticated with check (auth.uid() = user_id);
create policy "scans owner deletes own" on public.scans for delete to authenticated using (auth.uid() = user_id);
