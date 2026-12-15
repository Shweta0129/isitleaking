-- ============================================================================
-- Wanderly demo app: DELIBERATELY INSECURE. For the isitleaking demo only.
-- Run in a NEW, EMPTY Supabase project (SQL Editor). All data below is fake.
-- It reproduces the three mistakes AI app builders make most often:
--   1. profiles: Row Level Security switched OFF            → anyone can read
--   2. messages: RLS on, but policy is "any logged-in user" → every user reads everyone's DMs
--   3. passport-scans bucket: anyone can list the files
-- trips is set up correctly, so you can show the difference on camera.
-- ============================================================================

create extension if not exists pgcrypto;

create table public.profiles (
  id uuid primary key default gen_random_uuid(),
  full_name text, email text, phone text,
  passport_number text, date_of_birth date, home_city text,
  created_at timestamptz default now()
);

create table public.messages (
  id bigint generated always as identity primary key,
  sender_id uuid, receiver_id uuid,
  body text, created_at timestamptz default now()
);

create table public.trips (
  id bigint generated always as identity primary key,
  user_id uuid default auth.uid(),
  destination text, start_date date, end_date date
);

create table public.destinations (
  id bigint generated always as identity primary key,
  name text, country text, blurb text
);

-- Mistake 1: RLS left off on profiles (Supabase warns, the AI builder ignored it).
alter table public.profiles disable row level security;

-- Mistake 2: RLS "on", but the policy trusts every logged-in user.
alter table public.messages enable row level security;
create policy "Authenticated users can read messages" on public.messages for select to authenticated using (true);
create policy "Authenticated users can send messages" on public.messages for insert to authenticated with check (true);

-- Done right: users only see their own trips.
alter table public.trips enable row level security;
create policy "Own trips" on public.trips for all to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);

-- Done right: public, read-only travel content.
alter table public.destinations enable row level security;
create policy "Anyone can read destinations" on public.destinations for select to anon, authenticated using (true);

-- Mistake 3: storage bucket for passport scans that anyone can list.
insert into storage.buckets (id, name, public) values ('passport-scans', 'passport-scans', true) on conflict do nothing;
create policy "Anyone can view passport scans" on storage.objects for select to anon, authenticated using (bucket_id = 'passport-scans');

-- ---------------------------------------------------------------- fake data
insert into public.profiles (id, full_name, email, phone, passport_number, date_of_birth, home_city) values
 ('6f1c2a4e-1111-4c1e-9a11-000000000001','Aarav Mehta','aarav.mehta@example.com','+91 98200 11111','Z1234567','1994-03-12','Mumbai'),
 ('6f1c2a4e-1111-4c1e-9a11-000000000002','Priya Nair','priya.nair@example.com','+91 98450 22222','M7654321','1997-07-23','Kochi'),
 ('6f1c2a4e-1111-4c1e-9a11-000000000003','Lucas Moreau','lucas.moreau@example.com','+33 6 12 34 56 78','19AB12345','1991-11-02','Lyon'),
 ('6f1c2a4e-1111-4c1e-9a11-000000000004','Sofia Rossi','sofia.rossi@example.com','+39 333 444 5555','YA1234567','1999-01-30','Milan'),
 ('6f1c2a4e-1111-4c1e-9a11-000000000005','Daniel Kim','daniel.kim@example.com','+82 10 1234 5678','M12345678','1993-05-17','Seoul');

insert into public.messages (sender_id, receiver_id, body) values
 ('6f1c2a4e-1111-4c1e-9a11-000000000001','6f1c2a4e-1111-4c1e-9a11-000000000002','Landing in Goa at 6, the villa code is 4471'),
 ('6f1c2a4e-1111-4c1e-9a11-000000000002','6f1c2a4e-1111-4c1e-9a11-000000000001','Perfect. I''ll send my passport copy for the booking'),
 ('6f1c2a4e-1111-4c1e-9a11-000000000003','6f1c2a4e-1111-4c1e-9a11-000000000004','My flat in Lyon is empty 12-20 Aug if you need it'),
 ('6f1c2a4e-1111-4c1e-9a11-000000000005','6f1c2a4e-1111-4c1e-9a11-000000000003','Card ending 4242 worked, thanks for splitting');

insert into public.trips (user_id, destination, start_date, end_date) values
 ('6f1c2a4e-1111-4c1e-9a11-000000000001','Goa','2027-01-10','2027-01-17'),
 ('6f1c2a4e-1111-4c1e-9a11-000000000003','Lisbon','2027-02-02','2027-02-09');

insert into public.destinations (name, country, blurb) values
 ('Goa','India','Beaches and old Portuguese towns'),
 ('Lisbon','Portugal','Hills, trams and pastel de nata'),
 ('Kyoto','Japan','Temples and autumn leaves');
