-- Presensi Pengawas Ujian Al-Ghozali
-- Apply in Supabase SQL Editor. This migration intentionally does not create an
-- administrator account or expose service-role credentials.

create extension if not exists pgcrypto;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text not null,
  role text not null default 'pengawas' check (role in ('administrator','pengawas')),
  is_active boolean not null default true,
  created_at timestamptz not null default now()
);

create table if not exists public.exam_schedules (
  id uuid primary key default gen_random_uuid(),
  level text not null check (level in ('SMA','SMP','Full Day')),
  exam_date date not null,
  day_name text not null,
  room text not null,
  session text not null,
  subject text,
  supervisor_name text not null,
  source_type text not null default 'TMMIA' check (source_type in ('TMMIA','Mapel Unggulan')),
  created_at timestamptz not null default now()
);

create index if not exists exam_schedules_date_idx on public.exam_schedules(exam_date);
create index if not exists exam_schedules_supervisor_idx on public.exam_schedules(supervisor_name);

create table if not exists public.supervisor_invitations (
  id uuid primary key default gen_random_uuid(),
  supervisor_name text not null,
  email text,
  token_hash text not null unique,
  expires_at timestamptz not null,
  used_at timestamptz,
  created_by uuid not null references public.profiles(id),
  created_at timestamptz not null default now()
);

create table if not exists public.attendance (
  id uuid primary key default gen_random_uuid(),
  schedule_id uuid not null references public.exam_schedules(id) on delete cascade,
  supervisor_id uuid not null references public.profiles(id),
  status text not null check (status in ('hadir','izin','sakit','tidak_hadir')),
  check_in_at timestamptz,
  notes text,
  created_at timestamptz not null default now(),
  unique(schedule_id, supervisor_id)
);

create table if not exists public.exam_minutes (
  id uuid primary key default gen_random_uuid(),
  schedule_id uuid not null references public.exam_schedules(id) on delete cascade,
  supervisor_id uuid not null references public.profiles(id),
  participant_count integer check (participant_count >= 0),
  present_count integer check (present_count >= 0),
  absent_count integer check (absent_count >= 0),
  incidents text,
  notes text,
  submitted_at timestamptz not null default now(),
  unique(schedule_id, supervisor_id)
);

create table if not exists public.supervisor_checklists (
  id uuid primary key default gen_random_uuid(),
  schedule_id uuid not null references public.exam_schedules(id) on delete cascade,
  supervisor_id uuid not null references public.profiles(id),
  rule_number integer not null check (rule_number between 1 and 20),
  completed boolean not null default false,
  notes text,
  updated_at timestamptz not null default now(),
  unique(schedule_id, supervisor_id, rule_number)
);

create or replace function public.current_user_is_admin()
returns boolean language sql stable security definer
set search_path = public
as $$
  select exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.role = 'administrator' and p.is_active = true
  );
$$;

alter table public.profiles enable row level security;
alter table public.exam_schedules enable row level security;
alter table public.supervisor_invitations enable row level security;
alter table public.attendance enable row level security;
alter table public.exam_minutes enable row level security;
alter table public.supervisor_checklists enable row level security;

drop policy if exists "profile self or admin read" on public.profiles;
create policy "profile self or admin read" on public.profiles
for select to authenticated
using (id = auth.uid() or public.current_user_is_admin());

drop policy if exists "admin manages profiles" on public.profiles;
create policy "admin manages profiles" on public.profiles
for all to authenticated
using (public.current_user_is_admin())
with check (public.current_user_is_admin());

drop policy if exists "signed in users read schedules" on public.exam_schedules;
create policy "signed in users read schedules" on public.exam_schedules
for select to authenticated using (true);

drop policy if exists "admin manages schedules" on public.exam_schedules;
create policy "admin manages schedules" on public.exam_schedules
for all to authenticated
using (public.current_user_is_admin())
with check (public.current_user_is_admin());

drop policy if exists "admin manages invitations" on public.supervisor_invitations;
create policy "admin manages invitations" on public.supervisor_invitations
for all to authenticated
using (public.current_user_is_admin())
with check (public.current_user_is_admin());

drop policy if exists "supervisor reads own attendance or admin" on public.attendance;
create policy "supervisor reads own attendance or admin" on public.attendance
for select to authenticated
using (supervisor_id = auth.uid() or public.current_user_is_admin());

drop policy if exists "supervisor writes own attendance or admin" on public.attendance;
create policy "supervisor writes own attendance or admin" on public.attendance
for all to authenticated
using (supervisor_id = auth.uid() or public.current_user_is_admin())
with check (supervisor_id = auth.uid() or public.current_user_is_admin());

drop policy if exists "supervisor reads own minutes or admin" on public.exam_minutes;
create policy "supervisor reads own minutes or admin" on public.exam_minutes
for select to authenticated
using (supervisor_id = auth.uid() or public.current_user_is_admin());

drop policy if exists "supervisor writes own minutes or admin" on public.exam_minutes;
create policy "supervisor writes own minutes or admin" on public.exam_minutes
for all to authenticated
using (supervisor_id = auth.uid() or public.current_user_is_admin())
with check (supervisor_id = auth.uid() or public.current_user_is_admin());

drop policy if exists "supervisor reads own checklist or admin" on public.supervisor_checklists;
create policy "supervisor reads own checklist or admin" on public.supervisor_checklists
for select to authenticated
using (supervisor_id = auth.uid() or public.current_user_is_admin());

drop policy if exists "supervisor writes own checklist or admin" on public.supervisor_checklists;
create policy "supervisor writes own checklist or admin" on public.supervisor_checklists
for all to authenticated
using (supervisor_id = auth.uid() or public.current_user_is_admin())
with check (supervisor_id = auth.uid() or public.current_user_is_admin());

-- Create the first administrator securely:
-- 1) Create the administrator user in Supabase Authentication > Users.
-- 2) Copy that user's UUID.
-- 3) Run this separately, replacing UUID and name:
-- insert into public.profiles (id, full_name, role)
-- values ('00000000-0000-0000-0000-000000000000', 'Administrator', 'administrator');

-- Invite redemption should be implemented through a server-side Edge Function.
-- Never expose service_role/secret keys in browser code. Store only a SHA-256
-- hash of each one-time random invite token in supervisor_invitations.token_hash.
