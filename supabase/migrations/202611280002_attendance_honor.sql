-- Presensi Pengawas Al-Ghozali: pengaturan waktu, honor, dan pengawas pengganti
create table if not exists public.exam_session_settings (
  session text primary key check (session in ('I','II','III')),
  start_time time not null,
  end_time time not null,
  fee_per_hour numeric(12,2) not null default 0 check (fee_per_hour >= 0),
  updated_by uuid references public.profiles(id),
  updated_at timestamptz not null default now(),
  check (end_time > start_time)
);
alter table public.exam_session_settings enable row level security;
drop policy if exists "authenticated read session settings" on public.exam_session_settings;
create policy "authenticated read session settings" on public.exam_session_settings
for select to authenticated using (true);
drop policy if exists "admin manages session settings" on public.exam_session_settings;
create policy "admin manages session settings" on public.exam_session_settings
for all to authenticated using (public.current_user_is_admin())
with check (public.current_user_is_admin());

alter table public.attendance
  add column if not exists replacement_name text,
  add column if not exists replacement_status text not null default 'none'
    check (replacement_status in ('none','pending','approved','rejected')),
  add column if not exists replacement_submitted_by uuid references public.profiles(id),
  add column if not exists replacement_approved_by uuid references public.profiles(id),
  add column if not exists replacement_submitted_at timestamptz,
  add column if not exists replacement_approved_at timestamptz;

create index if not exists attendance_schedule_idx on public.attendance(schedule_id);
