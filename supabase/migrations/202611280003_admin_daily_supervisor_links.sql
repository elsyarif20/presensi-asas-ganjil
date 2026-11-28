-- Daily supervisor links: admin-only creation, bearer-token access for supervisors.
create extension if not exists pgcrypto;

alter table public.attendance alter column supervisor_id drop not null;
create unique index if not exists attendance_daily_link_schedule_unique on public.attendance(schedule_id) where supervisor_id is null;

create table if not exists public.supervisor_access_links (
  id uuid primary key default gen_random_uuid(),
  schedule_id uuid not null references public.exam_schedules(id) on delete cascade,
  token_hash text not null unique,
  created_by uuid not null references auth.users(id),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  revoked_at timestamptz
);

alter table public.supervisor_access_links enable row level security;
drop policy if exists "admin reads supervisor links" on public.supervisor_access_links;
create policy "admin reads supervisor links" on public.supervisor_access_links
for select to authenticated using (
  exists(select 1 from public.profiles p where p.id=auth.uid() and p.role='administrator')
);

create or replace function public.admin_create_supervisor_link(p_schedule_id uuid,p_expires_at timestamptz)
returns text language plpgsql security definer set search_path=public,extensions as $$
declare v_token text; v_role text;
begin
 select role into v_role from public.profiles where id=auth.uid();
 if v_role is distinct from 'administrator' then raise exception 'Administrator access required'; end if;
 if p_expires_at <= now() or p_expires_at > now()+interval '2 days' then raise exception 'Expiry must be within the next 48 hours'; end if;
 if not exists(select 1 from public.exam_schedules where id=p_schedule_id) then raise exception 'Schedule not found'; end if;
 v_token:=encode(gen_random_bytes(32),'hex');
 insert into public.supervisor_access_links(schedule_id,token_hash,created_by,expires_at)
 values(p_schedule_id,encode(digest(v_token,'sha256'),'hex'),auth.uid(),p_expires_at);
 return v_token;
end $$;

create or replace function public.get_supervisor_link(p_token text)
returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare v jsonb;
begin
 if p_token is null or length(p_token)<50 then return null; end if;
 select jsonb_build_object('id',s.id,'exam_date',s.exam_date,'level',s.level,'room',s.room,'session',s.session,'supervisor_name',s.supervisor_name)
 into v
 from public.supervisor_access_links l join public.exam_schedules s on s.id=l.schedule_id
 where l.token_hash=encode(extensions.digest(p_token,'sha256'),'hex') and l.revoked_at is null and l.expires_at>now();
 return v;
end $$;

create or replace function public.submit_supervisor_link_attendance(p_token text,p_status text,p_replacement_name text default null,p_notes text default null)
returns boolean language plpgsql security definer set search_path=public,extensions as $$
declare v_schedule uuid; v_name text; v_session text; v_setting record; v_now time;
begin
 if p_status not in ('hadir','izin','sakit','tidak_hadir') then raise exception 'Invalid attendance status'; end if;
 select s.id,s.supervisor_name,s.session into v_schedule,v_name,v_session
 from public.supervisor_access_links l join public.exam_schedules s on s.id=l.schedule_id
 where l.token_hash=encode(extensions.digest(p_token,'sha256'),'hex') and l.revoked_at is null and l.expires_at>now();
 if v_schedule is null then raise exception 'Link invalid, revoked, or expired'; end if;
 select start_time,end_time into v_setting from public.exam_session_settings where session=v_session;
 if not found then raise exception 'Session time has not been configured'; end if;
 v_now:=(now() at time zone 'Asia/Jakarta')::time;
 if v_now < v_setting.start_time-interval '5 minutes' or v_now > v_setting.end_time+interval '5 minutes' then raise exception 'Attendance window is closed'; end if;
 if p_status='tidak_hadir' and coalesce(trim(p_replacement_name),'')='' then raise exception 'Replacement name is required'; end if;
 insert into public.attendance(schedule_id,supervisor_id,status,check_in_at,notes,replacement_name,replacement_status,replacement_submitted_at)
 values(v_schedule,null,p_status,now(),nullif(p_notes,''),nullif(trim(p_replacement_name),''),case when nullif(trim(p_replacement_name),'') is null then 'none' else 'pending' end,case when nullif(trim(p_replacement_name),'') is null then null else now() end)
 on conflict (schedule_id) where supervisor_id is null do update set status=excluded.status,check_in_at=excluded.check_in_at,notes=excluded.notes,replacement_name=excluded.replacement_name,replacement_status=excluded.replacement_status,replacement_submitted_at=excluded.replacement_submitted_at;
 return true;
end $$;

create or replace function public.admin_revoke_supervisor_link(p_link_id uuid)
returns boolean language plpgsql security definer set search_path=public as $$
begin
 if not exists(select 1 from public.profiles where id=auth.uid() and role='administrator') then raise exception 'Administrator access required'; end if;
 update public.supervisor_access_links set revoked_at=now() where id=p_link_id and revoked_at is null;
 return found;
end $$;

revoke all on function public.admin_create_supervisor_link(uuid,timestamptz) from public,anon;
grant execute on function public.admin_create_supervisor_link(uuid,timestamptz) to authenticated;
grant execute on function public.get_supervisor_link(text) to anon,authenticated;
grant execute on function public.submit_supervisor_link_attendance(text,text,text,text) to anon,authenticated;
revoke all on function public.admin_revoke_supervisor_link(uuid) from public,anon;
grant execute on function public.admin_revoke_supervisor_link(uuid) to authenticated;
