-- Role hierarchy and PIN-protected administrator access links
create extension if not exists pgcrypto;

alter table public.profiles drop constraint if exists profiles_role_check;
alter table public.profiles add constraint profiles_role_check
  check (role in ('super_admin','administrator','pengawas'));

create table if not exists public.admin_access_links (
  id uuid primary key default gen_random_uuid(),
  admin_email text not null,
  token_hash text not null unique,
  pin_hash text not null,
  created_by uuid not null references auth.users(id),
  expires_at timestamptz not null,
  revoked_at timestamptz,
  created_at timestamptz not null default now()
);
alter table public.admin_access_links enable row level security;

create or replace function public.current_user_is_super_admin()
returns boolean language sql stable security definer set search_path=public as $$
 select exists(select 1 from public.profiles p
   where p.id=auth.uid() and p.role='super_admin' and p.is_active=true
     and lower(coalesce(auth.jwt()->>'email',''))='liyazsyarifuddin@gmail.com');
$$;

create or replace function public.current_user_is_admin()
returns boolean language sql stable security definer set search_path=public as $$
 select exists(select 1 from public.profiles p
   where p.id=auth.uid() and p.role in ('administrator','super_admin') and p.is_active=true);
$$;

-- Promote only the verified, exact Google identity to super_admin.
create or replace function public.ensure_super_admin_profile()
returns trigger language plpgsql security definer set search_path=public as $$
begin
 if lower(coalesce(new.email,''))='liyazsyarifuddin@gmail.com'
    and coalesce(new.raw_app_meta_data->>'provider','')='google' then
   insert into public.profiles(id,full_name,role,is_active)
   values(new.id,coalesce(new.raw_user_meta_data->>'full_name',new.email),'super_admin',true)
   on conflict(id) do update set role='super_admin',is_active=true;
 end if;
 return new;
end $$;

drop trigger if exists on_auth_user_super_admin on auth.users;
create trigger on_auth_user_super_admin
 after insert or update on auth.users
 for each row execute function public.ensure_super_admin_profile();

drop policy if exists "superadmin manages admin links" on public.admin_access_links;
create policy "superadmin manages admin links" on public.admin_access_links
 for all to authenticated using(public.current_user_is_super_admin())
 with check(public.current_user_is_super_admin());

create or replace function public.superadmin_create_admin_link(
 p_admin_email text,p_pin text,p_expires_at timestamptz
) returns text language plpgsql security definer set search_path=public,extensions as $$
declare v_token text;
begin
 if not public.current_user_is_super_admin() then raise exception 'Super Admin access required'; end if;
 if p_admin_email !~* '^[A-Z0-9._%+-]+@[A-Z0-9.-]+\\.[A-Z]{2,}$' then raise exception 'Email admin tidak valid'; end if;
 if p_pin !~ '^[0-9]{6}$' then raise exception 'PIN harus 6 digit'; end if;
 if p_expires_at<=now() or p_expires_at>now()+interval '30 days' then raise exception 'Masa berlaku maksimal 30 hari'; end if;
 v_token:=encode(gen_random_bytes(32),'hex');
 insert into public.admin_access_links(admin_email,token_hash,pin_hash,created_by,expires_at)
 values(lower(p_admin_email),encode(extensions.digest(v_token,'sha256'),'hex'),
        extensions.crypt(p_pin,extensions.gen_salt('bf')),auth.uid(),p_expires_at);
 return v_token;
end $$;

create or replace function public.superadmin_verify_admin_link(p_token text,p_pin text)
returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare v public.admin_access_links%rowtype;
begin
 if auth.uid() is null then raise exception 'Admin harus login terlebih dahulu'; end if;
 select * into v from public.admin_access_links
 where token_hash=encode(extensions.digest(p_token,'sha256'),'hex')
   and revoked_at is null and expires_at>now();
 if not found or extensions.crypt(p_pin,v.pin_hash)<>v.pin_hash then
   raise exception 'Link atau PIN salah/kedaluwarsa';
 end if;
 if lower(coalesce(auth.jwt()->>'email',''))<>v.admin_email then
   raise exception 'Email akun tidak sesuai dengan admin yang dituju';
 end if;
 if not exists(select 1 from public.profiles where id=auth.uid() and role='administrator' and is_active) then
   raise exception 'Akun belum ditetapkan sebagai Admin oleh Super Admin';
 end if;
 return jsonb_build_object('valid',true,'email',v.admin_email);
end $$;

create or replace function public.superadmin_revoke_admin_link(p_id uuid)
returns boolean language plpgsql security definer set search_path=public as $$
begin
 if not public.current_user_is_super_admin() then raise exception 'Super Admin access required'; end if;
 update public.admin_access_links set revoked_at=now() where id=p_id and revoked_at is null;
 return found;
end $$;

revoke all on function public.superadmin_create_admin_link(text,text,timestamptz) from public,anon;
grant execute on function public.superadmin_create_admin_link(text,text,timestamptz) to authenticated;
revoke all on function public.superadmin_verify_admin_link(text,text) from public,anon;
grant execute on function public.superadmin_verify_admin_link(text,text) to authenticated;
revoke all on function public.superadmin_revoke_admin_link(uuid) from public,anon;
grant execute on function public.superadmin_revoke_admin_link(uuid) to authenticated;


create or replace function public.superadmin_list_admin_emails()
returns table(id uuid,email text)
language plpgsql security definer set search_path=public,auth as $$
begin
 if not public.current_user_is_super_admin() then raise exception 'Super Admin access required'; end if;
 return query
 select p.id,u.email::text from public.profiles p
 join auth.users u on u.id=p.id where p.role='administrator';
end $$;
revoke all on function public.superadmin_list_admin_emails() from public,anon;
grant execute on function public.superadmin_list_admin_emails() to authenticated;

-- Allow Super Admin to use existing administrator-only schedule-link operations.
create or replace function public.admin_create_supervisor_link(p_schedule_id uuid,p_expires_at timestamptz)
returns text language plpgsql security definer set search_path=public,extensions as $$
declare v_token text;
begin
 if not public.current_user_is_admin() then raise exception 'Administrator access required'; end if;
 if p_expires_at <= now() or p_expires_at > now()+interval '2 days' then raise exception 'Expiry must be within the next 48 hours'; end if;
 if not exists(select 1 from public.exam_schedules where id=p_schedule_id) then raise exception 'Schedule not found'; end if;
 v_token:=encode(gen_random_bytes(32),'hex');
 insert into public.supervisor_access_links(schedule_id,token_hash,created_by,expires_at)
 values(p_schedule_id,encode(digest(v_token,'sha256'),'hex'),auth.uid(),p_expires_at);
 return v_token;
end $$;

create or replace function public.admin_revoke_supervisor_link(p_link_id uuid)
returns boolean language plpgsql security definer set search_path=public as $$
begin
 if not public.current_user_is_admin() then raise exception 'Administrator access required'; end if;
 update public.supervisor_access_links set revoked_at=now() where id=p_link_id and revoked_at is null;
 return found;
end $$;

drop policy if exists "admin reads supervisor links" on public.supervisor_access_links;
create policy "admin reads supervisor links" on public.supervisor_access_links
 for select to authenticated using (public.current_user_is_admin());

create or replace function public.ensure_current_super_admin_profile()
returns boolean language plpgsql security definer set search_path=public as $$
declare v_id uuid; v_email text; v_provider text; v_name text;
begin
 v_id:=auth.uid();
 v_email:=lower(coalesce(auth.jwt()->>'email',''));
 v_provider:=coalesce(auth.jwt()->'app_metadata'->>'provider','');
 v_name:=coalesce(auth.jwt()->'user_metadata'->>'full_name',v_email);
 if v_id is null or v_email<>'liyazsyarifuddin@gmail.com' or v_provider<>'google' then
   raise exception 'Verified Google Super Admin identity required';
 end if;
 insert into public.profiles(id,full_name,role,is_active)
 values(v_id,v_name,'super_admin',true)
 on conflict(id) do update set full_name=excluded.full_name,role='super_admin',is_active=true;
 return true;
end $$;
revoke all on function public.ensure_current_super_admin_profile() from public,anon;
grant execute on function public.ensure_current_super_admin_profile() to authenticated;
