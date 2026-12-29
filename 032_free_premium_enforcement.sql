-- 032: backend free/Premium enforcement.
-- Run in Supabase project owzgoqtufacvtsofswdu (edubridge) SQL Editor.
-- Before this, free_full_counts was client-writable (a signed-in user could
-- reset their own counts to 0 via a direct profiles update) and the daily
-- 20 study limit lived only in localStorage. Now:
--   * public.free_usage is the authoritative counter (RLS, no client policies)
--   * counts only move through atomic security-definer RPCs, never down
--   * profiles.free_full_counts is frozen for direct client writes and only
--     mirrored by the RPCs (owner analytics keep reading it)
--   * premium_until stays protected by the 011 trigger (unchanged)
-- Free rule unchanged: 2 full practices per exam type + 20 study/drill
-- questions per Africa/Lagos day. Premium/org/owner/admin bypass.
create table if not exists public.free_usage (
  user_id uuid primary key references public.profiles(id) on delete cascade,
  full_counts jsonb not null default '{}'::jsonb,
  tt_counted jsonb not null default '[]'::jsonb,
  daily_date date,
  daily_count int not null default 0 check (daily_count >= 0),
  updated_at timestamptz not null default now()
);
alter table public.free_usage enable row level security;
revoke all on public.free_usage from public, anon, authenticated;

-- Freeze free_full_counts against direct client writes. RPCs below set the
-- transaction-local flag eb.internal=1 (PostgREST clients cannot set GUCs).
create or replace function public.protect_profile_privileges()
returns trigger language plpgsql security definer set search_path=public as $$
begin
  if auth.uid() is not null
     and coalesce(current_setting('eb.internal', true),'') <> '1' then
    if tg_op='INSERT' then
      new.is_admin := false; new.is_owner := false; new.premium_until := null;
      new.free_full_counts := '{}'::jsonb;
      if new.account_type='owner' then new.account_type := 'student'; end if;
    else
      new.is_admin := old.is_admin; new.is_owner := old.is_owner;
      new.premium_until := old.premium_until;
      new.free_full_counts := old.free_full_counts;
      if old.account_type='owner' then new.account_type := 'owner';
      elsif new.account_type='owner' then new.account_type := old.account_type; end if;
    end if;
  end if;
  if new.is_owner then new.is_admin := true; new.account_type := 'owner'; end if;
  return new;
end $$;

-- Entitled = Premium active, organisation account, owner or admin.
create or replace function public.eb_entitled(p_uid uuid)
returns boolean language sql stable security definer set search_path=public as $$
  select exists(select 1 from public.profiles p where p.id=p_uid and (
    p.is_owner or p.is_admin or p.account_type='owner'
    or (p.account_type is not null and p.account_type <> 'student')
    or (p.premium_until is not null and p.premium_until > now())))
$$;
revoke all on function public.eb_entitled(uuid) from public, anon, authenticated;

-- Get-or-create the caller's usage row, seeded from the legacy profile
-- counts (per-exam maximum, so seeding can never lower a count).
create or replace function public.eb_usage_row(p_uid uuid)
returns public.free_usage language plpgsql security definer set search_path=public as $$
declare r public.free_usage; prof jsonb; merged jsonb := '{}'::jsonb; k text;
begin
  insert into public.free_usage(user_id) values(p_uid)
    on conflict(user_id) do nothing;
  select * into r from public.free_usage where user_id=p_uid for update;
  select coalesce(free_full_counts,'{}'::jsonb) into prof
    from public.profiles where id=p_uid;
  for k in select jsonb_object_keys(coalesce(prof,'{}'::jsonb))
           union select jsonb_object_keys(r.full_counts) loop
    merged := merged || jsonb_build_object(k, greatest(
      coalesce((prof->>k)::int,0), coalesce((r.full_counts->>k)::int,0)));
  end loop;
  if merged <> r.full_counts then
    update public.free_usage set full_counts=merged, updated_at=now()
      where user_id=p_uid returning * into r;
  end if;
  return r;
end $$;
revoke all on function public.eb_usage_row(uuid) from public, anon, authenticated;

create or replace function public.eb_status_json(p_uid uuid, r public.free_usage)
returns jsonb language plpgsql stable security definer set search_path=public as $$
declare today date := (now() at time zone 'Africa/Lagos')::date; pu timestamptz;
begin
  select premium_until into pu from public.profiles where id=p_uid;
  return jsonb_build_object(
    'ok', true,
    'entitled', public.eb_entitled(p_uid),
    'premium_until', pu,
    'full_counts', r.full_counts,
    'tt_counted', r.tt_counted,
    'daily_date', today,
    'daily_count', case when r.daily_date=today then r.daily_count else 0 end,
    'daily_limit', 20, 'free_limit', 2);
end $$;
revoke all on function public.eb_status_json(uuid, public.free_usage)
  from public, anon, authenticated;

-- Read my authoritative free/Premium status.
create or replace function public.eb_free_status()
returns jsonb language plpgsql security definer set search_path=public as $$
declare uid uuid := auth.uid(); r public.free_usage;
begin
  if uid is null then return jsonb_build_object('ok',false,'error','sign_in_required'); end if;
  r := public.eb_usage_row(uid);
  return public.eb_status_json(uid, r);
end $$;

-- Commit one full practice (client calls this once the existing
-- answered-anything / 60-second rule is met). Atomic: entitled users are
-- never counted; a timetable slot already counted is free again; beyond
-- 2 per exam type the commit is refused and the count does not move.
create or replace function public.eb_commit_full(p_exam text, p_tt_key text default null)
returns jsonb language plpgsql security definer set search_path=public as $$
declare uid uuid := auth.uid(); r public.free_usage; exam text; used int; tt text;
begin
  if uid is null then return jsonb_build_object('ok',false,'error','sign_in_required'); end if;
  -- canonical casing matches the client EXAMS list / legacy count keys
  exam := case upper(trim(coalesce(p_exam,'')))
            when 'POST-UTME' then 'Post-UTME'
            else upper(trim(coalesce(p_exam,''))) end;
  if exam not in ('JAMB','WAEC','NECO','NABTEB','Post-UTME','BECE','NCEE','IJMB') then
    return jsonb_build_object('ok',false,'error','unknown_exam');
  end if;
  r := public.eb_usage_row(uid);
  if public.eb_entitled(uid) then
    return public.eb_status_json(uid,r) || jsonb_build_object('allowed',true,'counted',false);
  end if;
  tt := case when nullif(trim(coalesce(p_tt_key,'')),'') is null then null
             else exam||'|'||trim(p_tt_key) end;
  if tt is not null and r.tt_counted @> to_jsonb(tt) then
    return public.eb_status_json(uid,r) || jsonb_build_object('allowed',true,'counted',false);
  end if;
  used := coalesce((r.full_counts->>exam)::int,0);
  if used >= 2 then
    return public.eb_status_json(uid,r)
      || jsonb_build_object('allowed',false,'counted',false,'error','free_limit_reached');
  end if;
  update public.free_usage set
    full_counts = r.full_counts || jsonb_build_object(exam, used+1),
    tt_counted = case when tt is null then r.tt_counted
      else (select coalesce(jsonb_agg(x),'[]'::jsonb) from (
              select jsonb_array_elements_text(r.tt_counted) as x
              union select tt) s) end,
    updated_at = now()
    where user_id=uid returning * into r;
  perform set_config('eb.internal','1',true);
  update public.profiles set free_full_counts=r.full_counts where id=uid;
  return public.eb_status_json(uid,r) || jsonb_build_object('allowed',true,'counted',true);
end $$;

-- Consume study/drill questions against today's Lagos allowance (20/day).
-- Partial consumption: grants min(requested, remaining); allowed=false
-- only when nothing remains. Entitled users are never counted.
create or replace function public.eb_consume_study(p_n int default 1)
returns jsonb language plpgsql security definer set search_path=public as $$
declare uid uuid := auth.uid(); r public.free_usage;
        today date := (now() at time zone 'Africa/Lagos')::date;
        n int := least(greatest(coalesce(p_n,1),1),20); cur int; grant_n int;
begin
  if uid is null then return jsonb_build_object('ok',false,'error','sign_in_required'); end if;
  r := public.eb_usage_row(uid);
  if public.eb_entitled(uid) then
    return public.eb_status_json(uid,r)
      || jsonb_build_object('allowed',true,'granted',n);
  end if;
  cur := case when r.daily_date=today then r.daily_count else 0 end;
  grant_n := least(n, greatest(0, 20-cur));
  if grant_n > 0 then
    update public.free_usage set daily_date=today, daily_count=cur+grant_n,
      updated_at=now() where user_id=uid returning * into r;
  end if;
  return public.eb_status_json(uid,r) || jsonb_build_object(
    'allowed', grant_n>0, 'granted', grant_n,
    'error', case when grant_n=0 then 'daily_limit_reached' end);
end $$;

revoke all on function public.eb_free_status() from public, anon;
revoke all on function public.eb_commit_full(text,text) from public, anon;
revoke all on function public.eb_consume_study(int) from public, anon;
grant execute on function public.eb_free_status() to authenticated;
grant execute on function public.eb_commit_full(text,text) to authenticated;
grant execute on function public.eb_consume_study(int) to authenticated;
-- verify:
-- select count(*) from public.free_usage;
-- select proname from pg_proc where proname like 'eb_%';
