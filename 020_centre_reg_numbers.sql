-- EduBridge centre Registration Numbers (020) — JAMB-style candidate identity.
-- Run AFTER 004_cbt_centre.sql in the edubridge Supabase project
-- (owzgoqtufacvtsofswdu): Supabase dashboard -> SQL Editor -> paste ALL of
-- this file -> Run. Safe to re-run. DO NOT auto-apply from the website;
-- David/admin runs it in the SQL editor (same as 014/019).
--
-- This file FOLDS IN migration 019 (per-session Join Code +
-- centre_join_code_login) because 019 was prepared but not yet applied, so
-- running 020 alone switches on both. If 019 is run later it is a no-op
-- re-run of section A. Until 020 is applied the website degrades gracefully:
-- Registration Number tab shows a "being switched on" notice, candidate
-- join falls back to Join Code + seat + PIN, and nothing else breaks.
--
-- Model (David's spec): a centre admin buys e.g. 50 seats for 1 year, then
-- generates Registration Numbers for all seats: EB + year + 7-digit serial,
-- e.g. EB2027000001. The candidate joins with the Registration Number ONLY
-- (no PIN, no account), reuses the same number across every exam session in
-- the licence year, and the admin may optionally assign a candidate name,
-- deactivate/reactivate, or reissue (old number dies, new number carries the
-- name). Print slips / CSV from the admin "Reg Numbers" tab.
--
-- Enforcement in centre_reg_login (security definer, anon-callable):
--   * number must exist, be active, and be inside its licence year
--     (snapshot expiry at generation; a renewed centre licence extends it);
--   * it only joins an OPEN session (ready/live/paused) of its own centre —
--     if several are open the candidate picks one (session_choice reply);
--   * concurrent cap = licensed seats (centre_effective_capacity, trial 10):
--     distinct Registration Numbers active in the last 120s across the
--     centre's open sessions must stay below the cap;
--   * duplicate login: if the same number is already writing with a
--     heartbeat <45s old the new login is BLOCKED (protects a candidate
--     mid-exam); otherwise the old token is kicked/replaced (resume after a
--     disconnect). One seat row per number per session is reused, so answers
--     and submission state survive re-login; a submitted seat stays submitted;
--   * rate limit: failed attempts are logged (number + IP from PostgREST
--     headers); >20 failures/10min from one IP or >30/10min for one number
--     locks further tries for 10 minutes.
-- SECURITY NOTE: Registration Numbers are sequential, so a number alone is a
-- bearer credential that can be guessed by enumeration while a session is
-- open (same trade-off as JAMB-style numbers; mitigations above + admin can
-- deactivate/reissue instantly). If stronger secrecy is ever wanted, switch
-- generation to random serials — format stays EB<year><7 digits>.
--
-- Admin RPCs are centre-owner-or-EduBridge-admin only (can_admin_centre).
-- Tables: RLS on, owner/admin policy, all direct grants revoked — every
-- read/write goes through the security-definer RPCs below (014 pattern).
create extension if not exists pgcrypto;

-- =====================================================================
-- SECTION A — folded-in 019: per-session Join Code + join-code login
-- =====================================================================
alter table public.centre_sessions add column if not exists join_code text;

create or replace function public.centre_new_join_code() returns text
language plpgsql volatile security definer set search_path=public,extensions as $$
declare alphabet text := 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'; -- no 0/O/1/I/L
        code text; i int;
begin
  loop
    code := '';
    for i in 1..6 loop
      code := code || substr(alphabet, 1 + floor(random()*length(alphabet))::int, 1);
    end loop;
    exit when not exists (select 1 from public.centre_sessions s where s.join_code = code)
          and not exists (select 1 from public.centres c where c.centre_code = code);
  end loop;
  return code;
end $$;
revoke all on function public.centre_new_join_code() from public, anon, authenticated;

update public.centre_sessions set join_code = public.centre_new_join_code()
 where join_code is null;
create unique index if not exists idx_centre_sessions_join_code
  on public.centre_sessions(join_code) where join_code is not null;

create or replace function public.trg_centre_session_join_code() returns trigger
language plpgsql security definer set search_path=public,extensions as $$
begin
  if new.join_code is null or trim(new.join_code) = '' then
    new.join_code := public.centre_new_join_code();
  else
    new.join_code := upper(trim(new.join_code));
  end if;
  return new;
end $$;
drop trigger if exists centre_session_join_code on public.centre_sessions;
create trigger centre_session_join_code before insert on public.centre_sessions
  for each row execute function public.trg_centre_session_join_code();

create or replace function public.centre_join_code_login(
  p_join_code text, p_seat_no text default null, p_pin text default null)
returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare code text := upper(regexp_replace(coalesce(p_join_code,''),'[^A-Za-z0-9]','','g'));
        seatq text := nullif(upper(trim(coalesce(p_seat_no,''))),'');
        sess record; st record; tok text; matches int;
begin
  if code = '' or coalesce(p_pin,'') = '' then
    return jsonb_build_object('ok',false,'error','Enter your Join Code and PIN from your slip.'); end if;
  select s.*, c.name as centre_name, c.centre_code into sess
    from public.centre_sessions s join public.centres c on c.id = s.centre_id
   where s.join_code = code;
  if not found then
    select s.*, c.name as centre_name, c.centre_code into sess
      from public.centre_sessions s join public.centres c on c.id = s.centre_id
     where c.centre_code = code and s.status in ('ready','live','paused')
     order by s.created_at desc limit 1;
  end if;
  if not found then
    return jsonb_build_object('ok',false,'error','Join Code not found. Check your slip and try again.'); end if;
  if sess.status not in ('ready','live','paused') then
    return jsonb_build_object('ok',false,'error','This exam is not open yet. Check with your invigilator.'); end if;
  if seatq is not null then
    select * into st from public.centre_seats
     where session_id = sess.id and upper(seat_no) = seatq;
    if not found then
      return jsonb_build_object('ok',false,'error','Seat not found for this Join Code. Check your slip.'); end if;
    if st.pin_hash <> encode(digest(p_pin || ':' || st.id::text,'sha256'),'hex') then
      return jsonb_build_object('ok',false,'error','Wrong PIN for this seat.'); end if;
  else
    select count(*) into matches from public.centre_seats x
     where x.session_id = sess.id and x.status <> 'submitted'
       and x.pin_hash = encode(digest(p_pin || ':' || x.id::text,'sha256'),'hex');
    if matches = 0 then
      return jsonb_build_object('ok',false,'error','Wrong PIN for this Join Code. Check your slip, or enter your seat number too.'); end if;
    if matches > 1 then
      return jsonb_build_object('ok',false,'code','seat_needed',
        'error','Please also enter your seat number from your slip.'); end if;
    select * into st from public.centre_seats x
     where x.session_id = sess.id and x.status <> 'submitted'
       and x.pin_hash = encode(digest(p_pin || ':' || x.id::text,'sha256'),'hex');
  end if;
  if st.status = 'submitted' then
    return jsonb_build_object('ok',false,'error','This seat has already submitted. See your invigilator.'); end if;
  tok := encode(gen_random_bytes(24),'hex');
  update public.centre_seats set token_hash = encode(digest(tok,'sha256'),'hex'),
    token_expires_at = now() + interval '12 hours', last_seen_at = now(),
    started_at = coalesce(started_at, now())
  where id = st.id;
  return jsonb_build_object('ok',true,'token',tok,'seat_id',st.id,'seat_no',st.seat_no,
    'candidate_name',st.candidate_name,'centre_name',sess.centre_name,
    'centre_code',sess.centre_code,'join_code',sess.join_code,
    'session_title',sess.title,'exam',sess.exam,'session_status',sess.status,
    'duration_min',sess.duration_min,'session_started_at',sess.started_at,
    'paused_total_sec',sess.paused_total_sec,'paused_at',sess.paused_at,'server_now',now());
end $$;
grant execute on function public.centre_join_code_login(text,text,text) to anon, authenticated;

-- =====================================================================
-- SECTION B — Registration Numbers
-- =====================================================================

-- Centre owner or EduBridge owner/admin (same as 014; redefined so 020 does
-- not depend on 014 having been applied).
create or replace function public.can_admin_centre(cid uuid) returns boolean
language sql stable security definer set search_path=public,extensions as
$$ select public.owns_centre(cid) or public.is_eb_admin() $$;
revoke all on function public.can_admin_centre(uuid) from public, anon;
grant execute on function public.can_admin_centre(uuid) to authenticated;

create sequence if not exists public.centre_reg_serial_seq;

create table if not exists public.centre_reg_numbers (
  id uuid primary key default gen_random_uuid(),
  centre_id uuid not null references public.centres(id) on delete cascade,
  reg_number text not null unique check (reg_number ~ '^EB[0-9]{11}$'),
  candidate_name text check (char_length(coalesce(candidate_name,'')) <= 120),
  status text not null default 'active' check (status in ('active','deactivated')),
  licence_seats int,                 -- licensed seats snapshot at generation
  licence_expires_at timestamptz,    -- licence expiry snapshot (null = trial/owner)
  created_by uuid,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  last_login_at timestamptz,
  login_count int not null default 0,
  deactivated_at timestamptz,
  deactivated_reason text,           -- 'admin' | 'reissued'
  replaced_by_id uuid references public.centre_reg_numbers(id) on delete set null,
  reissued_from_id uuid references public.centre_reg_numbers(id) on delete set null
);
create index if not exists idx_centre_reg_numbers_centre
  on public.centre_reg_numbers(centre_id, status, reg_number);

create table if not exists public.centre_reg_login_attempts (
  id bigint generated always as identity primary key,
  reg_number text,
  ip text,
  ok boolean not null default false,
  reason text,
  created_at timestamptz not null default now()
);
create index if not exists idx_centre_reg_attempts_ip
  on public.centre_reg_login_attempts(ip, created_at desc) where not ok;
create index if not exists idx_centre_reg_attempts_reg
  on public.centre_reg_login_attempts(reg_number, created_at desc) where not ok;

-- Link candidate seats back to the Registration Number that created them.
alter table public.centre_seats
  add column if not exists reg_number_id uuid
    references public.centre_reg_numbers(id) on delete set null;
alter table public.centre_seats add column if not exists reg_number text;
create index if not exists idx_centre_seats_reg
  on public.centre_seats(reg_number_id) where reg_number_id is not null;

alter table public.centre_reg_numbers enable row level security;
alter table public.centre_reg_login_attempts enable row level security;
-- Owner/admin-only policy (defence in depth); direct grants stay revoked so
-- in practice only the security-definer RPCs below touch these tables.
drop policy if exists "reg numbers owner admin" on public.centre_reg_numbers;
create policy "reg numbers owner admin" on public.centre_reg_numbers
  for all to authenticated
  using (public.can_admin_centre(centre_id))
  with check (public.can_admin_centre(centre_id));
revoke all on public.centre_reg_numbers from anon, authenticated;
revoke all on public.centre_reg_login_attempts from anon, authenticated;

-- Licensed seats + expiry for a centre. Cap mirrors
-- centre_effective_capacity (trial 10, plans 50/100/250/500); expiry is the
-- latest expiry among active licences at that cap. An EduBridge admin
-- generating numbers gets the website's owner allowance (500, no expiry) —
-- note candidate concurrent/seat gates still use the centre licence itself.
create or replace function public.centre_reg_licence(cid uuid)
returns table(cap int, expires_at timestamptz)
language plpgsql stable security definer set search_path=public,extensions as $$
begin
  cap := public.centre_effective_capacity(cid);
  select max(l.expires_at) into expires_at from public.centre_licences l
   where l.centre_id = cid and l.expires_at > now() and l.seat_capacity = cap;
  if public.is_eb_admin() then cap := greatest(cap, 500); expires_at := null; end if;
  return next;
end $$;
revoke all on function public.centre_reg_licence(uuid) from public, anon, authenticated;

-- Next Registration Number: EB + licence year + zero-padded global serial.
-- Year = expiry year when licensed (buy Dec 2026 for 1 year -> EB2027...),
-- else current year (Africa/Lagos).
create or replace function public.centre_reg_next_number(p_expires_at timestamptz)
returns text language sql volatile security definer set search_path=public,extensions as $$
  select 'EB' || extract(year from coalesce(p_expires_at, now())
           at time zone 'Africa/Lagos')::int::text
         || lpad(nextval('public.centre_reg_serial_seq')::text, 7, '0')
$$;
revoke all on function public.centre_reg_next_number(timestamptz)
  from public, anon, authenticated;

create or replace function public.centre_reg_public(r public.centre_reg_numbers)
returns jsonb language sql stable security definer set search_path=public,extensions as $$
  select jsonb_build_object('id',r.id,'centre_id',r.centre_id,
    'reg_number',r.reg_number,'candidate_name',r.candidate_name,
    'status',r.status,'licence_seats',r.licence_seats,
    'licence_expires_at',r.licence_expires_at,'created_at',r.created_at,
    'last_login_at',r.last_login_at,'login_count',r.login_count,
    'deactivated_at',r.deactivated_at,'deactivated_reason',r.deactivated_reason,
    'used', r.candidate_name is not null or r.login_count > 0,
    'online', exists(select 1 from public.centre_seats s
                      join public.centre_sessions ss on ss.id = s.session_id
                     where s.reg_number_id = r.id and s.status <> 'submitted'
                       and ss.status in ('ready','live','paused')
                       and s.last_seen_at > now() - interval '120 seconds'))
$$;
revoke all on function public.centre_reg_public(public.centre_reg_numbers)
  from public, anon, authenticated;

create or replace function public.centre_reg_summary(cid uuid) returns jsonb
language plpgsql stable security definer set search_path=public,extensions as $$
declare lic record; total int; active_n int; assigned int; online_n int;
begin
  select * into lic from public.centre_reg_licence(cid);
  select count(*), count(*) filter (where status='active'),
         count(*) filter (where status='active' and candidate_name is not null)
    into total, active_n, assigned
    from public.centre_reg_numbers where centre_id = cid;
  select count(distinct s.reg_number_id) into online_n
    from public.centre_seats s
    join public.centre_sessions ss on ss.id = s.session_id
   where ss.centre_id = cid and s.reg_number_id is not null
     and s.status <> 'submitted' and ss.status in ('ready','live','paused')
     and s.last_seen_at > now() - interval '120 seconds';
  return jsonb_build_object('capacity',lic.cap,'licence_expires_at',lic.expires_at,
    'total',total,'active',active_n,'deactivated',total-active_n,
    'assigned',assigned,'unassigned',active_n-assigned,
    'free_slots',greatest(lic.cap-active_n,0),'online_now',online_n);
end $$;
revoke all on function public.centre_reg_summary(uuid) from public, anon, authenticated;


-- Subscription renewal keeps the SAME Registration Numbers: sync every active
-- number's expiry snapshot to the centre's current licence expiry. Called by
-- the website after a licence purchase/redemption and when the Reg Numbers
-- tab loads; centre_reg_login also extends lazily on its own.
create or replace function public.centre_reg_sync_licence(p_centre_id uuid)
returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare lic record; n int;
begin
  if not public.can_admin_centre(p_centre_id) then
    return jsonb_build_object('ok',false,'error','Only the centre owner/admin can sync Registration Numbers.'); end if;
  select * into lic from public.centre_reg_licence(p_centre_id);
  update public.centre_reg_numbers
     set licence_expires_at = lic.expires_at, licence_seats = lic.cap,
         updated_at = now()
   where centre_id = p_centre_id and status = 'active'
     and (licence_expires_at is distinct from lic.expires_at
          or licence_seats is distinct from lic.cap);
  get diagnostics n = row_count;
  return jsonb_build_object('ok',true,'synced',n,
    'summary',public.centre_reg_summary(p_centre_id));
end $$;
revoke all on function public.centre_reg_sync_licence(uuid) from public, anon;
grant execute on function public.centre_reg_sync_licence(uuid) to authenticated;

-- Renewal fix for centre_redeem_pin (004): redeeming a 1-year pack BEFORE the
-- current subscription ends extends from the current expiry instead of
-- restarting the clock (no paid days lost), and Registration Numbers are
-- synced to the new expiry so the same numbers keep working.
create or replace function public.centre_redeem_pin(p_centre_id uuid, p_pin text)
returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare pin record; base timestamptz; new_exp timestamptz;
begin
  if not public.owns_centre(p_centre_id) then
    return jsonb_build_object('ok',false,'error','You do not own this centre.'); end if;
  select * into pin from public.centre_licence_pins
   where pin_hash=encode(digest(upper(trim(p_pin)),'sha256'),'hex') and status='unused' for update;
  if not found then return jsonb_build_object('ok',false,'error','Invalid or already-used access PIN.'); end if;
  select greatest(now(), coalesce(max(expires_at), now())) into base
    from public.centre_licences
   where centre_id = p_centre_id and seat_capacity >= pin.seat_capacity;
  new_exp := base + make_interval(days=>pin.days);
  update public.centre_licence_pins set status='redeemed', redeemed_centre_id=p_centre_id, redeemed_at=now() where id=pin.id;
  insert into public.centre_licences(centre_id,plan,seat_capacity,source,expires_at)
  values (p_centre_id,pin.plan,pin.seat_capacity,'pin',new_exp);
  update public.centre_reg_numbers
     set licence_expires_at = new_exp, licence_seats = pin.seat_capacity,
         updated_at = now()
   where centre_id = p_centre_id and status = 'active';
  return jsonb_build_object('ok',true,'plan',pin.plan,'seat_capacity',pin.seat_capacity,
    'days',pin.days,'expires_at',new_exp,'renewed_from',base);
end $$;
revoke all on function public.centre_redeem_pin(uuid,text) from public, anon;
grant execute on function public.centre_redeem_pin(uuid,text) to authenticated;

-- ------------------------------------------------------------- admin RPCs --
-- Generate numbers up to the licensed seat count. p_count null/0 = fill all
-- free slots. p_names optional jsonb array of candidate names, assigned in
-- order to the new numbers. Returns the created rows + summary.
create or replace function public.centre_reg_generate(
  p_centre_id uuid, p_count int default null, p_names jsonb default null)
returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare lic record; active_n int; want int; i int; r public.centre_reg_numbers;
        created jsonb := '[]'::jsonb; nm text;
begin
  if not public.can_admin_centre(p_centre_id) then
    return jsonb_build_object('ok',false,'error','Only the centre owner/admin can generate Registration Numbers.'); end if;
  perform pg_advisory_xact_lock(hashtext('centre_reg_generate:'||p_centre_id::text));
  select * into lic from public.centre_reg_licence(p_centre_id);
  select count(*) into active_n from public.centre_reg_numbers
   where centre_id = p_centre_id and status = 'active';
  want := case when p_count is null or p_count <= 0 then lic.cap - active_n
               else least(p_count, lic.cap - active_n) end;
  if want <= 0 then
    return jsonb_build_object('ok',false,'code','at_capacity',
      'error','All '||lic.cap||' licensed seats already have active Registration Numbers. Deactivate one first, or upgrade your licence.',
      'summary',public.centre_reg_summary(p_centre_id)); end if;
  for i in 1..want loop
    nm := nullif(trim(coalesce(p_names->>(i-1),'')),'');
    insert into public.centre_reg_numbers
      (centre_id,reg_number,candidate_name,licence_seats,licence_expires_at,created_by)
    values (p_centre_id, public.centre_reg_next_number(lic.expires_at),
            left(nm,120), lic.cap, lic.expires_at, auth.uid())
    returning * into r;
    created := created || public.centre_reg_public(r);
  end loop;
  return jsonb_build_object('ok',true,'created',created,
    'created_count',jsonb_array_length(created),
    'summary',public.centre_reg_summary(p_centre_id));
end $$;

-- List numbers (optional search on number/name) + used/free summary.
create or replace function public.centre_reg_list(
  p_centre_id uuid, p_search text default null)
returns jsonb language plpgsql stable security definer set search_path=public,extensions as $$
declare q text := nullif(trim(coalesce(p_search,'')),'');
begin
  if not public.can_admin_centre(p_centre_id) then
    return jsonb_build_object('ok',false,'error','Only the centre owner/admin can view Registration Numbers.'); end if;
  return jsonb_build_object('ok',true,
    'summary',public.centre_reg_summary(p_centre_id),
    'numbers',coalesce((
      select jsonb_agg(public.centre_reg_public(r) order by r.reg_number)
        from public.centre_reg_numbers r
       where r.centre_id = p_centre_id
         and (q is null or r.reg_number ilike '%'||q||'%'
              or coalesce(r.candidate_name,'') ilike '%'||q||'%')),'[]'::jsonb));
end $$;

-- Assign / clear the candidate name (optional; blank clears).
create or replace function public.centre_reg_assign_name(
  p_reg_id uuid, p_name text default null)
returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare r public.centre_reg_numbers;
begin
  select * into r from public.centre_reg_numbers where id = p_reg_id for update;
  if not found or not public.can_admin_centre(r.centre_id) then
    return jsonb_build_object('ok',false,'error','Registration Number not found for your centre.'); end if;
  update public.centre_reg_numbers
     set candidate_name = left(nullif(trim(coalesce(p_name,'')),''),120),
         updated_at = now()
   where id = r.id returning * into r;
  -- Keep any live seat display name in step.
  update public.centre_seats set candidate_name = r.candidate_name
   where reg_number_id = r.id and status <> 'submitted';
  return jsonb_build_object('ok',true,'number',public.centre_reg_public(r),
    'summary',public.centre_reg_summary(r.centre_id));
end $$;

-- Deactivate (candidate can no longer join; live token is killed) or
-- reactivate (refused if the centre is already at its licensed cap).
create or replace function public.centre_reg_set_status(
  p_reg_id uuid, p_active boolean)
returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare r public.centre_reg_numbers; lic record; active_n int;
begin
  select * into r from public.centre_reg_numbers where id = p_reg_id for update;
  if not found or not public.can_admin_centre(r.centre_id) then
    return jsonb_build_object('ok',false,'error','Registration Number not found for your centre.'); end if;
  if p_active and r.status <> 'active' then
    select * into lic from public.centre_reg_licence(r.centre_id);
    select count(*) into active_n from public.centre_reg_numbers
     where centre_id = r.centre_id and status = 'active';
    if active_n >= lic.cap then
      return jsonb_build_object('ok',false,'code','at_capacity',
        'error','All '||lic.cap||' licensed seats already have active Registration Numbers. Deactivate one first, or upgrade your licence.'); end if;
  end if;
  update public.centre_reg_numbers
     set status = case when p_active then 'active' else 'deactivated' end,
         deactivated_at = case when p_active then null else now() end,
         deactivated_reason = case when p_active then null else 'admin' end,
         updated_at = now()
   where id = r.id returning * into r;
  if not p_active then
    update public.centre_seats
       set token_hash = null, token_expires_at = null
     where reg_number_id = r.id and status <> 'submitted';
  end if;
  return jsonb_build_object('ok',true,'number',public.centre_reg_public(r),
    'summary',public.centre_reg_summary(r.centre_id));
end $$;

-- Reissue: old number is deactivated permanently, a fresh number carries the
-- candidate name and licence snapshot. Net active count is unchanged.
create or replace function public.centre_reg_reissue(p_reg_id uuid)
returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare old public.centre_reg_numbers; r public.centre_reg_numbers; lic record;
begin
  select * into old from public.centre_reg_numbers where id = p_reg_id for update;
  if not found or not public.can_admin_centre(old.centre_id) then
    return jsonb_build_object('ok',false,'error','Registration Number not found for your centre.'); end if;
  if old.status <> 'active' then
    return jsonb_build_object('ok',false,'error','Only an active Registration Number can be reissued. Reactivate it first, or generate a new one.'); end if;
  select * into lic from public.centre_reg_licence(old.centre_id);
  insert into public.centre_reg_numbers
    (centre_id,reg_number,candidate_name,licence_seats,licence_expires_at,
     created_by,reissued_from_id)
  values (old.centre_id, public.centre_reg_next_number(lic.expires_at),
          old.candidate_name, lic.cap, lic.expires_at, auth.uid(), old.id)
  returning * into r;
  update public.centre_reg_numbers
     set status='deactivated', deactivated_at=now(),
         deactivated_reason='reissued', replaced_by_id=r.id, updated_at=now()
   where id = old.id;
  update public.centre_seats set token_hash=null, token_expires_at=null
   where reg_number_id = old.id and status <> 'submitted';
  return jsonb_build_object('ok',true,'number',public.centre_reg_public(r),
    'replaced',old.reg_number,
    'summary',public.centre_reg_summary(old.centre_id));
end $$;

revoke all on function public.centre_reg_generate(uuid,int,jsonb) from public, anon;
revoke all on function public.centre_reg_list(uuid,text) from public, anon;
revoke all on function public.centre_reg_assign_name(uuid,text) from public, anon;
revoke all on function public.centre_reg_set_status(uuid,boolean) from public, anon;
revoke all on function public.centre_reg_reissue(uuid) from public, anon;
grant execute on function public.centre_reg_generate(uuid,int,jsonb) to authenticated;
grant execute on function public.centre_reg_list(uuid,text) to authenticated;
grant execute on function public.centre_reg_assign_name(uuid,text) to authenticated;
grant execute on function public.centre_reg_set_status(uuid,boolean) to authenticated;
grant execute on function public.centre_reg_reissue(uuid) to authenticated;

-- --------------------------------------------------------- candidate RPC --
-- Join with Registration Number ONLY. Optional p_session_id picks among
-- several open sessions (website shows a picker on code='session_choice').
-- Returns the same shape as centre_seat_login / centre_join_code_login, so
-- the existing candidate exam flow (state/questions/save/submit) is reused.
create or replace function public.centre_reg_login(
  p_reg_number text, p_session_id uuid default null)
returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare regno text := upper(regexp_replace(coalesce(p_reg_number,''),'[^A-Za-z0-9]','','g'));
        v_ip text; fails_ip int; fails_reg int;
        r public.centre_reg_numbers; c record; sess record; st record;
        open_n int; cap int; active_n int; tok text; renewed timestamptz;
begin
  -- Best-effort client IP from PostgREST headers (for rate limiting only).
  begin
    v_ip := split_part(coalesce(
      current_setting('request.headers', true)::jsonb->>'x-forwarded-for',''),',',1);
  exception when others then v_ip := null; end;
  v_ip := nullif(trim(coalesce(v_ip,'')),'');

  if regno !~ '^EB[0-9]{11}$' then
    insert into public.centre_reg_login_attempts(reg_number,ip,ok,reason)
    values (left(regno,32),v_ip,false,'bad_format');
    return jsonb_build_object('ok',false,'code','invalid',
      'error','Enter your Registration Number exactly as on your slip (e.g. EB2027000001).'); end if;

  select count(*) into fails_ip from public.centre_reg_login_attempts
   where not ok and v_ip is not null and ip = v_ip
     and created_at > now() - interval '10 minutes';
  select count(*) into fails_reg from public.centre_reg_login_attempts
   where not ok and reg_number = regno
     and created_at > now() - interval '10 minutes';
  if fails_ip > 20 or fails_reg > 30 then
    return jsonb_build_object('ok',false,'code','locked',
      'error','Too many failed tries. Wait 10 minutes, then try again — or see your invigilator.'); end if;

  select * into r from public.centre_reg_numbers where reg_number = regno for update;
  if not found then
    insert into public.centre_reg_login_attempts(reg_number,ip,ok,reason)
    values (regno,v_ip,false,'not_found');
    return jsonb_build_object('ok',false,'code','invalid',
      'error','Registration Number not found. Check your slip and try again.'); end if;
  if r.status <> 'active' then
    insert into public.centre_reg_login_attempts(reg_number,ip,ok,reason)
    values (regno,v_ip,false,'deactivated');
    return jsonb_build_object('ok',false,'code','deactivated',
      'error','This Registration Number has been deactivated. See your centre admin.'); end if;

  -- Licence-year validation: snapshot expiry, extended by a renewed licence.
  if r.licence_expires_at is not null and r.licence_expires_at <= now() then
    select max(l.expires_at) into renewed from public.centre_licences l
     where l.centre_id = r.centre_id and l.expires_at > now();
    if renewed is null then
      insert into public.centre_reg_login_attempts(reg_number,ip,ok,reason)
      values (regno,v_ip,false,'licence_expired');
      return jsonb_build_object('ok',false,'code','licence_expired',
        'error','This Registration Number''s licence year has ended. See your centre admin to renew.'); end if;
    update public.centre_reg_numbers set licence_expires_at = renewed,
      updated_at = now() where id = r.id returning * into r;
  end if;

  select * into c from public.centres where id = r.centre_id;

  -- Pick the open session: explicit choice, else the only/latest open one;
  -- several open + no choice -> let the candidate pick.
  if p_session_id is not null then
    select s.* into sess from public.centre_sessions s
     where s.id = p_session_id and s.centre_id = r.centre_id
       and s.status in ('ready','live','paused');
    if not found then
      return jsonb_build_object('ok',false,'code','not_open',
        'error','That exam is not open. Check with your invigilator.'); end if;
  else
    select count(*) into open_n from public.centre_sessions s
     where s.centre_id = r.centre_id and s.status in ('ready','live','paused');
    if open_n = 0 then
      insert into public.centre_reg_login_attempts(reg_number,ip,ok,reason)
      values (regno,v_ip,false,'no_open_session');
      return jsonb_build_object('ok',false,'code','not_open',
        'error','No exam is open at your centre yet. Your invigilator will open it — then join with your Registration Number.'); end if;
    if open_n > 1 then
      return jsonb_build_object('ok',false,'code','session_choice',
        'error','More than one exam is open at your centre. Choose your exam:',
        'centre_name',c.name,
        'sessions',coalesce((
          select jsonb_agg(jsonb_build_object('session_id',s.id,'title',s.title,
                   'exam',s.exam,'status',s.status,'duration_min',s.duration_min)
                   order by s.created_at desc)
            from public.centre_sessions s
           where s.centre_id = r.centre_id
             and s.status in ('ready','live','paused')),'[]'::jsonb)); end if;
    select s.* into sess from public.centre_sessions s
     where s.centre_id = r.centre_id and s.status in ('ready','live','paused')
     order by s.created_at desc limit 1;
  end if;

  -- Concurrent cap = licensed seats, serialised per centre.
  perform pg_advisory_xact_lock(hashtext('centre_reg_seats:'||r.centre_id::text));
  cap := public.centre_effective_capacity(r.centre_id);
  select count(distinct s.reg_number_id) into active_n
    from public.centre_seats s
    join public.centre_sessions ss on ss.id = s.session_id
   where ss.centre_id = r.centre_id and s.reg_number_id is not null
     and s.reg_number_id <> r.id and s.status <> 'submitted'
     and ss.status in ('ready','live','paused')
     and s.token_hash is not null and s.token_expires_at > now()
     and s.last_seen_at > now() - interval '120 seconds';
  if active_n >= cap then
    insert into public.centre_reg_login_attempts(reg_number,ip,ok,reason)
    values (regno,v_ip,false,'seat_full');
    return jsonb_build_object('ok',false,'code','seat_full',
      'error','All '||cap||' licensed seats for this centre are in use right now. Wait for a seat to free up, then join again.',
      'capacity',cap,'active_count',active_n); end if;

  -- This number's seat in this session (created once, reused every rejoin).
  select * into st from public.centre_seats
   where session_id = sess.id and reg_number_id = r.id for update;
  if found and st.status = 'submitted' then
    return jsonb_build_object('ok',false,'code','submitted',
      'error','This Registration Number has already submitted this exam. See your invigilator.',
      'score',st.score,'total',st.total,'pct',st.pct); end if;
  -- Duplicate protection: actively writing elsewhere (<45s heartbeat) blocks
  -- a second login; a stale login is kicked and this one takes over.
  if found and st.token_hash is not null and st.token_expires_at > now()
     and st.last_seen_at > now() - interval '45 seconds' then
    insert into public.centre_reg_login_attempts(reg_number,ip,ok,reason)
    values (regno,v_ip,false,'duplicate_active');
    return jsonb_build_object('ok',false,'code','duplicate_active',
      'error','This Registration Number is already in use on another computer. If that was you and you got disconnected, wait about a minute and join again — or see your invigilator.'); end if;

  if not found then
    begin
      insert into public.centre_seats
        (session_id,seat_no,candidate_name,pin_hash,reg_number_id,reg_number)
      values (sess.id, r.reg_number, r.candidate_name,
              encode(digest(encode(gen_random_bytes(16),'hex'),'sha256'),'hex'),
              r.id, r.reg_number)
      returning * into st;
    exception when unique_violation then
      -- seat label taken by a manually generated seat with the same label
      insert into public.centre_seats
        (session_id,seat_no,candidate_name,pin_hash,reg_number_id,reg_number)
      values (sess.id, left(r.reg_number,18)||'-'||left(md5(r.id::text),5),
              r.candidate_name,
              encode(digest(encode(gen_random_bytes(16),'hex'),'sha256'),'hex'),
              r.id, r.reg_number)
      returning * into st;
    when others then
      -- e.g. licence seat-limit trigger on centre_seats
      insert into public.centre_reg_login_attempts(reg_number,ip,ok,reason)
      values (regno,v_ip,false,'seat_unavailable');
      return jsonb_build_object('ok',false,'code','seat_unavailable','error',SQLERRM);
    end;
  end if;

  tok := encode(gen_random_bytes(24),'hex');
  update public.centre_seats set token_hash = encode(digest(tok,'sha256'),'hex'),
    token_expires_at = now() + interval '12 hours', last_seen_at = now(),
    candidate_name = coalesce(r.candidate_name, candidate_name),
    started_at = coalesce(started_at, now())
  where id = st.id returning * into st;
  update public.centre_reg_numbers
     set last_login_at = now(), login_count = login_count + 1, updated_at = now()
   where id = r.id;
  insert into public.centre_reg_login_attempts(reg_number,ip,ok,reason)
  values (regno,v_ip,true,'ok');
  -- Opportunistic prune of old attempt rows.
  delete from public.centre_reg_login_attempts
   where created_at < now() - interval '7 days';

  return jsonb_build_object('ok',true,'token',tok,'seat_id',st.id,
    'seat_no',st.seat_no,'reg_number',r.reg_number,
    'candidate_name',coalesce(r.candidate_name,st.candidate_name),
    'centre_name',c.name,'centre_code',c.centre_code,
    'join_code',sess.join_code,'session_id',sess.id,
    'session_title',sess.title,'exam',sess.exam,'session_status',sess.status,
    'duration_min',sess.duration_min,'session_started_at',sess.started_at,
    'paused_total_sec',sess.paused_total_sec,'paused_at',sess.paused_at,
    'capacity',cap,'active_count',active_n+1,'server_now',now());
end $$;
grant execute on function public.centre_reg_login(text,uuid) to anon, authenticated;

-- Verify after running (expect ok=false "not found" / "Join Code not found",
-- NOT a SQL error):
-- select public.centre_reg_login('EB2027000000');
-- select public.centre_join_code_login('NOPE00','A001','000000');
-- select reg_number, status from public.centre_reg_numbers limit 5;
