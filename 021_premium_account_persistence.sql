-- EduBridge Premium account persistence (021) — paid key survives sign-out.
-- Run in edubridge Supabase project owzgoqtufacvtsofswdu AFTER 006 + 008.
-- Safe to re-run.
--
-- Root cause fixed: EBST- licence keys live in licence_keys, but the website
-- redeemed them through student_redeem_pin, which only looked in
-- student_premium_pins — so a paid key never wrote profiles.premium_until
-- and Premium vanished on sign-out / another device. App activation
-- (licence_activate, anonymous) also never linked the key to an account.
--
-- Now: redeeming/activating a student key while signed in links it to the
-- account (licence_keys.account_id) and writes profiles.premium_until.
-- claim_my_licences() retro-links paid keys whose buyer_email matches the
-- signed-in account email (fixes keys already paid for). Key history is
-- readable via my_licence_history() (prefix/serial only, never full key).
create extension if not exists pgcrypto;

alter table public.licence_keys
  add column if not exists account_id uuid references auth.users(id) on delete set null,
  add column if not exists account_linked_at timestamptz;
create index if not exists idx_licence_keys_account
  on public.licence_keys(account_id) where account_id is not null;

-- Shared: attach a student licence row to an account + extend profile.
-- p_stack=true (fresh unused key): premium extends from max(profile, now).
-- p_stack=false (already-active key): profile rises to at least key expiry.
create or replace function public.eb_attach_student_licence(
  p_key_id uuid, p_uid uuid, p_stack boolean)
returns timestamptz
language plpgsql security definer set search_path=public,extensions as $$
declare k record; prof_until timestamptz; new_until timestamptz;
begin
  select * into k from public.licence_keys where id = p_key_id for update;
  insert into public.profiles(id) values (p_uid) on conflict (id) do nothing;
  select premium_until into prof_until from public.profiles where id = p_uid for update;
  if k.status = 'unused' then
    new_until := greatest(coalesce(prof_until, now()), now())
                 + make_interval(days => k.days);
    update public.licence_keys
       set status='active', activated_at=coalesce(activated_at, now()),
           expires_at=new_until, account_id=p_uid, account_linked_at=now()
     where id=k.id;
  else
    new_until := greatest(coalesce(prof_until, now()), coalesce(k.expires_at, now()));
    if p_stack and k.account_id is null then
      -- active on a device, first account link: no double-count, key expiry wins
      null;
    end if;
    update public.licence_keys
       set account_id=p_uid, account_linked_at=coalesce(account_linked_at, now())
     where id=k.id;
  end if;
  update public.profiles set premium_until=new_until where id=p_uid;
  return new_until;
end $$;
revoke all on function public.eb_attach_student_licence(uuid,uuid,boolean)
  from public, anon, authenticated;

-- Website redeem: EBP- PINs (006) AND EBST- licence keys (008), one RPC.
create or replace function public.student_redeem_pin(p_pin text)
returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare pin record; k record; new_until timestamptz; normalized text;
begin
  if auth.uid() is null then
    return jsonb_build_object('ok',false,'error','Sign in first so Premium attaches to your account.'); end if;

  -- EBST- licence key path
  normalized := public.licence_normalize_key(p_pin);
  if normalized is not null and normalized like 'EBST-%' then
    select * into k from public.licence_keys
     where key_hash = encode(digest(normalized,'sha256'),'hex') for update;
    if not found or k.kind <> 'student' then
      return jsonb_build_object('ok',false,'code','invalid_key',
        'error','Invalid licence key. Check it and try again.'); end if;
    if k.status = 'revoked' then
      return jsonb_build_object('ok',false,'code','revoked',
        'error','This licence key has been revoked. Contact EduBridge support.'); end if;
    if k.account_id is not null and k.account_id <> auth.uid() then
      return jsonb_build_object('ok',false,'code','already_redeemed',
        'error','This licence key is already attached to another EduBridge account.'); end if;
    if k.status = 'active' and k.expires_at <= now() then
      return jsonb_build_object('ok',false,'code','expired',
        'error','This licence has expired. Renew to keep Premium.'); end if;
    new_until := public.eb_attach_student_licence(k.id, auth.uid(), k.status='unused');
    return jsonb_build_object('ok',true,'days',k.days,'premium_until',new_until,
      'serial',k.serial,'key_prefix',k.key_prefix,'account_linked',true);
  end if;

  -- Legacy EBP- PIN path (unchanged behaviour, already account-attached)
  select * into pin from public.student_premium_pins
   where pin_hash=encode(digest(upper(trim(p_pin)),'sha256'),'hex') and status='unused' for update;
  if not found then
    return jsonb_build_object('ok',false,'error','Invalid or already-used access PIN.'); end if;
  update public.student_premium_pins
     set status='redeemed', redeemed_by=auth.uid(), redeemed_at=now() where id=pin.id;
  insert into public.profiles(id) values (auth.uid()) on conflict (id) do nothing;
  update public.profiles
     set premium_until = greatest(coalesce(premium_until, now()), now())
                         + make_interval(days=>pin.days)
   where id=auth.uid()
   returning premium_until into new_until;
  return jsonb_build_object('ok',true,'days',pin.days,'premium_until',new_until,
    'account_linked',true);
end $$;
revoke all on function public.student_redeem_pin(text) from public, anon;
grant execute on function public.student_redeem_pin(text) to authenticated;

-- Retro-claim: paid student keys bought with this account's email attach to
-- the account on sign-in. Unused paid keys activate (Premium starts);
-- active keys raise the profile to their expiry. Idempotent.
create or replace function public.claim_my_licences()
returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare uid uuid := auth.uid(); em text; k record; claimed int := 0;
        prof_until timestamptz;
begin
  if uid is null then
    return jsonb_build_object('ok',false,'error','Sign in first.'); end if;
  select lower(email) into em from auth.users where id = uid;
  if em is null or em = '' then
    return jsonb_build_object('ok',true,'claimed',0); end if;
  for k in
    select * from public.licence_keys
     where kind='student' and status in ('unused','active')
       and account_id is null and lower(coalesce(buyer_email,'')) = em
       and (status='unused' or expires_at > now())
     order by created_at
     for update
  loop
    perform public.eb_attach_student_licence(k.id, uid, k.status='unused');
    claimed := claimed + 1;
  end loop;
  select premium_until into prof_until from public.profiles where id = uid;
  return jsonb_build_object('ok',true,'claimed',claimed,'premium_until',prof_until);
end $$;
revoke all on function public.claim_my_licences() from public, anon;
grant execute on function public.claim_my_licences() to authenticated;

-- Key history for the dashboard (own keys + paid-with-my-email keys).
create or replace function public.my_licence_history()
returns jsonb language plpgsql stable security definer set search_path=public,extensions as $$
declare uid uuid := auth.uid(); em text;
begin
  if uid is null then return jsonb_build_object('ok',false,'keys','[]'::jsonb); end if;
  select lower(email) into em from auth.users where id = uid;
  return jsonb_build_object('ok',true,'keys',coalesce((
    select jsonb_agg(jsonb_build_object(
             'kind',x.kind,'key_prefix',x.key_prefix,'serial',x.serial,
             'status',case when x.status='active' and x.expires_at<=now()
                           then 'expired' else x.status end,
             'days',x.days,'activated_at',x.activated_at,
             'expires_at',x.expires_at,'created_at',x.created_at,
             'account_linked',x.account_id is not null)
           order by x.created_at desc)
      from public.licence_keys x
     where x.account_id = uid
        or (em is not null and lower(coalesce(x.buyer_email,'')) = em)
  ),'[]'::jsonb),
  'pins',coalesce((
    select jsonb_agg(jsonb_build_object(
             'kind','student_pin','status',p.status,'days',p.days,
             'activated_at',p.redeemed_at,'created_at',p.created_at)
           order by p.created_at desc)
      from public.student_premium_pins p where p.redeemed_by = uid
  ),'[]'::jsonb));
end $$;
revoke all on function public.my_licence_history() from public, anon;
grant execute on function public.my_licence_history() to authenticated;

-- App activation while signed in also links + writes the profile.
-- (Same signature/behaviour as 008; only adds account attachment.)
create or replace function public.licence_activate(
  p_key text, p_device_hash text, p_name text default null)
returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare k record; normalized text; prof_until timestamptz;
begin
  if coalesce(trim(p_device_hash),'') = '' or length(p_device_hash) < 16 then
    return jsonb_build_object('ok',false,'code','device_missing',
      'error','Device identity missing. Restart the app and try again.'); end if;
  if not public.device_redeem_rate_ok(p_device_hash) then
    return jsonb_build_object('ok',false,'code','rate_limited',
      'error','Too many wrong keys. Wait 1 hour and try again.'); end if;
  normalized := public.licence_normalize_key(p_key);
  if normalized is null then
    insert into public.device_redeem_attempts(device_hash,kind,ok)
      values (p_device_hash,'licence',false);
    return jsonb_build_object('ok',false,'code','invalid_key',
      'error','That licence key does not look right. Check it and try again.'); end if;
  select * into k from public.licence_keys
   where key_hash = encode(digest(normalized,'sha256'),'hex') for update;
  if not found then
    insert into public.device_redeem_attempts(device_hash,kind,ok)
      values (p_device_hash,'licence',false);
    return jsonb_build_object('ok',false,'code','invalid_key',
      'error','Invalid licence key.'); end if;
  if k.status = 'revoked' then
    insert into public.device_redeem_attempts(device_hash,kind,ok)
      values (p_device_hash,'licence',false);
    return jsonb_build_object('ok',false,'code','revoked','serial',k.serial,
      'error','This licence key has been revoked. Contact EduBridge support.'); end if;
  if k.status = 'active' and k.activated_device_hash is not null
     and k.activated_device_hash is distinct from p_device_hash then
    insert into public.device_redeem_attempts(device_hash,kind,ok)
      values (p_device_hash,'licence',false);
    return jsonb_build_object('ok',false,'code','already_activated','serial',k.serial,
      'key_prefix',k.key_prefix,
      'error','This licence key is already activated on another device. '
             || 'Contact EduBridge support if you changed device.'); end if;
  if k.status = 'active' and k.expires_at <= now() then
    insert into public.device_redeem_attempts(device_hash,kind,ok)
      values (p_device_hash,'licence',false);
    return jsonb_build_object('ok',false,'code','expired','serial',k.serial,
      'expires_at',k.expires_at,
      'error','This licence has expired. Renew to keep using EduBridge.'); end if;
  if k.account_id is not null and auth.uid() is not null
     and k.account_id <> auth.uid() then
    return jsonb_build_object('ok',false,'code','already_redeemed','serial',k.serial,
      'error','This licence key is already attached to another EduBridge account.'); end if;
  if k.status = 'unused' then
    update public.licence_keys
       set status='active',
           activated_device_hash=p_device_hash,
           activated_name=left(nullif(trim(coalesce(p_name,'')),''),120),
           buyer_name=coalesce(buyer_name, left(nullif(trim(coalesce(p_name,'')),''),120)),
           activated_at=now(),
           expires_at=now() + make_interval(days=>k.days)
     where id=k.id
     returning * into k;
  elsif k.activated_device_hash is null then
    -- key first redeemed on the website (account-attached): bind this device
    update public.licence_keys set activated_device_hash=p_device_hash
     where id=k.id returning * into k;
  end if;
  if auth.uid() is not null and k.kind='student' then
    prof_until := public.eb_attach_student_licence(k.id, auth.uid(), false);
    select * into k from public.licence_keys where id=k.id;
  end if;
  insert into public.device_redeem_attempts(device_hash,kind,ok)
    values (p_device_hash,'licence',true);
  return jsonb_build_object('ok',true,'kind',k.kind,'plan',k.plan,'seats',k.seats,
    'days',k.days,'status',k.status,'serial',k.serial,'key_prefix',k.key_prefix,
    'activated_at',k.activated_at,'expires_at',k.expires_at,
    'premium_until',coalesce(prof_until,k.expires_at),
    'account_linked',k.account_id is not null);
end $$;
revoke all on function public.licence_activate(text,text,text) from public;
grant execute on function public.licence_activate(text,text,text) to anon, authenticated;

-- Verify after running (expect ok=false invalid, NOT a SQL error):
-- select public.student_redeem_pin('EBST-0000-0000-0000-0000');
-- select public.claim_my_licences();
-- select public.my_licence_history();

-- Device PIN redeem while signed in (app sends account token) also attaches
-- to the account profile, so it survives sign-out / other devices.
create or replace function public.student_device_redeem_pin(p_pin text, p_device_hash text)
returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare pin record; new_until timestamptz;
begin
  if coalesce(trim(p_device_hash),'') = '' or length(p_device_hash) < 16 then
    return jsonb_build_object('ok',false,'error','Device identity missing. Restart the app and try again.'); end if;
  if not public.device_redeem_rate_ok(p_device_hash) then
    return jsonb_build_object('ok',false,'error','Too many wrong codes. Wait 1 hour and try again.'); end if;
  select * into pin from public.student_premium_pins
   where pin_hash=encode(digest(upper(trim(p_pin)),'sha256'),'hex') and status='unused' for update;
  if not found then
    insert into public.device_redeem_attempts(device_hash,kind,ok) values (p_device_hash,'student',false);
    return jsonb_build_object('ok',false,'error','Invalid or already-used access code.'); end if;
  new_until := now() + make_interval(days=>pin.days);
  update public.student_premium_pins
     set status='redeemed', redeemed_at=now(), redeemed_device_hash=p_device_hash,
         redeemed_by=coalesce(auth.uid(), redeemed_by)
   where id=pin.id;
  if auth.uid() is not null then
    insert into public.profiles(id) values (auth.uid()) on conflict (id) do nothing;
    update public.profiles
       set premium_until=greatest(coalesce(premium_until,now()),now())
                         + make_interval(days=>pin.days)
     where id=auth.uid() returning premium_until into new_until;
  end if;
  insert into public.device_redeem_attempts(device_hash,kind,ok) values (p_device_hash,'student',true);
  return jsonb_build_object('ok',true,'days',pin.days,'premium_until',new_until,
    'account_linked',auth.uid() is not null);
end $$;
revoke all on function public.student_device_redeem_pin(text,text) from public;
grant execute on function public.student_device_redeem_pin(text,text) to anon, authenticated;
