-- EduBridge student referral system (027).
-- Run in edubridge Supabase project owzgoqtufacvtsofswdu AFTER 021.
-- Safe to re-run.
--
-- Every account gets a unique referral code (EB-XXXXXXXX) and share link
-- (/?ref=CODE#/signup). A new student who signs up through the link is
-- recorded as a PENDING referral. The reward is granted ONLY after a
-- verified qualifying payment: the payment server (service role) calls
-- referral_service_qualify() after a student Premium order (₦2,500/yr)
-- has been verified and fulfilled — never on signup, never on a free /
-- complimentary / demo key. Reward = extra Premium days added to the
-- referrer (default 30 days, Owner-configurable), idempotent per order
-- and once per referred student. Self-referral is rejected; a code can
-- only be claimed by a new account (first 30 days) and only once.
create extension if not exists pgcrypto;

alter table public.profiles
  add column if not exists referral_code text,
  add column if not exists referred_by uuid references auth.users(id) on delete set null;
create unique index if not exists idx_profiles_referral_code
  on public.profiles(referral_code) where referral_code is not null;

create table if not exists public.referral_settings (
  id int primary key check (id = 1),
  enabled boolean not null default true,
  reward_days int not null default 30 check (reward_days between 0 and 365),
  qualifying_amount_ngn int not null default 2500 check (qualifying_amount_ngn >= 0),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id)
);
insert into public.referral_settings(id) values (1) on conflict (id) do nothing;
alter table public.referral_settings enable row level security;
-- no client policies: RPCs below are the only way in/out.

create table if not exists public.referrals (
  id uuid primary key default gen_random_uuid(),
  referrer_id uuid not null references auth.users(id) on delete cascade,
  referee_id uuid not null unique references auth.users(id) on delete cascade,
  code text not null,
  status text not null default 'pending'
    check (status in ('pending','rewarded','rejected')),
  qualifying_order_id text unique,
  qualifying_amount_ngn int,
  reward_days int,
  referrer_premium_until timestamptz,
  created_at timestamptz not null default now(),
  rewarded_at timestamptz,
  check (referrer_id <> referee_id)
);
create index if not exists idx_referrals_referrer
  on public.referrals(referrer_id, status);
alter table public.referrals enable row level security;
-- no client policies: RPCs below are the only way in/out.

-- Ensure + return my code and stats. Code is generated once, then stable.
create or replace function public.my_referral()
returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare uid uuid := auth.uid(); code text; s record; tries int := 0;
  v_pending int; v_rewarded int; v_days int;
begin
  if uid is null then
    return jsonb_build_object('ok',false,'error','Sign in first.'); end if;
  insert into public.profiles(id) values (uid) on conflict (id) do nothing;
  select referral_code into code from public.profiles where id = uid for update;
  while code is null and tries < 20 loop
    tries := tries + 1;
    code := 'EB-' || upper(substr(encode(gen_random_bytes(6),'hex'),1,8));
    begin
      update public.profiles set referral_code = code where id = uid;
    exception when unique_violation then code := null;
    end;
  end loop;
  if code is null then
    return jsonb_build_object('ok',false,'error','Could not create your referral code. Try again.'); end if;
  select * into s from public.referral_settings where id = 1;
  select count(*) filter (where status='pending'),
         count(*) filter (where status='rewarded'),
         coalesce(sum(reward_days) filter (where status='rewarded'),0)
    into v_pending, v_rewarded, v_days
    from public.referrals where referrer_id = uid;
  return jsonb_build_object('ok',true,'code',code,
    'enabled',coalesce(s.enabled,true),
    'reward_days',coalesce(s.reward_days,30),
    'qualifying_amount_ngn',coalesce(s.qualifying_amount_ngn,2500),
    'pending',v_pending,'rewarded',v_rewarded,'reward_days_earned',v_days,
    'referred_by_me', exists(select 1 from public.referrals where referee_id = uid));
end $$;
revoke all on function public.my_referral() from public, anon;
grant execute on function public.my_referral() to authenticated;

-- Claim a referral code (called once after signup/sign-in with ?ref=CODE).
create or replace function public.claim_referral(p_code text)
returns jsonb language plpgsql security definer set search_path=public as $$
declare uid uuid := auth.uid(); referrer uuid; s record; acct_age interval;
begin
  if uid is null then
    return jsonb_build_object('ok',false,'error','Sign in first.'); end if;
  select * into s from public.referral_settings where id = 1;
  if s is not null and not s.enabled then
    return jsonb_build_object('ok',false,'code','disabled','error','Referrals are paused right now.'); end if;
  if exists(select 1 from public.referrals where referee_id = uid) then
    return jsonb_build_object('ok',true,'already',true); end if;
  select id into referrer from public.profiles
   where referral_code = upper(trim(coalesce(p_code,'')));
  if referrer is null then
    return jsonb_build_object('ok',false,'code','invalid_code','error','That referral code was not found.'); end if;
  if referrer = uid then
    return jsonb_build_object('ok',false,'code','self','error','You cannot refer yourself.'); end if;
  select now() - created_at into acct_age from auth.users where id = uid;
  if acct_age > interval '30 days' then
    return jsonb_build_object('ok',false,'code','too_old',
      'error','Referral codes can only be added to a new account.'); end if;
  insert into public.referrals(referrer_id, referee_id, code)
    values (referrer, uid, upper(trim(p_code)))
    on conflict (referee_id) do nothing;
  update public.profiles set referred_by = referrer
   where id = uid and referred_by is null;
  return jsonb_build_object('ok',true,'claimed',true);
end $$;
revoke all on function public.claim_referral(text) from public, anon;
grant execute on function public.claim_referral(text) to authenticated;

-- Qualifying payment -> reward. SERVICE ROLE ONLY, called by the payment
-- server after a verified student Premium order is fulfilled. Idempotent:
-- same order twice, or a second order from the same referee, rewards once.
create or replace function public.referral_service_qualify(
  p_referee_email text, p_order_id text, p_amount_ngn int, p_kind text)
returns jsonb language plpgsql security definer set search_path=public as $$
declare s record; r record; referee uuid; new_until timestamptz;
begin
  if coalesce(auth.role(),'') <> 'service_role' then
    return jsonb_build_object('ok',false,'code','service_only','error','Service only.'); end if;
  if lower(coalesce(p_kind,'')) <> 'student' then
    return jsonb_build_object('ok',true,'qualified',false,'reason','not_student'); end if;
  select * into s from public.referral_settings where id = 1;
  if s is null or not s.enabled then
    return jsonb_build_object('ok',true,'qualified',false,'reason','disabled'); end if;
  if coalesce(p_amount_ngn,0) < s.qualifying_amount_ngn then
    return jsonb_build_object('ok',true,'qualified',false,'reason','below_qualifying_amount'); end if;
  select id into referee from auth.users
   where lower(email) = lower(trim(coalesce(p_referee_email,''))) limit 1;
  if referee is null then
    return jsonb_build_object('ok',true,'qualified',false,'reason','no_account_for_email'); end if;
  select * into r from public.referrals
   where referee_id = referee and status = 'pending' for update;
  if not found then
    return jsonb_build_object('ok',true,'qualified',false,'reason','no_pending_referral'); end if;
  insert into public.profiles(id) values (r.referrer_id) on conflict (id) do nothing;
  update public.profiles
     set premium_until = greatest(coalesce(premium_until, now()), now())
                         + make_interval(days => s.reward_days)
   where id = r.referrer_id
   returning premium_until into new_until;
  update public.referrals
     set status='rewarded', qualifying_order_id = nullif(trim(coalesce(p_order_id,'')),''),
         qualifying_amount_ngn = p_amount_ngn, reward_days = s.reward_days,
         referrer_premium_until = new_until, rewarded_at = now()
   where id = r.id;
  return jsonb_build_object('ok',true,'qualified',true,'reward_days',s.reward_days,
    'referrer_premium_until',new_until);
exception when unique_violation then
  -- same order already rewarded (webhook/verify retry): no double reward
  return jsonb_build_object('ok',true,'qualified',false,'reason','already_rewarded');
end $$;
revoke all on function public.referral_service_qualify(text,text,int,text)
  from public, anon, authenticated;
grant execute on function public.referral_service_qualify(text,text,int,text)
  to service_role;

-- Owner/Admin: read + configure reward rules and see platform stats.
create or replace function public.referral_admin(p_action text default 'stats',
  p_enabled boolean default null, p_reward_days int default null,
  p_qualifying_amount_ngn int default null)
returns jsonb language plpgsql security definer set search_path=public as $$
declare s record; v jsonb;
begin
  if not public.is_eb_admin() then
    return jsonb_build_object('ok',false,'code','admin_only','error','Admin only.'); end if;
  if p_action = 'save' then
    update public.referral_settings set
      enabled = coalesce(p_enabled, enabled),
      reward_days = least(greatest(coalesce(p_reward_days, reward_days),0),365),
      qualifying_amount_ngn = greatest(coalesce(p_qualifying_amount_ngn, qualifying_amount_ngn),0),
      updated_at = now(), updated_by = auth.uid()
     where id = 1;
  end if;
  select * into s from public.referral_settings where id = 1;
  select jsonb_build_object('ok',true,
    'enabled',s.enabled,'reward_days',s.reward_days,
    'qualifying_amount_ngn',s.qualifying_amount_ngn,
    'total',count(*),
    'pending',count(*) filter (where status='pending'),
    'rewarded',count(*) filter (where status='rewarded'),
    'reward_days_granted',coalesce(sum(reward_days) filter (where status='rewarded'),0),
    'top_referrers', coalesce((select jsonb_agg(t) from (
        select p.full_name as name, p.referral_code as code,
               count(*) filter (where r2.status='rewarded')::int as rewarded,
               count(*)::int as total
          from public.referrals r2
          left join public.profiles p on p.id = r2.referrer_id
         group by p.full_name, p.referral_code
         order by rewarded desc, total desc limit 10) t),'[]'::jsonb)
  ) into v from public.referrals;
  return v;
end $$;
revoke all on function public.referral_admin(text,boolean,int,int) from public, anon;
grant execute on function public.referral_admin(text,boolean,int,int) to authenticated;
