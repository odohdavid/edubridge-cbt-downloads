-- EduBridge 037 — Computer Licence (dedicated practice computers).
-- David approved samples 2026-12-30 (edubridge-computer-licence-sample).
-- Run in edubridge Supabase owzgoqtufacvtsofswdu AFTER 001-036.
-- Safe to re-run (idempotent). Do NOT run until reviewed.
--
-- WHAT IT IS: one licence key (EBPC-XXXX-XXXX-XXXX-XXXX) unlocks ONE
-- dedicated computer for 365 days. Any student can practise on that
-- computer with NO personal Premium. David's decision 2026-12-30:
-- dedicated-computer mode opens full JAMB CBT practice ONLY — it does
-- NOT unlock WAEC, NECO, NABTEB, Post-UTME or Common Entrance/BECE/NCEE.
-- Exam-session creation (school/centre exams) remains a separate lane.
-- No exam type is stored on a computer licence; the JAMB-only rule is
-- enforced by the student app's dedicated-computer mode.
--
-- PRICE (enforced server-side in api/bills/_licence.js, not here):
--   NGN 1,500 per computer / year; 20+ computers NGN 1,000 each
--   (50 computers = NGN 50,000 / year). Renewal NGN 1,500, +365 days.
-- Buyers: school, cbt_centre, cyber_cafe, tutorial, computer_training
-- accounts only (checked server-side from the signed-in profile; the
-- service fulfil RPC re-checks). Students/tutors cannot buy. The Owner
-- issues complimentary keys through the Owner dashboard action instead.
--
-- NON-TRANSFERABLE, permanently: first activation inside the student app
-- binds the key to that computer's device hash and assigns its system
-- registration number EB-SYS-YYYY-000001. The same key on a different
-- computer is refused (code 'non_transferable'). There is deliberately
-- NO transfer, reissue or deactivate RPC: if the computer spoils or is
-- replaced, that licence cannot move — a new licence is needed for the
-- new computer. Renewal only extends the SAME row / key / system number
-- / device by 365 days from max(now, expires_at); no new key is issued.
-- Centre/school admin dashboard is view-only for these licences
-- (computer_licence_my_keys + the badges.js list action).
--
-- SECURITY: only sha256(normalized key) is used for activation lookup.
-- The plaintext key is stored ONLY as AES-256-GCM ciphertext
-- (key_ciphertext, encrypted server-side with
-- LICENCE_KEY_ENCRYPTION_SECRET) so the owning organisation / Owner can
-- see its keys in the dashboard. RLS is enabled and anon/authenticated
-- have NO direct table access; everything goes through the
-- security-definer RPCs below. Service RPCs refuse non-service callers.
create extension if not exists pgcrypto;

-- Rate-limit table/function from 007/008, recreated only if missing
-- (kind 'licence' already covers computer licence activation attempts,
-- so key guessing shares one budget with other licence kinds).
create table if not exists public.device_redeem_attempts (
  id bigint generated always as identity primary key,
  device_hash text not null,
  kind text not null check (kind in ('student','centre','licence')),
  ok boolean not null default false,
  created_at timestamptz not null default now()
);
alter table public.device_redeem_attempts enable row level security;
revoke all on public.device_redeem_attempts from public, anon, authenticated;
create index if not exists idx_device_redeem_attempts
  on public.device_redeem_attempts(device_hash, created_at desc);
create or replace function public.device_redeem_rate_ok(p_device_hash text)
returns boolean language sql stable security definer set search_path=public as
$$ select count(*) < 10 from public.device_redeem_attempts
   where device_hash = p_device_hash and ok = false
     and created_at > now() - interval '1 hour' $$;

-- System registration numbers: EB-SYS-YYYY-000001 (one global sequence;
-- the year is the activation year, the number never repeats or moves).
create sequence if not exists public.computer_system_seq;
revoke all on sequence public.computer_system_seq from public, anon, authenticated;

-- ------------------------------------------------------------- licences
create table if not exists public.computer_licences (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references public.profiles(id) on delete restrict,
  order_id text,                       -- payment/complimentary order reference
  key_hash text not null unique check (key_hash ~ '^[0-9a-f]{64}$'),
  -- Support/dashboard lookup, e.g. EBPC-7K3M. Not secret, cannot activate.
  key_prefix text not null check (key_prefix ~ '^EBPC-[0-9A-HJKMNP-TV-Z]{4}$'),
  -- AES-256-GCM ciphertext of the plaintext key (server env secret), or
  -- null when no encryption secret was configured at issue time (the key
  -- then exists only in the buyer's email / checkout response).
  key_ciphertext text,
  serial text not null unique,
  status text not null default 'unused'
    check (status in ('unused','active','revoked')),
  system_number text unique
    check (system_number is null
           or system_number ~ '^EB-SYS-[0-9]{4}-[0-9]{6}$'),
  device_hash text,                    -- bound computer; never returned to clients
  device_name text,
  activated_at timestamptz,
  expires_at timestamptz,
  -- Total days granted: 365 at purchase; +365 per renewal. For an unused
  -- key the clock (and system number) starts at first activation.
  days int not null default 365 check (days between 365 and 36500),
  buyer_name text,
  buyer_email text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check (status <> 'active'
         or (system_number is not null and device_hash is not null
             and activated_at is not null and expires_at is not null)),
  check (status <> 'unused'
         or (system_number is null and device_hash is null
             and activated_at is null and expires_at is null))
);
create index if not exists idx_computer_licences_owner
  on public.computer_licences(owner_id, created_at desc);
create index if not exists idx_computer_licences_order
  on public.computer_licences(order_id) where order_id is not null;
create index if not exists idx_computer_licences_prefix
  on public.computer_licences(key_prefix);
create index if not exists idx_computer_licences_status
  on public.computer_licences(status);
alter table public.computer_licences enable row level security;
revoke all on public.computer_licences from public, anon, authenticated;

-- ------------------------------------------- order idempotency records
-- One row per paid (or complimentary) computer order, purchase OR
-- renewal. order_id is the payment reference: webhook/verify retries hit
-- the same row and can never mint duplicate keys or extend twice.
create table if not exists public.computer_licence_orders (
  order_id text primary key,
  owner_id uuid not null references public.profiles(id) on delete restrict,
  account_type text,
  quantity int not null default 1 check (quantity between 1 and 1000),
  amount_ngn int not null default 0 check (amount_ngn >= 0),
  provider text,
  provider_reference text,
  renewal_licence_id uuid references public.computer_licences(id)
    on delete restrict,                -- set only for renewal orders
  buyer_name text,
  buyer_email text,
  email_status text not null default 'pending'
    check (email_status in ('pending','sent','queued','failed','no_email')),
  email_sent_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists idx_computer_licence_orders_owner
  on public.computer_licence_orders(owner_id, created_at desc);
alter table public.computer_licence_orders enable row level security;
revoke all on public.computer_licence_orders from public, anon, authenticated;

-- Canonical form for hashing: uppercase, spaces/hyphens stripped then
-- re-inserted, Crockford aliases O->0 and I/L->1 in the body. Returns
-- null when the shape is not EBPC + 16 alphabet chars. The checksum char
-- is validated app-side; server-side the hash lookup is the check, so a
-- bad checksum simply finds no row.
create or replace function public.computer_licence_normalize_key(p_key text)
returns text language plpgsql immutable set search_path=public as $$
declare compact text; body text;
begin
  compact := regexp_replace(upper(coalesce(p_key,'')), '[\s-]', '', 'g');
  if compact !~ '^EBPC[0-9A-Z]{16}$' then return null; end if;
  body := translate(substr(compact,5), 'OIL', '011');
  if body ~ '[^0-9A-HJKMNP-TV-Z]' then return null; end if;
  return 'EBPC-' || substr(body,1,4) || '-' || substr(body,5,4)
      || '-' || substr(body,9,4) || '-' || substr(body,13,4);
end $$;
revoke all on function public.computer_licence_normalize_key(text) from public;

-- Shared JSON shape for one licence row as returned to the SERVICE layer
-- (includes key_ciphertext for dashboard/email delivery; never exposed
-- directly to anon/authenticated callers).
create or replace function public.computer_licence_service_row(
  p_licence public.computer_licences)
returns jsonb language sql stable set search_path=public as $$
  select jsonb_build_object(
    'id', p_licence.id, 'owner_id', p_licence.owner_id,
    'order_id', p_licence.order_id, 'serial', p_licence.serial,
    'key_prefix', p_licence.key_prefix,
    'key_ciphertext', p_licence.key_ciphertext,
    'status', case when p_licence.status='revoked' then 'revoked'
                   when p_licence.status='active'
                        and p_licence.expires_at <= now() then 'expired'
                   else p_licence.status end,
    'stored_status', p_licence.status,
    'system_number', p_licence.system_number,
    'device_name', p_licence.device_name,
    'activated_at', p_licence.activated_at,
    'expires_at', p_licence.expires_at, 'days', p_licence.days,
    'buyer_name', p_licence.buyer_name, 'buyer_email', p_licence.buyer_email,
    'created_at', p_licence.created_at)
$$;
revoke all on function public.computer_licence_service_row(public.computer_licences)
  from public, anon, authenticated;

-- ------------------------------------------------- service: fulfil buy
-- Atomic, idempotent purchase fulfilment for the payment server
-- (service_role only). p_keys is a jsonb array of exactly p_quantity
-- objects {key_hash, key_prefix, serial, key_ciphertext} generated and
-- encrypted server-side. First call inserts the order + all keys; a
-- retry with the same order_id inserts NOTHING and returns the original
-- rows (metadata + ciphertexts) so the server re-delivers the same keys.
create or replace function public.computer_licence_service_fulfil(
  p_order_id text, p_owner_id uuid, p_account_type text default null,
  p_quantity int default 1, p_amount_ngn int default 0,
  p_buyer_name text default null, p_buyer_email text default null,
  p_provider text default null, p_provider_reference text default null,
  p_keys jsonb default '[]'::jsonb)
returns jsonb language plpgsql security definer set search_path=public as $$
declare o record; prof record; item jsonb; v_keys jsonb;
begin
  if coalesce(auth.role(),'') <> 'service_role' then
    return jsonb_build_object('ok',false,'code','service_only','error','Service only.'); end if;
  if coalesce(trim(p_order_id),'') = '' then
    return jsonb_build_object('ok',false,'code','bad_order','error','order_id is required.'); end if;

  select * into o from public.computer_licence_orders
   where order_id = trim(p_order_id) for update;
  if found then
    if o.renewal_licence_id is not null then
      return jsonb_build_object('ok',false,'code','order_conflict',
        'error','That order reference was already used for a renewal.'); end if;
    if o.owner_id is distinct from p_owner_id then
      return jsonb_build_object('ok',false,'code','order_conflict',
        'error','That order reference belongs to another account.'); end if;
    select coalesce(jsonb_agg(public.computer_licence_service_row(c)
                              order by c.created_at, c.serial), '[]'::jsonb)
      into v_keys
      from public.computer_licences c where c.order_id = o.order_id;
    return jsonb_build_object('ok',true,'created',false,'order_id',o.order_id,
      'owner_id',o.owner_id,'account_type',o.account_type,
      'quantity',o.quantity,'amount_ngn',o.amount_ngn,
      'email_status',o.email_status,'buyer_email',o.buyer_email,
      'keys',v_keys);
  end if;

  select id, account_type, organisation_name, full_name into prof
    from public.profiles where id = p_owner_id;
  if not found then
    return jsonb_build_object('ok',false,'code','owner_not_found',
      'error','Buyer account not found.'); end if;
  -- Eligible organisations buy; 'owner' is allowed here ONLY because the
  -- Owner complimentary-issue action registers through this same RPC
  -- (the payment order route refuses owner/student/tutor buyers).
  if prof.account_type not in ('school','cbt_centre','cyber_cafe','tutorial',
                               'computer_training','owner') then
    return jsonb_build_object('ok',false,'code','not_eligible',
      'error','Computer Licence is for school, CBT centre, cyber café, tutorial and computer training accounts.'); end if;
  if coalesce(p_quantity,0) not between 1 and 1000 then
    return jsonb_build_object('ok',false,'code','bad_quantity',
      'error','quantity must be 1..1000.'); end if;
  if jsonb_typeof(coalesce(p_keys,'null'::jsonb)) <> 'array'
     or jsonb_array_length(p_keys) <> p_quantity then
    return jsonb_build_object('ok',false,'code','bad_keys',
      'error','Exactly quantity keys are required.'); end if;
  for item in select * from jsonb_array_elements(p_keys) loop
    if lower(coalesce(item->>'key_hash','')) !~ '^[0-9a-f]{64}$'
       or upper(coalesce(item->>'key_prefix',''))
            !~ '^EBPC-[0-9A-HJKMNP-TV-Z]{4}$'
       or coalesce(trim(item->>'serial'),'') = ''
       or length(trim(item->>'serial')) > 40 then
      return jsonb_build_object('ok',false,'code','bad_keys',
        'error','Each key needs a sha256 key_hash, EBPC key_prefix and serial.'); end if;
  end loop;
  -- Duplicates inside the batch or against existing rows: refuse BEFORE
  -- writing anything, so the server can regenerate and retry cleanly.
  if (select count(distinct lower(x->>'key_hash'))
        from jsonb_array_elements(p_keys) x) <> p_quantity
     or (select count(distinct upper(trim(x->>'serial')))
           from jsonb_array_elements(p_keys) x) <> p_quantity
     or exists (select 1 from jsonb_array_elements(p_keys) x
                 join public.computer_licences c
                   on c.key_hash = lower(x->>'key_hash')
                   or c.serial = upper(trim(x->>'serial'))) then
    return jsonb_build_object('ok',false,'code','duplicate',
      'error','A computer licence with that key hash or serial already exists.'); end if;

  begin
    insert into public.computer_licence_orders
      (order_id, owner_id, account_type, quantity, amount_ngn, provider,
       provider_reference, buyer_name, buyer_email)
    values (trim(p_order_id), p_owner_id, prof.account_type, p_quantity,
            greatest(coalesce(p_amount_ngn,0),0),
            left(nullif(trim(coalesce(p_provider,'')),''),40),
            left(nullif(trim(coalesce(p_provider_reference,'')),''),120),
            left(nullif(trim(coalesce(p_buyer_name,'')),''),120),
            left(nullif(trim(coalesce(p_buyer_email,'')),''),200))
    returning * into o;
    insert into public.computer_licences
      (owner_id, order_id, key_hash, key_prefix, key_ciphertext, serial,
       days, buyer_name, buyer_email)
    select p_owner_id, trim(p_order_id), lower(x->>'key_hash'),
           upper(x->>'key_prefix'), nullif(x->>'key_ciphertext',''),
           upper(trim(x->>'serial')), 365,
           left(nullif(trim(coalesce(p_buyer_name,'')),''),120),
           left(nullif(trim(coalesce(p_buyer_email,'')),''),200)
      from jsonb_array_elements(p_keys) x;
  exception when unique_violation then
    -- Concurrent webhook + verify raced (or a hash/serial collision):
    -- the savepoint rollback above undid any partial write. If the
    -- winner's order is now visible, return ITS keys; otherwise report
    -- the collision so the server regenerates.
    select * into o from public.computer_licence_orders
     where order_id = trim(p_order_id);
    if found and o.renewal_licence_id is null
       and o.owner_id is not distinct from p_owner_id then
      select coalesce(jsonb_agg(public.computer_licence_service_row(c)
                                order by c.created_at, c.serial), '[]'::jsonb)
        into v_keys
        from public.computer_licences c where c.order_id = o.order_id;
      return jsonb_build_object('ok',true,'created',false,'order_id',o.order_id,
        'owner_id',o.owner_id,'account_type',o.account_type,
        'quantity',o.quantity,'amount_ngn',o.amount_ngn,
        'email_status',o.email_status,'buyer_email',o.buyer_email,
        'keys',v_keys);
    end if;
    return jsonb_build_object('ok',false,'code','duplicate',
      'error','A computer licence with that key hash or serial already exists.');
  end;

  select coalesce(jsonb_agg(public.computer_licence_service_row(c)
                            order by c.created_at, c.serial), '[]'::jsonb)
    into v_keys
    from public.computer_licences c where c.order_id = o.order_id;
  return jsonb_build_object('ok',true,'created',true,'order_id',o.order_id,
    'owner_id',o.owner_id,'account_type',o.account_type,
    'quantity',o.quantity,'amount_ngn',o.amount_ngn,
    'email_status',o.email_status,'buyer_email',o.buyer_email,
    'keys',v_keys);
end $$;

-- ------------------------------------------------ service: fulfil renew
-- Idempotent renewal (service_role only): extends the SAME licence row /
-- key / system number / bound device by 365 days from
-- max(now, expires_at). An unused key gains 365 days of duration instead
-- (its clock still starts at first activation). Revoked keys and keys
-- owned by another account cannot be renewed. No new key is ever issued.
create or replace function public.computer_licence_service_renew(
  p_order_id text, p_owner_id uuid, p_licence_id uuid,
  p_amount_ngn int default 1500, p_provider text default null,
  p_provider_reference text default null,
  p_buyer_name text default null, p_buyer_email text default null)
returns jsonb language plpgsql security definer set search_path=public as $$
declare o record; c record;
begin
  if coalesce(auth.role(),'') <> 'service_role' then
    return jsonb_build_object('ok',false,'code','service_only','error','Service only.'); end if;
  if coalesce(trim(p_order_id),'') = '' or p_licence_id is null then
    return jsonb_build_object('ok',false,'code','bad_order',
      'error','order_id and licence_id are required.'); end if;

  select * into o from public.computer_licence_orders
   where order_id = trim(p_order_id) for update;
  if found then
    if o.renewal_licence_id is distinct from p_licence_id
       or o.owner_id is distinct from p_owner_id then
      return jsonb_build_object('ok',false,'code','order_conflict',
        'error','That order reference was already used for another purchase.'); end if;
    select * into c from public.computer_licences where id = p_licence_id;
    return jsonb_build_object('ok',true,'created',false,'renewed',false,
      'order_id',o.order_id,'owner_id',o.owner_id,'quantity',1,
      'amount_ngn',o.amount_ngn,'email_status',o.email_status,
      'buyer_email',o.buyer_email,
      'licence', public.computer_licence_service_row(c),
      'keys', jsonb_build_array(public.computer_licence_service_row(c)));
  end if;

  select * into c from public.computer_licences
   where id = p_licence_id for update;
  if not found then
    return jsonb_build_object('ok',false,'code','not_found',
      'error','Computer licence not found.'); end if;
  if c.owner_id is distinct from p_owner_id then
    return jsonb_build_object('ok',false,'code','not_owner',
      'error','That computer licence belongs to another account.'); end if;
  if c.status = 'revoked' then
    return jsonb_build_object('ok',false,'code','revoked','serial',c.serial,
      'error','This computer licence has been revoked and cannot be renewed.'); end if;

  begin
    insert into public.computer_licence_orders
      (order_id, owner_id, account_type, quantity, amount_ngn, provider,
       provider_reference, renewal_licence_id, buyer_name, buyer_email)
    select trim(p_order_id), p_owner_id, p.account_type, 1,
           greatest(coalesce(p_amount_ngn,1500),0),
           left(nullif(trim(coalesce(p_provider,'')),''),40),
           left(nullif(trim(coalesce(p_provider_reference,'')),''),120),
           p_licence_id,
           left(nullif(trim(coalesce(p_buyer_name,'')),''),120),
           left(nullif(trim(coalesce(p_buyer_email,'')),''),200)
      from public.profiles p where p.id = p_owner_id
    returning * into o;
    if not found then
      return jsonb_build_object('ok',false,'code','owner_not_found',
        'error','Buyer account not found.'); end if;
    update public.computer_licences
       set days = days + 365,
           expires_at = case when status='active'
                             then greatest(expires_at, now())
                                  + interval '365 days'
                             else expires_at end,
           updated_at = now()
     where id = c.id
     returning * into c;
  exception when unique_violation then
    select * into o from public.computer_licence_orders
     where order_id = trim(p_order_id);
    if found and o.renewal_licence_id is not distinct from p_licence_id
       and o.owner_id is not distinct from p_owner_id then
      select * into c from public.computer_licences where id = p_licence_id;
      return jsonb_build_object('ok',true,'created',false,'renewed',false,
        'order_id',o.order_id,'owner_id',o.owner_id,'quantity',1,
        'amount_ngn',o.amount_ngn,'email_status',o.email_status,
        'buyer_email',o.buyer_email,
        'licence', public.computer_licence_service_row(c),
        'keys', jsonb_build_array(public.computer_licence_service_row(c)));
    end if;
    return jsonb_build_object('ok',false,'code','order_conflict',
      'error','That order reference was already used for another purchase.');
  end;

  return jsonb_build_object('ok',true,'created',true,'renewed',true,
    'order_id',o.order_id,'owner_id',o.owner_id,'quantity',1,
    'amount_ngn',o.amount_ngn,'email_status',o.email_status,
    'buyer_email',o.buyer_email,
    'licence', public.computer_licence_service_row(c),
    'keys', jsonb_build_array(public.computer_licence_service_row(c)));
end $$;

-- ------------------------------------- service: order lookup / email log
-- Buyer key retrieval after the fact (signed order token checked by the
-- API layer): returns the order plus its keys (ciphertexts) or, for a
-- renewal order, the renewed licence. Service role only.
create or replace function public.computer_licence_service_order(
  p_order_id text)
returns jsonb language plpgsql stable security definer set search_path=public as $$
declare o record; c record; v_keys jsonb;
begin
  if coalesce(auth.role(),'') <> 'service_role' then
    return jsonb_build_object('ok',false,'code','service_only','error','Service only.'); end if;
  select * into o from public.computer_licence_orders
   where order_id = trim(coalesce(p_order_id,''));
  if not found then
    return jsonb_build_object('ok',false,'code','not_found',
      'error','No computer licence order with that reference.'); end if;
  if o.renewal_licence_id is not null then
    select * into c from public.computer_licences
     where id = o.renewal_licence_id;
    v_keys := case when c.id is null then '[]'::jsonb
                   else jsonb_build_array(
                          public.computer_licence_service_row(c)) end;
  else
    select coalesce(jsonb_agg(public.computer_licence_service_row(x)
                              order by x.created_at, x.serial), '[]'::jsonb)
      into v_keys
      from public.computer_licences x where x.order_id = o.order_id;
  end if;
  return jsonb_build_object('ok',true,'order_id',o.order_id,
    'owner_id',o.owner_id,'account_type',o.account_type,
    'quantity',o.quantity,'amount_ngn',o.amount_ngn,
    'renewal_licence_id',o.renewal_licence_id,
    'email_status',o.email_status,'buyer_email',o.buyer_email,
    'created_at',o.created_at,'keys',v_keys);
end $$;

create or replace function public.computer_licence_service_mark_email(
  p_order_id text, p_status text)
returns jsonb language plpgsql security definer set search_path=public as $$
begin
  if coalesce(auth.role(),'') <> 'service_role' then
    return jsonb_build_object('ok',false,'code','service_only','error','Service only.'); end if;
  if p_status not in ('pending','sent','queued','failed','no_email') then
    return jsonb_build_object('ok',false,'code','bad_status',
      'error','Unknown email status.'); end if;
  update public.computer_licence_orders
     set email_status = p_status,
         email_sent_at = case when p_status='sent' then now()
                              else email_sent_at end,
         updated_at = now()
   where order_id = trim(coalesce(p_order_id,''));
  return jsonb_build_object('ok', found);
end $$;

-- ------------------------------------------------------------ activate
-- First activation (student app on the dedicated computer, online once)
-- binds the key to this device, assigns EB-SYS-YYYY-000001 and starts
-- the clock: expires_at = now() + days. Same device again is an
-- idempotent ok (including after renewal). A different device is
-- refused forever: code 'non_transferable'. Expired on the same device:
-- code 'expired'. Revoked/invalid likewise. On success the computer is
-- in dedicated-computer mode: full JAMB CBT practice ONLY opens for any
-- student on this computer, no personal Premium needed. WAEC/NECO/
-- NABTEB/Post-UTME/Common Entrance are NOT unlocked by this licence.
create or replace function public.computer_licence_activate(
  p_key text, p_device_hash text, p_device_name text default null)
returns jsonb language plpgsql security definer set search_path=public as $$
declare c record; prof record; normalized text;
begin
  if coalesce(trim(p_device_hash),'') = '' or length(p_device_hash) < 16 then
    return jsonb_build_object('ok',false,'code','device_missing',
      'error','Device identity missing. Restart the app and try again.'); end if;
  if not public.device_redeem_rate_ok(p_device_hash) then
    return jsonb_build_object('ok',false,'code','rate_limited',
      'error','Too many wrong keys. Wait 1 hour and try again.'); end if;

  normalized := public.computer_licence_normalize_key(p_key);
  if normalized is null then
    insert into public.device_redeem_attempts(device_hash,kind,ok)
      values (p_device_hash,'licence',false);
    return jsonb_build_object('ok',false,'code','invalid_key',
      'error','That computer licence key does not look right. Check it and try again.'); end if;

  select * into c from public.computer_licences
   where key_hash = encode(digest(normalized,'sha256'),'hex') for update;
  if not found then
    insert into public.device_redeem_attempts(device_hash,kind,ok)
      values (p_device_hash,'licence',false);
    return jsonb_build_object('ok',false,'code','invalid_key',
      'error','Invalid computer licence key.'); end if;

  select organisation_name, full_name, account_type into prof
    from public.profiles where id = c.owner_id;

  if c.status = 'revoked' then
    insert into public.device_redeem_attempts(device_hash,kind,ok)
      values (p_device_hash,'licence',false);
    return jsonb_build_object('ok',false,'code','revoked','serial',c.serial,
      'key_prefix',c.key_prefix,'system_number',c.system_number,
      'error','This computer licence has been revoked. Contact EduBridge support.'); end if;

  if c.status = 'active' and c.device_hash is distinct from p_device_hash then
    insert into public.device_redeem_attempts(device_hash,kind,ok)
      values (p_device_hash,'licence',false);
    return jsonb_build_object('ok',false,'code','non_transferable',
      'serial',c.serial,'key_prefix',c.key_prefix,
      'error','This computer licence is already activated on another computer and cannot be transferred or reissued. '
             || 'If that computer spoils or is replaced, a new licence is needed for the new computer.'); end if;

  if c.status = 'active' and c.expires_at <= now() then
    insert into public.device_redeem_attempts(device_hash,kind,ok)
      values (p_device_hash,'licence',false);
    return jsonb_build_object('ok',false,'code','expired','serial',c.serial,
      'key_prefix',c.key_prefix,'system_number',c.system_number,
      'activated_at',c.activated_at,'expires_at',c.expires_at,
      'owner_name', coalesce(nullif(trim(prof.organisation_name),''),
                             prof.full_name),
      'account_type',prof.account_type,
      'error','This computer licence has expired. Renew it to keep practising on this computer.'); end if;

  if c.status = 'unused' then
    update public.computer_licences
       set status='active',
           system_number='EB-SYS-'
             || to_char(now(),'YYYY') || '-'
             || lpad(nextval('public.computer_system_seq')::text,6,'0'),
           device_hash=p_device_hash,
           device_name=left(nullif(trim(coalesce(p_device_name,'')),''),120),
           activated_at=now(),
           expires_at=now() + make_interval(days=>days),
           updated_at=now()
     where id=c.id
     returning * into c;
  end if;

  insert into public.device_redeem_attempts(device_hash,kind,ok)
    values (p_device_hash,'licence',true);
  return jsonb_build_object('ok',true,'code','ok','kind','computer',
    'licence_id',c.id,'status','active','serial',c.serial,
    'key_prefix',c.key_prefix,'system_number',c.system_number,
    'device_name',c.device_name,'days',c.days,
    'activated_at',c.activated_at,'expires_at',c.expires_at,
    'owner_id',c.owner_id,
    'owner_name', coalesce(nullif(trim(prof.organisation_name),''),
                           prof.full_name),
    'account_type',prof.account_type);
end $$;

-- --------------------------------------------------------------- check
-- Periodic recheck by system number + device (the app stores both after
-- activation; the key itself is not needed again). Definitive lock
-- signals: revoked, expired, non_transferable (device_mismatch).
-- rate_limited is inconclusive — the app must keep the local licence
-- and retry later, not lock.
create or replace function public.computer_licence_check(
  p_system_number text, p_device_hash text)
returns jsonb language plpgsql security definer set search_path=public as $$
declare c record; prof record; effective text;
begin
  if coalesce(trim(p_device_hash),'') = '' or length(p_device_hash) < 16 then
    return jsonb_build_object('ok',false,'code','device_missing',
      'valid',false,'revoked',false,'expired',false,
      'error','Device identity missing. Restart the app and try again.'); end if;
  if not public.device_redeem_rate_ok(p_device_hash) then
    return jsonb_build_object('ok',false,'code','rate_limited',
      'valid',false,'revoked',false,'expired',false,
      'error','Too many failed attempts. Wait 1 hour and try again.'); end if;

  select * into c from public.computer_licences
   where system_number = upper(trim(coalesce(p_system_number,'')));
  if not found then
    insert into public.device_redeem_attempts(device_hash,kind,ok)
      values (p_device_hash,'licence',false);
    return jsonb_build_object('ok',false,'code','not_found',
      'valid',false,'revoked',false,'expired',false,
      'error','Computer licence not found for that system number.'); end if;

  select organisation_name, full_name, account_type into prof
    from public.profiles where id = c.owner_id;

  if c.device_hash is distinct from p_device_hash then
    insert into public.device_redeem_attempts(device_hash,kind,ok)
      values (p_device_hash,'licence',false);
    return jsonb_build_object('ok',false,'code','non_transferable',
      'device_mismatch',true,'valid',false,
      'serial',c.serial,'key_prefix',c.key_prefix,
      'system_number',c.system_number,
      'revoked',c.status='revoked',
      'expired',c.status='active' and c.expires_at <= now(),
      'error','This computer licence belongs to another computer and cannot be transferred.'); end if;

  effective := case
    when c.status='revoked' then 'revoked'
    when c.expires_at <= now() then 'expired'
    else 'active' end;
  return jsonb_build_object(
    'ok', effective='active', 'valid', effective='active',
    'code', case effective when 'active' then 'ok' else effective end,
    'kind','computer','licence_id',c.id,
    'status',effective,'stored_status',c.status,
    'serial',c.serial,'key_prefix',c.key_prefix,
    'system_number',c.system_number,'device_name',c.device_name,
    'days',c.days,'activated_at',c.activated_at,'expires_at',c.expires_at,
    'owner_id',c.owner_id,
    'owner_name', coalesce(nullif(trim(prof.organisation_name),''),
                           prof.full_name),
    'account_type',prof.account_type,
    'revoked', c.status='revoked',
    'expired', c.status='active' and c.expires_at <= now(),
    'error', case effective
               when 'revoked' then 'This computer licence has been revoked. Contact EduBridge support.'
               when 'expired' then 'This computer licence has expired. Renew it to keep practising on this computer.'
               else null end);
end $$;

-- ------------------------------------------------------------ my keys
-- View-only dashboard list for the signed-in organisation (Owner/admin
-- see every organisation's keys). Metadata ONLY: never key_hash,
-- key_ciphertext or device_hash. The plaintext key itself is shown via
-- the badges.js computer-licence-list action (service role + decrypt),
-- which is view-only in the same way — there is no move/reissue action.
create or replace function public.computer_licence_my_keys()
returns jsonb language plpgsql stable security definer set search_path=public as $$
declare v_uid uuid := auth.uid(); v_admin boolean; v_rows jsonb; v_total int;
begin
  if v_uid is null then
    return jsonb_build_object('ok',false,'code','auth_required',
      'error','Sign in first.'); end if;
  v_admin := public.is_eb_admin();
  select count(*)::int into v_total
    from public.computer_licences c
   where v_admin or c.owner_id = v_uid;
  select coalesce(jsonb_agg(row_to_json(t) order by t.created_at desc),
                  '[]'::jsonb)
    into v_rows
  from (
    select c.id, c.serial, c.key_prefix,
           case when c.status='revoked' then 'revoked'
                when c.status='active' and c.expires_at <= now()
                     then 'expired'
                else c.status end as status,
           c.status as stored_status,
           c.system_number, c.device_name, c.days,
           c.activated_at, c.expires_at, c.created_at,
           c.owner_id, c.buyer_name, c.buyer_email,
           coalesce(nullif(trim(p.organisation_name),''), p.full_name)
             as owner_name,
           p.account_type
      from public.computer_licences c
      left join public.profiles p on p.id = c.owner_id
     where v_admin or c.owner_id = v_uid
     order by c.created_at desc
     limit 2000
  ) t;
  return jsonb_build_object('ok',true,'total',v_total,'rows',v_rows);
end $$;

-- --------------------------------------------------------------- grants
revoke all on function public.computer_licence_service_fulfil(text,uuid,text,int,int,text,text,text,text,jsonb) from public, anon, authenticated;
revoke all on function public.computer_licence_service_renew(text,uuid,uuid,int,text,text,text,text) from public, anon, authenticated;
revoke all on function public.computer_licence_service_order(text) from public, anon, authenticated;
revoke all on function public.computer_licence_service_mark_email(text,text) from public, anon, authenticated;
revoke all on function public.computer_licence_activate(text,text,text) from public;
revoke all on function public.computer_licence_check(text,text) from public;
revoke all on function public.computer_licence_my_keys() from public, anon;
grant execute on function public.computer_licence_service_fulfil(text,uuid,text,int,int,text,text,text,text,jsonb) to service_role;
grant execute on function public.computer_licence_service_renew(text,uuid,uuid,int,text,text,text,text) to service_role;
grant execute on function public.computer_licence_service_order(text) to service_role;
grant execute on function public.computer_licence_service_mark_email(text,text) to service_role;
grant execute on function public.computer_licence_activate(text,text,text) to anon, authenticated;
grant execute on function public.computer_licence_check(text,text) to anon, authenticated;
grant execute on function public.computer_licence_my_keys() to authenticated;

-- ------------------------------------------------- verification queries
-- Run manually after applying (all read-only):
-- select count(*) from public.computer_licences;
-- select status, count(*) from public.computer_licences group by status;
-- select count(*) from public.computer_licence_orders;
-- select proname from pg_proc where proname like 'computer_licence%'
--   order by proname;
-- -- Direct table access must be denied for anon/authenticated:
-- select has_table_privilege('anon','public.computer_licences','select'),
--        has_table_privilege('authenticated','public.computer_licences','select'),
--        has_table_privilege('anon','public.computer_licence_orders','select'),
--        has_table_privilege('authenticated','public.computer_licence_orders','select');
-- -- Service RPCs must be service_role-only; activate/check open:
-- select has_function_privilege('anon',
--          'public.computer_licence_service_fulfil(text,uuid,text,int,int,text,text,text,text,jsonb)','execute'),
--        has_function_privilege('authenticated',
--          'public.computer_licence_service_renew(text,uuid,uuid,int,text,text,text,text)','execute'),
--        has_function_privilege('anon',
--          'public.computer_licence_activate(text,text,text)','execute'),
--        has_function_privilege('anon',
--          'public.computer_licence_my_keys()','execute');
