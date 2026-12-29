-- 022 School Pro licence kind EBSC ₦500/student/year min ₦50,000; bundle CBT key separate fulfilment.

do $$ declare c record; begin
 for c in select conname,conrelid::regclass::text tbl from pg_constraint where conrelid in ('public.licence_keys'::regclass,'public.licence_order_fulfilments'::regclass) and pg_get_constraintdef(oid) like '%kind%' loop
  execute format('alter table %s drop constraint %I',c.tbl,c.conname);
 end loop;
end $$;
alter table public.licence_keys add constraint licence_keys_kind_check check(kind in ('student','centre','school'));
alter table public.licence_keys add constraint licence_keys_prefix_check check((kind='centre' and key_prefix like 'EBCT-%') or (kind='student' and key_prefix like 'EBST-%') or (kind='school' and key_prefix like 'EBSC-%'));
alter table public.licence_order_fulfilments add constraint licence_fulfil_kind_check check(kind in ('student','centre','school'));

create or replace function public.licence_normalize_key(p_key text)
returns text language plpgsql immutable set search_path=public as $$
declare compact text; body text;
begin
  compact := regexp_replace(upper(coalesce(p_key,'')), '[\s-]', '', 'g');
  if compact !~ '^EB(CT|ST|SC)[0-9A-Z]{16}$' then return null; end if;
  body := translate(substr(compact,5), 'OIL', '011');
  if body ~ '[^0-9A-HJKMNP-TV-Z]' then return null; end if;
  return substr(compact,1,4) || '-' || substr(body,1,4) || '-' || substr(body,5,4)
      || '-' || substr(body,9,4) || '-' || substr(body,13,4);
end $$;

create or replace function public.licence_admin_create(
  p_key_hash text, p_prefix text, p_kind text, p_plan text default null,
  p_seats int default null, p_days int default 365,
  p_buyer_name text default null, p_buyer_email text default null,
  p_serial text default null)
returns jsonb language plpgsql security definer set search_path=public as $$
declare k record; v_seats int; v_plan text;
begin
  if not public.is_eb_admin() then
    return jsonb_build_object('ok',false,'code','admin_only','error','Admin only.'); end if;
  if lower(coalesce(p_key_hash,'')) !~ '^[0-9a-f]{64}$' then
    return jsonb_build_object('ok',false,'code','bad_hash',
      'error','key_hash must be sha256 hex of the normalized key.'); end if;
  if p_kind not in ('student','centre','school') then
    return jsonb_build_object('ok',false,'code','bad_kind','error','kind must be student, centre or school.'); end if;
  if upper(coalesce(p_prefix,'')) !~ '^EB(CT|ST|SC)-[0-9A-HJKMNP-TV-Z]{4}$'
     or (p_kind='centre') <> (upper(p_prefix) like 'EBCT-%') or (p_kind='school') <> (upper(p_prefix) like 'EBSC-%') or (p_kind='student') <> (upper(p_prefix) like 'EBST-%') then
    return jsonb_build_object('ok',false,'code','bad_prefix',
      'error','key_prefix must match kind (EBCT/EBST/EBSC).'); end if;
  if coalesce(trim(p_serial),'') = '' or length(trim(p_serial)) > 40 then
    return jsonb_build_object('ok',false,'code','bad_serial','error','serial is required (max 40 chars).'); end if;
  v_seats := coalesce(p_seats, case when p_kind='centre' then 50 when p_kind='school' then 100 else 1 end);
  if v_seats not between 1 and 100000 then
    return jsonb_build_object('ok',false,'code','bad_seats','error','seats must be 1..100000.'); end if;
  if coalesce(p_days,365) not between 1 and 3650 then
    return jsonb_build_object('ok',false,'code','bad_days','error','days must be 1..3650.'); end if;
  v_plan := coalesce(nullif(trim(coalesce(p_plan,'')),''),
                     case when p_kind='centre' then 'seats'||v_seats when p_kind='school' then 'school-pro-'||v_seats else 'premium' end);

  insert into public.licence_keys
    (key_hash,key_prefix,kind,plan,seats,days,buyer_name,buyer_email,serial,created_by)
  values (lower(p_key_hash), upper(p_prefix), p_kind, v_plan, v_seats,
          coalesce(p_days,365),
          left(nullif(trim(coalesce(p_buyer_name,'')),''),120),
          left(nullif(trim(coalesce(p_buyer_email,'')),''),200),
          upper(trim(p_serial)), auth.uid())
  on conflict do nothing
  returning * into k;
  if not found then
    return jsonb_build_object('ok',false,'code','duplicate',
      'error','A licence with that key hash or serial already exists.'); end if;
  return jsonb_build_object('ok',true,'serial',k.serial,'key_prefix',k.key_prefix,
    'kind',k.kind,'plan',k.plan,'seats',k.seats,'days',k.days,'status',k.status);
end $$;

create or replace function public.licence_service_fulfil(
  p_order_id text, p_key_hash text, p_prefix text, p_kind text,
  p_plan text default null, p_seats int default null, p_days int default 365,
  p_buyer_name text default null, p_buyer_email text default null,
  p_serial text default null, p_key_ciphertext text default null,
  p_demo boolean default false, p_provider text default null,
  p_provider_reference text default null, p_amount_ngn int default null)
returns jsonb language plpgsql security definer set search_path=public as $$
declare f record; v_seats int; v_plan text;
begin
  if coalesce(auth.role(),'') <> 'service_role' then
    return jsonb_build_object('ok',false,'code','service_only','error','Service only.'); end if;
  if coalesce(trim(p_order_id),'') = '' then
    return jsonb_build_object('ok',false,'code','bad_order','error','order_id is required.'); end if;

  select * into f from public.licence_order_fulfilments
   where order_id = trim(p_order_id) for update;
  if found then
    return jsonb_build_object('ok',true,'created',false,'order_id',f.order_id,
      'serial',f.serial,'key_prefix',f.key_prefix,'kind',f.kind,'plan',f.plan,
      'seats',f.seats,'days',f.days,'demo',f.demo,
      'key_ciphertext',f.key_ciphertext,'email_status',f.email_status,
      'buyer_email',f.buyer_email);
  end if;

  if lower(coalesce(p_key_hash,'')) !~ '^[0-9a-f]{64}$' then
    return jsonb_build_object('ok',false,'code','bad_hash',
      'error','key_hash must be sha256 hex of the normalized key.'); end if;
  if p_kind not in ('student','centre','school') then
    return jsonb_build_object('ok',false,'code','bad_kind','error','kind must be student, centre or school.'); end if;
  if upper(coalesce(p_prefix,'')) !~ '^EB(CT|ST|SC)-[0-9A-HJKMNP-TV-Z]{4}$'
     or (p_kind='centre') <> (upper(p_prefix) like 'EBCT-%') or (p_kind='school') <> (upper(p_prefix) like 'EBSC-%') or (p_kind='student') <> (upper(p_prefix) like 'EBST-%') then
    return jsonb_build_object('ok',false,'code','bad_prefix',
      'error','key_prefix must match kind (EBCT/EBST/EBSC).'); end if;
  if coalesce(trim(p_serial),'') = '' or length(trim(p_serial)) > 40 then
    return jsonb_build_object('ok',false,'code','bad_serial','error','serial is required (max 40 chars).'); end if;
  v_seats := coalesce(p_seats, case when p_kind='centre' then 50 when p_kind='school' then 100 else 1 end);
  if v_seats not between 1 and 100000 then
    return jsonb_build_object('ok',false,'code','bad_seats','error','seats must be 1..100000.'); end if;
  if coalesce(p_days,365) not between 1 and 3650 then
    return jsonb_build_object('ok',false,'code','bad_days','error','days must be 1..3650.'); end if;
  v_plan := coalesce(nullif(trim(coalesce(p_plan,'')),''),
                     case when p_kind='centre' then 'seats'||v_seats when p_kind='school' then 'school-pro-'||v_seats else 'premium' end);

  if not coalesce(p_demo,false) then
    insert into public.licence_keys
      (key_hash,key_prefix,kind,plan,seats,days,buyer_name,buyer_email,serial,notes)
    values (lower(p_key_hash), upper(p_prefix), p_kind, v_plan, v_seats,
            coalesce(p_days,365),
            left(nullif(trim(coalesce(p_buyer_name,'')),''),120),
            left(nullif(trim(coalesce(p_buyer_email,'')),''),200),
            upper(trim(p_serial)), 'order '||trim(p_order_id))
    on conflict do nothing;
    if not found then
      return jsonb_build_object('ok',false,'code','duplicate',
        'error','A licence with that key hash or serial already exists.'); end if;
  end if;

  insert into public.licence_order_fulfilments
    (order_id,kind,plan,seats,days,buyer_name,buyer_email,serial,key_prefix,
     key_ciphertext,demo,provider,provider_reference,amount_ngn)
  values (trim(p_order_id), p_kind, v_plan, v_seats, coalesce(p_days,365),
          left(nullif(trim(coalesce(p_buyer_name,'')),''),120),
          left(nullif(trim(coalesce(p_buyer_email,'')),''),200),
          upper(trim(p_serial)), upper(p_prefix),
          p_key_ciphertext, coalesce(p_demo,false),
          left(nullif(trim(coalesce(p_provider,'')),''),40),
          left(nullif(trim(coalesce(p_provider_reference,'')),''),120),
          p_amount_ngn)
  returning * into f;
  return jsonb_build_object('ok',true,'created',true,'order_id',f.order_id,
    'serial',f.serial,'key_prefix',f.key_prefix,'kind',f.kind,'plan',f.plan,
    'seats',f.seats,'days',f.days,'demo',f.demo,
    'key_ciphertext',f.key_ciphertext,'email_status',f.email_status,
    'buyer_email',f.buyer_email);
exception when unique_violation then
  -- Concurrent webhook + verify raced: the winner's row is the fulfilment.
  select * into f from public.licence_order_fulfilments
   where order_id = trim(p_order_id);
  if found then
    return jsonb_build_object('ok',true,'created',false,'order_id',f.order_id,
      'serial',f.serial,'key_prefix',f.key_prefix,'kind',f.kind,'plan',f.plan,
      'seats',f.seats,'days',f.days,'demo',f.demo,
      'key_ciphertext',f.key_ciphertext,'email_status',f.email_status,
      'buyer_email',f.buyer_email);
  end if;
  raise;
end $$;
