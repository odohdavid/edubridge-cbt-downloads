-- 038: Premium reconcile for already-attached licences (2026-12-30).
-- Bug: a student paid, licence_keys row was active + attached with a future
-- expiry, but profiles.premium_until stayed null/Free, so menu/dashboard
-- showed Free. claim_my_licences only claimed UNATTACHED keys and never
-- raised the profile from an already-attached active key.
-- Fix: (1) claim_my_licences now also raises profiles.premium_until to the
-- latest active attached student licence expiry (server-side, on sign-in,
-- before the client reads the profile). (2) One-time backfill below flips
-- every currently-affected account immediately when this migration runs.
-- Safe to re-run. Expired/revoked keys never grant Premium.

create or replace function public.claim_my_licences()
returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare uid uuid := auth.uid(); em text; k record; claimed int := 0;
        prof_until timestamptz; attached_until timestamptz;
begin
  if uid is null then
    return jsonb_build_object('ok',false,'error','Sign in first.'); end if;
  select lower(email) into em from auth.users where id = uid;
  if em is not null and em <> '' then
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
  end if;
  -- Reconcile already-attached active licences (the 2026-12-30 bug).
  select max(expires_at) into attached_until
    from public.licence_keys
   where account_id = uid and kind='student' and status='active'
     and expires_at > now();
  if attached_until is not null then
    update public.profiles
       set premium_until = greatest(coalesce(premium_until, attached_until), attached_until)
     where id = uid
       and (premium_until is null or premium_until < attached_until);
  end if;
  select premium_until into prof_until from public.profiles where id = uid;
  return jsonb_build_object('ok',true,'claimed',claimed,'premium_until',prof_until);
end $$;
revoke all on function public.claim_my_licences() from public, anon;
grant execute on function public.claim_my_licences() to authenticated;

-- One-time backfill: flip every affected student account now.
update public.profiles p
   set premium_until = sub.max_expires
  from (select account_id, max(expires_at) as max_expires
          from public.licence_keys
         where kind='student' and status='active' and expires_at > now()
           and account_id is not null
         group by account_id) sub
 where p.id = sub.account_id
   and (p.premium_until is null or p.premium_until < sub.max_expires);

-- Verification (read-only): should return 0 rows after the backfill.
-- select p.id, p.premium_until, sub.max_expires
--   from public.profiles p
--   join (select account_id, max(expires_at) as max_expires
--           from public.licence_keys
--          where kind='student' and status='active' and expires_at > now()
--            and account_id is not null group by account_id) sub
--     on sub.account_id = p.id
--  where p.premium_until is null or p.premium_until < sub.max_expires;
