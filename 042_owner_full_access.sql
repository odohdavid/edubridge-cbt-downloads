-- EduBridge migration 042 — Owner full access (David 2026-12-30).
-- Root causes fixed:
--  1. centres/schools/registry RLS was owner-of-record only, so the Owner
--     (odohdavid1234@gmail.com) could not see/manage other centres/schools.
--  2. Mentor approval had no notification; new Tutor/Mentor applications
--     never notified the Owner.
-- Safe to re-run. Run in Supabase SQL Editor (project owzgoqtufacvtsofswdu).

-- Ensure David's Owner flags (idempotent; no-op if profile absent yet).
-- profiles has no email column; match via auth.users on profiles.id.
update public.profiles p
   set is_owner = true, is_admin = true, account_type = 'owner'
  from auth.users u
 where u.id = p.id
   and lower(u.email) = 'odohdavid1234@gmail.com';

-- ---------- centres: Owner/Admin full access ----------
drop policy if exists "own centres" on public.centres;
create policy "own centres" on public.centres
  for all to authenticated
  using (owner_id = auth.uid() or public.is_eb_admin())
  with check (owner_id = auth.uid() or public.is_eb_admin());

-- owns_centre / owns_session include Owner/Admin so sessions, questions,
-- seats and results of any centre are manageable by Owner. Candidate
-- join/submit RPCs are unchanged.
create or replace function public.owns_centre(cid uuid)
returns boolean language sql stable security definer set search_path = public as $$
  select public.is_eb_admin()
      or exists (select 1 from public.centres c where c.id = cid and c.owner_id = auth.uid());
$$;
create or replace function public.owns_session(sid uuid)
returns boolean language sql stable security definer set search_path = public as $$
  select public.is_eb_admin()
      or exists (select 1 from public.centre_sessions s
                   join public.centres c on c.id = s.centre_id
                  where s.id = sid and c.owner_id = auth.uid());
$$;

-- ---------- schools: Owner/Admin full access ----------
do $$
declare t text;
begin
  foreach t in array array['schools','school_students','school_attempts',
                           'school_classes','school_subjects','school_results']
  loop
    if to_regclass('public.' || t) is not null then
      execute format('alter table public.%I enable row level security', t);
      execute format('drop policy if exists "owner full access" on public.%I', t);
      execute format(
        'create policy "owner full access" on public.%I for all to authenticated '
        'using (public.is_eb_admin()) with check (public.is_eb_admin())', t);
    end if;
  end loop;
end $$;

-- school registry sync: Owner can read/manage every school's registry
do $$
begin
  if to_regclass('public.school_registry_sync') is not null then
    execute 'drop policy if exists "owner full access" on public.school_registry_sync';
    execute 'create policy "owner full access" on public.school_registry_sync '
            'for all to authenticated using (public.is_eb_admin()) '
            'with check (public.is_eb_admin())';
  end if;
end $$;

-- ---------- notifications: mentor decisions + owner new applications ----------
-- Widen type check if present (keep existing types, add new ones).
do $$
declare cname text;
begin
  select conname into cname from pg_constraint
   where conrelid = 'public.notifications'::regclass and contype = 'c'
     and pg_get_constraintdef(oid) ilike '%type%';
  if cname is not null then
    execute format('alter table public.notifications drop constraint %I', cname);
  end if;
end $$;
-- IMPORTANT: migration 031 narrowed this check and dropped tutor_* types,
-- so the tutor_approved notification trigger (015) violates the check and
-- rolls back the whole Tutor approval update — Mentor worked because it had
-- no trigger. Restore the full union plus the new types.
alter table public.notifications add constraint notifications_type_check
  check (type in ('mention','answer','connect_request','connect_accepted',
                  'mentor_request','mentor_accepted','campus_comment',
                  'update_match','renewal','tutor_request','tutor_accepted',
                  'tutor_approved','tutorial_class','mentor_approved',
                  'mentor_rejected','tutor_rejected','owner_application'));

create or replace function public.notify_mentor_status()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  if new.status = 'approved' and old.status is distinct from 'approved' then
    insert into public.notifications(user_id, type, title, body, link)
    values (new.user_id, 'mentor_approved', '🎓 You are an approved EduBridge mentor',
            'Your mentor profile is now public in Student Connect.',
            '#/connect/mentors');
  elsif new.status = 'rejected' and old.status is distinct from 'rejected' then
    insert into public.notifications(user_id, type, title, body, link)
    values (new.user_id, 'mentor_rejected', 'Mentor application update',
            'Your mentor application was not approved this time. You can update your profile and re-apply.',
            '#/connect/mentor-apply');
  end if;
  return new;
end $$;
drop trigger if exists trg_notify_mentor_status on public.mentor_profiles;
create trigger trg_notify_mentor_status
  after update of status on public.mentor_profiles
  for each row execute function public.notify_mentor_status();

create or replace function public.notify_tutor_rejected()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  if new.status = 'rejected' and old.status is distinct from 'rejected' then
    insert into public.notifications(user_id, type, title, body, link)
    values (new.user_id, 'tutor_rejected', 'Tutor application update',
            'Your tutor application was not approved this time. You can update your profile and re-apply.',
            '#/connect/tutor-apply');
  end if;
  return new;
end $$;
drop trigger if exists trg_notify_tutor_rejected on public.tutor_profiles;
create trigger trg_notify_tutor_rejected
  after update of status on public.tutor_profiles
  for each row execute function public.notify_tutor_rejected();

-- Owner/Admin notified on every new pending Tutor/Mentor application.
create or replace function public.notify_owner_application()
returns trigger language plpgsql security definer set search_path = public as $$
declare role_name text; queue_link text;
begin
  if new.status <> 'pending' then return new; end if;
  if tg_table_name = 'tutor_profiles' then
    role_name := 'Tutor'; queue_link := '#/connect/tutors-queue';
  else
    role_name := 'Mentor'; queue_link := '#/connect/mentors-queue';
  end if;
  insert into public.notifications(user_id, type, title, body, link)
  select p.id, 'owner_application',
         '⏳ New ' || role_name || ' application to approve',
         'A new ' || lower(role_name) || ' application is waiting in the Owner approval queue.',
         queue_link
    from public.profiles p
   where p.is_owner or p.is_admin;
  return new;
end $$;
drop trigger if exists trg_notify_owner_tutor_app on public.tutor_profiles;
create trigger trg_notify_owner_tutor_app
  after insert on public.tutor_profiles
  for each row execute function public.notify_owner_application();
drop trigger if exists trg_notify_owner_mentor_app on public.mentor_profiles;
create trigger trg_notify_owner_mentor_app
  after insert on public.mentor_profiles
  for each row execute function public.notify_owner_application();

-- Verification (counts only, no private details):
-- select status, count(*) from public.tutor_profiles group by status;
-- select status, count(*) from public.mentor_profiles group by status;
-- select u.email, p.account_type, p.is_owner, p.is_admin
--   from public.profiles p join auth.users u on u.id = p.id
--  where p.is_owner or p.is_admin;
