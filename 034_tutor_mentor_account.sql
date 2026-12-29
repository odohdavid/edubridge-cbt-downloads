-- EduBridge Tutor / Mentor account type + stackable roles (034)
-- Run in the edubridge Supabase project owzgoqtufacvtsofswdu (SQL editor).
-- Safe to re-run.
--
-- Model (sample approved by David 2026-12-29):
--   * 'tutor_mentor' is a front-door MAIN account type for people who are
--     not students, schools or centres: they register to teach/guide.
--   * Tutor/Mentor is ALSO an add-on role: tutor_profiles (015) and
--     mentor_profiles (003) rows stack on ANY main account
--     (Student + Tutor, School + Tutor, CBT Centre + Mentor).
--   * Account creation/conversion stays automatic/immediate; public
--     Tutor/Mentor listing still needs EduBridge approval (pending ->
--     approved by admin/owner only; applicants can never self-approve).
--   * Turning a role off sets it 'suspended' (hidden publicly) without
--     deleting the account or its bookings/classes; resubmitting sets it
--     back to 'pending' for fresh approval.

-- 1) Allow the new main account type.
alter table public.profiles drop constraint if exists profiles_account_type_check;
alter table public.profiles add constraint profiles_account_type_check
  check (account_type in ('student','school','cbt_centre','cyber_cafe',
                          'computer_training','tutorial','tutor_mentor','owner'));

-- 2) Mentors gain a 'suspended' (turned-off) state, like tutors already have.
alter table public.mentor_profiles drop constraint if exists mentor_profiles_status_check;
alter table public.mentor_profiles add constraint mentor_profiles_status_check
  check (status in ('pending','approved','rejected','suspended'));

-- 3) Owners may move their own tutor/mentor profile to pending (apply /
--    resubmit) or suspended (turn off), never to approved, and never
--    self-verify. Admin/owner approval path is unchanged.
drop policy if exists "update tutor" on public.tutor_profiles;
create policy "update tutor" on public.tutor_profiles for update to authenticated
  using (user_id=auth.uid() or public.is_eb_admin())
  with check (public.is_eb_admin()
              or (user_id=auth.uid() and status in ('pending','suspended')
                  and not is_verified));

drop policy if exists "update mentor" on public.mentor_profiles;
create policy "update mentor" on public.mentor_profiles for update to authenticated
  using (user_id=auth.uid() or public.is_eb_admin())
  with check (public.is_eb_admin()
              or (user_id=auth.uid() and status in ('pending','suspended')
                  and not is_verified));

-- Verify (optional):
-- select account_type, count(*) from public.profiles group by account_type;
-- select status, count(*) from public.tutor_profiles group by status;
-- select status, count(*) from public.mentor_profiles group by status;
