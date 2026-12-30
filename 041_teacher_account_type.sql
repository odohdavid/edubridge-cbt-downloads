-- EduBridge Teacher account type (David 2026-12-30).
-- Signup clarity: teachers sign up as Teacher, then join ONE school in
-- Teacher Portal (search name / EB-SCH number / invite code), pending
-- school-admin approval. Idempotent. Apply AFTER 040.
-- Existing guards already: only student/owner get EB-STU + stream
-- (035 strips student_stream for non-students), only school/centre get
-- EB-SCH/EB-CTR (036). Teacher gets none of those.
alter table public.profiles
  drop constraint if exists profiles_account_type_check;
alter table public.profiles
  add constraint profiles_account_type_check
  check (account_type in ('student','teacher','school','cbt_centre',
    'cyber_cafe','computer_training','tutorial','tutor_mentor','owner'));
-- Safety: a teacher profile must never carry a student stream.
update public.profiles set student_stream = null
 where account_type = 'teacher' and student_stream is not null;
-- Verify (optional):
-- select account_type, count(*) from public.profiles group by 1 order by 1;
