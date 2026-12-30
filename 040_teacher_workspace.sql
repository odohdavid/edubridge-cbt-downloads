-- EduBridge Teacher Management & Academic Workspace (David 2026-12-30).
-- Expands migration 039. Idempotent. Apply AFTER 039.
-- Cloud teacher workspace; LAN server remains exam delivery only.
create extension if not exists pgcrypto;

alter table public.teacher_portal_schools
 add column if not exists settings jsonb not null default
 '{"attendanceMode":"day","attendanceEditDays":7,"assessment":[{"key":"ca","label":"CA","max":40},{"key":"exam","label":"Examination","max":60}],"session":"","term":"First Term","cbtAccess":true}'::jsonb;

alter table public.teacher_memberships
 add column if not exists photo_url text,
 add column if not exists teacher_code text,
 add column if not exists qualification text,
 add column if not exists designation text,
 add column if not exists email_verified boolean not null default false;
-- Unique teacher ID per school when set.
create unique index if not exists teacher_memberships_code_idx
 on public.teacher_memberships(school_id,teacher_code)
 where teacher_code is not null and teacher_code<>'';
-- Allow rejected status.
alter table public.teacher_memberships
 drop constraint if exists teacher_memberships_status_check;
alter table public.teacher_memberships
 add constraint teacher_memberships_status_check
 check (status in ('pending','approved','rejected','suspended','removed'));

alter table public.teacher_invites
 add column if not exists status text not null default 'active',
 add column if not exists resent_count int not null default 0,
 add column if not exists email_queued boolean not null default false;

alter table public.teacher_attendance
 add column if not exists mode text not null default 'day'
  check (mode in ('day','lesson')),
 add column if not exists period text not null default '',
 add column if not exists explanations jsonb not null default '{}'::jsonb,
 add column if not exists status text not null default 'draft'
  check (status in ('draft','submitted','reviewed'));
alter table public.teacher_attendance
 drop constraint if exists teacher_attendance_school_id_class_name_date_key;
create unique index if not exists teacher_attendance_unique_idx
 on public.teacher_attendance(school_id,class_name,date,mode,period);

alter table public.teacher_results
 add column if not exists components jsonb not null default '[]'::jsonb,
 add column if not exists locked boolean not null default false;

-- Generic academic workspace records. Kinds: timetable, lesson_plan,
-- assignment, submission, resource, message, notification,
-- access_request, parent_link, email_invite_queue.
create table if not exists public.teacher_workspace_records(
 id uuid primary key default gen_random_uuid(),
 school_id uuid references public.teacher_portal_schools(id) on delete cascade,
 teacher_id uuid references auth.users(id) on delete set null,
 author_id uuid references auth.users(id) on delete set null,
 kind text not null,
 class_name text, subject text, title text,
 body jsonb not null default '{}'::jsonb,
 status text not null default 'active',
 created_at timestamptz not null default now(),
 updated_at timestamptz not null default now());
create index if not exists teacher_workspace_school_idx
 on public.teacher_workspace_records(school_id,kind,created_at desc);
create index if not exists teacher_workspace_teacher_idx
 on public.teacher_workspace_records(teacher_id,kind,created_at desc);

alter table public.teacher_workspace_records enable row level security;
revoke all on public.teacher_workspace_records from anon,authenticated;
-- No policies: service-role API only, RBAC checked per action in api/_teacher.js.

-- Verify (optional):
-- select count(*) from public.teacher_workspace_records;
-- select status,count(*) from public.teacher_memberships group by status;
