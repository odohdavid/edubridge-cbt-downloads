-- EduBridge School Pro Teacher Portal (David 2026-12-30). Idempotent.
-- Teacher landing page on website/phone; school admin desktop stays admin-only.
-- One teacher = one school. All access through server API (service role)
-- with school/assignment checks; no direct anon/authenticated table access,
-- so a teacher can never read another school's or class's records.
create extension if not exists pgcrypto;

-- Directory of registered schools teachers can search/select (200+ schools).
create table if not exists public.teacher_portal_schools(
 id uuid primary key default gen_random_uuid(),
 owner_id uuid not null unique references auth.users(id) on delete cascade,
 name text not null,
 school_reg_number text,
 state text,
 logo_url text,
 ca_max int not null default 40 check (ca_max between 0 and 100),
 exam_max int not null default 60 check (exam_max between 0 and 100),
 created_at timestamptz not null default now(),
 updated_at timestamptz not null default now());
create index if not exists teacher_portal_schools_name_idx
 on public.teacher_portal_schools(lower(name));

-- Backfill directory from existing school accounts.
insert into public.teacher_portal_schools(owner_id,name,school_reg_number)
select p.id, coalesce(nullif(trim(p.organisation_name),''),'Registered school'),
 p.school_reg_number
from public.profiles p where p.account_type='school'
on conflict(owner_id) do nothing;

create table if not exists public.teacher_invites(
 id uuid primary key default gen_random_uuid(),
 school_id uuid not null references public.teacher_portal_schools(id) on delete cascade,
 code text not null unique,
 email text,
 classes jsonb not null default '[]'::jsonb,
 subjects jsonb not null default '[]'::jsonb,
 used_by uuid references auth.users(id) on delete set null,
 expires_at timestamptz not null default (now()+interval '30 days'),
 created_at timestamptz not null default now());

-- One teacher, one school: teacher_id is unique.
create table if not exists public.teacher_memberships(
 id uuid primary key default gen_random_uuid(),
 teacher_id uuid not null unique references auth.users(id) on delete cascade,
 school_id uuid not null references public.teacher_portal_schools(id) on delete cascade,
 status text not null default 'pending'
  check (status in ('pending','approved','suspended','removed')),
 full_name text, email text, phone text,
 assignments jsonb not null default '[]'::jsonb, -- [{className,subject}]
 permissions jsonb not null default '{"questions":true,"attendance":true,"results":true}'::jsonb,
 invite_code text,
 approved_by uuid, approved_at timestamptz,
 created_at timestamptz not null default now(),
 updated_at timestamptz not null default now());
create index if not exists teacher_memberships_school_idx
 on public.teacher_memberships(school_id,status);

create table if not exists public.teacher_questions(
 id uuid primary key default gen_random_uuid(),
 school_id uuid not null references public.teacher_portal_schools(id) on delete cascade,
 teacher_id uuid not null references auth.users(id) on delete cascade,
 class_name text not null, subject text not null,
 exam_type text, term text, session text,
 qtype text not null default 'mcq' check (qtype in ('mcq','tf','fill','theory','essay')),
 text text not null, options jsonb not null default '[]'::jsonb,
 correct int, answer_text text, marks numeric not null default 1,
 topic text, source text not null default 'set' check (source in ('set','upload')),
 status text not null default 'pending'
  check (status in ('pending','approved','rejected')),
 reviewed_by uuid, reviewed_at timestamptz,
 created_at timestamptz not null default now());
create index if not exists teacher_questions_school_idx
 on public.teacher_questions(school_id,status,subject);

create table if not exists public.teacher_attendance(
 id uuid primary key default gen_random_uuid(),
 school_id uuid not null references public.teacher_portal_schools(id) on delete cascade,
 teacher_id uuid not null references auth.users(id) on delete cascade,
 class_name text not null, date date not null,
 records jsonb not null default '{}'::jsonb, -- {studentKey:'P'|'L'|'A'}
 updated_at timestamptz not null default now(),
 unique(school_id,class_name,date));

create table if not exists public.teacher_results(
 id uuid primary key default gen_random_uuid(),
 school_id uuid not null references public.teacher_portal_schools(id) on delete cascade,
 teacher_id uuid not null references auth.users(id) on delete cascade,
 class_name text not null, subject text not null,
 term text, session text,
 ca_max int not null default 40, exam_max int not null default 60,
 rows jsonb not null default '[]'::jsonb, -- [{student,adm,ca,exam,comment}]
 teacher_comment text, principal_comment text,
 status text not null default 'draft'
  check (status in ('draft','submitted','approved','published','rejected')),
 reviewed_by uuid, reviewed_at timestamptz,
 created_at timestamptz not null default now(),
 updated_at timestamptz not null default now(),
 unique(school_id,class_name,subject,term,session));
create index if not exists teacher_results_school_idx
 on public.teacher_results(school_id,status);

create table if not exists public.teacher_activity(
 id uuid primary key default gen_random_uuid(),
 school_id uuid references public.teacher_portal_schools(id) on delete cascade,
 teacher_id uuid, action text not null, detail text,
 created_at timestamptz not null default now());
create index if not exists teacher_activity_school_idx
 on public.teacher_activity(school_id,created_at desc);

alter table public.teacher_portal_schools enable row level security;
alter table public.teacher_invites enable row level security;
alter table public.teacher_memberships enable row level security;
alter table public.teacher_questions enable row level security;
alter table public.teacher_attendance enable row level security;
alter table public.teacher_results enable row level security;
alter table public.teacher_activity enable row level security;
-- No policies: service-role API only (same pattern as Computer Licence 037).
revoke all on public.teacher_portal_schools,public.teacher_invites,
 public.teacher_memberships,public.teacher_questions,public.teacher_attendance,
 public.teacher_results,public.teacher_activity from anon,authenticated;

-- Verify (optional):
-- select count(*) from public.teacher_portal_schools;
-- select status,count(*) from public.teacher_memberships group by status;
