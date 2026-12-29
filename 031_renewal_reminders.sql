-- 031: renewal reminders (7 / 3 / 1 days before expiry).
-- Run in Supabase project owzgoqtufacvtsofswdu (edubridge) SQL Editor.
-- Server (service role, Vercel Cron /api/cron/renewal-reminders) only;
-- no client policies. One row per reminder actually claimed, so daily
-- cron runs never repeat a stage; a renewal moves expiry_at, which
-- starts a fresh 7/3/1 cycle automatically.
create table if not exists public.renewal_reminders_sent (
  id uuid primary key default gen_random_uuid(),
  subject_key text not null,        -- 'user:<uuid>' or 'licence:<uuid>'
  expiry_at timestamptz not null,   -- the premium_until / expires_at reminded about
  stage int not null check (stage in (7, 3, 1)),
  channel text not null check (channel in ('inapp', 'email')),
  sent_at timestamptz not null default now(),
  unique (subject_key, expiry_at, stage, channel)
);
create index if not exists idx_renewal_reminders_subject
  on public.renewal_reminders_sent(subject_key, sent_at desc);
alter table public.renewal_reminders_sent enable row level security;
revoke all on public.renewal_reminders_sent from public, anon, authenticated;

-- Allow the in-app reminder rows in the existing notifications table.
do $$
declare c text;
begin
  select conname into c from pg_constraint
   where conrelid = 'public.notifications'::regclass
     and contype = 'c' and pg_get_constraintdef(oid) like '%type%';
  if c is not null then
    execute format('alter table public.notifications drop constraint %I', c);
  end if;
end $$;
alter table public.notifications add constraint notifications_type_check
  check (type in ('mention','answer','connect_request','connect_accepted',
                  'mentor_request','mentor_accepted','campus_comment',
                  'update_match','renewal'));
-- verify:
-- select count(*) from public.renewal_reminders_sent;
