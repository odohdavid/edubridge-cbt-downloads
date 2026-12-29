-- EduBridge School / CBT Centre demo enquiry leads (029).
-- Run in edubridge Supabase project owzgoqtufacvtsofswdu. Safe to re-run.
-- Public form submits through server API (service role); Owner reads/updates
-- through /api/owner/overview after JWT + Owner/Admin verification.
create extension if not exists pgcrypto;

create table if not exists public.demo_enquiries (
  id uuid primary key default gen_random_uuid(),
  kind text not null check (kind in ('school','centre')),
  organisation_name text not null check (char_length(organisation_name) between 2 and 160),
  contact_name text not null check (char_length(contact_name) between 2 and 120),
  contact_role text,
  phone_whatsapp text not null check (char_length(phone_whatsapp) between 7 and 24),
  email text,
  town text,
  state text,
  size_count int check (size_count is null or size_count between 1 and 100000),
  preferred_time text,
  message text check (message is null or char_length(message) <= 2000),
  source_page text,
  status text not null default 'new'
    check (status in ('new','contacted','demo_booked','converted','closed')),
  owner_note text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists idx_demo_enquiries_status_created
  on public.demo_enquiries(status, created_at desc);
create index if not exists idx_demo_enquiries_kind_created
  on public.demo_enquiries(kind, created_at desc);
alter table public.demo_enquiries enable row level security;
-- No client policies: service-role API only, so leads stay private.
revoke all on public.demo_enquiries from anon, authenticated;
