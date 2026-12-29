-- 030: failed/abandoned payment events for Owner analytics.
-- Run in Supabase project owzgoqtufacvtsofswdu (edubridge) SQL Editor.
-- Server (service role) inserts only; no client policies.
create table if not exists public.payment_events (
  id uuid primary key default gen_random_uuid(),
  reference text not null,
  provider text,
  kind text,               -- student/centre/school or bill category
  status text not null check (status in
    ('failed','abandoned','refund_pending','amount_mismatch','verify_failed')),
  amount_ngn int,
  buyer_email text,
  reason text,
  demo boolean not null default false,
  created_at timestamptz not null default now(),
  unique (reference, status, provider)
);
create index if not exists idx_payment_events_created
  on public.payment_events(created_at desc);
create index if not exists idx_payment_events_status
  on public.payment_events(status, created_at desc);
alter table public.payment_events enable row level security;
revoke all on public.payment_events from public, anon, authenticated;
-- verify:
-- select count(*) from public.payment_events;
