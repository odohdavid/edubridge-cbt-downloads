-- EduBridge migration 044 — Tutor/Mentor connection payments (David 2026-12-31)
-- Student: ₦1,000 ONCE per new tutor/mentor connection; repeat sessions
-- with same provider have no EduBridge request fee.
-- Tutor/mentor: first distinct student free; then ₦1,000 once per new
-- distinct student before accepting; repeat same student free.
-- Decline/cancel before acceptance: student ₦1,000 refund pending and
-- connection removed, so a later new request pays again.
-- Safe to re-run after 043. Supabase project owzgoqtufacvtsofswdu.
create extension if not exists pgcrypto;

alter table public.tutor_bookings alter column student_amount_ngn set default 1000;
alter table public.mentor_requests alter column student_amount_ngn set default 1000;
alter table public.tutor_bookings drop constraint if exists tutor_bookings_student_pay_check;
alter table public.tutor_bookings add constraint tutor_bookings_student_pay_check
  check (student_payment_status in ('unpaid','paid','failed','refund_pending','refunded','waived_legacy','free_repeat_connection')
     and provider_payment_status in ('not_required','required_unpaid','paid','failed','refund_pending','refunded','free_first_student','free_repeat_student')
     and refund_status in ('none','refund_pending','refunded','not_eligible'));
alter table public.mentor_requests drop constraint if exists mentor_requests_student_pay_check;
alter table public.mentor_requests add constraint mentor_requests_student_pay_check
  check (student_payment_status in ('unpaid','paid','failed','refund_pending','refunded','waived_legacy','free_repeat_connection')
     and provider_payment_status in ('not_required','required_unpaid','paid','failed','refund_pending','refunded','free_first_student','free_repeat_student')
     and refund_status in ('none','refund_pending','refunded','not_eligible'));
-- Allow new ₦1,000 and historical ₦2,000 payments.
do $$ declare c record; begin
  for c in select conname from pg_constraint
    where conrelid='public.session_payments'::regclass and contype='c'
      and pg_get_constraintdef(oid) ilike '%amount_ngn%'
  loop execute 'alter table public.session_payments drop constraint '||quote_ident(c.conname); end loop;
end $$;
alter table public.session_payments add constraint session_payments_amount_ngn_check
  check (amount_ngn in (1000,2000));

create table if not exists public.student_provider_connections (
  provider_id uuid not null references auth.users(id) on delete cascade,
  student_id uuid not null references auth.users(id) on delete cascade,
  first_request_kind text not null check (first_request_kind in ('tutor','mentor')),
  first_request_id uuid,
  fee_status text not null check (fee_status in ('paid','legacy')),
  payment_id uuid references public.session_payments(id) on delete set null,
  established_at timestamptz not null default now(),
  created_at timestamptz not null default now(),
  primary key (provider_id, student_id),
  check (provider_id <> student_id)
);
alter table public.student_provider_connections enable row level security;
drop policy if exists "read own student provider connections" on public.student_provider_connections;
create policy "read own student provider connections" on public.student_provider_connections
  for select to authenticated
  using (provider_id=auth.uid() or student_id=auth.uid() or public.is_eb_admin());
revoke insert, update, delete on public.student_provider_connections from anon, authenticated;

-- Existing accepted/completed connections are repeat-free.
insert into public.student_provider_connections
  (provider_id,student_id,first_request_kind,first_request_id,fee_status,established_at)
select tutor_id,student_id,'tutor',(array_agg(id order by created_at))[1],'legacy',min(created_at)
from public.tutor_bookings where status in ('accepted','completed')
group by tutor_id,student_id on conflict do nothing;
insert into public.student_provider_connections
  (provider_id,student_id,first_request_kind,first_request_id,fee_status,established_at)
select mentor_id,student_id,'mentor',(array_agg(id order by created_at))[1],'legacy',min(created_at)
from public.mentor_requests where status in ('accepted','completed')
group by mentor_id,student_id on conflict do nothing;
insert into public.student_provider_connections
  (provider_id,student_id,first_request_kind,first_request_id,fee_status,established_at)
select provider_id,student_id,first_request_kind,first_request_id,'legacy',coalesce(accepted_at,created_at)
from public.provider_student_entitlements
where fee_status in ('free_first','paid','legacy') and accepted_at is not null
on conflict do nothing;

-- Reprice unpaid/required requests; abandon stale ₦2,000 checkout attempts.
update public.tutor_bookings set student_amount_ngn=1000
 where status='pending_payment' and student_payment_status='unpaid';
update public.mentor_requests set student_amount_ngn=1000
 where status='pending_payment' and student_payment_status='unpaid';
update public.tutor_bookings set provider_amount_ngn=1000
 where status='pending' and provider_payment_status='required_unpaid';
update public.mentor_requests set provider_amount_ngn=1000
 where status='pending' and provider_payment_status='required_unpaid';
update public.session_payments set status='abandoned',updated_at=now()
 where status='pending' and amount_ngn=2000;

create or replace function public.session_student_quote(p_provider uuid, p_student uuid)
returns jsonb language plpgsql security definer set search_path=public as $$
declare c record;
begin
  select * into c from public.student_provider_connections
   where provider_id=p_provider and student_id=p_student;
  if c.provider_id is not null then
    return jsonb_build_object('already_connected',true,'fee_required',false,
      'fee_status','free_repeat_connection','amount_ngn',0);
  end if;
  return jsonb_build_object('already_connected',false,'fee_required',true,
    'fee_status','required_unpaid','amount_ngn',1000);
end $$;

create or replace function public.trg_tutor_booking_notify() returns trigger
language plpgsql security definer set search_path=public as $$
begin
  if (tg_op='UPDATE' and new.status='pending' and old.status='pending_payment') or (tg_op='INSERT' and new.status='pending' and new.student_payment_status='free_repeat_connection') then
    perform public.notify_user(new.tutor_id,new.student_id,'tutor_request',
      'Paid tutoring session request',
      left(coalesce(new.subject,'Tutoring')||case when new.student_payment_status='free_repeat_connection' then ' — repeat student, no EduBridge request fee. Accept or decline in Tutors.' else ' — student paid ₦1,000 connection fee. Accept or decline in Tutors.' end,300),
      '#/connect/tutors-bookings');
  elsif tg_op='UPDATE' and new.status='accepted' and old.status<>'accepted' then
    perform public.notify_user(new.student_id,new.tutor_id,'tutor_accepted',
      'Tutoring session accepted','Your tutor accepted your paid session request.',
      '#/connect/tutors-bookings');
  elsif tg_op='UPDATE' and new.status in ('declined','cancelled')
        and old.status not in ('declined','cancelled') then
    perform public.notify_user(new.student_id,new.tutor_id,'session_refund',
      'Tutoring session '||new.status,
      case when new.refund_status='refund_pending'
        then 'Your ₦1,000 student session fee is marked refund pending to your original payment method.'
        else 'Your tutoring session request was '||new.status||'.' end,
      '#/connect/tutors-bookings');
  end if; return new; end $$;

create or replace function public.trg_mentor_req_notify() returns trigger
language plpgsql security definer set search_path=public as $$
begin
  if (tg_op='UPDATE' and new.status='pending' and old.status='pending_payment') or (tg_op='INSERT' and new.status='pending' and new.student_payment_status='free_repeat_connection') then
    perform public.notify_user(new.mentor_id,new.student_id,'mentor_request',
      'Paid mentorship session request',
      left(case when new.student_payment_status='free_repeat_connection' then 'A repeat student requested your mentorship — no EduBridge request fee.' else coalesce(new.message,'A student paid ₦1,000 connection fee and requested your mentorship.') end,300),
      '#/connect/mentors-requests');
  elsif tg_op='UPDATE' and new.status='accepted' and old.status<>'accepted' then
    perform public.notify_user(new.student_id,new.mentor_id,'mentor_accepted',
      'Mentorship session accepted','Your mentor accepted your paid session request.',
      '#/connect/mentors');
  elsif tg_op='UPDATE' and new.status in ('declined','cancelled')
        and old.status not in ('declined','cancelled') then
    perform public.notify_user(new.student_id,new.mentor_id,'session_refund',
      'Mentorship session '||new.status,
      case when new.refund_status='refund_pending'
        then 'Your ₦1,000 student session fee is marked refund pending to your original payment method.'
        else 'Your mentorship session request was '||new.status||'.' end,
      '#/connect/mentors');
  end if; return new; end $$;

-- ---------- service-only RPCs ----------
create or replace function public.session_provider_quote(p_provider uuid, p_student uuid)
returns jsonb language plpgsql security definer set search_path=public as $$
declare e record; n int;
begin
  select * into e from public.provider_student_entitlements
   where provider_id=p_provider and student_id=p_student;
  select count(*) into n from public.provider_student_entitlements
   where provider_id=p_provider and fee_status in ('free_first','paid','legacy');
  if e.provider_id is not null then
    return jsonb_build_object('distinct_student_count',n,
      'already_entitled',e.fee_status in ('free_first','paid','legacy'),
      'fee_required',e.fee_status='pending_fee',
      'fee_status',e.fee_status,
      'distinct_student_number',e.distinct_student_number,'amount_ngn',
      case when e.fee_status='pending_fee' then 1000 else 0 end);
  end if;
  return jsonb_build_object('distinct_student_count',n,
    'already_entitled',false,'fee_required',n>=1,
    'fee_status',case when n>=1 then 'required_unpaid' else 'free_first' end,
    'distinct_student_number',n+1,'amount_ngn',case when n>=1 then 1000 else 0 end);
end $$;

create or replace function public.session_accept_request(
  p_kind text, p_request uuid, p_provider uuid)
returns jsonb language plpgsql security definer set search_path=public as $$
declare r record; q jsonb; n int; was_entitled boolean;
begin
  perform pg_advisory_xact_lock(hashtext('eb-session-provider:'||p_provider::text));
  if p_kind='tutor' then
    select id,student_id,tutor_id as provider_id,status,student_payment_status,
           provider_payment_status into r
      from public.tutor_bookings where id=p_request for update;
  elsif p_kind='mentor' then
    select id,student_id,mentor_id as provider_id,status,student_payment_status,
           provider_payment_status into r
      from public.mentor_requests where id=p_request for update;
  else return jsonb_build_object('ok',false,'error','Invalid session kind.'); end if;
  if r.id is null then return jsonb_build_object('ok',false,'error','Session request not found.'); end if;
  if r.provider_id<>p_provider then return jsonb_build_object('ok',false,'error','Only the tutor/mentor can accept this session.'); end if;
  if r.status='accepted' then return jsonb_build_object('ok',true,'status','accepted','already',true); end if;
  if r.status<>'pending' then return jsonb_build_object('ok',false,'error','This session is not awaiting acceptance.','status',r.status); end if;
  if r.student_payment_status not in ('paid','waived_legacy','free_repeat_connection') then
    return jsonb_build_object('ok',false,'error','Student session payment is not verified yet.'); end if;
  q := public.session_provider_quote(p_provider,r.student_id);
  if coalesce((q->>'fee_required')::boolean,false) then
    n := (q->>'distinct_student_number')::int;
    insert into public.provider_student_entitlements
      (provider_id,student_id,first_request_kind,first_request_id,
       distinct_student_number,fee_status)
    values (p_provider,r.student_id,p_kind,p_request,n,'pending_fee')
    on conflict (provider_id,student_id) do update
      set fee_status='pending_fee',updated_at=now()
      where public.provider_student_entitlements.fee_status='pending_fee';
    if p_kind='tutor' then
      update public.tutor_bookings set provider_payment_status='required_unpaid',
        provider_amount_ngn=1000,provider_distinct_student_number=n,updated_at=now()
       where id=p_request;
    else
      update public.mentor_requests set provider_payment_status='required_unpaid',
        provider_amount_ngn=1000,provider_distinct_student_number=n,updated_at=now()
       where id=p_request;
    end if;
    return jsonb_build_object('ok',false,'payment_required',true,'amount_ngn',1000,
      'distinct_student_number',n,'student_id',r.student_id,
      'error','Pay ₦1,000 to accept this new distinct student. Your first distinct student was free; repeat sessions with this student will not charge you again.');
  end if;
  n := (q->>'distinct_student_number')::int;
  was_entitled := coalesce((q->>'already_entitled')::boolean,false);
  insert into public.provider_student_entitlements
    (provider_id,student_id,first_request_kind,first_request_id,
     distinct_student_number,fee_status,accepted_at)
  values (p_provider,r.student_id,p_kind,p_request,n,
          case when n=1 then 'free_first' else 'paid' end,now())
  on conflict (provider_id,student_id) do update
    set accepted_at=coalesce(public.provider_student_entitlements.accepted_at,now()),
        updated_at=now();
  if p_kind='tutor' then
    update public.tutor_bookings set status='accepted',accepted_at=now(),
      provider_payment_status=case when provider_payment_status='paid' then 'paid' when was_entitled then 'free_repeat_student' else 'free_first_student' end,
      provider_amount_ngn=case when provider_payment_status='paid' then 1000 else 0 end,
      provider_distinct_student_number=n,updated_at=now() where id=p_request;
  else
    update public.mentor_requests set status='accepted',accepted_at=now(),
      provider_payment_status=case when provider_payment_status='paid' then 'paid' when was_entitled then 'free_repeat_student' else 'free_first_student' end,
      provider_amount_ngn=case when provider_payment_status='paid' then 1000 else 0 end,
      provider_distinct_student_number=n,updated_at=now() where id=p_request;
  end if;
  insert into public.student_provider_connections
    (provider_id,student_id,first_request_kind,first_request_id,fee_status,established_at)
  values (p_provider,r.student_id,p_kind,p_request,
          case when r.student_payment_status='paid' then 'paid' else 'legacy' end,now())
  on conflict (provider_id,student_id) do nothing;
  return jsonb_build_object('ok',true,'status','accepted',
    'distinct_student_number',n,'provider_fee_ngn',0,
    'first_distinct_student',not was_entitled and n=1,
    'repeat_student',was_entitled);
end $$;

create or replace function public.session_mark_payment_paid(
  p_reference text, p_tx_id text, p_amount int)
returns jsonb language plpgsql security definer set search_path=public as $$
declare pay record; q jsonb;
begin
  select * into pay from public.session_payments
   where reference=p_reference for update;
  if pay.id is null then return jsonb_build_object('ok',false,'error','Payment reference not found.'); end if;
  if p_amount < pay.amount_ngn then return jsonb_build_object('ok',false,'error','Amount mismatch.'); end if;
  if pay.status='paid' then
    return jsonb_build_object('ok',true,'already',true,'request_kind',pay.request_kind,
      'request_id',pay.request_id,'payer_role',pay.payer_role);
  end if;
  if pay.status in ('refund_pending','refunded') then
    return jsonb_build_object('ok',false,'error','Payment is held for refund/review.'); end if;
  update public.session_payments set status='paid',provider_tx_id=p_tx_id,
    paid_at=now(),updated_at=now() where id=pay.id;
  if pay.payer_role='student' then
    q := public.session_provider_quote(pay.provider_id,pay.student_id);
    if pay.request_kind='tutor' then
      update public.tutor_bookings set status='pending',
        student_payment_status='paid',student_paid_at=now(),
        provider_payment_status=case when (q->>'fee_required')::boolean
          then 'required_unpaid' else 'not_required' end,
        provider_amount_ngn=case when (q->>'fee_required')::boolean then 1000 else 0 end,
        provider_distinct_student_number=(q->>'distinct_student_number')::int,
        updated_at=now()
       where id=pay.request_id and status='pending_payment';
    else
      update public.mentor_requests set status='pending',
        student_payment_status='paid',student_paid_at=now(),
        provider_payment_status=case when (q->>'fee_required')::boolean
          then 'required_unpaid' else 'not_required' end,
        provider_amount_ngn=case when (q->>'fee_required')::boolean then 1000 else 0 end,
        provider_distinct_student_number=(q->>'distinct_student_number')::int,
        updated_at=now()
       where id=pay.request_id and status='pending_payment';
    end if;
    insert into public.student_provider_connections
      (provider_id,student_id,first_request_kind,first_request_id,fee_status,payment_id,established_at)
    values (pay.provider_id,pay.student_id,pay.request_kind,pay.request_id,'paid',pay.id,now())
    on conflict (provider_id,student_id) do nothing;
    perform public.notify_user(pay.student_id,null,'session_payment',
      'Session request paid','Your ₦1,000 session request payment is verified. The tutor/mentor can now accept or decline.',
      case when pay.request_kind='tutor' then '#/connect/tutors-bookings' else '#/connect/mentors' end);
    return jsonb_build_object('ok',true,'request_kind',pay.request_kind,
      'request_id',pay.request_id,'payer_role','student','status','pending',
      'provider_fee_required',coalesce((q->>'fee_required')::boolean,false));
  end if;
  -- Provider fee paid: entitle this distinct student and accept atomically.
  insert into public.provider_student_entitlements
    (provider_id,student_id,first_request_kind,first_request_id,
     distinct_student_number,fee_status,payment_id,accepted_at)
  values (pay.provider_id,pay.student_id,pay.request_kind,pay.request_id,
    coalesce((select provider_distinct_student_number from public.tutor_bookings
               where pay.request_kind='tutor' and id=pay.request_id),
             (select provider_distinct_student_number from public.mentor_requests
               where pay.request_kind='mentor' and id=pay.request_id),2),
    'paid',pay.id,now())
  on conflict (provider_id,student_id) do update
    set fee_status='paid',payment_id=pay.id,accepted_at=now(),updated_at=now();
  if pay.request_kind='tutor' then
    update public.tutor_bookings set status='accepted',accepted_at=now(),
      provider_payment_status='paid',provider_paid_at=now(),updated_at=now()
     where id=pay.request_id and status='pending';
  else
    update public.mentor_requests set status='accepted',accepted_at=now(),
      provider_payment_status='paid',provider_paid_at=now(),updated_at=now()
     where id=pay.request_id and status='pending';
  end if;
  insert into public.student_provider_connections
    (provider_id,student_id,first_request_kind,first_request_id,fee_status,payment_id,established_at)
  values (pay.provider_id,pay.student_id,pay.request_kind,pay.request_id,'paid',pay.id,now())
  on conflict (provider_id,student_id) do nothing;
  perform public.notify_user(pay.provider_id,null,'session_payment',
    'Session accepted','Your ₦1,000 acceptance payment is verified and the session is accepted. Repeat sessions with this student will not charge you again.',
    case when pay.request_kind='tutor' then '#/connect/tutors-bookings' else '#/connect/mentors-requests' end);
  return jsonb_build_object('ok',true,'request_kind',pay.request_kind,
    'request_id',pay.request_id,'payer_role','provider','status','accepted');
end $$;

create or replace function public.session_close_request(
  p_kind text, p_request uuid, p_actor uuid, p_new_status text)
returns jsonb language plpgsql security definer set search_path=public as $$
declare r record; refund boolean := false;
begin
  if p_new_status not in ('declined','cancelled','completed') then
    return jsonb_build_object('ok',false,'error','Invalid session status.'); end if;
  if p_kind='tutor' then
    select id,student_id,tutor_id as provider_id,status,student_payment_status,
           provider_payment_status into r
      from public.tutor_bookings where id=p_request for update;
  elsif p_kind='mentor' then
    select id,student_id,mentor_id as provider_id,status,student_payment_status,
           provider_payment_status into r
      from public.mentor_requests where id=p_request for update;
  else return jsonb_build_object('ok',false,'error','Invalid session kind.'); end if;
  if r.id is null then return jsonb_build_object('ok',false,'error','Session request not found.'); end if;
  if p_new_status='declined' and p_actor<>r.provider_id then
    return jsonb_build_object('ok',false,'error','Only the tutor/mentor can decline.'); end if;
  if p_new_status='completed' and p_actor<>r.provider_id then
    return jsonb_build_object('ok',false,'error','Only the tutor/mentor can complete.'); end if;
  if p_new_status='cancelled' and p_actor not in (r.student_id,r.provider_id) then
    return jsonb_build_object('ok',false,'error','Only the student or tutor/mentor can cancel.'); end if;
  if p_new_status='completed' and r.status<>'accepted' then
    return jsonb_build_object('ok',false,'error','Only an accepted session can be completed.'); end if;
  if p_new_status in ('declined','cancelled')
     and r.status not in ('pending_payment','pending','accepted') then
    return jsonb_build_object('ok',false,'error','This session is already closed.','status',r.status); end if;
  refund := p_new_status in ('declined','cancelled')
            and r.status in ('pending_payment','pending')
            and r.student_payment_status='paid';
  if p_kind='tutor' then
    update public.tutor_bookings set status=p_new_status,updated_at=now(),
      refund_status=case when refund then 'refund_pending'
                         when p_new_status='cancelled' and r.status='accepted'
                         then 'not_eligible' else refund_status end,
      student_payment_status=case when refund then 'refund_pending'
                                  else student_payment_status end
     where id=p_request;
  else
    update public.mentor_requests set status=p_new_status,updated_at=now(),
      refund_status=case when refund then 'refund_pending'
                         when p_new_status='cancelled' and r.status='accepted'
                         then 'not_eligible' else refund_status end,
      student_payment_status=case when refund then 'refund_pending'
                                  else student_payment_status end
     where id=p_request;
  end if;
  if refund then
    update public.session_payments set status='refund_pending',
      refund_requested_at=now(),updated_at=now()
     where request_kind=p_kind and request_id=p_request
       and payer_role='student' and status='paid';
  end if;
  if refund then
    delete from public.student_provider_connections
     where provider_id=r.provider_id and student_id=r.student_id
       and first_request_id=p_request and fee_status='paid';
  end if;
  delete from public.provider_student_entitlements
   where provider_id=r.provider_id and student_id=r.student_id
     and fee_status='pending_fee' and first_request_id=p_request;
  return jsonb_build_object('ok',true,'status',p_new_status,
    'refund_pending',refund);
end $$;


revoke all on function public.session_student_quote(uuid,uuid) from public, anon, authenticated;
revoke all on function public.session_provider_quote(uuid,uuid) from public, anon, authenticated;
revoke all on function public.session_accept_request(text,uuid,uuid) from public, anon, authenticated;
revoke all on function public.session_mark_payment_paid(text,text,int) from public, anon, authenticated;
revoke all on function public.session_close_request(text,uuid,uuid,text) from public, anon, authenticated;
grant execute on function public.session_student_quote(uuid,uuid) to service_role;
grant execute on function public.session_provider_quote(uuid,uuid) to service_role;
grant execute on function public.session_accept_request(text,uuid,uuid) to service_role;
grant execute on function public.session_mark_payment_paid(text,text,int) to service_role;
grant execute on function public.session_close_request(text,uuid,uuid,text) to service_role;
-- Verify:
-- select count(*) from public.student_provider_connections;
-- select payer_role,status,amount_ngn,count(*) from public.session_payments group by 1,2,3;
