-- 024 School (EBSC) in licence admin stats: ₦500/student/yr, min ₦50,000.
create or replace function public.licence_admin_stats()
returns jsonb language plpgsql stable security definer set search_path=public as $$
declare v jsonb;
begin
  if not public.is_eb_admin() then
    return jsonb_build_object('ok',false,'code','admin_only','error','Admin only.'); end if;
  with base as (
    select k.*,
      case when k.status='revoked' then 'revoked'
           when k.status='active' and k.expires_at <= now() then 'expired'
           else k.status end as effective_status,
      ceil(k.days/365.0)::int as years
    from public.licence_keys k
  ), per_kind as (
    select kind,
      count(*)::int as total,
      count(*) filter (where effective_status='unused')::int as unused,
      count(*) filter (where effective_status='active')::int as active,
      count(*) filter (where effective_status='expired')::int as expired,
      count(*) filter (where effective_status='revoked')::int as revoked,
      coalesce(sum(seats) filter (where effective_status<>'revoked'),0)::int as seats_sold,
      coalesce(sum(case when effective_status='revoked' then 0
                        when kind='student' then 2500*years
                        when kind='school' then greatest(50000,500*seats)*years
                        else 1000*seats*years end),0)::bigint as est_revenue_ngn
    from base group by kind
  )
  select jsonb_build_object(
    'ok', true,
    'student', coalesce((select to_jsonb(p) from per_kind p where p.kind='student'),
      jsonb_build_object('kind','student','total',0,'unused',0,'active',0,'expired',0,
                         'revoked',0,'seats_sold',0,'est_revenue_ngn',0)),
    'centre', coalesce((select to_jsonb(p) from per_kind p where p.kind='centre'),
      jsonb_build_object('kind','centre','total',0,'unused',0,'active',0,'expired',0,
                         'revoked',0,'seats_sold',0,'est_revenue_ngn',0)),
    'school', coalesce((select to_jsonb(p) from per_kind p where p.kind='school'),
      jsonb_build_object('kind','school','total',0,'unused',0,'active',0,'expired',0,
                         'revoked',0,'seats_sold',0,'est_revenue_ngn',0)),
    'total_keys', (select count(*)::int from base),
    'seats_sold', (select coalesce(sum(seats_sold),0)::int from per_kind),
    'est_revenue_ngn', (select coalesce(sum(est_revenue_ngn),0)::bigint from per_kind),
    'est_revenue_note',
      'Estimate from list prices (student ₦2,500/yr, centre ₦1,000/seat/yr, school ₦500/student/yr min ₦50,000); revoked excluded, complimentary keys included. Not accounting.'
  ) into v;
  return v;
end $$;
revoke all on function public.licence_admin_stats() from public, anon;
grant execute on function public.licence_admin_stats() to authenticated;
