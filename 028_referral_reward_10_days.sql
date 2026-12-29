-- EduBridge referral reward: 10 Premium days per paid referral (028).
-- David decision 2026-12-29: 1 paid friend = 10 days, 4 paid friends = 40 days.
-- Run in Supabase SQL Editor for project owzgoqtufacvtsofswdu (production).

insert into public.referral_settings(id, enabled, reward_days, qualifying_amount_ngn)
values (1, true, 10, 2500)
on conflict (id) do update
set reward_days = 10,
    updated_at = now();

alter table public.referral_settings
  alter column reward_days set default 10;

-- Keep the my_referral() fallback consistent if the settings row is ever missing.
-- (Full function body is defined in 027; this only documents the new default.
--  The live value students see/earn comes from referral_settings.reward_days above.)
