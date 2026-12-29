-- EduBridge profile photo (run in edubridge Supabase project owzgoqtufacvtsofswdu)
-- profiles.avatar_url + public storage bucket "profile-photos".
-- Safe to re-run. Client already handles this not being applied yet
-- (photo kept on-device until then).

alter table public.profiles
  add column if not exists avatar_url text
  check (avatar_url is null or char_length(avatar_url) <= 1000);

-- Public bucket: profile photos are shown in the menu / Student Connect.
-- 2MB cap, images only. Paths are <user_id>/avatar-<timestamp>.jpg;
-- only the owner can write inside their own folder.
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('profile-photos','profile-photos',true,2097152,
  array['image/jpeg','image/png','image/webp'])
on conflict (id) do update set public=true, file_size_limit=2097152,
  allowed_mime_types=array['image/jpeg','image/png','image/webp'];

drop policy if exists "profile photo upload own folder" on storage.objects;
create policy "profile photo upload own folder" on storage.objects for insert to authenticated
  with check (bucket_id='profile-photos' and (storage.foldername(name))[1]=auth.uid()::text);
drop policy if exists "profile photo update own folder" on storage.objects;
create policy "profile photo update own folder" on storage.objects for update to authenticated
  using (bucket_id='profile-photos' and (storage.foldername(name))[1]=auth.uid()::text)
  with check (bucket_id='profile-photos' and (storage.foldername(name))[1]=auth.uid()::text);
drop policy if exists "profile photo delete own folder" on storage.objects;
create policy "profile photo delete own folder" on storage.objects for delete to authenticated
  using (bucket_id='profile-photos' and (storage.foldername(name))[1]=auth.uid()::text);
drop policy if exists "profile photo public read" on storage.objects;
create policy "profile photo public read" on storage.objects for select to anon, authenticated
  using (bucket_id='profile-photos');

-- Expose the photo (only) to other students in Connect.
create or replace view public.public_profiles as
  select id, full_name, state, stage, target_course, is_admin, created_at,
    case when is_owner or account_type='owner' then 'owner'
         when premium_until > now() then 'premium' else null end as badge,
    avatar_url
  from public.profiles;
grant select on public.public_profiles to anon, authenticated;
