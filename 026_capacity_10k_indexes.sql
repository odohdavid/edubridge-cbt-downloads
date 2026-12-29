-- EduBridge capacity indexes toward 10k browsing (2026-12-29). Safe/idempotent.
-- Supports: Connect chat incremental poll, Q&A, notifications bell,
-- home/updates feed, games leaderboard, centre seat lookups.
create index if not exists idx_circle_messages_circle_created on public.circle_messages(circle_id, created_at);
create index if not exists idx_connect_answers_question_created on public.connect_answers(question_id, created_at);
create index if not exists idx_connect_answers_user on public.connect_answers(user_id);
create index if not exists idx_connect_questions_user on public.connect_questions(user_id);
create index if not exists idx_notifications_user_created on public.notifications(user_id, created_at desc);
create index if not exists idx_notifications_user_unread on public.notifications(user_id) where read_at is null;
create index if not exists idx_updates_published on public.updates(published_at desc);
create index if not exists idx_campus_comments_update_created on public.campus_comments(update_id, created_at);
create index if not exists idx_campus_updates_created on public.campus_updates(created_at desc);
create index if not exists idx_game_scores_created on public.game_scores(created_at desc);
create index if not exists idx_game_scores_school on public.game_scores(school_name) where school_name is not null;
create index if not exists idx_tutor_reviews_tutor on public.tutor_reviews(tutor_id, created_at desc);
create index if not exists idx_centre_seats_session on public.centre_seats(session_id, seat_no);
create index if not exists idx_centre_sessions_centre_created on public.centre_sessions(centre_id, created_at desc);
create index if not exists idx_profiles_premium_until on public.profiles(premium_until) where premium_until is not null;
analyze public.circle_messages; analyze public.connect_answers;
analyze public.notifications; analyze public.updates;
