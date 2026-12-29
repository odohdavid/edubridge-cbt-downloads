-- 023 School vs School games: school name on profiles, game scores and room players.
alter table public.profiles add column if not exists school_name text;
alter table public.game_scores add column if not exists school_name text;
alter table public.game_players add column if not exists school_name text;
create index if not exists game_scores_school_idx on public.game_scores(school_name, xp desc);
