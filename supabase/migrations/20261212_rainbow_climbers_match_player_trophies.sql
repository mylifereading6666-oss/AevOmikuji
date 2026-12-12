-- Store cosmetic trophy identifiers with the online match roster snapshot.
-- Trophy progress itself remains local to the player's device.
alter table public.rainbow_climbers_match_players
  add column if not exists trophy_ids text[] not null default '{}'::text[];
