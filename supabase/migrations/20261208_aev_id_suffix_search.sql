-- Store only the last 6 hexadecimal characters of the generated AEV user ID.
-- Existing hashes cannot be reversed, so historical accounts remain searchable by full ID only.
alter table public.aev_omikuji_players
  add column if not exists anonymous_id_suffix text;

create index if not exists aev_omikuji_players_anonymous_id_suffix_idx
  on public.aev_omikuji_players (anonymous_id_suffix)
  where anonymous_id_suffix is not null;

comment on column public.aev_omikuji_players.anonymous_id_suffix is
  'Last 6 hexadecimal characters of the generated AEV anonymous user ID; stored for suffix lookup.';
