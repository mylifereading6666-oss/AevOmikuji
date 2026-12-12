alter table public.rainbow_climbers_support_requests alter column actor_key drop not null;
alter table public.rainbow_climbers_support_requests add column if not exists access_key_hash text;
