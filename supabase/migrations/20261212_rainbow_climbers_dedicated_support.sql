create table if not exists public.rainbow_climbers_support_requests (
  id uuid primary key default gen_random_uuid(),
  actor_key text not null,
  player_id uuid null references public.aev_omikuji_players(id) on delete set null,
  subject text not null check (char_length(subject) between 2 and 100),
  status text not null default 'pending' check (status in ('pending','need_more_info','resolved')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists rainbow_climbers_support_requests_actor_updated_idx
  on public.rainbow_climbers_support_requests(actor_key, updated_at desc);
create index if not exists rainbow_climbers_support_requests_status_updated_idx
  on public.rainbow_climbers_support_requests(status, updated_at desc);
create table if not exists public.rainbow_climbers_support_messages (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.rainbow_climbers_support_requests(id) on delete cascade,
  sender_type text not null check (sender_type in ('player','admin')),
  actor_key text not null,
  message text not null check (char_length(message) between 2 and 3000),
  created_at timestamptz not null default now()
);
create index if not exists rainbow_climbers_support_messages_request_created_idx
  on public.rainbow_climbers_support_messages(request_id, created_at asc);
alter table public.rainbow_climbers_support_requests enable row level security;
alter table public.rainbow_climbers_support_messages enable row level security;
revoke all on public.rainbow_climbers_support_requests from public, anon, authenticated;
revoke all on public.rainbow_climbers_support_messages from public, anon, authenticated;
grant all on public.rainbow_climbers_support_requests to service_role;
grant all on public.rainbow_climbers_support_messages to service_role;
alter table public.rainbow_climbers_support_requests alter column actor_key drop not null;
alter table public.rainbow_climbers_support_requests add column if not exists access_key_hash text;
