-- Isolated RAINBOW-CLIMBERS multiplayer schema. No Omikuji tables are modified.
create table if not exists public.rainbow_climbers_presence (
  actor_key text primary key,
  player_id uuid references public.aev_omikuji_players(id) on delete cascade,
  last_seen_at timestamptz not null default now()
);
create table if not exists public.rainbow_climbers_rooms (
  id uuid primary key default gen_random_uuid(),
  status text not null default 'waiting' check (status in ('waiting','running','finished')),
  difficulty text not null check (difficulty in ('EASY','NORMAL','HARD')),
  capacity integer not null check (capacity in (7,10)),
  host_actor_key text not null,
  created_at timestamptz not null default now(),
  waiting_until timestamptz not null default (now() + interval '30 seconds'),
  countdown_until timestamptz,
  state jsonb not null default '{}'::jsonb,
  state_version bigint not null default 0
);
create table if not exists public.rainbow_climbers_room_players (
  room_id uuid not null references public.rainbow_climbers_rooms(id) on delete cascade,
  slot integer not null,
  actor_key text not null,
  player_id uuid references public.aev_omikuji_players(id) on delete cascade,
  display_name text not null,
  is_admin boolean not null default false,
  is_bot boolean not null default false,
  joined_at timestamptz not null default now(),
  last_seen_at timestamptz not null default now(),
  primary key (room_id, slot),
  unique (room_id, actor_key),
  check ((is_bot and player_id is null) or (not is_bot and actor_key <> ''))
);
create index if not exists rainbow_climbers_rooms_match_idx
  on public.rainbow_climbers_rooms (difficulty, capacity, status, created_at);
create index if not exists rainbow_climbers_presence_seen_idx
  on public.rainbow_climbers_presence (last_seen_at);

alter table public.rainbow_climbers_presence enable row level security;
alter table public.rainbow_climbers_rooms enable row level security;
alter table public.rainbow_climbers_room_players enable row level security;
revoke all on public.rainbow_climbers_presence from anon, authenticated;
revoke all on public.rainbow_climbers_rooms from anon, authenticated;
revoke all on public.rainbow_climbers_room_players from anon, authenticated;
grant all on public.rainbow_climbers_presence to service_role;
grant all on public.rainbow_climbers_rooms to service_role;
grant all on public.rainbow_climbers_room_players to service_role;

create or replace function public.rainbow_climbers_room_payload(p_room_id uuid)
returns jsonb language sql security invoker set search_path = public as $$
  select jsonb_build_object(
    'room', to_jsonb(r),
    'players', coalesce((select jsonb_agg(to_jsonb(p) order by p.slot)
      from public.rainbow_climbers_room_players p where p.room_id = r.id), '[]'::jsonb)
  ) from public.rainbow_climbers_rooms r where r.id = p_room_id;
$$;

create or replace function public.rainbow_climbers_join_room(
  p_actor_key text, p_player_id uuid, p_difficulty text, p_capacity integer,
  p_display_name text, p_is_admin boolean default false
)
returns jsonb language plpgsql security invoker set search_path = public as $$
declare
  v_room public.rainbow_climbers_rooms%rowtype;
  v_count integer;
  v_slot integer;
begin
  if p_difficulty not in ('EASY','NORMAL','HARD') or p_capacity not in (7,10)
    or length(trim(coalesce(p_actor_key,''))) < 3
    or length(trim(coalesce(p_display_name,''))) < 1
    or length(p_display_name) > 24 then
    raise exception 'invalid_match_settings';
  end if;
  perform pg_advisory_xact_lock(hashtext(p_difficulty || ':' || p_capacity));
  select r.* into v_room from public.rainbow_climbers_rooms r
  join public.rainbow_climbers_room_players p on p.room_id = r.id
  where p.actor_key = p_actor_key and r.status = 'waiting'
  order by r.created_at desc limit 1;
  if found then
    return public.rainbow_climbers_room_payload(v_room.id);
  end if;
  select r.* into v_room from public.rainbow_climbers_rooms r
  where r.status = 'waiting' and r.difficulty = p_difficulty and r.capacity = p_capacity
    and r.waiting_until > now()
    and not exists (select 1 from public.rainbow_climbers_room_players p
      where p.room_id = r.id and p.actor_key = p_actor_key)
  order by r.created_at for update skip locked limit 1;
  if not found then
    insert into public.rainbow_climbers_rooms (difficulty,capacity,host_actor_key)
    values (p_difficulty,p_capacity,p_actor_key) returning * into v_room;
  end if;
  select count(*) into v_count from public.rainbow_climbers_room_players where room_id = v_room.id;
  if not exists (select 1 from public.rainbow_climbers_room_players
    where room_id = v_room.id and actor_key = p_actor_key) then
    select min(gs.slot_no) into v_slot
    from generate_series(0,v_room.capacity-1) as gs(slot_no)
    where not exists (select 1 from public.rainbow_climbers_room_players p
      where p.room_id=v_room.id and p.slot=gs.slot_no);
    if v_slot is null then raise exception 'room_full'; end if;
    insert into public.rainbow_climbers_room_players
      (room_id,slot,actor_key,player_id,display_name,is_admin,is_bot)
    values (v_room.id,v_slot,p_actor_key,p_player_id,
      case when p_is_admin then '管理者' else trim(p_display_name) end,p_is_admin,false);
    v_count := v_count + 1;
  end if;
  if v_count >= v_room.capacity then
    update public.rainbow_climbers_rooms set status='running',
      countdown_until=now()+interval '3 seconds' where id=v_room.id and status='waiting';
  end if;
  return public.rainbow_climbers_room_payload(v_room.id);
end;
$$;

create or replace function public.rainbow_climbers_refresh_room(p_room_id uuid)
returns jsonb language plpgsql security invoker set search_path = public as $$
declare
  v_room public.rainbow_climbers_rooms%rowtype;
  v_count integer;
  v_i integer;
  v_bot_names text[] := array['BOT-A','BOT-B','BOT-C','BOT-D','BOT-E','BOT-F','BOT-G','BOT-H','BOT-I'];
begin
  select * into v_room from public.rainbow_climbers_rooms where id=p_room_id for update;
  if not found then raise exception 'room_not_found'; end if;
  if v_room.status='waiting' and now()>=v_room.waiting_until then
    for v_i in
      select gs.slot_no
      from generate_series(0,v_room.capacity-1) as gs(slot_no)
      where not exists (
        select 1 from public.rainbow_climbers_room_players p
        where p.room_id=p_room_id and p.slot=gs.slot_no
      )
      order by gs.slot_no
    loop
      insert into public.rainbow_climbers_room_players
        (room_id,slot,actor_key,player_id,display_name,is_admin,is_bot)
      values (p_room_id,v_i,'bot:'||p_room_id::text||':'||v_i,null,
        v_bot_names[(v_i % array_length(v_bot_names,1))+1],false,true)
      on conflict (room_id,slot) do nothing;
    end loop;
    select count(*) into v_count from public.rainbow_climbers_room_players where room_id=p_room_id;
    if v_count >= v_room.capacity then
      update public.rainbow_climbers_rooms set status='running',
        countdown_until=now()+interval '3 seconds' where id=p_room_id returning * into v_room;
    end if;
  end if;
  return public.rainbow_climbers_room_payload(p_room_id);
end;
$$;

create or replace function public.rainbow_climbers_leave_room(p_room_id uuid,p_actor_key text)
returns boolean language plpgsql security invoker set search_path = public as $$
declare v_room public.rainbow_climbers_rooms%rowtype;
begin
  select * into v_room from public.rainbow_climbers_rooms where id=p_room_id for update;
  if not found then return false; end if;
  delete from public.rainbow_climbers_room_players where room_id=p_room_id and actor_key=p_actor_key;
  if v_room.host_actor_key=p_actor_key and v_room.status='waiting' then
    if exists (select 1 from public.rainbow_climbers_room_players where room_id=p_room_id and not is_bot) then
      update public.rainbow_climbers_rooms set host_actor_key=(
        select actor_key from public.rainbow_climbers_room_players
        where room_id=p_room_id and not is_bot order by slot limit 1
      ) where id=p_room_id;
    else
      delete from public.rainbow_climbers_rooms where id=p_room_id;
    end if;
  end if;
  return true;
end;
$$;

revoke all on function public.rainbow_climbers_room_payload(uuid) from public,anon,authenticated;
revoke all on function public.rainbow_climbers_join_room(text,uuid,text,integer,text,boolean) from public,anon,authenticated;
revoke all on function public.rainbow_climbers_refresh_room(uuid) from public,anon,authenticated;
revoke all on function public.rainbow_climbers_leave_room(uuid,text) from public,anon,authenticated;
grant execute on function public.rainbow_climbers_room_payload(uuid) to service_role;
grant execute on function public.rainbow_climbers_join_room(text,uuid,text,integer,text,boolean) to service_role;
grant execute on function public.rainbow_climbers_refresh_room(uuid) to service_role;
grant execute on function public.rainbow_climbers_leave_room(uuid,text) to service_role;
