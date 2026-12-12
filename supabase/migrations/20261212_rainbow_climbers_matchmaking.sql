-- Fortnite-style matchmaking queue and online presence counts by difficulty.
alter table public.rainbow_climbers_presence
  add column if not exists selected_difficulty text not null default 'NORMAL'
  check (selected_difficulty in ('EASY','NORMAL','HARD'));

create table if not exists public.rainbow_climbers_matches (
 id uuid primary key default gen_random_uuid(),
 status text not null default 'waiting' check(status in ('waiting','countdown','running','finished')),
 difficulty text not null check(difficulty in ('EASY','NORMAL','HARD')),
 capacity integer not null check(capacity in (7,10)),
 created_at timestamptz not null default now(),
 waiting_until timestamptz not null default(now()+interval '30 seconds'),
 countdown_until timestamptz,
 state jsonb not null default '{}'::jsonb,
 state_version bigint not null default 0
);
create table if not exists public.rainbow_climbers_match_players (
 match_id uuid not null references public.rainbow_climbers_matches(id) on delete cascade,
 slot integer not null,
 actor_key text not null,
 player_id uuid references public.aev_omikuji_players(id) on delete cascade,
 display_name text not null,
 is_admin boolean not null default false,
 is_bot boolean not null default false,
 joined_at timestamptz not null default now(),
 last_seen_at timestamptz not null default now(),
 primary key(match_id,slot),unique(match_id,actor_key),
 check((is_bot and player_id is null) or (not is_bot and actor_key<>''))
);
create index if not exists rainbow_climbers_matchmaking_idx on public.rainbow_climbers_matches(difficulty,capacity,status,created_at);
create index if not exists rainbow_climbers_match_players_actor_idx on public.rainbow_climbers_match_players(actor_key);
alter table public.rainbow_climbers_matches enable row level security;
alter table public.rainbow_climbers_match_players enable row level security;
revoke all on public.rainbow_climbers_matches,public.rainbow_climbers_match_players from anon,authenticated;
grant all on public.rainbow_climbers_matches,public.rainbow_climbers_match_players to service_role;
create or replace function public.rainbow_climbers_match_payload(p_match_id uuid)
returns jsonb language sql security invoker set search_path=public as $$
 select jsonb_build_object('match',to_jsonb(m),'players',coalesce((select jsonb_agg(to_jsonb(p) order by p.slot) from public.rainbow_climbers_match_players p where p.match_id=m.id),'[]'::jsonb))
 from public.rainbow_climbers_matches m where m.id=p_match_id;
$$;
create or replace function public.rainbow_climbers_matchmaking_join(p_actor_key text,p_player_id uuid,p_difficulty text,p_capacity integer,p_display_name text,p_is_admin boolean default false)
returns jsonb language plpgsql security invoker set search_path=public as $$
declare v_match public.rainbow_climbers_matches%rowtype;v_slot integer;v_count integer;
begin
 if p_difficulty not in('EASY','NORMAL','HARD') or p_capacity not in(7,10) or length(trim(coalesce(p_actor_key,'')))<3 then raise exception 'invalid_match_settings';end if;
 perform pg_advisory_xact_lock(hashtext('rainbow-match:'||p_difficulty||':'||p_capacity));
 select m.* into v_match from public.rainbow_climbers_matches m join public.rainbow_climbers_match_players p on p.match_id=m.id
 where p.actor_key=p_actor_key and m.status in('waiting','countdown') order by m.created_at desc limit 1;
 if found then return public.rainbow_climbers_match_payload(v_match.id);end if;
 select m.* into v_match from public.rainbow_climbers_matches m
 where m.status='waiting' and m.difficulty=p_difficulty and m.capacity=p_capacity and m.waiting_until>now()
 and (select count(*) from public.rainbow_climbers_match_players p where p.match_id=m.id)<m.capacity
 order by m.created_at for update skip locked limit 1;
 if not found then insert into public.rainbow_climbers_matches(difficulty,capacity) values(p_difficulty,p_capacity) returning * into v_match;end if;
 select min(gs.slot_no) into v_slot from generate_series(0,v_match.capacity-1) as gs(slot_no)
 where not exists(select 1 from public.rainbow_climbers_match_players p where p.match_id=v_match.id and p.slot=gs.slot_no);
 if v_slot is null then raise exception 'match_full';end if;
 insert into public.rainbow_climbers_match_players(match_id,slot,actor_key,player_id,display_name,is_admin,is_bot)
 values(v_match.id,v_slot,p_actor_key,p_player_id,case when p_is_admin then '管理者' else left(coalesce(nullif(trim(p_display_name),''),'プレイヤー'),24) end,p_is_admin,false);
 select count(*) into v_count from public.rainbow_climbers_match_players where match_id=v_match.id;
 if v_count>=v_match.capacity then update public.rainbow_climbers_matches set status='countdown',countdown_until=now()+interval '3 seconds' where id=v_match.id and status='waiting';end if;
 return public.rainbow_climbers_match_payload(v_match.id);
end;$$;
create or replace function public.rainbow_climbers_matchmaking_poll(p_match_id uuid,p_actor_key text)
returns jsonb language plpgsql security invoker set search_path=public as $$
declare v_match public.rainbow_climbers_matches%rowtype;v_i integer;v_names text[]:=array['BOT-A','BOT-B','BOT-C','BOT-D','BOT-E','BOT-F','BOT-G','BOT-H','BOT-I'];
begin
 select * into v_match from public.rainbow_climbers_matches where id=p_match_id for update;
 if not found then raise exception 'match_not_found';end if;
 if not exists(select 1 from public.rainbow_climbers_match_players where match_id=p_match_id and actor_key=p_actor_key) then raise exception 'not_in_match';end if;
 if v_match.status='waiting' and now()>=v_match.waiting_until then
  for v_i in select gs.slot_no from generate_series(0,v_match.capacity-1) as gs(slot_no)
   where not exists(select 1 from public.rainbow_climbers_match_players p where p.match_id=p_match_id and p.slot=gs.slot_no) order by gs.slot_no
  loop
   insert into public.rainbow_climbers_match_players(match_id,slot,actor_key,player_id,display_name,is_admin,is_bot)
   values(p_match_id,v_i,'bot:'||p_match_id::text||':'||v_i,null,v_names[(v_i%array_length(v_names,1))+1],false,true) on conflict do nothing;
  end loop;
  update public.rainbow_climbers_matches set status='countdown',countdown_until=now()+interval '3 seconds' where id=p_match_id returning * into v_match;
 end if;
 if v_match.status='countdown' and v_match.countdown_until<=now() then update public.rainbow_climbers_matches set status='running' where id=p_match_id returning * into v_match;end if;
 return public.rainbow_climbers_match_payload(p_match_id);
end;$$;
create or replace function public.rainbow_climbers_matchmaking_leave(p_match_id uuid,p_actor_key text)
returns boolean language plpgsql security invoker set search_path=public as $$
declare v_status text;
begin
 select status into v_status from public.rainbow_climbers_matches where id=p_match_id for update;
 if not found then return false;end if;
 delete from public.rainbow_climbers_match_players where match_id=p_match_id and actor_key=p_actor_key;
 if v_status='waiting' and not exists(select 1 from public.rainbow_climbers_match_players where match_id=p_match_id and not is_bot) then delete from public.rainbow_climbers_matches where id=p_match_id;end if;
 return true;
end;$$;
revoke all on function public.rainbow_climbers_match_payload(uuid) from public,anon,authenticated;
revoke all on function public.rainbow_climbers_matchmaking_join(text,uuid,text,integer,text,boolean) from public,anon,authenticated;
revoke all on function public.rainbow_climbers_matchmaking_poll(uuid,text) from public,anon,authenticated;
revoke all on function public.rainbow_climbers_matchmaking_leave(uuid,text) from public,anon,authenticated;
grant execute on function public.rainbow_climbers_match_payload(uuid),public.rainbow_climbers_matchmaking_join(text,uuid,text,integer,text,boolean),public.rainbow_climbers_matchmaking_poll(uuid,text),public.rainbow_climbers_matchmaking_leave(uuid,text) to service_role;