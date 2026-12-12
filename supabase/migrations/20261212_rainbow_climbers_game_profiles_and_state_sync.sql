-- Game-only nickname profile and per-player online state.
create table if not exists public.rainbow_climbers_profiles (
  actor_key text primary key,
  player_id uuid references public.aev_omikuji_players(id) on delete cascade,
  nickname text not null check (char_length(nickname) between 2 and 16),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table public.rainbow_climbers_profiles enable row level security;
revoke all on public.rainbow_climbers_profiles from anon, authenticated;
grant all on public.rainbow_climbers_profiles to service_role;

alter table public.rainbow_climbers_match_players
  add column if not exists state jsonb not null default '{}'::jsonb;

create or replace function public.rainbow_climbers_matchmaking_poll(p_match_id uuid,p_actor_key text)
returns jsonb language plpgsql security invoker set search_path=public as $$
declare
 v_match public.rainbow_climbers_matches%rowtype;
 v_i integer;
 v_bot_no integer:=0;
begin
 select * into v_match from public.rainbow_climbers_matches where id=p_match_id for update;
 if not found then raise exception 'match_not_found';end if;
 if not exists(select 1 from public.rainbow_climbers_match_players where match_id=p_match_id and actor_key=p_actor_key) then raise exception 'not_in_match';end if;
 if v_match.status='waiting' and now()>=v_match.waiting_until then
  for v_i in
   select gs.slot_no from generate_series(0,v_match.capacity-1) as gs(slot_no)
   where not exists(select 1 from public.rainbow_climbers_match_players p where p.match_id=p_match_id and p.slot=gs.slot_no)
   order by gs.slot_no
  loop
   v_bot_no:=v_bot_no+1;
   insert into public.rainbow_climbers_match_players(match_id,slot,actor_key,player_id,display_name,is_admin,is_bot)
   values(p_match_id,v_i,'bot:'||p_match_id::text||':'||v_i,null,'BOT'||v_bot_no,false,true)
   on conflict do nothing;
  end loop;
  update public.rainbow_climbers_matches set status='countdown',countdown_until=now()+interval '3 seconds' where id=p_match_id returning * into v_match;
 end if;
 if v_match.status='countdown' and v_match.countdown_until<=now() then
  update public.rainbow_climbers_matches set status='running' where id=p_match_id returning * into v_match;
 end if;
 return public.rainbow_climbers_match_payload(p_match_id);
end;$$;
revoke all on function public.rainbow_climbers_matchmaking_poll(uuid,text) from public,anon,authenticated;
grant execute on function public.rainbow_climbers_matchmaking_poll(uuid,text) to service_role;
