-- RAINBOW CLIMBERS running-match host failover and server-finalized result snapshots.
alter table public.rainbow_climbers_matches
  add column if not exists host_actor_key text,
  add column if not exists host_lease_until timestamptz;

create or replace function public.rainbow_climbers_elect_host(p_match_id uuid,p_actor_key text)
returns jsonb
language plpgsql
security definer
set search_path=public,pg_temp
as $$
declare
  v_match public.rainbow_climbers_matches%rowtype;
  v_host text;
begin
  select * into v_match from public.rainbow_climbers_matches
  where id=p_match_id for update;
  if not found then raise exception 'match_not_found'; end if;
  if not exists(select 1 from public.rainbow_climbers_match_players
    where match_id=p_match_id and actor_key=p_actor_key and not is_bot) then
    raise exception 'not_in_match';
  end if;
  update public.rainbow_climbers_match_players
    set last_seen_at=now()
    where match_id=p_match_id and actor_key=p_actor_key;
  if v_match.status in ('finished') then
    return jsonb_build_object('host_actor_key',v_match.host_actor_key,'status',v_match.status);
  end if;
  select actor_key into v_host
  from public.rainbow_climbers_match_players
  where match_id=p_match_id and not is_bot
    and last_seen_at >= now()-interval '8 seconds'
  order by slot asc limit 1;
  if v_host is null then
    update public.rainbow_climbers_matches
      set host_actor_key=null,host_lease_until=null
      where id=p_match_id;
  else
    update public.rainbow_climbers_matches
      set host_actor_key=v_host,host_lease_until=now()+interval '8 seconds'
      where id=p_match_id;
  end if;
  return jsonb_build_object('host_actor_key',v_host,'status',v_match.status);
end;
$$;

create or replace function public.rainbow_climbers_finalize_match(p_match_id uuid)
returns jsonb
language plpgsql
security definer
set search_path=public,pg_temp
as $$
declare
  v_match public.rainbow_climbers_matches%rowtype;
  v_pending integer;
  v_results jsonb;
  v_bot_state jsonb;
begin
  select * into v_match from public.rainbow_climbers_matches
    where id=p_match_id for update;
  if not found then raise exception 'match_not_found'; end if;
  if v_match.status='finished' then
    return coalesce(v_match.state->'results','[]'::jsonb);
  end if;
  if v_match.status<>'running' then
    return '[]'::jsonb;
  end if;
  select count(*) into v_pending
  from public.rainbow_climbers_match_players p
  where p.match_id=p_match_id and not p.is_bot
    and coalesce((p.state->>'finished')::boolean,false)=false
    and coalesce((p.state->>'eliminated')::boolean,false)=false
    and p.last_seen_at>=now()-interval '30 seconds';
  if v_pending>0 then return '[]'::jsonb; end if;

  select p.state->'bots' into v_bot_state
  from public.rainbow_climbers_match_players p
  where p.match_id=p_match_id and not p.is_bot and p.state ? 'bots'
  order by p.last_seen_at desc limit 1;

  with human_entries as (
    select
      p.display_name as name,
      least(100,greatest(0,coalesce((p.state->>'progress')::numeric,0))) as progress,
      coalesce((p.state->>'finished')::boolean,false) as finished,
      coalesce((p.state->>'eliminated')::boolean,false) as eliminated,
      nullif(p.state->>'finished_at','') as finished_at,
      p.slot as slot_order
    from public.rainbow_climbers_match_players p
    where p.match_id=p_match_id and not p.is_bot
  ), bot_entries as (
    select
      'BOT'||(b.ordinality)::text as name,
      least(100,greatest(0,coalesce((b.value->>'progress')::numeric,0))) as progress,
      coalesce((b.value->>'finished')::boolean,false) as finished,
      coalesce((b.value->>'fallen')::boolean,false) as eliminated,
      nullif(b.value->>'finished_at','') as finished_at,
      1000+b.ordinality::integer as slot_order
    from jsonb_array_elements(coalesce(v_bot_state,'[]'::jsonb)) with ordinality b(value,ordinality)
  ), entries as (
    select * from human_entries union all select * from bot_entries
  ), ranked as (
    select row_number() over(order by finished desc,
      case when finished then finished_at end asc nulls last,
      case when not finished then eliminated end asc,
      progress desc,slot_order asc) as rank,* from entries
  )
  select coalesce(jsonb_agg(jsonb_build_object(
    'rank',rank,'name',name,'progress',progress,'finished',finished,
    'eliminated',eliminated,'finished_at',finished_at
  ) order by rank),'[]'::jsonb) into v_results from ranked;

  update public.rainbow_climbers_matches
    set status='finished',
        state=jsonb_set(coalesce(state,'{}'::jsonb),'{results}',v_results,true)
    where id=p_match_id;
  return v_results;
end;
$$;

revoke all on function public.rainbow_climbers_elect_host(uuid,text) from public,anon,authenticated;
revoke all on function public.rainbow_climbers_finalize_match(uuid) from public,anon,authenticated;
grant execute on function public.rainbow_climbers_elect_host(uuid,text) to service_role;
grant execute on function public.rainbow_climbers_finalize_match(uuid) to service_role;
