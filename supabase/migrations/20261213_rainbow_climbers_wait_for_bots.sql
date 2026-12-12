-- Do not freeze the final ranking until the elected host has reported every BOT as finished or fallen.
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
  v_pending_bots integer;
begin
  select * into v_match from public.rainbow_climbers_matches where id=p_match_id for update;
  if not found then raise exception 'match_not_found'; end if;
  if v_match.status='finished' then return coalesce(v_match.state->'results','[]'::jsonb); end if;
  if v_match.status<>'running' then return '[]'::jsonb; end if;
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
  if jsonb_typeof(v_bot_state)='array' and jsonb_array_length(v_bot_state)>0 then
    select count(*) into v_pending_bots
    from jsonb_array_elements(v_bot_state) b(value)
    where coalesce((b.value->>'finished')::boolean,false)=false
      and coalesce((b.value->>'fallen')::boolean,false)=false;
    if v_pending_bots>0 then return '[]'::jsonb; end if;
  end if;
  with human_entries as (
    select p.actor_key,p.display_name as name,
      least(100,greatest(0,coalesce((p.state->>'progress')::numeric,0))) as progress,
      coalesce((p.state->>'finished')::boolean,false) as finished,
      coalesce((p.state->>'eliminated')::boolean,false) as eliminated,
      nullif(p.state->>'finished_at','') as finished_at,p.slot as slot_order
    from public.rainbow_climbers_match_players p where p.match_id=p_match_id and not p.is_bot
  ), bot_entries as (
    select null::text as actor_key,'BOT'||b.ordinality::text as name,
      least(100,greatest(0,coalesce((b.value->>'progress')::numeric,0))) as progress,
      coalesce((b.value->>'finished')::boolean,false) as finished,
      coalesce((b.value->>'fallen')::boolean,false) as eliminated,
      nullif(b.value->>'finished_at','') as finished_at,1000+b.ordinality::integer as slot_order
    from jsonb_array_elements(coalesce(v_bot_state,'[]'::jsonb)) with ordinality b(value,ordinality)
  ), entries as (select * from human_entries union all select * from bot_entries),
  ranked as (
    select row_number() over(order by finished desc,
      case when finished then finished_at end asc nulls last,
      case when not finished then eliminated end asc,
      progress desc,slot_order asc) as rank,* from entries
  )
  select coalesce(jsonb_agg(jsonb_build_object(
    'rank',rank,'actor_key',actor_key,'name',name,'progress',progress,
    'finished',finished,'eliminated',eliminated,'finished_at',finished_at
  ) order by rank),'[]'::jsonb) into v_results from ranked;
  update public.rainbow_climbers_matches
    set status='finished',state=jsonb_set(coalesce(state,'{}'::jsonb),'{results}',v_results,true)
    where id=p_match_id;
  return v_results;
end;
$$;
