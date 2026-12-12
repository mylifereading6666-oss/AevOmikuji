create or replace function public.broadcast_rainbow_climbers_state()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  perform realtime.send(
    jsonb_build_object(
      'actor_key', NEW.actor_key,
      'state', NEW.state,
      'last_seen_at', NEW.last_seen_at
    ),
    'state',
    'race:' || NEW.match_id::text,
    false
  );
  return NEW;
end;
$$;

revoke all on function public.broadcast_rainbow_climbers_state() from public, anon, authenticated;

drop trigger if exists rainbow_climbers_state_broadcast on public.rainbow_climbers_match_players;
create trigger rainbow_climbers_state_broadcast
after update of state on public.rainbow_climbers_match_players
for each row
when (old.state is distinct from new.state)
execute function public.broadcast_rainbow_climbers_state();
