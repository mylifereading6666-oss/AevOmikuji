create or replace function public.aev_omikuji_sanitize_quest_draw_reward_settings()
returns trigger
language plpgsql
set search_path = public, pg_temp
as $function$
begin
  if new.reward_type = 'extra_draw' then
    new.reward_settings := jsonb_build_object(
      'draw_type',
      case
        when coalesce(new.reward_settings->>'draw_type', 'fortune') in ('fortune','lucky','both')
          then coalesce(new.reward_settings->>'draw_type', 'fortune')
        else 'fortune'
      end
    );
  end if;
  return new;
end;
$function$;

drop trigger if exists aev_omikuji_quest_rewards_draw_settings_guard on public.aev_omikuji_quest_rewards;
create trigger aev_omikuji_quest_rewards_draw_settings_guard
before insert or update of reward_type, reward_settings
on public.aev_omikuji_quest_rewards
for each row execute function public.aev_omikuji_sanitize_quest_draw_reward_settings();

drop trigger if exists aev_omikuji_player_rewards_draw_settings_guard on public.aev_omikuji_player_rewards;
create trigger aev_omikuji_player_rewards_draw_settings_guard
before insert or update of reward_type, reward_settings
on public.aev_omikuji_player_rewards
for each row execute function public.aev_omikuji_sanitize_quest_draw_reward_settings();

update public.aev_omikuji_quest_rewards
set reward_settings = jsonb_build_object(
  'draw_type',
  case when coalesce(reward_settings->>'draw_type','fortune') in ('fortune','lucky','both')
    then coalesce(reward_settings->>'draw_type','fortune') else 'fortune' end
)
where reward_type='extra_draw' and reward_settings ? 'duplicate_reward';

update public.aev_omikuji_player_rewards
set reward_settings = jsonb_build_object(
  'draw_type',
  case when coalesce(reward_settings->>'draw_type','fortune') in ('fortune','lucky','both')
    then coalesce(reward_settings->>'draw_type','fortune') else 'fortune' end
)
where reward_type='extra_draw' and reward_settings ? 'duplicate_reward';
