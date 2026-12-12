create or replace function public.aev_omikuji_quest_grant_theme(p_player_id uuid, p_theme_code text)
returns void
language plpgsql
security definer
set search_path to 'public', 'pg_temp'
as $function$
declare
  v_reward public.aev_omikuji_player_rewards%rowtype;
  v_has_reward boolean := false;
  v_alt jsonb;
  v_alt_code text;
  v_draw_type text;
  v_qty integer;
  v_unlocked text[];
begin
  if p_player_id is null or p_theme_code is null or btrim(p_theme_code) = '' then return; end if;
  perform pg_advisory_xact_lock(hashtextextended(p_player_id::text, 1));
  select * into v_reward from public.aev_omikuji_player_rewards
   where player_id=p_player_id and reward_type='theme_unlock' and reward_code=p_theme_code
     and claim_status='pending' and used_quantity<quantity
   order by granted_at desc,id desc limit 1 for update;
  v_has_reward := found;
  select coalesce(unlocked_themes,array['default']::text[]) into v_unlocked
    from public.aev_omikuji_player_theme_settings where player_id=p_player_id for update;
  if v_unlocked is null then v_unlocked:=array['default']::text[]; end if;
  if p_theme_code=any(v_unlocked) then
    if not v_has_reward then return; end if;
    v_alt:=v_reward.reward_settings->'duplicate_reward';
    if v_alt is null then
      update public.aev_omikuji_player_rewards set used_quantity=quantity,claim_status='already_owned_no_alternative' where id=v_reward.id;
      return;
    end if;
    if v_alt->>'type'='extra_draw' then
      v_draw_type:=coalesce(v_alt->>'draw_type','fortune');
      v_qty:=greatest(1,coalesce((v_alt->>'quantity')::integer,1));
      if v_draw_type not in ('fortune','lucky','both') then v_draw_type:='fortune'; end if;
      if v_draw_type in ('fortune','both') then
        insert into public.aev_omikuji_player_bonus_draws(player_id,draw_type,granted_count,used_count,note,granted_by)
        values(p_player_id,'fortune',v_qty,0,'テーマ重複時の代替クエスト報酬','quest');
      end if;
      if v_draw_type in ('lucky','both') then
        insert into public.aev_omikuji_player_bonus_draws(player_id,draw_type,granted_count,used_count,note,granted_by)
        values(p_player_id,'lucky',v_qty,0,'テーマ重複時の代替クエスト報酬','quest');
      end if;
      update public.aev_omikuji_player_rewards set used_quantity=quantity,claimed_reward_type='extra_draw',
        claimed_reward_code=v_draw_type,claimed_reward_name='テーマ重複の代替抽選回数券',claim_status='duplicate_alternative'
       where id=v_reward.id;
      return;
    elsif v_alt->>'type'='theme_unlock' then
      v_alt_code:=coalesce(v_alt->>'code','');
      if v_alt_code='' or v_alt_code=p_theme_code then
        update public.aev_omikuji_player_rewards set used_quantity=quantity,claim_status='already_owned_no_alternative' where id=v_reward.id;
        return;
      end if;
      if v_alt_code=any(v_unlocked) then
        update public.aev_omikuji_player_rewards set used_quantity=quantity,claim_status='alternative_already_owned' where id=v_reward.id;
        return;
      end if;
      insert into public.aev_omikuji_player_theme_settings(player_id,unlocked_themes,active_theme,updated_at)
      values(p_player_id,array['default',v_alt_code],'default',now())
      on conflict(player_id) do update set unlocked_themes=array(
        select distinct t.theme from unnest(coalesce(public.aev_omikuji_player_theme_settings.unlocked_themes,array['default']::text[])||array[v_alt_code]::text[]) as t(theme) order by t.theme
      ),updated_at=now();
      update public.aev_omikuji_player_rewards set used_quantity=quantity,claimed_reward_type='theme_unlock',
        claimed_reward_code=v_alt_code,claimed_reward_name=coalesce(v_alt->>'name',v_alt_code),claim_status='duplicate_alternative'
       where id=v_reward.id;
      return;
    else
      update public.aev_omikuji_player_rewards set used_quantity=quantity,claim_status='already_owned_no_alternative' where id=v_reward.id;
      return;
    end if;
  end if;
  insert into public.aev_omikuji_player_theme_settings(player_id,unlocked_themes,active_theme,updated_at)
  values(p_player_id,array['default',p_theme_code],'default',now())
  on conflict(player_id) do update set unlocked_themes=array(
    select distinct t.theme from unnest(coalesce(public.aev_omikuji_player_theme_settings.unlocked_themes,array['default']::text[])||array[p_theme_code]::text[]) as t(theme) order by t.theme
  ),updated_at=now();
  if v_has_reward then
    update public.aev_omikuji_player_rewards set used_quantity=quantity,claimed_reward_type='theme_unlock',
      claimed_reward_code=p_theme_code,claimed_reward_name=reward_name,claim_status='granted' where id=v_reward.id;
  end if;
end;
$function$;