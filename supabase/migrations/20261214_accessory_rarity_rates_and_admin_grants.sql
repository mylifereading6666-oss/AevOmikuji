-- Explicit rarity-level accessory odds and secure admin self-grant.
-- Initial pool rates: normal 70%, rare 20%, super rare 7%, epic 2.5%, legendary 0.5%.
-- If a rarity has no unowned items left, its weight is redistributed among remaining rarities.
create or replace function public.aev_omikuji_draw_accessory_idempotent(
  p_player_id uuid,p_source text,p_request_key text
)
returns table(accessory_id text,display_name text,category text,rarity text,model_key text,default_color text,is_duplicate boolean,pity_guaranteed boolean,duplicate_request boolean)
language plpgsql security definer set search_path to 'public','pg_temp'
as $function$
declare
  v_since integer:=0;
  v_item public.aev_omikuji_accessory_catalog%rowtype;
  v_guaranteed boolean:=false;
  v_prior text;
  v_rarity text;
begin
  if p_player_id is null or p_source not in ('fortune_draw','lucky_draw') or p_request_key is null or length(p_request_key)<1 or length(p_request_key)>100 then
    raise exception 'invalid_accessory_draw';
  end if;
  perform pg_advisory_xact_lock(hashtextextended(p_request_key,0));
  select r.accessory_id into v_prior from public.aev_omikuji_accessory_draw_requests r where r.request_key=p_request_key;
  if found then
    if not exists(select 1 from public.aev_omikuji_accessory_draw_requests r where r.request_key=p_request_key and r.player_id=p_player_id) then
      raise exception 'accessory_request_conflict';
    end if;
    return query select c.accessory_id,c.display_name,c.category,c.rarity,c.model_key,c.default_color,false,false,true
      from public.aev_omikuji_accessory_catalog c where c.accessory_id=v_prior;
    return;
  end if;
  perform pg_advisory_xact_lock(hashtextextended(p_player_id::text,1));
  insert into public.aev_omikuji_accessory_pity(player_id,draws_since_normal) values(p_player_id,0) on conflict(player_id) do nothing;
  select p.draws_since_normal into v_since from public.aev_omikuji_accessory_pity p where p.player_id=p_player_id for update;

  if v_since>=9 and exists(
    select 1 from public.aev_omikuji_accessory_catalog c
    where c.is_enabled=true and c.rarity='normal'
      and not exists(select 1 from public.aev_omikuji_player_accessories a where a.player_id=p_player_id and a.accessory_id=c.accessory_id)
  ) then
    v_guaranteed:=true;
    v_rarity:='normal';
  else
    select r.rarity into v_rarity
    from (values
      ('normal'::text,70.0::double precision),
      ('rare'::text,20.0::double precision),
      ('super_rare'::text,7.0::double precision),
      ('epic'::text,2.5::double precision),
      ('legendary'::text,0.5::double precision)
    ) as r(rarity,weight)
    where exists(
      select 1 from public.aev_omikuji_accessory_catalog c
      where c.is_enabled=true and c.rarity=r.rarity
        and not exists(select 1 from public.aev_omikuji_player_accessories a where a.player_id=p_player_id and a.accessory_id=c.accessory_id)
    )
    order by -ln(greatest(random(),0.000000001))/r.weight
    limit 1;
  end if;
  if v_rarity is null then raise exception 'accessory_collection_complete'; end if;

  select c.* into v_item from public.aev_omikuji_accessory_catalog c
  where c.is_enabled=true and c.rarity=v_rarity
    and not exists(select 1 from public.aev_omikuji_player_accessories a where a.player_id=p_player_id and a.accessory_id=c.accessory_id)
  order by random() limit 1;
  if not found then raise exception 'accessory_collection_complete'; end if;

  insert into public.aev_omikuji_player_accessories(player_id,accessory_id,source,quantity)
  values(p_player_id,v_item.accessory_id,p_source,1)
  on conflict on constraint aev_omikuji_player_accessories_pkey do nothing;
  if not found then raise exception 'accessory_inventory_conflict'; end if;

  update public.aev_omikuji_accessory_pity
  set draws_since_normal=case when v_item.rarity='normal' then 0 else least(9,draws_since_normal+1) end,updated_at=now()
  where player_id=p_player_id;

  insert into public.aev_omikuji_accessory_draw_requests(request_key,player_id,accessory_id,draw_type)
  values(p_request_key,p_player_id,v_item.accessory_id,case when p_source='fortune_draw' then 'fortune' else 'lucky' end);
  return query select v_item.accessory_id,v_item.display_name,v_item.category,v_item.rarity,v_item.model_key,v_item.default_color,false,v_guaranteed,false;
end;
$function$;

create table if not exists public.aev_omikuji_admin_accessory_grants(
  id bigint generated always as identity primary key,
  player_id uuid not null references public.aev_omikuji_players(id) on delete cascade,
  admin_username text not null,
  granted_count integer not null default 0,
  created_at timestamptz not null default now()
);

create or replace function public.aev_omikuji_admin_grant_all_accessories(p_player_id uuid,p_admin_username text)
returns table(granted_count integer,total_count integer)
language plpgsql security definer set search_path to 'public','pg_temp'
as $function$
declare v_granted integer:=0;v_total integer:=0;
begin
  if p_player_id is null or p_admin_username is null or length(trim(p_admin_username))<1 then raise exception 'invalid_admin_accessory_grant'; end if;
  insert into public.aev_omikuji_player_accessories(player_id,accessory_id,source,quantity)
  select p_player_id,c.accessory_id,'admin',1 from public.aev_omikuji_accessory_catalog c where c.is_enabled=true
  on conflict on constraint aev_omikuji_player_accessories_pkey do nothing;
  get diagnostics v_granted=row_count;
  select count(*)::integer into v_total from public.aev_omikuji_accessory_catalog c where c.is_enabled=true;
  insert into public.aev_omikuji_admin_accessory_grants(player_id,admin_username,granted_count) values(p_player_id,trim(p_admin_username),v_granted);
  return query select v_granted,v_total;
end;
$function$;

revoke all on function public.aev_omikuji_admin_grant_all_accessories(uuid,text) from public,anon,authenticated;
grant execute on function public.aev_omikuji_admin_grant_all_accessories(uuid,text) to service_role;
revoke all on table public.aev_omikuji_admin_accessory_grants from public,anon,authenticated;
grant select,insert on table public.aev_omikuji_admin_accessory_grants to service_role;
