-- Account-scoped cloud history and safe browser preference synchronization.
create table if not exists public.aev_omikuji_player_cloud_data (
  player_id uuid primary key references public.aev_omikuji_players(id) on delete cascade,
  history_fortune jsonb not null default '[]'::jsonb,
  history_lucky jsonb not null default '[]'::jsonb,
  browser_settings jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now(),
  constraint aev_omikuji_cloud_fortune_array check (jsonb_typeof(history_fortune)='array'),
  constraint aev_omikuji_cloud_lucky_array check (jsonb_typeof(history_lucky)='array'),
  constraint aev_omikuji_cloud_settings_object check (jsonb_typeof(browser_settings)='object')
);
alter table public.aev_omikuji_player_cloud_data enable row level security;
revoke all on public.aev_omikuji_player_cloud_data from public,anon,authenticated;
grant all on public.aev_omikuji_player_cloud_data to service_role;

create or replace function public.aev_omikuji_sync_player_cloud_data(
 p_player_id uuid,p_history_fortune jsonb,p_history_lucky jsonb,p_browser_settings jsonb
)
returns jsonb
language plpgsql
security definer
set search_path=public,pg_temp
as $$
declare v_row public.aev_omikuji_player_cloud_data%rowtype;
begin
 if p_player_id is null then raise exception 'player_required'; end if;
 if jsonb_typeof(coalesce(p_history_fortune,'[]'::jsonb))<>'array'
   or jsonb_typeof(coalesce(p_history_lucky,'[]'::jsonb))<>'array'
   or jsonb_typeof(coalesce(p_browser_settings,'{}'::jsonb))<>'object' then
   raise exception 'invalid_cloud_data';
 end if;
 insert into public.aev_omikuji_player_cloud_data
 (player_id,history_fortune,history_lucky,browser_settings,updated_at)
 values(p_player_id,coalesce(p_history_fortune,'[]'::jsonb),
   coalesce(p_history_lucky,'[]'::jsonb),coalesce(p_browser_settings,'{}'::jsonb),now())
 on conflict(player_id) do update set
  history_fortune=(
   select coalesce(jsonb_agg(x.value order by x.value->>'iso' asc),'[]'::jsonb)
   from (
    select value from (
     select distinct on (value->>'id') value
     from jsonb_array_elements(
       coalesce(aev_omikuji_player_cloud_data.history_fortune,'[]'::jsonb)||
       coalesce(excluded.history_fortune,'[]'::jsonb)
     ) value
     where coalesce(value->>'id','')<>''
     order by value->>'id',value->>'iso' desc
    ) d order by value->>'iso' desc limit 500
   ) x
  ),
  history_lucky=(
   select coalesce(jsonb_agg(x.value order by x.value->>'iso' asc),'[]'::jsonb)
   from (
    select value from (
     select distinct on (value->>'id') value
     from jsonb_array_elements(
       coalesce(aev_omikuji_player_cloud_data.history_lucky,'[]'::jsonb)||
       coalesce(excluded.history_lucky,'[]'::jsonb)
     ) value
     where coalesce(value->>'id','')<>''
     order by value->>'id',value->>'iso' desc
    ) d order by value->>'iso' desc limit 500
   ) x
  ),
  browser_settings=coalesce(aev_omikuji_player_cloud_data.browser_settings,'{}'::jsonb)||
    coalesce(excluded.browser_settings,'{}'::jsonb),
  updated_at=now()
 returning * into v_row;
 return to_jsonb(v_row);
end;
$$;
revoke all on function public.aev_omikuji_sync_player_cloud_data(uuid,jsonb,jsonb,jsonb) from public,anon,authenticated;
grant execute on function public.aev_omikuji_sync_player_cloud_data(uuid,jsonb,jsonb,jsonb) to service_role;
