-- Restore the server-only privileges required by player-auth.
-- No direct access is granted to anon or authenticated roles.
grant select on table
  public.aev_omikuji_accessory_catalog,
  public.aev_omikuji_player_accessories,
  public.aev_omikuji_accessory_pity,
  public.aev_omikuji_draw_logs
to service_role;

grant select, insert, update, delete on table
  public.aev_omikuji_player_characters
to service_role;
