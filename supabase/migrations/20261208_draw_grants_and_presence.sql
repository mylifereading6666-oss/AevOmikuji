-- AevOmikuji v3.34: manual bonus draws and public account presence counts
CREATE TABLE IF NOT EXISTS public.aev_omikuji_player_bonus_draws (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  player_id uuid NOT NULL REFERENCES public.aev_omikuji_players(id) ON DELETE CASCADE,
  draw_type text NOT NULL CHECK (draw_type IN ('fortune', 'lucky')),
  granted_count integer NOT NULL CHECK (granted_count BETWEEN 1 AND 100000),
  used_count integer NOT NULL DEFAULT 0 CHECK (used_count >= 0 AND used_count <= granted_count),
  note text NOT NULL DEFAULT '',
  granted_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS aev_omikuji_player_bonus_draws_player_type_idx
  ON public.aev_omikuji_player_bonus_draws (player_id, draw_type, created_at, id);

ALTER TABLE public.aev_omikuji_player_bonus_draws ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.aev_omikuji_player_bonus_draws FROM PUBLIC, anon, authenticated;
GRANT ALL ON public.aev_omikuji_player_bonus_draws TO service_role;

CREATE TABLE IF NOT EXISTS public.aev_omikuji_player_presence (
  player_id uuid PRIMARY KEY REFERENCES public.aev_omikuji_players(id) ON DELETE CASCADE,
  last_seen_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS aev_omikuji_player_presence_last_seen_idx
  ON public.aev_omikuji_player_presence (last_seen_at DESC);

ALTER TABLE public.aev_omikuji_player_presence ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.aev_omikuji_player_presence FROM PUBLIC, anon, authenticated;
GRANT ALL ON public.aev_omikuji_player_presence TO service_role;

CREATE OR REPLACE FUNCTION public.aev_omikuji_player_bonus_draw_quota(
  p_player_id uuid,
  p_draw_type text,
  p_consume boolean DEFAULT false
)
RETURNS TABLE(allowed boolean, granted_count integer, used_count integer, remaining_count integer)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $function$
DECLARE
  v_id uuid;
  v_granted bigint := 0;
  v_used bigint := 0;
  v_consumed boolean := false;
BEGIN
  IF p_draw_type NOT IN ('fortune', 'lucky') THEN
    RAISE EXCEPTION 'invalid_draw_type';
  END IF;

  IF p_consume THEN
    SELECT d.id INTO v_id
    FROM public.aev_omikuji_player_bonus_draws d
    WHERE d.player_id = p_player_id
      AND d.draw_type = p_draw_type
      AND d.used_count < d.granted_count
    ORDER BY d.created_at, d.id
    FOR UPDATE SKIP LOCKED
    LIMIT 1;

    IF v_id IS NOT NULL THEN
      UPDATE public.aev_omikuji_player_bonus_draws
      SET used_count = used_count + 1
      WHERE id = v_id AND used_count < granted_count;
      v_consumed := FOUND;
    END IF;
  END IF;

  SELECT COALESCE(SUM(d.granted_count), 0), COALESCE(SUM(d.used_count), 0)
    INTO v_granted, v_used
  FROM public.aev_omikuji_player_bonus_draws d
  WHERE d.player_id = p_player_id AND d.draw_type = p_draw_type;

  RETURN QUERY SELECT
    CASE WHEN p_consume THEN v_consumed ELSE (v_granted > v_used) END,
    v_granted::integer,
    v_used::integer,
    GREATEST(v_granted - v_used, 0)::integer;
END;
$function$;

CREATE OR REPLACE FUNCTION public.aev_omikuji_admin_grant_draws(
  p_player_id uuid,
  p_draw_type text,
  p_quantity integer,
  p_note text DEFAULT '',
  p_granted_by text DEFAULT 'admin'
)
RETURNS TABLE(recipient_count integer, granted_count bigint)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $function$
DECLARE
  v_recipients integer := 0;
BEGIN
  IF p_draw_type NOT IN ('fortune', 'lucky')
     OR p_quantity IS NULL OR p_quantity < 1 OR p_quantity > 100000 THEN
    RAISE EXCEPTION 'invalid_draw_grant';
  END IF;

  IF p_player_id IS NULL THEN
    INSERT INTO public.aev_omikuji_player_bonus_draws
      (player_id, draw_type, granted_count, note, granted_by)
    SELECT p.id, p_draw_type, p_quantity, COALESCE(p_note, ''), COALESCE(p_granted_by, 'admin')
    FROM public.aev_omikuji_players p;
    GET DIAGNOSTICS v_recipients = ROW_COUNT;
  ELSE
    INSERT INTO public.aev_omikuji_player_bonus_draws
      (player_id, draw_type, granted_count, note, granted_by)
    SELECT p.id, p_draw_type, p_quantity, COALESCE(p_note, ''), COALESCE(p_granted_by, 'admin')
    FROM public.aev_omikuji_players p
    WHERE p.id = p_player_id;
    GET DIAGNOSTICS v_recipients = ROW_COUNT;
    IF v_recipients = 0 THEN
      RAISE EXCEPTION 'target_player_not_found';
    END IF;
  END IF;

  RETURN QUERY SELECT v_recipients, v_recipients::bigint * p_quantity::bigint;
END;
$function$;

CREATE OR REPLACE FUNCTION public.aev_omikuji_public_stats()
RETURNS TABLE(registered_count bigint, online_count bigint)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $function$
  SELECT
    (SELECT COUNT(*) FROM public.aev_omikuji_players),
    (SELECT COUNT(*) FROM public.aev_omikuji_player_presence
      WHERE last_seen_at >= now() - interval '2 minutes');
$function$;

REVOKE ALL ON FUNCTION public.aev_omikuji_player_bonus_draw_quota(uuid, text, boolean) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.aev_omikuji_admin_grant_draws(uuid, text, integer, text, text) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.aev_omikuji_public_stats() FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.aev_omikuji_player_bonus_draw_quota(uuid, text, boolean) TO service_role;
GRANT EXECUTE ON FUNCTION public.aev_omikuji_admin_grant_draws(uuid, text, integer, text, text) TO service_role;
GRANT EXECUTE ON FUNCTION public.aev_omikuji_public_stats() TO service_role;
