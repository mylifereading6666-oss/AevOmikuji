-- AevOmikuji 確率アップイベント
-- Supabase SQL Editor で1回実行してください。
CREATE TABLE IF NOT EXISTS public.aev_omikuji_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  title text NOT NULL,
  description text NOT NULL DEFAULT '',
  draw_type text NOT NULL,
  target_result text NOT NULL,
  multiplier numeric(4,1) NOT NULL,
  starts_at timestamptz NOT NULL,
  ends_at timestamptz NOT NULL,
  is_enabled boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.aev_omikuji_events
  ADD COLUMN IF NOT EXISTS title text NOT NULL DEFAULT '確率アップイベント',
  ADD COLUMN IF NOT EXISTS description text NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS draw_type text NOT NULL DEFAULT 'lucky',
  ADD COLUMN IF NOT EXISTS target_result text NOT NULL DEFAULT '当たり',
  ADD COLUMN IF NOT EXISTS multiplier numeric(4,1) NOT NULL DEFAULT 2,
  ADD COLUMN IF NOT EXISTS starts_at timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN IF NOT EXISTS ends_at timestamptz NOT NULL DEFAULT (now() + interval '1 day'),
  ADD COLUMN IF NOT EXISTS is_enabled boolean NOT NULL DEFAULT true,
  ADD COLUMN IF NOT EXISTS created_at timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN IF NOT EXISTS updated_at timestamptz NOT NULL DEFAULT now();

CREATE INDEX IF NOT EXISTS aev_omikuji_events_active_period_idx
  ON public.aev_omikuji_events (is_enabled, starts_at, ends_at);

ALTER TABLE public.aev_omikuji_events ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.aev_omikuji_events FROM anon, authenticated;
GRANT ALL ON TABLE public.aev_omikuji_events TO service_role;
