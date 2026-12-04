-- AevOmikuji v3.31: multi-target and excluded results for probability-up events
ALTER TABLE public.aev_omikuji_events
  ADD COLUMN IF NOT EXISTS target_results text[] NOT NULL DEFAULT '{}',
  ADD COLUMN IF NOT EXISTS excluded_results text[] NOT NULL DEFAULT '{}';

UPDATE public.aev_omikuji_events
SET target_results = ARRAY[target_result]
WHERE COALESCE(array_length(target_results, 1), 0) = 0
  AND target_result IS NOT NULL
  AND target_result <> '';
