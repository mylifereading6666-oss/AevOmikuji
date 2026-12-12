create or replace function public.broadcast_aev_app_version_update()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if TG_OP = 'UPDATE'
     and OLD.version is not distinct from NEW.version
     and OLD.title is not distinct from NEW.title
     and OLD.message is not distinct from NEW.message
     and OLD.is_published is not distinct from NEW.is_published then
    return NEW;
  end if;

  perform realtime.send(
    jsonb_build_object(
      'app_id', NEW.app_id,
      'version', NEW.version,
      'title', NEW.title,
      'message', NEW.message,
      'is_published', NEW.is_published
    ),
    'version-changed',
    'app-version-updates',
    false
  );
  return NEW;
end;
$$;

revoke all on function public.broadcast_aev_app_version_update() from public, anon, authenticated;

drop trigger if exists aev_app_version_broadcast on public.aev_app_updates;
create trigger aev_app_version_broadcast
after insert or update on public.aev_app_updates
for each row
execute function public.broadcast_aev_app_version_update();