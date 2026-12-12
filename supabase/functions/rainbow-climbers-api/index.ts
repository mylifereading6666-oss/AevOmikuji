const SUPABASE_URL = Deno.env.get("SUPABASE_URL")!;
const SERVICE_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
const SESSION_KEY = SERVICE_KEY;
const ALLOWED_ORIGIN = "https://mylifereading6666-oss.github.io";
const encoder = new TextEncoder();

function response(data: unknown, status = 200, origin = ALLOWED_ORIGIN) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "access-control-allow-origin": origin,
      "access-control-allow-headers": "authorization, content-type",
      "access-control-allow-methods": "POST, OPTIONS",
      "vary": "Origin",
    },
  });
}
function fromBase64url(value: string) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normalized + "=".repeat((4 - normalized.length % 4) % 4));
  return Uint8Array.from(binary, (c) => c.charCodeAt(0));
}
async function verifyToken(token: string) {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  try {
    const body = parts[0] + "." + parts[1];
    const key = await crypto.subtle.importKey(
      "raw", encoder.encode(SESSION_KEY),
      { name: "HMAC", hash: "SHA-256" }, false, ["verify"],
    );
    const valid = await crypto.subtle.verify(
      "HMAC", key, fromBase64url(parts[2]), encoder.encode(body),
    );
    if (!valid) return null;
    const payload = JSON.parse(new TextDecoder().decode(fromBase64url(parts[1])));
    if (payload.iss !== "AevOmikuji" || !payload.sub ||
        payload.exp < Math.floor(Date.now() / 1000) ||
        !["player", "admin"].includes(payload.role || "player")) return null;
    return { sub: String(payload.sub), role: payload.role || "player" };
  } catch {
    return null;
  }
}
async function db(path: string, init: RequestInit = {}) {
  const res = await fetch(SUPABASE_URL + "/rest/v1/" + path, {
    ...init,
    headers: {
      apikey: SERVICE_KEY,
      authorization: "Bearer " + SERVICE_KEY,
      "content-type": "application/json",
      ...(init.headers || {}),
    },
  });
  const raw = await res.text();
  if (!res.ok) throw new Error("database_error_" + res.status + ":" + raw.slice(0, 240));
  return raw ? JSON.parse(raw) : null;
}
async function authenticated(req: Request) {
  const auth = req.headers.get("authorization") || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  const identity = await verifyToken(token);
  if (!identity) return null;

  if (identity.role === "admin") {
    const rows = await db("aev_omikuji_admins?select=username,is_enabled&username=eq." +
      encodeURIComponent(identity.sub) + "&limit=1");
    if (!rows?.[0]?.is_enabled) return null;
    return { id: null, username: rows[0].username, isAdmin: true };
  }

  const players = await db("aev_omikuji_players?select=id&id=eq." +
    encodeURIComponent(identity.sub) + "&limit=1");
  if (!players?.length) return null;
  return { id: players[0].id, username: null, isAdmin: false };
}
async function rpc(name: string, args: Record<string, unknown>) {
  return await db("rpc/" + name, { method: "POST", body: JSON.stringify(args) });
}

Deno.serve(async (req: Request) => {
  const origin = req.headers.get("origin") || "";
  if (req.method === "OPTIONS") {
    if (origin !== ALLOWED_ORIGIN) return new Response(null, { status: 403 });
    return response({}, 200, origin);
  }
  if (origin !== ALLOWED_ORIGIN) return response({ error: "origin_not_allowed" }, 403);
  if (req.method !== "POST") return response({ error: "method_not_allowed" }, 405);

  try {
    const body = await req.json();
    const action = String(body.action || "");
    const user = await authenticated(req);
    if (!user) return response({ error: "session_expired" }, 401, origin);

    if (action === "presence-heartbeat") {
      if (!user.id) return response({ error: "player_session_required" }, 403, origin);
      await db("rainbow_climbers_presence?on_conflict=player_id", {
        method: "POST",
        headers: { Prefer: "resolution=merge-duplicates,return=minimal" },
        body: JSON.stringify({ player_id: user.id, last_seen_at: new Date().toISOString() }),
      });
      return response({ ok: true }, 200, origin);
    }

    if (action === "public-stats") {
      const rows = await db("rainbow_climbers_presence?select=player_id&last_seen_at=gte." +
        encodeURIComponent(new Date(Date.now() - 90_000).toISOString()));
      return response({ ok: true, online_count: rows.length }, 200, origin);
    }

    if (action === "room-join") {
      if (!user.id) return response({ error: "player_session_required" }, 403, origin);
      const difficulty = String(body.difficulty || "");
      const capacity = Number(body.capacity);
      const displayName = String(body.display_name || "プレイヤー").slice(0, 24);
      const payload = await rpc("rainbow_climbers_join_room", {
        p_player_id: user.id,
        p_difficulty: difficulty,
        p_capacity: capacity,
        p_display_name: displayName,
        p_is_admin: false,
      });
      return response({ ok: true, ...payload }, 200, origin);
    }

    if (action === "room-poll") {
      if (!user.id || !body.room_id) return response({ error: "invalid_room" }, 400, origin);
      const membership = await db("rainbow_climbers_room_players?select=room_id&room_id=eq." +
        encodeURIComponent(String(body.room_id)) + "&player_id=eq." + encodeURIComponent(user.id) + "&limit=1");
      if (!membership.length) return response({ error: "not_in_room" }, 403, origin);
      const payload = await rpc("rainbow_climbers_refresh_room", { p_room_id: body.room_id });
      return response({ ok: true, ...payload }, 200, origin);
    }

    if (action === "room-leave") {
      if (!user.id || !body.room_id) return response({ error: "invalid_room" }, 400, origin);
      const ok = await rpc("rainbow_climbers_leave_room", {
        p_room_id: body.room_id, p_player_id: user.id,
      });
      return response({ ok: Boolean(ok) }, 200, origin);
    }

    return response({ error: "unknown_action" }, 400, origin);
  } catch (error) {
    const message = error instanceof Error ? error.message : "internal_error";
    return response({ error: "request_failed", detail: message.slice(0, 300) }, 500, origin);
  }
});
