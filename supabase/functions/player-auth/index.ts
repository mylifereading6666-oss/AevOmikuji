const SUPABASE_URL = Deno.env.get("SUPABASE_URL")!;
const SERVICE_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
const SESSION_KEY = SERVICE_KEY;
const ALLOWED_ORIGIN = "https://mylifereading6666-oss.github.io";
const ITERATIONS = 310_000;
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

function randomBytes(length: number) {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}
function hex(bytes: Uint8Array) {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function base64url(bytes: Uint8Array) {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}
function fromBase64url(value: string) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normalized + "=".repeat((4 - normalized.length % 4) % 4));
  return Uint8Array.from(binary, (c) => c.charCodeAt(0));
}
async function sha256(value: string) {
  return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(value))));
}
async function passwordHash(password: string, saltHex: string) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: fromHex(saltHex), iterations: ITERATIONS },
    key,
    256,
  );
  return hex(new Uint8Array(bits));
}
function fromHex(value: string) {
  const out = new Uint8Array(value.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(value.slice(i * 2, i * 2 + 2), 16);
  return out;
}
async function signToken(playerId: string, role = "player") {
  const header = base64url(encoder.encode(JSON.stringify({ alg: "HS256", typ: "JWT" })));
  const payload = base64url(encoder.encode(JSON.stringify({
    sub: playerId,
    role,
    exp: Math.floor(Date.now() / 1000) + 60 * 60 * 24 * 365,
    iss: "AevOmikuji",
  })));
  const body = header + "." + payload;
  const key = await crypto.subtle.importKey("raw", encoder.encode(SESSION_KEY), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const signature = new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(body)));
  return body + "." + base64url(signature);
}
async function verifyToken(token: string, expectedRole = "player") {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const body = parts[0] + "." + parts[1];
  const key = await crypto.subtle.importKey("raw", encoder.encode(SESSION_KEY), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
  const valid = await crypto.subtle.verify("HMAC", key, fromBase64url(parts[2]), encoder.encode(body));
  if (!valid) return null;
  const payload = JSON.parse(new TextDecoder().decode(fromBase64url(parts[1])));
  if (payload.iss !== "AevOmikuji" || !payload.sub || payload.exp < Math.floor(Date.now() / 1000)) return null;
  if ((payload.role || "player") !== expectedRole) return null;
  return payload.sub as string;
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
  const text = await res.text();
  if (!res.ok) {
    let diagnostic = text.slice(0, 300);
    try {
      const parsed = JSON.parse(text);
      diagnostic = JSON.stringify({
        code: parsed.code || null,
        message: parsed.message || null,
        hint: parsed.hint || null,
      }).slice(0, 500);
    } catch {
      // Keep the bounded response text when PostgREST does not return JSON.
    }
    throw new Error("database_error_" + res.status + ":" + diagnostic);
  }
  return text ? JSON.parse(text) : null;
}
function makeCredentials() {
  const id = "AEV-" + hex(randomBytes(12)).toUpperCase().match(/.{1,4}/g)!.join("-");
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%";
  const bytes = randomBytes(24);
  let password = "";
  for (const b of bytes) password += alphabet[b % alphabet.length];
  return { id, password };
}

Deno.serve(async (req: Request) => {
  const origin = req.headers.get("origin") || "";
  if (req.method === "OPTIONS") {
    if (origin !== ALLOWED_ORIGIN) return new Response(null, { status: 403 });
    return response({}, 200, origin);
  }
  if (origin !== ALLOWED_ORIGIN) return response({ error: "origin_not_allowed" }, 403, ALLOWED_ORIGIN);
  if (req.method !== "POST") return response({ error: "method_not_allowed" }, 405);

  let action = "";
  try {
    const body = await req.json();
    action = String(body.action || "");

    if (action === "register") {
      const credentials = makeCredentials();
      const idHash = await sha256(credentials.id);
      const salt = hex(randomBytes(16));
      const hash = await passwordHash(credentials.password, salt);
      const inserted = await db("aev_omikuji_players?select=id", {
        method: "POST",
        headers: { Prefer: "return=representation" },
        body: JSON.stringify({
          player_token_hash: idHash,
          anonymous_id_suffix: credentials.id.replace(/-/g, "").slice(-6),
          password_hash: "pbkdf2$" + ITERATIONS + "$" + salt + "$" + hash,
        }),
      });
      const playerId = inserted?.[0]?.id;
      if (!playerId) throw new Error("player_creation_failed");
      return response({
        ok: true,
        anonymous_id: credentials.id,
        password: credentials.password,
        session_token: await signToken(playerId),
      }, 201, origin);
    }

    if (action === "login") {
      const id = String(body.anonymous_id || "").trim().toUpperCase();
      const password = String(body.password || "");
      if (!/^AEV-(?:[0-9A-F]{4}-){5}[0-9A-F]{4}$/.test(id) || password.length < 8 || password.length > 128) {
        return response({ error: "invalid_credentials" }, 400, origin);
      }
      const idHash = await sha256(id);
      const rows = await db("aev_omikuji_players?select=id,password_hash&player_token_hash=eq." + idHash + "&limit=1");
      const row = rows?.[0];
      if (!row?.password_hash) return response({ error: "invalid_credentials" }, 401, origin);
      const [scheme, rounds, salt, storedHash] = String(row.password_hash).split("$");
      if (scheme !== "pbkdf2" || Number(rounds) !== ITERATIONS || !salt || !storedHash) {
        return response({ error: "account_format_error" }, 500, origin);
      }
      const candidate = await passwordHash(password, salt);
      if (candidate !== storedHash) return response({ error: "invalid_credentials" }, 401, origin);
      // The full AEV ID has just been verified against its stored hash.
      // Persist only its normalized six-character suffix for future suffix searches.
      const suffix = id.replace(/-/g, "").slice(-6);
      await db("aev_omikuji_players?id=eq." + encodeURIComponent(row.id) + "&anonymous_id_suffix=is.null", {
        method: "PATCH",
        headers: { Prefer: "return=minimal" },
        body: JSON.stringify({ anonymous_id_suffix: suffix }),
      });
      return response({ ok: true, session_token: await signToken(row.id) }, 200, origin);
    }

    if (action === "public-stats") {
      const rows = await db("rpc/aev_omikuji_public_stats", { method: "POST", body: JSON.stringify({}) });
      const stats = Array.isArray(rows) ? rows[0] : rows;
      if (!stats) throw new Error("public_stats_empty");
      return response({ ok: true, registered_count: Number(stats.registered_count) || 0, online_count: Number(stats.online_count) || 0 }, 200, origin);
    }

    if (action === "presence-heartbeat") {
      const bearer = req.headers.get("authorization") || "";
      const token = bearer.startsWith("Bearer ") ? bearer.slice(7) : "";
      const playerId = await verifyToken(token, "player");
      if (!playerId) return response({ error: "session_expired" }, 401, origin);
      await db("aev_omikuji_player_presence?on_conflict=player_id", {
        method: "POST",
        headers: { Prefer: "resolution=merge-duplicates,return=minimal" },
        body: JSON.stringify({ player_id: playerId, last_seen_at: new Date().toISOString() }),
      });
      return response({ ok: true }, 200, origin);
    }

    if (action === "change-password") {
      const bearer = req.headers.get("authorization") || "";
      const token = bearer.startsWith("Bearer ") ? bearer.slice(7) : String(body.session_token || "");
      const playerId = await verifyToken(token, "player");
      if (!playerId) return response({ error: "session_expired" }, 401, origin);
      const currentPassword = String(body.current_password || "");
      const newPassword = String(body.new_password || "");
      if (currentPassword.length < 8 || currentPassword.length > 128 || newPassword.length < 8 || newPassword.length > 128) {
        return response({ error: "invalid_password_length" }, 400, origin);
      }
      const rows = await db("aev_omikuji_players?select=id,password_hash&id=eq." + encodeURIComponent(playerId) + "&limit=1");
      const row = rows?.[0];
      if (!row?.password_hash) return response({ error: "session_expired" }, 401, origin);
      const [scheme, rounds, salt, storedHash] = String(row.password_hash).split("$");
      if (scheme !== "pbkdf2" || Number(rounds) !== ITERATIONS || !salt || !storedHash) {
        return response({ error: "account_format_error" }, 500, origin);
      }
      const candidate = await passwordHash(currentPassword, salt);
      if (candidate !== storedHash) return response({ error: "current_password_incorrect" }, 401, origin);
      const newSalt = hex(randomBytes(16));
      const newHash = await passwordHash(newPassword, newSalt);
      await db("aev_omikuji_players?id=eq." + encodeURIComponent(playerId), {
        method: "PATCH",
        headers: { Prefer: "return=minimal" },
        body: JSON.stringify({ password_hash: "pbkdf2$" + ITERATIONS + "$" + newSalt + "$" + newHash }),
      });
      return response({ ok: true }, 200, origin);
    }

    if (action === "session") {
      const bearer = req.headers.get("authorization") || "";
      const token = bearer.startsWith("Bearer ") ? bearer.slice(7) : String(body.session_token || "");
      const playerId = await verifyToken(token);
      if (!playerId) return response({ error: "session_expired" }, 401, origin);
      const rows = await db("aev_omikuji_players?select=id,created_at&id=eq." + encodeURIComponent(playerId) + "&limit=1");
      if (!rows?.length) return response({ error: "session_expired" }, 401, origin);
      return response({ ok: true, player: { id: rows[0].id, created_at: rows[0].created_at }, session_token: await signToken(playerId) }, 200, origin);
    }
    if (action === "player-cloud-load" || action === "player-cloud-sync") {
      const bearer = req.headers.get("authorization") || "";
      const token = bearer.startsWith("Bearer ") ? bearer.slice(7) : "";
      const playerId = await verifyToken(token, "player");
      if (!playerId) return response({ error: "session_expired" }, 401, origin);
      if (action === "player-cloud-load") {
        const rows = await db("aev_omikuji_player_cloud_data?select=history_fortune,history_lucky,browser_settings,updated_at&player_id=eq." + encodeURIComponent(playerId) + "&limit=1");
        const data = rows?.[0] || { history_fortune: [], history_lucky: [], browser_settings: {}, updated_at: null };
        return response({ ok: true, data }, 200, origin);
      }
      const sanitizeHistory = (input: unknown, type: "fortune" | "lucky") => {
        if (!Array.isArray(input) || input.length > 500) throw new Error("invalid_history");
        return input.slice(0, 500).map((item: any) => {
          if (!item || typeof item !== "object" || Array.isArray(item)) throw new Error("invalid_history_item");
          const id = String(item.id || "");
          if (!/^[A-Za-z0-9._:-]{1,100}$/.test(id)) throw new Error("invalid_history_id");
          return {
            id, type,
            result: String(item.result || "").slice(0, 100),
            message: String(item.message || "").slice(0, 500),
            icon: String(item.icon || "").slice(0, 16),
            themeReward: typeof item.themeReward === "string" ? item.themeReward.slice(0, 40) : null,
            iso: typeof item.iso === "string" && item.iso.length <= 40 ? item.iso : null,
            timestamp: String(item.timestamp || "").slice(0, 40),
            window: String(item.window || "").slice(0, 10),
            seed: Number.isSafeInteger(Number(item.seed)) ? Number(item.seed) : 0,
            test: Boolean(item.test),
          };
        });
      };
      const settingsInput = body.browser_settings && typeof body.browser_settings === "object" && !Array.isArray(body.browser_settings)
        ? body.browser_settings as Record<string, unknown> : {};
      const browserSettings: Record<string, unknown> = {};
      if (typeof settingsInput.sound_enabled === "boolean") browserSettings.sound_enabled = settingsInput.sound_enabled;
      if (typeof settingsInput.reduced_motion === "boolean") browserSettings.reduced_motion = settingsInput.reduced_motion;
      if (["ja", "en", "system"].includes(String(settingsInput.language))) browserSettings.language = String(settingsInput.language);
      if (typeof settingsInput.theme_active === "string") browserSettings.theme_active = settingsInput.theme_active.slice(0, 40);
      if (Number.isInteger(settingsInput.history_limit)) browserSettings.history_limit = Math.max(50, Math.min(500, Number(settingsInput.history_limit)));
      const data = await db("rpc/aev_omikuji_sync_player_cloud_data", {
        method: "POST",
        body: JSON.stringify({
          p_player_id: playerId,
          p_history_fortune: sanitizeHistory(body.fortune, "fortune"),
          p_history_lucky: sanitizeHistory(body.lucky, "lucky"),
          p_browser_settings: browserSettings,
        }),
      });
      return response({ ok: true, data: Array.isArray(data) ? data[0] : data }, 200, origin);
    }


    if (action === "ten-draw-quota") {
      const bearer=req.headers.get("authorization")||"",token=bearer.startsWith("Bearer ")?bearer.slice(7):"";
      const playerId=await verifyToken(token,"player");if(!playerId)return response({error:"session_expired"},401,origin);
      const drawType=String(body.draw_type||""),requestKeys=Array.isArray(body.request_keys)?body.request_keys.map((x:unknown)=>String(x)):[];
      if(!["fortune","lucky"].includes(drawType)||requestKeys.length!==10||new Set(requestKeys).size!==10||requestKeys.some((x:string)=>!/^[A-Za-z0-9._:-]{1,100}$/.test(x)))return response({error:"invalid_ten_draw_request"},400,origin);
      const now=new Date().toISOString(),active=await db("aev_omikuji_events?select=ten_draw_ticket_cost&draw_type=eq."+encodeURIComponent(drawType)+"&is_enabled=eq.true&starts_at=lte."+encodeURIComponent(now)+"&ends_at=gt."+encodeURIComponent(now));
      const ticketCost=(active||[]).reduce((v:number,x:Record<string,unknown>)=>Math.min(v,Number(x.ten_draw_ticket_cost)||10),10);
      const rows=await db("rpc/aev_omikuji_consume_ten_draw_tickets",{method:"POST",body:JSON.stringify({p_player_id:playerId,p_draw_type:drawType,p_request_keys:requestKeys,p_ticket_cost:ticketCost})});
      const row=Array.isArray(rows)?rows[0]:rows;if(!row)throw new Error("ten_draw_quota_response_empty");
      return response({ok:true,quota:{allowed:Boolean(row.allowed),remaining_count:Math.max(0,Number(row.remaining_count)||0),consumed_count:Math.max(0,Number(row.consumed_count)||0),duplicate_request:row.duplicate_request===true,ticket_cost:ticketCost}},200,origin);
    }

    if (action === "draw-quota") {
      const bearer = req.headers.get("authorization") || "";
      const token = bearer.startsWith("Bearer ") ? bearer.slice(7) : "";
      const playerId = await verifyToken(token, "player");
      if (!playerId) return response({ error: "session_expired" }, 401, origin);
      const drawType = String(body.draw_type || "");
      if (drawType !== "fortune" && drawType !== "lucky") return response({ error: "invalid_draw_type" }, 400, origin);
      const consume = body.consume === true;
      let quota: Record<string, unknown>;
      if (consume) {
        const requestKey = String(body.request_key || "");
        if (!/^[A-Za-z0-9._:-]{1,100}$/.test(requestKey)) return response({ error: "invalid_draw_request_key" }, 400, origin);
        try {
          const rows = await db("rpc/aev_omikuji_consume_draw_quota_idempotent", {
            method: "POST",
            body: JSON.stringify({ p_player_id: playerId, p_draw_type: drawType, p_request_key: requestKey }),
          });
          const row = Array.isArray(rows) ? rows[0] : rows;
          if (!row) throw new Error("draw_quota_response_empty");
          quota = {
            allowed: Boolean(row.allowed),
            remaining_count: Math.max(0, Number(row.remaining_count) || 0),
            bonus_remaining_count: Math.max(0, Number(row.bonus_remaining_count) || 0),
            bonus_granted_count: Math.max(0, Number(row.bonus_granted_count) || 0),
            bonus_used_count: Math.max(0, Number(row.bonus_used_count) || 0),
            duplicate_request: row.duplicate_request === true,
          };
        } catch (error) {
          const detail = error instanceof Error ? error.message : "";
          if (detail.includes("draw_request_type_conflict")) return response({ error: "draw_request_type_conflict" }, 409, origin);
          throw error;
        }
      } else {
        const baseRows = await db("rpc/aev_omikuji_player_draw_quota", {
          method: "POST", body: JSON.stringify({ p_player_id: playerId, p_draw_type: drawType, p_consume: false }),
        });
        const base = Array.isArray(baseRows) ? baseRows[0] : baseRows;
        if (!base) throw new Error("draw_quota_response_empty");
        const bonusRows = await db("rpc/aev_omikuji_player_bonus_draw_quota", {
          method: "POST", body: JSON.stringify({ p_player_id: playerId, p_draw_type: drawType, p_consume: false }),
        });
        const bonus = Array.isArray(bonusRows) ? bonusRows[0] : bonusRows;
        if (!bonus) throw new Error("bonus_draw_quota_response_empty");
        quota = {
          ...base,
          allowed: Boolean(base.allowed || bonus.allowed),
          remaining_count: Math.max(0, Number(base.remaining_count) || 0) + Math.max(0, Number(bonus.remaining_count) || 0),
          bonus_remaining_count: Math.max(0, Number(bonus.remaining_count) || 0),
          bonus_granted_count: Math.max(0, Number(bonus.granted_count) || 0),
          bonus_used_count: Math.max(0, Number(bonus.used_count) || 0),
        };
      }
      return response({ ok: true, quota }, 200, origin);
    }

    if (action === "theme-load" || action === "theme-save") {
      const bearer = req.headers.get("authorization") || "";
      const token = bearer.startsWith("Bearer ") ? bearer.slice(7) : "";
      const playerId = await verifyToken(token, "player");
      if (!playerId) return response({ error: "session_expired" }, 401, origin);
      const allowedThemes = new Set([
        "default",
        "spring-sunny", "spring-cloudy", "spring-rainy", "spring-snowy", "spring-thunder",
        "summer-sunny", "summer-cloudy", "summer-rainy", "summer-snowy", "summer-thunder",
        "autumn-sunny", "autumn-cloudy", "autumn-rainy", "autumn-snowy", "autumn-thunder",
        "winter-sunny", "winter-cloudy", "winter-rainy", "winter-snowy", "winter-thunder",
        "golden", "rainbow",
      ]);
      if (action === "theme-load") {
        const rows = await db("aev_omikuji_player_theme_settings?select=unlocked_themes,active_theme&player_id=eq." + encodeURIComponent(playerId) + "&limit=1");
        const row = rows?.[0];
        return response({
          ok: true,
          has_saved: Boolean(row),
          themes: row ? {
            unlocked: Array.isArray(row.unlocked_themes) ? row.unlocked_themes : ["default"],
            active: typeof row.active_theme === "string" ? row.active_theme : "default",
          } : { unlocked: ["default"], active: "default" },
        }, 200, origin);
      }
      const incoming = body.themes && typeof body.themes === "object" ? body.themes : {};
      const requested = Array.isArray(incoming.unlocked) ? incoming.unlocked : ["default"];
      if (requested.length > 23 || requested.some((id: unknown) => typeof id !== "string" || !allowedThemes.has(id))) {
        return response({ error: "invalid_theme_data" }, 400, origin);
      }
      const existing = await db("aev_omikuji_player_theme_settings?select=unlocked_themes&player_id=eq." + encodeURIComponent(playerId) + "&limit=1");
      const merged = [...new Set(["default", ...(existing?.[0]?.unlocked_themes || []), ...requested])].filter((id) => allowedThemes.has(id));
      const requestedActive = typeof incoming.active === "string" && allowedThemes.has(incoming.active) ? incoming.active : "default";
      const active = merged.includes(requestedActive) ? requestedActive : "default";
      await db("aev_omikuji_player_theme_settings?on_conflict=player_id", {
        method: "POST",
        headers: { Prefer: "resolution=merge-duplicates,return=minimal" },
        body: JSON.stringify({
          player_id: playerId,
          unlocked_themes: merged,
          active_theme: active,
          updated_at: new Date().toISOString(),
        }),
      });
      return response({ ok: true, themes: { unlocked: merged, active } }, 200, origin);
    }



    if (action === "accessory-catalog" || action === "accessory-inventory" || action === "accessory-draw" ||
        action === "character-list" || action === "character-save" || action === "character-select" || action === "character-delete") {
      const bearer = req.headers.get("authorization") || "";
      const token = bearer.startsWith("Bearer ") ? bearer.slice(7) : "";
      const playerId = await verifyToken(token, "player");
      if (!playerId) return response({ error: "session_expired" }, 401, origin);

      if (action === "accessory-catalog") {
        const items = await db("aev_omikuji_accessory_catalog?select=accessory_id,display_name,category,rarity,model_key,default_color,sort_order&is_enabled=eq.true&order=sort_order.asc");
        return response({
          ok: true,
          accessories: items || [],
          rarity_rates: { normal: 70, rare: 20, super_rare: 7, epic: 2.5, legendary: 0.5 },
          rarity_rate_note: "未所持アイテムが残るレアリティ間で基本確率を再配分します。ノーマルは9回連続でノーマル以外の場合、次回保証されます。"
        }, 200, origin);
      }
      if (action === "accessory-inventory") {
        const [items, pity] = await Promise.all([
          db("aev_omikuji_player_accessories?select=accessory_id,source,first_obtained_at,quantity&player_id=eq." + encodeURIComponent(playerId) + "&order=first_obtained_at.desc"),
          db("aev_omikuji_accessory_pity?select=draws_since_normal&player_id=eq." + encodeURIComponent(playerId) + "&limit=1"),
        ]);
        return response({ ok: true, inventory: items || [], draws_since_normal: Number(pity?.[0]?.draws_since_normal || 0) }, 200, origin);
      }
      if (action === "accessory-draw") {
        const drawType = String(body.draw_type || "");
        const requestKey = String(body.request_key || "");
        if (!["fortune", "lucky"].includes(drawType) || !/^[A-Za-z0-9._:-]{1,100}$/.test(requestKey)) {
          return response({ error: "invalid_accessory_draw" }, 400, origin);
        }
        const [recordedDraw, authorizedDraw] = await Promise.all([
          db("aev_omikuji_draw_logs?select=request_key&player_id=eq." + encodeURIComponent(playerId) +
            "&request_key=eq." + encodeURIComponent(requestKey) + "&draw_type=eq." + encodeURIComponent(drawType) + "&limit=1"),
          db("aev_omikuji_draw_authorizations?select=request_key&player_id=eq." + encodeURIComponent(playerId) +
            "&request_key=eq." + encodeURIComponent(requestKey) + "&draw_type=eq." + encodeURIComponent(drawType) + "&limit=1"),
        ]);
        // 通常1回抽選はdraw_logs、10連はdraw_authorizationsで確定するため両方を許可する。
        if (!recordedDraw?.length && !authorizedDraw?.length) return response({ error: "draw_not_authorized" }, 403, origin);
        let rows;
        try {
          rows = await db("rpc/aev_omikuji_draw_accessory_idempotent", {
            method: "POST",
            body: JSON.stringify({
              p_player_id: playerId,
              p_source: drawType === "fortune" ? "fortune_draw" : "lucky_draw",
              p_request_key: requestKey,
            }),
          });
        } catch (error) {
          const detail = error instanceof Error ? error.message : "";
          if (detail.includes("accessory_collection_complete")) return response({ error: "accessory_collection_complete" }, 409, origin);
          if (detail.includes("accessory_request_conflict")) return response({ error: "accessory_request_conflict" }, 409, origin);
          throw error;
        }
        const item = Array.isArray(rows) ? rows[0] : rows;
        if (!item?.accessory_id) throw new Error("accessory_draw_failed");
        return response({ ok: true, accessory: item, duplicate_request: item.duplicate_request === true }, 200, origin);
      }
      if (action === "character-list") {
        const characters = await db("aev_omikuji_player_characters?select=id,character_name,is_selected,appearance,created_at,updated_at&player_id=eq." + encodeURIComponent(playerId) + "&order=created_at.asc");
        return response({ ok: true, characters: characters || [] }, 200, origin);
      }
      if (action === "character-select") {
        const id = String(body.id || "");
        if (id && !/^[0-9a-f-]{36}$/i.test(id)) return response({ error: "invalid_character_id" }, 400, origin);
        let selected = null;
        if (id) {
          const owned = await db("aev_omikuji_player_characters?select=id,character_name,appearance&id=eq." + encodeURIComponent(id) + "&player_id=eq." + encodeURIComponent(playerId) + "&limit=1");
          if (!owned?.length) return response({ error: "character_not_found" }, 404, origin);
          selected = owned[0];
        }
        await db("aev_omikuji_player_characters?player_id=eq." + encodeURIComponent(playerId), {
          method: "PATCH", headers: { Prefer: "return=minimal" },
          body: JSON.stringify({ is_selected: false, updated_at: new Date().toISOString() }),
        });
        if (selected) {
          const updated = await db("aev_omikuji_player_characters?id=eq." + encodeURIComponent(id) + "&player_id=eq." + encodeURIComponent(playerId) + "&select=id,character_name,appearance,is_selected", {
            method: "PATCH", headers: { Prefer: "return=representation" },
            body: JSON.stringify({ is_selected: true, updated_at: new Date().toISOString() }),
          });
          if (!updated?.length) throw new Error("character_selection_not_confirmed");
          selected = updated[0];
        }
        return response({ ok: true, character: selected }, 200, origin);
      }
      if (action === "character-save") {
        const id = String(body.id || "");
        const name = String(body.character_name || "").trim();
        const appearance = body.appearance && typeof body.appearance === "object" && !Array.isArray(body.appearance) ? body.appearance : {};
        const selected = body.is_selected === true;
        if (name.length < 1 || name.length > 24 || JSON.stringify(appearance).length > 160000 ||
            (id && !/^[0-9a-f-]{36}$/i.test(id))) return response({ error: "invalid_character_data" }, 400, origin);
        const accessoryIds = Array.isArray(appearance.accessoryIds) ? [...new Set(appearance.accessoryIds.map((x: unknown) => String(x)))] : [];
        if (accessoryIds.length > 30 || accessoryIds.some((x: string) => !/^[a-z0-9][a-z0-9_-]{1,79}$/.test(x))) {
          return response({ error: "invalid_character_accessories" }, 400, origin);
        }
        const colors = appearance.colors && typeof appearance.colors === "object" ? appearance.colors : {};
        for (const value of Object.values(colors)) {
          if (typeof value !== "string" || !/^#[0-9a-fA-F]{6}$/.test(value)) return response({ error: "invalid_character_color" }, 400, origin);
        }
        const decal = appearance.decal && typeof appearance.decal === "object" ? appearance.decal : {};
        if (decal.text !== undefined && (typeof decal.text !== "string" || Array.from(decal.text).length > 24)) return response({ error: "invalid_character_decal" }, 400, origin);
        if (decal.shape !== undefined && !["star","heart","bolt","circle","diamond","crown","none"].includes(String(decal.shape))) return response({ error: "invalid_character_decal" }, 400, origin);
        if (decal.pattern !== undefined && !["none","stripes","dots","checker","gradient"].includes(String(decal.pattern))) return response({ error: "invalid_character_decal" }, 400, origin);
        if (decal.color !== undefined && (typeof decal.color !== "string" || !/^#[0-9a-fA-F]{6}$/.test(decal.color))) return response({ error: "invalid_character_decal" }, 400, origin);
        if (decal.target !== undefined && !["both","clothes","hat"].includes(String(decal.target))) return response({ error: "invalid_character_decal" }, 400, origin);
        if (decal.paths !== undefined) {
          if (!Array.isArray(decal.paths) || decal.paths.length > 80) return response({ error: "invalid_character_decal" }, 400, origin);
          for (const path of decal.paths) {
            if (!path || !Array.isArray(path.points) || path.points.length > 80 ||
                !/^#[0-9a-fA-F]{6}$/.test(String(path.color || "")) ||
                !Number.isFinite(Number(path.width)) || Number(path.width) < 1 || Number(path.width) > 24 ||
                path.points.some((pt: any) => !pt || !Number.isFinite(Number(pt.x)) || !Number.isFinite(Number(pt.y)) ||
                  Number(pt.x) < 0 || Number(pt.x) > 1 || Number(pt.y) < 0 || Number(pt.y) > 1)) {
              return response({ error: "invalid_character_decal" }, 400, origin);
            }
          }
        }
        if (accessoryIds.length) {
          const owned = await db("aev_omikuji_player_accessories?select=accessory_id&player_id=eq." + encodeURIComponent(playerId) +
            "&accessory_id=in.(" + accessoryIds.map(encodeURIComponent).join(",") + ")");
          const ownedIds = new Set((owned || []).map((x: Record<string, unknown>) => String(x.accessory_id)));
          if (accessoryIds.some((x: string) => !ownedIds.has(x))) return response({ error: "accessory_not_owned" }, 403, origin);
          const catalogRows = await db("aev_omikuji_accessory_catalog?select=accessory_id,category&accessory_id=in.(" +
            accessoryIds.map(encodeURIComponent).join(",") + ")&is_enabled=eq.true");
          if ((catalogRows || []).length !== accessoryIds.length) return response({ error: "accessory_not_available" }, 403, origin);
          const categorySet = new Set<string>();
          for (const item of catalogRows || []) {
            const category = String(item.category || "");
            if (categorySet.has(category)) return response({ error: "only_one_accessory_per_category" }, 400, origin);
            categorySet.add(category);
          }
        }
        const count = await db("aev_omikuji_player_characters?select=id&player_id=eq." + encodeURIComponent(playerId));
        if (!id && (count || []).length >= 10) return response({ error: "character_limit_reached" }, 409, origin);
        if (selected) {
          await db("aev_omikuji_player_characters?player_id=eq." + encodeURIComponent(playerId), {
            method: "PATCH", headers: { Prefer: "return=minimal" },
            body: JSON.stringify({ is_selected: false, updated_at: new Date().toISOString() }),
          });
        }
        const payload = { player_id: playerId, character_name: name, appearance, is_selected: selected, updated_at: new Date().toISOString() };
        let saved;
        if (id) {
          saved = await db("aev_omikuji_player_characters?id=eq." + encodeURIComponent(id) + "&player_id=eq." + encodeURIComponent(playerId) + "&select=id,character_name,is_selected,appearance,created_at,updated_at", {
            method: "PATCH", headers: { Prefer: "return=representation" }, body: JSON.stringify(payload),
          });
        } else {
          saved = await db("aev_omikuji_player_characters?select=id,character_name,is_selected,appearance,created_at,updated_at", {
            method: "POST", headers: { Prefer: "return=representation" }, body: JSON.stringify(payload),
          });
        }
        if (!saved?.length) return response({ error: "character_not_found" }, 404, origin);
        return response({ ok: true, character: saved[0] }, 200, origin);
      }
      if (action === "character-delete") {
        const id = String(body.id || "");
        if (!/^[0-9a-f-]{36}$/i.test(id)) return response({ error: "invalid_character_id" }, 400, origin);
        const existing = await db("aev_omikuji_player_characters?select=id,is_selected&id=eq." + encodeURIComponent(id) + "&player_id=eq." + encodeURIComponent(playerId) + "&limit=1");
        if (!existing?.length) return response({ error: "character_not_found" }, 404, origin);
        const wasSelected = existing[0].is_selected === true;
        const deleted = await db("aev_omikuji_player_characters?id=eq." + encodeURIComponent(id) + "&player_id=eq." + encodeURIComponent(playerId), {
          method: "DELETE", headers: { Prefer: "return=representation" },
        });
        if (deleted?.length && wasSelected) {
          const remaining = await db("aev_omikuji_player_characters?select=id&player_id=eq." + encodeURIComponent(playerId) + "&order=created_at.asc&limit=1");
          if (remaining?.[0]?.id) {
            await db("aev_omikuji_player_characters?id=eq." + encodeURIComponent(remaining[0].id) + "&player_id=eq." + encodeURIComponent(playerId), {
              method: "PATCH", headers: { Prefer: "return=minimal" },
              body: JSON.stringify({ is_selected: true, updated_at: new Date().toISOString() }),
            });
          }
        }
        return response({ ok: true, deleted: Boolean(deleted?.length) }, 200, origin);
      }
    }

    if (action === "quest-list") {
      const bearer = req.headers.get("authorization") || "";
      const token = bearer.startsWith("Bearer ") ? bearer.slice(7) : "";
      const playerId = await verifyToken(token, "player");
      if (!playerId) return response({ error: "session_expired" }, 401, origin);
      const quests = await db("aev_omikuji_quests?select=id,title,description,completion_mode,has_period,starts_at,ends_at,is_enabled,created_at&is_enabled=eq.true&order=created_at.desc&limit=100");
      const ids = (quests || []).map((q: Record<string, unknown>) => String(q.id)).filter((id: string) => /^[0-9a-f-]{36}$/i.test(id));
      if (!ids.length) return response({ ok: true, quests: [] }, 200, origin);
      const filter = "in.(" + ids.join(",") + ")";
      const [conditions, rewards, progress, grantedRewards] = await Promise.all([
        db("aev_omikuji_quest_conditions?select=id,quest_id,condition_type,target_draw,target_result,required_count,sort_order&quest_id=" + encodeURIComponent(filter) + "&order=sort_order.asc"),
        db("aev_omikuji_quest_rewards?select=id,quest_id,reward_type,reward_code,reward_name,quantity,reward_settings&quest_id=" + encodeURIComponent(filter)),
        db("aev_omikuji_quest_progress?select=quest_id,condition_id,progress_count,is_completed,completed_at&player_id=eq." + encodeURIComponent(playerId) + "&quest_id=" + encodeURIComponent(filter)),
        db("aev_omikuji_player_rewards?select=quest_id,reward_type,reward_code,reward_name,quantity,used_quantity,granted_at,claimed_reward_type,claimed_reward_code,claimed_reward_name,claim_status&player_id=eq." + encodeURIComponent(playerId) + "&quest_id=" + encodeURIComponent(filter)),
      ]);
      return response({ ok: true, quests: (quests || []).map((q: Record<string, unknown>) => ({
        ...q,
        conditions: (conditions || []).filter((c: Record<string, unknown>) => c.quest_id === q.id),
        rewards: (rewards || []).filter((r: Record<string, unknown>) => r.quest_id === q.id),
        progress: (progress || []).filter((p: Record<string, unknown>) => p.quest_id === q.id),
        granted_rewards: (grantedRewards || []).filter((r: Record<string, unknown>) => r.quest_id === q.id),
      })) }, 200, origin);
    }

    if (action === "quest-record-draw") {
      const bearer = req.headers.get("authorization") || "";
      const token = bearer.startsWith("Bearer ") ? bearer.slice(7) : "";
      const playerId = await verifyToken(token, "player");
      if (!playerId) return response({ error: "session_expired" }, 401, origin);
      const drawType = String(body.draw_type || "");
      const resultCode = String(body.result_code || "");
      const requestKey = String(body.request_key || "");
      if (!["fortune", "lucky"].includes(drawType) || !resultCode || resultCode.length > 100 ||
          !/^[A-Za-z0-9._:-]{1,100}$/.test(requestKey)) {
        return response({ error: "invalid_quest_draw" }, 400, origin);
      }
      const authorization = await db("aev_omikuji_draw_authorizations?select=request_key&player_id=eq." + encodeURIComponent(playerId) +
        "&request_key=eq." + encodeURIComponent(requestKey) + "&draw_type=eq." + encodeURIComponent(drawType) + "&limit=1");
      if (!authorization?.length) return response({ error: "draw_not_authorized" }, 403, origin);
      await db("rpc/aev_omikuji_record_quest_draw", {
        method: "POST",
        body: JSON.stringify({
          p_player_id: playerId,
          p_draw_type: drawType,
          p_result_code: resultCode,
          p_request_key: requestKey,
        }),
      });
      const accessoryRewards = await db("aev_omikuji_player_rewards?select=id,reward_code,quantity,used_quantity&player_id=eq." + encodeURIComponent(playerId) + "&reward_type=eq.accessory");
      let grantedAccessoryCount = 0;
      for (const reward of (accessoryRewards || [])) {
        if (Number(reward.used_quantity || 0) >= Number(reward.quantity || 0)) continue;
        const granted = await db("rpc/aev_omikuji_grant_quest_accessory_reward", {
          method: "POST",
          body: JSON.stringify({ p_player_id: playerId, p_reward_id: reward.id }),
        });
        grantedAccessoryCount += Number(granted || 0);
      }
      await db("rpc/aev_omikuji_claim_quest_ticket_fallbacks",{method:"POST",body:JSON.stringify({p_player_id:playerId})});
      await db("rpc/aev_omikuji_claim_quest_draw_rewards",{method:"POST",body:JSON.stringify({p_player_id:playerId})});
      const resolvedRewards = await db("aev_omikuji_player_rewards?select=quest_id,reward_type,reward_code,reward_name,claimed_reward_type,claimed_reward_code,claimed_reward_name,claim_status&player_id=eq." + encodeURIComponent(playerId));
      return response({ ok: true, granted_accessory_quantity: grantedAccessoryCount, accessory_reward_results: resolvedRewards || [] }, 200, origin);
    }

    if (action === "rescue-validate" || action === "rescue-redeem") {
      const code = String(body.rescue_code || "");
      if (!/^[A-Za-z0-9_-]{40,100}$/.test(code)) return response({ error: "invalid_rescue_link" }, 400, origin);
      const codeHash = await sha256(code);
      const rows = await db("aev_omikuji_rescue_tokens?select=id,player_id,expires_at,used_at&token_hash=eq." + codeHash + "&limit=1");
      const row = rows?.[0];
      if (!row || row.used_at || new Date(row.expires_at).getTime() <= Date.now()) return response({ error: "rescue_link_expired_or_used" }, 410, origin);
      if (action === "rescue-validate") return response({ ok: true }, 200, origin);
      const newPassword = String(body.new_password || "");
      if (newPassword.length < 8 || newPassword.length > 128) return response({ error: "invalid_password_length" }, 400, origin);
      const salt = hex(randomBytes(16)), hash = await passwordHash(newPassword, salt);
      const used = await db("aev_omikuji_rescue_tokens?id=eq." + encodeURIComponent(row.id) + "&used_at=is.null&expires_at=gt." + encodeURIComponent(new Date().toISOString()), {
        method: "PATCH", headers: { Prefer: "return=representation" }, body: JSON.stringify({ used_at: new Date().toISOString() }),
      });
      if (!used?.length) return response({ error: "rescue_link_expired_or_used" }, 410, origin);
      await db("aev_omikuji_players?id=eq." + encodeURIComponent(row.player_id), {
        method: "PATCH", headers: { Prefer: "return=minimal" },
        body: JSON.stringify({ password_hash: "pbkdf2$" + ITERATIONS + "$" + salt + "$" + hash }),
      });
      return response({ ok: true }, 200, origin);
    }

    if (action === "support-create") {
      const reportedId = String(body.reported_anonymous_id || "").trim().toUpperCase();
      const message = String(body.message || "").trim();
      if ((reportedId && !/^AEV-(?:[0-9A-F]{4}-){5}[0-9A-F]{4}$/.test(reportedId)) ||
          message.length < 5 || message.length > 3000) {
        return response({ error: "invalid_support_request" }, 400, origin);
      }
      const created = await db("aev_omikuji_support_requests?select=id,sender_anonymous_id,reported_anonymous_id,message,status,created_at", {
        method: "POST",
        headers: { Prefer: "return=representation" },
        body: JSON.stringify({
          sender_anonymous_id: null,
          reported_anonymous_id: reportedId || "",
          message,
          status: "pending",
        }),
      });
      const request = created?.[0];
      if (!request?.id) throw new Error("support_request_creation_failed");
      await db("aev_omikuji_support_messages", {
        method: "POST",
        headers: { Prefer: "return=minimal" },
        body: JSON.stringify({ request_id: request.id, sender_type: "user", message }),
      });
      return response({ ok: true, request }, 201, origin);
    }

    if (action === "support-thread") {
      const requestId = String(body.request_id || "");
      if (!/^[0-9a-f-]{36}$/i.test(requestId)) return response({ error: "invalid_support_lookup" }, 400, origin);
      const rows = await db("aev_omikuji_support_requests?select=id,sender_anonymous_id,reported_anonymous_id,message,status,created_at,replied_at&id=eq." + encodeURIComponent(requestId) + "&limit=1");
      if (!rows?.length) return response({ error: "support_request_not_found" }, 404, origin);
      const messages = await db("aev_omikuji_support_messages?select=sender_type,message,created_at&request_id=eq." + encodeURIComponent(requestId) + "&order=created_at.asc&limit=100");
      return response({ ok: true, request: rows[0], messages: messages || [] }, 200, origin);
    }

    if (action === "support-additional-info") {
      const requestId = String(body.request_id || "");
      const message = String(body.message || "").trim();
      const reportedId = String(body.reported_anonymous_id || "").trim().toUpperCase();
      if (!/^[0-9a-f-]{36}$/i.test(requestId) ||
          (reportedId && !/^AEV-(?:[0-9A-F]{4}-){5}[0-9A-F]{4}$/.test(reportedId)) ||
          message.length < 5 || message.length > 3000) {
        return response({ error: "invalid_support_additional_info" }, 400, origin);
      }
      const rows = await db("aev_omikuji_support_requests?select=id,status&id=eq." + encodeURIComponent(requestId) + "&limit=1");
      if (!rows?.length) return response({ error: "support_request_not_found" }, 404, origin);
      if (rows[0].status !== "need_more_info") return response({ error: "additional_info_not_requested" }, 409, origin);
      await db("aev_omikuji_support_messages", {
        method: "POST",
        headers: { Prefer: "return=minimal" },
        body: JSON.stringify({ request_id: requestId, sender_type: "user", message }),
      });
      const patch: Record<string, unknown> = { status: "pending" };
      if (reportedId) patch.reported_anonymous_id = reportedId;
      await db("aev_omikuji_support_requests?id=eq." + encodeURIComponent(requestId), {
        method: "PATCH",
        headers: { Prefer: "return=minimal" },
        body: JSON.stringify(patch),
      });
      return response({ ok: true }, 200, origin);
    }

    if (action === "event-list") {
      const now = new Date().toISOString();
      const events = await db("aev_omikuji_events?select=id,title,description,draw_type,target_result,target_results,excluded_results,multiplier,ten_draw_ticket_cost,starts_at,ends_at&is_enabled=eq.true&ends_at=gt." + encodeURIComponent(now) + "&order=starts_at.asc&limit=30");
      return response({ ok: true, events: events || [] }, 200, origin);
    }

    if (action === "admin-status") {
      const rows = await db("aev_omikuji_admins?select=username&limit=1");
      return response({ ok: true, configured: Boolean(rows?.length) }, 200, origin);
    }

    if (action === "admin-bootstrap") {
      const setupKey = Deno.env.get("ADMIN_SETUP_KEY") || "";
      if (!setupKey || typeof body.setup_key !== "string" || body.setup_key !== setupKey) {
        return response({ error: "setup_key_invalid" }, 403, origin);
      }
      const existing = await db("aev_omikuji_admins?select=username&limit=1");
      if (existing?.length) return response({ error: "admin_already_configured" }, 409, origin);
      const username = String(body.username || "").trim();
      const password = String(body.password || "");
      if (!/^[A-Za-z0-9_-]{4,32}$/.test(username) || password.length < 10 || password.length > 128) {
        return response({ error: "invalid_admin_credentials" }, 400, origin);
      }
      const salt = hex(randomBytes(16));
      const hash = await passwordHash(password, salt);
      await db("aev_omikuji_admins", {
        method: "POST",
        headers: { Prefer: "return=minimal" },
        body: JSON.stringify({
          username,
          password_hash: "pbkdf2$" + ITERATIONS + "$" + salt + "$" + hash,
          is_enabled: true,
        }),
      });
      return response({ ok: true }, 201, origin);
    }

    if (action === "admin-login") {
      const username = String(body.username || "").trim();
      const password = String(body.password || "");
      if (!/^[A-Za-z0-9_-]{4,32}$/.test(username) || password.length < 1 || password.length > 128) {
        return response({ error: "invalid_admin_credentials" }, 400, origin);
      }
      const rows = await db("aev_omikuji_admins?select=username,password_hash,is_enabled&username=eq." + encodeURIComponent(username) + "&limit=1");
      const row = rows?.[0];
      if (!row?.is_enabled || !row?.password_hash) return response({ error: "invalid_admin_credentials" }, 401, origin);
      const [scheme, rounds, salt, storedHash] = String(row.password_hash).split("$");
      if (scheme !== "pbkdf2" || Number(rounds) !== ITERATIONS || !salt || !storedHash) {
        return response({ error: "admin_account_format_error" }, 500, origin);
      }
      const candidate = await passwordHash(password, salt);
      if (candidate !== storedHash) return response({ error: "invalid_admin_credentials" }, 401, origin);
      await db("aev_omikuji_admins?username=eq." + encodeURIComponent(username), {
        method: "PATCH",
        headers: { Prefer: "return=minimal" },
        body: JSON.stringify({ last_login_at: new Date().toISOString() }),
      });
      return response({ ok: true, session_token: await signToken(username, "admin") }, 200, origin);
    }

    if (action === "admin-session") {
      const bearer = req.headers.get("authorization") || "";
      const token = bearer.startsWith("Bearer ") ? bearer.slice(7) : String(body.session_token || "");
      const username = await verifyToken(token, "admin");
      if (!username) return response({ error: "session_expired" }, 401, origin);
      const rows = await db("aev_omikuji_admins?select=username,is_enabled,linked_player_id,admin_aev_user_id&username=eq." + encodeURIComponent(username) + "&limit=1");
      const admin = rows?.[0];
      if (!admin?.is_enabled) return response({ error: "session_expired" }, 401, origin);
      const aevUserId = String(admin.admin_aev_user_id || "").toUpperCase();
      if (!admin.linked_player_id || !/^AEV-(?:[0-9A-F]{4}-){5}[0-9A-F]{4}$/.test(aevUserId)) {
        return response({ error: "admin_aev_user_id_missing" }, 409, origin);
      }
      return response({
        ok: true,
        admin: {
          username: admin.username,
          aev_user_id: aevUserId,
          linked_player_id: admin.linked_player_id,
        },
      }, 200, origin);
    }


    if (action.startsWith("admin-") && !["admin-status", "admin-bootstrap", "admin-login", "admin-session"].includes(action)) {
      const bearer = req.headers.get("authorization") || "";
      const token = bearer.startsWith("Bearer ") ? bearer.slice(7) : "";
      const adminUsername = await verifyToken(token, "admin");
      if (!adminUsername) return response({ error: "session_expired" }, 401, origin);
      const admins = await db("aev_omikuji_admins?select=username,is_enabled&username=eq." + encodeURIComponent(adminUsername) + "&limit=1");
      if (!admins?.[0]?.is_enabled) return response({ error: "session_expired" }, 401, origin);

    if (action === "admin-theme-load" || action === "admin-theme-save") {
        const allowedThemes = new Set([
          "default",
          "spring-sunny", "spring-cloudy", "spring-rainy", "spring-snowy", "spring-thunder",
          "summer-sunny", "summer-cloudy", "summer-rainy", "summer-snowy", "summer-thunder",
          "autumn-sunny", "autumn-cloudy", "autumn-rainy", "autumn-snowy", "autumn-thunder",
          "winter-sunny", "winter-cloudy", "winter-rainy", "winter-snowy", "winter-thunder",
          "golden", "rainbow",
        ]);
        if (action === "admin-theme-load") {
          const rows = await db("admin_theme_states?select=unlocked_themes,active_theme&admin_username=eq." + encodeURIComponent(adminUsername) + "&limit=1");
          const row = rows?.[0];
          return response({
            ok: true,
            has_saved: Boolean(row),
            themes: row ? {
              unlocked: Array.isArray(row.unlocked_themes) ? row.unlocked_themes : ["default"],
              active: typeof row.active_theme === "string" ? row.active_theme : "default",
            } : { unlocked: ["default"], active: "default" },
          }, 200, origin);
        }
        const incoming = body.themes && typeof body.themes === "object" ? body.themes : {};
        const requested = Array.isArray(incoming.unlocked) ? incoming.unlocked : ["default"];
        if (requested.length > 23 || requested.some((id: unknown) => typeof id !== "string" || !allowedThemes.has(id))) {
          return response({ error: "invalid_theme_data" }, 400, origin);
        }
        const existing = await db("admin_theme_states?select=unlocked_themes&admin_username=eq." + encodeURIComponent(adminUsername) + "&limit=1");
        const merged = [...new Set(["default", ...(existing?.[0]?.unlocked_themes || []), ...requested])].filter((id) => allowedThemes.has(id));
        const requestedActive = typeof incoming.active === "string" && allowedThemes.has(incoming.active) ? incoming.active : "default";
        const active = merged.includes(requestedActive) ? requestedActive : "default";
        await db("admin_theme_states?on_conflict=admin_username", {
          method: "POST",
          headers: { Prefer: "resolution=merge-duplicates,return=minimal" },
          body: JSON.stringify({
            admin_username: adminUsername,
            unlocked_themes: merged,
            active_theme: active,
            updated_at: new Date().toISOString(),
          }),
        });
        return response({ ok: true, themes: { unlocked: merged, active } }, 200, origin);
      }

      if (action === "admin-player-list") {
        const players = await db("aev_omikuji_players?select=id,created_at,anonymous_id_suffix&order=created_at.asc&limit=5000");
        return response({ ok: true, players: players || [] }, 200, origin);
      }

      if (action === "admin-find-player-by-anonymous-id") {
        const anonymousId = String(body.anonymous_id || "").trim().toUpperCase();
        if (!/^AEV-(?:[0-9A-F]{4}-){5}[0-9A-F]{4}$/.test(anonymousId)) {
          return response({ error: "invalid_anonymous_id" }, 400, origin);
        }
        const idHash = await sha256(anonymousId);
        const players = await db("aev_omikuji_players?select=id,created_at&player_token_hash=eq." + encodeURIComponent(idHash) + "&limit=1");
        const player = players?.[0];
        if (!player) return response({ error: "player_not_found" }, 404, origin);
        return response({ ok: true, player }, 200, origin);
      }

      if (action === "admin-find-player-by-anonymous-id-suffix") {
        const suffix = String(body.suffix || "").trim().toUpperCase();
        if (!/^[0-9A-F]{6}$/.test(suffix)) {
          return response({ error: "invalid_anonymous_id_suffix" }, 400, origin);
        }
        const players = await db("aev_omikuji_players?select=id,created_at,anonymous_id_suffix&anonymous_id_suffix=eq." + encodeURIComponent(suffix) + "&limit=5000");
        return response({ ok: true, players: players || [] }, 200, origin);
      }

      if (action === "admin-grant-all-accessories") {
        const anonymousId = String(body.anonymous_id || "").trim().toUpperCase();
        if (!/^AEV-(?:[0-9A-F]{4}-){5}[0-9A-F]{4}$/.test(anonymousId)) {
          return response({ error: "invalid_anonymous_id" }, 400, origin);
        }
        const idHash = await sha256(anonymousId);
        const players = await db("aev_omikuji_players?select=id&player_token_hash=eq." + encodeURIComponent(idHash) + "&limit=1");
        const player = players?.[0];
        if (!player) return response({ error: "player_not_found" }, 404, origin);
        const rows = await db("rpc/aev_omikuji_admin_grant_all_accessories", {
          method: "POST",
          body: JSON.stringify({ p_player_id: player.id, p_admin_username: adminUsername }),
        });
        const result = Array.isArray(rows) ? rows[0] : rows;
        return response({
          ok: true,
          granted_count: Number(result?.granted_count) || 0,
          total_count: Number(result?.total_count) || 0,
        }, 200, origin);
      }

      if (action === "admin-grant-draws") {
        const targetIds = body.target_player_ids === "all" ? null : Array.isArray(body.target_player_ids) ? [...new Set(body.target_player_ids.map((id: unknown) => String(id)))] : body.target_player_id === "all" ? null : body.target_player_id ? [String(body.target_player_id)] : [];
        const drawType = String(body.draw_type || "");
        const quantity = Number(body.quantity);
        const note = String(body.note || "").trim().slice(0, 200);
        if ((targetIds !== null && (!targetIds.length || targetIds.length > 5000 || targetIds.some((id: string) => !/^[0-9a-f-]{36}$/i.test(id)))) ||
            !["fortune", "lucky", "both"].includes(drawType) ||
            !Number.isInteger(quantity) || quantity < 1 || quantity > 100000) {
          return response({ error: "invalid_draw_grant" }, 400, origin);
        }
        const types = drawType === "both" ? ["fortune", "lucky"] : [drawType];
        const results = [];
        for (const type of types) {
          let recipientCount = 0;
          let grantedCount = 0;
          if (targetIds === null) {
            const rows = await db("rpc/aev_omikuji_admin_grant_draws", { method: "POST", body: JSON.stringify({ p_player_id: null, p_draw_type: type, p_quantity: quantity, p_note: note, p_granted_by: adminUsername }) });
            const result = Array.isArray(rows) ? rows[0] : rows;
            recipientCount = Number(result?.recipient_count) || 0;
            grantedCount = Number(result?.granted_count) || 0;
          } else {
            for (const playerId of targetIds) {
              const rows = await db("rpc/aev_omikuji_admin_grant_draws", { method: "POST", body: JSON.stringify({ p_player_id: playerId, p_draw_type: type, p_quantity: quantity, p_note: note, p_granted_by: adminUsername }) });
              const result = Array.isArray(rows) ? rows[0] : rows;
              recipientCount += Number(result?.recipient_count) || 0;
              grantedCount += Number(result?.granted_count) || 0;
            }
          }
          results.push({ draw_type: type, recipient_count: recipientCount, granted_count: grantedCount, quantity_each: quantity });
        }
        return response({ ok: true, results }, 200, origin);
      }

      if (action === "admin-overview") {
        const [events, quests, support] = await Promise.all([
          db("aev_omikuji_events?select=id&is_enabled=eq.true&starts_at=lte." + encodeURIComponent(new Date().toISOString()) + "&ends_at=gt." + encodeURIComponent(new Date().toISOString())),
          db("aev_omikuji_quests?select=id&is_enabled=eq.true"),
          db("aev_omikuji_support_requests?select=id&status=eq.pending"),
        ]);
        return response({ ok: true, counts: { active_events: events?.length || 0, active_quests: quests?.length || 0, pending_support: support?.length || 0 } }, 200, origin);
      }

      if (action === "admin-event-list") {
        const events = await db("aev_omikuji_events?select=id,title,description,draw_type,target_result,target_results,excluded_results,multiplier,ten_draw_ticket_cost,starts_at,ends_at,is_enabled,created_at,updated_at&order=created_at.desc&limit=100");
        return response({ ok: true, events: events || [] }, 200, origin);
      }

      if (action === "admin-event-save") {
        const id = String(body.id || "");
        const title = String(body.title || "").trim();
        const description = String(body.description || "").trim();
        const drawType = String(body.draw_type || "");
        const targetResult = String(body.target_result || "");
        const multiplier = Number(body.multiplier);
        const tenDrawTicketCost = Number(body.ten_draw_ticket_cost ?? 10);
        const starts = Date.parse(String(body.starts_at || ""));
        const ends = Date.parse(String(body.ends_at || ""));
        const enabled = body.is_enabled !== false;
        const allowedFortune = ["大吉", "中吉", "小吉", "吉", "末吉", "凶"];
        const allowedLucky = ["大当たり", "当たり"];
        const allowed = drawType === "fortune" ? allowedFortune : drawType === "lucky" ? allowedLucky : [];
        const targetResults = Array.isArray(body.target_results) ? body.target_results : [targetResult];
        const excludedResults = Array.isArray(body.excluded_results) ? body.excluded_results : [];
        const validTargets = targetResults.length >= 1 && targetResults.length <= allowed.length &&
          targetResults.every((x: unknown) => typeof x === "string" && allowed.includes(x)) &&
          new Set(targetResults).size === targetResults.length;
        const validExclusions = excludedResults.length <= allowed.length &&
          excludedResults.every((x: unknown) => typeof x === "string" && allowed.includes(x)) &&
          new Set(excludedResults).size === excludedResults.length;
        const effectiveTargets = targetResults.filter((x: string) => !excludedResults.includes(x));
        if ((id && !/^[0-9a-f-]{36}$/i.test(id)) || !title || title.length > 100 ||
            description.length > 1000 || !validTargets || !validExclusions || !effectiveTargets.length ||
            ![1.5, 2, 3, 5, 10].includes(multiplier) || !Number.isInteger(tenDrawTicketCost) || tenDrawTicketCost < 5 || tenDrawTicketCost > 10 ||
            !Number.isFinite(starts) || !Number.isFinite(ends) || ends <= starts) {
          return response({ error: "invalid_event_data" }, 400, origin);
        }
        const payload = {
          title, description, draw_type: drawType, target_result: targetResults[0],
          target_results: targetResults, excluded_results: excludedResults,
          multiplier, ten_draw_ticket_cost: tenDrawTicketCost, starts_at: new Date(starts).toISOString(),
          ends_at: new Date(ends).toISOString(), is_enabled: enabled,
          updated_at: new Date().toISOString(),
        };
        if (id) {
          const updated = await db("aev_omikuji_events?id=eq." + encodeURIComponent(id) + "&select=id", {
            method: "PATCH", headers: { Prefer: "return=representation" }, body: JSON.stringify(payload),
          });
          if (!updated?.length) return response({ error: "event_not_found" }, 404, origin);
          return response({ ok: true, id }, 200, origin);
        }
        const created = await db("aev_omikuji_events?select=id", {
          method: "POST", headers: { Prefer: "return=representation" },
          body: JSON.stringify({ ...payload, created_at: new Date().toISOString() }),
        });
        if (!created?.[0]?.id) throw new Error("event_create_not_confirmed");
        return response({ ok: true, id: created[0].id }, 201, origin);
      }

      if (action === "admin-event-delete") {
        const id = String(body.id || "");
        if (!/^[0-9a-f-]{36}$/i.test(id)) return response({ error: "invalid_event_id" }, 400, origin);
        const deleted = await db("aev_omikuji_events?id=eq." + encodeURIComponent(id), {
          method: "DELETE", headers: { Prefer: "return=representation" },
        });
        if (!Array.isArray(deleted) || deleted.length !== 1) return response({ error: "event_not_found" }, 404, origin);
        return response({ ok: true }, 200, origin);
      }

      if (action === "admin-quest-list") {
        const quests = await db("aev_omikuji_quests?select=id,title,description,completion_mode,has_period,starts_at,ends_at,is_enabled,created_at&order=created_at.desc&limit=100");
        const ids = (quests || []).map((q: Record<string, unknown>) => String(q.id)).filter((id: string) => /^[0-9a-f-]{36}$/i.test(id));
        if (!ids.length) return response({ ok: true, quests: [] }, 200, origin);
        const filter = "in.(" + ids.join(",") + ")";
        const [conditions, rewards] = await Promise.all([
          db("aev_omikuji_quest_conditions?select=id,quest_id,condition_type,target_draw,target_result,required_count,sort_order&quest_id=" + encodeURIComponent(filter) + "&order=sort_order.asc"),
          db("aev_omikuji_quest_rewards?select=id,quest_id,reward_type,reward_code,reward_name,quantity,reward_settings&quest_id=" + encodeURIComponent(filter)),
        ]);
        return response({ ok: true, quests: (quests || []).map((q: Record<string, unknown>) => ({
          ...q,
          conditions: (conditions || []).filter((c: Record<string, unknown>) => c.quest_id === q.id),
          rewards: (rewards || []).filter((r: Record<string, unknown>) => r.quest_id === q.id),
        })) }, 200, origin);
      }

      if (action === "admin-quest-delete") {
        const questId = String(body.quest_id || "");
        if (!/^[0-9a-f-]{36}$/i.test(questId)) return response({ error: "invalid_quest_id" }, 400, origin);
        const existing = await db("aev_omikuji_quests?select=id,title&id=eq." + encodeURIComponent(questId) + "&limit=1");
        if (!existing?.length) return response({ error: "quest_not_found" }, 404, origin);
        await db("aev_omikuji_quest_conditions?quest_id=eq." + encodeURIComponent(questId), { method: "DELETE", headers: { Prefer: "return=minimal" } });
        await db("aev_omikuji_quest_rewards?quest_id=eq." + encodeURIComponent(questId), { method: "DELETE", headers: { Prefer: "return=minimal" } });
        const deleted = await db("aev_omikuji_quests?id=eq." + encodeURIComponent(questId), { method: "DELETE", headers: { Prefer: "return=representation" } });
        if (!Array.isArray(deleted) || deleted.length !== 1) throw new Error("quest_delete_not_confirmed");
        return response({ ok: true, deleted_quest: { id: questId, title: existing[0].title } }, 200, origin);
      }

      if (action === "admin-quest-create") {
        const title = String(body.title || "").trim();
        const description = String(body.description || "").trim();
        const completionMode = String(body.completion_mode || "all");
        const hasPeriod = body.has_period === true;
        const isEnabled = body.is_enabled !== false;
        const conditions = Array.isArray(body.conditions) ? body.conditions : [];
        const rewards = Array.isArray(body.rewards) ? body.rewards : [];
        if (!title || title.length > 100 || description.length > 3000 || !["all", "any"].includes(completionMode) || conditions.length < 1 || conditions.length > 30 || rewards.length < 1 || rewards.length > 30) {
          return response({ error: "invalid_quest_data" }, 400, origin);
        }
        for (const item of conditions) {
          if (!["draw_count", "result_count"].includes(String(item.condition_type)) ||
              !["fortune", "lucky"].includes(String(item.target_draw)) ||
              (item.condition_type === "result_count" && !["大吉", "中吉", "小吉", "吉", "末吉", "凶", "大当たり", "当たり", "ハズレ"].includes(String(item.target_result))) ||
              !Number.isInteger(item.required_count) || item.required_count < 1 || item.required_count > 1000000) {
            return response({ error: "invalid_quest_condition" }, 400, origin);
          }
        }
        for (const item of rewards) {
          if (!["extra_draw", "theme_unlock", "accessory"].includes(String(item.reward_type)) ||
              !String(item.reward_code || "").trim() || String(item.reward_code).length > 100 ||
              !Number.isInteger(item.quantity) || item.quantity < 1 || item.quantity > 1000000) {
            return response({ error: "invalid_quest_reward" }, 400, origin);
          }
          if (item.reward_type === "accessory") {
            if (item.quantity !== 1) return response({ error: "accessory_reward_quantity_must_be_one" }, 400, origin);
            const accessory = await db("aev_omikuji_accessory_catalog?select=accessory_id,display_name&accessory_id=eq." +
              encodeURIComponent(String(item.reward_code)) + "&is_enabled=eq.true&limit=1");
            if (!accessory?.length) return response({ error: "invalid_quest_accessory_reward" }, 400, origin);
            item.reward_name = accessory[0].display_name;
            const duplicateReward = item.reward_settings?.duplicate_reward;
            if (duplicateReward !== undefined && duplicateReward !== null) {
              if (duplicateReward.type === "accessory") {
                if (!String(duplicateReward.code || "").trim() || duplicateReward.code === item.reward_code ||
                    (duplicateReward.quantity !== undefined && duplicateReward.quantity !== 1)) return response({error:"invalid_duplicate_accessory_reward"},400,origin);
                const alternative=await db("aev_omikuji_accessory_catalog?select=accessory_id,display_name&accessory_id=eq."+encodeURIComponent(String(duplicateReward.code))+"&is_enabled=eq.true&limit=1");
                if(!alternative?.length)return response({error:"invalid_duplicate_accessory_reward"},400,origin);
                item.reward_settings={duplicate_reward:{type:"accessory",code:alternative[0].accessory_id,name:alternative[0].display_name,quantity:1}};
              } else if (duplicateReward.type === "extra_draw") {
                const drawType=String(duplicateReward.draw_type||"fortune"),quantity=Number(duplicateReward.quantity||1);
                if(!["fortune","lucky","both"].includes(drawType)||!Number.isInteger(quantity)||quantity<1||quantity>1000000)return response({error:"invalid_duplicate_draw_ticket_reward"},400,origin);
                item.reward_settings={duplicate_reward:{type:"extra_draw",draw_type:drawType,quantity}};
              } else return response({error:"invalid_duplicate_accessory_reward"},400,origin);
            } else item.reward_settings={};
          } else if (item.reward_type === "theme_unlock") {
            const duplicateReward=item.reward_settings?.duplicate_reward;
            const themeIds=new Set(["spring-sunny","spring-cloudy","spring-rainy","spring-snowy","spring-thunder","summer-sunny","summer-cloudy","summer-rainy","summer-snowy","summer-thunder","autumn-sunny","autumn-cloudy","autumn-rainy","autumn-snowy","autumn-thunder","winter-sunny","winter-cloudy","winter-rainy","winter-snowy","winter-thunder","golden","rainbow"]);
            if(!themeIds.has(String(item.reward_code))||item.quantity!==1)return response({error:"invalid_quest_theme_reward"},400,origin);
            if(duplicateReward!==undefined&&duplicateReward!==null){
              if(duplicateReward.type==="theme_unlock"){
                const code=String(duplicateReward.code||"").trim();
                if(!themeIds.has(code)||code===String(item.reward_code))return response({error:"invalid_duplicate_theme_reward"},400,origin);
                item.reward_settings={duplicate_reward:{type:"theme_unlock",code,quantity:1}};
              }else if(duplicateReward.type==="extra_draw"){
                const drawType=String(duplicateReward.draw_type||"fortune"),quantity=Number(duplicateReward.quantity||1);
                if(!["fortune","lucky","both"].includes(drawType)||!Number.isInteger(quantity)||quantity<1||quantity>1000000)return response({error:"invalid_duplicate_draw_ticket_reward"},400,origin);
                item.reward_settings={duplicate_reward:{type:"extra_draw",draw_type:drawType,quantity}};
              }else return response({error:"invalid_duplicate_theme_reward"},400,origin);
            }else item.reward_settings={};
          } else if (item.reward_type === "extra_draw") {
            const drawType=String(item.reward_settings?.draw_type||"fortune");
            if(!["fortune","lucky","both"].includes(drawType))return response({error:"invalid_quest_draw_ticket_type"},400,origin);
            item.reward_settings={draw_type:drawType};
          } else { item.reward_settings={}; }
        }
        let startsAt: string | null = null;
        let endsAt: string | null = null;
        if (hasPeriod) {
          const start = Date.parse(String(body.starts_at || ""));
          const end = Date.parse(String(body.ends_at || ""));
          if (!Number.isFinite(start) || !Number.isFinite(end) || end <= start) return response({ error: "invalid_quest_period" }, 400, origin);
          startsAt = new Date(start).toISOString();
          endsAt = new Date(end).toISOString();
        }
        const created = await db("aev_omikuji_quests?select=id,title,description,completion_mode,has_period,starts_at,ends_at,is_enabled,created_at", {
          method: "POST",
          headers: { Prefer: "return=representation" },
          body: JSON.stringify({ title, description, completion_mode: completionMode, has_period: hasPeriod, starts_at: startsAt, ends_at: endsAt, is_enabled: isEnabled }),
        });
        const questId = created?.[0]?.id;
        if (!questId) throw new Error("quest_creation_failed");
        const conditionRows = conditions.map((item: Record<string, unknown>, index: number) => ({
          quest_id: questId,
          condition_type: item.condition_type,
          target_draw: item.target_draw,
          target_result: item.target_result || null,
          required_count: item.required_count,
          condition_settings: { draw_type: item.target_draw, result: item.target_result || null },
          sort_order: index,
        }));
        const rewardRows = rewards.map((item: Record<string, unknown>) => ({
          quest_id: questId,
          reward_type: item.reward_type,
          reward_code: String(item.reward_code).trim(),
          reward_name: String(item.reward_name || item.reward_code).trim(),
          quantity: item.quantity,
          reward_settings: item.reward_settings || {},
        }));
        await db("aev_omikuji_quest_conditions", { method: "POST", headers: { Prefer: "return=minimal" }, body: JSON.stringify(conditionRows) });
        await db("aev_omikuji_quest_rewards", { method: "POST", headers: { Prefer: "return=minimal" }, body: JSON.stringify(rewardRows) });
        return response({ ok: true, quest: created[0], conditions_count: conditionRows.length, rewards_count: rewardRows.length }, 201, origin);
      }

      if (action === "admin-rescue-issue") {
        const requestId = String(body.request_id || "");
        if (!/^[0-9a-f-]{36}$/i.test(requestId) || body.confirm_id_match !== true) return response({ error: "rescue_id_confirmation_required" }, 400, origin);
        const requests = await db("aev_omikuji_support_requests?select=id,reported_anonymous_id,status&id=eq." + encodeURIComponent(requestId) + "&limit=1");
        const ticket = requests?.[0];
        if (!ticket) return response({ error: "support_request_not_found" }, 404, origin);
        if (ticket.status === "resolved") return response({ error: "support_request_resolved" }, 409, origin);
        const targetId = String(body.reported_anonymous_id || ticket.reported_anonymous_id || "").trim().toUpperCase();
        if (!/^AEV-(?:[0-9A-F]{4}-){5}[0-9A-F]{4}$/.test(targetId)) return response({ error: "rescue_target_id_missing" }, 400, origin);
        const players = await db("aev_omikuji_players?select=id&player_token_hash=eq." + await sha256(targetId) + "&limit=1");
        const playerId = players?.[0]?.id;
        if (!playerId) return response({ error: "rescue_target_account_not_found" }, 404, origin);
        const code = base64url(randomBytes(36)), expiresAt = new Date(Date.now() + 24*60*60*1000).toISOString();
        await db("aev_omikuji_rescue_tokens", { method:"POST", headers:{Prefer:"return=minimal"}, body:JSON.stringify({token_hash:await sha256(code),player_id:playerId,request_id:requestId,expires_at:expiresAt,created_by:adminUsername}) });
        const rescueUrl = ALLOWED_ORIGIN + "/AevOmikuji/#rescue/" + code;
        const message = "【アカウント救済ページ】\n本人確認後のパスワード再設定用リンクです。\n" + rescueUrl + "\n有効期限：発行から24時間・1回限り。使用済みまたは期限切れの場合は再発行を依頼してください。";
        const inserted = await db("aev_omikuji_support_messages", { method:"POST", headers:{Prefer:"return=representation"}, body:JSON.stringify({request_id:requestId,sender_type:"admin",message}) });
        if (!Array.isArray(inserted) || inserted.length !== 1) throw new Error("rescue_message_insert_not_confirmed");
        await db("aev_omikuji_support_requests?id=eq."+encodeURIComponent(requestId), { method:"PATCH", headers:{Prefer:"return=minimal"}, body:JSON.stringify({admin_reply:message,status:"need_more_info",replied_at:new Date().toISOString()}) });
        const verified = await db("aev_omikuji_support_messages?select=message&request_id=eq."+encodeURIComponent(requestId)+"&message=eq."+encodeURIComponent(message)+"&limit=1");
        if (!verified?.length) throw new Error("rescue_message_delivery_verification_failed");
        return response({ok:true,expires_at:expiresAt,rescue_url:rescueUrl,message_sent:true},201,origin);
      }

      if (action === "admin-support-list") {
        const rows = await db("aev_omikuji_support_requests?select=id,sender_anonymous_id,reported_anonymous_id,message,status,admin_reply,id_checked_by_admin,id_match_confirmed,created_at,replied_at&order=created_at.desc&limit=100");
        return response({ ok: true, requests: rows || [] }, 200, origin);
      }

      if (action === "admin-support-reply") {
        const requestId = String(body.request_id || "");
        const message = String(body.message || "").trim();
        const status = String(body.status || "need_more_info");
        if (!/^[0-9a-f-]{36}$/i.test(requestId) || !message || message.length > 3000 || !["need_more_info", "resolved", "id_mismatch"].includes(status)) {
          return response({ error: "invalid_support_reply" }, 400, origin);
        }
        const existing = await db("aev_omikuji_support_requests?select=id,status&id=eq." + encodeURIComponent(requestId) + "&limit=1");
        if (!existing?.length) return response({ error: "support_request_not_found" }, 404, origin);
        if (existing[0].status === "resolved") return response({ error: "support_request_resolved" }, 409, origin);
        await db("aev_omikuji_support_messages", {
          method: "POST",
          headers: { Prefer: "return=minimal" },
          body: JSON.stringify({ request_id: requestId, sender_type: "admin", message }),
        });
        await db("aev_omikuji_support_requests?id=eq." + encodeURIComponent(requestId), {
          method: "PATCH",
          headers: { Prefer: "return=minimal" },
          body: JSON.stringify({ admin_reply: message, status, replied_at: new Date().toISOString() }),
        });
        return response({ ok: true }, 200, origin);
      }
    }

    return response({ error: "unknown_action" }, 400, origin);
  } catch (_error) {
    console.error("[player-auth] request failed", action, _error);
    const detail = String(_error instanceof Error ? _error.message : _error).slice(0, 240);
    if (action === "draw-quota" || action === "public-stats" || action === "presence-heartbeat") return response({ error: "player_stats_or_quota_failed", detail }, 500, origin);
    if (action === "admin-player-list" || action === "admin-grant-draws") return response({ error: "admin_draw_grant_failed", detail }, 500, origin);
    if (action === "quest-list") return response({ error: "quest_list_failed", detail }, 500, origin);
    if (action === "quest-record-draw") return response({ error: "quest_record_draw_failed", detail }, 500, origin);
    if (action === "admin-quest-list") return response({ error: "admin_quest_list_failed", detail }, 500, origin);
    if (action === "admin-quest-delete") return response({ error: "admin_quest_delete_failed", detail }, 500, origin);
    if (action === "admin-theme-load" || action === "admin-theme-save") {
      return response({ error: "admin_theme_sync_failed", detail }, 500, origin);
    }
    if (action === "support-create" || action === "support-thread") {
      return response({ error: "support_request_failed", detail }, 500, origin);
    }
    if (action.startsWith("admin-support-") || action === "admin-rescue-issue") {
      return response({ error: "admin_support_operation_failed", detail }, 500, origin);
    }
    return response({ error: "server_error" }, 500, origin);
  }
});
