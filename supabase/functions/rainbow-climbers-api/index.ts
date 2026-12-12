const SUPABASE_URL = Deno.env.get("SUPABASE_URL")!;
const SERVICE_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
const SESSION_KEY = SERVICE_KEY;
const ALLOWED_ORIGIN = "https://mylifereading6666-oss.github.io";
const encoder = new TextEncoder();

function response(data: unknown, status = 200, origin = ALLOWED_ORIGIN) {
  return new Response(JSON.stringify(data), { status, headers: {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "access-control-allow-origin": origin,
    "access-control-allow-headers": "authorization, content-type",
    "access-control-allow-methods": "POST, OPTIONS", "vary": "Origin",
  }});
}
function fromBase64url(value: string) {
  const normalized=value.replace(/-/g,"+").replace(/_/g,"/");
  const binary=atob(normalized+"=".repeat((4-normalized.length%4)%4));
  return Uint8Array.from(binary,c=>c.charCodeAt(0));
}
async function verifyToken(token: string) {
  const parts=token.split(".");
  if(parts.length!==3)return null;
  try {
    const body=parts[0]+"."+parts[1];
    const key=await crypto.subtle.importKey("raw",encoder.encode(SESSION_KEY),
      {name:"HMAC",hash:"SHA-256"},false,["verify"]);
    if(!await crypto.subtle.verify("HMAC",key,fromBase64url(parts[2]),encoder.encode(body)))return null;
    const p=JSON.parse(new TextDecoder().decode(fromBase64url(parts[1])));
    if(p.iss!=="AevOmikuji"||!p.sub||p.exp<Math.floor(Date.now()/1000)||
      !["player","admin"].includes(p.role||"player"))return null;
    return {sub:String(p.sub),role:p.role||"player"};
  } catch { return null; }
}
async function db(path: string,init: RequestInit={}) {
  const res=await fetch(SUPABASE_URL+"/rest/v1/"+path,{...init,headers:{
    apikey:SERVICE_KEY,authorization:"Bearer "+SERVICE_KEY,"content-type":"application/json",
    ...(init.headers||{}),
  }});
  const raw=await res.text();
  if(!res.ok)throw new Error("database_error_"+res.status+":"+raw.slice(0,240));
  return raw?JSON.parse(raw):null;
}
async function rpc(name:string,args:Record<string,unknown>){
  return await db("rpc/"+name,{method:"POST",body:JSON.stringify(args)});
}

async function withCharacterAppearances(payload:any,matchId:string){
  if(!payload||!Array.isArray(payload.players))return payload;
  const rows=await db("rainbow_climbers_match_players?select=actor_key,custom_appearance&match_id=eq."+encodeURIComponent(matchId));
  const appearances=new Map((rows||[]).map((x:any)=>[x.actor_key,x.custom_appearance||{}]));
  return {...payload,players:payload.players.map((p:any)=>({...p,custom_appearance:appearances.get(p.actor_key)||{}}))};
}

async function supportKeyHash(value:string){
  const bytes=await crypto.subtle.digest("SHA-256",encoder.encode(value));
  return Array.from(new Uint8Array(bytes)).map(x=>x.toString(16).padStart(2,"0")).join("");
}
async function authenticate(req:Request) {
  const auth=req.headers.get("authorization")||"";
  const token=auth.startsWith("Bearer ")?auth.slice(7):"";
  const identity=await verifyToken(token);
  if(!identity)return null;
  if(identity.role==="admin"){
    const rows=await db("aev_omikuji_admins?select=username,is_enabled&username=eq."+
      encodeURIComponent(identity.sub)+"&limit=1");
    if(!rows?.[0]?.is_enabled)return null;
    return {actorKey:"admin:"+rows[0].username,id:null as string|null,isAdmin:true};
  }
  const players=await db("aev_omikuji_players?select=id&id=eq."+
    encodeURIComponent(identity.sub)+"&limit=1");
  if(!players?.length)return null;
  return {actorKey:"player:"+players[0].id,id:players[0].id as string|null,isAdmin:false};
}
Deno.serve(async(req:Request)=>{
  const origin=req.headers.get("origin")||"";
  if(req.method==="OPTIONS"){
    if(origin!==ALLOWED_ORIGIN)return new Response(null,{status:403});
    return response({},200,origin);
  }
  if(origin!==ALLOWED_ORIGIN)return response({error:"origin_not_allowed"},403);
  if(req.method!=="POST")return response({error:"method_not_allowed"},405);
  try{
    const body=await req.json();
    const action=String(body.action||"");
    const user=await authenticate(req);
    const publicSupportActions=["support-create","support-thread","support-additional"];
    if(!user&&!publicSupportActions.includes(action))return response({error:"session_expired"},401,origin);

    if(action==="session-check"){
      return response({ok:true,role:user.isAdmin?"admin":"player"},200,origin);
    }
    if(action==="profile-get"){
      const rows=await db("rainbow_climbers_profiles?select=nickname&actor_key=eq."+encodeURIComponent(user.actorKey)+"&limit=1");
      return response({ok:true,profile:rows?.[0]||null},200,origin);
    }
    if(action==="profile-set"){
      const nickname=String(body.nickname||"").normalize("NFKC").trim();
      const length=Array.from(nickname).length;
      if(length<2||length>16||/[\u0000-\u001f\u007f]/u.test(nickname))
        return response({error:"nickname_invalid",detail:"ニックネームは2〜16文字で入力してください。"},400,origin);
      await db("rainbow_climbers_profiles?on_conflict=actor_key",{
        method:"POST",headers:{Prefer:"resolution=merge-duplicates,return=minimal"},
        body:JSON.stringify({actor_key:user.actorKey,player_id:user.id,nickname,updated_at:new Date().toISOString()}),
      });
      return response({ok:true,nickname},200,origin);
    }

    if(action==="support-create"){
      const subject=String(body.subject||"").normalize("NFKC").trim().slice(0,100);
      const message=String(body.message||"").trim();
      if(subject.length<2||message.length<5||message.length>3000)
        return response({error:"invalid_support_input",detail:"件名は2文字以上、本文は5〜3000文字で入力してください。"},400,origin);
      const accessBytes=crypto.getRandomValues(new Uint8Array(32));const accessKey=Array.from(accessBytes).map(x=>x.toString(16).padStart(2,"0")).join("");
      const created=await db("rainbow_climbers_support_requests?select=id,subject,status,created_at",{
        method:"POST",headers:{Prefer:"return=representation"},
        body:JSON.stringify({actor_key:user?.actorKey||("guest:"+crypto.randomUUID()),player_id:user?.id||null,access_key_hash:await supportKeyHash(accessKey),subject,status:"pending"}),
      });
      const ticket=created?.[0];
      if(!ticket?.id)throw new Error("support_ticket_create_failed");
      await db("rainbow_climbers_support_messages",{
        method:"POST",headers:{Prefer:"return=minimal"},
        body:JSON.stringify({request_id:ticket.id,sender_type:"player",actor_key:user?.actorKey||("guest:"+ticket.id),message}),
      });
      return response({ok:true,request:ticket,access_key:accessKey},200,origin);
    }
    if(action==="support-list"){
      const rows=await db("rainbow_climbers_support_requests?select=id,subject,status,created_at,updated_at&actor_key=eq."+encodeURIComponent(user.actorKey)+"&order=updated_at.desc&limit=50");
      return response({ok:true,requests:rows||[]},200,origin);
    }
    if(action==="support-thread"){
      const id=String(body.request_id||"");
      if(!/^[0-9a-f-]{36}$/i.test(id))return response({error:"invalid_request_id"},400,origin);
      const rows=await db("rainbow_climbers_support_requests?select=id,actor_key,subject,status,created_at,updated_at,access_key_hash&id=eq."+encodeURIComponent(id)+"&limit=1");
      const ticket=rows?.[0];
      const suppliedKey=String(body.access_key||"");const keyOk=!!suppliedKey&&ticket?.access_key_hash===await supportKeyHash(suppliedKey);
      if(!ticket||(!user?.isAdmin&&!keyOk))return response({error:"support_not_found"},404,origin);
      const messages=await db("rainbow_climbers_support_messages?select=id,sender_type,message,created_at&request_id=eq."+encodeURIComponent(id)+"&order=created_at.asc");
      return response({ok:true,request:{id:ticket.id,subject:ticket.subject,status:ticket.status,created_at:ticket.created_at,updated_at:ticket.updated_at},messages:messages||[]},200,origin);
    }
    if(action==="support-additional"){
      const id=String(body.request_id||""),message=String(body.message||"").trim();
      if(!/^[0-9a-f-]{36}$/i.test(id)||message.length<5||message.length>3000)
        return response({error:"invalid_support_input",detail:"本文は5〜3000文字で入力してください。"},400,origin);
      const rows=await db("rainbow_climbers_support_requests?select=id,status,access_key_hash&id=eq."+encodeURIComponent(id)+"&limit=1");
      const keyOk=!!body.access_key&&rows?.[0]?.access_key_hash===await supportKeyHash(String(body.access_key));
      if(!rows?.length||!keyOk)return response({error:"support_not_found"},404,origin);
      if(rows[0].status==="resolved")return response({error:"support_resolved",detail:"解決済みの問い合わせには追加送信できません。"},409,origin);
      await db("rainbow_climbers_support_messages",{
        method:"POST",headers:{Prefer:"return=minimal"},
        body:JSON.stringify({request_id:id,sender_type:"player",actor_key:user?.actorKey||("guest:"+id),message}),
      });
      await db("rainbow_climbers_support_requests?id=eq."+encodeURIComponent(id),{
        method:"PATCH",headers:{Prefer:"return=minimal"},body:JSON.stringify({status:"pending",updated_at:new Date().toISOString()}),
      });
      return response({ok:true},200,origin);
    }
    if(action==="support-admin-list"){
      if(!user.isAdmin)return response({error:"admin_required"},403,origin);
      const rows=await db("rainbow_climbers_support_requests?select=id,actor_key,subject,status,created_at,updated_at&order=updated_at.desc&limit=100");
      return response({ok:true,requests:rows||[]},200,origin);
    }
    if(action==="support-admin-reply"){
      if(!user.isAdmin)return response({error:"admin_required"},403,origin);
      const id=String(body.request_id||""),message=String(body.message||"").trim();
      const nextStatus=body.status==="need_more_info"?"need_more_info":"pending";
      if(!/^[0-9a-f-]{36}$/i.test(id)||message.length<2||message.length>3000)
        return response({error:"invalid_support_input",detail:"返信は2〜3000文字で入力してください。"},400,origin);
      const rows=await db("rainbow_climbers_support_requests?select=id,status&id=eq."+encodeURIComponent(id)+"&limit=1");
      if(!rows?.length)return response({error:"support_not_found"},404,origin);
      if(rows[0].status==="resolved")return response({error:"support_resolved",detail:"解決済みの問い合わせは変更できません。"},409,origin);
      await db("rainbow_climbers_support_messages",{
        method:"POST",headers:{Prefer:"return=minimal"},
        body:JSON.stringify({request_id:id,sender_type:"admin",actor_key:user.actorKey,message}),
      });
      await db("rainbow_climbers_support_requests?id=eq."+encodeURIComponent(id),{
        method:"PATCH",headers:{Prefer:"return=minimal"},body:JSON.stringify({status:nextStatus,updated_at:new Date().toISOString()}),
      });
      return response({ok:true},200,origin);
    }
    if(action==="support-admin-resolve"){
      if(!user.isAdmin)return response({error:"admin_required"},403,origin);
      const id=String(body.request_id||"");
      if(!/^[0-9a-f-]{36}$/i.test(id))return response({error:"invalid_request_id"},400,origin);
      await db("rainbow_climbers_support_requests?id=eq."+encodeURIComponent(id),{
        method:"PATCH",headers:{Prefer:"return=minimal"},body:JSON.stringify({status:"resolved",updated_at:new Date().toISOString()}),
      });
      return response({ok:true},200,origin);
    }
    if(action==="presence-heartbeat"){
      const difficulty=String(body.difficulty||"NORMAL");
      if(!["EASY","NORMAL","HARD"].includes(difficulty))return response({error:"invalid_difficulty"},400,origin);
      await db("rainbow_climbers_presence?on_conflict=actor_key",{
        method:"POST",headers:{Prefer:"resolution=merge-duplicates,return=minimal"},
        body:JSON.stringify({actor_key:user.actorKey,player_id:user.id,selected_difficulty:difficulty,last_seen_at:new Date().toISOString()}),
      });
      return response({ok:true},200,origin);
    }
    if(action==="public-stats"){
      const rows=await db("rainbow_climbers_presence?select=actor_key,selected_difficulty&last_seen_at=gte."+
        encodeURIComponent(new Date(Date.now()-90000).toISOString()));
      const counts={EASY:0,NORMAL:0,HARD:0};
      for(const row of rows){if(counts[row.selected_difficulty]!==undefined)counts[row.selected_difficulty]++;}
      return response({ok:true,online_count:rows.length,difficulty_counts:counts},200,origin);
    }
    if(action==="matchmaking-join"){
      const difficulty=String(body.difficulty||"");
      const capacity=Number(body.capacity);
      if(!["EASY","NORMAL","HARD"].includes(difficulty)||![7,10].includes(capacity))
        return response({error:"invalid_match_settings"},400,origin);
      const profiles=await db("rainbow_climbers_profiles?select=nickname&actor_key=eq."+encodeURIComponent(user.actorKey)+"&limit=1");
      if(!profiles?.[0]?.nickname)return response({error:"nickname_required",detail:"ゲーム内ニックネームを先に設定してください。"},409,origin);
      const displayName=user.isAdmin?"管理者":String(profiles[0].nickname);
      const payload=await rpc("rainbow_climbers_matchmaking_join",{
        p_actor_key:user.actorKey,p_player_id:user.id,p_difficulty:difficulty,
        p_capacity:capacity,p_display_name:displayName,p_is_admin:user.isAdmin,
      });
      const trophyIds=Array.isArray(body.trophy_ids)
        ? [...new Set(body.trophy_ids.map((x:unknown)=>String(x)).filter((x:string)=>/^[a-z0-9_-]{1,32}$/.test(x)))].slice(0,15)
        : [];
      const matchId=String(payload?.match?.id||"");
      if(matchId){
        await db("rainbow_climbers_match_players?match_id=eq."+encodeURIComponent(matchId)+
          "&actor_key=eq."+encodeURIComponent(user.actorKey),{
          method:"PATCH",headers:{Prefer:"return=minimal"},
          body:JSON.stringify({trophy_ids:trophyIds,custom_appearance:user.id?(await db("aev_omikuji_player_characters?select=appearance&player_id=eq."+encodeURIComponent(user.id)+"&is_selected=eq.true&limit=1"))?.[0]?.appearance||{}:{}}),
        });
        const refreshed=await rpc("rainbow_climbers_match_payload",{p_match_id:matchId});
        const enriched=await withCharacterAppearances(refreshed,matchId);
        return response({ok:true,self_actor_key:user.actorKey,...enriched},200,origin);
      }
      return response({ok:true,self_actor_key:user.actorKey,...(matchId?await withCharacterAppearances(payload,matchId):payload)},200,origin);
    }

    if(action==="matchmaking-resume"){
      const memberships=await db("rainbow_climbers_match_players?select=match_id&actor_key=eq."+encodeURIComponent(user.actorKey)+"&limit=20");
      for(const member of memberships||[]){
        const matches=await db("rainbow_climbers_matches?select=id,status&id=eq."+encodeURIComponent(member.match_id)+"&limit=1");
        const match=matches?.[0];
        if(!match||!["waiting","countdown","running"].includes(match.status))continue;
        const payload=await rpc("rainbow_climbers_match_payload",{p_match_id:match.id});
        const enriched=await withCharacterAppearances(payload,match.id);
        const self=await db("rainbow_climbers_match_players?select=state,slot,display_name&match_id=eq."+encodeURIComponent(match.id)+"&actor_key=eq."+encodeURIComponent(user.actorKey)+"&limit=1");
        return response({ok:true,resumed:true,self_actor_key:user.actorKey,self_state:self?.[0]?.state||null,...enriched},200,origin);
      }
      return response({ok:true,resumed:false},200,origin);
    }
    if(action==="matchmaking-poll"){
      if(!body.match_id)return response({error:"invalid_match"},400,origin);
      const matchId=String(body.match_id);
      const payload=await rpc("rainbow_climbers_matchmaking_poll",{
        p_match_id:matchId,p_actor_key:user.actorKey,
      });
      const host=await rpc("rainbow_climbers_elect_host",{p_match_id:matchId,p_actor_key:user.actorKey});
      const enriched=await withCharacterAppearances(payload,matchId);
      return response({ok:true,self_actor_key:user.actorKey,host_actor_key:host?.host_actor_key||null,...enriched},200,origin);
    }
    if(action==="state-update"){
      const matchId=String(body.match_id||"");
      const s=body.state&&typeof body.state==="object"?body.state:{};
      const fields=["x","y","z","vy","progress"];
      const state:Record<string,unknown>={};
      for(const key of fields){const n=Number(s[key]);if(!Number.isFinite(n))return response({error:"invalid_state"},400,origin);state[key]=Math.max(-200,Math.min(200,n));}
      const previous=await db("rainbow_climbers_match_players?select=state,last_seen_at,slot&match_id=eq."+encodeURIComponent(matchId)+"&actor_key=eq."+encodeURIComponent(user.actorKey)+"&limit=1");
      if(!previous?.length)return response({error:"not_in_match"},403,origin);
      const prior=previous[0].state||{},elapsed=Math.max(.1,Math.min(10,(Date.now()-(Date.parse(previous[0].last_seen_at||"")||Date.now()))/1000));
      const priorProgress=Math.max(0,Math.min(100,Number(prior.progress)||0)),nextProgress=Math.max(0,Math.min(100,Number(state.progress)||0));
      const matchRows=await db("rainbow_climbers_matches?select=host_actor_key&id=eq."+encodeURIComponent(matchId)+"&limit=1");
      const isHost=matchRows?.[0]?.host_actor_key===user.actorKey;
      if(prior.finished||prior.eliminated){
        if(!isHost||!Array.isArray(s.bots))return response({error:"player_state_locked"},409,origin);
        Object.assign(state,prior);
      }else{
        if(nextProgress<priorProgress-2||nextProgress>priorProgress+35*elapsed+5)return response({error:"state_progress_out_of_range"},409,origin);
        if(Boolean(s.finished)&&nextProgress<95)return response({error:"finish_progress_invalid"},409,origin);
        state.progress=nextProgress;
        state.grounded=Boolean(s.grounded);state.eliminated=Boolean(s.eliminated);state.finished=Boolean(s.finished);
        state.finished_at=state.finished?String(prior.finished_at||new Date().toISOString()):null;
      }
      if(s.ragdoll&&typeof s.ragdoll==="object"){state.ragdoll={timer:Math.max(0,Math.min(2,Number(s.ragdoll.timer)||0)),rx:Math.max(-6,Math.min(6,Number(s.ragdoll.rx)||0)),rz:Math.max(-6,Math.min(6,Number(s.ragdoll.rz)||0))};}if(s.meteor&&typeof s.meteor==="object"){const m=s.meteor;state.meteor={id:Number(m.id)||0,x:Math.max(-10,Math.min(10,Number(m.x)||0)),z:Math.max(-10,Math.min(10,Number(m.z)||0)),level:Math.max(0,Math.min(40,Number(m.level)||0)),started_at:Number(m.started_at)||0,impact_at:Number(m.impact_at)||0};}
      if(Array.isArray(s.bots)){
        if(!isHost)return response({error:"host_only_bot_state"},403,origin);
        state.bots=s.bots.slice(0,9).map((b:any)=>({
        x:Number.isFinite(Number(b.x))?Math.max(-200,Math.min(200,Number(b.x))):0,
        y:Number.isFinite(Number(b.y))?Math.max(-200,Math.min(200,Number(b.y))):0,
        z:Number.isFinite(Number(b.z))?Math.max(-200,Math.min(200,Number(b.z))):0,
        progress:Number.isFinite(Number(b.progress))?Math.max(0,Math.min(100,Number(b.progress))):0,
        fallen:Boolean(b.fallen),finished:Boolean(b.finished),finished_at:typeof b.finished_at==="string"&&b.finished_at.length<40?b.finished_at:null,ragdoll:b.ragdoll&&typeof b.ragdoll==="object"?{timer:Math.max(0,Math.min(2,Number(b.ragdoll.timer)||0)),rx:Math.max(-6,Math.min(6,Number(b.ragdoll.rx)||0)),rz:Math.max(-6,Math.min(6,Number(b.ragdoll.rz)||0))}:null,
        }));
      }
      state.updated_at=new Date().toISOString();
      const rows=await db("rainbow_climbers_match_players?match_id=eq."+encodeURIComponent(matchId)+"&actor_key=eq."+encodeURIComponent(user.actorKey),{
        method:"PATCH",headers:{Prefer:"return=representation"},body:JSON.stringify({state,last_seen_at:new Date().toISOString()}),
      });
      if(!rows?.length)return response({error:"not_in_match"},403,origin);
      const host=await rpc("rainbow_climbers_elect_host",{p_match_id:matchId,p_actor_key:user.actorKey});
      await rpc("rainbow_climbers_finalize_match",{p_match_id:matchId});
      return response({ok:true,host_actor_key:host?.host_actor_key||null},200,origin);
    }
    if(action==="state-poll"){
      const matchId=String(body.match_id||"");
      const members=await db("rainbow_climbers_match_players?select=slot,actor_key,display_name,is_admin,is_bot,trophy_ids,custom_appearance,state,last_seen_at&match_id=eq."+encodeURIComponent(matchId)+"&order=slot.asc");
      if(!members?.some((p:any)=>p.actor_key===user.actorKey))return response({error:"not_in_match"},403,origin);
      await db("rainbow_climbers_match_players?match_id=eq."+encodeURIComponent(matchId)+"&actor_key=eq."+encodeURIComponent(user.actorKey),{
        method:"PATCH",headers:{Prefer:"return=minimal"},body:JSON.stringify({last_seen_at:new Date().toISOString()}),
      });
      const host=await rpc("rainbow_climbers_elect_host",{p_match_id:matchId,p_actor_key:user.actorKey});
      await rpc("rainbow_climbers_finalize_match",{p_match_id:matchId});
      const matches=await db("rainbow_climbers_matches?select=id,status,state,host_actor_key&id=eq."+encodeURIComponent(matchId)+"&limit=1");
      return response({ok:true,self_actor_key:user.actorKey,players:members,host_actor_key:host?.host_actor_key||null,match:matches?.[0]||null},200,origin);
    }
    if(action==="matchmaking-leave"){
      if(!body.match_id)return response({error:"invalid_match"},400,origin);
      const ok=await rpc("rainbow_climbers_matchmaking_leave",{
        p_match_id:String(body.match_id),p_actor_key:user.actorKey,
      });
      return response({ok:Boolean(ok)},200,origin);
    }
    if(action==="room-join"){
      const difficulty=String(body.difficulty||"");
      const capacity=Number(body.capacity);
      const displayName=user.isAdmin?"管理者":String(body.display_name||"プレイヤー").slice(0,24);
      const payload=await rpc("rainbow_climbers_join_room",{
        p_actor_key:user.actorKey,p_player_id:user.id,p_difficulty:difficulty,
        p_capacity:capacity,p_display_name:displayName,p_is_admin:user.isAdmin,
      });
      return response({ok:true,...payload},200,origin);
    }
    if(action==="room-poll"){
      if(!body.room_id)return response({error:"invalid_room"},400,origin);
      const roomId=String(body.room_id);
      const member=await db("rainbow_climbers_room_players?select=room_id&room_id=eq."+
        encodeURIComponent(roomId)+"&actor_key=eq."+encodeURIComponent(user.actorKey)+"&limit=1");
      if(!member.length)return response({error:"not_in_room"},403,origin);
      const payload=await rpc("rainbow_climbers_refresh_room",{p_room_id:roomId});
      return response({ok:true,...payload},200,origin);
    }
    if(action==="room-leave"){
      if(!body.room_id)return response({error:"invalid_room"},400,origin);
      const ok=await rpc("rainbow_climbers_leave_room",{
        p_room_id:String(body.room_id),p_actor_key:user.actorKey,
      });
      return response({ok:Boolean(ok)},200,origin);
    }
    return response({error:"unknown_action"},400,origin);
  }catch(error){
    const message=error instanceof Error?error.message:"internal_error";
    return response({error:"request_failed",detail:message.slice(0,300)},500,origin);
  }
});
