const encoder = new TextEncoder();
const decoder = new TextDecoder();

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status, headers: { "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store", "x-content-type-options": "nosniff" }
  });
}
function b64url(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
}
function fromB64url(s) {
  s = s.replace(/-/g,"+").replace(/_/g,"/");
  s += "=".repeat((4-s.length%4)%4);
  return Uint8Array.from(atob(s), c => c.charCodeAt(0));
}
async function hmac(secret, data) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(secret),
    {name:"HMAC",hash:"SHA-256"}, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(data)));
}
async function sessionToken(env, username) {
  const exp = Math.floor(Date.now()/1000) + Number(env.SESSION_TTL_SECONDS || 28800);
  const payload = b64url(encoder.encode(JSON.stringify({u:username,e:exp})));
  return payload + "." + b64url(await hmac(env.SESSION_SECRET, payload));
}
async function auth(request, env) {
  const cookieName = env.COOKIE_NAME || "vynsn_session";
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.split(";").map(x=>x.trim()).find(x=>x.startsWith(cookieName+"="));
  if (!match) return false;
  const token = decodeURIComponent(match.slice(cookieName.length+1));
  const [payload, sig] = token.split(".");
  if (!payload || !sig) return false;
  const expected = b64url(await hmac(env.SESSION_SECRET, payload));
  if (sig !== expected) return false;
  try {
    const data = JSON.parse(decoder.decode(fromB64url(payload)));
    return data.u === "admin" && data.e > Math.floor(Date.now()/1000);
  } catch { return false; }
}
function cookie(value, env, maxAge) {
  return `${env.COOKIE_NAME || "vynsn_session"}=${encodeURIComponent(value)}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
}
async function log(env, moduleId, event, detail="") {
  await env.DB.prepare("INSERT INTO events(module_id,event,detail,created_at) VALUES(?,?,?,?)")
    .bind(moduleId || null,event,detail,Math.floor(Date.now()/1000)).run();
}
async function sha256(buf) {
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", buf));
  return [...hash].map(x=>x.toString(16).padStart(2,"0")).join("");
}
function rot13(s) { return s.replace(/[a-zA-Z]/g, c => String.fromCharCode((c<="Z"?65:97)+((c.charCodeAt(0)-(c<="Z"?65:97)+13)%26))); }
function randomId(n=24) {
  const bytes = crypto.getRandomValues(new Uint8Array(n));
  return [...bytes].map(x=>x.toString(16).padStart(2,"0")).join("");
}
async function handle(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;
  if (path === "/api/login" && request.method === "POST") {
    const body = await request.json().catch(()=>({}));
    const configured = env.ADMIN_PASSWORD;
    if (!configured) return json({error:"ADMIN_PASSWORD belum diset sebagai Worker secret."},503);
    if (body.username !== "admin" || typeof body.password !== "string" || body.password.length > 256)
      return json({error:"Username atau password salah."},401);
    // Password is stored only as a Cloudflare secret; compare without exposing it.
    const a = await hmac(env.SESSION_SECRET, body.password);
    const b = await hmac(env.SESSION_SECRET, configured);
    if (b64url(a) !== b64url(b)) return json({error:"Username atau password salah."},401);
    const token = await sessionToken(env,"admin");
    return new Response(JSON.stringify({ok:true}),{headers:{
      "content-type":"application/json","cache-control":"no-store",
      "set-cookie":cookie(token,env,Number(env.SESSION_TTL_SECONDS||28800))}});
  }
  if (path === "/api/logout" && request.method === "POST") {
    return new Response(JSON.stringify({ok:true}),{headers:{
      "content-type":"application/json","set-cookie":cookie("",env,0)}});
  }
  if (path.startsWith("/api/")) {
    if (!(await auth(request,env))) return json({error:"Unauthorized"},401);
    if (path === "/api/me") return json({ok:true,username:"admin"});
    if (path === "/api/modules" && request.method === "GET") {
      const rows = await env.DB.prepare("SELECT id,name,version,sha256,enabled,max_uses,uses,expires_at,delete_after_decode,created_at FROM modules ORDER BY created_at DESC").all();
      return json({modules:rows.results || []});
    }
    if (path === "/api/upload" && request.method === "POST") {
      const form = await request.formData();
      const file = form.get("file");
      const name = String(form.get("name") || "").trim().slice(0,60);
      const version = String(form.get("version") || "1.0.0").trim().slice(0,24);
      const maxUses = Math.max(1,Math.min(100000,parseInt(form.get("max_uses")||"1",10)||1));
      const hours = Math.max(0,Math.min(87600,parseInt(form.get("expiry_hours")||"0",10)||0));
      const deleteAfter = form.get("delete_after_decode") === "true" ? 1 : 0;
      if (!(file instanceof File) || !name || !file.name.endsWith(".sh")) return json({error:"Pilih file .sh dan isi nama module."},400);
      if (file.size < 1 || file.size > 1024*1024) return json({error:"Ukuran script harus 1 byte sampai 1 MB."},400);
      const source = await file.arrayBuffer();
      const raw = new Uint8Array(source);
      const text = decoder.decode(raw);
      if (text.includes("\0")) return json({error:"File bukan shell script teks yang valid."},400);
      // Obfuscation, not encryption: gzip then Base64, then ROT13.
      const cs = new CompressionStream("gzip");
      const writer = cs.writable.getWriter();
      writer.write(raw); writer.close();
      const compressed = new Uint8Array(await new Response(cs.readable).arrayBuffer());
      let binary = ""; for (const byte of compressed) binary += String.fromCharCode(byte);
      const payload = rot13(btoa(binary));
      const digest = await sha256(source);
      const id = randomId(12);
      const objectKey = `payloads/${id}.vdat`;
      await env.BUCKET.put(objectKey, payload, {httpMetadata:{contentType:"text/plain; charset=utf-8"}});
      const now = Math.floor(Date.now()/1000);
      await env.DB.prepare(`INSERT INTO modules(id,name,version,object_key,sha256,enabled,max_uses,uses,expires_at,delete_after_decode,created_at,updated_at)
        VALUES(?,?,?,?,?,1,?,0,?,?,?,?)`)
        .bind(id,name,version,objectKey,digest,maxUses,hours?now+hours*3600:null,deleteAfter,now,now).run();
      await log(env,id,"upload",`${name} ${version}`);
      const base = `${url.origin}/d/${id}`;
      return json({ok:true,id,name,version,sha256:digest,download_url:base});
    }
    const match = path.match(/^\/api\/modules\/([a-f0-9]+)\/(toggle|delete|settings)$/);
    if (match) {
      const [,id,action] = match;
      if (action === "toggle" && request.method === "POST") {
        const body = await request.json().catch(()=>({}));
        await env.DB.prepare("UPDATE modules SET enabled=?,updated_at=? WHERE id=?")
          .bind(body.enabled?1:0,Math.floor(Date.now()/1000),id).run();
        await log(env,id,"toggle",body.enabled?"enabled":"disabled");
        return json({ok:true});
      }
      if (action === "settings" && request.method === "POST") {
        const body = await request.json().catch(()=>({}));
        const max = Math.max(1,Math.min(100000,parseInt(body.max_uses,10)||1));
        const hours = Math.max(0,Math.min(87600,parseInt(body.expiry_hours,10)||0));
        const expiry = hours ? Math.floor(Date.now()/1000)+hours*3600 : null;
        await env.DB.prepare("UPDATE modules SET max_uses=?,expires_at=?,delete_after_decode=?,updated_at=? WHERE id=?")
          .bind(max,expiry,body.delete_after_decode?1:0,Math.floor(Date.now()/1000),id).run();
        await log(env,id,"settings","settings updated");
        return json({ok:true});
      }
      if (action === "delete" && request.method === "POST") {
        const row = await env.DB.prepare("SELECT object_key FROM modules WHERE id=?").bind(id).first();
        if (row) await env.BUCKET.delete(row.object_key);
        await env.DB.prepare("DELETE FROM modules WHERE id=?").bind(id).run();
        await log(env,id,"delete","payload deleted");
        return json({ok:true});
      }
    }
    if (path === "/api/events" && request.method === "GET") {
      const rows = await env.DB.prepare("SELECT module_id,event,detail,created_at FROM events ORDER BY id DESC LIMIT 100").all();
      return json({events:rows.results||[]});
    }
    return json({error:"Not found"},404);
  }
  const match = path.match(/^\/d\/([a-f0-9]+)$/);
  if (match && request.method === "GET") {
    const id = match[1], now = Math.floor(Date.now()/1000);
    // Atomic usage increment prevents concurrent re-use beyond max_uses.
    const result = await env.DB.prepare(`UPDATE modules SET uses=uses+1,updated_at=?
      WHERE id=? AND enabled=1 AND uses<max_uses AND (expires_at IS NULL OR expires_at>?)`)
      .bind(now,id,now).run();
    if (!result.meta || result.meta.changes !== 1) {
      await log(env,id,"denied","disabled, expired, or usage limit reached");
      return new Response("MODULE NON AKTIF\n",{status:410,headers:{"content-type":"text/plain","cache-control":"no-store"}});
    }
    const row = await env.DB.prepare("SELECT object_key,delete_after_decode,name FROM modules WHERE id=?").bind(id).first();
    if (!row) return new Response("MODULE NON AKTIF\n",{status:410});
    const object = await env.BUCKET.get(row.object_key);
    if (!object) return new Response("MODULE NON AKTIF\n",{status:410});
    const payload = await object.text();
    await log(env,id,"download",row.name);
    if (row.delete_after_decode) {
      // The download itself is the server's observable event. Actual device-side
      // decode cannot be independently proven; loader validates gzip before running.
      await env.BUCKET.delete(row.object_key);
      await env.DB.prepare("UPDATE modules SET enabled=0 WHERE id=?").bind(id).run();
      await log(env,id,"auto_off","payload removed after successful response");
    }
    return new Response(payload,{headers:{"content-type":"text/plain; charset=utf-8","cache-control":"no-store","x-content-type-options":"nosniff"}});
  }
  return env.ASSETS.fetch(request);
}
export default { fetch(request,env) { return handle(request,env).catch(err=>json({error:"Internal server error"},500)); } };
  
