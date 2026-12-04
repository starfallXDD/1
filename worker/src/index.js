const ALLOWED_ORIGIN = "https://starfallxdd.github.io";
const PASSWORD_ITERATIONS = 310000;
const SESSION_DAYS = 30;
const MAX_BODY_BYTES = 120000;
function corsHeaders(origin) {
  return {"Access-Control-Allow-Origin": origin === ALLOWED_ORIGIN ? ALLOWED_ORIGIN : "null","Access-Control-Allow-Methods":"GET, POST, PUT, OPTIONS","Access-Control-Allow-Headers":"Content-Type, Authorization","Access-Control-Max-Age":"86400","Vary":"Origin"};
}
function response(data,status,origin){return new Response(JSON.stringify(data),{status:status||200,headers:{"Content-Type":"application/json; charset=utf-8",...corsHeaders(origin)}});}
function jsonError(message,status,origin){return response({error:message},status,origin);}
async function readJson(request){const length=Number(request.headers.get("Content-Length")||0);if(length>MAX_BODY_BYTES)throw new Error("Request is too large.");const raw=await request.text();if(raw.length>MAX_BODY_BYTES)throw new Error("Request is too large.");return JSON.parse(raw||"{}");}
function bytesToHex(bytes){return Array.from(new Uint8Array(bytes)).map(b=>b.toString(16).padStart(2,"0")).join("");}
function hexToBytes(hex){return new Uint8Array(hex.match(/.{2}/g).map(v=>parseInt(v,16)));}
async function sha256(value){return bytesToHex(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(value)));}
async function hashPassword(password,saltHex){const key=await crypto.subtle.importKey("raw",new TextEncoder().encode(password),"PBKDF2",false,["deriveBits"]);const bits=await crypto.subtle.deriveBits({name:"PBKDF2",salt:hexToBytes(saltHex),iterations:PASSWORD_ITERATIONS,hash:"SHA-256"},key,256);return bytesToHex(bits);}
function randomHex(byteCount){const bytes=new Uint8Array(byteCount);crypto.getRandomValues(bytes);return bytesToHex(bytes);}
function validUsername(username){return typeof username==="string"&&/^[A-Za-z0-9_-]{3,20}$/.test(username);}
function validPassword(password){return typeof password==="string"&&password.length>=8&&password.length<=128;}
async function getSession(request,env){const header=request.headers.get("Authorization")||"";if(!header.startsWith("Bearer "))return null;const token=header.slice(7);if(!/^[a-f0-9]{64}$/.test(token))return null;return await env.DB.prepare("SELECT sessions.user_id, users.username FROM sessions JOIN users ON users.id=sessions.user_id WHERE sessions.token_hash=? AND sessions.expires_at>?").bind(await sha256(token),Date.now()).first();}
async function rateLimitKey(request,username){return sha256(request.headers.get("CF-Connecting-IP")||"unknown");}
async function tooManyAttempts(env,key){const row=await env.DB.prepare("SELECT COUNT(*) AS count FROM auth_attempts WHERE attempt_key=? AND attempted_at>?").bind(key,Date.now()-900000).first();return Number(row&&row.count||0)>=10;}
async function recordFailedAttempt(env,key){const now=Date.now();await env.DB.prepare("DELETE FROM auth_attempts WHERE attempted_at < ?").bind(now-86400000).run();await env.DB.prepare("INSERT INTO auth_attempts (attempt_key,attempted_at) VALUES (?,?)").bind(key,now).run();}
function cleanProgress(input){if(!input||typeof input!=="object"||Array.isArray(input))throw new Error("Invalid progress data.");const strings=(v,max)=>Array.isArray(v)?[...new Set(v.filter(x=>typeof x==="string"&&/^[a-z0-9-]{1,100}$/i.test(x)).slice(0,max))]:[];return{favorites:strings(input.favorites,1000),recents:strings(input.recents,20),playedGames:strings(input.playedGames,2000),totalPlays:Number.isSafeInteger(input.totalPlays)&&input.totalPlays>=0?Math.min(input.totalPlays,10000000):0};}
async function handle(request,env){
 const origin=request.headers.get("Origin")||"";
 if(origin!==ALLOWED_ORIGIN)return jsonError("This site is not allowed to use the account service.",403,origin);
 if(request.method==="OPTIONS")return new Response(null,{status:204,headers:corsHeaders(origin)});
 const route=new URL(request.url).pathname.replace(/\/+$/,"");
 try{
  if(request.method==="POST"&&route==="/api/register"){
   const body=await readJson(request),username=String(body.username||"").trim(),password=body.password;
   if(!validUsername(username))return jsonError("Username must be 3–20 characters and use only letters, numbers, _ or -.",400,origin);
   if(!validPassword(password))return jsonError("Password must be between 8 and 128 characters.",400,origin);
   const key=await rateLimitKey(request,username);if(await tooManyAttempts(env,key))return jsonError("Too many attempts. Try again in 15 minutes.",429,origin);await recordFailedAttempt(env,key);
   const normalized=username.toLowerCase(),existing=await env.DB.prepare("SELECT id FROM users WHERE username_normalized=?").bind(normalized).first();
   if(existing)return jsonError("That username is already taken.",409,origin);
   const userId=randomHex(16),salt=randomHex(16),passwordHash=await hashPassword(password,salt),now=Date.now();
   await env.DB.prepare("INSERT INTO users (id,username,username_normalized,password_salt,password_hash,created_at,updated_at) VALUES (?,?,?,?,?,?,?)").bind(userId,username,normalized,salt,passwordHash,now,now).run();
   const token=randomHex(32),expiresAt=now+SESSION_DAYS*86400000;
   await env.DB.prepare("INSERT INTO sessions (token_hash,user_id,expires_at,created_at) VALUES (?,?,?,?)").bind(await sha256(token),userId,expiresAt,now).run();
   return response({token,user:{username},expiresAt},201,origin);
  }
  if(request.method==="POST"&&route==="/api/login"){
   const body=await readJson(request),username=String(body.username||"").trim(),password=body.password;
   if(!validUsername(username)||typeof password!=="string"||password.length>128)return jsonError("Incorrect username or password.",401,origin);
   const key=await rateLimitKey(request,username);if(await tooManyAttempts(env,key))return jsonError("Too many attempts. Try again in 15 minutes.",429,origin);
   const user=await env.DB.prepare("SELECT id,username,password_salt,password_hash FROM users WHERE username_normalized=?").bind(username.toLowerCase()).first();
   if(!user){await recordFailedAttempt(env,key);return jsonError("Incorrect username or password.",401,origin);}
   if(await hashPassword(password,user.password_salt)!==user.password_hash){await recordFailedAttempt(env,key);return jsonError("Incorrect username or password.",401,origin);}
   await env.DB.prepare("DELETE FROM auth_attempts WHERE attempt_key=?").bind(key).run();
   const token=randomHex(32),now=Date.now(),expiresAt=now+SESSION_DAYS*86400000;
   await env.DB.prepare("INSERT INTO sessions (token_hash,user_id,expires_at,created_at) VALUES (?,?,?,?)").bind(await sha256(token),user.id,expiresAt,now).run();
   return response({token,user:{username:user.username},expiresAt},200,origin);
  }
  if(request.method==="POST"&&route==="/api/logout"){
   const session=await getSession(request,env);if(session){const token=(request.headers.get("Authorization")||"").slice(7);await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await sha256(token)).run();}
   return response({ok:true},200,origin);
  }
  if(request.method==="GET"&&route==="/api/me"){
   const session=await getSession(request,env);if(!session)return jsonError("Not logged in.",401,origin);
   return response({user:{username:session.username}},200,origin);
  }
  if(route==="/api/progress"&&request.method==="GET"){
   const session=await getSession(request,env);if(!session)return jsonError("Not logged in.",401,origin);
   const row=await env.DB.prepare("SELECT data_json FROM progress WHERE user_id=?").bind(session.user_id).first();
   return response({progress:row?JSON.parse(row.data_json):null},200,origin);
  }
  if(route==="/api/progress"&&request.method==="PUT"){
   const session=await getSession(request,env);if(!session)return jsonError("Not logged in.",401,origin);
   const body=await readJson(request),json=JSON.stringify(cleanProgress(body.progress)),now=Date.now();
   await env.DB.prepare("INSERT INTO progress (user_id,data_json,updated_at) VALUES (?,?,?) ON CONFLICT(user_id) DO UPDATE SET data_json=excluded.data_json,updated_at=excluded.updated_at").bind(session.user_id,json,now).run();
   return response({ok:true,updatedAt:now},200,origin);
  }
  return jsonError("Not found.",404,origin);
 }catch(error){if(error instanceof SyntaxError)return jsonError("Invalid JSON request.",400,origin);if(error&&error.message==="Request is too large.")return jsonError(error.message,413,origin);return jsonError("Something went wrong. Please try again.",500,origin);}
}
export default {async fetch(request,env){return handle(request,env);}};