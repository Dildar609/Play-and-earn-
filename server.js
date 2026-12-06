const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const Database = require('better-sqlite3');

const PORT = Number(process.env.PORT || 3000);
const ADMIN_USER = process.env.ADMIN_USER || 'owner';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const SECRET = process.env.SESSION_SECRET;
if (!ADMIN_PASSWORD || ADMIN_PASSWORD.length < 12 || !SECRET || SECRET.length < 32) {
  console.error('Set ADMIN_PASSWORD (12+ chars) and SESSION_SECRET (32+ chars) before starting.');
  process.exit(1);
}
const db = new Database(process.env.DB_FILE || path.join(__dirname, 'earnplay.sqlite'));
db.pragma('journal_mode = WAL');
db.exec(`CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, salt TEXT NOT NULL, passhash TEXT NOT NULL, points INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, role TEXT NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS score_events(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, game TEXT NOT NULL, points INTEGER NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);`);
const adminSalt = crypto.createHash('sha256').update('earnplay-admin:'+ADMIN_USER).digest('hex').slice(0,32);
const adminHash = crypto.scryptSync(ADMIN_PASSWORD, adminSalt, 64).toString('hex');
const rate = new Map();
function limited(ip){ const now=Date.now(), a=(rate.get(ip)||[]).filter(t=>now-t<60000); a.push(now); rate.set(ip,a); return a.length>30; }
function send(res,status,obj,headers={}){res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store',...headers});res.end(JSON.stringify(obj));}
function parseBody(req){return new Promise((resolve,reject)=>{let s='';req.on('data',c=>{s+=c;if(s.length>10000){reject(new Error('Body too large'));req.destroy();}});req.on('end',()=>{try{resolve(JSON.parse(s||'{}'));}catch{reject(new Error('Invalid JSON'));}});});}
function hashToken(t){return crypto.createHash('sha256').update(t).digest('hex');}
function tokenFor(id,role){const token=crypto.randomBytes(32).toString('hex');db.prepare('INSERT INTO sessions(token_hash,user_id,role,expires) VALUES(?,?,?,?)').run(hashToken(token),id,role,Date.now()+7*86400000);return token;}
function auth(req){const h=req.headers.authorization||'';if(!h.startsWith('Bearer '))return null;const row=db.prepare('SELECT s.user_id,s.role,s.expires,u.username,u.points FROM sessions s LEFT JOIN users u ON u.id=s.user_id WHERE s.token_hash=?').get(hashToken(h.slice(7)));if(!row||row.expires<Date.now())return null;return row;}
function passwordHash(password,salt){return crypto.scryptSync(password,salt,64).toString('hex');}
function safeEqual(a,b){const x=Buffer.from(a,'hex'),y=Buffer.from(b,'hex');return x.length===y.length&&crypto.timingSafeEqual(x,y);}
const server=http.createServer(async(req,res)=>{
  const ip=req.socket.remoteAddress||'unknown';
  if(req.method==='POST'&&limited(ip))return send(res,429,{error:'Too many requests. Try again shortly.'});
  const url=new URL(req.url,'http://localhost');
  if(req.method==='GET'&&url.pathname==='/api/health')return send(res,200,{ok:true,service:'Earn & Play'});
  if(req.method==='POST'&&url.pathname==='/api/register'){
    try{const b=await parseBody(req), username=String(b.username||'').trim().toLowerCase(), password=String(b.password||'');
      if(!/^[a-z0-9_]{3,20}$/.test(username)||password.length<10)return send(res,400,{error:'Username must be 3–20 letters/numbers/_ and password at least 10 characters.'});
      const salt=crypto.randomBytes(16).toString('hex'), ph=passwordHash(password,salt);
      const info=db.prepare('INSERT INTO users(username,salt,passhash) VALUES(?,?,?)').run(username,salt,ph);const token=tokenFor(info.lastInsertRowid,'user');return send(res,201,{token,user:{username,points:0}});
    }catch(e){return send(res,400,{error:e.message.includes('UNIQUE')?'Username already exists.':'Could not create account.'});}
  }
  if(req.method==='POST'&&url.pathname==='/api/login'){
    try{const b=await parseBody(req),username=String(b.username||'').trim().toLowerCase(),password=String(b.password||'');
      if(username===ADMIN_USER&&safeEqual(passwordHash(password,adminSalt),adminHash)){const token=tokenFor(0,'admin');return send(res,200,{token,role:'admin'});}
      const u=db.prepare('SELECT * FROM users WHERE username=?').get(username);if(!u||!safeEqual(passwordHash(password,u.salt),u.passhash))return send(res,401,{error:'Invalid username or password.'});
      const token=tokenFor(u.id,'user');return send(res,200,{token,user:{username:u.username,points:u.points}});
    }catch{return send(res,400,{error:'Invalid request.'});}
  }
  if(req.method==='GET'&&url.pathname==='/api/me'){
    const a=auth(req);if(!a||a.role!=='user')return send(res,401,{error:'Please log in.'});return send(res,200,{username:a.username,points:a.points});
  }
  if(req.method==='POST'&&url.pathname==='/api/score'){
    const a=auth(req);if(!a||a.role!=='user')return send(res,401,{error:'Please log in.'});
    try{const b=await parseBody(req),game=String(b.game||''),points=Number(b.points);if(!['quiz','cards','number','memory'].includes(game)||!Number.isInteger(points)||points<0||points>10)return send(res,400,{error:'Invalid score event.'});
      db.prepare('UPDATE users SET points=points+? WHERE id=?').run(points,a.user_id);db.prepare('INSERT INTO score_events(user_id,game,points) VALUES(?,?,?)').run(a.user_id,game,points);const u=db.prepare('SELECT points FROM users WHERE id=?').get(a.user_id);return send(res,200,{points:u.points});
    }catch{return send(res,400,{error:'Invalid request.'});}
  }
  if(url.pathname.startsWith('/api/admin/')){
    const a=auth(req);if(!a||a.role!=='admin')return send(res,403,{error:'Admin access required.'});
    if(req.method==='GET'&&url.pathname==='/api/admin/stats'){const users=db.prepare('SELECT COUNT(*) n FROM users').get().n, scores=db.prepare('SELECT COALESCE(SUM(points),0) n FROM score_events').get().n;return send(res,200,{users,totalPoints:scores});}
    if(req.method==='GET'&&url.pathname==='/api/admin/users'){const users=db.prepare('SELECT id,username,points,created_at FROM users ORDER BY id DESC LIMIT 200').all();return send(res,200,{users});}
    return send(res,404,{error:'Not found.'});
  }
  if(req.method==='GET'){
    let file=url.pathname==='/'?'index.html':url.pathname.slice(1);file=path.normalize(file).replace(/^\.\.(\/|\\)/,'');const full=path.join(__dirname,'public',file);if(!full.startsWith(path.join(__dirname,'public')))return send(res,403,{error:'Forbidden'});
    fs.readFile(full,(err,data)=>{if(err){res.writeHead(404);return res.end('Not found');}const ext=path.extname(full);res.writeHead(200,{'Content-Type':ext==='.html'?'text/html; charset=utf-8':ext==='.js'?'text/javascript': 'application/octet-stream','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer'});res.end(data);});return;
  }
  send(res,404,{error:'Not found.'});
});
server.listen(PORT,()=>console.log(`Earn & Play server running on port ${PORT}`));
