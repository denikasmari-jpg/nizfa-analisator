const express = require("express");
const session = require("express-session");
const SQLiteStoreFactory = require("connect-sqlite3");
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const path = require("path");
const fs = require("fs");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const DB_DIR = process.env.DB_DIR || path.join(__dirname, "data");
fs.mkdirSync(DB_DIR, {recursive:true});
const db = new Database(path.join(DB_DIR, "nizfa.sqlite"));
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS access_codes(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 code_hash TEXT NOT NULL UNIQUE,
 code_hint TEXT NOT NULL,
 label TEXT DEFAULT '',
 created_at TEXT NOT NULL,
 expires_at TEXT,
 max_uses INTEGER NOT NULL DEFAULT 1,
 uses INTEGER NOT NULL DEFAULT 0,
 active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS access_events(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 code_id INTEGER,
 event TEXT NOT NULL,
 created_at TEXT NOT NULL,
 ip_hash TEXT,
 FOREIGN KEY(code_id) REFERENCES access_codes(id)
);
CREATE TABLE IF NOT EXISTS admins(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 username TEXT UNIQUE NOT NULL,
 password_hash TEXT NOT NULL
);
`);
const now = () => new Date().toISOString();
const sha = s => crypto.createHash("sha256").update(s).digest("hex");
const cleanCode = s => String(s || "").trim().toUpperCase().replace(/\s+/g,"");
const makeCode = () => "NIZFA-" + crypto.randomBytes(5).toString("hex").toUpperCase().match(/.{1,5}/g).join("-");
const ipHash = req => sha(String(req.ip || "unknown") + (process.env.IP_HASH_SALT || "change-this-salt"));

if (!process.env.SESSION_SECRET || !process.env.ADMIN_USERNAME || !process.env.ADMIN_PASSWORD_HASH) {
  console.error("Wajib isi SESSION_SECRET, ADMIN_USERNAME, dan ADMIN_PASSWORD_HASH di .env. Lihat README.");
  process.exit(1);
}
const adminCount = db.prepare("SELECT COUNT(*) n FROM admins").get().n;
if (!adminCount) {
  db.prepare("INSERT INTO admins(username,password_hash) VALUES(?,?)")
    .run(process.env.ADMIN_USERNAME, process.env.ADMIN_PASSWORD_HASH);
}

app.set("trust proxy", 1);
app.use(helmet({contentSecurityPolicy:false}));
app.use(express.json({limit:"30kb"}));
app.use(express.urlencoded({extended:false,limit:"30kb"}));
const SQLiteStore = SQLiteStoreFactory(session);
app.use(session({
  store:new SQLiteStore({db:"sessions.sqlite",dir:DB_DIR}),
  secret:process.env.SESSION_SECRET,
  resave:false,saveUninitialized:false,
  cookie:{httpOnly:true,sameSite:"lax",secure:process.env.NODE_ENV==="production",maxAge:8*60*60*1000}
}));
const loginLimiter = rateLimit({windowMs:15*60*1000,limit:8,standardHeaders:true,legacyHeaders:false});
const adminLimiter = rateLimit({windowMs:15*60*1000,limit:30,standardHeaders:true,legacyHeaders:false});

function requireUser(req,res,next){ if(req.session.user) return next(); return res.status(401).json({error:"Silakan masukkan kode akses."});}
function requireAdmin(req,res,next){ if(req.session.admin) return next(); return res.status(401).json({error:"Login Admin diperlukan."});}
function event(codeId,event,req){db.prepare("INSERT INTO access_events(code_id,event,created_at,ip_hash) VALUES(?,?,?,?)").run(codeId,event,now(),ipHash(req));}

app.use(express.static(path.join(__dirname,"public")));
app.get("/api/status",(req,res)=>res.json({authenticated:!!req.session.user,admin:!!req.session.admin}));
app.post("/api/access",loginLimiter,(req,res)=>{
 const code=cleanCode(req.body.code);
 if(code.length<8 || code.length>80) return res.status(400).json({error:"Kode akses tidak valid."});
 const row=db.prepare("SELECT * FROM access_codes WHERE code_hash=?").get(sha(code));
 if(!row || !row.active){if(row)event(row.id,"denied_inactive",req);return res.status(403).json({error:"Kode akses salah atau sudah dinonaktifkan."});}
 if(row.expires_at && new Date(row.expires_at).getTime()<=Date.now()){event(row.id,"denied_expired",req);return res.status(403).json({error:"Masa berlaku kode sudah habis."});}
 if(row.uses>=row.max_uses){event(row.id,"denied_limit",req);return res.status(403).json({error:"Batas penggunaan kode sudah tercapai."});}
 db.prepare("UPDATE access_codes SET uses=uses+1 WHERE id=?").run(row.id);
 event(row.id,"activated",req);
 req.session.user={codeId:row.id,label:row.label||"Pengguna"};
 res.json({ok:true,label:row.label||"Pengguna"});
});
app.post("/api/logout",(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get("/api/data",requireUser,(req,res)=>{
 // MVP dashboard data. Replace with authorized, sourced marketplace data in later phase.
 res.json({products:[
  {product:"Rak Dapur Serbaguna",platform:"TikTok Shop",store:"Rumah Rapi Official",price:89000,units:1250,category:"Rumah Tangga",source:"DEMO"},
  {product:"Botol Minum 1 Liter",platform:"Shopee",store:"Daily Goods",price:45000,units:980,category:"Peralatan",source:"DEMO"},
  {product:"Lampu LED Sensor",platform:"TikTok Shop",store:"Cahaya Hemat",price:39000,units:870,category:"Elektronik",source:"DEMO"},
  {product:"Organizer Kulkas",platform:"Shopee",store:"Dapur Pintar",price:52000,units:640,category:"Rumah Tangga",source:"DEMO"}
 ]});
});
app.post("/api/admin/login",adminLimiter,async(req,res)=>{
 const user=String(req.body.username||"");const pass=String(req.body.password||"");
 const row=db.prepare("SELECT * FROM admins WHERE username=?").get(user);
 if(!row || !(await bcrypt.compare(pass,row.password_hash)))return res.status(401).json({error:"Username atau password salah."});
 req.session.admin={id:row.id,username:row.username};res.json({ok:true});
});
app.post("/api/admin/logout",requireAdmin,(req,res)=>{delete req.session.admin;res.json({ok:true});});
app.get("/api/admin/codes",requireAdmin,(req,res)=>{
 const rows=db.prepare("SELECT id,code_hint,label,created_at,expires_at,max_uses,uses,active FROM access_codes ORDER BY id DESC").all();
 res.json(rows);
});
app.post("/api/admin/codes",requireAdmin,(req,res)=>{
 const label=String(req.body.label||"").trim().slice(0,80);
 const maxUses=Math.max(1,Math.min(100000,Number.parseInt(req.body.maxUses,10)||1));
 let expiresAt=null;
 if(req.body.expiresAt){const d=new Date(req.body.expiresAt);if(!Number.isFinite(d.getTime()))return res.status(400).json({error:"Tanggal kedaluwarsa tidak valid."});expiresAt=d.toISOString();}
 const code=makeCode();
 const info=db.prepare("INSERT INTO access_codes(code_hash,code_hint,label,created_at,expires_at,max_uses) VALUES(?,?,?,?,?,?)")
 .run(sha(code),code.slice(-5),label,now(),expiresAt,maxUses);
 res.json({ok:true,id:info.lastInsertRowid,code,label,expiresAt,maxUses});
});
app.patch("/api/admin/codes/:id",(req,res)=>{
 if(!req.session.admin)return res.status(401).json({error:"Login Admin diperlukan."});
 const active=req.body.active?1:0;
 const info=db.prepare("UPDATE access_codes SET active=? WHERE id=?").run(active,Number(req.params.id));
 if(!info.changes)return res.status(404).json({error:"Kode tidak ditemukan."});
 res.json({ok:true});
});
app.get("/api/admin/events",requireAdmin,(req,res)=>{
 res.json(db.prepare(`SELECT e.id,e.event,e.created_at,c.code_hint,c.label FROM access_events e LEFT JOIN access_codes c ON c.id=e.code_id ORDER BY e.id DESC LIMIT 200`).all());
});
app.get("/admin",(req,res)=>res.sendFile(path.join(__dirname,"public","admin.html")));
app.get("*",(req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));
app.listen(PORT,()=>console.log(`NIZFA ANALISATOR berjalan di http://localhost:${PORT}`));
