require("dotenv").config();
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const QRCode = require("qrcode");
const path = require("path");
const fs = require("fs");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "data");
fs.mkdirSync(DATA_DIR, { recursive: true });
const db = new Database(path.join(DATA_DIR, "kassas.sqlite"));
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 name TEXT NOT NULL,
 phone TEXT NOT NULL UNIQUE,
 email TEXT UNIQUE,
 password_hash TEXT NOT NULL,
 role TEXT NOT NULL DEFAULT 'customer',
 marketing_opt_in INTEGER NOT NULL DEFAULT 0,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS visits (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 customer_id INTEGER NOT NULL REFERENCES users(id),
 staff_id INTEGER REFERENCES users(id),
 source TEXT NOT NULL DEFAULT 'qr',
 notes TEXT DEFAULT '',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS qr_tokens (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 customer_id INTEGER NOT NULL REFERENCES users(id),
 token_hash TEXT NOT NULL UNIQUE,
 expires_at INTEGER NOT NULL,
 consumed_at INTEGER
);
CREATE TABLE IF NOT EXISTS settings (
 key TEXT PRIMARY KEY,
 value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS message_logs (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 customer_id INTEGER REFERENCES users(id),
 channel TEXT NOT NULL,
 body TEXT NOT NULL,
 status TEXT NOT NULL,
 provider_id TEXT,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_visits_customer ON visits(customer_id, created_at);
CREATE INDEX IF NOT EXISTS idx_users_role ON users(role);
`);

const defaults = {
 shop_name: "صالون القصاص",
 reward_visits: "8",
 reminder_days: "30",
 reward_text: "مبروك! حصلت على مكافأة من صالون القصاص. أظهر هذه الرسالة للموظف.",
 shop_phone: "+201204917761",
 shop_address: "161 جسر السويس، النزهة، القاهرة، مصر"
};
const setSetting = db.prepare("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value");
for (const [k,v] of Object.entries(defaults)) setSetting.run(k,v);
function setting(k){ return db.prepare("SELECT value FROM settings WHERE key=?").get(k)?.value ?? defaults[k]; }

if (!process.env.ADMIN_EMAIL || !process.env.ADMIN_PASSWORD) {
 console.warn("Set ADMIN_EMAIL and ADMIN_PASSWORD in .env before starting. The admin account will not be seeded without them.");
} else {
 const exists = db.prepare("SELECT id FROM users WHERE email=?").get(process.env.ADMIN_EMAIL.toLowerCase());
 if (!exists) {
  const hash = bcrypt.hashSync(process.env.ADMIN_PASSWORD, 12);
  db.prepare("INSERT INTO users(name,phone,email,password_hash,role) VALUES(?,?,?,?,?)")
    .run(process.env.ADMIN_NAME || "مدير المحل", process.env.ADMIN_PHONE || "+200000000000", process.env.ADMIN_EMAIL.toLowerCase(), hash, "admin");
 }
}

app.disable("x-powered-by");
app.set("trust proxy", 1);
app.use(helmet({
 contentSecurityPolicy: {
  directives: {
   defaultSrc: ["'self'"],
   scriptSrc: ["'self'", "'unsafe-inline'", "https://cdnjs.cloudflare.com", "https://unpkg.com"],
   styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
   fontSrc: ["'self'", "https://fonts.gstatic.com", "data:"],
   imgSrc: ["'self'", "data:", "https://lh3.googleusercontent.com"],
   connectSrc: ["'self'"],
   frameSrc: ["https://www.google.com", "https://maps.google.com"]
  }
 }
}));
app.use(express.json({limit:"100kb"}));
app.use(express.urlencoded({extended:false}));
app.use(session({
 store: new SQLiteStore({ db: "sessions.sqlite", dir: DATA_DIR }),
 secret: process.env.SESSION_SECRET || "change-this-long-secret-before-production",
 resave: false, saveUninitialized: false,
 cookie: { httpOnly:true, sameSite:"lax", secure: process.env.NODE_ENV === "production", maxAge: 1000*60*60*24*14 }
}));
const authLimiter = rateLimit({windowMs:15*60*1000, limit:12, standardHeaders:true, legacyHeaders:false});
app.use("/api/auth", authLimiter);
app.use("/api/admin/login", authLimiter);

const safeUser = u => ({id:u.id,name:u.name,phone:u.phone,email:u.email,role:u.role,marketing_opt_in:!!u.marketing_opt_in});
function current(req){ return req.session.user || null; }
function requireAuth(req,res,next){ if(!current(req)) return res.status(401).json({error:"سجّل الدخول أولاً."}); next(); }
function requireStaff(req,res,next){ const u=current(req); if(!u || !["admin","staff"].includes(u.role)) return res.status(403).json({error:"هذه الصفحة مخصصة لإدارة المحل."}); next(); }
function requireAdmin(req,res,next){ if(current(req)?.role!=="admin") return res.status(403).json({error:"هذه العملية متاحة للمدير فقط."}); next(); }
function clean(s,max=120){ return String(s??"").trim().slice(0,max); }
function phoneValid(p){ return /^\+?[0-9][0-9\s-]{7,18}$/.test(p); }
function visitsCount(id){ return db.prepare("SELECT COUNT(*) n FROM visits WHERE customer_id=?").get(id).n; }
function latestVisit(id){ return db.prepare("SELECT created_at FROM visits WHERE customer_id=? ORDER BY id DESC LIMIT 1").get(id)?.created_at || null; }

app.get("/api/health",(req,res)=>res.json({ok:true,service:"kassas-crm"}));
app.post("/api/auth/register",(req,res)=>{
 const name=clean(req.body.name,80), phone=clean(req.body.phone,24), email=clean(req.body.email,120).toLowerCase();
 const password=String(req.body.password||"");
 if(name.length<2 || !phoneValid(phone) || password.length<8) return res.status(400).json({error:"تأكد من الاسم ورقم الهاتف، وكلمة المرور (8 أحرف على الأقل)."});
 if(db.prepare("SELECT id FROM users WHERE phone=? OR (email<>'' AND email=?)").get(phone,email)) return res.status(409).json({error:"رقم الهاتف أو البريد الإلكتروني مسجل بالفعل."});
 const hash=bcrypt.hashSync(password,12);
 try{
  const info=db.prepare("INSERT INTO users(name,phone,email,password_hash,role,marketing_opt_in) VALUES(?,?,?,?,?,?)")
   .run(name,phone,email||null,hash,"customer",req.body.marketing_opt_in?1:0);
  const u=db.prepare("SELECT * FROM users WHERE id=?").get(info.lastInsertRowid);
  req.session.user=safeUser(u);
  res.json({user:req.session.user});
 }catch(e){res.status(400).json({error:"تعذر إنشاء الحساب. تحقق من البيانات."});}
});
app.post("/api/auth/login",(req,res)=>{
 const identifier=clean(req.body.identifier,120), password=String(req.body.password||"");
 const u=db.prepare("SELECT * FROM users WHERE (phone=? OR email=?) AND active=1").get(identifier,identifier.toLowerCase());
 if(!u || !bcrypt.compareSync(password,u.password_hash)) return res.status(401).json({error:"بيانات الدخول غير صحيحة."});
 req.session.user=safeUser(u); res.json({user:req.session.user});
});
app.post("/api/admin/login",(req,res)=>{
 const identifier=clean(req.body.identifier,120), password=String(req.body.password||"");
 const u=db.prepare("SELECT * FROM users WHERE (phone=? OR email=?) AND role IN ('admin','staff') AND active=1").get(identifier,identifier.toLowerCase());
 if(!u || !bcrypt.compareSync(password,u.password_hash)) return res.status(401).json({error:"بيانات دخول الإدارة غير صحيحة."});
 req.session.user=safeUser(u); res.json({user:req.session.user});
});
app.get("/api/me",(req,res)=>res.json({user:current(req)}));
app.post("/api/logout",(req,res)=>req.session.destroy(()=>res.json({ok:true})));

app.get("/api/customer/dashboard",requireAuth,(req,res)=>{
 const u=db.prepare("SELECT * FROM users WHERE id=?").get(current(req).id);
 if(u.role!=="customer") return res.status(403).json({error:"هذا القسم لحسابات العملاء."});
 const total=visitsCount(u.id), threshold=Number(setting("reward_visits"))||8;
 const visits=db.prepare("SELECT id,source,created_at,notes FROM visits WHERE customer_id=? ORDER BY id DESC LIMIT 20").all(u.id);
 res.json({user:safeUser(u),total,stamps:total%threshold,threshold,rewards:Math.floor(total/threshold),lastVisit:latestVisit(u.id),visits,settings:{shop_name:setting("shop_name"),reward_text:setting("reward_text")}});
});
app.patch("/api/customer/profile",requireAuth,(req,res)=>{
 const u=current(req); if(u.role!=="customer") return res.status(403).json({error:"غير مسموح."});
 const name=clean(req.body.name,80), phone=clean(req.body.phone,24);
 if(name.length<2 || !phoneValid(phone)) return res.status(400).json({error:"الاسم أو رقم الهاتف غير صحيح."});
 try{
  db.prepare("UPDATE users SET name=?,phone=?,marketing_opt_in=? WHERE id=?").run(name,phone,req.body.marketing_opt_in?1:0,u.id);
  const updated=db.prepare("SELECT * FROM users WHERE id=?").get(u.id); req.session.user=safeUser(updated); res.json({user:req.session.user});
 }catch(e){res.status(409).json({error:"رقم الهاتف مستخدم بالفعل."});}
});
app.post("/api/customer/qr",requireAuth,async(req,res)=>{
 const u=current(req); if(u.role!=="customer") return res.status(403).json({error:"حساب العميل فقط."});
 const raw=crypto.randomBytes(32).toString("hex"), hash=crypto.createHash("sha256").update(raw).digest("hex");
 const expiry=Date.now()+60*1000;
 db.prepare("DELETE FROM qr_tokens WHERE expires_at<? OR consumed_at IS NOT NULL").run(Date.now());
 db.prepare("INSERT INTO qr_tokens(customer_id,token_hash,expires_at) VALUES(?,?,?)").run(u.id,hash,expiry);
 const data=JSON.stringify({type:"kassas-visit",token:raw});
 const dataUrl=await QRCode.toDataURL(data,{width:280,margin:1,errorCorrectionLevel:"M"});
 res.json({qr:dataUrl,expiresAt:expiry});
});

app.get("/api/admin/overview",requireStaff,(req,res)=>{
 const customers=db.prepare("SELECT COUNT(*) n FROM users WHERE role='customer' AND active=1").get().n;
 const visitsToday=db.prepare("SELECT COUNT(*) n FROM visits WHERE date(created_at,'localtime')=date('now','localtime')").get().n;
 const visitsMonth=db.prepare("SELECT COUNT(*) n FROM visits WHERE strftime('%Y-%m',created_at)=strftime('%Y-%m','now','localtime')").get().n;
 const rewards=db.prepare(`SELECT COUNT(*) n FROM (SELECT customer_id,COUNT(*) c FROM visits GROUP BY customer_id HAVING c>=?)`).get(Number(setting("reward_visits"))||8).n;
 const inactive=db.prepare(`SELECT COUNT(*) n FROM users u WHERE role='customer' AND active=1 AND NOT EXISTS(SELECT 1 FROM visits v WHERE v.customer_id=u.id AND v.created_at>=datetime('now',?))`)
 .get("-"+(Number(setting("reminder_days"))||30)+" days").n;
 const latest=db.prepare(`SELECT v.id,v.created_at,v.source,u.name,u.phone FROM visits v JOIN users u ON u.id=v.customer_id ORDER BY v.id DESC LIMIT 8`).all();
 res.json({customers,visitsToday,visitsMonth,rewards,inactive,latest,settings:{shop_name:setting("shop_name"),reward_visits:setting("reward_visits"),reminder_days:setting("reminder_days")}});
});
app.get("/api/admin/customers",requireStaff,(req,res)=>{
 const q="%"+clean(req.query.q,80)+"%";
 const rows=db.prepare(`SELECT u.id,u.name,u.phone,u.email,u.marketing_opt_in,u.created_at,
 (SELECT COUNT(*) FROM visits v WHERE v.customer_id=u.id) visits,
 (SELECT MAX(created_at) FROM visits v WHERE v.customer_id=u.id) last_visit
 FROM users u WHERE u.role='customer' AND u.active=1 AND (u.name LIKE ? OR u.phone LIKE ? OR COALESCE(u.email,'') LIKE ?)
 ORDER BY u.id DESC LIMIT 250`).all(q,q,q);
 res.json({customers:rows});
});
app.get("/api/admin/customers/:id",requireStaff,(req,res)=>{
 const u=db.prepare("SELECT id,name,phone,email,marketing_opt_in,created_at FROM users WHERE id=? AND role='customer'").get(Number(req.params.id));
 if(!u)return res.status(404).json({error:"العميل غير موجود."});
 const visits=db.prepare("SELECT id,source,created_at,notes FROM visits WHERE customer_id=? ORDER BY id DESC LIMIT 100").all(u.id);
 res.json({customer:u,visits,total:visitsCount(u.id)});
});
function addVisit(customerId,staffId,source="qr",notes=""){
 const exists=db.prepare("SELECT id FROM users WHERE id=? AND role='customer' AND active=1").get(customerId);
 if(!exists) throw new Error("العميل غير موجود أو غير نشط.");
 const recent=db.prepare("SELECT id FROM visits WHERE customer_id=? AND created_at>=datetime('now','-3 hours')").get(customerId);
 if(recent) throw new Error("تم تسجيل زيارة لهذا العميل خلال آخر 3 ساعات.");
 const info=db.prepare("INSERT INTO visits(customer_id,staff_id,source,notes) VALUES(?,?,?,?)").run(customerId,staffId,source,clean(notes,250));
 return {visitId:info.lastInsertRowid,total:visitsCount(customerId),threshold:Number(setting("reward_visits"))||8};
}
app.post("/api/admin/visits/scan",requireStaff,(req,res)=>{
 try{
  const payload=typeof req.body.payload==="string"?JSON.parse(req.body.payload):req.body.payload;
  if(payload?.type!=="kassas-visit" || typeof payload.token!=="string") return res.status(400).json({error:"QR غير صالح."});
  const hash=crypto.createHash("sha256").update(payload.token).digest("hex");
  const row=db.prepare("SELECT * FROM qr_tokens WHERE token_hash=?").get(hash);
  if(!row || row.consumed_at || row.expires_at<Date.now()) return res.status(400).json({error:"انتهت صلاحية QR أو تم استخدامه بالفعل. اطلب من العميل إنشاء QR جديد."});
  const result=addVisit(row.customer_id,current(req).id,"qr","تسجيل من QR");
  db.prepare("UPDATE qr_tokens SET consumed_at=? WHERE id=?").run(Date.now(),row.id);
  const customer=db.prepare("SELECT name,phone FROM users WHERE id=?").get(row.customer_id);
  res.json({ok:true,customer,...result,rewardDue:result.total%result.threshold===0});
 }catch(e){res.status(400).json({error:e.message||"تعذر تسجيل الزيارة."});}
});
app.post("/api/admin/customers/:id/visits",requireStaff,(req,res)=>{
 try{const r=addVisit(Number(req.params.id),current(req).id,"manual",req.body.notes||"إضافة يدوية");res.json({ok:true,...r});}
 catch(e){res.status(400).json({error:e.message});}
});
app.post("/api/admin/customers/:id/toggle",requireAdmin,(req,res)=>{
 db.prepare("UPDATE users SET active=CASE active WHEN 1 THEN 0 ELSE 1 END WHERE id=? AND role='customer'").run(Number(req.params.id));
 res.json({ok:true});
});
app.get("/api/admin/messages",requireStaff,(req,res)=>{
 const rows=db.prepare(`SELECT m.*,u.name customer_name,u.phone FROM message_logs m LEFT JOIN users u ON u.id=m.customer_id ORDER BY m.id DESC LIMIT 100`).all();
 res.json({messages:rows});
});
async function sendSms(to,body){
 const sid=process.env.TWILIO_ACCOUNT_SID, token=process.env.TWILIO_AUTH_TOKEN, from=process.env.TWILIO_FROM;
 if(!sid||!token||!from) throw new Error("إعدادات مزود الرسائل غير مكتملة. أضف بيانات Twilio في .env.");
 const form=new URLSearchParams({To:to,From:from,Body:body});
 const auth=Buffer.from(`${sid}:${token}`).toString("base64");
 const r=await fetch(`https://api.twilio.com/2010-04-01/Accounts/${sid}/Messages.json`,{method:"POST",headers:{Authorization:`Basic ${auth}`,"Content-Type":"application/x-www-form-urlencoded"},body:form});
 const j=await r.json(); if(!r.ok) throw new Error(j.message||"فشل إرسال الرسالة."); return j.sid;
}
app.post("/api/admin/messages/send",requireStaff,async(req,res)=>{
 const id=Number(req.body.customer_id), body=clean(req.body.body,900);
 const u=db.prepare("SELECT * FROM users WHERE id=? AND role='customer' AND active=1").get(id);
 if(!u||!body) return res.status(400).json({error:"اختر عميلاً واكتب الرسالة."});
 if(!u.marketing_opt_in) return res.status(400).json({error:"العميل لم يوافق على استقبال الرسائل التسويقية."});
 try{
  const providerId=await sendSms(u.phone,body);
  db.prepare("INSERT INTO message_logs(customer_id,channel,body,status,provider_id) VALUES(?,?,?,?,?)").run(id,"SMS",""+body,"sent",providerId);
  res.json({ok:true,message:"تم إرسال الرسالة."});
 }catch(e){
  db.prepare("INSERT INTO message_logs(customer_id,channel,body,status) VALUES(?,?,?,?)").run(id,"SMS",body,"failed");
  res.status(400).json({error:e.message});
 }
});
app.get("/api/admin/settings",requireAdmin,(req,res)=>{
 res.json({settings:Object.fromEntries(Object.keys(defaults).map(k=>[k,setting(k)]))});
});
app.put("/api/admin/settings",requireAdmin,(req,res)=>{
 const allowed=["shop_name","reward_visits","reminder_days","reward_text","shop_phone","shop_address"];
 for(const k of allowed) if(req.body[k]!==undefined) setSetting.run(k,clean(req.body[k],250));
 res.json({ok:true});
});
app.post("/api/admin/staff",requireAdmin,(req,res)=>{
 const name=clean(req.body.name,80),phone=clean(req.body.phone,24),email=clean(req.body.email,120).toLowerCase(),password=String(req.body.password||"");
 if(name.length<2||!phoneValid(phone)||password.length<10)return res.status(400).json({error:"أدخل بيانات صحيحة وكلمة مرور 10 أحرف على الأقل."});
 try{db.prepare("INSERT INTO users(name,phone,email,password_hash,role) VALUES(?,?,?,?,?)").run(name,phone,email||null,bcrypt.hashSync(password,12),"staff");res.json({ok:true});}
 catch(e){res.status(409).json({error:"رقم الهاتف أو البريد مستخدم بالفعل."});}
});

// Reminder scheduler: runs hourly, only for customers who explicitly opted in.
// Set TWILIO_* variables to enable actual delivery.
async function reminderSweep(){
 const days=Number(setting("reminder_days"))||30;
 const due=db.prepare(`SELECT u.* FROM users u
 WHERE u.role='customer' AND u.active=1 AND u.marketing_opt_in=1
 AND EXISTS(SELECT 1 FROM visits v WHERE v.customer_id=u.id)
 AND (SELECT MAX(created_at) FROM visits v WHERE v.customer_id=u.id)<=datetime('now',?)
 AND NOT EXISTS(SELECT 1 FROM message_logs m WHERE m.customer_id=u.id AND m.status='sent' AND m.created_at>=datetime('now',?))`)
 .all("-"+days+" days","-"+days+" days");
 for(const u of due){
  const body=`أهلاً ${u.name}، بقالنا فترة مشوفناكش في ${setting("shop_name")}. يسعدنا نشوفك قريباً. لإيقاف الرسائل، تواصل مع المحل.`;
  try{
   const sid=await sendSms(u.phone,body);
   db.prepare("INSERT INTO message_logs(customer_id,channel,body,status,provider_id) VALUES(?,?,?,?,?)").run(u.id,"SMS",body,"sent",sid);
  }catch(e){
   db.prepare("INSERT INTO message_logs(customer_id,channel,body,status) VALUES(?,?,?,?)").run(u.id,"SMS",body,"failed");
   console.error("Reminder send failed:",e.message);
  }
 }
}
setInterval(()=>{reminderSweep().catch(console.error)},60*60*1000);

app.use(express.static(path.join(__dirname,"public")));
app.get("*",(req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));
app.listen(PORT,()=>console.log(`Kassas CRM running on http://localhost:${PORT}`));
