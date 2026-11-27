require("dotenv").config();
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const path = require("path");
const crypto = require("crypto");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const BASE_URL = process.env.BASE_URL || `http://localhost:${PORT}`;
const OWNER_ID = process.env.DISCORD_OWNER_ID || "";
const db = new Database(path.join(__dirname, "lime-rp.sqlite"));
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
  discord_id TEXT PRIMARY KEY, username TEXT NOT NULL, global_name TEXT,
  avatar TEXT, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS permissions (
  discord_id TEXT NOT NULL, category TEXT NOT NULL,
  granted_by TEXT NOT NULL, created_at TEXT NOT NULL,
  PRIMARY KEY(discord_id, category)
);
CREATE TABLE IF NOT EXISTS tickets (
  id INTEGER PRIMARY KEY AUTOINCREMENT, discord_id TEXT NOT NULL,
  username TEXT NOT NULL, type TEXT NOT NULL, subject TEXT NOT NULL,
  body TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'На рассмотрении',
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT, actor_id TEXT NOT NULL,
  action TEXT NOT NULL, target_id TEXT, details TEXT, created_at TEXT NOT NULL
);
`);
app.set("trust proxy", 1);
app.use(express.json({limit:"40kb"}));
app.use(session({
  store: new SQLiteStore({db:"sessions.sqlite",dir:__dirname}),
  secret: process.env.SESSION_SECRET || "development-only-change-me",
  resave:false, saveUninitialized:false,
  cookie:{httpOnly:true,sameSite:"lax",secure:process.env.NODE_ENV==="production",maxAge:7*24*60*60*1000}
}));
app.use(express.static(path.join(__dirname,"public")));

const CATEGORIES = {
  faction_mvd:"Управление фракцией МВД",
  faction_fsin:"Управление фракцией ФСИН",
  faction_fsb:"Управление фракцией ФСБ",
  faction_rosgvard:"Управление фракцией Росгвардия",
  faction_mchs:"Управление фракцией МЧС",
  faction_gov:"Управление фракцией Правительство",
  faction_prosecutor:"Управление фракцией Прокуратура",
  faction_opg:"Управление фракцией ОПГ",
  faction_army:"Управление фракцией Армия",
  faction_ambulance:"Управление фракцией Скорой помощи",
  appeals:"Рассмотрение апелляций",
  complaints:"Рассмотрение жалоб",
  applications:"Рассмотрение заявок",
  ideas:"Рассмотрение идей",
  news:"Публикация новостей"
};
const now = () => new Date().toISOString();
const isOwner = req => !!OWNER_ID && req.session.user?.id === OWNER_ID;
function requireLogin(req,res,next){ if(!req.session.user) return res.status(401).json({error:"Сначала войдите через Discord"}); next(); }
function requireOwner(req,res,next){ if(!isOwner(req)) return res.status(403).json({error:"Доступ только владельцу проекта"}); next(); }
function hasPermission(discordId,category){
  if(discordId===OWNER_ID && OWNER_ID) return true;
  return !!db.prepare("SELECT 1 FROM permissions WHERE discord_id=? AND category=?").get(discordId,category);
}
function requireCategory(category){
  return (req,res,next)=>{ if(!hasPermission(req.session.user.id,category)) return res.status(403).json({error:"У вас нет доступа к этому разделу"}); next(); };
}
function audit(actor,action,target,details){
  db.prepare("INSERT INTO audit(actor_id,action,target_id,details,created_at) VALUES(?,?,?,?,?)")
    .run(actor,action,target||null,details||null,now());
}
app.get("/auth/discord",(req,res)=>{
  const required=["DISCORD_CLIENT_ID","DISCORD_CLIENT_SECRET","DISCORD_REDIRECT_URI","SESSION_SECRET","DISCORD_OWNER_ID"];
  if(required.some(k=>!process.env[k] || process.env[k].startsWith("YOUR_") || process.env[k].startsWith("CHANGE_")))
    return res.status(503).send("Владелец сайта ещё не настроил Discord OAuth в файле .env.");
  const state=crypto.randomBytes(24).toString("hex"); req.session.oauthState=state;
  const params=new URLSearchParams({client_id:process.env.DISCORD_CLIENT_ID,redirect_uri:process.env.DISCORD_REDIRECT_URI,
    response_type:"code",scope:"identify",state});
  res.redirect("https://discord.com/oauth2/authorize?"+params.toString());
});
app.get("/auth/discord/callback",async(req,res)=>{
  try{
    if(!req.query.code || !req.query.state || req.query.state!==req.session.oauthState) return res.status(400).send("Ошибка проверки авторизации. Вернитесь на сайт и попробуйте снова.");
    delete req.session.oauthState;
    const tokenRes=await fetch("https://discord.com/api/oauth2/token",{method:"POST",
      headers:{"Content-Type":"application/x-www-form-urlencoded"},
      body:new URLSearchParams({client_id:process.env.DISCORD_CLIENT_ID,client_secret:process.env.DISCORD_CLIENT_SECRET,
        grant_type:"authorization_code",code:req.query.code,redirect_uri:process.env.DISCORD_REDIRECT_URI})});
    const token=await tokenRes.json();
    if(!tokenRes.ok) throw new Error("Discord не подтвердил авторизацию");
    const userRes=await fetch("https://discord.com/api/users/@me",{headers:{Authorization:`Bearer ${token.access_token}`}});
    const u=await userRes.json(); if(!userRes.ok || !u.id) throw new Error("Не удалось получить профиль Discord");
    const user={id:u.id,username:u.username,global_name:u.global_name||u.username,avatar:u.avatar};
    db.prepare(`INSERT INTO users(discord_id,username,global_name,avatar,created_at) VALUES(?,?,?,?,?)
      ON CONFLICT(discord_id) DO UPDATE SET username=excluded.username,global_name=excluded.global_name,avatar=excluded.avatar`)
      .run(user.id,user.username,user.global_name,user.avatar,now());
    req.session.user=user; audit(user.id,"Вход через Discord",null,user.username);
    res.redirect("/");
  }catch(e){console.error(e);res.status(500).send("Не удалось войти через Discord. Попробуйте ещё раз.");}
});
app.post("/auth/logout",requireLogin,(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get("/api/me",requireLogin,(req,res)=>{
  const u=req.session.user;
  const permissions=db.prepare("SELECT category FROM permissions WHERE discord_id=?").all(u.id).map(x=>x.category);
  res.json({user:u,isOwner:isOwner(req),permissions,categories:CATEGORIES});
});
app.get("/api/owner/users",requireLogin,requireOwner,(req,res)=>{
  const users=db.prepare(`SELECT u.discord_id,u.username,u.global_name,u.avatar,u.created_at,
    GROUP_CONCAT(p.category) AS permissions FROM users u LEFT JOIN permissions p ON p.discord_id=u.discord_id
    GROUP BY u.discord_id ORDER BY u.created_at DESC`).all();
  res.json({users,categories:CATEGORIES});
});
app.post("/api/owner/permissions",requireLogin,requireOwner,(req,res)=>{
  const {discordId,category,enabled}=req.body||{};
  if(typeof discordId!=="string" || !/^\d{15,22}$/.test(discordId) || !CATEGORIES[category] || typeof enabled!=="boolean")
    return res.status(400).json({error:"Проверьте Discord ID, категорию и действие"});
  if(discordId===OWNER_ID) return res.status(400).json({error:"Права владельца нельзя изменять"});
  if(enabled){
    db.prepare("INSERT OR IGNORE INTO permissions(discord_id,category,granted_by,created_at) VALUES(?,?,?,?)")
      .run(discordId,category,req.session.user.id,now());
  }else db.prepare("DELETE FROM permissions WHERE discord_id=? AND category=?").run(discordId,category);
  audit(req.session.user.id,enabled?"Выдан доступ":"Отозван доступ",discordId,CATEGORIES[category]);
  res.json({ok:true});
});
app.get("/api/owner/audit",requireLogin,requireOwner,(req,res)=>{
  res.json(db.prepare("SELECT * FROM audit ORDER BY id DESC LIMIT 100").all());
});
app.post("/api/tickets",requireLogin,(req,res)=>{
  const {type,subject,body}=req.body||{};
  const allowed=["Апелляция","Жалоба на администратора","Жалоба на игрока","Идея","Заявка во фракцию"];
  if(!allowed.includes(type)||typeof subject!=="string"||subject.trim().length<3||subject.length>120||typeof body!=="string"||body.trim().length<10||body.length>4000)
    return res.status(400).json({error:"Заполните тему и подробное описание (от 10 символов)"});
  const result=db.prepare("INSERT INTO tickets(discord_id,username,type,subject,body,created_at) VALUES(?,?,?,?,?,?)")
    .run(req.session.user.id,req.session.user.global_name,type,subject.trim(),body.trim(),now());
  audit(req.session.user.id,"Создано обращение",null,`${type}: ${subject.trim()}`);
  res.json({ok:true,id:result.lastInsertRowid});
});
app.get("/api/owner/tickets",requireLogin,requireOwner,(req,res)=>{
  res.json(db.prepare("SELECT * FROM tickets ORDER BY id DESC LIMIT 300").all());
});
app.get("/api/my/tickets",requireLogin,(req,res)=>{
  res.json(db.prepare("SELECT id,type,subject,body,status,created_at FROM tickets WHERE discord_id=? ORDER BY id DESC").all(req.session.user.id));
});
app.patch("/api/owner/tickets/:id",requireLogin,requireOwner,(req,res)=>{
  const statuses=["На рассмотрении","В работе","Одобрено","Отклонено","Решено"];
  const {status}=req.body||{};if(!statuses.includes(status))return res.status(400).json({error:"Недопустимый статус"});
  const result=db.prepare("UPDATE tickets SET status=? WHERE id=?").run(status,Number(req.params.id));
  if(!result.changes)return res.status(404).json({error:"Обращение не найдено"});
  audit(req.session.user.id,"Изменён статус обращения",null,`#${req.params.id}: ${status}`);
  res.json({ok:true});
});
app.get("/api/category/:category",requireLogin,(req,res)=>{
  if(!CATEGORIES[req.params.category])return res.status(404).json({error:"Раздел не найден"});
  if(!hasPermission(req.session.user.id,req.params.category))return res.status(403).json({error:"Нет доступа"});
  res.json({ok:true,category:req.params.category,title:CATEGORIES[req.params.category],message:"Доступ подтверждён сервером. Здесь можно подключить инструменты управления этой фракцией."});
});
app.get("*",(req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));
app.listen(PORT,()=>console.log(`Lime RP portal: ${BASE_URL}`));
