const express = require("express");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const multer = require("multer");
const AdmZip = require("adm-zip");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const ROOT = __dirname;
const DATA_DIR = path.join(ROOT, "data");
const SITES_DIR = path.join(ROOT, "sites");
const DB_FILE = path.join(DATA_DIR, "db.json");
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.error("Set JWT_SECRET to a random secret of at least 32 characters.");
  process.exit(1);
}
fs.mkdirSync(DATA_DIR, {recursive:true});
fs.mkdirSync(SITES_DIR, {recursive:true});
if (!fs.existsSync(DB_FILE)) fs.writeFileSync(DB_FILE, JSON.stringify({users:[],projects:[]}, null, 2));

const readDB = () => JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
const writeDB = db => fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));
const cleanSlug = value => String(value || "").toLowerCase().trim().replace(/[^a-z0-9-]/g,"").replace(/^-+|-+$/g,"").slice(0,40);
const safeUser = u => ({id:u.id,name:u.name,email:u.email,createdAt:u.createdAt});
const sign = u => jwt.sign({sub:u.id}, JWT_SECRET, {expiresIn:"7d"});

app.use(helmet({contentSecurityPolicy:false}));
app.use(express.json({limit:"1mb"}));
app.use(express.static(path.join(ROOT,"public")));
app.use("/api", rateLimit({windowMs:15*60*1000,limit:180,standardHeaders:true,legacyHeaders:false}));

function auth(req,res,next){
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    const db = readDB();
    const user = db.users.find(x=>x.id===payload.sub);
    if (!user) return res.status(401).json({error:"Account not found. Please sign in again."});
    req.user=user; next();
  } catch { return res.status(401).json({error:"Please sign in to continue."}); }
}

app.post("/api/auth/register", rateLimit({windowMs:60*60*1000,limit:12}), async (req,res)=>{
  const name=String(req.body.name||"").trim().slice(0,60);
  const email=String(req.body.email||"").trim().toLowerCase();
  const password=String(req.body.password||"");
  if(name.length<2) return res.status(400).json({error:"Name must be at least 2 characters."});
  if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({error:"Enter a valid email address."});
  if(password.length<8) return res.status(400).json({error:"Password must be at least 8 characters."});
  const db=readDB();
  if(db.users.some(u=>u.email===email)) return res.status(409).json({error:"An account with this email already exists."});
  const user={id:crypto.randomUUID(),name,email,passwordHash:await bcrypt.hash(password,12),createdAt:new Date().toISOString()};
  db.users.push(user); writeDB(db);
  res.status(201).json({token:sign(user),user:safeUser(user)});
});
app.post("/api/auth/login", rateLimit({windowMs:15*60*1000,limit:15}), async (req,res)=>{
  const email=String(req.body.email||"").trim().toLowerCase(), password=String(req.body.password||"");
  const user=readDB().users.find(u=>u.email===email);
  if(!user || !await bcrypt.compare(password,user.passwordHash)) return res.status(401).json({error:"Incorrect email or password."});
  res.json({token:sign(user),user:safeUser(user)});
});
app.get("/api/me",auth,(req,res)=>res.json({user:safeUser(req.user)}));
app.get("/api/projects",auth,(req,res)=>{
  const db=readDB(); res.json({projects:db.projects.filter(p=>p.userId===req.user.id).sort((a,b)=>b.createdAt.localeCompare(a.createdAt))});
});

const upload=multer({storage:multer.memoryStorage(),limits:{fileSize:30*1024*1024,files:1}});
function safeExtract(zip,target){
  const entries=zip.getEntries();
  if(entries.length>1500) throw new Error("ZIP contains too many files (maximum 1500).");
  for(const entry of entries){
    const name=entry.entryName.replace(/\\/g,"/");
    if(name.startsWith("/") || name.split("/").some(part=>part===".." || part===".")) throw new Error("ZIP contains an unsafe file path.");
    if(entry.isDirectory) continue;
    const dest=path.resolve(target,name);
    if(!dest.startsWith(path.resolve(target)+path.sep)) throw new Error("ZIP contains an unsafe file path.");
    if(entry.header.size>30*1024*1024) throw new Error("A file inside the ZIP is too large.");
  }
  zip.extractAllTo(target,true);
}
app.post("/api/projects",auth,upload.single("website"),(req,res)=>{
  try{
    const name=String(req.body.name||"").trim().slice(0,70);
    const slug=cleanSlug(req.body.slug);
    if(name.length<2) return res.status(400).json({error:"Project name must be at least 2 characters."});
    if(slug.length<3) return res.status(400).json({error:"Subdomain slug must be at least 3 letters or numbers."});
    if(!req.file) return res.status(400).json({error:"Choose an HTML file or ZIP website bundle."});
    const db=readDB();
    if(db.projects.some(p=>p.slug===slug)) return res.status(409).json({error:"That project URL is already taken. Choose another slug."});
    const ext=path.extname(req.file.originalname).toLowerCase();
    if(![".html",".htm",".zip"].includes(ext)) return res.status(400).json({error:"Only .html, .htm or .zip files are accepted."});
    const id=crypto.randomUUID(), dest=path.join(SITES_DIR,slug);
    fs.mkdirSync(dest,{recursive:true});
    if(ext===".zip"){
      const zip=new AdmZip(req.file.buffer);
      safeExtract(zip,dest);
    }else{
      fs.writeFileSync(path.join(dest,"index.html"),req.file.buffer);
    }
    const indexPath=path.join(dest,"index.html");
    if(!fs.existsSync(indexPath)){
      fs.rmSync(dest,{recursive:true,force:true});
      return res.status(400).json({error:"Your ZIP must contain index.html at its root folder."});
    }
    const project={id,userId:req.user.id,name,slug,createdAt:new Date().toISOString(),url:`/sites/${slug}/`};
    db.projects.push(project); writeDB(db);
    res.status(201).json({project:{...project,url:`${req.protocol}://${req.get("host")}/sites/${slug}/`}});
  }catch(e){res.status(400).json({error:e.message||"Upload failed."});}
});
app.delete("/api/projects/:id",auth,(req,res)=>{
  const db=readDB(), project=db.projects.find(p=>p.id===req.params.id && p.userId===req.user.id);
  if(!project) return res.status(404).json({error:"Project not found."});
  db.projects=db.projects.filter(p=>p.id!==project.id); writeDB(db);
  fs.rmSync(path.join(SITES_DIR,project.slug),{recursive:true,force:true});
  res.json({ok:true});
});
app.use("/sites/:slug", (req,res,next)=>{
  const slug=cleanSlug(req.params.slug);
  const p=readDB().projects.find(x=>x.slug===slug);
  if(!p) return res.status(404).send("Website not found.");
  express.static(path.join(SITES_DIR,slug),{index:"index.html",dotfiles:"deny"})(req,res,next);
});
app.get("/api/health",(req,res)=>res.json({ok:true,service:"MANI HOSTING",time:new Date().toISOString()}));
app.listen(PORT,()=>console.log(`MANI HOSTING running on port ${PORT}`));
