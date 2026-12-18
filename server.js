const express=require('express'),multer=require('multer'),crypto=require('crypto'),fs=require('fs'),path=require('path');
try{for(const l of fs.readFileSync(path.join(__dirname,'.env'),'utf8').split(/\r?\n/)){const m=l.match(/^(\w+)=(.*)$/);if(m&&!(m[1] in process.env))process.env[m[1]]=m[2]}}catch{}
const PH=process.env.ADMIN_PASSWORD_HASH,SS=process.env.SESSION_SECRET;
if(!PH||!SS){console.error('Missing ADMIN_PASSWORD_HASH or SESSION_SECRET (see .env.example)');process.exit(1)}
const DATA=process.env.DATA_DIR||path.join(__dirname,'data'),UP=path.join(DATA,'uploads'),DB=path.join(DATA,'db.json');
fs.mkdirSync(UP,{recursive:true});
const load=()=>{try{return JSON.parse(fs.readFileSync(DB,'utf8'))}catch{return[]}};
const save=d=>{fs.writeFileSync(DB+'.tmp',JSON.stringify(d,null,1));fs.renameSync(DB+'.tmp',DB)};
const sign=s=>crypto.createHmac('sha256',SS).update(s).digest('hex');
const cookies=q=>Object.fromEntries((q.headers.cookie||'').split(';').map(c=>c.trim().split('=')).filter(a=>a[0]));
const authed=q=>{const[e,s]=(cookies(q).ge_admin||'').split('.');return !!(e&&s&&s.length===64&&+e>Date.now()&&crypto.timingSafeEqual(Buffer.from(s),Buffer.from(sign(e))))};
const okPw=p=>{const[s,h]=PH.split(':'),x=crypto.scryptSync(String(p),s,64),y=Buffer.from(h,'hex');return x.length===y.length&&crypto.timingSafeEqual(x,y)};
const guard=(q,s,n)=>authed(q)&&q.get('x-requested-with')==='fetch'?n():s.status(401).json({error:'Unauthorized'});
const OK={'.jpg':'image','.jpeg':'image','.png':'image','.webp':'image','.gif':'image','.mp4':'video','.webm':'video','.mov':'video'};
const ext=n=>path.extname(n).toLowerCase(),MB=1048576;
const up=multer({storage:multer.diskStorage({destination:UP,filename:(q,f,cb)=>cb(null,crypto.randomUUID()+ext(f.originalname))}),limits:{fileSize:300*MB,files:20},
 fileFilter:(q,f,cb)=>{const t=OK[ext(f.originalname)];cb(null,!!t&&f.mimetype.startsWith(t+'/'))}});
const rm=f=>{if(f)try{fs.unlinkSync(path.join(UP,path.basename(f)))}catch{}};
const pub=m=>({id:m.id,type:m.type,title:m.title,description:m.description,category:m.category,url:'/uploads/'+m.file,thumb:m.thumb?'/uploads/'+m.thumb:null});
const app=express();app.disable('x-powered-by');app.set('trust proxy',1);app.use(express.json({limit:'100kb'}));
app.use((q,s,n)=>{s.set({'X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'same-origin'});n()});
const fails=new Map();
app.post('/api/admin/login',(q,s)=>{const f=fails.get(q.ip)||{n:0,t:0};if(Date.now()-f.t>9e5)f.n=0;
 if(f.n>=5)return s.status(429).json({error:'Too many attempts. Try again in 15 minutes.'});
 if(q.get('x-requested-with')==='fetch'&&okPw((q.body||{}).password||'')){fails.delete(q.ip);const e=Date.now()+12*36e5;
  s.set('Set-Cookie',`ge_admin=${e}.${sign(''+e)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200${process.env.NODE_ENV==='production'?'; Secure':''}`);return s.json({ok:true})}
 fails.set(q.ip,{n:f.n+1,t:Date.now()});s.status(401).json({error:'Wrong password'})});
app.post('/api/admin/logout',(q,s)=>{s.set('Set-Cookie','ge_admin=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');s.json({ok:true})});
app.get('/api/admin/media',guard,(q,s)=>{const items=load().sort((a,b)=>b.created-a.created);
 s.json({items,usage:{files:items.length,bytes:items.reduce((a,m)=>a+m.size,0)},categories:[...new Set(items.map(m=>m.category))]})});
app.post('/api/admin/media',guard,up.array('files',20),(q,s)=>{const d=load(),out=[];
 for(const f of q.files||[]){const type=OK[ext(f.filename)];if(type==='image'&&f.size>15*MB){rm(f.filename);continue}
  const m={id:crypto.randomUUID(),type,file:f.filename,thumb:null,title:path.basename(f.originalname,ext(f.originalname)).slice(0,80),description:'',category:String(q.body.category||'Uncategorised').trim().slice(0,40)||'Uncategorised',published:false,size:f.size,created:Date.now()};d.push(m);out.push(m)}
 save(d);s.json({added:out.length,skipped:(q.files||[]).length-out.length})});
app.patch('/api/admin/media/:id',guard,(q,s)=>{const d=load(),m=d.find(x=>x.id===q.params.id);if(!m)return s.sendStatus(404);const b=q.body||{};
 if(typeof b.title==='string')m.title=b.title.trim().slice(0,80)||m.title;if(typeof b.description==='string')m.description=b.description.slice(0,500);
 if(typeof b.category==='string')m.category=b.category.trim().slice(0,40)||'Uncategorised';if(typeof b.published==='boolean')m.published=b.published;save(d);s.json(m)});
app.post('/api/admin/media/:id/thumb',guard,up.single('thumb'),(q,s)=>{const d=load(),m=d.find(x=>x.id===q.params.id);
 if(!q.file)return s.status(400).json({error:'Invalid file'});if(!m||m.type!=='video'||OK[ext(q.file.filename)]!=='image'||q.file.size>15*MB){rm(q.file.filename);return s.status(400).json({error:'Thumbnail must be an image under 15 MB, on a video'})}
 rm(m.thumb);m.thumb=q.file.filename;save(d);s.json(m)});
app.delete('/api/admin/media/:id',guard,(q,s)=>{const d=load(),i=d.findIndex(x=>x.id===q.params.id);if(i<0)return s.sendStatus(404);const[m]=d.splice(i,1);rm(m.file);rm(m.thumb);save(d);s.json({ok:true})});
app.get('/api/media',(q,s)=>s.json(load().filter(m=>m.published).sort((a,b)=>b.created-a.created).map(pub)));
app.get('/uploads/:f',(q,s)=>{const f=path.basename(q.params.f),m=load().find(x=>x.file===f||x.thumb===f);if(!m||(!m.published&&!authed(q)))return s.sendStatus(404);s.sendFile(path.join(UP,f))});
app.get('/admin',(q,s)=>s.set('Cache-Control','no-store').sendFile(path.join(__dirname,'views','admin.html')));
app.use(express.static(path.join(__dirname,'public')));
app.use((e,q,s,n)=>s.status(400).json({error:e.code==='LIMIT_FILE_SIZE'?'File too large (max 300 MB)':e.message||'Bad request'}));
app.listen(process.env.PORT||3000,()=>console.log('GOLDEN ERA running on http://localhost:'+(process.env.PORT||3000)));
