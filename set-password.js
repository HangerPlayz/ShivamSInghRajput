const c=require('crypto'),fs=require('fs'),p=process.argv[2];
if(!p||p.length<10){console.error('Usage: npm run set-password -- "new password (10+ chars)"');process.exit(1)}
const s=c.randomBytes(16).toString('hex'),h=s+':'+c.scryptSync(p,s,64).toString('hex');
let e='';try{e=fs.readFileSync('.env','utf8')}catch{}
e=e.split('\n').filter(l=>l&&!l.startsWith('ADMIN_PASSWORD_HASH=')).join('\n');
if(!/SESSION_SECRET=/.test(e))e+='\nSESSION_SECRET='+c.randomBytes(32).toString('hex');
fs.writeFileSync('.env',e.trim()+'\nADMIN_PASSWORD_HASH='+h+'\n');console.log('Password updated. Restart the server.');
