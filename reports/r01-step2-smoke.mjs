import { spawn } from 'node:child_process';
import { cp } from 'node:fs/promises';
await cp('dashboard/.next/static','dashboard/.next/standalone/.next/static',{recursive:true});
const child=spawn(process.execPath,['dashboard/.next/standalone/server.js'],{env:{...process.env,PORT:'3187',HOSTNAME:'127.0.0.1'},stdio:'ignore'});
try {
 let ready=false;
 for(let i=0;i<60;i++){try { if((await fetch('http://127.0.0.1:3187')).status===200){ready=true;break;} }catch{} await new Promise(r=>setTimeout(r,500));}
 if(!ready) throw Error('HTTP startup failed');
 console.log('PASS root HTTP 200');
 for(const path of ['/.next/prerender-manifest.json','/.next/server/server-reference-manifest.json','/.env','/cache/.previewinfo']){const r=await fetch('http://127.0.0.1:3187'+path);if(r.status!==404)throw Error('Private path exposed');console.log('PASS private denial '+path+' 404');}
}finally{child.kill();}
