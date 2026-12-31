import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { once } from 'node:events';
import { createHash } from 'node:crypto';
import { spawnSync, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { validateHostOperator, openInstanceLock, launchHostOperator } from './host-operator-entrypoint.mjs';
import { render } from './git-identity.mjs';
const identity={uid:process.getuid(),gid:process.getgid()};
function fixture(t){
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'host-guard-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 const paths=Object.fromEntries(['home','credentials','prompts','workspace'].map(n=>[n,path.join(root,n)]));for(const d of Object.values(paths))fs.mkdirSync(d,{mode:0o700});
 for(const n of ['COMMON.md','HOST_OPERATOR.md'])fs.writeFileSync(paths.prompts+'/'+n,'fixture prompt',{mode:0o644});
 const record={agentId:'host-operator',name:'Fixture Host Operator',email:'host@example.test'};
 for(const n of ['buzz-private-key','buzz-auth-tag','kaneo-credentials.json','codex-auth.json'])fs.writeFileSync(paths.credentials+'/'+n,'dummy-private-sentinel',{mode:0o600});
 fs.writeFileSync(paths.credentials+'/gitconfig',render(record),{mode:0o600});
 const env={PATH:process.env.PATH,HOME:paths.home,CODEX_HOME:paths.home+'/.codex',XDG_CONFIG_HOME:paths.home+'/.config',XDG_CACHE_HOME:paths.home+'/.cache',AGENT_ROLE:'host-operator',AGENT_PROVIDER:'codex',AGENT_ROLE_PROMPT:paths.prompts+'/HOST_OPERATOR.md',ENABLE_NATIVE_MCP:'true',ENABLE_KANEO_MCP:'false',ENABLE_GITHUB_GATEWAY_MCP:'false',BUZZ_ACP_AGENTS:'1',BUZZ_ACP_RESPOND_TO:'owner-only',BUZZ_ACP_SYSTEM_PROMPT_FILE:paths.home+'/.agent/system-prompt.md',BUZZ_ACP_AGENT_OWNER:'a'.repeat(64),BUZZ_RELAY_URL:'wss://buzz.example.test',KANEO_API_URL:'https://kaneo.example.test',AGENT_STATE_CAPACITY_BYTES:'536870912'};
 return {root,paths,identity,uid:identity.uid,gid:identity.gid,env,statfs:()=>({type:0xef53n,bsize:4096n,blocks:131072n}),checkMounts:()=>{}};
}
test('disconnected guard accepts dedicated empty HOME; bounded storage is mandatory',t=>{const f=fixture(t);assert.equal(validateHostOperator(f),true);assert.throws(()=>validateHostOperator({...f,statfs:()=>({type:0x794c7630n,bsize:4096n,blocks:131072n})}));delete f.env.AGENT_STATE_CAPACITY_BYTES;assert.throws(()=>validateHostOperator(f));});
for(const key of ['AGENT_ROLE','AGENT_PROVIDER','HOME','CODEX_HOME','XDG_CONFIG_HOME','XDG_CACHE_HOME','AGENT_ROLE_PROMPT','ENABLE_NATIVE_MCP','ENABLE_KANEO_MCP','ENABLE_GITHUB_GATEWAY_MCP','BUZZ_ACP_AGENTS','BUZZ_ACP_RESPOND_TO'])test('wrong runtime contract '+key,t=>{const f=fixture(t);f.env[key]='foreign';assert.throws(()=>validateHostOperator(f));});
for(const key of ['CODEX_PATH','GH_TOKEN','GITHUB_GATEWAY_AGENT_TOKEN','SSH_AUTH_SOCK','DOCKER_HOST','HOST_EXECUTOR_SOCKET','AGENT_MCP_DEFINITION','BUZZ_ACP_MCP_COMMAND','NODE_OPTIONS','BASH_ENV','BUZZ_PRIVATE_KEY','OPENAI_API_KEY'])test('inherited authority/config denied '+key,t=>{const f=fixture(t);f.env[key]='dummy-private-sentinel';assert.throws(()=>validateHostOperator(f));});
for(const name of ['buzz-auth-tag','codex-auth.json','kaneo-credentials.json','gitconfig'])test('missing required credential '+name,t=>{const f=fixture(t);fs.unlinkSync(f.paths.credentials+'/'+name);assert.throws(()=>validateHostOperator(f));});
test('credential allowlist, permissions, hardlinks, symlinks and wrong persona fail closed',t=>{const f=fixture(t),p=f.paths.credentials+'/gitconfig',bytes=fs.readFileSync(p);for(const name of ['gh-token','git-ssh-key','github-gateway-agent-token','git-credentials','unknown']){const file=f.paths.credentials+'/'+name;fs.writeFileSync(file,'sentinel',{mode:0o600});assert.throws(()=>validateHostOperator(f));fs.unlinkSync(file);}fs.chmodSync(p,0o644);assert.throws(()=>validateHostOperator(f));fs.chmodSync(p,0o600);fs.linkSync(p,f.root+'/link');assert.throws(()=>validateHostOperator(f));fs.unlinkSync(f.root+'/link');fs.unlinkSync(p);fs.symlinkSync(f.root+'/missing',p);assert.throws(()=>validateHostOperator(f));fs.unlinkSync(p);fs.writeFileSync(p,bytes,{mode:0o600});fs.writeFileSync(p,bytes.toString().replace('host-operator','developer-a'));assert.throws(()=>validateHostOperator(f));});
test('wrong UID/GID and prompt/RO mount checks fail before generic loader',t=>{const f=fixture(t);assert.throws(()=>validateHostOperator({...f,uid:identity.uid+1}));assert.throws(()=>validateHostOperator({...f,gid:identity.gid+1}));assert.throws(()=>validateHostOperator({...f,checkMounts:()=>{throw Error('not RO');}}));fs.unlinkSync(f.paths.prompts+'/HOST_OPERATOR.md');assert.throws(()=>validateHostOperator(f));});
test('restart accepts only exact managed Kaneo config and matching persisted identity; session cache preserved',t=>{const f=fixture(t);for(const d of ['.codex','.cache'])fs.mkdirSync(f.paths.home+'/'+d,{mode:0o700});fs.mkdirSync(f.paths.home+'/.codex/sessions',{mode:0o700});fs.writeFileSync(f.paths.home+'/.codex/sessions/session.json','session');const p=f.paths.home+'/.codex/config.toml';const managed='# BEGIN buzz-agent managed MCP servers\n[mcp_servers.kaneo]\ncommand = "kaneo-mcp-safe-proxy"\nargs = []\nrequired = true\n\n[mcp_servers.kaneo.env]\nKANEO_API_URL = "https://kaneo.example.test"\n# END buzz-agent managed MCP servers\n';fs.writeFileSync(p,managed,{mode:0o600});assert(validateHostOperator(f));for(const extra of ['\n[mcp_servers.evil]\ncommand="sh"\n','\n[profiles.evil]\n','\n[hooks]\n']){fs.writeFileSync(p,managed+extra);assert.throws(()=>validateHostOperator(f));}fs.writeFileSync(p,managed);fs.writeFileSync(f.paths.home+'/.gitconfig',render({agentId:'developer-a',name:'Other',email:'other@example.test'}),{mode:0o600});assert.throws(()=>validateHostOperator(f));assert.equal(fs.readFileSync(f.paths.home+'/.codex/sessions/session.json','utf8'),'session');});
for(const entry of ['.ssh','.git-credentials','.claude.json','AGENTS.md'])test('contaminated HOME refuses '+entry,t=>{const f=fixture(t);fs.writeFileSync(f.paths.home+'/'+entry,'sentinel',{mode:0o600});assert.throws(()=>validateHostOperator(f));assert(fs.existsSync(f.paths.home+'/'+entry));});
test('lock inode persists across restart; link/mode/path substitution refused',t=>{const f=fixture(t);let fd=openInstanceLock(f.paths.home,identity);const ino=fs.fstatSync(fd).ino;fs.closeSync(fd);fd=openInstanceLock(f.paths.home,identity);assert.equal(fs.fstatSync(fd).ino,ino);fs.closeSync(fd);const lock=f.paths.home+'/.local/state/host-operator/instance.lock';fs.chmodSync(lock,0o644);assert.throws(()=>openInstanceLock(f.paths.home,identity));fs.chmodSync(lock,0o600);fs.linkSync(lock,f.root+'/hard');assert.throws(()=>openInstanceLock(f.paths.home,identity));fs.unlinkSync(f.root+'/hard');fs.unlinkSync(lock);fs.symlinkSync(f.root+'/missing',lock);assert.throws(()=>openInstanceLock(f.paths.home,identity));});
test('actual flock excludes second loader, retains child-held descriptor after launcher death and permits restart',async t=>{const f=fixture(t),marker=f.root+'/marker';const first=launchHostOperator(['-e',`require('fs').writeFileSync(${JSON.stringify(marker)},'started');setInterval(()=>{},1000)`],{...f,entrypoint:process.execPath});t.after(()=>first.kill('SIGKILL'));for(let i=0;i<100&&!fs.existsSync(marker);i++)await new Promise(r=>setTimeout(r,10));assert(fs.existsSync(marker));const second=launchHostOperator(['-e',`require('fs').writeFileSync(${JSON.stringify(f.root+'/second')},'bad')`],{...f,entrypoint:process.execPath});const[code]=await once(second,'exit');assert.equal(code,75);assert(!fs.existsSync(f.root+'/second'));first.kill('SIGTERM');await once(first,'exit');const third=launchHostOperator(['-e','process.exit(0)'],{...f,entrypoint:process.execPath});assert.equal((await once(third,'exit'))[0],0);});
test('guard CLI offers no fixture overrides and prints no credential values',()=>{const cli=fileURLToPath(new URL('./host-operator-entrypoint.mjs',import.meta.url));const r=spawnSync(process.execPath,[cli,'--fixture','dummy-private-sentinel'],{env:{PATH:process.env.PATH,HOME:'/tmp'},encoding:'utf8'});assert.equal(r.status,1);assert.equal(r.stdout,'');assert.equal(r.stderr,'host-operator: startup denied\n');});

test('sandbox guard + actual generic loader composes fourth prompt/Git/Codex/Kaneo-only state and restarts',async t=>{
 if(identity.uid!==10001||identity.gid!==10001){assert.throws(()=>validateHostOperator());t.skip('real loader requires UID/GID10001; not loading acceptance');return;}
 const f=fixture(t);const here=path.dirname(fileURLToPath(import.meta.url));
 f.env.AGENT_CREDENTIALS_DIR=f.paths.credentials;f.env.AGENT_COMMON_PROMPT=f.paths.prompts+'/COMMON.md';
 for(const name of ['COMMON.md','HOST_OPERATOR.md'])fs.writeFileSync(f.paths.prompts+'/'+name,fs.readFileSync(path.join(here,'../prompts',name)));
 fs.writeFileSync(f.paths.credentials+'/codex-auth.json','{}');fs.writeFileSync(f.paths.credentials+'/kaneo-credentials.json','{}');
 const marker=f.root+'/loaded.json';const script=`const fs=require('fs');fs.writeFileSync(${JSON.stringify(marker)},JSON.stringify({command:process.env.BUZZ_ACP_AGENT_COMMAND,key:!!process.env.BUZZ_PRIVATE_KEY,tag:!!process.env.BUZZ_AUTH_TAG,gateway:process.env.GITHUB_GATEWAY_AGENT_TOKEN??null,prompt:fs.readFileSync(process.env.BUZZ_ACP_SYSTEM_PROMPT_FILE,'utf8'),mcp:fs.readFileSync(process.env.CODEX_HOME+'/config.toml','utf8')}));`;
 const launch=()=>launchHostOperator([process.execPath,'-e',script],{...f,entrypoint:path.join(here,'agent-entrypoint.sh')});
 for(let i=0;i<2;i++){const c=launch();assert.equal((await once(c,'exit'))[0],0);const value=JSON.parse(fs.readFileSync(marker));assert.equal(value.command,'codex-acp');assert(value.key&&value.tag);assert.equal(value.gateway,null);assert.equal(value.prompt,'<common-instructions>\n'+fs.readFileSync(f.paths.prompts+'/COMMON.md','utf8')+'\n</common-instructions>\n\n<role-instructions role="host-operator">\n'+fs.readFileSync(f.paths.prompts+'/HOST_OPERATOR.md','utf8')+'\n</role-instructions>\n');assert.equal(value.prompt.split('## Compact recording').length-1,1);t.diagnostic('host-operator effective prompt sha256='+createHash('sha256').update(value.prompt).digest('hex'));assert(value.prompt.includes('Executor unavailable / no execution requested'));assert(value.mcp.includes('[mcp_servers.kaneo]'));assert(!value.mcp.includes('github_gateway'));assert.equal(fs.readFileSync(f.paths.home+'/.gitconfig','utf8'),fs.readFileSync(f.paths.credentials+'/gitconfig','utf8'));}
});
test('launcher crash leaves lock held by live descendant until its termination',async t=>{
 const f=fixture(t),pidfile=f.root+'/pid';const module=fileURLToPath(new URL('./host-operator-entrypoint.mjs',import.meta.url));
 const plain={paths:f.paths,env:f.env,identity:f.identity,uid:f.uid,gid:f.gid,entrypoint:process.execPath};
 const script=`import{launchHostOperator}from ${JSON.stringify('file://'+module)};const options=${JSON.stringify(plain)};options.statfs=()=>({type:0xef53n,bsize:4096n,blocks:131072n});options.checkMounts=()=>{};const c=launchHostOperator(['-e',${JSON.stringify(`require('fs').writeFileSync(${JSON.stringify(pidfile)},String(process.pid));setInterval(()=>{},1000)`)}],options);setInterval(()=>{},1000);`;
 const parent=spawn(process.execPath,['--input-type=module','-e',script],{env:{PATH:process.env.PATH},stdio:'ignore'});let descendant;
 t.after(()=>{parent.kill('SIGKILL');if(descendant)try{process.kill(descendant,'SIGKILL');}catch{}});
 for(let i=0;i<100&&!fs.existsSync(pidfile);i++)await new Promise(r=>setTimeout(r,10));assert(fs.existsSync(pidfile));descendant=Number(fs.readFileSync(pidfile));parent.kill('SIGKILL');await once(parent,'exit');
 const second=launchHostOperator(['-e','process.exit(0)'],{...f,entrypoint:process.execPath});assert.equal((await once(second,'exit'))[0],75);process.kill(descendant,'SIGKILL');
 // Poll the lock, not process PID reuse or stale-file deletion.
 let released=false;for(let i=0;i<100&&!released;i++){const c=launchHostOperator(['-e','process.exit(0)'],{...f,entrypoint:process.execPath});released=(await once(c,'exit'))[0]===0;if(!released)await new Promise(r=>setTimeout(r,10));}assert(released);descendant=undefined;
});

test('persisted temporary config link and inherited provider/profile overrides are refused',t=>{const f=fixture(t);for(const key of ['CODEX_CONFIG','XDG_STATE_HOME','OPENAI_BASE_URL','BASH_FUNC_injected%%']){f.env[key]='sentinel';assert.throws(()=>validateHostOperator(f));delete f.env[key];}fs.mkdirSync(f.paths.home+'/.codex',{mode:0o700});fs.symlinkSync(f.root+'/target',f.paths.home+'/.codex/config.toml.tmp');assert.throws(()=>validateHostOperator(f));assert(!fs.existsSync(f.root+'/target'));});

test('ext4 lost+found accepts only root-owned private recovery metadata',async()=>{
 const{validateRecoveryDirectory}=await import('./host-operator-entrypoint.mjs');
 const stat={isDirectory:()=>true,isSymbolicLink:()=>false,uid:0,gid:0,mode:0o40700,nlink:2};
 assert.doesNotThrow(()=>validateRecoveryDirectory(stat));
 for(const change of [{uid:10001},{gid:10001},{mode:0o40755},{nlink:3},{isDirectory:()=>false},{isSymbolicLink:()=>true}])assert.throws(()=>validateRecoveryDirectory({...stat,...change}));
});
test('agent-owned lost+found impostor is preserved and denied; unrelated foreign HOME still denied',t=>{
 const f=fixture(t);fs.mkdirSync(f.paths.home+'/lost+found',{mode:0o700});if(identity.uid===0)fs.chownSync(f.paths.home+'/lost+found',10001,10001);assert.throws(()=>validateHostOperator(f));assert(fs.existsSync(f.paths.home+'/lost+found'));fs.rmdirSync(f.paths.home+'/lost+found');fs.mkdirSync(f.paths.home+'/foreign',{mode:0o700});assert.throws(()=>validateHostOperator(f));
});

// Metadata-only retained delivery admission, shared with selected host preflight.
const journalName='.buzz-acp-reply-delivery-v1';
const recordName='1'.repeat(64);
function journal(f){const dir=path.join(f.paths.home,journalName);fs.mkdirSync(dir,{mode:0o700});return dir;}
function record(dir,name=recordName,bytes=''){const file=path.join(dir,name);fs.writeFileSync(file,bytes,{mode:0o600});return file;}
async function deliveryValidator(){return (await import('./host-operator-entrypoint.mjs')).validateReplyDeliveryDirectory;}
test('delivery absent/empty/zero/partial/full records survive repeated admission unchanged',async t=>{
 const f=fixture(t),validate=await deliveryValidator();assert(validate(f.paths.home,identity));
 const dir=journal(f);assert(validateHostOperator(f));const files=[record(dir),record(dir,'2'.repeat(64),'opaque partial {'),record(dir,'3'.repeat(64),Buffer.alloc(262144,7))];
 const before=files.map(p=>({bytes:fs.readFileSync(p),stat:fs.lstatSync(p)}));
 for(let i=0;i<2;i++)assert(validateHostOperator(f));
 files.forEach((p,i)=>{const st=fs.lstatSync(p);assert.deepEqual(fs.readFileSync(p),before[i].bytes);for(const k of ['ino','size','mtimeMs','ctimeMs','mode','nlink'])assert.equal(st[k],before[i].stat[k]);});
});
test('delivery accepts4096 entries, rejects4097 and oversized records without removal',async t=>{
 const f=fixture(t),dir=journal(f),validate=await deliveryValidator();
 for(let i=0;i<4096;i++)record(dir,i.toString(16).padStart(64,'0'));
 assert(validate(f.paths.home,identity));record(dir,'f'.repeat(64));assert.throws(()=>validate(f.paths.home,identity));assert.equal(fs.readdirSync(dir).length,4097);
 fs.unlinkSync(path.join(dir,'f'.repeat(64)));fs.truncateSync(path.join(dir,recordName.replaceAll('1','0')),262145);assert.throws(()=>validate(f.paths.home,identity));
});
test('delivery refuses names, directories, symlinks, hardlinks, FIFO and public/special modes',async t=>{
 const f=fixture(t),dir=journal(f),validate=await deliveryValidator();
 for(const name of ['record.json','.tmp','A'.repeat(64),'0'.repeat(63),'0'.repeat(65)]){const p=record(dir,name);assert.throws(()=>validate(f.paths.home,identity));fs.unlinkSync(p);}
 const p=path.join(dir,recordName);fs.mkdirSync(p,{mode:0o700});assert.throws(()=>validate(f.paths.home,identity));fs.rmdirSync(p);
 fs.symlinkSync(f.root+'/missing',p);assert.throws(()=>validate(f.paths.home,identity));fs.unlinkSync(p);
 record(dir);fs.linkSync(p,f.root+'/hard');assert.throws(()=>validate(f.paths.home,identity));fs.unlinkSync(f.root+'/hard');
 for(const mode of [0o644,0o700,0o1600,0o2600]){fs.chmodSync(p,mode);assert.throws(()=>validate(f.paths.home,identity));}fs.chmodSync(p,0o600);fs.unlinkSync(p);
 const fifo=spawnSync('mkfifo',['-m','600',p]);assert.equal(fifo.status,0);assert.throws(()=>validate(f.paths.home,identity));fs.unlinkSync(p);
 fs.chmodSync(dir,0o755);assert.throws(()=>validate(f.paths.home,identity));fs.chmodSync(dir,0o700);
 fs.renameSync(dir,dir+'-moved');fs.symlinkSync(dir+'-moved',dir);assert.throws(()=>validate(f.paths.home,identity));assert(fs.existsSync(dir+'-moved'));
});
test('delivery refuses socket entries without opening their contents',async t=>{
 const net=await import('node:net');const f=fixture(t),dir=journal(f),validate=await deliveryValidator(),server=net.createServer();
 const socketPath=path.join(f.root,'socket'),recordPath=path.join(dir,recordName);
 assert.equal(validate(f.paths.home,identity),true);
 // Bind at a short address, then move the socket to the exact record filename.
 await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(socketPath,resolve);});
 t.after(()=>new Promise(resolve=>server.close(resolve)));
 fs.renameSync(socketPath,recordPath);
 fs.chmodSync(recordPath,0o600);
 assert(fs.lstatSync(recordPath).isSocket());
 assert.throws(()=>validate(f.paths.home,identity));
});
test('delivery metadata owner/GID/identity drift fails closed with opaque data retained',async t=>{
 const f=fixture(t),dir=journal(f),p=record(dir,recordName,'opaque'),validate=await deliveryValidator(),original=fs.fstatSync;
 for(const key of ['uid','gid','ino','dev']){
  fs.fstatSync=function(fd,...args){const st=original.call(fs,fd,...args);if(st.isFile())Object.defineProperty(st,key,{value:st[key]+1});return st;};
  try{assert.throws(()=>validate(f.paths.home,identity));}finally{fs.fstatSync=original;}
 }
 assert.equal(fs.readFileSync(p,'utf8'),'opaque');
 fs.fstatSync=function(fd,...args){const st=original.call(fs,fd,...args);if(st.isDirectory()&&st.ino===fs.lstatSync(dir).ino)Object.defineProperty(st,'gid',{value:identity.gid+1});return st;};
 try{assert.throws(()=>validate(f.paths.home,identity));}finally{fs.fstatSync=original;}
});
test('delivery directory replacement is denied and unrelated HOME entries remain denied',async t=>{
 const f=fixture(t),dir=journal(f),validate=await deliveryValidator(),original=fs.opendirSync;
 fs.opendirSync=function(...args){fs.renameSync(dir,dir+'-old');fs.mkdirSync(dir,{mode:0o700});return original.apply(fs,args);};
 try{assert.throws(()=>validate(f.paths.home,identity));}finally{fs.opendirSync=original;}
 fs.rmdirSync(dir);fs.renameSync(dir+'-old',dir);record(dir);fs.writeFileSync(f.paths.home+'/foreign','x',{mode:0o600});assert.throws(()=>validateHostOperator(f));assert(fs.existsSync(path.join(dir,recordName)));
});
test('selected preflight executes the same delivery validation and rejects the same bad records',async t=>{
 if(identity.uid!==10001||identity.gid!==10001){t.skip('selected preflight production identity requires10001');return;}
 const f=fixture(t),oldHome=f.paths.home,oldCredentials=f.paths.credentials;
 fs.mkdirSync(f.root+'/state-storage');fs.mkdirSync(f.root+'/host-operator');
 f.paths.home=f.root+'/state-storage/host-operator';f.paths.credentials=f.root+'/host-operator/credentials';fs.renameSync(oldHome,f.paths.home);fs.renameSync(oldCredentials,f.paths.credentials);
 for(const key of Object.keys(f.env))if(typeof f.env[key]==='string'&&f.env[key].startsWith(oldHome))f.env[key]=f.env[key].replace(oldHome,f.paths.home);
 const source=fileURLToPath(new URL('../',import.meta.url));const preflight=fs.readFileSync(source+'scripts/preflight.sh','utf8');const code=preflight.split("<<'HOST_PREFLIGHT'\n")[1].split('\nHOST_PREFLIGHT')[0];
 const env={PATH:process.env.PATH,BUZZ_AGENT_OWNER_HEX:'a'.repeat(64),HOST_OPERATOR_EXISTING_BUZZ_PUBKEYS:['b','c','d'].map(c=>c.repeat(64)).join(','),HOST_OPERATOR_BUZZ_PUBKEY:'e'.repeat(64),HOST_OPERATOR_KANEO_USER_ID:'fixture',KANEO_API_URL:'https://kaneo.example.test',BUZZ_RELAY_URL:'wss://buzz.example.test'};
 const run=()=>spawnSync(process.execPath,['--input-type=module','-',source,f.root],{input:code,env,encoding:'utf8'});
 assert.equal(run().status,0);const dir=journal(f);record(dir);record(dir,'2'.repeat(64),'partial');assert(validateHostOperator(f));assert.equal(run().status,0);
 const bad=record(dir,'unknown','sentinel');assert.throws(()=>validateHostOperator(f));assert.notEqual(run().status,0);assert.equal(fs.readFileSync(bad,'utf8'),'sentinel');
});
