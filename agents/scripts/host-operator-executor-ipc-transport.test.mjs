import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { buildExecutorIpcTransport,transportFlags } from './build-executor-ipc-transport.mjs';
import { createExecutorIpcTransport } from '../host-operator-auth/executor-ipc-transport.mjs';
import { createExecutorIpcExchange } from '../host-operator-auth/executor-ipc-exchange.mjs';
import { createExecutorDispatchFence } from '../host-operator-auth/executor-dispatch-fence.mjs';
import { digest } from './host-operator-protocol.mjs';
const root=fs.mkdtempSync(path.join(os.tmpdir(),'ipc-native-'));fs.chmodSync(root,0o700);
const built=buildExecutorIpcTransport(root),generation='a'.repeat(64);let ids=0;
test.after(()=>fs.rmSync(root,{recursive:true,force:true}));
const frame=b=>{const body=Buffer.from(b),h=Buffer.alloc(4);h.writeUInt32BE(body.length);return Buffer.concat([h,body]);};
async function fixture(t,{response=frame('x'),stall=false,chunk=0}={}){
 const directory=fs.mkdtempSync(root+'/case-');fs.chmodSync(directory,0o700);const endpoint=directory+'/socket';let received=0,connections=0;const sockets=new Set();
 const server=net.createServer({allowHalfOpen:true},socket=>{
  connections++;sockets.add(socket);socket.on('error',()=>{});socket.on('close',()=>sockets.delete(socket));socket.on('data',b=>received+=b.length);
  socket.on('end',()=>{if(stall)return;if(chunk){let pos=0;const write=()=>{if(socket.destroyed)return;if(pos===response.length){socket.end();return;}socket.write(response.subarray(pos,pos+chunk));pos+=chunk;setImmediate(write);};write();}else socket.end(response);});
 });
 await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(endpoint,resolve);});fs.chmodSync(endpoint,0o600);
 t.after(async()=>{for(const s of sockets)s.destroy();await new Promise(resolve=>server.close(resolve));});
 const deadline=Date.now()+4000;let active=true;
 const policy=Object.freeze({...built,endpoint,peerUid:process.getuid(),policyGeneration:generation,expiresAt:deadline});
 const bootstrap=Object.freeze({provision:()=>policy,revalidate:g=>active&&g===generation});
 return {directory,endpoint,deadline,policy,bootstrap,cap:()=>createExecutorIpcTransport(bootstrap),received:()=>received,connections:()=>connections,revoke:()=>active=false};
}
async function roundtrip(cap,bytes=frame('request'),short=bytes.length){
 for(let i=0;i<bytes.length;i+=short)assert.equal(await cap.write(bytes.subarray(i,i+short)),Math.min(short,bytes.length-i));
 assert.equal(await cap.end(),true);const parts=[];for(;;){const b=await cap.read(1);if(b===null)break;parts.push(Buffer.from(b));}assert.equal(await cap.close(),true);return Buffer.concat(parts);
}
function setupExchange(f,{deadline=f.deadline,id='transport-'+(++ids),accept=()=>({status:'success'})}={}){
 const intent={intentId:id,step:'execution',deadline,requestHash:digest({}),descriptorDigest:digest({}),payload:{descriptor:{}}};
 const value={version:1,type:'host-operator.executor-request',expiresAt:deadline,intent,intentDigest:digest(intent),request:{}};
 const contract=Object.freeze({prepare:()=>({status:'request',frame:JSON.stringify(value)}),accept});
 const store=f.directory+'/fence';fs.mkdirSync(store,{mode:0o700});
 const options={directory:store,executorId:'synthetic',policyGeneration:generation,currentExecutor:()=>({executorId:'synthetic',policyGeneration:generation}),clock:Date.now};
 return {contract,options,exchange:createExecutorIpcExchange(contract,Date.now,createExecutorDispatchFence(options)),store};
}
test('default disabled; no path/environment/approved/UID overrides accepted',()=>{
 assert.throws(()=>createExecutorIpcTransport());for(const x of [{},{approved:true},{endpoint:'/tmp/socket'},Object.freeze({provision:()=>({}),revalidate:()=>true})])assert.throws(()=>createExecutorIpcTransport(x));
 assert.throws(()=>createExecutorIpcTransport(Object.freeze({get provision(){throw Error('getter');},revalidate:()=>true})));
});
test('native warnings-as-errors and ASan/UBSan invariants',()=>{
 const source=fileURLToPath(new URL('../tests/host-operator/executor-ipc-transport.test.c',import.meta.url));
 for(const flags of [[],['-fsanitize=address,undefined','-fno-omit-frame-pointer']]){
  const binary=root+'/test-'+flags.length,args=[...transportFlags,...flags,source,'-o',binary];
  const compile=spawnSync('/usr/bin/cc',args,{encoding:'utf8',timeout:60000});assert.equal(compile.status,0,compile.stderr);
  const run=spawnSync(binary,[],{encoding:'utf8',timeout:10000,env:{ASAN_OPTIONS:'detect_leaks=1:abort_on_error=1'}});assert.equal(run.status,0,run.stderr);assert.match(run.stdout,/PASS/);
 }
});
test('real disposable FD, all prefix splits, short writes, bytewise response and EOF/full closure',async t=>{
 for(const short of [1,2,3,4,7,16388]){const f=await fixture(t,{response:frame('한글🙂'),chunk:1});if(short===7)fs.chmodSync(f.endpoint,0o660);assert.deepEqual(await roundtrip(f.cap(),frame('request'),short),frame('한글🙂'));assert.equal(f.connections(),1);assert.equal(f.received(),frame('request').length);}
});
test('exchange + durable fence: success is one send, new wrapper and restart namespace send zero',async t=>{
 const f=await fixture(t),x=setupExchange(f);assert.equal((await x.exchange.exchange('raw',{},f.cap())).status,'success');
 const before=f.received(),disk=fs.readdirSync(x.store).map(n=>fs.readFileSync(x.store+'/'+n));
 const cap=f.cap();assert.equal((await x.exchange.exchange('raw',{},cap)).status,'UNKNOWN');await cap.cancel();
 const restarted=createExecutorIpcExchange(Object.freeze({...x.contract}),Date.now,createExecutorDispatchFence(x.options));const fresh=f.cap();assert.equal((await restarted.exchange('raw',{},fresh)).status,'UNKNOWN');await fresh.cancel();
 assert.equal(f.received(),before);assert.equal(f.connections(),1);assert.deepEqual(fs.readdirSync(x.store).map(n=>fs.readFileSync(x.store+'/'+n)),disk);
});
test('truncated/oversize/extra frames and peer EOF before response remain UNKNOWN and fenced',async t=>{
 for(const response of [Buffer.alloc(0),Buffer.from([0,0]),Buffer.from([0,0,0,2,120]),Buffer.from([0,0,32,1]),Buffer.concat([frame('x'),frame('x')])]){
  const f=await fixture(t,{response}),x=setupExchange(f);assert.equal((await x.exchange.exchange('raw',{},f.cap())).status,'UNKNOWN');const sent=f.received();const cap=f.cap();assert.equal((await x.exchange.exchange('raw',{},cap)).status,'UNKNOWN');await cap.cancel();assert.equal(f.received(),sent);
 }
});
test('symlink endpoint/ancestor, writable parent, wrong UID, revocation reject before bytes',async t=>{
 for(const kind of ['symlink','ancestor','writable','socket-mode','uid','revoked','generation','digest']){
  const f=await fixture(t);let policy=f.policy;
  if(kind==='symlink'){fs.renameSync(f.endpoint,f.endpoint+'-real');fs.symlinkSync(f.endpoint+'-real',f.endpoint);}
  if(kind==='ancestor'){fs.symlinkSync(f.directory,f.directory+'-link');policy=Object.freeze({...policy,endpoint:f.directory+'-link/socket'});}
  if(kind==='writable')fs.chmodSync(f.directory,0o777);
  if(kind==='socket-mode')fs.chmodSync(f.endpoint,0o666);
  if(kind==='uid')policy=Object.freeze({...policy,peerUid:process.getuid()===0?1:0});
  if(kind==='digest')policy=Object.freeze({...policy,binaryDigest:'f'.repeat(64)});
  const cap=createExecutorIpcTransport(Object.freeze({provision:()=>policy,revalidate:()=>!['revoked','generation'].includes(kind)}));
  await assert.rejects(cap.write(frame('request')));await cap.cancel();assert.equal(f.received(),0);assert.equal(f.connections(),0);
 }
});
test('endpoint replacement and parent mutation after first write prevent additional bytes',async t=>{
 for(const kind of ['replace','mode','revoke']){
  const f=await fixture(t),cap=f.cap(),bytes=frame('request');assert.equal(await cap.write(bytes.subarray(0,4)),4);
  if(kind==='replace'){fs.renameSync(f.endpoint,f.endpoint+'-old');fs.writeFileSync(f.endpoint,'not a socket');}
  if(kind==='mode')fs.chmodSync(f.directory,0o755);
  if(kind==='revoke')f.revoke();
  await assert.rejects(cap.write(bytes.subarray(4)));await cap.cancel();assert(f.received()<=4);
 }
});
test('cancel settles a stalled local read; late response cannot become accepted or retry',async t=>{
 const f=await fixture(t,{stall:true}),cap=f.cap();await cap.write(frame('request'));await cap.end();const pending=cap.read(4);await cap.cancel();await assert.rejects(pending);await assert.rejects(cap.write(frame('request')));assert.equal(await cap.cancel(),true);
});
test('one original deadline bounds stalled response and close; tombstone preserved',async t=>{
 const f=await fixture(t,{stall:true}),deadline=Date.now()+120,policy=Object.freeze({...f.policy,expiresAt:deadline}),cap=createExecutorIpcTransport(Object.freeze({provision:()=>policy,revalidate:()=>true}));
 const x=setupExchange(f,{deadline}),start=Date.now();assert.equal((await x.exchange.exchange('raw',{},cap)).status,'UNKNOWN');await cap.cancel();assert(Date.now()-start<1500);assert(fs.readdirSync(x.store).length>0);assert.equal(f.connections(),1);
});
test('child crash, malformed bridge output, interruption and close-before-EOF stay UNKNOWN',async t=>{
 for(const kind of ['crash','malformed','disconnect','early-close']){
  const f=await fixture(t),x=setupExchange(f);let policy=f.policy;
  if(['crash','malformed'].includes(kind)){
   const binary=f.directory+'/synthetic-child';
   const code=kind==='crash'?'#include <signal.h>\nint main(void){raise(SIGKILL);return 2;}':'#include <unistd.h>\nint main(void){unsigned char h[5]={1,0,0,0,0};(void)write(1,h,5);return 2;}';
   const out=spawnSync('/usr/bin/cc',['-x','c','-','-o',binary],{input:code,encoding:'utf8',timeout:10000});assert.equal(out.status,0,out.stderr);fs.chmodSync(binary,0o700);
   const {createHash}=await import('node:crypto');policy=Object.freeze({...policy,binary,binaryDigest:createHash('sha256').update(fs.readFileSync(binary)).digest('hex')});
  }
  const cap=createExecutorIpcTransport(Object.freeze({provision:()=>policy,revalidate:()=>true}));
  if(kind==='disconnect'){await cap.write(frame('request'));await cap.cancel();}
  if(kind==='early-close'){await cap.write(frame('request'));await assert.rejects(cap.close());}
  assert.equal((await x.exchange.exchange('raw',{},cap)).status,'UNKNOWN');await cap.cancel();
  const before=f.received(),retry=f.cap();assert.equal((await x.exchange.exchange('raw',{},retry)).status,'UNKNOWN');await retry.cancel();assert.equal(f.received(),before);
 }
});
test('sanitized production native child completes real disposable exchange',async t=>{
 const f=await fixture(t),binary=f.directory+'/sanitized';
 const source=fileURLToPath(new URL('../host-operator-auth/native/executor-ipc-transport.c',import.meta.url));
 const compile=spawnSync('/usr/bin/cc',[...transportFlags,'-fsanitize=address,undefined','-fno-omit-frame-pointer',source,'-o',binary],{encoding:'utf8',timeout:60000});assert.equal(compile.status,0,compile.stderr);fs.chmodSync(binary,0o700);
 const {createHash}=await import('node:crypto'),policy=Object.freeze({...f.policy,binary,binaryDigest:createHash('sha256').update(fs.readFileSync(binary)).digest('hex')});
 assert.deepEqual(await roundtrip(createExecutorIpcTransport(Object.freeze({provision:()=>policy,revalidate:()=>true}))),frame('x'));
});
