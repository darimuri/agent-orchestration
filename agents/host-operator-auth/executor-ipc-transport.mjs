// No default endpoint, environment lookup, installation or runtime registration.
// Only trusted composition may provide bootstrap; possession of JS values is not authentication.
import fs from 'node:fs';
import { createHash } from 'node:crypto';
import { spawn } from 'node:child_process';
import { types } from 'node:util';
import { performance } from 'node:perf_hooks';
const deny=()=>{throw Error('executor_transport_unconfirmed');};
const hash=b=>createHash('sha256').update(b).digest('hex');
function record(value,keys){
 if(!value||types.isProxy(value)||Object.getPrototypeOf(value)!==Object.prototype||!Object.isFrozen(value))deny();
 const descriptors=Object.getOwnPropertyDescriptors(value);
 if(Reflect.ownKeys(descriptors).length!==keys.length||keys.some(k=>!Object.hasOwn(descriptors,k)||!Object.hasOwn(descriptors[k],'value')))deny();
 return Object.fromEntries(keys.map(k=>[k,descriptors[k].value]));
}
export function createExecutorIpcTransport(bootstrap){
 if(arguments.length!==1||process.platform!=='linux')deny();
 const {provision,revalidate}=record(bootstrap,['provision','revalidate']);
 if(typeof provision!=='function'||typeof revalidate!=='function')deny();
 // Provision is a trusted bootstrap capability, never a request/policy JSON parser.
 const policy=record(provision(),['binary','binaryDigest','endpoint','peerUid','policyGeneration','expiresAt']);
 const {binary,binaryDigest,endpoint,peerUid,policyGeneration,expiresAt}=policy;
 if(typeof binary!=='string'||!binary.startsWith('/')||typeof endpoint!=='string'||!endpoint.startsWith('/')||Buffer.byteLength(endpoint)>=108||endpoint.includes('\0')||!Number.isInteger(peerUid)||peerUid<0||peerUid>=0xffffffff||!/^([0-9a-f]{64})$/.test(binaryDigest)||!/^([0-9a-f]{64})$/.test(policyGeneration)||!Number.isSafeInteger(expiresAt))deny();
 const wall=Date.now(),budget=expiresAt-wall,limit=performance.now()+budget;let previous=wall;
 if(budget<=0||budget>5000)deny();
 let child,exited,exitResult,buffer=Buffer.alloc(0),wake,failed=false,busy=false,closed=false,used=false,timer;
 const valid=()=>{const time=Date.now();if(failed||closed||time<previous||time>=expiresAt||performance.now()>=limit||revalidate(policyGeneration)!==true)deny();previous=time;};
 const stop=async()=>{
  failed=true;clearTimeout(timer);wake?.();
  if(!child)return true;
  child.kill('SIGKILL');await exited;return true; // exit/close proves local FD teardown, never remote settlement.
 };
 const start=()=>{
  valid();if(used)deny();used=true;
  const st=fs.lstatSync(binary);
  if(!st.isFile()||st.nlink!==1||(st.mode&0o7022)||fs.realpathSync(binary)!==binary||hash(fs.readFileSync(binary))!==binaryDigest)deny();
  const socket=fs.lstatSync(endpoint,{bigint:true});
  if(!socket.isSocket()||socket.uid!==BigInt(peerUid)||![0o600n,0o660n].includes(socket.mode&0o7777n)||socket.nlink!==1n)deny();
  const remaining=Math.min(expiresAt-Date.now(),limit-performance.now());if(remaining<=0||remaining>5000)deny();
  const config=Buffer.alloc(84),pathname=Buffer.from(endpoint);
  config.write('BT01');config.writeUInt32BE(peerUid,4);config.writeBigUInt64BE(BigInt(expiresAt),8);config.writeUInt16BE(pathname.length,16);Buffer.from(policyGeneration,'hex').copy(config,18);
  config.writeBigUInt64BE(socket.dev,50);config.writeBigUInt64BE(socket.ino,58);config.writeUInt32BE(Number(socket.mode),66);config.writeUInt32BE(Number(socket.gid),70);config.writeBigUInt64BE(socket.nlink,74);
  // Trusted bootstrap owns executable provenance/custody through spawn; no shell/PATH/env inheritance.
  const executable=fs.openSync(binary,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
  try{
   const held=fs.fstatSync(executable);if(held.dev!==st.dev||held.ino!==st.ino||held.uid!==st.uid||held.mode!==st.mode||held.nlink!==1||hash(fs.readFileSync(executable))!==binaryDigest)deny();
   child=spawn('/proc/self/fd/4',[],{env:{},stdio:['pipe','pipe','ignore','pipe',executable],windowsHide:true});
  }finally{fs.closeSync(executable);}
  exited=new Promise(resolve=>{child.once('error',()=>{failed=true;wake?.();});child.once('close',(code,signal)=>{exitResult={code,signal};clearTimeout(timer);wake?.();resolve();});});
  child.stdout.on('data',bytes=>{if(buffer.length+bytes.length>8201){void stop();return;}buffer=Buffer.concat([buffer,bytes]);wake?.();});
  child.stdin.on('error',()=>{failed=true;wake?.();});child.stdio[3].on('error',()=>{failed=true;wake?.();});
  timer=setTimeout(()=>{void stop();},remaining);
  child.stdio[3].end(Buffer.concat([config,pathname]));
 };
 const take=async n=>{
  while(buffer.length<n){if(failed||exitResult)deny();await new Promise(resolve=>{wake=resolve;});wake=undefined;}
  const bytes=buffer.subarray(0,n);buffer=buffer.subarray(n);return bytes;
 };
 const command=async(op,length,bytes)=>{
  if(busy)deny();busy=true;
  try{
   valid();if(!child){if(op!=='W')deny();start();}
   const h=Buffer.alloc(5);h[0]=op.charCodeAt(0);h.writeUInt32BE(length,1);
   await new Promise((resolve,reject)=>child.stdin.write(bytes?Buffer.concat([h,bytes]):h,e=>e?reject(Error('transport')):resolve()));
   const header=await take(5),size=header.readUInt32BE(1);if(header[0]!==0||size>8192)deny();
   const response=await take(size);valid();return response;
  }catch{await stop();deny();}finally{busy=false;}
 };
 return Object.freeze({
  async write(bytes){
   try{if(arguments.length!==1||types.isProxy(bytes)||!(bytes instanceof Uint8Array)||bytes.length<1||bytes.length>16388)deny();const out=await command('W',bytes.length,Buffer.from(bytes));if(out.length!==4||out.readUInt32BE()!==bytes.length)deny();return bytes.length;}catch{await stop();deny();}
  },
  async end(){if(arguments.length)deny();if((await command('E',0)).length)deny();return true;},
  async read(max){if(arguments.length!==1||!Number.isInteger(max)||max<1||max>8192)deny();const out=await command('R',max);if(out.length>max)deny();return out.length?Uint8Array.from(out):null;},
  async close(){if(arguments.length)deny();if((await command('C',0)).length)deny();child.stdin.end();await exited;valid();if(exitResult.code!==0||exitResult.signal||buffer.length)deny();closed=true;return true;},
  async cancel(){if(arguments.length)deny();await stop();return true;}
 });
}
