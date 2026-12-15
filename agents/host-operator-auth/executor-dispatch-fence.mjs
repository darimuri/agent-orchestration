// Trusted-bootstrap-only Linux dispatch custody. No transport, recovery or unlink API.
import fs from 'node:fs';
import path from 'node:path';
import { types } from 'node:util';
import { digest, exact, identifier, hexadecimal, timestamp } from '../scripts/host-operator-protocol.mjs';
const stores=new WeakMap(),NS='host-operator.executor-dispatch-v1';
const deny=()=>{throw Error('executor_dispatch_unconfirmed');};
const id=s=>[s.dev,s.ino,s.uid,s.gid,s.mode,s.nlink].join(':');
// Directory nlink changes with unrelated child directories; it is not an identity pin.
const directoryId=s=>[s.dev,s.ino,s.uid,s.gid,s.mode,s.isDirectory()].join(':');
function data(v,keys){
 if(!v||types.isProxy(v)||Object.getPrototypeOf(v)!==Object.prototype)deny();
 const p=Object.getOwnPropertyDescriptors(v);
 if(Reflect.ownKeys(p).some(k=>typeof k!=='string'||!Object.hasOwn(p[k],'value')||!p[k].enumerable))deny();
 exact(v,keys);return Object.fromEntries(keys.map(k=>[k,p[k].value]));
}
function chain(directory){
 if(process.platform!=='linux'||typeof directory!=='string'||!directory.isWellFormed()||!path.isAbsolute(directory)||directory==='/'||path.normalize(directory)!==directory||directory.endsWith('/')||Buffer.byteLength(directory)>3800)deny();
 const names=[];for(let p=directory;;p=path.dirname(p)){names.unshift(p);if(p==='/')break;}
 const held=[];
 try{
  for(const name of names){
   const target=held.length?`/proc/self/fd/${held.at(-1).fd}/${path.basename(name)}`:name;
   const fd=fs.openSync(target,fs.constants.O_RDONLY|fs.constants.O_DIRECTORY|fs.constants.O_NOFOLLOW);held.push({name,fd});
   const s=fs.fstatSync(fd),sticky=name==='/tmp'&&s.uid===0&&(s.mode&0o1777)===0o1777;
   if(!s.isDirectory()||![0,process.getuid()].includes(s.uid)||(!sticky&&(s.mode&0o7022))||
      (name===directory&&(s.uid!==process.getuid()||s.gid!==process.getgid()||(s.mode&0o7777)!==0o700))||directoryId(s)!==directoryId(fs.lstatSync(name)))deny();
   held.at(-1).identity=directoryId(s);
  }
  return held;
 }catch(e){for(const h of held.reverse()){try{fs.closeSync(h.fd);}catch{}}throw e;}
}
function close(held){let bad=false;for(const h of [...held].reverse()){try{fs.closeSync(h.fd);}catch{bad=true;}}if(bad)deny();}
function guard(held,pins){
 if(held.length!==pins.length)deny();
 held.forEach((h,n)=>{if(h.identity!==pins[n]||directoryId(fs.fstatSync(h.fd))!==pins[n]||directoryId(fs.lstatSync(h.name))!==pins[n])deny();});
}
function inventory(root){
 const handle=fs.opendirSync(root,{bufferSize:1});let n=0;
 try{while(handle.readSync()!==null){if(++n>2)deny();}}finally{handle.closeSync();}
 return n;
}
function read(file,device){
 const held=fs.openSync(file,0x200000|fs.constants.O_NOFOLLOW);let fd;
 try{
  const s=fs.fstatSync(held),b=Buffer.alloc(8193);
  if(!s.isFile()||s.dev!==device||s.uid!==process.getuid()||s.gid!==process.getgid()||s.nlink!==1||(s.mode&0o7777)!==0o600||s.size<1||s.size>8192||id(s)!==id(fs.lstatSync(file)))deny();
  fd=fs.openSync(`/proc/self/fd/${held}`,fs.constants.O_RDONLY|fs.constants.O_NONBLOCK);
  if(id(fs.fstatSync(fd))!==id(s))deny();
  let offset=0,n;while((n=fs.readSync(fd,b,offset,b.length-offset,offset))>0){offset+=n;if(offset>8192)deny();}
  const after=fs.fstatSync(fd);
  if(offset!==s.size||id(s)!==id(after)||s.size!==after.size||s.mtimeMs!==after.mtimeMs||s.ctimeMs!==after.ctimeMs||id(s)!==id(fs.lstatSync(file)))deny();
  return {bytes:b.subarray(0,offset).toString('utf8'),identity:id(s)};
 }finally{try{if(fd!==undefined)fs.closeSync(fd);}finally{fs.closeSync(held);}}
}
function write(file,bytes,device){
 const fd=fs.openSync(file,fs.constants.O_RDWR|fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_NOFOLLOW,0o600);let identity;
 try{
  const s=fs.fstatSync(fd);identity=id(s);
  if(!s.isFile()||s.dev!==device||s.uid!==process.getuid()||s.gid!==process.getgid()||s.nlink!==1||(s.mode&0o7777)!==0o600)deny();
  const b=Buffer.from(bytes);for(let n=0;n<b.length;){const count=fs.writeSync(fd,b,n,b.length-n,n);if(!Number.isSafeInteger(count)||count<1||count>b.length-n)deny();n+=count;}
  fs.fsyncSync(fd);if(id(fs.fstatSync(fd))!==identity)deny();
 }finally{fs.closeSync(fd);}
 const saved=read(file,device);if(saved.bytes!==bytes||saved.identity!==identity)deny();return identity;
}
export function createExecutorDispatchFence(input){
 const c=data(input,['directory','executorId','policyGeneration','currentExecutor','clock']);
 identifier(c.executorId);hexadecimal(c.policyGeneration);
 if(typeof c.clock!=='function'||typeof c.currentExecutor!=='function')deny();
 const held=chain(c.directory);let pins;
 try{pins=held.map(h=>h.identity);}finally{close(held);}
 const fence=Object.freeze({});stores.set(fence,{...c,pins,poisoned:false,last:-1});return fence;
}
// Only this module can create a lease. A caller's {approved:true} is never authority.
export function reserveExecutorDispatch(fence,frame){
 const c=stores.get(fence);if(!c||c.poisoned)deny();
 let held,lease;
 const clock=()=>{const n=c.clock();timestamp(n);if(n<c.last)deny();c.last=n;return n;};
 try{
  if(typeof frame!=='string'||Buffer.byteLength(frame)>16384)deny();
  const f=JSON.parse(frame),i=f.intent;
  if(f.version!==1||f.type!=='host-operator.executor-request'||i.step!=='execution'||f.intentDigest!==digest(i)||i.requestHash!==digest(f.request)||i.descriptorDigest!==digest(i.payload.descriptor)||f.expiresAt!==i.deadline)deny();
  identifier(i.intentId);timestamp(i.deadline);if(clock()>=i.deadline)deny();
  const peer=()=>{const p=data(c.currentExecutor(),['executorId','policyGeneration']);if(p.executorId!==c.executorId||p.policyGeneration!==c.policyGeneration)deny();};peer();
  const tuple={namespace:NS,requestDigest:i.requestHash,intentDigest:digest(i),descriptorDigest:i.descriptorDigest,executorId:c.executorId,policyGeneration:c.policyGeneration};
  const body={version:1,state:'UNSETTLED',tuple},bytes=JSON.stringify({...body,checksum:digest(body)}),name=digest(tuple)+'.json';
  held=chain(c.directory);guard(held,c.pins);const root=`/proc/self/fd/${held.at(-1).fd}`,device=fs.fstatSync(held.at(-1).fd).dev;
  // One immutable writer barrier serializes inventory/capacity and survives every exit.
  // With no independent settlement authority in this slice it is NEVER released.
  if(inventory(root)!==0)deny();
  const gateId=write(root+'/writer.unsettled',bytes,device);guard(held,c.pins);
  for(const h of [...held].reverse())fs.fsyncSync(h.fd);
  const recordId=write(root+'/'+name,bytes,device);guard(held,c.pins);
  for(const h of [...held].reverse())fs.fsyncSync(h.fd);
  if(inventory(root)!==2||read(root+'/writer.unsettled',device).identity!==gateId||read(root+'/'+name,device).identity!==recordId)deny();
  peer();if(clock()>=i.deadline)deny();guard(held,c.pins);
  close(held);held=undefined;
  let active=true;
  lease=Object.freeze({revalidate(){
   if(!active)deny();let check;
   try{
    peer();if(clock()>=i.deadline)deny();check=chain(c.directory);guard(check,c.pins);
    const base=`/proc/self/fd/${check.at(-1).fd}`;
    const gate=read(base+'/writer.unsettled',device),record=read(base+'/'+name,device);
    if(inventory(base)!==2||gate.identity!==gateId||record.identity!==recordId||gate.bytes!==bytes||record.bytes!==bytes)deny();guard(check,c.pins);
   }finally{if(check)close(check);}
   if(clock()>=i.deadline)deny();
  },end(){active=false;}});
 }catch{c.poisoned=true;deny();}
 finally{if(held){try{close(held);}catch{c.poisoned=true;deny();}}}
 return lease;
}
