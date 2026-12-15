// Offline exchange over an already supplied trusted capability; no endpoint or I/O factory.
import { types } from 'node:util';
import { reserveExecutorDispatch } from './executor-dispatch-fence.mjs';
const fences=new WeakMap(),sent=new Set();
const unknown=()=>Object.freeze({status:'UNKNOWN',code:'exchange_unconfirmed'});
const deny=()=>{throw Error('executor_ipc_exchange_denied');};
function methods(value,names){
 if(!value||types.isProxy(value)||Object.getPrototypeOf(value)!==Object.prototype||!Object.isFrozen(value))deny();
 const d=Object.getOwnPropertyDescriptors(value),keys=Reflect.ownKeys(d);
 if(keys.length!==names.length||names.some(k=>!Object.hasOwn(d,k)||typeof d[k].value!=='function')||keys.some(k=>!names.includes(k)))deny();
 return Object.fromEntries(names.map(k=>[k,d[k].value.bind(value)]));
}
export function createExecutorIpcExchange(contract,clock,dispatchFence){
 if(arguments.length!==3||typeof clock!=='function')deny();
 const api=methods(contract,['prepare','accept']);
 // Contract provenance is a trusted composition responsibility, not a wire assertion.
 if(!fences.has(contract))fences.set(contract,{busy:false});
 const fence=fences.get(contract);let previous=-1;
 const now=()=>{const n=clock();if(!Number.isSafeInteger(n)||n<0||n<previous)deny();previous=n;return n;};
 return Object.freeze({async exchange(rawOwnerEvent,locator,capability){
  if(arguments.length!==3||fence.busy)return unknown();
  fence.busy=true;let stream,started=false,deadline,lease;
  const check=()=>{if(now()>=deadline)deny();};
  // Never grant a new operation timeout. Timers only bound waits by remaining intent time.
  const wait=async fn=>{
   check();let timer;
   try{
    const remaining=deadline-now();if(remaining<=0||remaining>5000)deny();
    const value=await Promise.race([Promise.resolve().then(()=>{check();return fn();}),new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('deadline')),remaining);})]);
    check();return value;
   }finally{clearTimeout(timer);}
  };
  try{
   const prepared=api.prepare(rawOwnerEvent,locator);
   if(prepared.status!=='request')return unknown();
   if(typeof prepared.frame!=='string'||!prepared.frame.isWellFormed())deny();
   const frame=JSON.parse(prepared.frame),payload=Buffer.from(prepared.frame,'utf8');
   deadline=frame.expiresAt;
   if(!Number.isSafeInteger(deadline)||payload.length<1||payload.length>16384)deny();
   check();
   const id=frame.intent.intentId;
   if(typeof id!=='string'||!id.length||sent.has(id)||sent.size>=4096)deny();
   stream=methods(capability,['write','end','read','close','cancel']);
   // Reserve before the first possibly-effectful callback; uncertainty permanently fences it.
   sent.add(id);
   lease=reserveExecutorDispatch(dispatchFence,prepared.frame);
   const prefix=Buffer.alloc(4);prefix.writeUInt32BE(payload.length);
   const request=Buffer.concat([prefix,payload]);
   for(let offset=0;offset<request.length;){
    const count=await wait(()=>{
     if(offset===0){
      // Fresh admission + held-store checks in the SAME turn as first callback.
      const fresh=api.prepare(rawOwnerEvent,locator);
      if(fresh.status!=='request'||fresh.frame!==prepared.frame)deny();
      lease.revalidate();check();started=true;
     }
     return stream.write(Uint8Array.from(request.subarray(offset)));
    });
    if(!Number.isSafeInteger(count)||count<1||count>request.length-offset)deny();offset+=count;
   }
   if(await wait(()=>stream.end())!==true)deny();
   let header=Buffer.alloc(4),headerBytes=0,body,bodyBytes=0,reads=0;
   while(true){
    // Each non-EOF read must advance at least one byte, bounding work as well as bytes.
    if(++reads>8197)deny();
    const max=headerBytes<4?4-headerBytes:bodyBytes<body.length?body.length-bodyBytes:1;
    const chunk=await wait(()=>stream.read(max));
    if(chunk===null){if(!body||bodyBytes!==body.length)deny();break;}
    if(types.isProxy(chunk)||!(chunk instanceof Uint8Array)||chunk.length<1||chunk.length>max)deny();
    const bytes=Buffer.from(chunk);
    if(headerBytes<4){bytes.copy(header,headerBytes);headerBytes+=bytes.length;
     if(headerBytes===4){const length=header.readUInt32BE();if(length<1||length>8192)deny();body=Buffer.alloc(length);}
    }else{if(bodyBytes===body.length)deny();bytes.copy(body,bodyBytes);bodyBytes+=bytes.length;}
   }
   // EOF alone is only a read half-close. Require affirmative full closure before accept.
   if(await wait(()=>stream.close())!==true)deny();
   const response=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(body);
   lease.revalidate();check();const result=api.accept(response,prepared.frame);
   lease.revalidate();check();return result;
  }catch{
   // No receipt mutation, resending or resume handling, even after accept persisted evidence.
   if(started&&stream){try{Promise.resolve(stream.cancel()).catch(()=>{});}catch{}}
   return unknown();
  }finally{lease?.end();fence.busy=false;}
 }});
}
