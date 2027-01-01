// Call only INSIDE a separately supervised role process. Import has no IO.
// The owner bootstrap supplies just this role's credentials/clock/evidence; the
// parent receives only its private channel, never these functions or their values.
import {createAwsCapability} from './aws-sdk-provider.mjs';
import {decoded,context,digest} from './readback.mjs';
import {PROVIDER_SCHEMA} from './aws-sdk-provider.mjs';
import {byteNetworkPolicy} from './byte-network.mjs';
export function createRoleWorker({role,runtimeJSON,profileJSON,ownerJSON,planJSON,attemptJSON,configJSON,
 caBytes,credentials,clock,creationEvidence,testHooks,onUnknown,byteOnly=false,network,networkGuard}) {
 if(!['uploader','verifier','observer'].includes(role)||typeof credentials!=='function'||typeof clock!=='function'||
  (!byteOnly&&network===undefined&&typeof creationEvidence!=='function'))throw Error('ROLE_UNKNOWN');
 const c=context(runtimeJSON,profileJSON,ownerJSON,planJSON,attemptJSON,clock);
 let cap,verifyRoleNetwork;
 try {
  const config=decoded(configJSON,PROVIDER_SCHEMA),p=c.profile;
  const expected={role,endpoint:p.endpoint,bucket:c.plan.bucket,key:c.plan.key,caDigest:p.tls.approvedCaDigest,expectedBytes:c.plan.expectedBytes,expectedSha256:c.plan.expectedSha256,memoryBytes:p.stream.memoryBytes,issuedMonotonicMs:c.plan.issuedMonotonicMs,originalDeadlineMonotonicMs:c.plan.originalDeadlineMonotonicMs,bootDigest:c.plan.bootDigest,validUntilEpochMs:p.validUntilEpochMs,creationEvidenceDigest:p.retention.creationEvidenceDigest,clockEvidenceDigest:p.retention.clockEvidenceDigest,...c.runtime[role]};
  for(const [key,value]of Object.entries(expected))if(config[key]!==value)throw Error('ROLE_UNKNOWN');
  if(network!==undefined){
   if(typeof networkGuard?.verifyRoleEnforcement!=='function')throw Error('ROLE_UNKNOWN');
   const policy=byteNetworkPolicy(network,c.plan.expectedBytes);
   const binding=Object.freeze({
    ...policy,policyDigest:digest(policy),role,...c.runtime[role],
    bootDigest:c.plan.bootDigest,originalPlanDigest:digest(c.plan),
    deadlineMonotonicMs:c.plan.originalDeadlineMonotonicMs,
   });
   verifyRoleNetwork=signal=>networkGuard.verifyRoleEnforcement(binding,signal);
  }
  cap=createAwsCapability({configJSON,caBytes,credentials,clock,creationEvidence,testHooks,
   byteOnly,network,verifyRoleNetwork});
 }finally{c.close();}
 let busy=false,dead=false;const unknownListeners=new Set();
 const poison=()=>{dead=true;try{onUnknown?.();}catch{}for(const listener of unknownListeners){try{listener();}catch{}}};
 return Object.freeze({
  byteOnly,
  async confirmByteOnly(signal){
   if(!byteOnly||(verifyRoleNetwork&&await verifyRoleNetwork(signal)!==true))throw Error('ROLE_UNKNOWN');
  },
  onUnknown(listener){if(typeof listener!=='function')throw Error('ROLE_UNKNOWN');unknownListeners.add(listener);},
  async request(descriptor,{signal,body}={}) {
   if(busy||dead)throw Error('ROLE_UNKNOWN');busy=true;
   let token,value,used=false;
   try {value=await cap.transport.request(descriptor,{signal,body,provider:cap.provider,onUnknown:poison,onLifecycle:opaque=>{if(token)throw Error('ROLE_UNKNOWN');token=opaque;}});}
   catch{dead=true;cap.destroy();throw Error('ROLE_UNKNOWN');}
   return Object.freeze({value,async settle(){if(used||!token){dead=true;throw Error('ROLE_UNKNOWN');}used=true;const facts=await cap.awaitLifecycle(token);if(facts.state!=='TERMINAL')dead=true;busy=false;return facts;}});
  },
  close(){dead=true;cap.destroy();}
 });
}

// Explicit private-IPC bootstrap; never registered at import/startup. The owner
// supervisor creates the process and private channel, with a role-local loader.
// No credential function/value or live lifecycle token crosses this channel.
export function serveRoleWorker({channel,worker}) {
 let sequence=0,pending=false,current,iterator,ended=false,settled=false,dead=false;
 const controller=new AbortController();
 const stop=()=>{dead=true;controller.abort();try{worker.close();}catch{}};
 channel.on('disconnect',stop);
 worker.onUnknown?.(()=>{try{channel.send({id:0,type:'unknown'});}catch{}stop();});
 channel.on('message',async frame=>{
  if(dead)return;
  if(pending||!frame||!Number.isSafeInteger(frame.id)||frame.id!==sequence+1||frame.id>2060){stop();return;}sequence=frame.id;pending=true;
  const send=payload=>{if(!dead)channel.send({id:frame.id,...payload});};
  try {
   if(frame.type==='verify-byte-only') {
    if(sequence!==1||worker.byteOnly!==true)throw Error('ROLE_UNKNOWN');
    await worker.confirmByteOnly(controller.signal);
    send({type:'byte-only-ready'});
   }else if(frame.type==='request') {
    if(current&&!settled)throw Error('ROLE_UNKNOWN');
    current=await worker.request(frame.descriptor,{body:frame.body,signal:controller.signal});settled=false;ended=false;
    if(typeof current.value==='string')send({type:'value',kind:'control',value:current.value});
    else{iterator=current.value?.body?.[Symbol.asyncIterator]?.();if(!iterator)throw Error('ROLE_UNKNOWN');send({type:'value',kind:'stream',value:current.value.metadataJSON});}
   }else if(frame.type==='next') {
    if(!iterator||ended||settled)throw Error('ROLE_UNKNOWN');const item=await iterator.next();
    if(item.done){ended=true;send({type:'chunk',done:true});}else{if(!(item.value instanceof Uint8Array)||item.value.length>65536)throw Error('ROLE_UNKNOWN');send({type:'chunk',done:false,body:item.value});}
   }else if(frame.type==='settle') {
    if(!current||settled||(iterator&&!ended))throw Error('ROLE_UNKNOWN');settled=true;
    const facts=await current.settle();iterator=undefined;send({type:'terminal',facts});
   }else throw Error('ROLE_UNKNOWN');
  }catch{send({type:'unknown'});stop();}
  finally{pending=false;}
 });
 return Object.freeze({close:stop});
}

// Only the trusted supervisor supplies channel. Binding is to this live private
// channel, RPC sequence and invocation; JSON facts cannot manufacture a channel.
export function bindRoleChannel(channel,onUnknown) {
 if(typeof channel?.send!=='function'||typeof channel?.on!=='function')throw Error('ROLE_UNKNOWN');
 let sequence=0,pending,dead=false,busy=false;
 const poison=()=>{if(dead)return;dead=true;onUnknown();pending?.reject(Error('ROLE_UNKNOWN'));pending=undefined;};
 channel.on('exit',poison);channel.on('disconnect',poison);channel.on('error',poison);
 channel.on('message',frame=>{
  if(dead)return;
  if(!pending||frame?.id!==pending.id||!['value','chunk','terminal','byte-only-ready'].includes(frame.type)){poison();return;}
  const wait=pending;pending=undefined;wait.resolve(frame);
 });
 const rpc=(type,payload={})=>new Promise((resolve,reject)=>{
  if(dead||pending||++sequence>2060){poison();reject(Error('ROLE_UNKNOWN'));return;}
  pending={id:sequence,resolve,reject};try{channel.send({id:sequence,type,...payload},error=>{if(error)poison();});}catch{poison();}
 });
 return Object.freeze({
  async confirmByteOnly() {
   const frame=await rpc('verify-byte-only');
   if(frame.type!=='byte-only-ready'){poison();throw Error('ROLE_UNKNOWN');}
  },
  async request(descriptor,{body}={}) {
   if(busy||dead){poison();throw Error('ROLE_UNKNOWN');}busy=true;
   const frame=await rpc('request',{descriptor,body});
   if(frame.type!=='value'||!['stream','control'].includes(frame.kind)||typeof frame.value!=='string'||Buffer.byteLength(frame.value)>8192){poison();throw Error('ROLE_UNKNOWN');}
   let settled=false,complete=frame.kind==='control';
   const value=frame.kind==='control'?frame.value:{metadataJSON:frame.value,body:(async function*(){try{for(;;){const item=await rpc('next');if(item.type!=='chunk'||typeof item.done!=='boolean')throw Error('ROLE_UNKNOWN');if(item.done){complete=true;break;}if(!(item.body instanceof Uint8Array)||item.body.length>65536)throw Error('ROLE_UNKNOWN');yield item.body;}}finally{if(!complete)poison();}})()};
   return Object.freeze({value,async settle(){if(settled||!complete){poison();throw Error('ROLE_UNKNOWN');}settled=true;const terminal=await rpc('settle');if(terminal.type!=='terminal'){poison();throw Error('ROLE_UNKNOWN');}busy=false;return terminal.facts;}});
  },
  close(){if(busy||pending)poison();else dead=true;}
 });
}
