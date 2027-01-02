// Call only INSIDE a separately supervised role process. Import has no IO.
// The owner bootstrap supplies just this role's credentials/clock/evidence; the
// parent receives only its private channel, never these functions or their values.
import {createAwsCapability} from './aws-sdk-provider.mjs';
import {decoded,context,digest} from './readback.mjs';
import {PROVIDER_SCHEMA} from './provider-schema.mjs';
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

export {bindRoleChannel} from './role-channel.mjs';
