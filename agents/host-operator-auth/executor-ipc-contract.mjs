// Offline DATA frames only. No transport, endpoint discovery or execution.
import { types } from 'node:util';
import { verifyOwnerEvent } from './owner-event.mjs';
import { createAuthorizationAdapter } from './authorization.mjs';
import { createRevisionCompletionVerifier } from './revision-completion.mjs';
import { HostOperatorJournal } from '../scripts/host-operator-journal.mjs';
import { binding, descriptor, request, identity, digest, exact, bounded, identifier, hexadecimal, timestamp } from '../scripts/host-operator-protocol.mjs';

const VERSION=1, REQUEST='host-operator.executor-request', RESPONSE='host-operator.executor-response';
const denied=()=>{const e=Error('executor_ipc_contract_denied');e.code=e.message;e.stack=e.message;throw e;};
function own(v){
 if(!v||typeof v!=='object'||types.isProxy(v)||Object.getPrototypeOf(v)!==Object.prototype)denied();
 const p=Object.getOwnPropertyDescriptors(v),keys=Reflect.ownKeys(p);
 if(keys.length>32||keys.some(k=>typeof k!=='string'||!Object.hasOwn(p[k],'value')||!p[k].enumerable))denied();
 return Object.fromEntries(keys.map(k=>[k,p[k].value]));
}
function snapshot(v,depth=0,budget={nodes:0,bytes:0}){
 if(++budget.nodes>256||depth>8)denied();
 if(typeof v==='string'){if(!v.isWellFormed()||(budget.bytes+=Buffer.byteLength(v))>16384)denied();return v;}
 if(v===null||typeof v==='boolean'||(typeof v==='number'&&Number.isFinite(v)))return v;
 return Object.fromEntries(Object.entries(own(v)).map(([k,x])=>[k,snapshot(x,depth+1,budget)]));
}
function raw(text,limit){if(typeof text!=='string'||!text.isWellFormed()||!text.length||text.charCodeAt(0)===0xfeff||Buffer.byteLength(text)>limit)denied();return text;}
function wire(value,limit){bounded(value,limit);return JSON.stringify(value);}
function decode(text,limit){
 raw(text,limit);const v=snapshot(JSON.parse(text));
 // Compact JSON only: rejects duplicate/escaped duplicate keys and hidden whitespace.
 if(JSON.stringify(v)!==text)denied();return v;
}
function freeze(v){if(v&&typeof v==='object'){for(const x of Object.values(v))freeze(x);Object.freeze(v);}return v;}
function unknown(code,i){return freeze({status:'UNKNOWN',code,intentId:i.intentId,intentDigest:digest(i)});}
function checkIntent(i,r,source){
 const d=descriptor(r,source);
 if(d.operationId!=='status.revision'||d.privilege!=='read_only'||d.timeoutMs!==5000||d.outputBytes!==4096||d.userActionId!==null)denied();
 exact(i,['version','intentId','requestHash','descriptorDigest','step','sequence','createdAt','deadline','payload']);
 identifier(i.intentId);timestamp(i.createdAt);timestamp(i.deadline);exact(i.payload,['descriptor']);
 if(i.version!==1||i.step!=='execution'||i.sequence!==0||i.requestHash!==digest(r)||i.descriptorDigest!==digest(d)||
    i.deadline!==i.createdAt+5000||digest(i.payload.descriptor)!==digest(d))denied();
 return d;
}
export function createExecutorIpcContract(options){
 try{
  const c=own(options),keys=['source','ownerPubkey','requesterId','mentionPubkey','targetPubkey','channelId','threadId','currentJob','resolveEvent','resolveCompletion','authorityId','journal','clock'];
  const supervised=Object.hasOwn(c,'supervised')?{supervised:snapshot(c.supervised)}:{};
  exact(c,[...keys,...Object.keys(supervised)]);
  if(types.isProxy(c.journal)||!(c.journal instanceof HostOperatorJournal)||typeof c.clock!=='function')denied();
  const source=freeze(binding(snapshot(c.source))),context=freeze(Object.fromEntries(['ownerPubkey','requesterId','mentionPubkey','targetPubkey','channelId','threadId'].map(k=>[k,c[k]])));
  for(const k of ['ownerPubkey','mentionPubkey','targetPubkey','threadId'])hexadecimal(context[k]);
  identifier(context.requesterId);identifier(c.authorityId);
  const journal=c.journal;let previous=-1,busy=false;
  const clock=()=>{const now=c.clock();timestamp(now);if(now<previous)denied();previous=now;return now;};
  const authorize=createAuthorizationAdapter({...context,source,currentJob:c.currentJob,resolveEvent:c.resolveEvent,clock});
  const verify=createRevisionCompletionVerifier({source,authorityId:c.authorityId,resolveCompletion:c.resolveCompletion,clock,...supervised});
  const frameRequest=f=>{
   exact(f,['version','type','request','identity','intent','intentDigest','expiresAt']);
   const r=request(f.request),who=identity(f.identity);timestamp(f.expiresAt);hexadecimal(f.intentDigest);checkIntent(f.intent,r,source);
   if(f.version!==VERSION||f.type!==REQUEST||f.intentDigest!==digest(f.intent)||f.expiresAt!==f.intent.deadline||
      f.expiresAt<=f.intent.createdAt||who.kind!=='owner_event'||who.role!=='owner'||who.ownerPubkey!==context.ownerPubkey||
      who.requesterId!==context.requesterId||who.mentionPubkey!==context.mentionPubkey||who.eventId!==r.authorizationEventId||
      r.channelId!==context.channelId||r.threadId!==context.threadId)denied();
   return r;
  };
  const guard=fn=>(...args)=>{if(busy)denied();busy=true;try{return fn(...args);}catch{denied();}finally{busy=false;}};
  return Object.freeze({
   prepare:guard((...args)=>{
    if(args.length!==2)denied();const event=raw(args[0],16384),locator=snapshot(args[1]);
    exact(locator,['intentId','intentDigest']);identifier(locator.intentId);hexadecimal(locator.intentDigest);const now=clock();
    const proof=verifyOwnerEvent(event,{...context,source,now}),r=proof.request,d=descriptor(r,source);
    const a=authorize(r,d),who=identity(Object.fromEntries(['requesterId','role','kind','eventId','signerPubkey','ownerPubkey','mentionPubkey'].map(k=>[k,a[k]])));
    let plan;try{plan=snapshot(journal.inspectPendingExecution(r,locator));}catch{return freeze({status:'UNKNOWN',code:'pending_unconfirmed'});}bounded(plan,8192);
    checkIntent(plan.intent,r,source);
    if(plan.intentDigest!==digest(plan.intent)||plan.intent.createdAt>clock())denied();
    const expiresAt=plan.intent.deadline;
    if(proof.expiresAt<expiresAt||a.expiresAt<expiresAt)return unknown('authorization_window',plan.intent);
    if(clock()>=expiresAt)return unknown('expired',plan.intent);
    const value={version:VERSION,type:REQUEST,request:r,identity:who,intent:plan.intent,intentDigest:plan.intentDigest,expiresAt};
    frameRequest(value);return freeze({status:'request',frame:wire(value,16384)});
   }),
   accept:guard((...args)=>{
    if(args.length!==2)denied();
    // Detach BOTH frames before any clock/provider/journal callback.
    const response=decode(args[0],8192),f=decode(args[1],16384),r=frameRequest(f),i=f.intent;
    exact(response,['version','type','intentId','intentDigest','requestHash','status','evidence']);
    if(response.version!==VERSION||response.type!==RESPONSE||response.intentId!==i.intentId||response.intentDigest!==digest(i)||response.requestHash!==digest(r))denied();
    if(!['terminal','pending','timeout','cancelled','expired','unknown'].includes(response.status))denied();
    if(response.status!=='terminal'&&response.evidence!==null)denied();
    if(response.status==='terminal'){exact(response.evidence,['ref','digest']);identifier(response.evidence.ref);hexadecimal(response.evidence.digest);}
    let checkedAt;try{checkedAt=clock();}catch{return unknown('clock_unconfirmed',i);}
    if(checkedAt>=f.expiresAt)return unknown('expired',i);
    if(response.status!=='terminal')return unknown(response.status,i);
    try{
     // The wire cannot supply proof or a generic receipt: independent resolution only.
     const a=authorize(r,descriptor(r,source));
     if(f.expiresAt>a.expiresAt)return unknown('authorization_window',i);
     const pending=snapshot(journal.inspectPendingExecution(r,{intentId:i.intentId,intentDigest:digest(i)}));
     if(digest(pending.intent)!==digest(i))return unknown('pending_unconfirmed',i);
     const receipt=verify(response.evidence,i,{request:r,identity:f.identity});
     if(clock()>=f.expiresAt)return unknown('expired',i);
     const recorded=snapshot(journal.record(r,response.evidence));
     if(recorded.status!=='recorded')return unknown('journal_unconfirmed',i);
     // Persistence/verification may consume the remaining deadline. Keep its receipt.
     if(clock()>=f.expiresAt)return unknown('expired',i);
     return freeze({status:receipt.outcome,receipt});
    }catch{return unknown('terminal_unconfirmed',i);}
   })
  });
 }catch{denied();}
}
