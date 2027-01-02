import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { ATTEMPT_SCHEMA, OWNER_SCHEMA, PLAN_SCHEMA } from '../evidence-storage/contract.mjs';
import { createCustodyStore } from '../evidence-storage/custody-store.mjs';
import { createNftByteNetworkAdapter, inspectNftByteRuleset } from '../evidence-storage/nft-byte-network.mjs';
import { digest } from '../evidence-storage/readback.mjs';

const pin = char => char.repeat(64);
const json = JSON.stringify;
const names = ['tx_accepted','rx_accepted','tx_refused','rx_refused',
 'syn_accepted','syn_refused','outside_output','outside_input'];
function ruleset() {
 const family = 'inet', table = 'age70_trial';
 return { nftables:[
  { metainfo:{ json_schema_version:1 } },
  { table:{ family,name:table,handle:1 } },
  ...['tx_limit','rx_limit'].map((name,index)=>({quota:{
   family,table,name,handle:index+2,bytes:262144,used:0,inv:false,
  }})),
  ...names.map((name,index)=>({counter:{family,table,name,handle:index+4,bytes:0,packets:0}})),
  { chain:{family,table,name:'output',handle:12,type:'filter',hook:'output',prio:0,policy:'drop'} },
  { rule:{family,table,chain:'output',handle:13,expr:[
   {quota:'tx_limit'},{counter:'tx_accepted'},{accept:null},
  ]} },
 ]};
}
function counter(rules,name) {
 return rules.nftables.find(entry=>entry.counter?.name===name).counter;
}
function fill(schema) {
 if(schema==='digest')return pin('a');
 if(schema==='oid')return 'a'.repeat(40);
 if(schema==='integer')return 1;
 if(schema==='text')return 'fixture';
 if(Object.hasOwn(schema,'exact'))return schema.exact;
 return Object.fromEntries(Object.entries(schema).map(([key,value])=>[key,fill(value)]));
}
function fixture(t,{checkpoint}={}) {
 const root=mkdtempSync(join(tmpdir(),'age70-nft-receipt-'));
 t.after(()=>rmSync(root,{recursive:true,force:true}));
 const plan={...fill(PLAN_SCHEMA),key:'qualification/'+pin('a')+'.evidence',issuedMonotonicMs:100,
  originalDeadlineMonotonicMs:200};
 const binding={
  originalPlanDigest:digest(plan),policyDigest:pin('b'),maxTxBytes:262144,maxRxBytes:262144,
  maxConnectionAttempts:2,maxOpenConnections:1,dns:false,deadlineMonotonicMs:200,
 };
 const rules=ruleset(), ruleDigest=inspectNftByteRuleset(json(rules)).rulesetDigest;
 const approval={
  bindingDigest:digest(binding),policyDigest:binding.policyDigest,namespaceDigest:pin('c'),
  rulesetDigest:ruleDigest,maxTxBytes:262144,maxRxBytes:262144,
 };
 const state={
  bindingDigest:approval.bindingDigest,namespaceDigest:approval.namespaceDigest,activeConnections:0,connectionAttempts:0,
  sealed:false,isolated:true,rolesCanConfigure:false,
 };
 let now=101,bootDigest=plan.bootDigest;
 const options={
  root,identity:statSync(root),stage:'NETWORK',planJSON:json(plan),networkApproval:json(approval),
  networkClock:()=>({bootDigest,nowMonotonicMs:now}),
  checkpoint:point=>checkpoint?.(point,fault=>{
   if(fault==='boot')bootDigest=pin('f');
   else now=fault==='regression'?100:200;
  }),
  attemptJSON:json({...fill(ATTEMPT_SCHEMA),originalPlanDigest:binding.originalPlanDigest,
   attemptsUsed:0,attemptId:plan.attemptId,nonce:plan.nonce,originalIssuedMonotonicMs:100,
   originalDeadlineMonotonicMs:200}),
  ownerJSON:json({...fill(OWNER_SCHEMA),profileDigest:plan.profileDigest,endpoint:'https://fixture.invalid',
   bucket:plan.bucket,prefix:'qualification/'}),
 };
 const create=()=>createNftByteNetworkAdapter({
  approval:{...approval,attemptId:plan.attemptId,nonce:plan.nonce},
  namespace:{inspect:()=>state,readRuleset:()=>json(rules)},custody:createCustodyStore(options),
 });
 return {root,binding,rules,state,create};
}

function receiptFor(f,status) {
 return {version:1,originalPlanDigest:f.binding.originalPlanDigest,policyDigest:f.binding.policyDigest,
  bindingDigest:status.bindingDigest,socketAttempts:status.connectionAttempts,txBytes:status.txBytes,
  rxBytes:status.rxBytes,sealed:status.sealed,deadlineMonotonicMs:f.binding.deadlineMonotonicMs,
  remoteQualification:'UNPROVEN'};
}

test('sealed nftables counters are written once to independent network custody',async t=>{
 const f=fixture(t), adapter=f.create();
 assert.equal(await adapter.verifyNetworkEnforcement(f.binding),true);
 assert.equal((await adapter.networkSnapshot(f.binding)).connectionAttempts,0);
 for(const [name,bytes,packets] of [['tx_accepted',137266,17],['rx_accepted',138579,17],['syn_accepted',120,2]]){
  Object.assign(counter(f.rules,name),{bytes,packets});
 }
 f.state.connectionAttempts=2;
 const sample=await adapter.networkSnapshot(f.binding);
 assert.equal(sample.connectionAttempts,2);
 assert.equal(sample.refused,false);
 f.state.sealed=true;
 const final=await adapter.networkSnapshot(f.binding);
 const receipt=receiptFor(f,final);
 assert.equal(await adapter.persistNetworkReceipt(receipt,new AbortController().signal),true);
 assert.deepEqual(JSON.parse(readFileSync(join(f.root,'receipt.json'),'utf8')).result,{
  ...receipt,namespaceDigest:f.state.namespaceDigest,
  rulesetDigest:inspectNftByteRuleset(json(f.rules)).rulesetDigest,
  instanceDigest:inspectNftByteRuleset(json(f.rules)).instanceDigest,
 });
 await assert.rejects(adapter.persistNetworkReceipt(receipt),/NETWORK_UNKNOWN/);
 f.state.sealed=false;
 f.state.connectionAttempts=0;
 for(const name of names)Object.assign(counter(f.rules,name),{bytes:0,packets:0});
 await assert.rejects(f.create().verifyNetworkEnforcement(f.binding),/CUSTODY_UNKNOWN/);
});

test('late, cancelled or failed receipt writes do not grant acceptance or a second write',async t=>{
 for(const fault of ['late','cancelled','sync','boot','regression']){
  const f=fixture(t,{checkpoint(point,expire){
   if(point!=='file-sync:receipt.json')return;
   if(['late','boot','regression'].includes(fault))expire(fault);
   if(fault==='sync')throw Error('fixture sync ambiguity');
  }});
  const adapter=f.create();
  await adapter.verifyNetworkEnforcement(f.binding);
  f.state.sealed=true;
  const receipt=receiptFor(f,await adapter.networkSnapshot(f.binding));
  const signal=fault==='cancelled'?AbortSignal.abort():new AbortController().signal;
  await assert.rejects(adapter.persistNetworkReceipt(receipt,signal),/UNKNOWN/);
  await assert.rejects(adapter.persistNetworkReceipt(receipt,new AbortController().signal),/NETWORK_UNKNOWN/);
 }
});

test('nftables rule mutation, replacement and counter reset invalidate the adapter',async t=>{
 for(const mutate of [
  f=>{f.rules.nftables.find(x=>x.chain).chain.policy='accept';},
  f=>{counter(f.rules,'tx_accepted').handle+=100;},
  f=>{counter(f.rules,'tx_accepted').bytes=0;},
  f=>{f.state.namespaceDigest=pin('e');},
  f=>{f.state.connectionAttempts=1;},
 ]){
  const f=fixture(t),adapter=f.create();
  await adapter.verifyNetworkEnforcement(f.binding);
  Object.assign(counter(f.rules,'tx_accepted'),{packets:1,bytes:400});
  await adapter.networkSnapshot(f.binding);
  mutate(f);
  await assert.rejects(adapter.networkSnapshot(f.binding),/NETWORK_UNKNOWN/);
  await assert.rejects(adapter.persistNetworkReceipt({}),/NETWORK_UNKNOWN/);
 }
});

test('quota drops and excluded traffic are reported as refusals',async t=>{
 const f=fixture(t),adapter=f.create();
 await adapter.verifyNetworkEnforcement(f.binding);
 Object.assign(counter(f.rules,'outside_output'),{packets:1,bytes:40});
 assert.equal((await adapter.networkSnapshot(f.binding)).refused,true);
 f.state.sealed=true;
 await adapter.networkSnapshot(f.binding);
 await assert.rejects(adapter.persistNetworkReceipt({}),/NETWORK_UNKNOWN/);
});
