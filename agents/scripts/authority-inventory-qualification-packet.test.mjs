import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createHash } from 'node:crypto';
import { FIXED } from './authority-inventory-preflight.mjs';
import { QUALIFICATION_PLAN as PLAN, QUALIFICATION_SCHEMA as SCHEMA, validateQualificationPacket as validate } from './authority-inventory-qualification-packet.mjs';
const json = JSON.stringify;
const canonical = v => JSON.stringify(v && typeof v === 'object' ? Array.isArray(v) ? v.map(x => JSON.parse(canonical(x))) : Object.fromEntries(Object.keys(v).sort().map(k => [k, JSON.parse(canonical(v[k]))])) : v);
const hash = v => createHash('sha256').update(canonical(v)).digest('hex');
const pin = c => c.repeat(64);
function fill(s) {
 if(s==='digest')return pin('a'); if(s==='integer')return 1;
 if(Object.hasOwn(s,'exact'))return structuredClone(s.exact);
 if(s.tuple)return s.tuple.map(fill);
 return Object.fromEntries(Object.entries(s).map(([k,v])=>[k,fill(v)]));
}
// Recompute integrity fields after semantic mutation, while keeping the original
// issued/deadline/attempt authority fixed. This isolates specific refusal codes.
function rebind(f) {
 const { p, a } = f;
 const binding = hash({ plan: PLAN, context: p.context, timing: p.timing, attempt: p.attempt });
 p.evidence.forEach(e => e.bindingDigest = binding);
 const transcript = hash(p.evidence);
 p.receipt = { bindingDigest: binding, transcriptDigest: transcript, sinkDigest: p.context.sink.identityDigest, retentionUntilEpochMs: p.context.sink.retentionUntilEpochMs, independentReaderDigest: p.context.sink.independentReaderDigest, uploaderIdentityDigest: p.context.sink.uploaderIdentityDigest, verifierDigest: p.context.sink.receiptVerifierDigest, objectVersionDigest: pin('c') };
 Object.assign(a, { originalPacketDigest: hash(p), bindingDigest: binding, transcriptDigest: transcript, receiptDigest: hash(p.receipt) }); return f;
}
function fixture() {
 const p=fill(SCHEMA);p.timing={issuedMonotonicMs:100,deadlineMonotonicMs:60100,expiresMonotonicMs:60100};
 p.context.sink.retentionUntilEpochMs=999999;p.context.sink.independentReaderDigest=pin('b');
 p.evidence.forEach((e,i)=>{e.sequence=i;e.stdoutBytes=1;e.stderrBytes=0;});
 const a={version:1,source:structuredClone(PLAN.source),originalPacketDigest:pin('a'),bindingDigest:pin('a'),transcriptDigest:pin('a'),receiptDigest:pin('a'),hostDigest:p.context.hostDigest,bootDigest:p.context.bootDigest,sessionDigest:p.context.sessionDigest,nonce:p.context.nonce,issuedMonotonicMs:100,originalDeadlineMonotonicMs:60100,attemptsUsed:0};
 return rebind({p,a,clock:{monotonicMs:101,epochMs:1000,bootDigest:p.context.bootDigest}});
}
const run = f => validate(json(f.p),json(f.a),json(f.clock));
function codes(f,expected) { const r=run(f);assert.equal(r.packetReadiness,'BLOCKED');assert.deepEqual(r.errors.map(e=>e.code),expected);assert.equal(r.executionAuthorized,false);return r; }
test('six exact ordinary tuples, paths, fields, N+1 bytes and immutable budgets are fixed',()=>{
 assert.deepEqual(PLAN.observations.map(o=>o.argv),[
 ['/usr/bin/head','-c','257','--','/proc/sys/kernel/hostname'],['/usr/bin/head','-c','65','--','/proc/sys/kernel/random/boot_id'],['/usr/bin/head','-c','4097','--','/proc/self/cgroup'],['/usr/bin/head','-c','16385','--','/proc/self/mountinfo'],['/usr/bin/head','-c','4097','--','/sys/fs/cgroup/cgroup.controllers'],['/usr/bin/systemctl','--version']]);
 assert.deepEqual(PLAN.observations.map(o=>o.maxBytes),[256,64,4096,16384,4096,8192]);
 for(const o of PLAN.observations){assert.equal(o.maxInvocations,1);assert.equal(o.privilege,'ordinary');assert.equal(o.effects,'read_only');assert(o.fields.length);}
 for(const [k,v]of Object.entries(FIXED.limits))assert.equal(PLAN.budget[k],v);
 assert.equal(PLAN.budget.maxInvocations,6);assert.deepEqual(PLAN.ownerSudoObservations,[]);assert.equal(PLAN.b1PlanRef.commandCount,8);assert.equal(PLAN.b1PlanRef.relationship,'SEPARATE_PLAN_NOT_MERGED');assert(Object.isFrozen(PLAN.observations[0].argv));
});
test('complete synthetic packet never becomes host proof or execution authorization',()=>{
 const f=fixture(),before=json(f),r=run(f);assert.deepEqual(r.errors,[]);assert.equal(r.packetReadiness,'COMPLETE_UNVERIFIED');assert.equal(r.verdict,'BLOCKED');assert.equal(r.executionAuthorized,false);assert.equal(json(f),before);assert(Object.isFrozen(r.errors));assert.deepEqual(run(f),r);
});
test('UNKNOWN template reports all missing context, timing and evidence together',()=>{
 const raw=fs.readFileSync(new URL('../tests/host-operator/authority-inventory-qualification-packet.json',import.meta.url),'utf8');const f=fixture();const r=validate(raw,json(f.a),json(f.clock));
 for(const suffix of ['runnerArtifactDigest','runnerClosureDigest','watchdogProofDigest','resourceDomainDigest','accountingProofDigest','unitDigest','sink.identityDigest','sink.uploaderCustodyDigest','sink.independentReaderDigest'])assert(r.errors.some(e=>e.path.endsWith(suffix)));
 for(let i=0;i<6;i++)assert(r.errors.some(e=>e.path.startsWith('packet.evidence['+i+']')));assert(r.errors.length>50);assert.equal(r.executionAuthorized,false);
});
test('raw JSON duplicate/escaped-duplicate/extra/missing and input bounds rejected without value echoes',()=>{
 const f=fixture();for(const raw of ['{"version":1,"version":1}','{"version":1,"\\u0076ersion":1}',' '.repeat(65537),'['.repeat(14)+']'.repeat(14)])assert.equal(validate(raw,json(f.a),json(f.clock)).errors[0].code,'INVALID_JSON_OR_INPUT_BOUND');
 f.p.secret='DO_NOT_ECHO';const r=codes(f,['UNKNOWN_PROPERTY']);assert(!json(r).includes('DO_NOT_ECHO'));delete f.p.secret;delete f.p.context;assert(run(f).errors.length>10);
 let calls=0;validate(new Proxy({}, {get(){calls++;throw Error();}}),json(f.a),json(f.clock));assert.equal(calls,0);
});
test('argv/order/path/fields/N+1/count/sudo/budget/retry/B1-merging mutations reject exact contract',()=>{
 for(const change of [p=>p.observations[0].argv[2]='256',p=>p.observations.reverse(),p=>p.observations[0].readPath='/etc/passwd',p=>p.observations[0].fields.push('secret'),p=>p.observations[0].sentinelBytes=256,p=>p.observations[0].maxInvocations=2,p=>p.observations.push(p.observations[0]),p=>p.ownerSudoObservations.push({argv:['sudo']}),p=>p.budget.retry=true,p=>p.budget.resume=true,p=>p.budget.cpu_seconds_total=2,p=>p.b1PlanRef.commandCount=14,p=>p.executionAuthorized=true,p=>p.verdict='READY']) {const f=fixture();change(f.p);rebind(f);codes(f,['FIXED_CONTRACT_MISMATCH']);}
});
test('N+1 stdout and combined stdout/stderr overflow rejected after recomputing ALL anchors',()=>{
 for(let i=0;i<6;i++){
  const f=fixture();f.p.evidence[i].stdoutBytes=PLAN.observations[i].maxBytes;rebind(f);assert.deepEqual(run(f).errors,[]);
  f.p.evidence[i].stderrBytes=1;rebind(f);codes(f,['OUTPUT_OVERFLOW_OR_SENTINEL']);
  f.p.evidence[i].stdoutBytes=PLAN.observations[i].maxBytes+1;f.p.evidence[i].stderrBytes=0;rebind(f);codes(f,['OUTPUT_OVERFLOW_OR_SENTINEL']);
 }
});
test('deadline renewal and over-budget windows produce specific semantic codes despite recomputed packet digest',()=>{
 const f=fixture();f.p.timing.deadlineMonotonicMs++;f.p.timing.issuedMonotonicMs++;rebind(f);codes(f,['ORIGINAL_DEADLINE_RENEWED']);
 const g=fixture();g.p.timing.deadlineMonotonicMs++;g.a.originalDeadlineMonotonicMs++;rebind(g);codes(g,['WALL_BUDGET_MISMATCH']);
});
test('expiry equality/regression/clock boot and anchor identity remain fail closed',()=>{
 for(const [change,code]of [[f=>f.clock.monotonicMs=60100,'EXPIRED_OR_CLOCK_MISMATCH'],[f=>f.clock.monotonicMs=99,'EXPIRED_OR_CLOCK_MISMATCH'],[f=>f.clock.bootDigest=pin('f'),'CLOCK_BOOT_MISMATCH'],[f=>f.a.nonce=pin('f'),'IDENTITY_MISMATCH'],[f=>f.clock.epochMs=999999,'RETENTION_EXPIRED']]){const f=fixture();change(f);rebind(f);codes(f,[code]);}
});
test('evidence order/binding/transcript and receipt tamper have independent refusal codes',()=>{
 const f=fixture();f.p.evidence[1].sequence=0;rebind(f);codes(f,['EVIDENCE_ORDER_MISMATCH']);
 const g=fixture();g.p.evidence[0].bindingDigest=pin('f');g.a.originalPacketDigest=hash(g.p);g.a.transcriptDigest=hash(g.p.evidence);g.p.receipt.transcriptDigest=g.a.transcriptDigest;g.a.receiptDigest=hash(g.p.receipt);g.a.originalPacketDigest=hash(g.p);codes(g,['EVIDENCE_BINDING_MISMATCH']);
 const h=fixture();h.p.evidence[0].outputDigest=pin('f');h.a.originalPacketDigest=hash(h.p);codes(h,['TRANSCRIPT_MISMATCH','RECEIPT_MISMATCH']);
 const j=fixture();j.p.receipt.sinkDigest=pin('f');j.a.receiptDigest=hash(j.p.receipt);j.a.originalPacketDigest=hash(j.p);codes(j,['RECEIPT_MISMATCH']);
 const k=fixture();k.a.receiptDigest=pin('f');codes(k,['ORIGINAL_RECEIPT_MISMATCH']);
});
test('independent reader requirement persists after recomputing all evidence bindings',()=>{const f=fixture();f.p.context.sink.independentReaderDigest=f.p.context.sink.uploaderIdentityDigest;rebind(f);codes(f,['READER_NOT_INDEPENDENT']);});
test('used attempts, failures, truncation, unsafe counts and source substitutions cannot pass',()=>{
 for(const change of [f=>f.a.attemptsUsed=1,f=>f.p.attempt.number=2,f=>f.p.evidence[0].truncated=true,f=>f.p.evidence[0].exitCode=1,f=>f.p.evidence[0].signal='SIGKILL',f=>f.p.source.tree='f'.repeat(40)]){const f=fixture();change(f);rebind(f);codes(f,['FIXED_CONTRACT_MISMATCH']);}
 for(const n of [-1,1.5,Number.MAX_SAFE_INTEGER+1]){const f=fixture();f.p.evidence[0].stdoutBytes=n;rebind(f);codes(f,['INVALID_INTEGER']);}
});
test('pure module has no IO/process/network/time/environment discovery or CLI',()=>{
 const src=fs.readFileSync(new URL('./authority-inventory-qualification-packet.mjs',import.meta.url),'utf8');assert(!/from ['"]node:(fs|child_process|net|http|https|os)['"]|process\.|Date\.|performance\.|fetch\(|console\./.test(src));
});
