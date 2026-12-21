import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createHash } from 'node:crypto';
import { LIMITS, PROFILE_SCHEMA, PLAN_SCHEMA, ACK_SCHEMA, READBACK_SCHEMA, parseContractJSON, validateStoragePolicy, validateStorageReceipt } from '../evidence-storage/contract.mjs';
const json = JSON.stringify, pin = c => c.repeat(64);
const canonical = v => JSON.stringify(v && typeof v === 'object' ? Array.isArray(v) ? v.map(x => JSON.parse(canonical(x))) : Object.fromEntries(Object.keys(v).sort().map(k => [k, JSON.parse(canonical(v[k]))])) : v);
const hash = v => createHash('sha256').update(canonical(v)).digest('hex');
function filled(s) {
 if (s === 'integer') return 1; if (s === 'digest') return pin('a'); if (s === 'oid') return 'a'.repeat(40); if (s === 'text') return 'synthetic';
 if (Object.hasOwn(s, 'exact')) return structuredClone(s.exact); if (s.oneOf) return s.oneOf[0];
 return Object.fromEntries(Object.entries(s).map(([k,v]) => [k,filled(v)]));
}
function bindPolicy(f) {
 const p=f.p;f.owner={version:2,profileDigest:hash(p),endpoint:p.endpoint,bucket:p.bucket,prefix:p.prefix,caDigest:p.tls.approvedCaDigest,uploaderPrincipalDigest:p.uploader.principalDigest,uploaderCustodyDigest:p.uploader.custodyDigest,readerPrincipalDigest:p.reader.principalDigest,readerCustodyDigest:p.reader.custodyDigest,originalValidityEpochMs:p.validUntilEpochMs};return f;
}
function bindPlan(f) {
 const {p,plan}=f, d=hash(plan);
 f.attempt={version:2,originalPlanDigest:d,attemptId:plan.attemptId,nonce:plan.nonce,bootDigest:plan.bootDigest,originalIssuedEpochMs:plan.issuedEpochMs,originalIssuedMonotonicMs:plan.issuedMonotonicMs,originalDeadlineMonotonicMs:plan.originalDeadlineMonotonicMs,attemptsUsed:0};
 f.ack={...filled(ACK_SCHEMA),originalPlanDigest:d,profileDigest:hash(p),attemptId:plan.attemptId,principalDigest:p.uploader.principalDigest,custodyDigest:p.uploader.custodyDigest,bucket:plan.bucket,key:plan.key,versionId:'synthetic-version-1',streamedBytes:plan.expectedBytes,streamedSha256:plan.expectedSha256};
 f.readback={...filled(READBACK_SCHEMA),originalPlanDigest:d,profileDigest:hash(p),attemptId:plan.attemptId,principalDigest:p.reader.principalDigest,custodyDigest:p.reader.custodyDigest,bucket:plan.bucket,key:plan.key,versionId:'synthetic-version-1',bytes:plan.expectedBytes,sha256:plan.expectedSha256,mode:'COMPLIANCE',retainUntilEpochMs:100000+31*86400000,creationUpperBoundEpochMs:100000,creationEvidenceDigest:p.retention.creationEvidenceDigest,observedEpochMs:f.clock.nowEpochMs};return f;
}
function fixture() {
 const p=filled(PROFILE_SCHEMA);p.endpoint='https://evidence.example.invalid';p.bucket='agent-orchestration-evidence';p.prefix='synthetic/';p.retention.minimumDays=30;p.stream={...p.stream,maximumBytes:131072,memoryBytes:67108864,deadlineMs:60000};p.validUntilEpochMs=9000000000;p.reader.principalDigest=pin('b');p.reader.custodyDigest=pin('c');p.observer.principalDigest=pin('b');p.observer.custodyDigest=pin('c');
 const f={p,clock:{nowEpochMs:100000,timeEvidenceDigest:pin('a'),nowMonotonicMs:101,bootDigest:pin('d')}};bindPolicy(f);
 f.plan={...filled(PLAN_SCHEMA),profileDigest:hash(p),attemptId:pin('e'),nonce:pin('f'),bootDigest:f.clock.bootDigest,bucket:p.bucket,key:p.prefix+pin('e')+'.evidence',expectedBytes:6,expectedSha256:createHash('sha256').update('abcdef').digest('hex'),issuedEpochMs:99999,issuedMonotonicMs:100,originalDeadlineMonotonicMs:60100};return bindPlan(f);
}
const policy=f=>validateStoragePolicy(json(f.p),json(f.owner),json(f.clock));
const receipt=f=>validateStorageReceipt(...[f.p,f.owner,f.plan,f.attempt,f.ack,f.readback,f.clock].map(json));
function has(r,code){assert(r.errors.some(e=>e.code===code),json(r.errors));assert.equal(r.consistency,'UNKNOWN_NONACCEPTANCE');assert.equal(r.executionAuthorized,false);assert.equal(r.safeToResend,false);}
test('pre-upload policy is independent of future upload receipts; complete synthetic proof never authorizes',()=>{
 const f=fixture(),before=json(f);assert.deepEqual(policy(f).errors,[]);assert.deepEqual(receipt(f).errors,[]);
 for(const r of [policy(f),receipt(f)]){assert.equal(r.consistency,'MATCHED_UNVERIFIED');assert.equal(r.executionAuthorized,false);assert.equal(r.remoteQualification,'UNPROVEN');assert.equal(r.safeToResend,false);assert(Object.isFrozen(r.errors));}
 assert.equal(json(f),before);assert.deepEqual(receipt(f),receipt(f));
});
test('inert example has no endpoint/CA/principal selection and reports ALL required UNKNOWNs',()=>{
 const raw=fs.readFileSync(new URL('../evidence-storage/profile.example.json',import.meta.url),'utf8'),f=fixture(),r=validateStoragePolicy(raw,json(f.owner),json(f.clock));
 for(const path of ['profile.endpoint','profile.prefix','profile.tls.approvedCaDigest','profile.uploader.principalDigest','profile.reader.custodyDigest','profile.retention.defaultConfigEvidenceDigest'])assert(r.errors.some(e=>e.path===path));assert(r.errors.length>15);assert.equal(r.executionAuthorized,false);
});
test('strict parser rejects duplicate/escaped duplicate fields, malformed/bounded input, getters and proxies',()=>{
 for(const raw of ['{"a":1,"a":2}','{"a":1,"\\u0061":2}','{"a":{"k":1,"k":2}}','[1,]','{} null','1e999','"\\ud800"','['.repeat(12)+']'.repeat(12),' '.repeat(LIMITS.jsonBytes+1),json('a'.repeat(2049)),'['+'0,'.repeat(1024)+'0]'])assert.throws(()=>parseContractJSON(raw));
 let calls=0;assert.throws(()=>parseContractJSON(new Proxy({}, {get(){calls++;throw Error();}})));assert.equal(calls,0);assert.equal(parseContractJSON('{"__proto__":1}').__proto__,1);
 const f=fixture();has(validateStoragePolicy('{"version":1,"version":1}',json(f.owner),json(f.clock)),'INVALID_JSON_OR_BOUND');
});
test('HTTPS canonical endpoint rejects insecure/redirect/token/userinfo/path/encoded/traversal forms even with recomputed owner anchor',()=>{
 for(const endpoint of ['http://example.invalid','https://u:p@example.invalid','https://example.invalid?token=x','https://example.invalid/#x','https://example.invalid/path','https://example.invalid/../','https://example.invalid/%2e%2e','https://example.invalid\\evil','https://example.invalid/','https://EXAMPLE.invalid']){const f=fixture();f.p.endpoint=endpoint;bindPolicy(f);has(policy(f),'HTTPS_CANONICAL_ORIGIN_REQUIRED');}
});
test('TLS certificate/hostname verification, no redirects/HTTP fallback and closed fields are mandatory',()=>{
 for(const change of [p=>p.tls.verifyCertificate=false,p=>p.tls.verifyHostname=false,p=>p.tls.redirects=true,p=>p.tls.httpFallback=true]){const f=fixture();change(f.p);bindPolicy(f);has(policy(f),'FORBIDDEN_POLICY_EXPANSION');}
 const f=fixture();f.p.credentials='DO_NOT_ECHO';bindPolicy(f);const r=policy(f);has(r,'UNKNOWN_PROPERTY');assert(!json(r).includes('DO_NOT_ECHO'));
});
test('bucket/prefix traversal and wildcard/encoding attacks refuse after recomputing owner anchor',()=>{
 for(const prefix of ['../','a/../','/a/','a//','a/%2f/','a\\b/','a/*/','a?x/','no-trailing-slash']){const f=fixture();f.p.prefix=prefix;bindPolicy(f);has(policy(f),'INVALID_PREFIX');}
 for(const bucket of ['*','BadBucket','ab','a.b','bucket/else']){const f=fixture();f.p.bucket=bucket;bindPolicy(f);has(policy(f),'INVALID_BUCKET');}
});
test('owner endpoint/prefix/CA/custody substitution is distinct from lexical policy validity',()=>{
 for(const change of [p=>p.endpoint='https://other.example.invalid',p=>p.prefix='other/',p=>p.tls.approvedCaDigest=pin('f'),p=>p.reader.custodyDigest=pin('f')]){const f=fixture();change(f.p);has(policy(f),'OWNER_POLICY_MISMATCH');}
 const f=fixture();f.owner.profileDigest=pin('f');has(policy(f),'OWNER_PROFILE_MISMATCH');
});
test('minimal exact actions/resources reject deletes/bypass/admin/wildcards/extra operations',()=>{
 for(const action of ['s3:DeleteObject','s3:DeleteObjectVersion','s3:BypassGovernanceRetention','s3:PutObjectRetention','s3:PutBucketPolicy','s3:*','*','s3:ListBucket']){const f=fixture();f.p.uploader.actions.push(action);bindPolicy(f);has(policy(f),'FORBIDDEN_POLICY_EXPANSION');}
 for(const change of [p=>p.uploader.resource='*',p=>p.reader.adminAccess=true,p=>p.uploader.rootAccess=true,p=>p.observer.resource='ALL_BUCKETS']){const f=fixture();change(f.p);bindPolicy(f);has(policy(f),'FORBIDDEN_POLICY_EXPANSION');}
});
test('reader independence requires different principal AND credential custodian, not labels',()=>{
 for(const field of ['principalDigest','custodyDigest']){const f=fixture();f.p.reader[field]=f.p.uploader[field];bindPolicy(f);has(policy(f),'INDEPENDENT_CUSTODY_REQUIRED');}
 const f=fixture();f.p.observer.custodyDigest=f.p.uploader.custodyDigest;bindPolicy(f);has(policy(f),'INDEPENDENT_CUSTODY_REQUIRED');
});
test('COMPLIANCE >=30days, finite stream bounds and exact no-retry protocol mandatory',()=>{
 for(const days of [0,29,36501]){const f=fixture();f.p.retention.minimumDays=days;bindPolicy(f);has(policy(f),'RETENTION_MINIMUM_30_DAYS');}
 for(const change of [p=>p.retention.mode='GOVERNANCE',p=>p.stream.retry=true,p=>p.stream.resume=true,p=>p.stream.localRawSpool=true,p=>p.stream.multipart=true,p=>p.stream.copy=true,p=>p.stream.overwrite=true,p=>p.stream.listing=true,p=>p.stream.conditionalCreate='NONE',p=>p.stream.maxAttempts=2]){const f=fixture();change(f.p);bindPolicy(f);has(policy(f),'FORBIDDEN_POLICY_EXPANSION');}
 for(const change of [p=>p.stream.maximumBytes=0,p=>p.stream.maximumBytes=4194305,p=>p.stream.memoryBytes=67108865,p=>p.stream.deadlineMs=60001]){const f=fixture();change(f.p);bindPolicy(f);has(policy(f),'FINITE_LIMITS_REQUIRED');}
});
test('single derived object key and expected bounded bytes cannot expand bucket/prefix/object scope',()=>{
 for(const key of ['other/'+pin('e')+'.evidence','synthetic/../object','synthetic/%2e%2e/object','synthetic/other.evidence']){const f=fixture();f.plan.key=key;bindPlan(f);has(receipt(f),'EXACT_APPROVED_KEY_REQUIRED');}
 const f=fixture();f.plan.expectedBytes=f.p.stream.maximumBytes+1;bindPlan(f);has(receipt(f),'STREAM_LIMIT_EXCEEDED');
});
test('immutable original plan/attempt and deadlines prevent receipt substitution/renewal',()=>{
 const f=fixture();f.plan.expectedSha256=pin('f');has(receipt(f),'ORIGINAL_PLAN_MISMATCH');
 const g=fixture();g.plan.originalDeadlineMonotonicMs++;const original=g.attempt.originalDeadlineMonotonicMs;bindPlan(g);g.attempt.originalDeadlineMonotonicMs=original;has(receipt(g),'ORIGINAL_ATTEMPT_RENEWED_OR_MISMATCH');
 const h=fixture();h.attempt.attemptsUsed=1;has(receipt(h),'FORBIDDEN_POLICY_EXPANSION');
 const j=fixture();j.plan.originalDeadlineMonotonicMs=60101;bindPlan(j);has(receipt(j),'DEADLINE_EXPIRED_OR_RENEWED');
});
test('ACK and independent exact-version body/retention readback must both agree',()=>{
 for(const change of [f=>f.readback.versionId='other-version',f=>f.readback.bytes++,f=>f.readback.sha256=pin('f'),f=>f.ack.streamedBytes--,f=>f.ack.streamedSha256=pin('f'),f=>f.readback.mode='GOVERNANCE',f=>f.readback.retainUntilEpochMs=1,f=>f.readback.principalDigest=f.p.uploader.principalDigest]){const f=fixture();change(f);assert(receipt(f).errors.length>0);}
 const f=fixture();f.readback.versionId='null';has(receipt(f),'EXACT_VERSION_REQUIRED');
 const g=fixture();g.readback.getMethod='HEAD';has(receipt(g),'FORBIDDEN_POLICY_EXPANSION');
 const h=fixture();h.readback.ETag=h.plan.expectedSha256;has(receipt(h),'UNKNOWN_PROPERTY');
});
test('lost reply/partial stream/failed readback remain UNKNOWN and NEVER infer safe resend',()=>{
 for(const outcome of ['LOST_REPLY','PARTIAL','FAILED','UNKNOWN']){const f=fixture();f.ack.outcome=outcome;has(receipt(f),'UPLOAD_OUTCOME_UNKNOWN_NO_RESEND');}
 for(const outcome of ['PARTIAL','FAILED','UNKNOWN']){const f=fixture();f.readback.outcome=outcome;has(receipt(f),'READBACK_UNKNOWN_NO_RESEND');}
 const f=fixture();f.ack.completeBody=false;has(receipt(f),'FORBIDDEN_POLICY_EXPANSION');
 const g=fixture();g.readback.versionId=null;has(receipt(g),'MISSING_OR_UNKNOWN');
});
test('clock/expiry and exact-version remaining retention failures are independent of original hash checks',()=>{
 for(const change of [f=>f.clock.nowMonotonicMs=60100,f=>f.clock.nowMonotonicMs=99,f=>f.clock.nowEpochMs=99998]){const f=fixture();change(f);has(receipt(f),'DEADLINE_EXPIRED_OR_RENEWED');}
 const f=fixture();f.clock.bootDigest=pin('f');has(receipt(f),'CLOCK_BOOT_MISMATCH');
 const g=fixture();g.readback.retainUntilEpochMs=g.readback.creationUpperBoundEpochMs+30*86400000-1;has(receipt(g),'INSUFFICIENT_CREATION_RETENTION_OR_EXPIRED');
 const h=fixture();h.clock.nowEpochMs=h.p.validUntilEpochMs;has(policy(h),'POLICY_EXPIRED');
 const j=fixture();j.readback.observedEpochMs=j.clock.nowEpochMs+1;has(receipt(j),'READBACK_CLOCK_MISMATCH');
});
test('unsafe/missing/extra evidence rejected; inputs immutable and malformed receipt values never echoed',()=>{
 const f=fixture();delete f.readback.sha256;f.ack.credential='DO_NOT_ECHO';const r=receipt(f);has(r,'MISSING_OR_UNKNOWN');assert(r.errors.some(e=>e.code==='UNKNOWN_PROPERTY'));assert(!json(r).includes('DO_NOT_ECHO'));
 for(const n of [-1,0.5,Number.MAX_SAFE_INTEGER+1]){const g=fixture();g.plan.expectedBytes=n;has(receipt(g),'INVALID_INTEGER');}
});
test('contract has no storage client, process/IO/clock/environment/network discovery or registration',()=>{
 const src=fs.readFileSync(new URL('../evidence-storage/contract.mjs',import.meta.url),'utf8');assert(!/from ['"]node:(fs|child_process|net|http|https|os)['"]|process\.|Date\.|performance\.|fetch\(|console\./.test(src));
 assert.deepEqual([...src.matchAll(/import .* from ['"]([^'"]+)/g)].map(x=>x[1]),['node:crypto']);
});

test('v2 creation-upper-bound retention permits less than30days remaining but never expiry/unknown time or v1 mixing',()=>{
 const f=fixture();f.readback.retainUntilEpochMs=100000+30*86400000;f.clock.nowEpochMs=100001;assert.deepEqual(receipt(f).errors,[]);
 f.clock.nowEpochMs=f.readback.retainUntilEpochMs;has(receipt(f),'INSUFFICIENT_CREATION_RETENTION_OR_EXPIRED');
 for(const change of [f=>f.readback.creationEvidenceDigest=pin('f'),f=>f.readback.creationUpperBoundEpochMs=f.readback.observedEpochMs+1]){const g=fixture();change(g);has(receipt(g),'CREATION_EVIDENCE_REQUIRED');}
 const g=fixture();g.clock.timeEvidenceDigest=pin('f');has(receipt(g),'CLOCK_EVIDENCE_MISMATCH');
 const h=fixture();h.ack.version=1;assert(receipt(h).errors.length);const j=fixture();j.ack.mode='COMPLIANCE';has(receipt(j),'UNKNOWN_PROPERTY');
 const k=fixture();k.readback.creationUpperBoundEpochMs=Number.MAX_SAFE_INTEGER;k.readback.observedEpochMs=Number.MAX_SAFE_INTEGER;assert(receipt(k).errors.some(e=>e.code==='INSUFFICIENT_CREATION_RETENTION_OR_EXPIRED'));
});
