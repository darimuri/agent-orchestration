// Synthetic memory-only fixtures. No live fs, proc, UID, service, candidate,
// shell, native/compiler, network or production collector entrypoint calls.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {ARTIFACTS, LIMITS, SCHEMA, parseRequest, collect, createReader,
  serializeReport, parseReport} from '../../host-operator-auth/custodian-existing-evidence.mjs';
const request = {requestEvent:'a'.repeat(64),operatorRef:'owner:fixture',hostRef:'host:fixture',
  sessionRef:'session:fixture',custodyRef:'custody:fixture',upstreamPremiseRef:'premise:fixture'};
const canonical = v=>JSON.stringify(v)+'\n';
const error = code=>Object.assign(Error(code),{code});
const meta = (type='FILE',size=0)=>({type,dev:'1',inode:'1',uid:'0',gid:'0',mode:type==='DIRECTORY'?'493':'292',nlink:'1',size:String(size),mtimeNs:'1',ctimeNs:'1'});
const boot='11111111-1111-1111-1111-111111111111\n';
const stat='1 (systemd) '+['S',...Array(18).fill('0'),'42'].join(' ')+'\n';
const status='Name:\tsystemd\nPid:\t1\nPPid:\t0\nUid:\t0 0 0 0\nGid:\t0 0 0 0\nCapEff:\t0000\nNoNewPrivs:\t0\nIgnoredSecret:\tDO_NOT_PUBLISH\n';
const texts=new Map([
 ['/proc/sys/kernel/random/boot_id',boot],['/proc/sys/kernel/ostype','Linux\n'],
 ['/proc/sys/kernel/osrelease','fixture\n'],['/proc/sys/kernel/version','fixture-kernel\n'],
 ['/proc/1/status',status],['/proc/1/stat',stat],['/proc/1/comm','systemd\n'],
 ['/proc/1/mountinfo','1 0 1:1 / / rw - fixture fixture rw,secret=DO_NOT_PUBLISH\n2 1 2:2 / /unrelated rw - fixture hidden rw\n'],
 ['/proc/self/mountinfo','1 0 1:1 / / rw - fixture fixture rw\n']
]);
const source='/usr/local/libexec/darimuri/age30-python-metadata-source';
const members=new Set(ARTIFACTS.map(v=>v[0]).filter(v=>v.startsWith(source+'/')));
for(const p of [...members]) { let q=p.slice(0,p.lastIndexOf('/')); while(q.startsWith(source)) {members.add(q); q=q.slice(0,q.lastIndexOf('/'));} }
function fixture() {
 const calls=[];
 const reader={
  start(){calls.push('start');},finish(){calls.push('finish');},
  proc(p,cap,account){calls.push(p);const data=Buffer.from(texts.get(p));account(data.length);const before=meta('FILE',0);return {data,before,after:{...before},chain:[],resolvedPath:p};},
  named(p){calls.push(p);return meta('DIRECTORY');},
  link(p,account){calls.push(p);const value=p.includes('/ns/')?p.split('/').at(-1)+':[1]':p.endsWith('/exe')?'/usr/lib/systemd/systemd':'/';account(value.length);return {value,before:meta('SYMLINK'),after:meta('SYMLINK'),object:meta(p.includes('/ns/')||p.endsWith('/exe')?'FILE':'DIRECTORY')};},
  members(p,account){calls.push(p);const names=[...members].filter(x=>x.slice(0,x.lastIndexOf('/'))===p).map(x=>x.slice(p.length+1));names.forEach(x=>account(x.length));return names;},
  ordinary(p,cap,account){calls.push(p);const data=Buffer.from('synthetic data, never a historical pin');account(data.length);const before=meta('FILE',data.length);return {data,before,after:{...before},resolvedPath:p,chain:[]};},
  executable(account){calls.push('executable');const data=Buffer.from('synthetic executable bytes, never run');account(data.length);return {data,before:meta('FILE',data.length),after:meta('FILE',data.length),resolvedPath:'/usr/lib/systemd/systemd',chain:['/usr/lib/systemd/systemd']};},
  security(){calls.push('security');return {acl:'UNSUPPORTED',capability:'UNSUPPORTED'};}
 };
 let now=1n;
 const runtime={uid:1000,gid:1000,now:()=>now++,wall:()=> '2026-12-05T00:00:00.000Z'};
 return {reader,runtime,calls,run:()=>collect(request,reader,runtime)};
}
function valid(r) {
 assert.equal(r.result,'INCOMPLETE');assert.equal(r.collector.startPermitted,0);assert.equal(r.collector.missing,'31');
 assert.equal(r.collector.provenance,'MODEL_ONLY_NOT_AUTHENTICATED');
 assert.deepEqual(parseReport(serializeReport(r)),r);return r;
}
test('closed canonical request rejects duplicates, unknowns, alternate encodings and invalid references',()=>{
 assert.deepEqual(parseRequest(canonical(request)),request);
 for(const text of [canonical({...request,extra:1}),canonical(request).replace('"operatorRef":','"operatorRef":"evil","operatorRef":'),JSON.stringify(request),canonical({...request,hostRef:'\nsecret'}),canonical({...request,requestEvent:'A'.repeat(64)}),'x'.repeat(4097)]) assert.throws(()=>parseRequest(text));
});
test('complete synthetic observation route remains incomplete and never adopts fixture bytes as pins',()=>{
 const f=fixture(),r=valid(f.run());
 assert.equal(r.context.namespaceCorrelation,'SNAPSHOT_MATCH_ONLY'); assert.equal(r.context.rootCorrelation,'SNAPSHOT_MATCH_ONLY');
 assert.equal(r.context.bootBefore,r.context.bootAfter);assert.equal(r.context.pid1.startAfter,'42');
 assert.ok(f.calls.includes('executable')&&f.calls.includes('security'));
 assert.equal(r.records.at(-1).comparison,'NOT_ASSESSED');assert.equal(r.records.at(-1).sha256,null);
 assert.ok(r.unresolved.includes('CONFLICT')&&r.unresolved.includes('SECURITY_METADATA_UNSUPPORTED'));
 const out=serializeReport(r);assert.ok(!out.includes('DO_NOT_PUBLISH')&&!out.includes('/unrelated'));
 assert.equal(r.proposedComponents.exactName,'UNSPECIFIED');assert.equal(r.proposedComponents.exactAbsence,'NOT_ASSESSED');
 const exe=r.records.find(x=>x.requestedPath==='/proc/1/exe'&&x.sha256);
 assert.equal(exe.sha256,createHash('sha256').update('synthetic executable bytes, never run').digest('hex'));
 assert.equal(f.calls.at(-1),'finish');
});
for(const [code,expected] of [['ENOENT','ABSENT'],['EACCES','DENIED'],['EPERM','DENIED'],['UNSUPPORTED','UNSUPPORTED'],['LIMIT','LIMIT'],['EIO','CONFLICT']]) test('read failure '+code+' remains '+expected,()=>{
 const f=fixture();f.reader.proc=()=>{throw error(code);};const r=valid(f.run());assert.equal(r.records[0].readStatus,expected);assert.equal(r.records[0].sha256,null);assert.equal(f.calls.at(-1),'finish');
});
test('invalid request and root context stop before reader start; no retry for same reader',()=>{
 const f=fixture();f.runtime.uid=0;valid(f.run());assert.deepEqual(f.calls,['finish']);
 const g=fixture();valid(collect({...request,extra:1},g.reader,g.runtime));assert.deepEqual(g.calls,['finish']);
 const h=fixture();h.run();const r=valid(h.run());assert.ok(r.unresolved.includes('ALREADY_ATTEMPTED'));assert.equal(h.calls.filter(x=>x==='start').length,1);
});
test('clock overflow, reversal and aggregate byte overflow stop closed',()=>{
 for(const clock of [()=>30000000002n,()=>0n]) {const f=fixture();let first=true;f.runtime.now=()=>first?(first=false,1n):clock();assert.ok(valid(f.run()).unresolved.includes('LIMIT'));}
 const f=fixture();f.reader.proc=(p,cap,account)=>account(LIMITS.inputBytes+1);const r=valid(f.run());assert.equal(r.records[0].readStatus,'LIMIT');assert.equal(r.observationWindow.inputBytes,'0');
});
test('malformed boot, non-systemd PID1, invalid UTF8 and changed boot/start are incomplete',()=>{
 for(const [p,value] of [['/proc/sys/kernel/random/boot_id','bad'],['/proc/1/comm','node\n'],['/proc/1/status',status.replace('Pid:\t1','Pid:\t2')]]) {
  const f=fixture(),original=f.reader.proc;f.reader.proc=(q,cap,account)=>{const v=original(q,cap,account);if(q===p)v.data=Buffer.from(value);return v;};assert.ok(valid(f.run()).unresolved.includes('CONFLICT'));
 }
 const f=fixture(),original=f.reader.proc;f.reader.proc=(...args)=>({...original(...args),data:Buffer.from([255])});assert.ok(valid(f.run()).unresolved.includes('CONFLICT'));
 for(const p of ['/proc/sys/kernel/random/boot_id','/proc/1/stat']) {const g=fixture(),read=g.reader.proc;let n=0;g.reader.proc=(q,...args)=>{const v=read(q,...args);if(q===p&&++n===2)v.data=Buffer.from(p.endsWith('stat')?stat.replace('42','43'):boot.replaceAll('1','2'));return v;};assert.ok(valid(g.run()).unresolved.includes('CONFLICT'));assert.ok(!g.calls.some(x=>x===ARTIFACTS[0][0]));}
});
test('namespace/root mismatch and unsafe ancestry stop before artifacts',()=>{
 for(const kind of ['namespace','root','mode','symlink']) {
  const f=fixture();
  if(kind==='namespace'||kind==='root') {const link=f.reader.link;f.reader.link=(p,a)=>{const v=link(p,a);if(p===(kind==='namespace'?'/proc/self/ns/mnt':'/proc/self/root'))v.object.inode='2';return v;};}
  else {const named=f.reader.named;f.reader.named=p=>kind==='symlink'?(()=>{throw Object.assign(error('ELOOP'),{before:meta('SYMLINK'),chain:['unexpected']});})():({...named(p),mode:'511'});}
  const r=valid(f.run());assert.ok(r.unresolved.includes(kind==='symlink'?'ELOOP':'CONFLICT'));assert.ok(!f.calls.includes(ARTIFACTS[0][0]));
  if(kind==='symlink') assert.deepEqual(r.records.at(-1).symlinkChain,['unexpected']);
 }
});
test('bounded source membership rejects extras, duplicates and overflow',()=>{
 for(const names of [['unexpected'],Array(17).fill('agents'),['agents','agents']]) {const f=fixture();f.reader.members=()=>names;const r=valid(f.run());assert.ok(r.unresolved.some(x=>['LIMIT','CONFLICT'].includes(x)));assert.ok(!f.calls.includes('executable'));}
});
test('final link replacement and close failure never become complete',()=>{
 const f=fixture(),link=f.reader.link;let n=0;f.reader.link=(p,a)=>{const v=link(p,a);if(++n>9)v.object.inode='2';return v;};assert.ok(valid(f.run()).unresolved.includes('CONFLICT'));
 const g=fixture();g.reader.finish=()=>{throw error('EIO');};assert.ok(valid(g.run()).unresolved.includes('IO'));
});
test('closed report rejects unknown/duplicate nested keys, invalid enum/numbers/hashes and grants',()=>{
 const r=valid(fixture().run());
 const mutations=[v=>v.extra=true,v=>v.collector.startPermitted=1,v=>v.collector.missing='0',v=>v.context.extra=true,v=>v.records[0].extra=true,v=>v.records[0].readStatus='PASS',v=>v.records[0].sha256='abc',v=>v.records[0].bytesRead='01',v=>v.records[0].metadataBefore.mode='4096',v=>v.result='OBSERVATIONS_COMPLETE',v=>v.proposedComponents.exactName='invented.service',v=>v.unresolved.push('arbitrary secret')];
 for(const mutate of mutations){const v=structuredClone(r);mutate(v);assert.throws(()=>parseReport(canonical(v)));}
 assert.throws(()=>parseReport(canonical(r).replace('"schema":','"schema":"evil","schema":')));
 assert.throws(()=>parseReport('x'.repeat(LIMITS.outputBytes+1)));
 assert.throws(()=>serializeReport({...r,unresolved:['x'.repeat(LIMITS.outputBytes)]}));
});

// A fake fs boundary exercises descriptor code without consulting live fs.
function memoryIO(data=Buffer.from('benign')) {
 const tree=new Map(),handles=new Map(),closed=[];let next=10;
 const c={O_RDONLY:0,O_DIRECTORY:1,O_NOFOLLOW:2,O_NONBLOCK:4};
 const add=(p,type='DIRECTORY',bytes=Buffer.alloc(0))=>tree.set(p,{type,bytes,ino:BigInt(tree.size+1),mode:type==='DIRECTORY'?493n:292n});
 add('/');for(const [p] of ARTIFACTS) {const parts=p.split('/').filter(Boolean);let q='';for(const part of parts.slice(0,-1)){q+='/'+part;if(!tree.has(q))add(q);}add(p,'FILE',data);}
 const resolve=p=>{const m=/^\/proc\/self\/fd\/(\d+)(?:\/(.*))?$/.exec(p);if(!m)return p;const base=handles.get(Number(m[1])).path;return !m[2]||m[2]==='.'?base:(base==='/'?'':base)+'/'+m[2];};
 const node=p=>{const v=tree.get(resolve(p));if(!v)throw error('ENOENT');return v;};
 const stat=v=>({dev:1n,ino:v.ino,uid:0n,gid:0n,mode:v.mode,nlink:1n,size:BigInt(v.bytes.length),mtimeNs:1n,ctimeNs:1n,isFile:()=>v.type==='FILE',isDirectory:()=>v.type==='DIRECTORY',isSymbolicLink:()=>v.type==='SYMLINK'});
 const io={constants:c,lstatSync:p=>stat(node(p)),statSync:p=>stat(node(p)),
  openSync(p,flags){const v=node(p);if(v.type==='SYMLINK'&&(flags&c.O_NOFOLLOW))throw error('ELOOP');const fd=next++;handles.set(fd,{path:resolve(p),v,position:0});return fd;},
  fstatSync:fd=>stat(handles.get(fd).v),
  closeSync(fd){assert.ok(handles.has(fd));handles.delete(fd);closed.push(fd);},
  readSync(fd,buffer,offset,length){const h=handles.get(fd);const n=h.v.bytes.copy(buffer,offset,h.position,h.position+length);h.position+=n;return n;},
  readlinkSync:p=>node(p).bytes.toString(),
  opendirSync(p,options){assert.equal(options.bufferSize,1);const q=resolve(p);const names=[...tree.keys()].filter(x=>x!==q&&x.slice(0,x.lastIndexOf('/'))===q).map(x=>x.slice(q.length+1));let i=0;return {readSync:()=>i<names.length?{name:names[i++]}:null,closeSync(){closed.push('directory');}};}
 };
 return {io,tree,handles,closed,add};
}
test('reader binds held regular objects, closes all descriptors and accepts only literal allowlist',()=>{
 const f=memoryIO(),r=createReader(f.io);r.start();let count=0;
 const v=r.ordinary(ARTIFACTS[0][0],64,n=>count+=n);assert.equal(v.data.toString(),'benign');assert.equal(count,6);assert.deepEqual(v.before,v.after);
 assert.throws(()=>r.ordinary('/etc/shadow',64,()=>{}),{code:'INVALID_REQUEST'});
 assert.throws(()=>r.proc('/proc/1/environ',64,()=>{}),{code:'INVALID_REQUEST'});
 assert.throws(()=>r.link('/proc/2/exe',()=>{}),{code:'INVALID_REQUEST'});
 assert.throws(()=>r.members('/etc',()=>{}),{code:'INVALID_REQUEST'});
 r.finish();assert.equal(f.handles.size,0);assert.throws(()=>r.start(),{code:'ALREADY_ATTEMPTED'});
});
test('reader refuses oversized data without returning prefix and rejects metadata replacement',()=>{
 for(const cap of [0,5]) {const f=memoryIO(),r=createReader(f.io);r.start();assert.throws(()=>r.ordinary(ARTIFACTS[0][0],cap,()=>{}),{code:'LIMIT'});r.finish();assert.equal(f.handles.size,0);}
 const f=memoryIO(),original=f.io.readSync;f.io.readSync=(...args)=>{const n=original(...args);f.tree.get(ARTIFACTS[0][0]).ino=999n;return n;};const r=createReader(f.io);r.start();assert.throws(()=>r.ordinary(ARTIFACTS[0][0],64,()=>{}),{code:'CONFLICT'});r.finish();assert.equal(f.handles.size,0);
});
test('ordinary symlinks are traced once and refused without opening their target',()=>{
 const f=memoryIO();f.add('/usr/local','SYMLINK',Buffer.from('/unapproved'));
 const r=createReader(f.io);r.start();assert.throws(()=>r.ordinary(ARTIFACTS[0][0],64,()=>{}),e=>e.code==='ELOOP'&&e.chain[0]==='/unapproved');r.finish();assert.equal(f.handles.size,0);
});
test('directory iterator stops at bound and closes directory/file handles on failure',()=>{
 const f=memoryIO();for(let i=0;i<17;i++)f.add(source+'/fixture'+i,'FILE');
 const r=createReader(f.io);r.start();let count=0;assert.throws(()=>r.members(source,n=>count+=n),{code:'LIMIT'});assert.ok(count>0);r.finish();assert.equal(f.handles.size,0);assert.ok(f.closed.includes('directory'));
});
test('proc/executable byte reader uses only fake descriptors and detects deleted target',()=>{
 const f=memoryIO(),data=Buffer.from('fake executable'),exe='/usr/lib/systemd/systemd';f.add(exe,'FILE',data);f.add('/proc/1/exe','SYMLINK',Buffer.from(exe));
 const stat=f.io.statSync;f.io.statSync=p=>p==='/proc/1/exe'?stat(exe):stat(p);
 const open=f.io.openSync;f.io.openSync=(p,flags)=>open(p==='/proc/1/exe'?exe:p,flags);
 const r=createReader(f.io);r.start();assert.equal(r.executable(()=>{}).data.toString(),'fake executable');
 f.tree.get('/proc/1/exe').bytes=Buffer.from(exe+' (deleted)');assert.throws(()=>r.executable(()=>{}),{code:'CONFLICT'});r.finish();assert.equal(f.handles.size,0);
 const g=memoryIO();g.add('/proc/1/status','FILE',Buffer.from(status));const q=createReader(g.io);q.start();assert.equal(q.proc('/proc/1/status',131072,()=>{}).data.toString(),status);q.finish();assert.equal(g.handles.size,0);
});
test('schema label and frozen six historical pins retain exact expected sizes/modes',()=>{
 assert.equal(SCHEMA,'age30-custodian-existing-evidence-v1');assert.equal(ARTIFACTS.length,6);
 assert.deepEqual(ARTIFACTS.map(v=>v.slice(1,3)),[['123002','365'],['2761','292'],['217736','292'],['261924','292'],['26141','292'],['213438','292']]);
 assert.equal(ARTIFACTS[0][3],'3dd789ecc7e206ddc1475c520da057ca044bfc3d5cae157da8f9dc974bf63690');
 assert.ok(Object.isFrozen(ARTIFACTS)&&ARTIFACTS.every(Object.isFrozen));
});
test('real reader honors fixed proc/artifact/executable byte ceilings on synthetic buffers',()=>{
 for(const [kind,cap] of [['proc',LIMITS.procBytes],['ordinary',LIMITS.artifactBytes],['executable',LIMITS.executableBytes]]) {
  const f=memoryIO(Buffer.alloc(cap+1));const p=kind==='proc'?'/proc/1/status':kind==='executable'?'/usr/lib/systemd/systemd':ARTIFACTS[0][0];
  if(kind!=='ordinary')f.add(p,'FILE',Buffer.alloc(cap+1));
  if(kind==='executable') {
   f.add('/proc/1/exe','SYMLINK',Buffer.from(p));const stat=f.io.statSync,open=f.io.openSync;
   f.io.statSync=q=>stat(q==='/proc/1/exe'?p:q);f.io.openSync=(q,flags)=>open(q==='/proc/1/exe'?p:q,flags);
  }
  const r=createReader(f.io);r.start();assert.throws(()=>kind==='executable'?r.executable(()=>{}):r[kind](p,cap,()=>{}),{code:'LIMIT'});r.finish();assert.equal(f.handles.size,0);
 }
});
test('report record, hop, decimal and serialized output caps are enforced',()=>{
 const r=fixture().run();
 for(const mutate of [v=>v.records=Array(97).fill(v.records[0]),v=>v.records[0].symlinkChain=Array(9).fill('x'),v=>v.records[0].bytesRead='18446744073709551616']) {const v=structuredClone(r);mutate(v);assert.throws(()=>serializeReport(v));}
 const big=structuredClone(r),record=structuredClone(r.records[0]);record.symlinkChain=Array(8).fill('x'.repeat(4096));big.records=Array(96).fill(record);
 assert.throws(()=>serializeReport(big),{code:'LIMIT'});
});
test('ancestry replacement across observation is detected before pin comparison',()=>{
 const f=fixture(),named=f.reader.named;let calls=0;
 f.reader.named=p=>{const v=named(p);if(p==='/'&&++calls>2)v.inode='2';return v;};
 assert.ok(valid(f.run()).unresolved.includes('CONFLICT'));assert.ok(!f.calls.includes(ARTIFACTS[0][0]));
});
test('directory budget is shared across subdirectories and mid-window clock reversal refuses',()=>{
 const f=memoryIO(),r=createReader(f.io);r.start();assert.throws(()=>r.members(source,()=>{},0),{code:'LIMIT'});r.finish();assert.equal(f.handles.size,0);
 const g=fixture();let i=0;g.runtime.now=()=>[1n,10n,5n,11n][i++]??12n;assert.ok(valid(g.run()).unresolved.includes('LIMIT'));
});
