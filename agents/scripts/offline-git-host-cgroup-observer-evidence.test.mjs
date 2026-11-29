// Mandatory source-only evidence-reader tests. No privileged executable is run.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { Readable } from 'node:stream';
import { BUILD_INPUTS,sourceIdentity,verifyBuildInputs,verifyBuildState,recheckPins,trusted,elfClosure,FILES,BOUND,OBJECTS,hash,run,strictJSON,decode,collectBytes,collectInput,buildNative,runtimePins,verifierSource,renderOwnerEntry } from './offline-git-host-cgroup-observer-evidence.mjs';
const root=fileURLToPath(new URL('../../',import.meta.url));
const read=p=>fs.readFileSync(path.join(root,p),'utf8');
const git=args=>run('/usr/bin/git',args,root).trim();
const meta=()=>({dev:'1',ino:'2',mount:'3',mode:0o600,uid:0,gid:0,nlink:'1',size:'2',mtimeSec:'1',mtimeNsec:0,ctimeSec:'1',ctimeNsec:0});
function snapshot(){return {version:1,status:'UNKNOWN',admission:false,qualified:false,assumptionsVerified:false,collectionComplete:true,atomic:false,cgroupDurability:'RUNTIME_ONLY',error:'none',errorErrno:0,objects:OBJECTS.map(name=>({name,status:'ok',size:name==='observer'?34528:2,before:meta(),after:meta(),base64:(name==='observer'?Buffer.alloc(34528):Buffer.from([255,0])).toString('base64')}))};}
const bytes=m=>Buffer.from(JSON.stringify(m)+'\n');
function refused(m){assert.throws(()=>decode(bytes(m)));}
const expectedInputs={
 'agents/tests/offline-git-worker/host-cgroup-observer-evidence-read.c':{size:14999,sha256:'544e9dad1887e350d8c67c686274790abe609e2293768d26421898765f75591e'},
 'agents/tests/offline-git-worker/host-cgroup-observer-evidence-read.test.c':{size:18933,sha256:'d941817785724ade00860831025f6bb400145038237e5871b6ff21d756057dd1'},
 'agents/scripts/build-offline-git-worker.mjs':{size:4444,sha256:'30f2e689e85b52c03bca8364d4c2efe0f18148138520af9e46f9e0e8902edefd'}
};
function sourceRepo(t){
 const cwd=fs.mkdtempSync('/tmp/age30-observer-evidence-source-test-');t.after(()=>fs.rmSync(cwd,{recursive:true}));
 const git=args=>run('/usr/bin/git',['-c','core.hooksPath=/dev/null','-c','commit.gpgsign=false',...args],cwd).trim();
 git(['init','--quiet','--initial-branch=main']);
 for(const name of Object.keys(expectedInputs)){const file=path.join(cwd,name);fs.mkdirSync(path.dirname(file),{recursive:true});fs.copyFileSync(path.join(root,name),file);fs.chmodSync(file,0o644);}
 const commit=()=>{git(['add','--all']);git(['-c','user.name=Source Fixture','-c','user.email=fixture@example.invalid','commit','--quiet','-m','synthetic source identity']);};
 commit();return {cwd,git,commit};
}
const buildState=source=>({source,tools:{compiler:{size:100,sha256:'a'.repeat(64),aliases:[{ino:'1',link:null}]}},pythonModules:{module:{size:200,sha256:'b'.repeat(64)}},hostRuntimeClosures:{node:{loader:{size:300,sha256:'c'.repeat(64),aliases:[{ino:'2',link:'loader'}]}}},runtime:[{size:400,sha256:'d'.repeat(64)}]});
test('reviewed input pins and clean current candidate inventory, independent of introduction diff',()=>{
 assert.deepEqual(BUILD_INPUTS,expectedInputs);
 const source=sourceIdentity();assert.equal(source.head,git(['rev-parse','HEAD']));assert.equal(source.tree,git(['rev-parse','HEAD^{tree}']));
 assert.deepEqual(Object.keys(source.inventory).sort(),run('/usr/bin/git',['ls-files','-z']).split('\0').filter(Boolean).sort());
 for(const [name,pin] of Object.entries(expectedInputs))assert.deepEqual(source.inventory[name],{mode:'100644',...pin});
});
test('unrelated clean committed changes with identical inputs are accepted, but a mid-build HEAD/tree change refuses',t=>{
 const r=sourceRepo(t),before=sourceIdentity(r.cwd);fs.writeFileSync(path.join(r.cwd,'unrelated.txt'),'new committed history\n');r.commit();
 const after=sourceIdentity(r.cwd);assert.notEqual(before.head,after.head);assert.notEqual(before.tree,after.tree);
 for(const name of Object.keys(expectedInputs))assert.deepEqual(before.inventory[name],after.inventory[name]);
 assert.deepEqual(after.inventory['unrelated.txt'],{mode:'100644',size:22,sha256:hash('new committed history\n')});
 verifyBuildState(buildState(after),buildState(sourceIdentity(r.cwd)));
 assert.throws(()=>verifyBuildState(buildState(before),buildState(after)),/source_changed/);
});
for(const name of Object.keys(expectedInputs))test('changed required input refuses after a clean commit: '+name,t=>{
 const r=sourceRepo(t);fs.appendFileSync(path.join(r.cwd,name),'\n/* changed */\n');r.commit();assert.throws(()=>sourceIdentity(r.cwd),/build_input_identity/);
});
test('dirty, staged, untracked and hidden-dirty source refuse; no source acquisition from the index alone',t=>{
 const r=sourceRepo(t),name=Object.keys(expectedInputs)[0],file=path.join(r.cwd,name),original=fs.readFileSync(file),before=sourceIdentity(r.cwd);
 fs.appendFileSync(file,'dirty');assert.throws(()=>sourceIdentity(r.cwd),/clean_source_required/);
 r.git(['add',name]);assert.throws(()=>sourceIdentity(r.cwd),/clean_source_required/);r.git(['reset','--quiet','HEAD',name]);fs.writeFileSync(file,original);
 const untracked=path.join(r.cwd,'untracked-source');fs.writeFileSync(untracked,'new');assert.throws(()=>sourceIdentity(r.cwd),/clean_source_required/);fs.unlinkSync(untracked);
 r.git(['update-index','--assume-unchanged',name]);fs.appendFileSync(file,'hidden');assert.throws(()=>sourceIdentity(r.cwd),/source_bytes/);fs.writeFileSync(file,original);r.git(['update-index','--no-assume-unchanged',name]);
 assert.deepEqual(sourceIdentity(r.cwd),before);
});
test('wrong size, digest, mode or missing reviewed input refuses',t=>{
 const r=sourceRepo(t),inventory=sourceIdentity(r.cwd).inventory,name=Object.keys(expectedInputs)[0];
 for(const change of [p=>p.size++,p=>p.sha256='0'.repeat(64),p=>p.mode='100755']){const bad=structuredClone(inventory);change(bad[name]);assert.throws(()=>verifyBuildInputs(bad),/build_input_identity/);}
 const missing=structuredClone(inventory);delete missing[name];assert.throws(()=>verifyBuildInputs(missing),/build_input_identity/);
 fs.chmodSync(path.join(r.cwd,name),0o755);r.commit();assert.throws(()=>sourceIdentity(r.cwd),/build_input_identity/);
});
test('build-state recheck refuses detectable source/tool/Python/host-runtime/runtime drift',t=>{
 const r=sourceRepo(t),before=buildState(sourceIdentity(r.cwd));verifyBuildState(before,structuredClone(before));
 for(const [key,reason,mutate] of [['source','source_changed',s=>s.source.head='0'.repeat(40)],['tools','tool_changed',s=>s.tools.compiler.sha256='0'.repeat(64)],['tools','tool_changed',s=>s.tools.compiler.aliases[0].ino='9'],['pythonModules','python_changed',s=>s.pythonModules.module.size++],['hostRuntimeClosures','host_runtime_changed',s=>s.hostRuntimeClosures.node.loader.aliases[0].link='other'],['runtime','runtime_changed',s=>s.runtime[0].sha256='0'.repeat(64)]]){
  const after=structuredClone(before);mutate(after);assert.throws(()=>verifyBuildState(before,after),new RegExp(reason));
  const absent=structuredClone(before);delete absent[key];assert.throws(()=>verifyBuildState(before,absent),new RegExp(reason));
 }
 fs.writeFileSync(path.join(r.cwd,'mid-build-untracked'),'drift');assert.throws(()=>sourceIdentity(r.cwd),/clean_source_required/);
});
test('recheckPins preserves real loader/libc requested alias ancestry, canonical paths and tool keys',()=>{
 const aliases=['/lib64/ld-linux-x86-64.so.2','/lib/x86_64-linux-gnu/libc.so.6'];
 for(const requested of [...aliases,...aliases.map(p=>trusted(p).path),'/usr/bin/git']){
  const pin=trusted(requested),entries={[pin.path]:pin},after=recheckPins(entries);
  assert.deepEqual(after,entries);assert.deepEqual(Object.keys(after),[pin.path]);
  assert.equal(after[pin.path].aliases[0].path,requested);assert.deepEqual(after[pin.path].aliases,pin.aliases);
  // Tools/Python maps use requested keys rather than canonical closure keys.
  assert.deepEqual(recheckPins({[requested]:pin}),{[requested]:pin});
 }
});
test('actual elfClosure alias-containing pins round trip through the production recheck helper',()=>{
 const node=trusted(process.execPath).path,loader='/lib64/ld-linux-x86-64.so.2',libc='/lib/x86_64-linux-gnu/libc.so.6';
 const closure=elfClosure(process.execPath,(file,args)=>{
  assert.equal(file,'/usr/bin/readelf');assert.deepEqual(args.slice(0,2),['-l','-d']);
  return args[2]===node?'Requesting program interpreter: '+loader+']\n (NEEDED) Shared library: [libc.so.6]\n':'';
 });
 for(const requested of [loader,libc])assert.equal(closure[trusted(requested).path].aliases[0].path,requested);
 assert.equal(Object.keys(closure).length,3);assert.deepEqual(recheckPins(closure),closure);
 const before=buildState({});before.hostRuntimeClosures={node:closure};
 const after=structuredClone(before);after.hostRuntimeClosures.node=recheckPins(closure);verifyBuildState(before,after);
});
test('recheckPins rejects malformed maps, pin records and missing or invalid original-path metadata',()=>{
 const pin=trusted('/lib64/ld-linux-x86-64.so.2'),key=pin.path;
 for(const bad of [null,undefined,[],new Map()])assert.throws(()=>recheckPins(bad),/recheck_pin_map/);
 for(const bad of [null,[],{}, {...pin,path:'relative'}, {...pin,size:-1}, {...pin,size:NaN}, {...pin,sha256:'bad'}, {...pin,aliases:null}, {...pin,aliases:[]}])assert.throws(()=>recheckPins({[key]:bad}),/recheck_pin_shape/);
 assert.throws(()=>recheckPins({relative:pin}),/recheck_pin_shape/);
 for(const mutate of [p=>p.aliases=new Array(1),p=>p.aliases[0]=null,p=>delete p.aliases[0].path,p=>p.aliases[0].path='',p=>p.aliases[0].path='relative',p=>p.aliases[0].path='/bad\0path',p=>delete p.aliases[0].dev,p=>p.aliases[0].ino=1,p=>p.aliases[0].mode='bad',p=>p.aliases[0].link=1,p=>p.aliases[1]={}]){
  const bad=structuredClone(pin);mutate(bad);assert.throws(()=>recheckPins({[key]:bad}),/recheck_alias_shape/);
 }
});
test('rechecked real pins still reject changed canonical entry, resolution, bytes and alias identity',()=>{
 const pin=trusted('/lib64/ld-linux-x86-64.so.2'),key=pin.path,closure={[key]:pin},before=buildState({});before.hostRuntimeClosures={node:closure};
 const actual=recheckPins(closure);
 for(const mutate of [c=>delete c[key],c=>{c['/different']=c[key];delete c[key];},c=>c[key].path='/different',c=>c[key].size++,c=>c[key].sha256='0'.repeat(64),c=>c[key].aliases[0].dev='999',c=>c[key].aliases[0].ino='999',c=>c[key].aliases[0].mode^=1,c=>c[key].aliases[0].link='different']){
  const after=structuredClone(before);after.hostRuntimeClosures.node=structuredClone(actual);mutate(after.hostRuntimeClosures.node);assert.throws(()=>verifyBuildState(before,after),/host_runtime_changed/);
 }
 // Model a changed original alias resolution by selecting a different trusted file;
 // no system path is replaced. The full rechecked identity must still refuse.
 const retargeted=structuredClone(closure);retargeted[key].aliases[0].path='/usr/bin/git';
 const after=structuredClone(before);after.hostRuntimeClosures.node=recheckPins(retargeted);assert.throws(()=>verifyBuildState(before,after),/host_runtime_changed/);
});
test('fixed read-only native scope and independent literal oracle',()=>{
 const s=read(FILES[0]),fixture=read(FILES[1]);
 for(const call of ['execve','execv','system','popen','fork','clone','socket','connect','mount','unlink','rmdir','mkdir','mkdirat','fchmod','chmod','chown','fchown','fsync','fallocate','utimensat','setuid','setgid','getenv'])assert(!new RegExp('\\b'+call+'\\s*\\(').test(s),call);
 for(const token of ['RESOLVE_BENEATH','RESOLVE_NO_SYMLINKS','RESOLVE_NO_MAGICLINKS','RESOLVE_NO_XDEV','STATX_MNT_ID','O_NOATIME','S_ISFIFO','st.st_uid!=0','OUTPUT_BOUND 524288U','IO_DENTS(s->nodes[parent].fd','IO_WRITE(1,','s.complete=snapshot','No retry'])assert(s.includes(token),token);
 assert(!s.includes('"cgroup.threads"'));assert(!s.includes('"cgroup.kill"'));
 assert.equal((s.match(/IO_WRITE\(/g)??[]).length,1);
 for(const token of ['const char golden[]','at<=boundaries','missing=p','EPIPE','EINTR','getuid()!=0','plus<2U','!complete()'])assert(fixture.includes(token),token);
 const cli=read(FILES[2]);assert(!cli.includes("from './offline-git-host-cgroup-setup.mjs'"));assert(!cli.includes("'-o',observer"));assert(!cli.includes('ldd'));
});
test('strict JSON: duplicate decoded keys, grammar, trailing and depth refusal',()=>{
 for(const s of ['{"a":1,"a":2}','{"a":1,"\\u0061":2}','{"a":{"x":0,"x":1}}','{}{}','{} garbage','{"a":01}','{"a":true,}','[1,]','[','"unterminated','"bad\\q"',' '.repeat(BOUND+1),'['.repeat(18)+'0'+']'.repeat(18)])assert.throws(()=>strictJSON(s),s.slice(0,30));
 assert.equal(strictJSON('{"a":[true,false,null,-2.5e2,"x\\n"]}').a[3],-250);
});
test('collector preserves exact arbitrary bytes, decoded hashes and malformed receipt observations',()=>{
 const raw=bytes(snapshot()),value=decode(raw);assert.equal(value.decoded.length,26);
 for(const o of value.decoded){const expected=o.name==='observer'?Buffer.alloc(34528):Buffer.from([255,0]);assert.deepEqual(o.bytes,expected);assert.equal(o.sha256,hash(expected));}
 const out=collectBytes(raw),m=JSON.parse(fs.readFileSync(path.join(out,'collection.json')));
 assert.deepEqual(fs.readFileSync(path.join(out,'raw.json')),raw);assert.equal(m.rawSha256,hash(raw));assert.equal(m.collectionComplete,true);assert.equal(m.complete,true);assert.equal(m.qualified,false);assert.equal(m.objects[0].receiptState,'malformed_or_partial');
 assert.equal(fs.statSync(out).mode&0o7777,0o700);
 for(const name of fs.readdirSync(out))assert.equal(fs.statSync(path.join(out,name)).mode&0o7777,0o600);
 for(let i=0;i<26;i++)assert.deepEqual(fs.readFileSync(path.join(out,m.objects[i].file)),i===3?Buffer.alloc(34528):Buffer.from([255,0]));
 assert.throws(()=>fs.writeFileSync(path.join(out,'raw.json'),'overwrite',{flag:'wx'}));
 const other=collectBytes(raw);assert.notEqual(out,other);assert.deepEqual(fs.readFileSync(path.join(out,'raw.json')),raw);
});
test('partial/missing/empty receipts remain evidence, collection does not certify claims',()=>{
 const m=snapshot();m.collectionComplete=false;m.error='read';m.errorErrno=5;m.objects[0]={name:'run.start',status:'partial',size:2,before:meta(),after:null,base64:'ewA='};m.objects[1]={name:'run.observations',status:'missing',size:0,before:null,after:null,base64:''};m.objects[2]={name:'run.result',status:'ok',size:0,before:meta(),after:meta(),base64:''};
 assert.equal(decode(bytes(m)).decoded[2].receiptState,'empty');
 const out=collectBytes(bytes(m)),result=JSON.parse(fs.readFileSync(path.join(out,'collection.json')));assert.equal(result.collectionComplete,false);assert.equal(result.complete,true);assert.equal(result.readerError,'read');assert(!Object.hasOwn(result,'setupComplete'));
 const fake=snapshot();fake.objects[2].base64=Buffer.from('{"setupComplete":true,"qualified":true}').toString('base64');fake.objects[2].size=Buffer.from(fake.objects[2].base64,'base64').length;
 const collected=JSON.parse(fs.readFileSync(path.join(collectBytes(bytes(fake)),'collection.json')));assert.equal(collected.qualified,false);assert(!Object.hasOwn(collected,'setupComplete'));
});
test('schema/base64/bounds/flags/metadata rejection and raw incomplete retention',()=>{
 for(const mutate of [m=>m.version=2,m=>m.qualified=true,m=>m.admission=true,m=>m.assumptionsVerified=true,m=>m.atomic=true,m=>m.status='PASS',m=>m.cgroupDurability='DURABLE',m=>m.setupComplete=true,m=>m.objects.pop(),m=>m.objects[1].name='start',m=>m.objects[0].status='other',m=>m.objects[0].size=-1,m=>m.objects[0].size=16385,m=>m.objects[0].base64='/wA',m=>m.objects[0].base64='/wB=',m=>m.objects[0].before.uid=-1,m=>m.objects[0].after=null,m=>m.objects[0].before.mount=3,m=>m.objects[0].before.extra=0,m=>m.objects[0].status='missing',m=>m.objects[0].status='unread',m=>m.error='read',m=>m.errorErrno=5,m=>m.objects[0].status='unexpected_entries']){const m=snapshot();mutate(m);refused(m);}
 assert.throws(()=>decode(Buffer.from([255])));assert.throws(()=>decode(Buffer.alloc(BOUND+1)));
 for(const raw of [Buffer.from('{'),Buffer.from('{} trailing'),Buffer.from('{"a":1,"a":2}'),Buffer.alloc(0)]){const out=collectBytes(raw),m=JSON.parse(fs.readFileSync(path.join(out,'collection.json')));assert.equal(m.complete,false);assert.equal(m.collectionComplete,false);assert.deepEqual(fs.readFileSync(path.join(out,'raw.json')),raw);}
});
test('each decoded bound and +1 including overflow byte in incomplete object',()=>{
 for(let index=0;index<26;index++){
  const limit=index<3?16384:index===3?34528:4096;const m=snapshot(),b=Buffer.alloc(limit);Object.assign(m.objects[index],{size:b.length,base64:b.toString('base64')});assert.equal(decode(bytes(m)).decoded[index].size,limit);
  const large=Buffer.alloc(limit+1);Object.assign(m.objects[index],{size:large.length,base64:large.toString('base64')});refused(m);
  m.collectionComplete=false;m.error='read_bound';m.objects[index].status='partial';m.objects[index].after=null;assert.equal(decode(bytes(m)).decoded[index].size,limit+1);
 }
});
test('stream encoded bound +1 and interrupted input are retained incomplete without draining',async()=>{
 const out=await collectInput(Readable.from([Buffer.alloc(BOUND),Buffer.alloc(20)]));const m=JSON.parse(fs.readFileSync(path.join(out,'collection.json')));assert.equal(m.retentionComplete,false);assert.equal(m.rawSize,BOUND+1);assert.equal(m.collectionComplete,false);
 async function* partial(){yield Buffer.from('{');throw Error('interrupted');}
 const interrupted=await collectInput(Readable.from(partial())),n=JSON.parse(fs.readFileSync(path.join(interrupted,'collection.json')));assert.equal(n.retentionComplete,false);assert.equal(n.failure,'input_incomplete');
});
const payload={size:4,sha256:hash('SAFE')};
const pins=[{path:'/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2',size:1,sha256:'1'.repeat(64)},{path:'/usr/lib/x86_64-linux-gnu/libc.so.6',size:1,sha256:'2'.repeat(64)}];
test('reader-specific inert literal verifier/quoting and no caller execution interface',()=>{
 const code=verifierSource(payload,pins),entry=renderOwnerEntry(payload,pins);assert(entry.startsWith('INERT REVIEW TEXT'));
 assert(code.includes("os.memfd_create('age30-observer-evidence-read-v1'"));assert(code.endsWith("os.execve(fd, ['age30-observer-evidence-read-v1'], {})\n"));assert(!code.includes('age30-setup-v1'));
 assert(entry.includes(code.replaceAll("'","'\\''")));
 for(const token of ['F_SEAL_WRITE','F_SEAL_GROW','F_SEAL_SHRINK','F_SEAL_SEAL','identity(s)','sys.flags.isolated','os.closerange'])assert(code.includes(token));
 for(const token of ['sys.argv','subprocess','os.environ[','/tmp/','manifest','shell=True','pickle','eval('])assert(!code.includes(token),token);
 for(const bad of [{size:0,sha256:hash('')},{size:1048577,sha256:hash('x')},{size:1,sha256:"';bad"}])assert.throws(()=>verifierSource(bad,pins));
 assert.throws(()=>verifierSource(payload,[{...pins[0],path:"/tmp/';bad"},pins[1]]));assert.throws(()=>verifierSource(payload,[{...pins[0],sha256:'bad'},pins[1]]));
});
for(const sanitizer of [false,true])test('MANDATORY '+(sanitizer?'ASan+UBSan':'hardened')+' production compile / NONROOT simulated reader fixture',()=>{
 assert(process.getuid()!==0&&process.geteuid()!==0);const out=fs.mkdtempSync('/tmp/age30-observer-evidence-native-test-');fs.chmodSync(out,0o700);const m=buildNative(out,sanitizer);assert(m.complete);assert.equal(m.productionExecuted,false);assert(m.artifacts.fixture.executed);assert.equal(m.artifacts.reader.executed,false);
});
test('MANDATORY isolated NONROOT harmless verifier: pins/bounds/metadata/seals/runtime/path replacement',()=>{
 assert(process.getuid()!==0);const out=fs.mkdtempSync('/tmp/age30-observer-evidence-python-test-');fs.chmodSync(out,0o700);const code=verifierSource(payload,runtimePins());
 const guard='require(os.getuid() == 0 and os.geteuid() == 0 and os.getgid() == 0 and os.getegid() == 0)',exec="os.execve(fd, ['age30-observer-evidence-read-v1'], {})";assert(code.includes(guard)&&code.endsWith(exec+'\n'));
 const form=code.replace(guard,'require(os.getuid() != 0 and os.geteuid() != 0)').replace(exec,"require(os.read(fd, EXPECTED_SIZE + 1) == b'SAFE'); print('SEALED_FIXED_DATA')");
 function execute(data,script=form){const file=path.join(out,'input-'+hash(data)+'-'+hash(script));if(!fs.existsSync(file))fs.writeFileSync(file,data,{flag:'wx',mode:0o600});const fd=fs.openSync(file,'r');try{const r=spawnSync('/usr/bin/python3',['-I','-c',script],{cwd:out,env:{LANG:'C',LC_ALL:'C',TZ:'UTC'},stdio:[fd,'pipe','pipe'],encoding:'utf8',timeout:10000});assert.equal(r.error,undefined,'mandatory Python '+r.error?.code);return r;}finally{fs.closeSync(fd);}}
 assert.equal(execute('SAFE').status,0);for(const b of ['SAF','SAFE!','EVIL',''])assert.notEqual(execute(b).status,0);
 assert.notEqual(execute('SAFE',form.replace('os.MFD_ALLOW_SEALING','0')).status,0);
 const actual=runtimePins();assert.notEqual(execute('SAFE',form.replace(actual[0].sha256,'0'.repeat(64))).status,0);
 fs.writeFileSync(path.join(out,'mutable'),'SAFE',{flag:'wx',mode:0o600});const fd=fs.openSync(path.join(out,'mutable'),'r');try{const mutate=form.replace('data = os.read(0, EXPECTED_SIZE + 1)',"os.utime('mutable', None)\ndata = os.read(0, EXPECTED_SIZE + 1)");const r=spawnSync('/usr/bin/python3',['-I','-c',mutate],{cwd:out,env:{LANG:'C'},stdio:[fd,'pipe','pipe'],timeout:10000});assert.equal(r.error,undefined);assert.notEqual(r.status,0);}finally{fs.closeSync(fd);}
 fs.writeFileSync(path.join(out,'held'),'SAFE',{flag:'wx',mode:0o600});fs.writeFileSync(path.join(out,'replacement'),'EVIL',{flag:'wx',mode:0o600});const held=fs.openSync(path.join(out,'held'),'r');try{const replace=form.replace('os.lseek(fd, 0, os.SEEK_SET)\n# No compiler',"os.rename('replacement', 'held')\nos.lseek(fd, 0, os.SEEK_SET)\n# No compiler");const r=spawnSync('/usr/bin/python3',['-I','-c',replace],{cwd:out,env:{LANG:'C'},stdio:[held,'pipe','pipe'],timeout:10000});assert.equal(r.error,undefined);assert.equal(r.status,0);}finally{fs.closeSync(held);}
});

test('fixed collect CLI has no path/pin/command input and never launches reader',()=>{
 const script=path.join(root,FILES[2]),raw=bytes(snapshot());
 const r=spawnSync(process.execPath,[script,'collect'],{input:raw,encoding:'utf8',env:{LANG:'C',LC_ALL:'C',TZ:'UTC'},timeout:10000});assert.equal(r.error,undefined);assert.equal(r.status,2,r.stderr);
 const out=/Retained UNKNOWN collection: (\/tmp\/age30-cgroup-observer-evidence-collect-[A-Za-z0-9]+)/.exec(r.stdout)?.[1];assert(out);assert.deepEqual(fs.readFileSync(path.join(out,'raw.json')),raw);assert.equal(JSON.parse(fs.readFileSync(path.join(out,'collection.json'))).qualified,false);
 for(const args of [[],['collect','/etc/passwd'],['prepare','--pin','arbitrary'],['reader'],['collect;bad']]){const denied=spawnSync(process.execPath,[script,...args],{input:raw,encoding:'utf8',env:{LANG:'C'},timeout:10000});assert.equal(denied.error,undefined);assert.equal(denied.status,2);assert.match(denied.stderr,/fixed_command_required/);assert(!denied.stdout.includes('Retained'));}
});

test('simultaneous maximum raw bytes and wide metadata remain within encoded budget',()=>{
 const m=snapshot();m.objects.forEach((o,i)=>{const limit=i<3?16384:i===3?34528:4096;const b=Buffer.alloc(limit,255);o.size=limit;o.base64=b.toString('base64');for(const key of ['before','after'])o[key]={dev:'18446744073709551615',ino:'18446744073709551615',mount:'18446744073709551615',mode:4095,uid:4294967295,gid:4294967295,nlink:'18446744073709551615',size:'-9223372036854775808',mtimeSec:'-9223372036854775808',mtimeNsec:999999999,ctimeSec:'-9223372036854775808',ctimeNsec:999999999};});
 const raw=bytes(m);assert(raw.length<BOUND&&raw.length>230000);assert.equal(decode(raw).decoded.length,26);
});
