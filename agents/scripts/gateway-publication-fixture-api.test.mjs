// Offline contract for the reviewed PublicationRecords API used by the host fixture.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
const fixture=fs.readFileSync(new URL('./test-gateway-publication-storage.sh',import.meta.url),'utf8');
function contract(source) {
 const calls=[...source.matchAll(/\bs\.([A-Za-z][A-Za-z0-9]*)\s*\(/g)].map(m=>m[1]);
 const supported=new Set(['reserve','recordCommit','load','reservePull','recordPull','pull']);
 assert(calls.length>0,'fixture PublicationRecords calls missing');
 for(const method of calls)assert(supported.has(method),'unsupported PublicationRecords method: '+method);
 for(const method of supported)assert(calls.includes(method),'missing fixture API coverage: '+method);
 assert.equal(calls.filter(m=>m==='reserve').length,3,'commit reservation and both duplicate-reservation probes required');
 assert.equal([...source.matchAll(/s\.reserve\(c,1,"2"\.repeat\(40\)\)/g)].length,3,'reserve(context, repositoryId, baseTree) signature drift');
}
test('host fixture uses reviewed reserve API and contract gate precedes privileged execution',()=>{
 contract(fixture);
 const gate=fixture.indexOf('node --test "$root_dir/scripts/gateway-publication-fixture-api.test.mjs"');
 assert(gate>=0 && gate<fixture.indexOf('(( EUID == 0 ))'));
});
test('contract rejects obsolete reserveCommit, unknown methods and reservation signature drift',()=>{
 for(const source of [fixture.replaceAll('s.reserve(','s.reserveCommit('),fixture.replace('s.recordCommit(','s.unknown('),fixture.replace('s.reserve(c,1,','s.reserve(c,2,')])assert.throws(()=>contract(source));
});

import os from 'node:os';
import { spawnSync } from 'node:child_process';
test('negative setgid fixture restores exact 0700 before later probes',t=>{
 const block=fixture.match(/\[\[ "\$\(stat -c %a "\$target"\)" == 2700 \]\]([\s\S]*?)\nchown 1000:1001/);
 assert(block,'negative-mode restoration block missing');
 const restore=block[1];
 assert.match(restore,/chmod g-s "\$target";chmod 0700 "\$target"/);
 assert.match(restore,/\[\[ "\$\(stat -c %a "\$target"\)" == 700 \]\]/);
 const target=fs.mkdtempSync(os.tmpdir()+'/publication-fixture-mode-');
 t.after(()=>fs.rmSync(target,{recursive:true,force:true}));
 const owner=fs.statSync(target);
 const run=source=>spawnSync('bash',['-c','set -euo pipefail; target="$1";'+source,'fixture',target],{encoding:'utf8'});
 fs.chmodSync(target,0o2700);assert.equal(fs.statSync(target).mode&0o7777,0o2700);
 const result=run(restore);assert.equal(result.status,0,result.stderr);
 const restored=fs.statSync(target);assert.equal(restored.mode&0o7777,0o700);
 assert.equal(restored.uid,owner.uid);assert.equal(restored.gid,owner.gid);
 // Removing the explicit clear reproduces GNU chmod's preserved setgid and fails the fixture assertion.
 fs.chmodSync(target,0o2700);
 assert.notEqual(run(restore.replace('chmod g-s "$target";','')).status,0);
 assert.equal(fs.statSync(target).mode&0o7777,0o2700);
});
