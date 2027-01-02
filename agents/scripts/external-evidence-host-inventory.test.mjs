import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { inventoryStorageHost } from './age70-storage-host-inventory.mjs';

function options(run) {
 return {host:()=> 'thinkcentre01',cgroupType:()=>0x63677270,read:()=>['cpu','memory','pids'],run};
}
test('inventory uses fixed read-only queries and never authorizes execution',()=>{
 const calls=[];
 const result=inventoryStorageHost(options((file,args)=>{
  calls.push([file,args]);
  return file==='/usr/sbin/nft'
   ? {status:0,stdout:'nftables v1.0.9 (fixture)'}
   : {status:0,stdout:'LoadState=loaded\nActiveState=inactive\n'};
 }));
 assert.deepEqual(calls,[
  ['/usr/sbin/nft',['--version']],
  ...['age70-evidence-storage.service','age70-evidence-storage-watchdog.service'].map(name=>
   ['/usr/bin/systemctl',['show','--no-pager','--property=LoadState','--property=ActiveState','--',name]]),
 ]);
 assert.equal(result.status,'UNKNOWN');
 assert.equal(result.executionAuthorized,false);
 assert.equal(result.nftVersion,'1.0.9');
 assert.deepEqual(result.findings,[]);
 assert(result.unverified.includes('SUPERVISOR_ENFORCEMENT'));
});

test('wrong host terminates before any observation and unexpected arguments are refused',()=>{
 const fail=()=>assert.fail('unexpected observation');
 const result=inventoryStorageHost({host:()=> 'other-host',cgroupType:fail,read:fail,run:fail});
 assert.equal(result.findings[0].code,'TARGET_HOST_MISMATCH');
 const script=fileURLToPath(new URL('./age70-storage-host-inventory.mjs',import.meta.url));
 const proc=spawnSync(process.execPath,[script,'another.service'],{encoding:'utf8',timeout:2000});
 assert.equal(proc.status,2);
 assert.equal(proc.stdout,'');
});

test('absent controllers, missing units and unusable metadata stay unknown',()=>{
 const result=inventoryStorageHost({
  ...options((file,args)=>{
   if(file==='/usr/sbin/nft')return {status:1,stdout:'unexpected binary output'};
   if(args.at(-1).includes('watchdog'))throw Error('access denied');
   return {status:1,stdout:'LoadState=not-found\nActiveState=inactive\n'};
  }),read:()=>['cpu','memory'],
 });
 assert.equal(result.controllers.pids,false);
 assert.equal(result.nftVersion,null);
 assert.equal(result.units['age70-evidence-storage-watchdog.service'],null);
 assert.deepEqual(result.findings.map(row=>row.code),[
  'CONTROLLER_MISSING','OBSERVATION_UNAVAILABLE','CANDIDATE_UNIT_UNAVAILABLE','OBSERVATION_UNAVAILABLE',
 ]);
 assert.equal(result.status,'UNKNOWN');
});
