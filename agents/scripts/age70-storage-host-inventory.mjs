#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { constants, openSync, readSync, closeSync, statfsSync } from 'node:fs';
import { hostname } from 'node:os';
import { fileURLToPath } from 'node:url';

const targetHost = 'thinkcentre01';
const mount = '/sys/fs/cgroup';
const unitNames = ['age70-evidence-storage.service','age70-evidence-storage-watchdog.service'];
const controllers = ['cpu','memory','pids'];
const maxRead = 4096;

function command(file,args) {
 const result=spawnSync(file,args,{
  cwd:'/',env:{PATH:'/usr/bin:/usr/sbin',LC_ALL:'C',SYSTEMD_PAGER:'cat'},
  stdio:['ignore','pipe','pipe'],encoding:'utf8',timeout:1000,killSignal:'SIGKILL',maxBuffer:maxRead,
 });
 // systemctl show can return status 1 for a missing unit with useful properties.
 if(result.error||result.signal||![0,1].includes(result.status))throw Error('OBSERVATION_UNAVAILABLE');
 return {status:result.status,stdout:result.stdout};
}

function readControllers() {
 const fd=openSync(mount+'/cgroup.controllers',constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
 try{
  const bytes=Buffer.alloc(maxRead+1);
  const length=readSync(fd,bytes,0,bytes.length,null);
  if(length===bytes.length)throw Error('OBSERVATION_UNAVAILABLE');
  return bytes.subarray(0,length).toString('utf8').trim().split(/\s+/);
 }finally{closeSync(fd);}
}

function readUnit(unit,run) {
 const {stdout}=run('/usr/bin/systemctl',['show','--no-pager','--property=LoadState','--property=ActiveState','--',unit]);
 const lines=stdout.trim().split('\n');
 const load=lines.find(line=>line.startsWith('LoadState='))?.slice(10);
 const active=lines.find(line=>line.startsWith('ActiveState='))?.slice(12);
 if(lines.length!==2||!['loaded','not-found','error','masked','bad-setting'].includes(load)||
  !['active','inactive','failed','activating','deactivating','reloading','maintenance','refreshing'].includes(active))
  throw Error('OBSERVATION_UNAVAILABLE');
 return {load,active};
}

export function inventoryStorageHost({
 host=hostname,cgroupType=()=>statfsSync(mount).type,read=readControllers,run=command,
}={}) {
 const findings=[];
 const capture=(name,fn)=>{
  try{return fn();}
  catch{findings.push({item:name,code:'OBSERVATION_UNAVAILABLE'});return null;}
 };
 const hostMatches=host()===targetHost;
 if(!hostMatches){
  return {status:'UNKNOWN',executionAuthorized:false,hostMatches,
   findings:[{item:'host',code:'TARGET_HOST_MISMATCH'}]};
 }
 const cgroupV2=capture('cgroup',()=>cgroupType()===0x63677270);
 if(cgroupV2===false)findings.push({item:'cgroup',code:'CGROUP_V2_REQUIRED'});
 const available=cgroupV2?capture('controllers',()=>read()):null;
 const required=available===null?null:Object.fromEntries(controllers.map(name=>[name,available.includes(name)]));
 if(required&&controllers.some(name=>!required[name]))findings.push({item:'controllers',code:'CONTROLLER_MISSING'});
 const nftVersion=capture('nftables',()=>{
  const result=run('/usr/sbin/nft',['--version']);
  const match=/^nftables v([0-9]+\.[0-9]+\.[0-9]+)(?: |$)/.exec(result.stdout.trim());
  if(result.status!==0||!match)throw Error('OBSERVATION_UNAVAILABLE');
  return match[1];
 });
 const units=Object.fromEntries(unitNames.map(name=>{
  const state=capture(name,()=>readUnit(name,run));
  if(state?.load!=='loaded'&&state)findings.push({item:name,code:'CANDIDATE_UNIT_UNAVAILABLE'});
  return [name,state];
 }));
 // Presence and load state alone cannot qualify any operational control.
 return {status:'UNKNOWN',executionAuthorized:false,hostMatches,cgroupV2,controllers:required,nftVersion,units,
  findings,unverified:['SUPERVISOR_ENFORCEMENT','NAMESPACE_AND_RULESET','ROLE_AND_RECORD_CUSTODY','TEARDOWN_AND_FINAL_ACCOUNTING']};
}

if(process.argv[1]&&fileURLToPath(import.meta.url)===process.argv[1]){
 if(process.argv.length!==2){
  console.error('age70-storage-host-inventory requires no arguments');
  process.exitCode=2;
 }else{
  console.log(JSON.stringify(inventoryStorageHost(),null,2));
 }
}
