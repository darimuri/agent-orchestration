import { parseNftJSON } from './contract.mjs';
import { digest } from './readback.mjs';

const counters = ['tx_accepted','rx_accepted','tx_refused','rx_refused',
 'syn_accepted','syn_refused','outside_output','outside_input'];
const sha256 = value => typeof value==='string'&&/^[a-f0-9]{64}$/.test(value)&&!/^0+$/.test(value);
const uint = value => Number.isSafeInteger(value)&&value>=0;
const deny = () => { throw Error('NETWORK_UNKNOWN'); };

// Read the full ruleset from a pinned private namespace. Normalize dynamic
// accounting fields, while retaining a separate digest with kernel handles.
export function inspectNftByteRuleset(raw) {
 const value=parseNftJSON(raw);
 if(Object.keys(value).length!==1||!Array.isArray(value.nftables))deny();
 const found={},quotas={},tables=[];
 const stationary=value.nftables.flatMap(entry=>{
  const [kind]=Object.keys(entry);
  if(Object.keys(entry).length!==1||!['metainfo','table','chain','rule','counter','quota'].includes(kind))deny();
  const object=entry[kind];
  if(kind==='metainfo'){if(object.json_schema_version!==1)deny();return [];}
  if(object.family!=='inet'||!uint(object.handle))deny();
  if(kind==='table')tables.push(object.name);
  if(kind==='counter'){
   const {packets,bytes,...identity}=object;
   if(!counters.includes(identity.name)||Object.hasOwn(found,identity.name)||!uint(packets)||!uint(bytes))deny();
   found[identity.name]=Object.freeze({packets,bytes});
   return [{counter:identity}];
  }
  if(kind==='quota'){
   const {used,...identity}=object;
   if(!['tx_limit','rx_limit'].includes(identity.name)||Object.hasOwn(quotas,identity.name)||
    !uint(used)||!uint(identity.bytes)||identity.bytes===0||identity.inv!==false)deny();
   quotas[identity.name]=identity.bytes;
   return [{quota:identity}];
  }
  return [entry];
 });
 if(tables.length!==1||counters.some(name=>!Object.hasOwn(found,name))||
  !Object.hasOwn(quotas,'tx_limit')||!Object.hasOwn(quotas,'rx_limit')||
  stationary.some(entry=>{const [object]=Object.values(entry);return (object.table??object.name)!==tables[0];}))deny();
 const policy=stationary.map(entry=>{
  const [[kind,{handle,...object}]]=Object.entries(entry);
  return {[kind]:object};
 });
 return Object.freeze({
  rulesetDigest:digest(policy),instanceDigest:digest(stationary),
  quotas:Object.freeze(quotas),counters:Object.freeze(found),
 });
}

// The process supervisor owns the pinned namespace and exposes read-only nft
// access plus independent socket/teardown evidence. The custodian owns a
// separate create-only receipt store. Neither comes from the role process.
export function createNftByteNetworkAdapter({approval,namespace,custody}) {
 const fixed=Object.freeze({...approval});
 if(!['bindingDigest','namespaceDigest','rulesetDigest','attemptId','nonce'].every(key=>sha256(fixed[key]))||
  typeof namespace?.inspect!=='function'||typeof namespace?.readRuleset!=='function'||
  typeof custody?.consume!=='function'||typeof custody?.persistNetworkReceipt!=='function')deny();
 let used=false,bound,instance,last,reading=false,failed=false,receiptTried=false;
 function inspectIdentity(state) {
  if(state?.bindingDigest!==fixed.bindingDigest||state.namespaceDigest!==fixed.namespaceDigest||
   !uint(state.activeConnections)||!uint(state.connectionAttempts)||
   typeof state.sealed!=='boolean'||state.isolated!==true||
   state.rolesCanConfigure!==false)deny();
  return {activeConnections:state.activeConnections,connectionAttempts:state.connectionAttempts,sealed:state.sealed};
 }
 async function observe(binding) {
  if(digest(binding)!==fixed.bindingDigest||binding.dns!==false||
   binding.maxConnectionAttempts!==2||binding.maxOpenConnections!==1)deny();
  const prior=inspectIdentity(await namespace.inspect());
  const snapshot=inspectNftByteRuleset(await namespace.readRuleset(fixed.namespaceDigest));
  const after=inspectIdentity(await namespace.inspect());
  if(prior.activeConnections!==after.activeConnections||prior.connectionAttempts!==after.connectionAttempts||
   prior.sealed!==after.sealed||
   snapshot.rulesetDigest!==fixed.rulesetDigest||(instance&&instance!==snapshot.instanceDigest)||
   snapshot.quotas.tx_limit!==binding.maxTxBytes||snapshot.quotas.rx_limit!==binding.maxRxBytes)deny();
  const entries=snapshot.counters;
  if(entries.syn_accepted.packets!==after.connectionAttempts)deny();
  if(last&&counters.some(name=>entries[name].packets<last.entries[name].packets||
   entries[name].bytes<last.entries[name].bytes))deny();
  const refused=['tx_refused','rx_refused','syn_refused','outside_output','outside_input']
   .some(name=>entries[name].packets!==0||entries[name].bytes!==0);
  const status=Object.freeze({
   bindingDigest:fixed.bindingDigest,enforced:true,refused,...after,
   dnsRequests:0,
   txBytes:entries.tx_accepted.bytes,rxBytes:entries.rx_accepted.bytes,
  });
  return {status,entries,instanceDigest:snapshot.instanceDigest};
 }
 return Object.freeze({
  async verifyNetworkEnforcement(binding) {
   if(used)deny();
   used=true;
   const observed=await observe(binding);
   if(observed.status.sealed||observed.status.activeConnections!==0||
    counters.some(name=>observed.entries[name].packets||observed.entries[name].bytes))deny();
   if(await custody.consume({stage:'NETWORK',attemptId:fixed.attemptId,nonce:fixed.nonce,
    originalPlanDigest:binding.originalPlanDigest})!==true)deny();
   bound=Object.freeze({...binding});instance=observed.instanceDigest;last=observed;
   return true;
  },
  async networkSnapshot(binding) {
   if(!bound||reading||failed||receiptTried||last.status.sealed)deny();
   reading=true;
   try {last=await observe(binding);return last.status;}
   catch {failed=true;deny();}
   finally {reading=false;}
  },
  async persistNetworkReceipt(receipt,signal) {
   if(!bound||reading||failed||receiptTried)deny();
   receiptTried=true;
   const {status}=last;
   if(!(signal instanceof AbortSignal)||signal.aborted||!status.sealed||status.refused||status.activeConnections!==0||
    status.connectionAttempts>bound.maxConnectionAttempts||
    status.txBytes>bound.maxTxBytes||status.rxBytes>bound.maxRxBytes||
    receipt?.version!==1||receipt.bindingDigest!==fixed.bindingDigest||
    receipt.originalPlanDigest!==bound.originalPlanDigest||receipt.policyDigest!==bound.policyDigest||
    receipt.deadlineMonotonicMs!==bound.deadlineMonotonicMs||receipt.remoteQualification!=='UNPROVEN'||
    receipt.sealed!==true||receipt.socketAttempts!==status.connectionAttempts||
    receipt.txBytes!==status.txBytes||receipt.rxBytes!==status.rxBytes)deny();
   return custody.persistNetworkReceipt(Object.freeze({
    ...receipt,namespaceDigest:fixed.namespaceDigest,rulesetDigest:fixed.rulesetDigest,instanceDigest:instance,
   }),signal);
  },
 });
}
