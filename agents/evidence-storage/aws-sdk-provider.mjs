// Concrete pinned SDK binding. Import performs no IO; calling request is an
// explicit capability effect and requires separately approved runtime authority.
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import {Readable} from 'node:stream';
import {performance} from 'node:perf_hooks';
import {createHash} from 'node:crypto';
import {S3Client,PutObjectCommand,GetObjectCommand,GetObjectRetentionCommand,GetBucketVersioningCommand,GetObjectLockConfigurationCommand} from '@aws-sdk/client-s3';
import {NodeHttpHandler} from '@smithy/node-http-handler';
import {decoded,digest,version,frozen,knownObservation} from './readback.mjs';
import {CLOCK_SCHEMA} from './contract.mjs';
import {byteNetworkPolicy} from './byte-network.mjs';
const exact=x=>({exact:x});
export const SDK_OVERHEAD_BYTES=33554432; // conservative admission reserve, NOT RSS proof
export const PROVIDER_SCHEMA=frozen({version:exact(2),role:{oneOf:['uploader','verifier','observer']},endpoint:'text',bucket:'text',key:'text',region:'text',addressing:exact('path'),providerRef:'digest',transportRef:'digest',principalDigest:'digest',custodyDigest:'digest',caDigest:'digest',creationEvidenceDigest:'digest',clockEvidenceDigest:'digest',expectedBytes:'integer',expectedSha256:'digest',memoryBytes:'integer',issuedMonotonicMs:'integer',originalDeadlineMonotonicMs:'integer',bootDigest:'digest',validUntilEpochMs:'integer'});
const fail=()=>{throw Error('TRANSPORT_UNKNOWN');};
const bytesHash=b=>createHash('sha256').update(b).digest('hex');
const operations={uploader:['PUT'],verifier:['GET_EXACT_VERSION','GET_RETENTION_EXACT_VERSION'],observer:['GET_BUCKET_VERSIONING','GET_BUCKET_LOCK_CONFIG']};
const methods={PUT:'PUT',GET_EXACT_VERSION:'GET',GET_RETENTION_EXACT_VERSION:'GET',GET_BUCKET_VERSIONING:'GET',GET_BUCKET_LOCK_CONFIG:'GET'};
const queryFor=(op,v)=>op==='GET_EXACT_VERSION'?{versionId:v,'x-id':'GetObject'}:op==='GET_RETENTION_EXACT_VERSION'?{retention:'',versionId:v}:op==='GET_BUCKET_VERSIONING'?{versioning:''}:op==='GET_BUCKET_LOCK_CONFIG'?{'object-lock':''}:{'x-id':'PutObject'};
const sameQuery=(a,b)=>{const keys=Object.keys(a??{}).sort();return JSON.stringify(keys)===JSON.stringify(Object.keys(b).sort())&&keys.every(k=>a[k]===b[k]);};
const encodePath=s=>s.split('/').map(encodeURIComponent).join('/');
const quiet=frozen({trace(){},debug(){},info(){},warn(){},error(){}});
// testHandler is trusted code for disconnected serializer tests ONLY. Its TLS
// assertions remain SYNTHETIC; callers cannot mistake it for an authenticated peer.
export function createAwsCapability({configJSON,caBytes,credentials,clock,creationEvidence,testHandler,testHooks,
 byteOnly=false,network,verifyRoleNetwork}) {
 const c=frozen(decoded(configJSON,PROVIDER_SCHEMA)),u=new URL(c.endpoint);
 const networkPolicy=network===undefined?undefined:byteNetworkPolicy(network,c.expectedBytes);
 if(networkPolicy&&(networkPolicy.endpoint!==c.endpoint||testHandler||testHooks||
  typeof verifyRoleNetwork!=='function'||(c.role!=='uploader'&&!byteOnly)))fail();
 if(typeof byteOnly!=='boolean'||(byteOnly&&(c.role!=='verifier'||(!networkPolicy&&!testHandler&&
  !['handler','rawSocket','tlsSocket'].every(name=>typeof testHooks?.[name]==='function')))))fail();
 const allowedOperations=byteOnly?['GET_EXACT_VERSION']:operations[c.role];
 if(u.protocol!=='https:'||u.origin!==c.endpoint||u.username||u.password||/[\\%]/.test(c.endpoint)||!u.hostname||!/^[-a-z0-9]+$/.test(c.region)||!/^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/.test(c.bucket)||!c.key.split('/').every(x=>/^[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}$/.test(x)&&x!=='.'&&x!=='..'))fail();
 if(!(caBytes instanceof Uint8Array)||!caBytes.length||caBytes.length>65536||bytesHash(caBytes)!==c.caDigest||typeof credentials!=='function'||typeof clock!=='function'||!c.expectedBytes||c.expectedBytes>4194304||c.memoryBytes>67108864||c.memoryBytes<SDK_OVERHEAD_BYTES+2*c.expectedBytes+131072)fail();
 const ca=Buffer.from(caBytes);let lastMono=c.issuedMonotonicMs,lastEpoch=0;
 const check=()=>{const t=decoded(clock(),CLOCK_SCHEMA);if(t.bootDigest!==c.bootDigest||t.timeEvidenceDigest!==c.clockEvidenceDigest||t.nowMonotonicMs<lastMono||t.nowEpochMs<lastEpoch||t.nowMonotonicMs>=c.originalDeadlineMonotonicMs||t.nowEpochMs>=c.validUntilEpochMs)fail();lastMono=t.nowMonotonicMs;lastEpoch=t.nowEpochMs;return t;};
 if(c.originalDeadlineMonotonicMs<=c.issuedMonotonicMs||c.originalDeadlineMonotonicMs-c.issuedMonotonicMs>60000)fail();
 const initial=check(),realDeadline=performance.now()+c.originalDeadlineMonotonicMs-initial.nowMonotonicMs;
 const provider=frozen({providerRef:c.providerRef,principalDigest:c.principalDigest,custodyDigest:c.custodyDigest});
 let usedPut=false,calls=0,busy=false,dead=false,cachedCredentials;
 const active=new Set();
 const lifecycles=new WeakMap();
 function begin(signal,onUnknown) {
  const token=Object.freeze(Object.assign(function opaqueLifecycle(){fail();},{toJSON(){fail();}}));
  let resolve;
  const s={used:false,attempts:0,connected:0,closed:0,dispatches:0,ended:false,cleanup:false,body:false,unknown:false,settled:false,sockets:new Set(),promise:new Promise(r=>{resolve=r;})};
  s.finish=()=>{
   if(s.settled)return;
   if(performance.now()>=realDeadline)s.unknown=true;
   if(s.unknown||(s.ended&&s.cleanup&&s.body&&s.closed===s.sockets.size)) {
    s.settled=true;clearTimeout(s.timer);if(signal instanceof AbortSignal)signal.removeEventListener('abort',s.abort);
    resolve(Object.freeze({version:1,state:s.unknown?'UNKNOWN':'TERMINAL',socketAttempts:s.attempts,connected:s.connected,closed:s.closed,dispatches:s.dispatches,synthetic:!!(testHandler||testHooks)}));
   }
  };
  s.poison=()=>{s.unknown=true;dead=true;try{onUnknown?.();}catch{}s.finish();};
  s.timer=setTimeout(s.poison,Math.max(0,Math.min(60000,realDeadline-performance.now())));
  s.abort=s.poison;if(signal instanceof AbortSignal)signal.addEventListener('abort',s.abort,{once:true});
  lifecycles.set(token,s);return {token,s};
 }
 function observe(s,socket,raw) {
  if(!socket||typeof socket.on!=='function'||s.sockets.has(socket)||socket.closed===true){s.poison();fail();}
  s.sockets.add(socket);let closed=false,connected=false;
  if(raw)socket.on('connect',()=>{if(closed||connected||s.settled){s.poison();return;}connected=true;s.connected++;});
  socket.on('close',()=>{if(closed||s.settled){s.poison();return;}closed=true;s.closed++;s.finish();});
  socket.on('error',()=>{});
 }
 function ownedAgent(s) {
  const agent=new https.Agent({ca,rejectUnauthorized:true,checkServerIdentity:(name,cert)=>name===u.hostname?tls.checkServerIdentity(name,cert):Error('TLS_IDENTITY'),servername:u.hostname,keepAlive:false,maxSockets:1,maxTotalSockets:1,maxFreeSockets:0,maxCachedSessions:0});
  agent.createConnection=options=>{
   // Count/veto before allocation or connect. Disable address-family racing.
   if(performance.now()>=realDeadline||s.settled||s.cleanup||s.attempts!==0){s.poison();fail();}s.attempts++;
   let raw,secure;
   try {
    raw=testHooks?testHooks.rawSocket():new net.Socket();observe(s,raw,true);
    raw.connect({host:networkPolicy?.address??u.hostname,port:Number(u.port||443),autoSelectFamily:false});
    const settings={...options,ca,rejectUnauthorized:true,servername:u.hostname,checkServerIdentity:(name,cert)=>name===u.hostname?tls.checkServerIdentity(name,cert):Error('TLS_IDENTITY'),autoSelectFamily:false,socket:raw};
    secure=testHooks?testHooks.tlsSocket(settings):tls.connect(settings);
    if(secure!==raw)observe(s,secure,false);
    return secure;
   }catch{s.poison();try{secure?.destroy();raw?.destroy();}catch{}fail();}
  };
  return agent;
 }
 async function request(d,{signal,body,provider:presented,onLifecycle,onUnknown}={}) {
  // Installed before validation, credentials, signing, handler or socket work.
  const {token,s}=begin(signal,onUnknown);let entered=false;
  try {
   onLifecycle?.(token);
   return await run(d,{signal,body,presented,s,enter:()=>{entered=true;}});
  }finally{s.ended=true;if(!entered){s.body=true;s.cleanup=true;}s.finish();}
 }
 async function run(d,{signal,body,presented,s,enter}) {
  if(dead||busy||presented!==provider||!(signal instanceof AbortSignal)||signal.aborted||!allowedOperations.includes(d?.operation))fail();
  const op=d.operation;
  for(const[k,v]of Object.entries({endpoint:c.endpoint,bucket:c.bucket,key:op.startsWith('GET_BUCKET_')?null:c.key,providerRef:c.providerRef,transportRef:c.transportRef,principalDigest:c.principalDigest,custodyDigest:c.custodyDigest,caDigest:c.caDigest,verifyCertificate:true,verifyHostname:true,redirects:false,retries:0,maxConnections:1,originalDeadlineMonotonicMs:c.originalDeadlineMonotonicMs}))if(d[k]!==v)fail();
  if(d.maxResponseBytes!==(op==='GET_EXACT_VERSION'?c.expectedBytes:8192)||d.ifNoneMatch!==(op==='PUT'?'*':null)||d.contentLength!==(op==='PUT'?c.expectedBytes:null))fail();
  if(c.role==='verifier')version(d.versionId);else if(d.versionId!==null)fail();
  if(op==='PUT'){if(usedPut||!(body instanceof Uint8Array)||body.byteLength!==c.expectedBytes||bytesHash(body)!==c.expectedSha256)fail();usedPut=true;}else if(body!==undefined)fail();
  if(++calls>allowedOperations.length)fail();busy=true;
  const t=check(),remaining=Math.min(c.originalDeadlineMonotonicMs-t.nowMonotonicMs,realDeadline-performance.now());if(remaining<=0){busy=false;fail();}
  enter();
  const controller=new AbortController();active.add(controller);const abort=()=>{controller.abort();if(streamPending)close();};signal.addEventListener('abort',abort,{once:true});
  let timer,agent,client,handler,streamPending=false,closed=false,known={},peer,writeObserved=false;
  const stopped=new Promise((_,reject)=>{controller.signal.addEventListener('abort',()=>reject(Error('TRANSPORT_UNKNOWN')),{once:true});timer=setTimeout(()=>{controller.abort();if(streamPending)close();},remaining);});
  // A late failure outside an await must not create an unhandled rejection.
  stopped.catch(()=>{});
  const wait=fn=>Promise.race([Promise.resolve().then(fn),stopped]);
  const sources=new Set();
  const bodyClosed=()=>{s.body=[...sources].every(x=>x.readableEnded||x.closed);s.finish();};
  const close=()=>{if(closed)return;closed=true;clearTimeout(timer);signal.removeEventListener('abort',abort);controller.abort();active.delete(controller);
   try {
    for(const source of sources){source.once('close',bodyClosed);if(!source.readableEnded&&!source.closed)source.destroy();}
    handler?.destroy?.();agent?.destroy();for(const socket of s.sockets)if(!socket.closed)socket.destroy();
    s.cleanup=true;bodyClosed();
   }catch{s.poison();}busy=false;s.finish();
  };
  function tlsRecord(raw) {
   if(testHandler||testHooks){const v=decoded(JSON.stringify(raw),{endpoint:'text',caDigest:'digest',hostname:'text',chainVerified:exact(true),hostnameVerified:exact(true),redirected:exact(false),evidenceDigest:'digest'});if(v.endpoint!==c.endpoint||v.caDigest!==c.caDigest||v.hostname!==u.hostname)fail();return v;}
   const socket=raw?.socket;if(!socket?.encrypted||socket.authorized!==true)fail();const cert=socket.getPeerCertificate();if(!cert?.raw||tls.checkServerIdentity(u.hostname,cert))fail();
   return {endpoint:c.endpoint,caDigest:c.caDigest,hostname:u.hostname,chainVerified:true,hostnameVerified:true,redirected:false,evidenceDigest:digest({caDigest:c.caDigest,peerCertificateSha256:bytesHash(cert.raw),hostname:u.hostname})};
  }
  function bounded(source,limit) {
   return Readable.from((async function*(){
    let count=0,total=0,tail='';
    const iterator=source?.[Symbol.asyncIterator]?.();
    if(!iterator)fail();
    try {
     for(;;){
      const item=await wait(()=>iterator.next());
      if(item.done)break;
      const bytes=item.value;
      if(!(bytes instanceof Uint8Array)||!bytes.length||(total+=bytes.length)>limit)fail();
      if(op!=='GET_EXACT_VERSION'){
       const text=tail+Buffer.from(bytes).toString('latin1');
       if(/<!DOCTYPE|<!ENTITY/i.test(text))fail();
       tail=text.slice(-16);
      }
      // Node may coalesce real TLS reads before the IPC consumer pulls.
      // Keep the cumulative response and emitted IPC frames bounded.
      if(bytes.length>65536&&!(networkPolicy&&op==='GET_EXACT_VERSION'))fail();
      for(let offset=0;offset<bytes.length;offset+=65536){
       if(++count>1024)fail();
       yield bytes.subarray(offset,offset+65536);
      }
     }
    }finally{source?.destroy?.();}
   })());
  }
  try {
   if(networkPolicy&&await wait(()=>verifyRoleNetwork(controller.signal))!==true)fail();
   if(!cachedCredentials){const v=await wait(()=>credentials());if(!v||typeof v.accessKeyId!=='string'||typeof v.secretAccessKey!=='string'||!v.accessKeyId.length||!v.secretAccessKey.length||v.accessKeyId.length>2048||v.secretAccessKey.length>2048||(v.sessionToken!==undefined&&(typeof v.sessionToken!=='string'||v.sessionToken.length>2048)))fail();const expiry=v.expiration?.getTime?.()??c.validUntilEpochMs;if(!Number.isSafeInteger(expiry)||expiry<=check().nowEpochMs+remaining)fail();cachedCredentials=Object.freeze({accessKeyId:v.accessKeyId,secretAccessKey:v.secretAccessKey,...(v.sessionToken?{sessionToken:v.sessionToken}:{}),expiration:new Date(expiry)});}
   if(cachedCredentials.expiration.getTime()<=check().nowEpochMs+remaining)fail();
   agent=ownedAgent(s);
   // NodeHttpHandler4.14.2 does not expose maxHeaderSize. Set ClientRequest's
   // parser bound before socket assignment; no global agent/config mutation.
   let finished;const writeFinished=new Promise(resolve=>{finished=resolve;});
   const add=agent.addRequest;agent.addRequest=function(req,options){options.maxHeaderSize=8192;req.maxHeaderSize=8192;req.maxHeadersCount=64;req.once('finish',()=>{writeObserved=true;finished();});return add.call(this,req,options);};
   handler=testHandler??(testHooks?.handler?testHooks.handler(agent):new NodeHttpHandler({httpsAgent:agent,connectionTimeout:Math.min(5000,remaining),requestTimeout:remaining,socketTimeout:remaining,throwOnRequestTimeout:true,logger:quiet}));
   let dispatches=0;
   const guarded={metadata:{handlerProtocol:'http/1.1'},destroy(){handler.destroy?.();},async handle(req,opts){
    if(++s.dispatches!==1||++dispatches!==1||controller.signal.aborted||req.protocol!=='https:'||req.hostname!==u.hostname||(req.port??443)!==Number(u.port||443)||req.method!==methods[op]||req.path!==('/'+c.bucket+(op.startsWith('GET_BUCKET_')?'/':'/'+encodePath(c.key)))||req.username||req.password||req.fragment||!sameQuery(req.query,queryFor(op,d.versionId)))fail();
    const h=Object.fromEntries(Object.entries(req.headers??{}).map(([k,v])=>[k.toLowerCase(),v]));
    if(h.host!==u.host||typeof h.authorization!=='string'||Object.keys(h).some(k=>/^x-amz-(object-lock|acl|tagging|copy-source|bypass)/.test(k))||h['transfer-encoding']||String(h['content-encoding']??'').includes('aws-chunked'))fail();
    if(op==='PUT'&&(h['if-none-match']!=='*'||h['content-length']!==String(c.expectedBytes)||h['x-amz-content-sha256']!==c.expectedSha256||bytesHash(req.body)!==c.expectedSha256))fail();
    let r;try{r=await wait(()=>handler.handle(req,{...opts,abortSignal:controller.signal}));}catch{s.poison();fail();}const res=r.response;
    if(res?.body)sources.add(res.body);
    if(testHandler)s.unknown=true; // serializer-only hook proves no socket lifecycle
    const hdr=res?.headers;if(!hdr||Object.keys(hdr).length>64||Buffer.byteLength(JSON.stringify(hdr))>8192||!Number.isInteger(res.statusCode))fail();
    known=knownObservation(JSON.stringify({status:res.statusCode,versionId:hdr['x-amz-version-id'],contentLength:Number(hdr['content-length'])}));
    if(hdr['content-encoding']||(!testHandler&&res.body.rawHeaders?.length>128))fail();
    peer=tlsRecord(testHooks?.tlsObservation?testHooks.tlsObservation(res.body):(testHandler||testHooks)?r.tls:res.body);
    if(op==='PUT'){if(testHandler||testHooks?.handler){if(r.requestBodyComplete!==true)fail();writeObserved=true;}else await wait(()=>writeFinished);}
    // Bound before SDK XML/error collection and before returning streaming GET.
    res.body=bounded(res.body,res.statusCode===200&&op==='GET_EXACT_VERSION'?c.expectedBytes:8192);return r;
   }};
   client=new S3Client({endpoint:c.endpoint,region:c.region,forcePathStyle:true,credentials:{...cachedCredentials,expiration:new Date(cachedCredentials.expiration.getTime())},credentialDefaultProvider:()=>()=>{fail();},requestHandler:guarded,maxAttempts:1,retryMode:'standard',defaultsMode:'standard',followRegionRedirects:false,useArnRegion:false,useDualstackEndpoint:false,useFipsEndpoint:false,useAccelerateEndpoint:false,useGlobalEndpoint:false,disableS3ExpressSessionAuth:true,authSchemePreference:['aws.auth#sigv4'],sigv4aSigningRegionSet:[],userAgentAppId:'age72-source',defaultUserAgentProvider:async()=>[['age72-source','2']],requestChecksumCalculation:'WHEN_REQUIRED',responseChecksumValidation:'WHEN_REQUIRED',logger:quiet});
   const input={Bucket:c.bucket,...(op.startsWith('GET_BUCKET_')?{}:{Key:c.key}),...(c.role==='verifier'?{VersionId:d.versionId}:{})};
   const command=op==='PUT'?new PutObjectCommand({...input,Body:body,ContentLength:c.expectedBytes,IfNoneMatch:'*',ChecksumSHA256:Buffer.from(c.expectedSha256,'hex').toString('base64')}):op==='GET_EXACT_VERSION'?new GetObjectCommand(input):op==='GET_RETENTION_EXACT_VERSION'?new GetObjectRetentionCommand(input):op==='GET_BUCKET_VERSIONING'?new GetBucketVersioningCommand(input):new GetObjectLockConfigurationCommand(input);
   const out=await wait(()=>client.send(command,{abortSignal:controller.signal}));
   const common={status:out.$metadata.httpStatusCode,tls:peer};if(common.status!==200)fail();
   if(op==='PUT'){version(out.VersionId);if(!writeObserved||bytesHash(body)!==c.expectedSha256)fail();return JSON.stringify({...common,versionId:out.VersionId,streamedBytes:body.byteLength,streamedSha256:bytesHash(body),completeBody:true});}
   if(op==='GET_EXACT_VERSION'){
    version(out.VersionId);if(out.VersionId!==d.versionId||out.ContentLength!==c.expectedBytes)fail();
    const metadata={...common,versionId:out.VersionId,contentLength:out.ContentLength};
    if(!byteOnly){
     if(typeof creationEvidence!=='function')fail();
     const e=decoded(await wait(()=>creationEvidence(Object.freeze({bucket:c.bucket,key:c.key,versionId:out.VersionId,creationMethodEvidenceDigest:c.creationEvidenceDigest}),controller.signal)),{bucket:'text',key:'text',versionId:'text',upperBoundEpochMs:'integer',evidenceDigest:'digest'});
     if(e.bucket!==c.bucket||e.key!==c.key||e.versionId!==out.VersionId||e.evidenceDigest!==c.creationEvidenceDigest||e.upperBoundEpochMs>check().nowEpochMs)fail();
     Object.assign(metadata,{creationUpperBoundEpochMs:e.upperBoundEpochMs,creationEvidenceDigest:e.evidenceDigest});
    }
    streamPending=true;const metadataJSON=JSON.stringify(metadata);
    return {metadataJSON,body:(async function*(){try{for await(const b of out.Body){if(controller.signal.aborted)fail();yield b;}}finally{out.Body?.destroy?.();close();}})()};
   }
   if(op==='GET_RETENTION_EXACT_VERSION'){const until=out.Retention?.RetainUntilDate?.getTime?.();if(out.Retention?.Mode!=='COMPLIANCE'||!Number.isSafeInteger(until))fail();return JSON.stringify({...common,versionId:d.versionId,mode:out.Retention.Mode,retainUntilEpochMs:until});}
   if(op==='GET_BUCKET_VERSIONING'){const enabled=out.Status==='Enabled';return JSON.stringify({...common,enabled,evidenceDigest:digest({enabled})});}
   const config=out.ObjectLockConfiguration,normalized={enabled:config?.ObjectLockEnabled==='Enabled',mode:config?.Rule?.DefaultRetention?.Mode,defaultDays:config?.Rule?.DefaultRetention?.Days};
   if(config?.Rule?.DefaultRetention?.Years!==undefined||normalized.mode!=='COMPLIANCE'||!Number.isSafeInteger(normalized.defaultDays))fail();
   return JSON.stringify({...common,...normalized,evidenceDigest:digest(normalized)});
  } catch {
   // Never expose SDK request/headers/credentials/exception text. A known status
   // and opaque version are reconciliation observations even if deserialization
   // or TLS failed; they do not acquire TLS/acceptance assertions.
   if(Object.keys(known).length)return op==='GET_EXACT_VERSION'?{metadataJSON:JSON.stringify(known),body:Readable.from([])}:JSON.stringify(known);
   fail();
  } finally {if(!streamPending)close();}
 }
 return Object.freeze({provider,transport:Object.freeze({transportRef:c.transportRef,observationSource:(testHandler||testHooks)?'SYNTHETIC_SDK_HANDLER':'PINNED_NODE_TLS_HANDLER',request}),async awaitLifecycle(token){const s=lifecycles.get(token);if(!s||s.used)throw Error('LIFECYCLE_UNKNOWN');s.used=true;return s.promise;},destroy(){dead=true;for(const c of active)c.abort();}});
}
