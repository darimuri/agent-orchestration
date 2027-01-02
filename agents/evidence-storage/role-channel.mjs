// Only the trusted supervisor supplies channel. Binding is to this live private
// channel, RPC sequence and invocation; JSON facts cannot manufacture a channel.
export function bindRoleChannel(channel,onUnknown) {
 if(typeof channel?.send!=='function'||typeof channel?.on!=='function')throw Error('ROLE_UNKNOWN');
 let sequence=0,pending,dead=false,busy=false;
 const poison=()=>{if(dead)return;dead=true;onUnknown();pending?.reject(Error('ROLE_UNKNOWN'));pending=undefined;};
 channel.on('exit',poison);channel.on('disconnect',poison);channel.on('error',poison);
 channel.on('message',frame=>{
  if(dead)return;
  if(!pending||frame?.id!==pending.id||!['value','chunk','terminal','byte-only-ready'].includes(frame.type)){poison();return;}
  const wait=pending;pending=undefined;wait.resolve(frame);
 });
 const rpc=(type,payload={})=>new Promise((resolve,reject)=>{
  if(dead||pending||++sequence>2060){poison();reject(Error('ROLE_UNKNOWN'));return;}
  pending={id:sequence,resolve,reject};try{channel.send({id:sequence,type,...payload},error=>{if(error)poison();});}catch{poison();}
 });
 return Object.freeze({
  async confirmByteOnly() {
   const frame=await rpc('verify-byte-only');
   if(frame.type!=='byte-only-ready'){poison();throw Error('ROLE_UNKNOWN');}
  },
  async request(descriptor,{body}={}) {
   if(busy||dead){poison();throw Error('ROLE_UNKNOWN');}busy=true;
   const frame=await rpc('request',{descriptor,body});
   if(frame.type!=='value'||!['stream','control'].includes(frame.kind)||typeof frame.value!=='string'||Buffer.byteLength(frame.value)>8192){poison();throw Error('ROLE_UNKNOWN');}
   let settled=false,complete=frame.kind==='control';
   const value=frame.kind==='control'?frame.value:{metadataJSON:frame.value,body:(async function*(){try{for(;;){const item=await rpc('next');if(item.type!=='chunk'||typeof item.done!=='boolean')throw Error('ROLE_UNKNOWN');if(item.done){complete=true;break;}if(!(item.body instanceof Uint8Array)||item.body.length>65536)throw Error('ROLE_UNKNOWN');yield item.body;}}finally{if(!complete)poison();}})()};
   return Object.freeze({value,async settle(){if(settled||!complete){poison();throw Error('ROLE_UNKNOWN');}settled=true;const terminal=await rpc('settle');if(terminal.type!=='terminal'){poison();throw Error('ROLE_UNKNOWN');}busy=false;return terminal.facts;}});
  },
  close(){if(busy||pending)poison();else dead=true;}
 });
}
