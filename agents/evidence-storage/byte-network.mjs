import { isIP } from 'node:net';

// This policy is handed to a trusted external enforcer. A Node counter or a
// matching policy object cannot enforce limits on bytes reaching the interface.
export function byteNetworkPolicy(input, expectedBytes) {
 const keys=['endpoint','address','maxTxBytes','maxRxBytes'];
 if(!input||typeof input!=='object'||Object.keys(input).length!==keys.length||
  !keys.every(key=>Object.hasOwn(input,key)))throw Error('NETWORK_UNKNOWN');
 const {endpoint,address,maxTxBytes,maxRxBytes}=input;
 const origin=new URL(endpoint);
 if(typeof endpoint!=='string'||origin.protocol!=='https:'||origin.origin!==endpoint||
  !isIP(address)||!Number.isSafeInteger(expectedBytes)||expectedBytes<1||
  ![maxTxBytes,maxRxBytes].every(n=>Number.isSafeInteger(n)&&n>expectedBytes)){
  throw Error('NETWORK_UNKNOWN');
 }
 return Object.freeze({endpoint,address,maxTxBytes,maxRxBytes,maxConnectionAttempts:2,maxOpenConnections:1,dns:false});
}
