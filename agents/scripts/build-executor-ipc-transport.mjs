// Explicit source/test build only. Does not install or activate a transport.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
export const transportFlags=Object.freeze(['-std=c17','-O2','-Wall','-Wextra','-Werror','-Wconversion','-Wshadow','-Wformat=2','-fstack-protector-strong','-D_FORTIFY_SOURCE=2','-fPIE','-pie','-Wl,-z,relro,-z,now,-z,noexecstack']);
export function buildExecutorIpcTransport(directory){
 if(arguments.length!==1||process.platform!=='linux'||fs.realpathSync(directory)!==directory)throw Error('transport_build_denied');
 const st=fs.lstatSync(directory);if(!st.isDirectory()||st.uid!==process.getuid()||(st.mode&0o7777)!==0o700)throw Error('transport_build_denied');
 const source=fileURLToPath(new URL('../host-operator-auth/native/executor-ipc-transport.c',import.meta.url)),binary=path.join(directory,'executor-ipc-transport');
 if(fs.existsSync(binary))throw Error('transport_build_denied');
 const result=spawnSync('/usr/bin/cc',['-B/usr/bin/',...transportFlags,source,'-o',binary],{env:{LANG:'C',LC_ALL:'C'},encoding:'utf8',timeout:60000,maxBuffer:1048576});
 if(result.error||result.status!==0)throw Error('transport_build_failed: '+result.stderr);
 fs.chmodSync(binary,0o700);return Object.freeze({binary,binaryDigest:createHash('sha256').update(fs.readFileSync(binary)).digest('hex')});
}
