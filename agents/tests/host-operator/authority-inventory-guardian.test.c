/* Synthetic-only child processes; no target paths, cgroups or remote IO. */
#define AIG_TEST
#include "../../scripts/native/authority-inventory-guardian.c"
#include <assert.h>
static void put64(unsigned char *p,uint64_t v){for(unsigned i=0;i<8;i++){p[7-i]=(unsigned char)v;v>>=8;}}
static size_t profile(unsigned char p[1024]){
 memcpy(p,"AIG2",4);size_t off=4;
 for(unsigned i=0;i<14;i++){
  p[off]=0;p[off+1]=(unsigned char)(i+1);p[off+2]=0;p[off+3]=(unsigned char)aig_lengths[i];off+=4;
  memset(p+off,'a',aig_lengths[i]);
  if(i==0)memcpy(p+off,AIG_BASE,40);
  if(i==1)memcpy(p+off,AIG_TREE,40);
  if(i==6)put64(p+off,1000);
  if(i==9){uint64_t v[6]={5000,60000,2,67108864,8,16384};for(unsigned j=0;j<6;j++)put64(p+off+8*j,v[j]);}
  if(i==10)put64(p+off,131072);
  off+=aig_lengths[i];
 }return off;
}
static void watch_case(unsigned mode,enum aig_result expected){
 int p[2];assert(pipe2(p,O_CLOEXEC|O_NONBLOCK)==0);pid_t c=fork();assert(c>=0);
 if(c==0){close(p[0]);if(mode==0)_exit(0);if(mode==1)raise(SIGSTOP);if(mode==2){assert(write(p[1],"X",1)==1);}for(;;)pause();}
 bool reaped=false;enum aig_result r=aig_watch(c,p[0],30,&reaped);assert(reaped&&r==expected);close(p[0]);close(p[1]);
}
int main(void){
 unsigned char p[1024],q[1024];size_t n=profile(p);memcpy(q,p,n);struct aig_replay r={0};
 assert(aig_profile(p,n,q,n,999,&r));assert(!aig_profile(p,n,q,n,999,&r));
 r.consumed=false;assert(!aig_profile(p,n,q,n,1000,&r));
 for(size_t i=0;i<n;i++){unsigned char old=p[i];p[i]^=255;r.consumed=false;assert(!aig_profile(p,n,q,n,0,&r));assert(!r.consumed);p[i]=old;}
 for(size_t i=0;i<n;i++){r.consumed=false;assert(!aig_profile(p,i,q,n,0,&r));}
 /* Unknown/duplicate tags and invalid numeric policy fail even if an
  * untrusted provider supplies the same malformed expected envelope. */
 unsigned char bad[1024];memcpy(bad,p,n);bad[5]=2;r.consumed=false;assert(!aig_profile(bad,n,bad,n,0,&r));
 memcpy(bad,p,n);bad[5]=99;r.consumed=false;assert(!aig_profile(bad,n,bad,n,0,&r));
 memcpy(bad,p,n);bad[7]=39;r.consumed=false;assert(!aig_profile(bad,n,bad,n,0,&r));
 size_t offset=4;for(unsigned i=0;i<9;i++)offset+=4+aig_lengths[i];
 memcpy(bad,p,n);bad[offset+4+7]^=1;r.consumed=false;assert(!aig_profile(bad,n,bad,n,0,&r));
 p[n]=0;r.consumed=false;assert(!aig_profile(p,n+1,q,n,0,&r));
 struct aig_domain d={.memory=67108864,.swap=0,.pids=8,.v2=true,.controllers=true,.members_exact=true,.escape_denied=true,.read_only_to_children=true,.authenticated=true};memset(d.binding,'a',64);unsigned char binding[64];memset(binding,'a',64);
 assert(aig_domain_valid(&d,binding));d.authenticated=false;assert(!aig_domain_valid(&d,binding));d.authenticated=true;d.members_exact=false;assert(!aig_domain_valid(&d,binding));d.members_exact=true;d.escape_denied=false;assert(!aig_domain_valid(&d,binding));d.escape_denied=true;d.memory++;assert(!aig_domain_valid(&d,binding));d.memory--;d.pids++;assert(!aig_domain_valid(&d,binding));
 int pair[2];assert(socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,pair)==0);
 struct aig_stream_session stream={.fd=pair[0]};
 unsigned char bytes[32768];memset(bytes,42,sizeof(bytes));assert(aig_stream(&stream,bytes,5));assert(read(pair[1],bytes,5)==5);
 int capacity=1024;assert(setsockopt(pair[0],SOL_SOCKET,SO_SNDBUF,&capacity,sizeof(capacity))==0);
 bool blocked=false;for(unsigned i=0;i<100;i++)if(!aig_stream(&stream,bytes,sizeof(bytes))){blocked=true;break;}assert(blocked&&stream.poisoned);
 /* Drain all partial bytes. The socket is writable again but this session
  * remains terminal: no bytes may be emitted by a later smaller send. */
 assert(fcntl(pair[1],F_SETFL,O_NONBLOCK)==0);
 while(read(pair[1],bytes,sizeof(bytes))>0){}
 assert(errno==EAGAIN||errno==EWOULDBLOCK);
 assert(!aig_stream(&stream,bytes,5)&&stream.poisoned);
 errno=0;assert(read(pair[1],bytes,sizeof(bytes))==-1&&(errno==EAGAIN||errno==EWOULDBLOCK));
 assert(!aig_stream(&stream,bytes,1));
 close(pair[1]);assert(!aig_stream(&stream,bytes,5));close(pair[0]);struct aig_stream_session invalid={.fd=-1};assert(!aig_stream(&invalid,bytes,5)&&invalid.poisoned);
 watch_case(0,AIG_EXITED);watch_case(1,AIG_DEADLINE);watch_case(2,AIG_BREACH);watch_case(3,AIG_DEADLINE);
 puts("SYNTHETIC guardian PASS; NOT kernel-domain, watchdog-service or WORM qualification");return 0;
}
