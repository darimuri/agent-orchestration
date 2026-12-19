/* B0-R2 source-only. FD3=profile, FD4=guardian control, FD5=evidence,
 * FD6=receipt are FUTURE roles, never read by either production main.
 * No credential, cgroup mutation, target path, loader or sink access here.
 * An expected profile MUST come from an independently authenticated launcher;
 * byte equality and peer credentials alone do not establish that trust.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <sys/timerfd.h>
#include <sys/syscall.h>
#include <time.h>
#define AIG_UNUSED __attribute__((unused))
#define AIG_BASE "577b630ca513dcc3a085faa7792b02cf505fc353"
#define AIG_TREE "ee1ad156c1d5ed45fe1c75850fd897bff0dfbe36"
/* Canonical binary envelope: AIG2, followed by 14 ordered TLVs. Tags and
 * lengths are unsigned BE16. Every field is mandatory, exactly once; canonical
 * order excludes duplicate, extra and unknown tags. Max wire size is 1024.
 * 1 base40, 2 tree40, 3 artifact64, 4 profile64, 5 session64, 6 nonce64,
 * 7 expiry monotonic-ms8, 8 peer identity64, 9 domain identity64,
 * 10 limits48 (six BE64: wall/total/cpu/memory/pids/output),
 * 11 total output8, 12 host64, 13 boot64, 14 accounting-boundary64.
 * There is deliberately NO aggregate CPU ceiling or runtime path/argv field.
 */
static const size_t aig_lengths[14]={40,40,64,64,64,64,8,64,64,48,8,64,64,64};
static AIG_UNUSED uint64_t aig_be64(const unsigned char *p){uint64_t v=0;for(unsigned i=0;i<8;i++)v=(v<<8)|p[i];return v;}
static AIG_UNUSED bool aig_hex(const unsigned char *p,size_t n){bool nonzero=false;for(size_t i=0;i<n;i++){if(!((p[i]>='0'&&p[i]<='9')||(p[i]>='a'&&p[i]<='f')))return false;if(p[i]!='0')nonzero=true;}return nonzero;}
struct aig_replay {bool consumed;};
/* One finite session per guardian instance, no reset/resend interface. State
 * must be retained by the trusted launcher across restarts in any future use.
 * This in-memory guard is NOT durable anti-replay or continuity proof. */
static AIG_UNUSED bool aig_profile(const unsigned char *wire,size_t n,const unsigned char *expected,size_t en,uint64_t now,struct aig_replay *replay){
 if(!wire||!expected||!replay||replay->consumed||n>1024||n!=en||n<4||memcmp(wire,"AIG2",4))return false;
 size_t off=4;const unsigned char *fields[14];
 for(unsigned i=0;i<14;i++){
  if(off>n||n-off<4)return false;
  unsigned tag=((unsigned)wire[off]<<8)|wire[off+1],len=((unsigned)wire[off+2]<<8)|wire[off+3];off+=4;
  if(tag!=i+1||len!=aig_lengths[i]||len>n-off)return false;
  fields[i]=wire+off;off+=len;
 }
 if(off!=n||memcmp(fields[0],AIG_BASE,40)||memcmp(fields[1],AIG_TREE,40))return false;
 for(unsigned i=0;i<14;i++)if(i!=6&&i!=9&&i!=10&&!aig_hex(fields[i],aig_lengths[i]))return false;
 if(now>=aig_be64(fields[6]))return false;
 const uint64_t limits[6]={5000,60000,2,67108864,8,16384};
 for(unsigned i=0;i<6;i++)if(aig_be64(fields[9]+8*i)!=limits[i])return false;
 if(aig_be64(fields[10])!=131072||memcmp(wire,expected,n))return false;
 replay->consumed=true;return true;
}
/* Owner-provided evidence interface only: assertions are NOT kernel reads.
 * authenticated means an external verifier has already bound issuer/session/
 * expiry and the full canonical attestation to the expected launcher identity.
 * No caller-supplied true value is accepted by a production entrypoint. */
struct aig_domain {uint64_t memory,swap,pids;bool v2,controllers,members_exact,escape_denied,read_only_to_children,authenticated;unsigned char binding[64];};
static AIG_UNUSED bool aig_domain_valid(const struct aig_domain *a,const unsigned char expected[64]){
 return a&&a->v2&&a->controllers&&a->members_exact&&a->escape_denied&&a->read_only_to_children&&a->authenticated&&a->memory==67108864&&a->swap==0&&a->pids==8&&aig_hex(a->binding,64)&&!memcmp(a->binding,expected,64);
}
static AIG_UNUSED uint64_t aig_now(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t)||t.tv_sec<0)return UINT64_MAX;return (uint64_t)t.tv_sec*1000+(uint64_t)t.tv_nsec/1000000;}
enum aig_result {AIG_EXITED,AIG_DEADLINE,AIG_BREACH,AIG_UNKNOWN};
/* Synthetic child owned by this guardian only. pidfd pins identity; no numeric
 * PID kill fallback, no process-group/whole-tree settlement claim. The supplied
 * breach pipe is a synthetic event channel, NOT authenticated host evidence.
 * A stopped or dead collector cannot disable the guardian timer. Guardian/OS
 * death protection and real cgroup accounting remain BLOCKED.
 */
static AIG_UNUSED enum aig_result aig_watch(pid_t child,int breach,unsigned ms,bool *reaped){
 *reaped=false;if(child<=0||ms==0||ms>5000)return AIG_UNKNOWN;
 int pidfd=(int)syscall(SYS_pidfd_open,child,0),timer=timerfd_create(CLOCK_MONOTONIC,TFD_CLOEXEC|TFD_NONBLOCK);
 enum aig_result result=AIG_UNKNOWN;
 if(pidfd<0||timer<0)goto done;
 struct itimerspec spec={.it_value={.tv_sec=(time_t)(ms/1000),.tv_nsec=(long)(ms%1000)*1000000}};
 if(timerfd_settime(timer,0,&spec,NULL))goto done;
 for(;;){
  struct pollfd f[3]={{.fd=timer,.events=POLLIN},{.fd=breach,.events=POLLIN},{.fd=pidfd,.events=POLLIN}};
  int r=poll(f,3,(int)ms+1);if(r<0&&errno==EINTR)continue;if(r<=0)break;
  if(f[0].revents){result=AIG_DEADLINE;break;}
  if(f[1].revents){result=AIG_BREACH;break;}
  if(f[2].revents&POLLIN){result=AIG_EXITED;break;}
  if(f[2].revents)break;
 }
 done:
 if(pidfd>=0){
  if(result!=AIG_EXITED)(void)syscall(SYS_pidfd_send_signal,pidfd,SIGKILL,NULL,0);
  uint64_t start=aig_now();
  for(unsigned i=0;i<100;i++){
   int status;pid_t r=waitpid(child,&status,WNOHANG);
   if(r==child){*reaped=true;if(result==AIG_EXITED&&(!WIFEXITED(status)||WEXITSTATUS(status)))result=AIG_UNKNOWN;break;}
   if(r<0&&errno!=EINTR)break;
   uint64_t now=aig_now();if(start==UINT64_MAX||now==UINT64_MAX||now<start||now-start>=100)break;
   (void)poll(NULL,0,1);
  }
  close(pidfd);
 }
 if(timer>=0)close(timer);
 return *reaped?result:AIG_UNKNOWN;
}
/* One bounded frame to an already-connected synthetic socket. No connect,
 * credential access, local file writes, retransmission, or spool. Backpressure
 * and any short write poison the caller session; partial evidence is UNKNOWN.
 * Transport authentication/receipt validation belongs to the external provider.
 */
/* Session owns one borrowed FD for its entire lifetime. There is no reset,
 * reopen or retry API. Caller must not copy/reinitialize a failed session or
 * close/reuse its FD to resume it; future trusted launcher owns that custody. */
struct aig_stream_session {int fd;bool poisoned;};
static AIG_UNUSED bool aig_stream(struct aig_stream_session *session,const unsigned char *bytes,size_t n){
 if(!session||session->poisoned)return false;
 /* Poison BEFORE validation/syscalls; only a complete send clears this attempt.
  * Any failure (including EINTR/EAGAIN/short write) is permanently terminal. */
 session->poisoned=true;
 if(!bytes||n==0||n>32768)return false;
 int type=0;socklen_t len=sizeof(type);
 if(getsockopt(session->fd,SOL_SOCKET,SO_TYPE,&type,&len)||type!=SOCK_STREAM)return false;
 ssize_t sent=send(session->fd,bytes,n,MSG_DONTWAIT|MSG_NOSIGNAL);
 if(sent<0||(size_t)sent!=n)return false;
 session->poisoned=false;return true;
}
#ifndef AIG_TEST
int main(void){fputs("{\"status\":\"BLOCKED\",\"execution\":\"DISABLED\",\"proof\":\"SYNTHETIC_ONLY\",\"blockers\":[\"closure\",\"OS_watchdog\",\"whole_tree_accounting\",\"WORM_sink\"]}\n",stdout);return 78;}
#endif
