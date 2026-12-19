/* B0 only. No production inventory execution or runtime fixture switch.
 * FD3 accepts AIC1\n + pinned base\n + eight ordered lowercase SHA256 pins\n.
 * The profile has no paths/argv/environment/output-directory fields. Production
 * deliberately stays BLOCKED: no authenticated external watchdog/resource-domain
 * or remote immutable sink has been selected. Local rlimits are NOT aggregate
 * cgroup limits, RLIMIT_NPROC is per UID, and a poll timer is NOT an OS watchdog.
 * The test translation unit includes this source to exercise the child engine
 * with synthetic functions; those functions are absent from production builds.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <sys/resource.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <linux/audit.h>
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <stdlib.h>

#define AIC_BASE "d71e6f18731846e7028d4a1ff14306a1d1e6d9f9"
#ifndef AIC_PIN_TEXT
#define AIC_PIN_TEXT ""
#endif
#define AIC_LIMIT 16384U
#define AIC_TOTAL 131072U
#define AIC_MEMORY (64U*1024U*1024U)
#define AIC_PROFILE_SIZE (5U+41U+8U*65U)
#define AIC_UNUSED __attribute__((unused))
struct aic_command { const char *id; const char *argv[9]; };
static const struct aic_command aic_commands[8]={
 {"identity_user",{"/usr/bin/getent","passwd","buzz-host-authority",NULL}},
 {"identity_group",{"/usr/bin/getent","group","buzz-host-authority",NULL}},
 {"install_metadata",{"/usr/bin/stat","--printf=%n|%F|%u|%g|%a|%d|%i\\n","--","/opt/buzz/host-executor-authority",NULL}},
 {"state_metadata",{"/usr/bin/stat","--printf=%n|%F|%u|%g|%a|%d|%i\\n","--","/var/lib/buzz/host-executor-authority",NULL}},
 {"install_ancestry",{"/usr/bin/namei","-l","--","/opt/buzz/host-executor-authority",NULL}},
 {"state_ancestry",{"/usr/bin/namei","-l","--","/var/lib/buzz/host-executor-authority",NULL}},
 {"install_mount",{"/usr/bin/findmnt","--json","--target","/opt/buzz/host-executor-authority","--output","TARGET,SOURCE,FSTYPE,OPTIONS",NULL}},
 {"state_mount",{"/usr/bin/findmnt","--json","--target","/var/lib/buzz/host-executor-authority","--output","TARGET,SOURCE,FSTYPE,OPTIONS",NULL}}
};
static AIC_UNUSED bool aic_profile(const unsigned char *p,size_t n,const char *pins){
 if(n!=AIC_PROFILE_SIZE||strlen(pins)!=8U*65U||memcmp(p,"AIC1\n" AIC_BASE "\n",46U)!=0)return false;
 for(size_t i=0;i<8U*65U;i++){
  unsigned char v=p[46U+i];
  if(i%65U==64U){if(v!='\n')return false;}else if(!((v>='0'&&v<='9')||(v>='a'&&v<='f')))return false;
 }
 return memcmp(p+46U,pins,8U*65U)==0;
}
static AIC_UNUSED uint64_t aic_now(void){
 struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t)!=0||t.tv_sec<0)return UINT64_MAX;
 return (uint64_t)t.tv_sec*1000U+(uint64_t)t.tv_nsec/1000000U;
}
struct aic_budget {uint64_t began,last,deadline;size_t output;unsigned commands;bool poisoned;};
static AIC_UNUSED bool aic_begin(struct aic_budget *b,uint64_t now){
 if(now==UINT64_MAX||now>UINT64_MAX-60000U)return false;
 *b=(struct aic_budget){.began=now,.last=now,.deadline=now+60000U};return true;
}
static AIC_UNUSED bool aic_tick(struct aic_budget *b,uint64_t now){
 if(b->poisoned||now==UINT64_MAX||now<b->last||now>=b->deadline){b->poisoned=true;return false;}
 b->last=now;return true;
}
static AIC_UNUSED bool aic_count(struct aic_budget *b,size_t *n,size_t added){
 if(*n>AIC_LIMIT||added>AIC_LIMIT-*n||b->output>AIC_TOTAL||added>AIC_TOTAL-b->output){b->poisoned=true;return false;}
 *n+=added;b->output+=added;return true;
}
static bool aic_rlimit(int resource,rlim_t n){struct rlimit v={n,n};return setrlimit(resource,&v)==0;}
/* Deny process/thread creation at the syscall boundary; this restrictive leaf
 * intentionally refuses NSS/helper implementations that require extra tasks.
 * This filter is a task-count restriction, NOT a general filesystem sandbox. */
static AIC_UNUSED bool aic_child_limits(void){
 if(!aic_rlimit(RLIMIT_CPU,2)||!aic_rlimit(RLIMIT_AS,AIC_MEMORY)||!aic_rlimit(RLIMIT_CORE,0)||!aic_rlimit(RLIMIT_FSIZE,0)||!aic_rlimit(RLIMIT_NOFILE,16))return false;
 if(prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)!=0)return false;
#if defined(__x86_64__)
 const unsigned arch=AUDIT_ARCH_X86_64;
#elif defined(__aarch64__)
 const unsigned arch=AUDIT_ARCH_AARCH64;
#else
 return false;
#endif
 struct sock_filter code[]={
 BPF_STMT(BPF_LD|BPF_W|BPF_ABS,(unsigned)offsetof(struct seccomp_data,arch)),
 BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,arch,1,0),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_PROCESS),
 BPF_STMT(BPF_LD|BPF_W|BPF_ABS,(unsigned)offsetof(struct seccomp_data,nr)),
#if defined(__x86_64__)
 BPF_JUMP(BPF_JMP|BPF_JGE|BPF_K,0x40000000U,0,1),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_PROCESS),
#endif
#ifdef SYS_fork
 BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_fork,0,1),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
#endif
#ifdef SYS_vfork
 BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_vfork,0,1),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
#endif
 BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_clone,0,1),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
#ifdef SYS_clone3
 BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_clone3,0,1),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
#endif
 BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
 struct sock_fprog filter={.len=(unsigned short)(sizeof(code)/sizeof(code[0])),.filter=code};
 return prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&filter)==0;
}
enum aic_status {AIC_OK,AIC_BLOCKED,AIC_TIMEOUT,AIC_OUTPUT,AIC_CHILD,AIC_TEARDOWN,AIC_IO};
struct aic_result {enum aic_status status;size_t length;unsigned char bytes[AIC_LIMIT];bool reaped,eof;};
/* Engine accepts a compile-time synthetic entry function in tests only. There is
 * no exported CLI, env, FD or profile field that selects this entry. */
static AIC_UNUSED struct aic_result aic_collect(struct aic_budget *budget,unsigned timeout_ms,int (*entry)(void)){
 struct aic_result r={.status=AIC_BLOCKED};int p[2];
 uint64_t now=aic_now();if(!aic_tick(budget,now)||budget->commands>=8||timeout_ms==0||timeout_ms>5000||!entry){budget->poisoned=true;return r;}
 budget->commands++;uint64_t end=now+timeout_ms;if(end>budget->deadline)end=budget->deadline;
 if(pipe2(p,O_CLOEXEC)!=0){budget->poisoned=true;return r;}
 pid_t child=fork();
 if(child<0){close(p[0]);close(p[1]);budget->poisoned=true;return r;}
 if(child==0){
  close(p[0]);if(setpgid(0,0)!=0||dup2(p[1],STDOUT_FILENO)<0||dup2(p[1],STDERR_FILENO)<0)_exit(125);
  if(p[1]>2)close(p[1]);
  int nullfd=open("/dev/null",O_RDONLY|O_CLOEXEC);if(nullfd<0||dup2(nullfd,0)<0)_exit(125);if(nullfd>2)close(nullfd);
  if(syscall(SYS_close_range,3U,~0U,0U)!=0)_exit(125);
  if(prctl(PR_SET_PDEATHSIG,SIGKILL)!=0||getppid()==1||!aic_child_limits())_exit(125);
  _exit(entry());
 }
 close(p[1]);r.status=AIC_IO;
 if(setpgid(child,child)!=0&&errno!=EACCES&&errno!=ESRCH)goto cleanup;
 int flags=fcntl(p[0],F_GETFL);if(flags<0||fcntl(p[0],F_SETFL,flags|O_NONBLOCK)!=0)goto cleanup;
 r.status=AIC_OK;
 while(!r.eof){
  now=aic_now();if(!aic_tick(budget,now)||now>=end){r.status=AIC_TIMEOUT;break;}
  struct pollfd fd={.fd=p[0],.events=POLLIN};int ready=poll(&fd,1,(int)(end-now));
  if(ready<0){if(errno==EINTR)continue;r.status=AIC_IO;break;}
  if(ready==0){r.status=AIC_TIMEOUT;break;}
  unsigned char buf[4096];ssize_t n=read(p[0],buf,sizeof(buf));
  if(n<0){if(errno==EAGAIN||errno==EINTR)continue;r.status=AIC_IO;break;}
  if(n==0){r.eof=true;break;}
  size_t old=r.length;if(!aic_count(budget,&r.length,(size_t)n)){r.status=AIC_OUTPUT;break;}
  memcpy(r.bytes+old,buf,(size_t)n);
 }
 /* EOF is not process settlement. Bound wait even after a child closes pipes. */
 while(r.status==AIC_OK&&!r.reaped){
  int status;pid_t got=waitpid(child,&status,WNOHANG);
  if(got==child){r.reaped=true;if(!WIFEXITED(status)||WEXITSTATUS(status)!=0)r.status=AIC_CHILD;break;}
  if(got<0&&errno!=EINTR){r.status=AIC_TEARDOWN;break;}
  now=aic_now();if(!aic_tick(budget,now)||now>=end){r.status=AIC_TIMEOUT;break;}
  (void)poll(NULL,0,1);
 }
cleanup:
 if(!r.reaped){
  (void)kill(-child,SIGKILL);(void)kill(child,SIGKILL);
  /* No unbounded waitpid: unreaped status remains UNKNOWN/TEARDOWN. */
  uint64_t stop=aic_now();if(stop!=UINT64_MAX)stop+=100U;
  for(unsigned i=0;i<100U;i++){
   int status;pid_t got=waitpid(child,&status,WNOHANG);
   if(got==child){r.reaped=true;break;}
   if(got<0&&errno!=EINTR)break;
   uint64_t t=aic_now();if(t==UINT64_MAX||t>=stop)break;(void)poll(NULL,0,1);
  }
 }
 if(close(p[0])!=0&&r.status==AIC_OK)r.status=AIC_IO;
 if(!r.reaped)r.status=AIC_TEARDOWN;
 uint64_t final=aic_now();
 if((!aic_tick(budget,final)||final>=end)&&r.status==AIC_OK)r.status=AIC_TIMEOUT;
 if(r.status!=AIC_OK){budget->poisoned=true;memset(r.bytes,0,sizeof(r.bytes));r.length=0;}
 return r;
}
/* B0-R2 canonical FD-envelope/guardian interfaces share one implementation.
 * No production calls: inclusion must never make profile acceptance a grant. */
#define AIG_TEST
#include "authority-inventory-guardian.c"
#ifndef AIC_TEST
int main(int argc,char **argv){
 (void)argv;
 /* Do not read an untrusted FD (which could block or name a target file).
  * B0 cannot authenticate its FD provider, executable closure or remote sink.
  * Even an exact compiled profile MUST NOT turn those UNKNOWNs into a grant.
  * No inventory process is spawned and no target output is retained. */
 if(argc!=1){fputs("{\"status\":\"REJECTED\",\"execution\":\"DISABLED\"}\n",stdout);return 64;}
 (void)aic_commands;(void)AIC_PIN_TEXT;
 fputs("{\"status\":\"BLOCKED\",\"execution\":\"DISABLED\",\"authority\":\"NOT_ESTABLISHED\",\"blockers\":[\"trusted_profile_and_executable_closure\",\"external_watchdog\",\"aggregate_resource_domain\",\"remote_immutable_sink\"]}\n",stdout);
 return 78;
}
#endif
