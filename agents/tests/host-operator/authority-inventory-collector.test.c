/* Disposable Developer-container fixtures only; NEVER calls inventory argv. */
#define AIC_TEST
#include "../../scripts/native/authority-inventory-collector.c"
#include <assert.h>
static int mixed(void){return write(1,"abc",3)==3&&write(2,"def",3)==3?0:1;}
static int exact(void){unsigned char b[AIC_LIMIT];memset(b,42,sizeof(b));return write(2,b,sizeof(b))==(ssize_t)sizeof(b)?0:1;}
static int flood(void){unsigned char b[4096];memset(b,42,sizeof(b));for(unsigned i=0;i<5;i++)if(write(i%2?2:1,b,sizeof(b))<0)return 1;return 0;}
static int failing(void){if(write(1,"must-not-retain",15)<0)return 8;return 7;}
static int closed_sleep(void){close(1);close(2);for(;;)pause();return 0;}
static int sleeping(void){for(;;)pause();return 0;}
static int spin(void){volatile unsigned long n=0;for(;;)n++;return 0;}
static int limits(void){
 struct rlimit v;assert(getrlimit(RLIMIT_CPU,&v)==0&&v.rlim_cur==2&&v.rlim_max==2);
 assert(getrlimit(RLIMIT_AS,&v)==0&&v.rlim_cur==AIC_MEMORY);
 assert(prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)==1);
 errno=0;assert(fork()==-1&&errno==EPERM);
#ifdef SYS_clone3
 errno=0;assert(syscall(SYS_clone3,NULL,0)==-1&&errno==EPERM);
#endif
 void *p=malloc(128U*1024U*1024U);assert(p==NULL);
 return 0;
}
static struct aic_result run(int(*entry)(void),unsigned ms){struct aic_budget b;assert(aic_begin(&b,aic_now()));struct aic_result r=aic_collect(&b,ms,entry);if(r.status!=AIC_OK){assert(b.poisoned);assert(r.length==0);for(size_t i=0;i<sizeof(r.bytes);i++)assert(r.bytes[i]==0);}assert(r.reaped);return r;}
int main(void){
 struct aig_replay replay={0};
 assert(!aig_profile((const unsigned char*)"AIG2",4,(const unsigned char*)"AIG2",4,0,&replay));
 assert(!replay.consumed);
 char pins[8U*65U+1U];for(size_t i=0;i<8U*65U;i++)pins[i]=(i%65U==64U)?'\n':'a';pins[8U*65U]=0;
 unsigned char profile[AIC_PROFILE_SIZE+1U];memcpy(profile,"AIC1\n" AIC_BASE "\n",46);memcpy(profile+46,pins,8U*65U);
 assert(aic_profile(profile,AIC_PROFILE_SIZE,pins));
 assert(!aic_profile(profile,AIC_PROFILE_SIZE-1,pins));assert(!aic_profile(profile,AIC_PROFILE_SIZE+1,pins));assert(!aic_profile(profile,AIC_PROFILE_SIZE,""));
 for(size_t i=0;i<AIC_PROFILE_SIZE;i++){unsigned char old=profile[i];profile[i]='Z';assert(!aic_profile(profile,AIC_PROFILE_SIZE,pins));profile[i]=old;}
 struct aic_budget b;assert(aic_begin(&b,100));assert(!aic_tick(&b,99));assert(b.poisoned);
 assert(aic_begin(&b,100));assert(!aic_tick(&b,60100));assert(!aic_begin(&b,UINT64_MAX));
 assert(aic_begin(&b,100));size_t n=0;assert(aic_count(&b,&n,AIC_LIMIT));assert(!aic_count(&b,&n,1));
 assert(aic_begin(&b,100));b.output=AIC_TOTAL; n=0;assert(!aic_count(&b,&n,1));
 struct aic_result r=run(mixed,1000);assert(r.status==AIC_OK&&r.eof&&r.length==6&&!memcmp(r.bytes,"abcdef",6));
 assert(run(exact,1000).status==AIC_OK);assert(run(flood,1000).status==AIC_OUTPUT);
 assert(run(failing,1000).status==AIC_CHILD);assert(run(sleeping,25).status==AIC_TIMEOUT);
 assert(run(closed_sleep,25).status==AIC_TIMEOUT);assert(run(limits,1000).status==AIC_OK);
 assert(run(spin,5000).status==AIC_CHILD);
 assert(aic_begin(&b,aic_now()));b.deadline=b.last+25U;r=aic_collect(&b,5000,sleeping);assert(r.status==AIC_TIMEOUT&&r.reaped&&b.poisoned);
 r=aic_collect(&b,1000,mixed);assert(r.status==AIC_BLOCKED&&r.length==0);
 assert(aic_begin(&b,aic_now()));b.commands=8;r=aic_collect(&b,100,mixed);assert(r.status==AIC_BLOCKED&&b.poisoned);
 assert(aic_begin(&b,aic_now()));r=aic_collect(&b,5001,mixed);assert(r.status==AIC_BLOCKED&&b.poisoned);
 /* Emit exact fixed argv as hex for independent comparison with merged JSON. */
 for(size_t i=0;i<8;i++){printf("ARGV %s",aic_commands[i].id);for(size_t j=0;aic_commands[i].argv[j];j++){putchar(' ');const unsigned char *p=(const unsigned char*)aic_commands[i].argv[j];for(;*p;p++)printf("%02x",(unsigned)*p);}putchar('\n');}
 puts("SYNTHETIC PASS; BLOCKED: aggregate domain/watchdog/pins/sink; NOT host acceptance");return 0;
}
