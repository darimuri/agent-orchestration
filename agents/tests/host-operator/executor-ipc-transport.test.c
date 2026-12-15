#define EXECUTOR_TRANSPORT_NO_MAIN
#include "../../host-operator-auth/native/executor-ipc-transport.c"
#include <assert.h>
#include <sys/wait.h>

int main(void){
 (void)executor_transport_main;
 unsigned char b[8];put32(b,0xffffffffU);assert(be32(b)==0xffffffffU);
 memset(b,0xff,8);assert(be64(b)==UINT64_MAX);
 struct transport t;memset(&t,0,sizeof(t));t.sock=-1;
 t.deadline=milliseconds(CLOCK_MONOTONIC)+1000;assert(within(&t));
 int pair[2];assert(socketpair(AF_UNIX,SOCK_STREAM|SOCK_NONBLOCK,0,pair)==0);
 assert(authenticate_peer(pair[0],getuid())==0);assert(authenticate_peer(pair[0],getuid()+1)==-1);
 unsigned char in[32],out[32];memset(in,42,sizeof(in));
 assert(transfer(&t,pair[0],in,sizeof(in),1)==0);assert(transfer(&t,pair[1],out,sizeof(out),0)==0);assert(!memcmp(in,out,sizeof(in)));
 t.deadline=milliseconds(CLOCK_MONOTONIC);assert(ready(&t,pair[0],POLLIN)==-1);
 t.deadline=milliseconds(CLOCK_MONOTONIC)+10;assert(ready(&t,pair[0],POLLIN)==-1);
 assert(close(pair[1])==0);t.deadline=milliseconds(CLOCK_MONOTONIC)+1000;assert(transfer(&t,pair[0],out,1,0)==-1);assert(close(pair[0])==0);
 assert(socketpair(AF_UNIX,SOCK_STREAM|SOCK_NONBLOCK,0,pair)==0);
 int small=1024;assert(setsockopt(pair[0],SOL_SOCKET,SO_SNDBUF,&small,sizeof(small))==0);
 unsigned char large[16388];memset(large,3,sizeof(large));pid_t pid=fork();assert(pid>=0);
 if(pid==0){close(pair[0]);struct transport reader;memset(&reader,0,sizeof(reader));reader.deadline=milliseconds(CLOCK_MONOTONIC)+2000;unsigned char output[16388];int result=transfer(&reader,pair[1],output,sizeof(output),0);close(pair[1]);_exit(result||memcmp(large,output,sizeof(large))?2:0);}
 assert(close(pair[1])==0);t.deadline=milliseconds(CLOCK_MONOTONIC)+2000;assert(transfer(&t,pair[0],large,sizeof(large),1)==0);assert(close(pair[0])==0);int status;assert(waitpid(pid,&status,0)==pid);assert(WIFEXITED(status)&&WEXITSTATUS(status)==0);
 struct stat a;memset(&a,0,sizeof(a));a.st_mode=S_IFDIR|0700;struct stat z=a;z.st_nlink=55;assert(same_directory(&a,&z));z.st_ino=1;assert(!same_directory(&a,&z));
 a.st_mode=S_IFSOCK|0600;a.st_nlink=1;z=a;assert(same_endpoint(&a,&z));z.st_nlink=2;assert(!same_endpoint(&a,&z));z=a;z.st_mode=S_IFLNK|0600;assert(!same_endpoint(&a,&z));
 strcpy(t.path,"relative");assert(open_endpoint(&t)==-1);strcpy(t.path,"/tmp/../socket");assert(open_endpoint(&t)==-1);assert(finish(&t)==0);
 assert(finish(&t)==0);puts("native transport invariants PASS");return 0;
}
