#define _GNU_SOURCE
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/prctl.h>
#include <poll.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include <errno.h>
#include <limits.h>

/* Private bootstrap FD3 is separate from request/control stdin. No argv/env policy. */
struct transport { int sock, dirs[108]; size_t count; struct stat pins[108], endpoint;
 char path[108], leaf[108]; uid_t uid; uint64_t deadline, epoch; size_t sent, received, request_size, response_size;
 unsigned char request_header[4], response_header[4]; int ended, eof; };
static uint64_t milliseconds(clockid_t clock_id) {
 struct timespec ts; if(clock_gettime(clock_id,&ts)||ts.tv_sec<0)return UINT64_MAX;
 return (uint64_t)ts.tv_sec*1000U+(uint64_t)ts.tv_nsec/1000000U;
}
static uint64_t be64(const unsigned char *p){uint64_t v=0;for(size_t n=0;n<8;n++)v=(v<<8)|p[n];return v;}
static uint32_t be32(const unsigned char *p){return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3];}
static void put32(unsigned char *p,uint32_t n){p[0]=(unsigned char)(n>>24);p[1]=(unsigned char)(n>>16);p[2]=(unsigned char)(n>>8);p[3]=(unsigned char)n;}
static int within(struct transport *t){uint64_t n=milliseconds(CLOCK_MONOTONIC);return n!=UINT64_MAX&&n<t->deadline;}
static int ready(struct transport *t,int fd,short events){
 uint64_t now=milliseconds(CLOCK_MONOTONIC);if(now==UINT64_MAX||now>=t->deadline)return -1;
 struct pollfd p={.fd=fd,.events=events};int n=poll(&p,1,(int)(t->deadline-now));
 if(n!=1||(p.revents&(POLLERR|POLLNVAL))||!(p.revents&(events|POLLHUP)))return -1;
 return within(t)?0:-1;
}
static int transfer(struct transport *t,int fd,void *buffer,size_t size,int writing){
 unsigned char *p=buffer;size_t done=0;
 while(done<size){if(ready(t,fd,writing?POLLOUT:POLLIN))return -1;
  ssize_t n=writing?write(fd,p+done,size-done):read(fd,p+done,size-done);
  if(n<0&&(errno==EAGAIN||errno==EWOULDBLOCK))continue;
  if(n<=0)return -1;
  done+=(size_t)n;
 }return within(t)?0:-1;
}
static int same_directory(const struct stat *a,const struct stat *b){return a->st_dev==b->st_dev&&a->st_ino==b->st_ino&&a->st_uid==b->st_uid&&a->st_gid==b->st_gid&&a->st_mode==b->st_mode&&S_ISDIR(b->st_mode);}
static int same_endpoint(const struct stat *a,const struct stat *b){return a->st_dev==b->st_dev&&a->st_ino==b->st_ino&&a->st_uid==b->st_uid&&a->st_gid==b->st_gid&&a->st_mode==b->st_mode&&a->st_nlink==b->st_nlink&&S_ISSOCK(b->st_mode);}
static int custody(struct transport *t){
 struct stat st;for(size_t n=0;n<t->count;n++){if(fstat(t->dirs[n],&st)||!same_directory(&t->pins[n],&st))return -1;}
 if(fstatat(t->dirs[t->count-1],t->leaf,&st,AT_SYMLINK_NOFOLLOW)||!same_endpoint(&t->endpoint,&st))return -1;
 /* Rewalk original names as well as held handles: replacement never selects a new endpoint. */
 char parent[108];memcpy(parent,t->path,sizeof(parent));char *slash=strrchr(parent,'/');if(!slash)return -1;*slash='\0';
 for(size_t n=t->count;n>0;n--){const char *name=n==1?"/":parent;if(lstat(name,&st)||!same_directory(&t->pins[n-1],&st))return -1;slash=strrchr(parent,'/');if(slash)*slash='\0';}
 return within(t)?0:-1;
}
static int authenticate_peer(int fd,uid_t expected){
 struct ucred peer;socklen_t length=sizeof(peer);
 return getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&length)||length!=sizeof(peer)||peer.uid!=expected||peer.pid<=0?-1:0;
}
static int open_endpoint(struct transport *t){
 size_t len=strlen(t->path);if(len<2||t->path[0]!='/'||t->path[len-1]=='/'||strstr(t->path,"//"))return -1;
 char copy[108];memcpy(copy,t->path,sizeof(copy));char *last=strrchr(copy,'/');memcpy(t->leaf,last+1,strlen(last+1)+1);*last='\0';
 int fd=open("/",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);if(fd<0)return -1;
 t->dirs[t->count++]=fd;if(fstat(fd,&t->pins[0]))return -1;
 char *save=NULL,*part=strtok_r(copy,"/",&save);size_t components=0;
 while(part){if(!strcmp(part,".")||!strcmp(part,"..")||t->count>=108)return -1;
  fd=openat(t->dirs[t->count-1],part,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);if(fd<0)return -1;
  struct stat st;if(fstat(fd,&st)){close(fd);return -1;}t->dirs[t->count]=fd;t->pins[t->count++]=st;
  int sticky=components==0&&!strcmp(part,"tmp")&&st.st_uid==0&&(st.st_mode&01777)==01777;
  if(!S_ISDIR(st.st_mode)||(st.st_uid!=0&&st.st_uid!=getuid())||(!sticky&&(st.st_mode&07022)))return -1;
  components++;part=strtok_r(NULL,"/",&save);
 }
 if(t->pins[0].st_uid!=0||(t->pins[0].st_mode&07022))return -1;
 if(!strcmp(t->leaf,".")||!strcmp(t->leaf,"..")||custody(t))return -1;
 t->sock=socket(AF_UNIX,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);if(t->sock<0)return -1;
 struct sockaddr_un address;memset(&address,0,sizeof(address));address.sun_family=AF_UNIX;
 int size=snprintf(address.sun_path,sizeof(address.sun_path),"/proc/self/fd/%d/%s",t->dirs[t->count-1],t->leaf);if(size<0||(size_t)size>=sizeof(address.sun_path))return -1;
 if(connect(t->sock,(struct sockaddr *)&address,sizeof(address))){if(errno!=EINPROGRESS||ready(t,t->sock,POLLOUT))return -1;int error=0;socklen_t length=sizeof(error);if(getsockopt(t->sock,SOL_SOCKET,SO_ERROR,&error,&length)||error)return -1;}
 if(authenticate_peer(t->sock,t->uid)||custody(t))return -1;
 return 0;
}
static int finish(struct transport *t){
 int result=0;if(t->sock>=0){if(close(t->sock))result=-1;t->sock=-1;}
 while(t->count){if(close(t->dirs[--t->count]))result=-1;}
 return result;
}
static int reply(struct transport *t,const unsigned char *bytes,size_t length){unsigned char h[5]={0};put32(h+1,(uint32_t)length);if(transfer(t,1,h,5,1))return -1;return length?transfer(t,1,(void *)bytes,length,1):0;}
int executor_transport_main(void){
 struct transport t;memset(&t,0,sizeof(t));t.sock=-1;
 pid_t parent=getppid();if(parent<=1||prctl(PR_SET_PDEATHSIG,SIGKILL)||getppid()!=parent||prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0))return 2;
 signal(SIGPIPE,SIG_IGN);(void)close(4);
 unsigned char config[84]; /* BT01, uid32, epoch64, len16, generation32, dev64, ino64, mode32, gid32, nlink64 */
 size_t done=0;while(done<sizeof(config)){ssize_t n=read(3,config+done,sizeof(config)-done);if(n<=0)return 2;done+=(size_t)n;}
 if(memcmp(config,"BT01",4))return 2;
 t.uid=(uid_t)be32(config+4);t.epoch=be64(config+8);size_t pathlen=((size_t)config[16]<<8)|config[17];
 if(t.uid==(uid_t)-1||pathlen<2||pathlen>=sizeof(t.path))return 2;
 t.endpoint.st_dev=(dev_t)be64(config+50);t.endpoint.st_ino=(ino_t)be64(config+58);t.endpoint.st_mode=(mode_t)be32(config+66);t.endpoint.st_uid=t.uid;t.endpoint.st_gid=(gid_t)be32(config+70);t.endpoint.st_nlink=(nlink_t)be64(config+74);
 if(!S_ISSOCK(t.endpoint.st_mode)||((t.endpoint.st_mode&07777)!=0600&&(t.endpoint.st_mode&07777)!=0660)||t.endpoint.st_nlink!=1)return 2;
 done=0;while(done<pathlen){ssize_t n=read(3,t.path+done,pathlen-done);if(n<=0)return 2;done+=(size_t)n;}if(memchr(t.path,0,pathlen)||close(3))return 2;t.path[pathlen]=0;
 uint64_t wall=milliseconds(CLOCK_REALTIME),mono=milliseconds(CLOCK_MONOTONIC);if(wall==UINT64_MAX||mono==UINT64_MAX||t.epoch<=wall||t.epoch-wall>5000)return 2;t.deadline=mono+(t.epoch-wall);
 unsigned char buffer[16388];int ok=0;
 for(;;){unsigned char command[5];if(transfer(&t,0,command,5,0))break;uint32_t length=be32(command+1);
  if(command[0]=='W'){
   if(length<1||length>sizeof(buffer)||t.ended||t.sent+length>sizeof(buffer)||transfer(&t,0,buffer,length,0))break;
   for(size_t n=0;n<length&&t.sent+n<4;n++)t.request_header[t.sent+n]=buffer[n];
   if(t.sent+length>=4){t.request_size=(size_t)be32(t.request_header)+4;if(t.request_size<5||t.request_size>sizeof(buffer)||t.sent+length>t.request_size)break;}
   if(t.sock<0&&open_endpoint(&t))break;
   if(custody(&t)||transfer(&t,t.sock,buffer,length,1)||custody(&t))break;
   t.sent+=length;unsigned char count[4];put32(count,length);if(reply(&t,count,4))break;
  }else if(command[0]=='E'){
   if(length||t.sock<0||t.ended||t.sent!=t.request_size||shutdown(t.sock,SHUT_WR)||custody(&t))break;
   t.ended=1;if(reply(&t,NULL,0))break;
  }else if(command[0]=='R'){
   if(length<1||length>8192||!t.ended||t.eof||custody(&t)||ready(&t,t.sock,POLLIN))break;
   ssize_t got=read(t.sock,buffer,length);if(got<0)break;
   if(!got){if(t.received<4||t.received!=t.response_size)break;t.eof=1;}
   else{size_t count=(size_t)got;for(size_t n=0;n<count&&t.received+n<4;n++)t.response_header[t.received+n]=buffer[n];
    if(t.received+count>=4){t.response_size=(size_t)be32(t.response_header)+4;if(t.response_size<5||t.response_size>8196||t.received+count>t.response_size)break;}t.received+=count;}
   if(custody(&t)||reply(&t,buffer,(size_t)got))break;
  }else if(command[0]=='C'){
   if(length||!t.eof||!t.ended||custody(&t)||finish(&t)||!within(&t)||reply(&t,NULL,0))break;
   ok=1;break;
  }else break;
 }
 if(finish(&t))ok=0;
 return ok?0:2;
}
#ifndef EXECUTOR_TRANSPORT_NO_MAIN
int main(int argc,char **argv){(void)argv;if(argc!=1)return 2;return executor_transport_main();}
#endif
