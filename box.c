#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/input.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/statvfs.h>
#include <sys/sysinfo.h>
#include <time.h>
#include <unistd.h>

#define LED "/sys/class/leds/sys-led/"
#define BEEP "/sys/class/leds/beep/brightness"
#define NET "/sys/class/net/eth0/"
#define MAXLOG 32
#define CAP 8192
#define HOME_DIR "/opt/control-box/"
typedef unsigned long long Count;
static int light, trigger, buzzer, server, keyboard=-1, key, presses, mode, lit;
static long long pulse, blink, cooldown;
static volatile sig_atomic_t stopped;
static char code[40], page[131072], state[12288], ip[16];
static const char *modes[]={"heartbeat","on","off","blink"};
static char logs[MAXLOG][144];
static unsigned nlog;
static Count rx,tx,rxrate,txrate;
static double cpu;
static void quit(int sig){ (void)sig; stopped=1; }
static long long now(void){ struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return t.tv_sec*1000LL+t.tv_nsec/1000000; }
static long uptime(void){ struct sysinfo s; return sysinfo(&s)?0:s.uptime; }
static void record(const char *action,const char *peer){
    snprintf(logs[nlog++%MAXLOG],sizeof logs[0],"{\"at\":%ld,\"action\":\"%s\",\"peer\":\"%s\"}",uptime(),action,peer);
}
static int put(int fd,const char *s){
    size_t n=strlen(s);
    return lseek(fd,0,SEEK_SET)<0 || write(fd,s,n)!=(ssize_t)n;
}
static Count number(const char *path){
    FILE *f=fopen(path,"r"); Count v=0;
    if(f){ if(fscanf(f,"%llu",&v)!=1)v=0; fclose(f); } return v;
}
static void sample(void){
    static Count total,idle;
    static long long last;
    long long t=now();
    FILE *f=fopen("/proc/stat","r"); Count a,b,c,d,e,g,h,i;
    if(f){
        if(fscanf(f,"cpu %llu %llu %llu %llu %llu %llu %llu %llu",&a,&b,&c,&d,&e,&g,&h,&i)==8){
            Count sum=a+b+c+d+e+g+h+i;
            if(total && sum>total && d+e>=idle && d+e-idle<=sum-total)cpu=100.0*(1.0-(double)(d+e-idle)/(sum-total));
            total=sum; idle=d+e;
        } fclose(f);
    }
    Count r=number(NET "statistics/rx_bytes"),s=number(NET "statistics/tx_bytes");
    if(last && t>last){rxrate=r>=rx?(r-rx)*1000/(t-last):0; txrate=s>=tx?(s-tx)*1000/(t-last):0;}
    last=t; rx=r; tx=s;
    struct ifreq req={0}; strcpy(req.ifr_name,"eth0");
    strcpy(ip,"0.0.0.0");
    if(!ioctl(server,SIOCGIFADDR,&req))inet_ntop(AF_INET,&((struct sockaddr_in*)&req.ifr_addr)->sin_addr,ip,sizeof ip);
}
static void status(void){
    FILE *f=fopen("/proc/meminfo","r"); char line[128]; unsigned long mem=0,avail=0;
    if(f){while(fgets(line,sizeof line,f)){
        if(sscanf(line,"MemTotal: %lu",&mem)==1)continue;
        if(sscanf(line,"MemAvailable: %lu",&avail)==1)break;
    }fclose(f);}
    struct statvfs fs={0}; statvfs("/",&fs);
    Count bytes=fs.f_frsize;
    int p=snprintf(state,sizeof state,
        "{\"cpu\":%.1f,\"freq\":%llu,\"temp\":%.1f,\"uptime\":%ld,"
        "\"memUsed\":%lu,\"memTotal\":%lu,\"diskUsed\":%llu,\"diskTotal\":%llu,"
        "\"rx\":%llu,\"tx\":%llu,\"rxRate\":%llu,\"txRate\":%llu,\"speed\":%llu,"
        "\"light\":%llu,\"beep\":%llu,\"key\":%d,\"presses\":%d,\"ip\":\"%s\",\"led\":\"%s\",\"logs\":[",
        cpu,number("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq")/1000,
        number("/sys/class/thermal/thermal_zone0/temp")/1000.,uptime(),(mem-avail)/1024,mem/1024,
        bytes*(fs.f_blocks-fs.f_bfree)/1048576,bytes*fs.f_blocks/1048576,
        rx,tx,rxrate,txrate,number(NET "speed"),(Count)!!number(LED "brightness"),(Count)!!number(BEEP),key,presses,ip,modes[mode]);
    for(unsigned i=0;i<nlog && i<MAXLOG;i++)p+=snprintf(state+p,sizeof state-p,"%s%s",i?",":"",logs[(nlog-1-i)%MAXLOG]);
    strcpy(state+p,"]}");
}
static int control(const char *name,const char *peer){
    long long t=now(); int m;
    if(!strcmp(name,"beep-off")){
        if(put(buzzer,"0"))return 503;
        pulse=0;
    }else if(!strcmp(name,"beep-100") || !strcmp(name,"beep-500")){
        if(pulse || t<cooldown)return 429;
        if(put(buzzer,"1"))return 503;
        pulse=t+(!strcmp(name,"beep-100")?100:500); cooldown=pulse+1000;
    }else{
        if(!strcmp(name,"led-heartbeat"))m=0;
        else if(!strcmp(name,"led-on"))m=1;
        else if(!strcmp(name,"led-off"))m=2;
        else if(!strcmp(name,"led-blink"))m=3;
        else return 404;
        if(put(trigger,m?"none":"heartbeat"))return 503;
        if(m && put(light,m==2?"0":"1")){put(trigger,"heartbeat");mode=0;return 503;}
        mode=m;lit=m!=2;blink=t+500;
    }
    record(name,peer);return 200;
}
#include "network.h"
#define N 12
static int valid(const char *s){
    if(!s || strlen(s)!=32)return 0;
    volatile unsigned diff=0;
    for(int i=0;i<32;i++)diff|=(unsigned char)s[i]^(unsigned char)code[i];
    return diff==0;
}
// One request per socket. The key header is mandatory even for reads; no CORS.
static int route(char *req,const char *peer,const char **body){
    char *save,*first=strtok_r(req,"\r\n",&save),*header,*auth=NULL;
    char verb[8],path[80],version[16];
    if(!first || sscanf(first,"%7s %79s %15s",verb,path,version)!=3 || strncmp(version,"HTTP/1.",7))return 400;
    if(!strcmp(verb,"GET") && !strcmp(path,"/")){*body=page;return 200;}
    while((header=strtok_r(NULL,"\r\n",&save))){
        if(!strncasecmp(header,"X-Box-Key:",10))auth=header+10+strspn(header+10," \t");
    }
    if(strncmp(path,"/api/",5))return 404;
    if(!valid(auth))return 401;
    if(!strcmp(verb,"GET") && !strcmp(path,"/api/state")){status();*body=state;return 200;}
    if(!strcmp(verb,"GET") && !strcmp(path,"/api/network")){network_status();*body=reply;return 200;}
    if(!strcmp(verb,"GET") && (!strcmp(path,"/api/history/1")||!strcmp(path,"/api/history/7")||!strcmp(path,"/api/history/30"))){
        int rc=history(atoi(path+13));if(rc==200)*body=reply;return rc;
    }
    if(strcmp(verb,"POST"))return 405;
    return network_action(path+5,peer);
}
struct client { char buf[RESPONSE],peer[16],head[600]; const char *body; int size; size_t sent,hlen,len; long long until; };
static struct client clients[N];
static struct pollfd fds[N+2];
static int serve(int i){
    struct client *c=&clients[i];struct pollfd *p=&fds[i];
    if(p->events==POLLIN){
        ssize_t n=recv(p->fd,c->buf+c->size,CAP-c->size,0);
        if(n<=0)return 1;
        c->size+=n;c->buf[c->size]=0;
        char *end=strstr(c->buf,"\r\n\r\n");if(!end)return c->size==CAP;
        *end=0;c->body="{}";
        int rc=route(c->buf,c->peer,&c->body);
        if(c->body==state || c->body==reply){if(strlen(c->body)>=sizeof c->buf)return 1;strcpy(c->buf,c->body);c->body=c->buf;}
        c->len=strlen(c->body);
        c->hlen=snprintf(c->head,sizeof c->head,"HTTP/1.1 %d %s\r\nContent-Type: %s; charset=utf-8\r\nContent-Length: %zu\r\nCache-Control: no-store\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\n\r\n",rc,rc==200?"OK":"Error",c->body==page?"text/html":"application/json",c->len);
        p->events=POLLOUT;
    }
    int head=c->sent<c->hlen;
    ssize_t n=head?send(p->fd,c->head+c->sent,c->hlen-c->sent,0):send(p->fd,c->body+(c->sent-c->hlen),c->len+c->hlen-c->sent,0);
    if(n<0)return errno!=EAGAIN && errno!=EINTR;
    c->sent+=n;return c->sent==c->hlen+c->len;
}
static int keyfd(void){
    for(int i=0;i<16;i++){
        char path[48],name[128]={0};snprintf(path,sizeof path,"/dev/input/event%d",i);
        int fd=open(path,O_RDONLY|O_NONBLOCK);if(fd<0)continue;
        if(ioctl(fd,EVIOCGNAME(sizeof name-1),name)>=0 && !strncmp(name,"gpio_keys",9))return fd;
        close(fd);
    }return -1;
}
int main(void){
    FILE *f=fopen(HOME_DIR "access.key","r");
    if(!f || !fgets(code,sizeof code,f) || strcspn(code,"\r\n")!=32)return 2;
    fclose(f);f=fopen(HOME_DIR "index.html","r");
    if(!f || !fread(page,1,sizeof page-1,f) || !feof(f))return 3;
    fclose(f);
    server=socket(AF_INET,SOCK_STREAM|SOCK_NONBLOCK,0); int yes=1;
    struct sockaddr_in addr={0}; addr.sin_family=AF_INET; addr.sin_port=htons(8080);
    setsockopt(server,SOL_SOCKET,SO_REUSEADDR,&yes,sizeof yes);
    if(setsockopt(server,SOL_SOCKET,SO_BINDTODEVICE,"eth0",5)||bind(server,(void*)&addr,sizeof addr)||listen(server,N)){perror("eth0:8080");return 4;}
    light=open(LED "brightness",O_WRONLY);trigger=open(LED "trigger",O_WRONLY);buzzer=open(BEEP,O_WRONLY);keyboard=keyfd();
    if(light<0||trigger<0||buzzer<0||keyboard<0)return 5;
    if(!open_network())return 8;
    if(setgroups(0,NULL)||setgid(65534)||setuid(65534)||prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0))return 6;
    if(!init_db())return 9;
    signal(SIGPIPE,SIG_IGN);signal(SIGINT,quit);signal(SIGTERM,quit);
    if(put(trigger,"heartbeat")||put(buzzer,"0"))return 7;
    record("start","local");
    for(int i=0;i<N;i++)fds[i].fd=-1;
    fds[N]=(struct pollfd){server,POLLIN,0};fds[N+1]=(struct pollfd){keyboard,POLLIN,0};
    long long next=0;
    while(!stopped){
        long long t=now();
        if(pulse && t>=pulse && !put(buzzer,"0")){pulse=0;record("beep-auto-off","local");}
        if(mode==3 && t>=blink){lit=!lit;put(light,lit?"1":"0");blink=t+500;}
        if(t>=next){sample();next=t+1000;}
        network_tick();
        int wait=probe_wait();if(pulse && wait>10)wait=10;
        if(poll(fds,N+2,wait)<0){if(errno==EINTR)continue;break;}
        if(fds[N+1].revents&POLLIN){
            struct input_event ev;
            while(read(keyboard,&ev,sizeof ev)==sizeof ev)if(ev.type==EV_KEY && ev.code==KEY_VOLUMEDOWN && ev.value!=2){
                key=ev.value;if(key){presses++;record("key-down","local");}
            }
        }
        for(int i=0;i<N;i++)if(fds[i].fd>=0 && (now()>clients[i].until || (fds[i].revents && serve(i)))){close(fds[i].fd);fds[i].fd=-1;}
        if(fds[N].revents&POLLIN){
            struct sockaddr_in a;socklen_t len=sizeof a;int fd=accept4(server,(void*)&a,&len,SOCK_NONBLOCK);
            if(fd<0)continue;
            unsigned x=ntohl(a.sin_addr.s_addr);
            int i=0;while(i<N && fds[i].fd>=0)i++;
            if(i==N || !((x>>24)==10 || (x>>20)==0xac1 || (x>>16)==0xc0a8)){close(fd);continue;}
            fds[i]=(struct pollfd){fd,POLLIN,0};clients[i].size=0;clients[i].sent=0;clients[i].until=now()+3500;
            inet_ntop(AF_INET,&a.sin_addr,clients[i].peer,sizeof clients[i].peer);
        }
    }
    put(buzzer,"0");put(trigger,"heartbeat");flush_samples();sqlite3_close(db);return 0;
}
