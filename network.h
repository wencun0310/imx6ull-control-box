#include <sqlite3.h>
#include <stdint.h>
#include <limits.h>
#include <math.h>
#include <ctype.h>
#include "probes.h"
#define MACHINES 6
#define RESPONSE 49152
static char reply[RESPONSE];
static sqlite3 *db;
static int wol,alarm_enabled,fail_count,outage,in_flight;
static long offset;
static char bootid[48];
static long long last_wake[MACHINES],failed_at,next_probe;
static double last_best=-1;
static double latest[5]={-2,-2,-2,-2,-2};
struct machine { char name[17],mac[13],addr[16]; int days,minute,online; long last; };
static struct machine pcs[MACHINES];
static int generation,sampling_generation;
struct bucket {long start;int n,bad,lost,count,j,g,d;double ms,jitter,gw,dns;};
static struct bucket acc;
static long stamp(void){return offset?offset+uptime():0;}
static int sql(const char *statement){
    int result=sqlite3_exec(db,statement,NULL,NULL,NULL);
    if(result!=SQLITE_OK)fprintf(stderr,"database: %s\n",sqlite3_errmsg(db));
    return result==SQLITE_OK;
}
static sqlite3_stmt *query(const char *s){
    sqlite3_stmt *q=NULL;
    if(sqlite3_prepare_v2(db,s,-1,&q,NULL)!=SQLITE_OK) return NULL;
    return q;
}
static int save_pc(int i,const struct machine *pc){
    sqlite3_stmt *q=query("REPLACE INTO machines VALUES(?,?,?,?,?,?,?)");
    if(!q)return 0;
    sqlite3_bind_int(q,1,i);sqlite3_bind_text(q,2,pc->name,-1,SQLITE_STATIC);
    sqlite3_bind_text(q,3,pc->mac,-1,SQLITE_STATIC);sqlite3_bind_text(q,4,pc->addr,-1,SQLITE_STATIC);
    sqlite3_bind_int(q,5,pc->days);sqlite3_bind_int(q,6,pc->minute);sqlite3_bind_int64(q,7,pc->last);
    int ok=sqlite3_step(q)==SQLITE_DONE;sqlite3_finalize(q);
    if(ok)pcs[i]=*pc;
    return ok;
}
static void event_log(const char *kind,long val){
    char s[320];snprintf(s,sizeof s,"INSERT INTO events VALUES(%ld,'%s',%ld);DELETE FROM events WHERE rowid<=(SELECT max(rowid)-512 FROM events)",stamp(),kind,val);sql(s);
}
static int lan_ip(const char *s,struct in_addr *broadcast){
    struct ifreq q={0};struct in_addr target;strcpy(q.ifr_name,"eth0");
    if(inet_pton(AF_INET,s,&target)!=1 || ioctl(server,SIOCGIFADDR,&q))return 0;
    uint32_t local=((struct sockaddr_in*)&q.ifr_addr)->sin_addr.s_addr;
    if(ioctl(server,SIOCGIFNETMASK,&q))return 0;
    uint32_t mask=((struct sockaddr_in*)&q.ifr_netmask)->sin_addr.s_addr;
    uint32_t net=local&mask; broadcast->s_addr=net|~mask;
    return mask && (target.s_addr&mask)==net && target.s_addr!=local && target.s_addr!=net && target.s_addr!=broadcast->s_addr;
}
static int send_wake(int i,int scheduled,const char *peer){
    struct machine pc=pcs[i];
    if(!pc.name[0])return 404;
    if(last_wake[i] && now()-last_wake[i]<15000)return 429;
    struct sockaddr_in to={0};to.sin_family=AF_INET;to.sin_port=htons(9);
    if(!lan_ip(pc.addr,&to.sin_addr))return 409;
    unsigned char data[102];memset(data,255,6);
    for(int j=0;j<6;j++)if(sscanf(pc.mac+j*2,"%2hhx",&data[6+j])!=1)return 400;
    for(int j=2;j<=16;j++)memcpy(data+6*j,data+6,6);
    if(sendto(wol,data,sizeof data,0,(struct sockaddr*)&to,sizeof to)!=sizeof data)return 503;
    last_wake[i]=now();pc.last=stamp();
    if(!save_pc(i,&pc))pcs[i].last=pc.last;
    event_log(scheduled?"scheduled":"wake",i);record(scheduled?"scheduled":"wake",peer);return 200;
}
static int open_network(void){
    int yes=1;wol=socket(AF_INET,SOCK_DGRAM|SOCK_NONBLOCK,0);
    return wol>=0 && !setsockopt(wol,SOL_SOCKET,SO_BROADCAST,&yes,sizeof yes) &&
        !setsockopt(wol,SOL_SOCKET,SO_BINDTODEVICE,"eth0",5) && probe_init()==0;
}
static int init_db(void){
    FILE *f=fopen("/proc/sys/kernel/random/boot_id","r");
    if(!f||fscanf(f,"%36[0-9a-f-]",bootid)!=1)return 0;
    fclose(f);
    if(sqlite3_open(HOME_DIR "data/network.db",&db)!=SQLITE_OK)return 0;
    if(!sql("PRAGMA journal_mode=WAL;PRAGMA synchronous=NORMAL;PRAGMA wal_autocheckpoint=64;"
      "CREATE TABLE IF NOT EXISTS machines(id INTEGER PRIMARY KEY,name,mac,ip,days,minute,last);"
      "CREATE TABLE IF NOT EXISTS events(t,kind,val);CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY,v);"
      "CREATE TABLE IF NOT EXISTS samples(t INTEGER,n,bad,lost,cnt,ms,j,jitter,g,gw,d,dns);"
      "CREATE INDEX IF NOT EXISTS bytime ON samples(t)"))return 0;
    sqlite3_stmt *q=query("SELECT * FROM machines");if(!q)return 0;
    while(sqlite3_step(q)==SQLITE_ROW){
        int i=sqlite3_column_int(q,0);if(i<0||i>=MACHINES)continue;
        struct machine *p=pcs+i;
        snprintf(p->name,sizeof p->name,"%s",sqlite3_column_text(q,1));
        snprintf(p->mac,sizeof p->mac,"%s",sqlite3_column_text(q,2));
        snprintf(p->addr,sizeof p->addr,"%s",sqlite3_column_text(q,3));
        p->days=sqlite3_column_int(q,4);p->minute=sqlite3_column_int(q,5);p->last=sqlite3_column_int64(q,6);p->online=-1;
    }sqlite3_finalize(q);
    q=query("SELECT k,v FROM settings");if(!q)return 0;
    while(sqlite3_step(q)==SQLITE_ROW){
        const char *k=(const char*)sqlite3_column_text(q,0);
        if(!strcmp(k,bootid))offset=sqlite3_column_int64(q,1);
        if(!strcmp(k,"alarm"))alarm_enabled=sqlite3_column_int(q,1);
    }sqlite3_finalize(q);
    if(!offset && time(NULL)>1767225600)offset=time(NULL)-uptime();
    return 1;
}
// One insert per five minutes; keep current samples in memory between writes.
static void flush_samples(void){
    if(!acc.n || !acc.start)return;
    char s[512];snprintf(s,sizeof s,"INSERT INTO samples VALUES(%ld,%d,%d,%d,%d,%.4f,%d,%.4f,%d,%.4f,%d,%.4f)",acc.start,acc.n,acc.bad,acc.lost,acc.count,acc.ms,acc.j,acc.jitter,acc.g,acc.gw,acc.d,acc.dns);
    if(sql(s))memset(&acc,0,sizeof acc);
    snprintf(s,sizeof s,"DELETE FROM samples WHERE t<%ld",stamp()-30L*86400);sql(s);
}
static void finish_sample(void){
    long t=stamp();
    if(acc.n && acc.start/300!=t/300)flush_samples();
    if(!acc.n)acc.start=t;
    acc.n++;
    memcpy(latest,rtt,sizeof latest);
    if(sampling_generation==generation)for(int i=0;i<MACHINES;i++)pcs[i].online=rtt[4+i]==-2?-1:rtt[4+i]>=0;
    for(int i=1;i<=2;i++){
        if(rtt[i]<0)acc.lost++;else {acc.count++;acc.ms+=rtt[i];}
    }
    if(rtt[0]>=0){acc.g++;acc.gw+=rtt[0];}
    if(rtt[3]>=0){acc.d++;acc.dns+=rtt[3];}
    double best=rtt[1];if(best<0 || (rtt[2]>=0 && rtt[2]<best))best=rtt[2];
    if(best>=0 && last_best>=0){acc.j++;acc.jitter+=fabs(best-last_best);}last_best=best;
    if(best<0){
        acc.bad++;if(!fail_count++)failed_at=now();
        if(fail_count==4){outage=1;event_log("down",0);
            if(alarm_enabled && !control("beep-100","local"))event_log("alarm",0);
        }
    }else{
        if(outage)event_log("up",(now()-failed_at)/1000);
        fail_count=outage=0;
    }
}
static void network_tick(void){
    static long long next_schedule;
    if(in_flight && probe_tick()){in_flight=0;finish_sample();}
    long long t=now();
    if(!in_flight && t>=next_probe){
        const char *ips[MACHINES];struct in_addr b;
        for(int i=0;i<MACHINES;i++)ips[i]=pcs[i].name[0] && lan_ip(pcs[i].addr,&b)?pcs[i].addr:"";
        sampling_generation=generation;probe_start(ips);next_probe=t+15000;in_flight=1;
    }
    if(t>=next_schedule && offset){
        next_schedule=t+1000;long ts=stamp();int day=((ts+28800)/86400+3)%7,minute=((ts+28800)/60)%1440;
        static long checked;
        if(checked==ts/60)return;
        checked=ts/60;
        for(int i=0;i<MACHINES;i++)if(pcs[i].name[0] && pcs[i].minute==minute && (pcs[i].days&(1<<day)) && pcs[i].last/60<checked)send_wake(i,1,"local");
    }
}
static double average(double sum,int n){return n?sum/n:-1;}
static int history(int days){
    int span=days==1?300:days==7?1800:7200;
    sqlite3_stmt *q=query("SELECT min(t),sum(n),sum(bad),sum(lost),sum(ms),sum(cnt),sum(jitter),sum(j),sum(gw),sum(g),sum(dns),sum(d) FROM samples WHERE t>=? AND t<=? GROUP BY t/? ORDER BY min(t)");
    if(!q)return 503;
    sqlite3_bind_int64(q,1,stamp()-days*86400L);sqlite3_bind_int64(q,2,stamp());sqlite3_bind_int(q,3,span);
    int p=1;reply[0]='[';
    for(;;){
        int rc=sqlite3_step(q);struct bucket b=acc;
        if(rc==SQLITE_ROW){
            b.start=sqlite3_column_int64(q,0);b.n=sqlite3_column_int(q,1);b.bad=sqlite3_column_int(q,2);b.lost=sqlite3_column_int(q,3);
            b.ms=sqlite3_column_double(q,4);b.count=sqlite3_column_int(q,5);b.jitter=sqlite3_column_double(q,6);b.j=sqlite3_column_int(q,7);
            b.gw=sqlite3_column_double(q,8);b.g=sqlite3_column_int(q,9);b.dns=sqlite3_column_double(q,10);b.d=sqlite3_column_int(q,11);
        }else if(rc!=SQLITE_DONE || !b.n || !b.start)break;
        if(p>RESPONSE-256){sqlite3_finalize(q);return 503;}
        p+=snprintf(reply+p,RESPONSE-p,"%s[%ld,%d,%d,%d,%.2f,%.2f,%.2f,%.2f]",p==1?"":",",b.start,b.n,b.bad,b.lost,average(b.ms,b.count),average(b.jitter,b.j),average(b.gw,b.g),average(b.dns,b.d));
        if(rc==SQLITE_DONE)break;
    }sqlite3_finalize(q);strcpy(reply+p,"]");return 200;
}
static void network_status(void){
    int p=snprintf(reply,RESPONSE,"{\"stamp\":%ld,\"synced\":%d,\"gateway\":\"%s\",\"gw\":%.2f,\"a\":%.2f,\"b\":%.2f,\"dns\":%.2f,\"pc\":%.2f,\"alarm\":%d,\"down\":%ld,\"devices\":[",stamp(),!!offset,gateway,latest[0],latest[1],latest[2],latest[3],latest[4],alarm_enabled,fail_count?(long)((now()-failed_at)/1000):0L);
    int first=1;
    for(int i=0;i<MACHINES;i++)if(pcs[i].name[0]){
        struct machine *d=&pcs[i];char *m=d->mac;
        p+=snprintf(reply+p,RESPONSE-p,"%s{\"id\":%d,\"name\":\"%s\",\"mac\":\"%.2s:%.2s:%.2s:%.2s:%.2s:%.2s\",\"ip\":\"%s\",\"online\":%d,\"days\":%d,\"minute\":%d,\"last\":%ld}",first?"":",",i,d->name,m,m+2,m+4,m+6,m+8,m+10,d->addr,d->online,d->days,d->minute,d->last);first=0;
    }
    p+=snprintf(reply+p,RESPONSE-p,"],\"events\":[");first=1;
    sqlite3_stmt *q=query("SELECT t,kind,val FROM events ORDER BY rowid DESC LIMIT 100");
    while(q && sqlite3_step(q)==SQLITE_ROW){
        p+=snprintf(reply+p,RESPONSE-p,"%s[%lld,\"%s\",%lld]",first?"":",",sqlite3_column_int64(q,0),sqlite3_column_text(q,1),sqlite3_column_int64(q,2));first=0;
    }sqlite3_finalize(q);strcpy(reply+p,"]}");
}
static int network_action(const char *s,const char *peer){
    char extra,statement[256];long epoch;int id,days,minute;
    if(sscanf(s,"clock/%10ld%c",&epoch,&extra)==1){
        if(epoch<1767225600 || epoch>2100000000)return 400;
        if(offset && labs(stamp()-epoch)<5)return 200;
        long new_offset=epoch-uptime();
        snprintf(statement,sizeof statement,"REPLACE INTO settings VALUES('%s',%ld);DELETE FROM settings WHERE k NOT IN ('alarm','%s')",bootid,new_offset,bootid);
        if(!sql(statement))return 503;
        if(!offset && acc.n)acc.start=epoch-(acc.n-1)*15;
        if(offset)flush_samples();
        offset=new_offset;return 200;
    }
    if(!strcmp(s,"alarm-on") || !strcmp(s,"alarm-off")){
        int enabled=!strcmp(s,"alarm-on");
        if(!sql(enabled?"REPLACE INTO settings VALUES('alarm',1)":"REPLACE INTO settings VALUES('alarm',0)"))return 503;
        alarm_enabled=enabled;record(s,peer);return 200;
    }
    if(sscanf(s,"wake/%1d%c",&id,&extra)==1 && id>=0 && id<MACHINES)return send_wake(id,0,peer);
    if(sscanf(s,"remove/%1d%c",&id,&extra)==1 && id>=0 && id<MACHINES){
        if(!pcs[id].name[0])return 404;
        snprintf(statement,sizeof statement,"DELETE FROM machines WHERE id=%d",id);if(!sql(statement))return 503;
        memset(&pcs[id],0,sizeof pcs[id]);generation++;record("remove",peer);return 200;
    }
    if(sscanf(s,"schedule/%1d/%3d/%4d%c",&id,&days,&minute,&extra)==3 && id>=0 && id<MACHINES){
        if(!pcs[id].name[0] || days<0 || days>127 || minute<0 || minute>=1440 || (days && !offset))return 400;
        struct machine pc=pcs[id];pc.days=days;pc.minute=days?minute:-1;
        if(!save_pc(id,&pc))return 503;
        record("schedule",peer);return 200;
    }
    if(!strncmp(s,"add/",4)){
        struct machine pc={.minute=-1,.online=-1};struct in_addr broadcast;
        if(sscanf(s,"add/%16[a-zA-Z0-9_-]/%12[0-9a-fA-F]/%15[0-9.]%c",pc.name,pc.mac,pc.addr,&extra)!=3 || strlen(pc.mac)!=12 || !lan_ip(pc.addr,&broadcast))return 400;
        unsigned prefix;if(sscanf(pc.mac,"%2x",&prefix)!=1 || (prefix&1) || !strcmp(pc.mac,"000000000000"))return 400;
        id=-1;for(int i=0;i<MACHINES;i++){
            if(!strcasecmp(pc.mac,pcs[i].mac)||!strcmp(pc.addr,pcs[i].addr)||!strcasecmp(pc.name,pcs[i].name))return 409;
            if(id<0 && !pcs[i].name[0])id=i;
        }
        if(id<0)return 409;
        if(!save_pc(id,&pc))return 503;
        generation++;next_probe=0;record("add",peer);return 200;
    }
    return control(s,peer);
}
