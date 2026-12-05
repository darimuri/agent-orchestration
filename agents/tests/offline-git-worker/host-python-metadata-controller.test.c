/* Slice1 synthetic source assertions. WRITTEN, NOT EXECUTED under Gate1.
 * All endpoint bytes/identities come from this memory model. The recording
 * sink below is deliberately NOT SHA256 or authenticated content evidence. */
#define PM_TEST 1
#include "host-python-metadata-controller.c"
#include <stdarg.h>
#define CHECK(x) do {if(!(x)){fprintf(stderr,"CHECK line %d: %s errno=%d\n",__LINE__,#x,errno);exit(1);}}while(0)

enum fault {F_NONE,F_NEGATIVE,F_SHORT,F_ZERO,F_OVERLONG,F_EOF_ERROR,F_GROWTH,
    F_BEGIN,F_UPDATE,F_FINISH,F_ENDPOINT_BEFORE,F_ENDPOINT_AFTER,F_REENTER};
struct model {
    struct pm_read_identity identity;
    struct pm_read_ledger *ledger;
    enum fault fault;
    unsigned reads,endpoints,begins,updates,finishes,fault_at,mutate_at,mutate_field;
    uint64_t requested,sink_bytes,mix;
    size_t max_request,requests[1030];
    bool alter_bytes,alter_digest;
};
struct scenario {
    struct pm_result result;
    struct pm_read_ledger ledger;
    struct pm_read_file file;
    struct model model;
    unsigned char digest[32];
};
static struct pm_read_identity fabricated(uint64_t size) {
    struct pm_read_identity v={.mount=11,.device=12,.inode=13,.size=size,
        .mode=0100444,.uid=0,.gid=0,.nlink=1,.mtime_ns=14,.ctime_ns=15};
    return v;
}
static void mutate(struct pm_read_identity *v,unsigned field) {
    switch(field) {
    case 0:v->mount++;break;case 1:v->device++;break;case 2:v->inode++;break;
    case 3:v->size++;break;case 4:v->mode++;break;case 5:v->uid++;break;
    case 6:v->gid++;break;case 7:v->nlink++;break;case 8:v->mtime_ns++;break;
    case 9:v->ctime_ns++;break;default:CHECK(false);
    }
}
static int endpoint(void *ctx,struct pm_read_identity *out) {
    struct model *m=ctx;m->endpoints++;
    if((m->fault==F_ENDPOINT_BEFORE&&(m->endpoints%2)==1)||
        (m->fault==F_ENDPOINT_AFTER&&(m->endpoints%2)==0)) return -1;
    *out=m->identity;
    if(m->mutate_at==m->endpoints) mutate(out,m->mutate_field);
    return 0;
}
static ssize_t read_bytes(void *ctx,uint64_t offset,unsigned char *out,size_t n) {
    struct model *m=ctx;
    CHECK(m->reads<sizeof(m->requests)/sizeof(m->requests[0]));
    m->requests[m->reads++]=n;m->requested+=n;
    if(n>m->max_request) m->max_request=n;
    CHECK(n>0&&n<=65536);CHECK(offset<=m->identity.size);
    if(offset==m->identity.size) {
        CHECK(n==1);
        if(m->fault==F_EOF_ERROR) return -1;
        return m->fault==F_GROWTH?1:0;
    }
    CHECK((uint64_t)n<=m->identity.size-offset);
    for(size_t i=0;i<n;i++) out[i]=(unsigned char)((offset+i+(m->alter_bytes?1U:0U))%251U);
    if(m->fault_at==m->reads) {
        if(m->fault==F_NEGATIVE) return -1;
        if(m->fault==F_SHORT) return (ssize_t)n-1;
        if(m->fault==F_ZERO) return 0;
        if(m->fault==F_OVERLONG) return (ssize_t)n+1;
        if(m->fault==F_REENTER) {
            struct pm_read_file another={0};
            CHECK(!pm_file_reserve(m->ledger,&another,&m->identity));
        }
    }
    return (ssize_t)n;
}
static int begin_sink(void *ctx) {
    struct model *m=ctx;m->begins++;m->mix=0;m->sink_bytes=0;
    return m->fault==F_BEGIN?-1:0;
}
static int update_sink(void *ctx,const unsigned char *bytes,size_t n) {
    struct model *m=ctx;m->updates++;
    if(m->fault==F_UPDATE) return -1;
    for(size_t i=0;i<n;i++) m->mix=m->mix*UINT64_C(131)+bytes[i];
    m->sink_bytes+=n;
    return 0;
}
static int finish_sink(void *ctx,unsigned char digest[32]) {
    struct model *m=ctx;m->finishes++;
    CHECK(m->sink_bytes==m->identity.size);
    for(unsigned i=0;i<32;i++) digest[i]=(unsigned char)(m->mix>>((i%8)*8));
    if(m->alter_digest) digest[0]^=1;
    return m->fault==F_FINISH?-1:0;
}
static const struct pm_hash_ops ops={endpoint,read_bytes,begin_sink,update_sink,finish_sink};
static void fresh(struct scenario *s,uint64_t size) {
    memset(s,0,sizeof(*s));pm_result_init(&s->result);pm_ledger_init(&s->ledger,&s->result);
    s->model.identity=fabricated(size);s->model.ledger=&s->ledger;s->model.fault_at=1;
    memset(s->digest,0xa5,sizeof(s->digest));
}
static void prepare(struct scenario *s,uint64_t size) {
    fresh(s,size);CHECK(pm_file_reserve(&s->ledger,&s->file,&s->model.identity));
}
static bool pass(struct scenario *s,enum pm_hash_kind kind) {
    return pm_hash_pass(&s->ledger,&s->file,kind,&ops,&s->model,s->digest);
}
static void nonadmitting(const struct pm_result *r) {
    CHECK(!r->complete&&!r->admission&&!r->qualified&&!r->assumptions_verified&&!r->production_executed);
}
static void unpublished(const struct scenario *s) {
    for(unsigned i=0;i<32;i++) CHECK(s->digest[i]==0xa5);
    nonadmitting(&s->result);CHECK(s->result.state==PM_RESULT_REFUSED);
}
static void test_result_states(void) {
    struct pm_result r;pm_result_init(&r);CHECK(pm_pending(&r));nonadmitting(&r);
    r.uncertain=true;r.wait_status=91;
    CHECK(!pm_fail_code(&r,PM_ERROR_READ,"FIRST"));
    CHECK(!pm_fail_code(&r,PM_ERROR_HASH,"SECOND"));
    CHECK(r.error==PM_ERROR_READ&&!strcmp(r.reason,"FIRST"));
    CHECK(r.state==PM_RESULT_REFUSED&&!pm_pending(&r)&&r.uncertain&&r.wait_status==91);
    nonadmitting(&r);
    pm_result_init(&r);r.complete=r.admission=r.qualified=r.assumptions_verified=r.production_executed=true;
    CHECK(!pm_fail_code(&r,PM_ERROR_NONE,NULL));CHECK(r.error==PM_ERROR_STATE);nonadmitting(&r);
}
static void test_arithmetic_counters(void) {
    uint64_t out=777;
    CHECK(pm_add_u64(UINT64_MAX,0,&out)&&out==UINT64_MAX);
    out=777;CHECK(!pm_add_u64(UINT64_MAX,1,&out)&&out==777);
    CHECK(pm_add_u64(UINT64_MAX-1,1,&out)&&out==UINT64_MAX);
    CHECK(pm_mul_u64(UINT64_MAX,1,&out)&&out==UINT64_MAX);
    out=777;CHECK(!pm_mul_u64(UINT64_MAX,2,&out)&&out==777);
    CHECK(pm_mul_u64(UINT64_MAX,0,&out)&&out==0);
    CHECK(!pm_add_u64(1,1,NULL)&&!pm_mul_u64(1,1,NULL));
    const uint64_t caps[]={0,1,24,64,128,4096,65536,1048576,4194304,16777216,33554432,268435456,UINT64_MAX};
    for(size_t i=0;i<sizeof(caps)/sizeof(caps[0]);i++) {
        struct pm_result r;pm_result_init(&r);struct pm_counter c={0,caps[i]};
        CHECK(pm_counter_charge(&r,&c,caps[i])&&c.used==caps[i]);
        CHECK(pm_counter_charge(&r,&c,0)&&c.used==caps[i]);
        CHECK(!pm_counter_charge(&r,&c,1)&&c.used==caps[i]);
        CHECK(r.error==(caps[i]==UINT64_MAX?PM_ERROR_OVERFLOW:PM_ERROR_CAPACITY));
        CHECK(!pm_counter_charge(&r,&c,0)&&c.used==caps[i]);nonadmitting(&r);
    }
    struct pm_result r;pm_result_init(&r);struct pm_counter c={0,7};
    CHECK(pm_counter_charge(&r,&c,3)&&pm_counter_charge(&r,&c,4));
    CHECK(!pm_counter_charge(&r,&c,1)&&c.used==7);
    pm_result_init(&r);c.used=8;CHECK(!pm_counter_charge(&r,&c,0)&&r.error==PM_ERROR_STATE);
    pm_result_init(&r);CHECK(!pm_counter_charge(&r,NULL,1)&&r.error==PM_ERROR_STATE);
}
static void test_registration(void) {
    struct scenario s;prepare(&s,0);
    CHECK(s.file.unit==1&&s.ledger.reserved_pass==1&&s.ledger.reserved_final==1&&s.ledger.reads.used==0);
    CHECK(!pm_file_reserve(&s.ledger,&s.file,&s.model.identity));CHECK(s.ledger.files.used==1);
    prepare(&s,33554432);CHECK(s.file.unit==33554433);
    CHECK(s.ledger.reserved_pass+s.ledger.reserved_final==67108866);
    fresh(&s,33554433);CHECK(!pm_file_reserve(&s.ledger,&s.file,&s.model.identity));
    CHECK(s.result.error==PM_ERROR_FILE_SIZE&&s.ledger.files.used==0&&s.model.reads==0);
    fresh(&s,UINT64_MAX);CHECK(!pm_file_reserve(&s.ledger,&s.file,&s.model.identity));
    CHECK(s.ledger.reads.used==0&&s.ledger.reserved_pass==0&&s.ledger.reserved_final==0);
    fresh(&s,0);CHECK(!pm_file_reserve(&s.ledger,NULL,&s.model.identity));
    fresh(&s,0);CHECK(!pm_file_reserve(&s.ledger,&s.file,NULL));
    fresh(&s,0);struct pm_read_file files[65]={0};
    for(unsigned i=0;i<64;i++) CHECK(pm_file_reserve(&s.ledger,&files[i],&s.model.identity));
    CHECK(s.ledger.files.used==64&&s.ledger.reserved_pass==64&&s.ledger.reserved_final==64);
    CHECK(!pm_file_reserve(&s.ledger,&files[64],&s.model.identity));
    CHECK(s.ledger.files.used==64&&s.ledger.reserved_pass==64&&s.ledger.reserved_final==64&&s.model.reads==0);
}
static void test_pass_boundaries(void) {
    const uint64_t sizes[]={0,1,65535,65536,65537,33554432};
    for(size_t i=0;i<sizeof(sizes)/sizeof(sizes[0]);i++) {
        struct scenario s;prepare(&s,sizes[i]);uint64_t unit=sizes[i]+1,available;
        CHECK(pm_ledger_available(&s.ledger,&available)&&available==268435456-2*unit);
        CHECK(pass(&s,PM_HASH_INITIAL));
        CHECK(s.ledger.reads.used==unit&&s.ledger.reserved_pass==0&&s.ledger.reserved_final==unit);
        CHECK(s.file.remaining==0&&s.file.state==PM_FILE_OPEN&&!s.file.final_started&&s.file.initial_digest_valid);
        unsigned char initial[32];memcpy(initial,s.digest,32);
        CHECK(pass(&s,PM_HASH_FINAL)&&!memcmp(initial,s.digest,32));
        CHECK(s.ledger.reads.used==2*unit&&s.ledger.reserved_pass==0&&s.ledger.reserved_final==0);
        CHECK(s.file.state==PM_FILE_FINAL_DONE&&s.file.final_started&&s.model.requested==2*unit);
        CHECK(s.model.reads==2*((sizes[i]+65535)/65536+1));
        CHECK(s.model.max_request<=65536&&s.model.endpoints==4&&s.model.begins==2&&s.model.finishes==2);
        CHECK(s.model.requests[(sizes[i]+65535)/65536]==1);nonadmitting(&s.result);CHECK(pm_pending(&s.result));
        if(sizes[i]==65537) CHECK(s.model.requests[0]==65536&&s.model.requests[1]==1&&s.model.requests[2]==1);
        if(sizes[i]==0) CHECK(s.model.updates==0&&s.model.requests[0]==1&&s.model.requests[1]==1);
    }
}
static void test_reservation_isolation(void) {
    struct scenario s;fresh(&s,0);s.ledger.reads.used=268435454;
    CHECK(pm_file_reserve(&s.ledger,&s.file,&s.model.identity));
    CHECK(pass(&s,PM_HASH_INITIAL)&&pass(&s,PM_HASH_FINAL));CHECK(s.ledger.reads.used==268435456);
    CHECK(s.ledger.reserved_pass==0&&s.ledger.reserved_final==0);nonadmitting(&s.result);
    fresh(&s,0);s.ledger.reads.used=268435455;
    CHECK(!pm_file_reserve(&s.ledger,&s.file,&s.model.identity));CHECK(s.model.reads==0&&s.model.endpoints==0);
    CHECK(s.ledger.reads.used==268435455&&s.ledger.reserved_pass==0&&s.ledger.reserved_final==0);
    prepare(&s,1);s.ledger.reads.limit=4;CHECK(pass(&s,PM_HASH_INITIAL));
    uint64_t available;CHECK(pm_ledger_available(&s.ledger,&available)&&available==0);
    unsigned reads=s.model.reads,endpoints=s.model.endpoints;
    CHECK(!pass(&s,PM_HASH_ADDITIONAL));CHECK(s.result.error==PM_ERROR_CAPACITY);
    CHECK(s.model.reads==reads&&s.model.endpoints==endpoints&&s.ledger.reads.used==2&&s.ledger.reserved_final==2);
    CHECK(!pass(&s,PM_HASH_FINAL)&&s.model.reads==reads); /* refusal cannot reuse its held final charge */
    prepare(&s,2);s.ledger.reads.limit=9;
    CHECK(pass(&s,PM_HASH_INITIAL)&&pass(&s,PM_HASH_ADDITIONAL));
    CHECK(s.ledger.reads.used==6&&s.ledger.reserved_final==3);
    CHECK(pass(&s,PM_HASH_FINAL)&&s.ledger.reads.used==9&&s.ledger.reserved_final==0);
    reads=s.model.reads;CHECK(!pass(&s,PM_HASH_FINAL)&&s.model.reads==reads);
}
static void test_independent_files(void) {
    struct scenario s;prepare(&s,1);s.ledger.reads.limit=10;
    struct pm_read_file other={0};struct model m={0};m.identity=fabricated(2);m.ledger=&s.ledger;
    unsigned char digest[32];CHECK(pm_file_reserve(&s.ledger,&other,&m.identity));
    CHECK(s.ledger.reserved_pass==5&&s.ledger.reserved_final==5);
    CHECK(pass(&s,PM_HASH_INITIAL));CHECK(s.ledger.reads.used==2&&s.ledger.reserved_pass==3&&s.ledger.reserved_final==5);
    CHECK(pm_hash_pass(&s.ledger,&other,PM_HASH_INITIAL,&ops,&m,digest));
    CHECK(pm_hash_pass(&s.ledger,&other,PM_HASH_FINAL,&ops,&m,digest));
    CHECK(s.ledger.reads.used==8&&s.ledger.reserved_final==2);
    CHECK(pass(&s,PM_HASH_FINAL));CHECK(s.ledger.reads.used==10&&s.ledger.files.used==2);nonadmitting(&s.result);
}
static void test_read_faults(void) {
    const enum fault faults[]={F_NEGATIVE,F_SHORT,F_ZERO,F_OVERLONG,F_EOF_ERROR,F_GROWTH};
    for(size_t i=0;i<sizeof(faults)/sizeof(faults[0]);i++) {
        struct scenario s;prepare(&s,3);s.model.fault=faults[i];
        CHECK(!pass(&s,PM_HASH_INITIAL));unpublished(&s);
        bool eof=faults[i]==F_EOF_ERROR||faults[i]==F_GROWTH;
        CHECK(s.result.error==PM_ERROR_READ&&s.ledger.reads.used==(eof?4:3));
        CHECK(s.ledger.reserved_pass==(eof?0:1)&&s.ledger.reserved_final==4);
        CHECK(s.file.remaining==(eof?0:1)&&s.file.state==PM_FILE_FAILED&&!s.ledger.busy);
        CHECK(s.model.reads==(eof?2U:1U)&&s.model.finishes==0);
        unsigned reads=s.model.reads;CHECK(!pass(&s,PM_HASH_INITIAL)&&s.model.reads==reads);
        CHECK(!pm_fail_code(&s.result,PM_ERROR_HASH,"LATER")&&s.result.error==PM_ERROR_READ);
    }
    struct scenario s;prepare(&s,65537);s.model.fault=F_SHORT;s.model.fault_at=2;
    CHECK(!pass(&s,PM_HASH_INITIAL));CHECK(s.model.reads==2&&s.model.updates==1&&s.ledger.reads.used==65537);
    CHECK(s.ledger.reserved_pass==1&&s.ledger.reserved_final==65538);unpublished(&s);
    prepare(&s,3);CHECK(pass(&s,PM_HASH_INITIAL));memset(s.digest,0xa5,32);
    s.model.fault=F_NEGATIVE;s.model.fault_at=s.model.reads+1;
    CHECK(!pass(&s,PM_HASH_FINAL));CHECK(s.file.final_started&&s.ledger.reserved_final==0);
    CHECK(s.ledger.reads.used==7&&s.ledger.reserved_pass==1);unpublished(&s);
}
static void test_hash_faults(void) {
    const enum fault faults[]={F_BEGIN,F_UPDATE,F_FINISH};
    for(unsigned i=0;i<3;i++) {
        struct scenario s;prepare(&s,3);s.model.fault=faults[i];
        CHECK(!pass(&s,PM_HASH_INITIAL));unpublished(&s);
        CHECK(s.result.error==PM_ERROR_HASH&&s.ledger.reads.used==(i==0?0U:i==1?3U:4U));
        CHECK(s.ledger.reserved_final==4&&s.file.state==PM_FILE_FAILED&&!s.ledger.busy);
        CHECK(s.ledger.reserved_pass==4-s.ledger.reads.used&&s.file.remaining==4-s.ledger.reads.used);
    }
    for(unsigned kind=0;kind<2;kind++) {
        struct scenario s;prepare(&s,3);CHECK(pass(&s,PM_HASH_INITIAL));memset(s.digest,0xa5,32);
        s.model.alter_bytes=true;
        CHECK(!pass(&s,kind?PM_HASH_FINAL:PM_HASH_ADDITIONAL));unpublished(&s);
        CHECK(s.result.error==PM_ERROR_HASH&&!strcmp(s.result.reason,"HASH_CHANGED"));
        CHECK(s.ledger.reads.used==8&&s.ledger.reserved_final==(kind?0U:4U));
    }
    struct scenario s;prepare(&s,0);CHECK(pass(&s,PM_HASH_INITIAL));s.model.alter_digest=true;
    memset(s.digest,0xa5,32);CHECK(!pass(&s,PM_HASH_FINAL));unpublished(&s);
}
static void test_endpoint_faults(void) {
    for(unsigned after=0;after<2;after++) {
        struct scenario s;prepare(&s,3);s.model.fault=after?F_ENDPOINT_AFTER:F_ENDPOINT_BEFORE;
        CHECK(!pass(&s,PM_HASH_INITIAL));unpublished(&s);
        CHECK(s.result.error==PM_ERROR_ENDPOINT&&s.ledger.reads.used==(after?4U:0U));
        CHECK(s.ledger.reserved_final==4&&s.ledger.reserved_pass==(after?0U:4U));
    }
    for(unsigned field=0;field<10;field++) for(unsigned point=1;point<=4;point++) {
        struct scenario s;prepare(&s,3);
        if(point>2) CHECK(pass(&s,PM_HASH_INITIAL));
        s.model.mutate_field=field;s.model.mutate_at=point;memset(s.digest,0xa5,32);
        CHECK(!pass(&s,point>2?PM_HASH_FINAL:PM_HASH_INITIAL));unpublished(&s);
        CHECK(s.result.error==PM_ERROR_ENDPOINT);
        CHECK(s.ledger.reads.used==(point==1?0U:point==4?8U:4U));
    }
    struct scenario s;prepare(&s,3);CHECK(pass(&s,PM_HASH_INITIAL));
    s.model.mutate_at=3;s.model.mutate_field=3;memset(s.digest,0xa5,32);
    CHECK(!pass(&s,PM_HASH_ADDITIONAL));CHECK(s.ledger.reads.used==4);unpublished(&s);
}
static void test_interfaces_and_states(void) {
    for(unsigned missing=0;missing<7;missing++) {
        struct scenario s;prepare(&s,3);struct pm_hash_ops broken=ops;
        if(missing==0) broken.endpoint=NULL;
        if(missing==1) broken.read_at=NULL;
        if(missing==2) broken.begin=NULL;
        if(missing==3) broken.update=NULL;
        if(missing==4) broken.finish=NULL;
        CHECK(!pm_hash_pass(&s.ledger,&s.file,PM_HASH_INITIAL,missing==5?NULL:&broken,&s.model,missing==6?NULL:s.digest));
        CHECK(s.result.error==PM_ERROR_INTERFACE&&s.model.endpoints==0&&s.model.reads==0);unpublished(&s);
        CHECK(s.ledger.reserved_pass==4&&s.ledger.reserved_final==4);
    }
    struct scenario s;
    prepare(&s,0);CHECK(!pass(&s,PM_HASH_FINAL)&&s.model.endpoints==0);
    prepare(&s,0);CHECK(!pass(&s,(enum pm_hash_kind)99)&&s.model.endpoints==0);
    prepare(&s,0);CHECK(pass(&s,PM_HASH_INITIAL));unsigned reads=s.model.reads;
    CHECK(!pass(&s,PM_HASH_INITIAL)&&s.model.reads==reads);
    prepare(&s,0);s.file.owner=NULL;CHECK(!pass(&s,PM_HASH_INITIAL)&&s.model.reads==0);
    prepare(&s,0);s.ledger.busy=true;CHECK(!pass(&s,PM_HASH_INITIAL)&&s.model.endpoints==0);
    prepare(&s,1);CHECK(pass(&s,PM_HASH_INITIAL));
    struct pm_read_file copied=s.file;reads=s.model.reads;
    CHECK(!pm_hash_pass(&s.ledger,&copied,PM_HASH_FINAL,&ops,&s.model,s.digest));
    CHECK(s.model.reads==reads&&s.ledger.reserved_final==2);
    prepare(&s,1);memset(&s.file,0,sizeof(s.file));
    CHECK(!pm_file_reserve(&s.ledger,&s.file,&s.model.identity));
    CHECK(s.ledger.files.used==1&&s.ledger.reserved_final==2&&s.ledger.reserved_pass==2);
    prepare(&s,3);s.model.fault=F_REENTER;
    CHECK(!pass(&s,PM_HASH_INITIAL));unpublished(&s);
    CHECK(s.model.reads==1&&s.model.updates==0&&s.ledger.files.used==1&&s.ledger.reads.used==3);
}
static void test_invalid_ledger_and_requests(void) {
    struct scenario s;uint64_t total=777;
    fresh(&s,0);s.ledger.reserved_pass=UINT64_MAX;s.ledger.reserved_final=1;
    CHECK(!pm_ledger_total(&s.ledger,&total)&&total==777&&s.result.error==PM_ERROR_OVERFLOW);
    fresh(&s,0);s.ledger.reads.used=268435457;
    CHECK(!pm_file_reserve(&s.ledger,&s.file,&s.model.identity)&&s.result.error==PM_ERROR_STATE);
    fresh(&s,0);s.ledger.reads.limit=268435457;CHECK(!pm_ledger_total(&s.ledger,&total));
    fresh(&s,0);CHECK(!pm_ledger_available(&s.ledger,NULL)&&s.result.error==PM_ERROR_INTERFACE);
    fresh(&s,0);s.ledger.reserved_final=268435457;CHECK(!pm_ledger_total(&s.ledger,&total)&&s.result.error==PM_ERROR_CAPACITY);
    const size_t bad[]={0,65537,5};
    for(unsigned i=0;i<3;i++) {
        prepare(&s,3);s.ledger.busy=true;s.file.remaining=4;
        CHECK(!pm_charge_read(&s.ledger,&s.file,bad[i]));
        CHECK(s.ledger.reads.used==0&&s.ledger.reserved_pass==4&&s.file.remaining==4);
    }
    prepare(&s,0);CHECK(!pm_charge_read(&s.ledger,&s.file,1)&&s.ledger.reads.used==0);
    prepare(&s,0);s.ledger.busy=true;s.file.remaining=1;s.ledger.reserved_pass=0;
    CHECK(!pm_charge_read(&s.ledger,&s.file,1)&&s.file.remaining==1);
}
/* Slice2 fixtures are fabricated bytes and semantic records, never an ELF
 * execution, readelf invocation or a host-file read. All groups are called by
 * main; no result below is runtime evidence until separately authorized. */
struct elf_fixture {
    unsigned char bytes[32768];
    struct pm_result result;
    struct pm_elf_input input;
    unsigned calls,fail_at;
    int fault;
    uint64_t requested;
};
static void elf_put(struct elf_fixture *f,size_t off,uint64_t v,unsigned n) {
    CHECK(off+n<=sizeof(f->bytes));
    for(unsigned i=0;i<n;i++) f->bytes[off+i]=(unsigned char)(v>>(8*i));
}
static ssize_t elf_read(void *ctx,uint64_t off,unsigned char *dst,size_t n) {
    struct elf_fixture *f=ctx;
    CHECK(off<=sizeof(f->bytes)&&n<=sizeof(f->bytes)-off);
    CHECK(f->input.busy&&n&&n<=PM_READ_CHUNK);
    f->requested+=n;
    CHECK(f->input.issued==f->requested); /* precharge checked INSIDE callback */
    f->calls++;
    if(f->calls==f->fail_at) {
        if(f->fault==1) return -1;
        if(f->fault==2) return (ssize_t)n-1;
        if(f->fault==3) return (ssize_t)n+1;
        if(f->fault==4) {pm_fail_code(&f->result,PM_ERROR_OTHER,"CALLBACK_REFUSED");return (ssize_t)n;}
        if(f->fault==5) {
            struct pm_elf unchanged;
            CHECK(!pm_elf_parse(&f->result,&f->input,false,&unchanged));
            return (ssize_t)n;
        }
    }
    memcpy(dst,f->bytes+off,n);return (ssize_t)n;
}
static void elf_ph(struct elf_fixture *f,size_t i,uint32_t type,uint32_t flags,
    uint64_t off,uint64_t va,uint64_t filesz,uint64_t memsz,uint64_t align) {
    size_t p=64+i*56;
    elf_put(f,p,type,4);elf_put(f,p+4,flags,4);elf_put(f,p+8,off,8);
    elf_put(f,p+16,va,8);elf_put(f,p+24,va,8);elf_put(f,p+32,filesz,8);
    elf_put(f,p+40,memsz,8);elf_put(f,p+48,align,8);
}
static void elf_dyn(struct elf_fixture *f,size_t start,size_t i,uint64_t tag,uint64_t value) {
    elf_put(f,start+i*16,tag,8);elf_put(f,start+i*16+8,value,8);
}
static void elf_fresh(struct elf_fixture *f,unsigned type) {
    memset(f,0,sizeof(*f));pm_result_init(&f->result);
    f->input=(struct pm_elf_input){.size=1024,.read_at=elf_read,.context=f};
    memcpy(f->bytes,"\177ELF\2\1\1",7);
    elf_put(f,16,type,2);elf_put(f,18,62,2);elf_put(f,20,1,4);
    elf_put(f,24,0x400100,8);elf_put(f,32,64,8);elf_put(f,52,64,2);
    elf_put(f,54,56,2);elf_put(f,56,3,2);
    elf_ph(f,0,1,7,0,0x400000,1024,1024,4096);
    elf_ph(f,1,3,4,320,0x400140,13,13,1);
    elf_ph(f,2,2,6,512,0x400200,64,64,8);
    memcpy(f->bytes+320,"/lib64/ld.so",13);
    elf_dyn(f,512,0,1,1);elf_dyn(f,512,1,5,0x400300);
    elf_dyn(f,512,2,10,11);elf_dyn(f,512,3,0,0);
    memcpy(f->bytes+768,"\0libc.so.6",11);
}
static void elf_partial(const struct pm_result *r) {
    CHECK(!r->complete&&!r->admission&&!r->qualified&&!r->assumptions_verified&&!r->production_executed);
}
static void elf_reject(struct elf_fixture *f,bool dependency) {
    struct pm_elf output,prior;
    memset(&output,0xa5,sizeof(output));memcpy(&prior,&output,sizeof(prior));
    CHECK(!pm_elf_parse(&f->result,&f->input,dependency,&output));
    CHECK(!memcmp(&output,&prior,sizeof(output))&&!f->input.busy);
    CHECK(f->result.state==PM_RESULT_REFUSED&&f->result.error!=PM_ERROR_NONE);
    elf_partial(&f->result);
    unsigned calls=f->calls;CHECK(!pm_elf_parse(&f->result,&f->input,dependency,&output));
    CHECK(f->calls==calls); /* no retry or publication after partial failure */
}
static struct pm_elf_text elf_text(const char *s) {
    return (struct pm_elf_text){s,strlen(s)};
}
static void elf_render_fresh(struct pm_elf_rendered *v) {
    memset(v,0,sizeof(*v));
    v->header_count=1;v->program_count=3;v->dynamic_count=4;
    v->interp_count=1;v->dynamic_table_count=1;
    const char *h[]={"7f 45 4c 46 02 01 01 00 00 00 00 00 00 00 00 00","ELF64",
        "2's complement, little endian","1","UNIX - System V","0","EXEC",
        "Advanced Micro Devices X86-64","1","0x400100","64","0","0","64","56","3","0","0","0"};
    for(size_t i=0;i<PM_E_HEADER_FIELDS;i++) v->header[i]=elf_text(h[i]);
    const char *p[3][8]={{"LOAD","RWE","0","0x400000","0x400000","1024","1024","4096"},
        {"INTERP","R  ","320","0x400140","0x400140","13","13","1"},
        {"DYNAMIC","RW ","512","0x400200","0x400200","64","64","8"}};
    for(size_t i=0;i<3;i++) for(size_t j=0;j<8;j++) v->program[i][j]=elf_text(p[i][j]);
    const char *d[4][3]={{"NEEDED","","libc.so.6"},{"STRTAB","0x400300",""},
        {"STRSZ","11",""},{"NULL","0",""}};
    for(size_t i=0;i<4;i++) v->dynamic[i]=(struct pm_elf_render_dyn){elf_text(d[i][0]),elf_text(d[i][1]),elf_text(d[i][2])};
    v->interp=elf_text("/lib64/ld.so");
    v->dynamic_offset=elf_text("512");
}
static void elf_compare_reject(const struct pm_elf *e,const struct pm_elf_rendered *v) {
    struct pm_result r;pm_result_init(&r);
    CHECK(!pm_elf_compare_records(&r,e,v)&&r.error==PM_ERROR_RENDERED);
    elf_partial(&r);
}
static void test_elf_valid_and_interfaces(void) {
    struct elf_fixture f;struct pm_elf e;struct pm_elf_rendered v;
    for(unsigned type=2;type<=3;type++) {
        elf_fresh(&f,type);CHECK(pm_elf_parse(&f.result,&f.input,type==3,&e));
        CHECK(e.parsed&&e.type==type&&e.needed_count==1&&e.dyn_count==4&&e.dyn_slots==4);
        CHECK(!strcmp(e.needed[0],"libc.so.6")&&!strcmp(e.interp,"/lib64/ld.so"));
        CHECK(pm_pending(&f.result)&&!f.input.busy&&f.input.issued==f.requested);
        elf_render_fresh(&v);v.header[PM_E_TYPE]=elf_text(type==2?"EXEC":"DYN");
        CHECK(pm_elf_compare_records(&f.result,&e,&v));elf_partial(&f.result);
    }
    elf_fresh(&f,2);elf_reject(&f,true);
    /* Minimal static EXEC, absent program and section tables. */
    elf_fresh(&f,2);f.input.size=64;elf_put(&f,32,0,8);elf_put(&f,54,0,2);elf_put(&f,56,0,2);
    CHECK(pm_elf_parse(&f.result,&f.input,false,&e)&&!e.has_dynamic&&!e.has_interp);
    elf_render_fresh(&v);v.program_count=v.dynamic_count=v.interp_count=v.dynamic_table_count=0;
    v.header[PM_E_PHOFF]=elf_text("0");v.header[PM_E_PHENT]=elf_text("0");v.header[PM_E_PHNUM]=elf_text("0");
    v.interp=v.dynamic_offset=elf_text("");CHECK(pm_elf_compare_records(&f.result,&e,&v));
    v.dynamic_count=1;elf_compare_reject(&e,&v);v.dynamic_count=0;
    v.dynamic_offset=elf_text("512");elf_compare_reject(&e,&v);
    elf_fresh(&f,3);elf_put(&f,64+56,0,4); /* dependency DYN with no interpreter */
    CHECK(pm_elf_parse(&f.result,&f.input,true,&e)&&!e.has_interp&&e.has_dynamic);
    elf_fresh(&f,2);elf_put(&f,64+112,0,4);elf_reject(&f,false); /* INTERP without DYNAMIC */
    elf_fresh(&f,3);f.input.size=64;elf_put(&f,32,0,8);elf_put(&f,56,0,2);elf_reject(&f,false);
    for(unsigned bad=0;bad<5;bad++) {
        elf_fresh(&f,2);
        if(bad==0) f.input.read_at=NULL;
        if(bad==1) f.input.busy=true;
        if(bad==2) f.input.issued=1;
        if(bad==3) f.input.size=PM_FILE_LIMIT+1;
        CHECK(!pm_elf_parse(&f.result,&f.input,false,bad==4?NULL:&e));
        CHECK(f.result.error==PM_ERROR_INTERFACE&&f.calls==0);elf_partial(&f.result);
    }
    elf_fresh(&f,2);CHECK(!pm_elf_parse(&f.result,NULL,false,&e)&&f.calls==0);
    elf_fresh(&f,2);CHECK(!pm_elf_parse(NULL,&f.input,false,&e)&&f.calls==0);
    elf_fresh(&f,2);CHECK(pm_elf_parse(&f.result,&f.input,false,&e));
    CHECK(!pm_elf_parse(&f.result,&f.input,false,&e)); /* input cannot be reused */
}
static void test_elf_header_faults(void) {
    struct elf_fixture f;struct pm_elf e;
    const size_t ident_offsets[]={0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};
    for(size_t i=0;i<sizeof(ident_offsets)/sizeof(ident_offsets[0]);i++) {
        elf_fresh(&f,2);f.bytes[ident_offsets[i]]=255;elf_reject(&f,false);
    }
    struct header_change {size_t off;uint64_t value;unsigned n;};
    const struct header_change bad[]={
        {16,0,2},{16,1,2},{16,4,2},{18,3,2},{20,0,4},{48,1,4},{52,63,2},{52,65,2},
        {54,55,2},{54,57,2},{56,129,2},{56,65535,2},{32,0,8},{32,56,8},{32,65,8},
        {32,UINT64_MAX-7,8},{32,1024-56,8},{40,64,8},{60,1,2},{62,65535,2},
        {40,UINT64_MAX-7,8},{40,1024,8},{58,63,2},{60,0xff00,2}};
    for(size_t i=0;i<sizeof(bad)/sizeof(bad[0]);i++) {
        elf_fresh(&f,2);elf_put(&f,bad[i].off,bad[i].value,bad[i].n);elf_reject(&f,false);
    }
    for(uint64_t size=0;size<64;size++) {
        elf_fresh(&f,2);f.input.size=size;elf_reject(&f,false);CHECK(f.calls==0);
    }
    elf_fresh(&f,2);elf_put(&f,40,832,8);elf_put(&f,58,64,2);elf_put(&f,60,2,2);elf_put(&f,62,1,2);
    CHECK(pm_elf_parse(&f.result,&f.input,false,&e)); /* exact in-file SH range */
    elf_fresh(&f,2);elf_put(&f,40,832,8);elf_put(&f,58,64,2);elf_put(&f,60,2,2);elf_put(&f,62,2,2);
    elf_reject(&f,false);
    elf_fresh(&f,2);elf_put(&f,40,64,8);elf_put(&f,58,64,2);elf_put(&f,60,1,2);elf_reject(&f,false);
    elf_fresh(&f,2);elf_put(&f,40,833,8);elf_put(&f,58,64,2);elf_put(&f,60,1,2);elf_reject(&f,false);
    elf_fresh(&f,2);f.bytes[7]=3;CHECK(pm_elf_parse(&f.result,&f.input,false,&e));
}
static void test_elf_program_faults(void) {
    struct elf_fixture f;struct pm_elf e;
    struct program_change {size_t field;uint64_t value;unsigned n;};
    const struct program_change bad[]={
        {0,5,4},{0,0xffffffff,4},{4,8,4},{8,UINT64_MAX,8},{8,1024,8},
        {16,UINT64_MAX,8},{24,UINT64_MAX,8},{32,1025,8},{40,1023,8},
        {48,3,8},{48,UINT64_C(0x8000000000000000),8}};
    for(size_t i=0;i<sizeof(bad)/sizeof(bad[0]);i++) {
        elf_fresh(&f,2);elf_put(&f,64+bad[i].field,bad[i].value,bad[i].n);elf_reject(&f,false);
    }
    /* Missing, duplicate, ambiguous and displaced mappings. */
    for(unsigned which=0;which<8;which++) {
        elf_fresh(&f,2);
        if(which==0) elf_put(&f,64,4,4); /* no LOAD */
        if(which==1) {elf_put(&f,56,4,2);elf_ph(&f,3,1,7,0,0x400000,1024,1024,4096);}
        if(which==2) elf_put(&f,64+56,2,4); /* duplicate DYNAMIC */
        if(which==3) elf_put(&f,64+112,3,4); /* duplicate INTERP */
        if(which==4) elf_put(&f,64+112+8,520,8); /* mapped VA != file offset */
        if(which==5) elf_put(&f,64+56+16,0x500140,8);
        if(which==6) elf_put(&f,64+112+16,0x500200,8);
        if(which==7) {elf_put(&f,56,4,2);elf_ph(&f,3,1,4,325,0x400145,1,1,1);}
        elf_reject(&f,false);
    }
    const char *names[]={"relative/ld.so","/lib//ld.so","/lib/../ld.so","/./ld.so",
        "/lib/ld.so/","/lib/ld\nso","/lib/$ORIGIN","/lib/ld\\so","/lib/\177.so"};
    for(size_t i=0;i<sizeof(names)/sizeof(names[0]);i++) {
        elf_fresh(&f,2);size_t n=strlen(names[i])+1;memcpy(f.bytes+320,names[i],n);
        elf_put(&f,64+56+32,n,8);elf_put(&f,64+56+40,n,8);elf_reject(&f,false);
    }
    elf_fresh(&f,2);f.bytes[332]='X';elf_reject(&f,false);
    elf_fresh(&f,2);f.bytes[323]=0;elf_reject(&f,false);
    elf_fresh(&f,2);elf_put(&f,64+56+32,4098,8);elf_put(&f,64+56+40,4098,8);elf_reject(&f,false);
    elf_fresh(&f,2);elf_put(&f,64+56+32,2,8);elf_reject(&f,false);
    /* All supported PH symbolic names are explicit, unknown names have no route. */
    const uint32_t supported[]={0,1,2,3,4,6,7,0x6474e550,0x6474e551,0x6474e552,0x6474e553};
    for(size_t i=0;i<sizeof(supported)/sizeof(supported[0]);i++) CHECK(pm_elf_ph_name(supported[i]));
    CHECK(!pm_elf_ph_name(0x6474e554));
    /* Program header count exact cap; zero-size NULL entries do not create mappings. */
    elf_fresh(&f,2);f.input.size=32768;elf_put(&f,56,128,2);
    memset(f.bytes+64+3*56,0,(128-3)*56);
    elf_ph(&f,0,1,7,0,0x400000,32768,32768,4096);
    elf_ph(&f,1,3,4,20480,0x405000,13,13,1);memcpy(f.bytes+20480,"/lib64/ld.so",13);
    elf_ph(&f,2,2,6,12288,0x403000,64,64,8);
    elf_dyn(&f,12288,0,1,1);elf_dyn(&f,12288,1,5,0x406000);
    elf_dyn(&f,12288,2,10,11);elf_dyn(&f,12288,3,0,0);memcpy(f.bytes+24576,"\0libc.so.6",11);
    CHECK(pm_elf_parse(&f.result,&f.input,false,&e)&&e.phnum==128);
}
static void test_elf_competing_load_mappings(void) {
    struct elf_fixture f;struct pm_elf e;uint64_t off;
    /* Remove INTERP so each refusal reaches the DYNAMIC translation.
     * The competing LOAD's file byte is outside the requested range. */
    elf_fresh(&f,2);elf_put(&f,56,4,2);elf_ph(&f,1,0,0,0,0,0,0,0);
    elf_ph(&f,3,1,4,0,0x3ff000,1,0x1240,4096);
    elf_reject(&f,false);
    CHECK(!strcmp(f.result.reason,"ELF_DYNAMIC_RANGE"));
    /* Declared memory ranges are disjoint; the second LOAD still maps the
     * page containing DYNAMIC (0x400200..0x400240). */
    elf_fresh(&f,2);elf_put(&f,56,4,2);elf_ph(&f,1,0,0,0,0,0,0,0);
    elf_ph(&f,0,1,7,0,0x400000,576,576,4096);
    elf_dyn(&f,512,1,5,0x400190);memcpy(f.bytes+400,"\0libc.so.6",11);
    elf_ph(&f,3,1,4,640,0x400280,1,1,4096);
    elf_reject(&f,false);
    CHECK(!strcmp(f.result.reason,"ELF_DYNAMIC_RANGE"));
    /* Adjacent rounded pages are safe, including the final byte immediately
     * before the competing page. A request crossing that boundary refuses. */
    elf_fresh(&f,2);f.input.size=4096;elf_put(&f,56,4,2);
    elf_ph(&f,0,1,7,0,0x400000,4096,4096,4096);
    elf_ph(&f,3,1,4,0,0x401000,1,1,4096);
    CHECK(pm_elf_parse(&f.result,&f.input,false,&e));
    CHECK(e.parsed&&pm_pending(&f.result)&&!f.input.busy);
    elf_partial(&f.result);
    off=777;CHECK(pm_elf_map(&e,0x400fff,1,&off)&&off==4095);
    off=777;CHECK(!pm_elf_map(&e,0x400fff,2,&off)&&off==777);
}
static void test_elf_dynamic_string_faults(void) {
    struct elf_fixture f;struct pm_elf e;
    const uint64_t unsupported[]={15,29,16,22,0x7ffffffd,0x7fffffff,0x6ffffefc,UINT64_MAX};
    for(size_t i=0;i<sizeof(unsupported)/sizeof(unsupported[0]);i++) {
        elf_fresh(&f,2);elf_dyn(&f,512,0,unsupported[i],1);elf_reject(&f,false);
    }
    for(unsigned which=0;which<14;which++) {
        elf_fresh(&f,2);
        if(which==0) elf_dyn(&f,512,3,1,1); /* missing NULL */
        if(which==1) elf_dyn(&f,512,3,0,1);
        if(which==2) elf_dyn(&f,512,2,5,0x400300); /* duplicate singleton */
        if(which==3) elf_dyn(&f,512,1,21,0); /* missing STRTAB */
        if(which==4) elf_dyn(&f,512,2,21,0); /* missing STRSZ */
        if(which==5) elf_dyn(&f,512,2,10,0);
        if(which==6) elf_dyn(&f,512,1,5,UINT64_MAX);
        if(which==7) elf_dyn(&f,512,2,10,UINT64_MAX);
        if(which==8) elf_dyn(&f,512,0,1,11);
        if(which==9) elf_dyn(&f,512,0,1,0); /* empty name */
        if(which==10) f.bytes[768]=1;
        if(which==11) f.bytes[778]='x';
        if(which==12) elf_put(&f,64+112+32,63,8);
        if(which==13) elf_put(&f,64+112+32,0,8);
        elf_reject(&f,false);
    }
    const char *names[]={".","..","lib/evil","$ORIGIN","lib\nso","lib so","lib\\so","\200lib"};
    for(size_t i=0;i<sizeof(names)/sizeof(names[0]);i++) {
        elf_fresh(&f,2);size_t n=strlen(names[i])+2;
        memset(f.bytes+768,0,128);memcpy(f.bytes+769,names[i],n-1);
        elf_dyn(&f,512,2,10,n);elf_reject(&f,false);
    }
    elf_fresh(&f,2);elf_dyn(&f,512,0,14,1);
    CHECK(pm_elf_parse(&f.result,&f.input,false,&e)&&e.has_soname&&!e.needed_count&&
        !strcmp(e.soname,"libc.so.6"));
    elf_fresh(&f,2);elf_ph(&f,2,2,6,512,0x400200,80,80,8);
    elf_dyn(&f,512,0,14,1);elf_dyn(&f,512,3,14,1);elf_dyn(&f,512,4,0,0);elf_reject(&f,false);
    /* Exact 255-character basename and +1; final table terminator retained. */
    for(unsigned n=255;n<=256;n++) {
        elf_fresh(&f,2);f.input.size=2048;elf_ph(&f,0,1,7,0,0x400000,2048,2048,4096);
        memset(f.bytes+769,'a',n);f.bytes[769+n]=0;elf_dyn(&f,512,2,10,n+2);
        if(n==255) CHECK(pm_elf_parse(&f.result,&f.input,false,&e)&&strlen(e.needed[0])==255);
        else elf_reject(&f,false);
    }
    /* A suffix that names only the final NUL is an empty, invalid basename. */
    elf_fresh(&f,2);elf_dyn(&f,512,0,1,10);elf_reject(&f,false); /* empty suffix */
    /* NULL padding must be entirely zero; both trailing tag and value are checked. */
    for(unsigned which=0;which<3;which++) {
        elf_fresh(&f,2);elf_ph(&f,2,2,6,512,0x400200,80,80,8);
        elf_dyn(&f,512,4,which==1?1:0,which==2?1:0);
        if(!which) CHECK(pm_elf_parse(&f.result,&f.input,false,&e)&&e.dyn_count==4&&e.dyn_slots==5);
        else elf_reject(&f,false);
    }
    /* Exact dynamic/needed count limits and +1; repeated NEEDED is retained. */
    for(unsigned count=128;count<=129;count++) {
        elf_fresh(&f,2);f.input.size=32768;elf_ph(&f,0,1,7,0,0x400000,32768,32768,4096);
        elf_ph(&f,2,2,6,512,0x400200,(count+3)*16,(count+3)*16,8);
        for(unsigned i=0;i<count;i++) elf_dyn(&f,512,i,1,1);
        elf_dyn(&f,512,count,5,0x406000);elf_dyn(&f,512,count+1,10,11);elf_dyn(&f,512,count+2,0,0);
        memcpy(f.bytes+24576,"\0libc.so.6",11);
        if(count==128) CHECK(pm_elf_parse(&f.result,&f.input,false,&e)&&e.needed_count==128);
        else elf_reject(&f,false);
    }
    for(unsigned count=1024;count<=1025;count++) {
        elf_fresh(&f,2);f.input.size=32768;elf_ph(&f,0,1,7,0,0x400000,32768,32768,4096);
        memset(f.bytes+512,0,count*16);elf_ph(&f,2,2,6,512,0x400200,count*16,count*16,8);
        elf_dyn(&f,512,0,1,1);elf_dyn(&f,512,1,5,0x406000);elf_dyn(&f,512,2,10,11);
        memcpy(f.bytes+24576,"\0libc.so.6",11);
        if(count==1024) CHECK(pm_elf_parse(&f.result,&f.input,false,&e)&&e.dyn_slots==1024);
        else elf_reject(&f,false);
    }
}
static void elf_extend_dynamic(struct elf_fixture *f,unsigned count) {
    elf_fresh(f,2);elf_ph(f,2,2,6,512,0x400200,count*16,count*16,8);
    memset(f->bytes+512,0,count*16);
    elf_dyn(f,512,0,1,1);elf_dyn(f,512,1,5,0x400300);elf_dyn(f,512,2,10,11);
}
static void test_elf_dynamic_tables(void) {
    struct elf_fixture f;struct pm_elf e;
    const uint64_t triples[][4]={{7,8,9,24},{17,18,19,16},{36,35,37,8},
        {25,27,0,8},{26,28,0,8},{32,33,0,8}};
    for(size_t i=0;i<sizeof(triples)/sizeof(triples[0]);i++) {
        const uint64_t *t=triples[i];
        for(unsigned fault=0;fault<9;fault++) {
            unsigned n=t[2]?7:6;elf_extend_dynamic(&f,n);
            elf_dyn(&f,512,3,t[0],fault==1?UINT64_MAX:0x400380);
            elf_dyn(&f,512,4,t[1],fault==2?t[3]+1:fault==3?2048:t[3]);
            if(t[2]) elf_dyn(&f,512,5,t[2],fault==4?t[3]+1:t[3]);
            if(fault==5) elf_dyn(&f,512,3,21,0); /* missing pointer */
            if(fault==6) elf_dyn(&f,512,4,21,0); /* missing size */
            if(fault==7&&t[2]) elf_dyn(&f,512,5,21,0); /* missing entry size */
            if(fault==8) elf_dyn(&f,512,4,t[1],0); /* supported empty table */
            if(!fault||(!t[2]&&(fault==4||fault==7))||fault==8)
                CHECK(pm_elf_parse(&f.result,&f.input,false,&e));
            else elf_reject(&f,false);
        }
    }
    const uint64_t tags[]={11,21,24,30,0x6ffffffb};
    const uint64_t good[]={24,0,0,24,0x08000001},bad[]={23,1,1,1,2};
    for(size_t i=0;i<5;i++) for(unsigned fault=0;fault<2;fault++) {
        elf_extend_dynamic(&f,5);elf_dyn(&f,512,3,tags[i],fault?bad[i]:good[i]);
        if(!fault) CHECK(pm_elf_parse(&f.result,&f.input,false,&e));else elf_reject(&f,false);
    }
    const uint64_t pointers[][2]={{3,8},{4,8},{6,24},{12,1},{13,1},
        {0x6ffffef5,16},{0x6ffffff0,2},{0x6ffffffc,20},{0x6ffffffe,16}};
    for(size_t i=0;i<sizeof(pointers)/sizeof(pointers[0]);i++) for(unsigned fault=0;fault<3;fault++) {
        elf_extend_dynamic(&f,5);elf_dyn(&f,512,3,pointers[i][0],
            fault==1?UINT64_MAX:fault==2?0x400400-pointers[i][1]+1:0x400400-pointers[i][1]);
        if(!fault) CHECK(pm_elf_parse(&f.result,&f.input,false,&e));else elf_reject(&f,false);
    }
    for(unsigned fault=0;fault<6;fault++) {
        elf_extend_dynamic(&f,7);elf_dyn(&f,512,3,23,fault==1?UINT64_MAX:0x400380);
        elf_dyn(&f,512,4,2,fault==2?25:24);elf_dyn(&f,512,5,20,fault==3?9:7);
        if(fault==4) elf_dyn(&f,512,3,21,0);
        if(fault==5) elf_dyn(&f,512,5,21,0);
        if(!fault) CHECK(pm_elf_parse(&f.result,&f.input,false,&e));else elf_reject(&f,false);
    }
}
static void test_elf_requested_read_faults(void) {
    struct elf_fixture f;struct pm_elf e;
    elf_fresh(&f,2);CHECK(pm_elf_parse(&f.result,&f.input,false,&e));
    unsigned total=f.calls;
    for(unsigned fault=1;fault<=5;fault++) for(unsigned at=1;at<=total;at++) {
        elf_fresh(&f,2);f.fail_at=at;f.fault=(int)fault;elf_reject(&f,false);
        CHECK(f.calls==at&&f.input.issued==f.requested);
    }
    unsigned char byte;
    elf_fresh(&f,2);f.input.busy=true;f.input.issued=PM_ELF_READS;f.requested=PM_ELF_READS;
    CHECK(!pm_elf_read(&f.result,&f.input,0,&byte,1)&&f.calls==0&&f.input.issued==PM_ELF_READS);
    elf_fresh(&f,2);f.input.busy=true;f.input.issued=PM_ELF_READS-1;f.requested=PM_ELF_READS-1;
    CHECK(pm_elf_read(&f.result,&f.input,0,&byte,1)&&f.calls==1&&f.input.issued==PM_ELF_READS);
    elf_fresh(&f,2);f.input.busy=true;f.input.issued=UINT64_MAX;
    CHECK(!pm_elf_read(&f.result,&f.input,0,&byte,1)&&f.calls==0);
    for(unsigned fault=0;fault<5;fault++) {
        elf_fresh(&f,2);f.input.busy=true;
        CHECK(!pm_elf_read(&f.result,&f.input,fault==0?UINT64_MAX:fault==1?1024:0,
            fault==2?NULL:&byte,fault==3?0:fault==4?65537:1)&&f.calls==0);
    }
}
static void test_elf_rendered_disagreements(void) {
    struct elf_fixture f;struct pm_elf e;struct pm_elf_rendered v;
    elf_fresh(&f,2);CHECK(pm_elf_parse(&f.result,&f.input,false,&e));
    for(size_t i=0;i<PM_E_HEADER_FIELDS;i++) {
        elf_render_fresh(&v);v.header[i]=elf_text("999");elf_compare_reject(&e,&v);
    }
    for(size_t i=0;i<3;i++) for(size_t j=0;j<8;j++) {
        elf_render_fresh(&v);v.program[i][j]=elf_text("999");elf_compare_reject(&e,&v);
    }
    for(size_t i=0;i<4;i++) for(unsigned field=0;field<3;field++) {
        elf_render_fresh(&v);
        if(field==0) v.dynamic[i].tag=elf_text("WRONG");
        if(field==1) v.dynamic[i].value=elf_text("999");
        if(field==2) v.dynamic[i].string=elf_text("wrong.so");
        elf_compare_reject(&e,&v);
    }
    for(unsigned fault=0;fault<16;fault++) {
        elf_render_fresh(&v);
        if(fault==0) v.header_count=0;
        if(fault==1) v.header_count=2;
        if(fault==2) v.program_count=2;
        if(fault==3) v.program_count=4;
        if(fault==4) v.dynamic_count=3;
        if(fault==5) v.dynamic_count=5;
        if(fault==6) v.interp_count=0;
        if(fault==7) v.interp_count=2;
        if(fault==8) v.dynamic_table_count=0;
        if(fault==9) v.dynamic_table_count=2;
        if(fault==10) v.truncated=true;
        if(fault==11) v.extra_records=true;
        if(fault==12) v.interp=elf_text("/lib64/other.so");
        if(fault==13) v.header[PM_E_TYPE]=(struct pm_elf_text){NULL,1};
        if(fault==14) v.header[PM_E_TYPE]=(struct pm_elf_text){"X",4098};
        if(fault==15) v.dynamic_offset=elf_text("520");
        elf_compare_reject(&e,&v);
    }
    const char *invalid[]={"","-1","+1"," 1","1 ","1junk","0x","0X1",
        "18446744073709551616","0x10000000000000000","1\n","0xg","01x"};
    for(size_t i=0;i<sizeof(invalid)/sizeof(invalid[0]);i++) {
        elf_render_fresh(&v);v.header[PM_E_VERSION]=elf_text(invalid[i]);elf_compare_reject(&e,&v);
    }
    elf_render_fresh(&v);v.header[PM_E_VERSION]=(struct pm_elf_text){"1\0x",3};elf_compare_reject(&e,&v);
    elf_render_fresh(&v);v.header[PM_E_VERSION]=elf_text("0x1");
    CHECK(pm_elf_compare_records(&f.result,&e,&v));elf_partial(&f.result);
    elf_render_fresh(&v);struct pm_elf not_parsed=e;not_parsed.parsed=false;elf_compare_reject(&not_parsed,&v);
    elf_compare_reject(NULL,&v);elf_compare_reject(&e,NULL);
    struct pm_result refused;pm_result_init(&refused);pm_fail(&refused,"FIRST_ERROR");
    CHECK(!pm_elf_compare_records(&refused,&e,&v)&&!strcmp(refused.reason,"FIRST_ERROR"));
    /* SONAME string and reordered equal-valued dynamic records cannot be hidden. */
    elf_fresh(&f,2);elf_dyn(&f,512,0,14,1);CHECK(pm_elf_parse(&f.result,&f.input,false,&e));
    elf_render_fresh(&v);v.dynamic[0].tag=elf_text("SONAME");
    CHECK(pm_elf_compare_records(&f.result,&e,&v));
    v.dynamic[0].string=elf_text("other.so");elf_compare_reject(&e,&v);
}
static void test_elf_helper_boundaries(void) {
    struct elf_fixture f;struct pm_elf e;char path[4098],name[256];uint64_t off=777,total;
    CHECK(pm_elf_range(0,0,0)&&pm_elf_range(UINT64_MAX,0,UINT64_MAX));
    CHECK(!pm_elf_range(UINT64_MAX,1,UINT64_MAX)&&!pm_elf_range(2,2,3));
    CHECK(pm_elf_overlap(64,56,100,64)&&!pm_elf_overlap(64,56,120,64));
    /* Exact lexical path cap and component cap, independent of finite namespace
     * resolution (a later slice). Each component is at most 255 bytes. */
    for(size_t i=0;i<16;i++) {path[i*256]='/';memset(path+i*256+1,'a',255);}
    path[4096]=0;CHECK(pm_elf_interp_name(path,4096));
    path[4096]='a';path[4097]=0;CHECK(!pm_elf_interp_name(path,4097));
    for(size_t i=0;i<25;i++) {path[i*2]='/';path[i*2+1]='a';}
    path[48]=0;CHECK(pm_elf_interp_name(path,48));path[48]='/';path[50]=0;
    CHECK(!pm_elf_interp_name(path,50));
    elf_fresh(&f,2);f.input.size=32768;elf_ph(&f,0,1,7,0,0x400000,32768,32768,4096);
    for(size_t i=0;i<16;i++) {f.bytes[20480+i*256]='/';memset(f.bytes+20480+i*256+1,'a',255);}
    f.bytes[24576]=0;elf_ph(&f,1,3,4,20480,0x405000,4097,4097,1);
    CHECK(pm_elf_parse(&f.result,&f.input,false,&e)&&strlen(e.interp)==4096);
    elf_fresh(&f,2);f.input.busy=true;e=(struct pm_elf){.str_offset=768,.str_size=3};
    f.bytes[768]='a';f.bytes[769]='b';f.bytes[770]='c';
    CHECK(!pm_elf_string(&f.result,&f.input,&e,0,name)&&f.calls==3);
    CHECK(f.result.error==PM_ERROR_ELF&&!strcmp(f.result.reason,"ELF_STRING_TRUNCATED"));
    elf_fresh(&f,2);CHECK(pm_elf_parse(&f.result,&f.input,false,&e));
    CHECK(pm_elf_map(&e,0x4003ff,1,&off)&&off==1023);
    off=777;CHECK(!pm_elf_map(&e,0x4003ff,2,&off)&&off==777);
    CHECK(!pm_elf_map(&e,0x400000,0,&off)&&off==777);
    total=PM_MIB-1;CHECK(pm_elf_text_valid(elf_text("a"),&total)&&total==PM_MIB);
    CHECK(!pm_elf_text_valid(elf_text("a"),&total)&&total==PM_MIB);
    total=UINT64_MAX;CHECK(!pm_elf_text_valid(elf_text("a"),&total)&&total==UINT64_MAX);
    total=0;CHECK(!pm_elf_text_valid((struct pm_elf_text){"\177",1},&total));
    CHECK(pm_elf_text_number(elf_text("18446744073709551615"),UINT64_MAX));
    CHECK(pm_elf_text_number(elf_text("0xffffffffffffffff"),UINT64_MAX));
    CHECK(!pm_elf_text_number(elf_text("0x10000000000000000"),0));
    CHECK(!pm_elf_text_number(elf_text("18446744073709551616"),0));
    /* Every counted semantic-record category has a missing/extra failure.
     * Reordering the numeric raw tags is distinct from changing their values. */
    struct pm_elf_rendered v;elf_render_fresh(&v);
    struct pm_elf_render_dyn swap=v.dynamic[1];v.dynamic[1]=v.dynamic[2];v.dynamic[2]=swap;
    elf_compare_reject(&e,&v);
}
/* Slice3 uses fabricated descriptors and metadata ONLY. No real open/stat,
 * xattr/readlink or target access occurs in these callback implementations. */
#define FS_NODES 160U
struct fs_node {
    int parent;char name[256],target[PM_FS_PATH+1];struct pm_fs_meta meta;
};
struct fs_fixture {
    struct pm_result result;struct pm_fs_ledger ledger;struct pm_fs_route route;
    struct fs_node nodes[FS_NODES];size_t nodes_used;
    int handles[PM_MAX_FDS],next_fd,replacement_node;
    unsigned calls,fail_at,fault,closes,links,named_calls,swap_at,close_fail;
    unsigned replacements;
    bool link_change,replace_on_read;
};
static bool fs_fault(struct fs_fixture *f) {
    bool fail=++f->calls==f->fail_at;
    if(fail&&f->fault==4) {
        struct pm_fs_object out;
        CHECK(!pm_fs_resolve(&f->route,PM_FS_PYTHON,"/usr/bin/python3",16,&out));
    }
    return fail;
}
static int fs_find(struct fs_fixture *f,int parent,const char *name) {
    for(size_t i=0;i<f->nodes_used;i++)
        if(f->nodes[i].parent==parent&&!strcmp(f->nodes[i].name,name)) return (int)i;
    return -1;
}
static int fs_handle(struct fs_fixture *f,int node) {
    if(node<0||f->next_fd>=(int)PM_MAX_FDS) return -1;
    int fd=f->next_fd++;CHECK(f->handles[fd]<0);f->handles[fd]=node;return fd;
}
static int fs_root(void *ctx,int flags) {
    struct fs_fixture *f=ctx;CHECK(flags==(O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC));
    return fs_fault(f)?-1:fs_handle(f,0);
}
static int fs_open_at(void *ctx,int parent,const char *name,int flags) {
    struct fs_fixture *f=ctx;
    CHECK(parent>=0&&parent<(int)PM_MAX_FDS&&f->handles[parent]>=0);
    CHECK(!strchr(name,'/')&&pm_elf_basename(name,strlen(name)));
    CHECK(flags==(O_PATH|O_NOFOLLOW|O_CLOEXEC)||
        flags==(O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK));
    if(fs_fault(f)) return -1;
    int node=fs_find(f,f->handles[parent],name);
    if(f->replace_on_read&&flags==(O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK)) {
        /* Replace the name ONLY at read reopen, preserving the old O_PATH
         * handle's node/metadata. Both new FD stat and named stat see the
         * replacement, so their agreement cannot mask the probe/read split. */
        CHECK(node>=0&&f->route.count>0);
        const struct pm_fs_hold *probe=&f->route.held[f->route.count-1];
        CHECK(probe->ready&&f->handles[probe->fd]==node);
        CHECK(f->replacement_node>=0&&(size_t)f->replacement_node<f->nodes_used);
        struct fs_node *replacement=&f->nodes[f->replacement_node];
        CHECK(replacement->parent==-2&&!strcmp(replacement->name,name));
        CHECK(replacement->meta.id.inode!=f->nodes[node].meta.id.inode);
        replacement->parent=f->nodes[node].parent;f->nodes[node].parent=-2;
        node=f->replacement_node;f->replace_on_read=false;f->replacements++;
    }
    return fs_handle(f,node);
}
static ssize_t fs_fd(void *ctx,int fd,struct pm_fs_meta *out) {
    struct fs_fixture *f=ctx;CHECK(fd>=0&&fd<(int)PM_MAX_FDS&&f->handles[fd]>=0);
    if(fs_fault(f)) return f->fault==2?(ssize_t)sizeof(*out)-1:
        (f->fault==3?(ssize_t)sizeof(*out)+1:-1);
    *out=f->nodes[f->handles[fd]].meta;return sizeof(*out);
}
static ssize_t fs_named(void *ctx,int parent,const char *name,int flags,struct pm_fs_meta *out) {
    struct fs_fixture *f=ctx;CHECK(flags==AT_SYMLINK_NOFOLLOW);
    f->named_calls++;
    if(fs_fault(f)) return f->fault==2?(ssize_t)sizeof(*out)-1:
        (f->fault==3?(ssize_t)sizeof(*out)+1:-1);
    int node=parent<0?0:fs_find(f,f->handles[parent],name);
    if(parent<0) CHECK(!strcmp(name,"/"));
    if(node<0) return -1;
    *out=f->nodes[node].meta;
    if(f->named_calls==f->swap_at) out->id.inode++; /* named replacement, held FD unchanged */
    return sizeof(*out);
}
static ssize_t fs_link(void *ctx,int fd,char *text,size_t cap) {
    struct fs_fixture *f=ctx;CHECK(cap==PM_FS_PATH+1);
    const char *s=f->nodes[f->handles[fd]].target;size_t n=strlen(s);
    if(fs_fault(f)) {
        if(f->fault==2) {memcpy(text,s,n);return (ssize_t)n-1;}
        if(f->fault==3) return (ssize_t)cap;
        if(f->fault==5) {memcpy(text,s,n);text[0]=0;return (ssize_t)n;}
        if(f->fault==6) return 0;
        return -1;
    }
    memcpy(text,s,n);f->links++;
    if(f->link_change&&f->links>1) text[n-1]^=1;
    return (ssize_t)n;
}
static int fs_close(void *ctx,int fd) {
    struct fs_fixture *f=ctx;CHECK(fd>=0&&fd<(int)PM_MAX_FDS&&f->handles[fd]>=0);
    f->closes++;
    if(f->closes==f->close_fail) return -1;
    f->handles[fd]=-1;return 0;
}
static const struct pm_fs_ops fs_ops={fs_root,fs_open_at,fs_fd,fs_named,fs_link,fs_close};
static int fs_node_add(struct fs_fixture *f,int parent,const char *name,uint64_t mode) {
    CHECK(f->nodes_used<FS_NODES&&strlen(name)<256);
    int i=(int)f->nodes_used++;struct fs_node *n=&f->nodes[i];
    n->parent=parent;strcpy(n->name,name);
    n->meta=(struct pm_fs_meta){.id={.mount=11,.device=12,.inode=(uint64_t)i+100,
        .mode=mode,.nlink=(mode&0170000)==0040000?2:1,.size=32,.mtime_ns=14,.ctime_ns=15},
        .access_acl_absent=true,.default_acl_absent=true,.capability_absent=true};
    return i;
}
static void fs_target(struct fs_fixture *f,int node,const char *target) {
    CHECK(strlen(target)<=PM_FS_PATH);strcpy(f->nodes[node].target,target);
    f->nodes[node].meta.id.size=strlen(target);
}
static void fs_fresh(struct fs_fixture *f) {
    memset(f,0,sizeof(*f));pm_result_init(&f->result);pm_fs_ledger_init(&f->ledger,&f->result);
    for(size_t i=0;i<PM_MAX_FDS;i++) f->handles[i]=-1;
    f->next_fd=3;
    fs_node_add(f,-1,"/",0040755);       /* 0 */
    fs_node_add(f,0,"usr",0040755);      /* 1 */
    fs_node_add(f,1,"bin",0040755);      /* 2 */
    fs_node_add(f,2,"python3",0120777);  /* 3 */
    fs_node_add(f,2,"python3.12",0100755);/* 4 */
    fs_target(f,3,"python3.12");
    f->route.ledger=&f->ledger;f->route.ops=&fs_ops;f->route.context=f;
    f->route.root_pin=f->nodes[0].meta.id;
}
static bool fs_resolve(struct fs_fixture *f,enum pm_fs_kind kind,const char *path,
    struct pm_fs_object *out) {
    return pm_fs_resolve(&f->route,kind,path,strlen(path),out);
}
static void fs_reject(struct fs_fixture *f,enum pm_fs_kind kind,const char *path) {
    struct pm_fs_object out,prior;memset(&out,0xa5,sizeof(out));memcpy(&prior,&out,sizeof(out));
    CHECK(!fs_resolve(f,kind,path,&out)&&!memcmp(&out,&prior,sizeof(out)));
    CHECK(f->result.state==PM_RESULT_REFUSED&&!f->route.resolved&&!f->route.busy&&!f->ledger.busy);
    elf_partial(&f->result);unsigned calls=f->calls;enum pm_error error=f->result.error;
    CHECK(!fs_resolve(f,kind,path,&out)&&f->calls==calls&&f->result.error==error);
    CHECK(pm_fs_release(&f->route));CHECK(f->closes==f->route.count);
}
static void test_fs_safe_and_namespace(void) {
    struct fs_fixture f;struct pm_fs_object out;
    fs_fresh(&f);CHECK(fs_resolve(&f,PM_FS_PYTHON,"/usr/bin/python3",&out));
    CHECK(!strcmp(out.requested,"/usr/bin/python3")&&!strcmp(out.canonical,"/usr/bin/python3.12"));
    CHECK(out.fd>=0&&f.route.aliases==1&&pm_identity_equal(&out.identity,&f.nodes[4].meta.id));
    CHECK(f.ledger.objects.used==5&&f.ledger.regulars.used==1&&f.ledger.routes.used==1);
    CHECK(pm_fs_revalidate(&f.route)&&pm_pending(&f.result));elf_partial(&f.result);
    CHECK(pm_fs_release(&f.route)&&f.closes==f.route.count);
    unsigned closes=f.closes;CHECK(pm_fs_release(&f.route)&&f.closes==closes);
    const char *bad[]={"usr/bin/python3","/usr//bin/python3","/usr/./bin/python3",
        "/usr/bin/../bin/python3","/usr/bin/python3/","/usr/bin/python3\n",
        "/usr/bin/python3.12","/usr/bin/python3.11","/tmp/python3","/usr/bin/$PYTHON"};
    for(size_t i=0;i<sizeof(bad)/sizeof(bad[0]);i++) {
        fs_fresh(&f);fs_reject(&f,PM_FS_PYTHON,bad[i]);CHECK(f.calls==0);
    }
    fs_fresh(&f);f.nodes[3].meta.id.mode=0100755;
    fs_reject(&f,PM_FS_PYTHON,"/usr/bin/python3"); /* canonical .12 required */
    fs_fresh(&f);int etc=fs_node_add(&f,0,"etc",0040555);
    fs_node_add(&f,etc,"os-release",0100444);
    CHECK(fs_resolve(&f,PM_FS_OS,"/etc/os-release",&out)&&pm_pending(&f.result));
    CHECK(pm_fs_release(&f.route));
    fs_fresh(&f);etc=fs_node_add(&f,0,"etc",0040755);
    int os=fs_node_add(&f,etc,"os-release",0120777);fs_target(&f,os,"/usr/lib/os-release");
    int usr_lib=fs_node_add(&f,1,"lib",0040755);fs_node_add(&f,usr_lib,"os-release",0100444);
    CHECK(fs_resolve(&f,PM_FS_OS,"/etc/os-release",&out));
    CHECK(!strcmp(out.canonical,"/usr/lib/os-release"));CHECK(pm_fs_release(&f.route));
    fs_fresh(&f);int var=fs_node_add(&f,0,"var",0040755),lib=fs_node_add(&f,var,"lib",0040755);
    int dpkg=fs_node_add(&f,lib,"dpkg",0040755);fs_node_add(&f,dpkg,"status",0100644);
    CHECK(fs_resolve(&f,PM_FS_STATUS,"/var/lib/dpkg/status",&out));CHECK(pm_fs_release(&f.route));
    fs_fresh(&f);fs_reject(&f,PM_FS_ELF,"/usr/lib/x86_64-linux-gnuX/libc.so.6");CHECK(!f.calls);
    fs_fresh(&f);fs_reject(&f,PM_FS_OS,"/etc/shadow");CHECK(!f.calls);
    fs_fresh(&f);fs_reject(&f,PM_FS_STATUS,"/var/lib/dpkg/status"); /* missing named ancestor */
}
static void test_fs_policy_and_substitution(void) {
    struct fs_fixture f;struct pm_fs_object out;
    for(unsigned field=0;field<15;field++) {
        fs_fresh(&f);struct pm_fs_meta *m=&f.nodes[4].meta;
        if(field==0) m->id.uid=10001;
        if(field==1) m->id.gid=10001;
        if(field==2) m->id.mode=0100664;
        if(field==3) m->id.mode=0104755;
        if(field==4) m->access_acl_absent=false;
        if(field==5) m->default_acl_absent=false;
        if(field==6) m->capability_absent=false;
        if(field==7) m->id.mount++;
        if(field==8) m->id.device++;
        if(field==9) m->id.mode=0010644;
        if(field==10) m->id.nlink=2;
        if(field==11) m->id.size=PM_FILE_LIMIT+1;
        if(field==12) m->id.inode=0;
        if(field==13) m->id.mode|=UINT64_C(1)<<32;
        if(field==14) m->id.mount=0;
        fs_reject(&f,PM_FS_PYTHON,"/usr/bin/python3");
    }
    for(unsigned field=0;field<4;field++) {
        fs_fresh(&f);
        if(field==0) f.nodes[1].meta.id.mode=0040777;
        if(field==1) f.nodes[1].meta.id.uid=10001;
        if(field==2) f.nodes[2].meta.default_acl_absent=false;
        if(field==3) f.route.root_pin.inode++;
        fs_reject(&f,PM_FS_PYTHON,"/usr/bin/python3");
    }
    /* Baseline metadata mutation after successful resolution is observed on
     * EVERY held object, including the root, alias and final regular file. */
    for(size_t node=0;node<5;node++) for(unsigned field=0;field<10;field++) {
        fs_fresh(&f);CHECK(fs_resolve(&f,PM_FS_PYTHON,"/usr/bin/python3",&out));
        mutate(&f.nodes[node].meta.id,field);
        CHECK(!pm_fs_revalidate(&f.route)&&f.result.state==PM_RESULT_REFUSED);
        elf_partial(&f.result);CHECK(pm_fs_release(&f.route));
    }
    /* A name now points elsewhere while its held descriptor remains stable. */
    fs_fresh(&f);CHECK(fs_resolve(&f,PM_FS_PYTHON,"/usr/bin/python3",&out));
    unsigned named=f.named_calls;CHECK(pm_fs_release(&f.route));
    for(unsigned i=1;i<=named;i++) {
        fs_fresh(&f);f.swap_at=i;fs_reject(&f,PM_FS_PYTHON,"/usr/bin/python3");
        CHECK(!strcmp(f.result.reason,"FS_ENDPOINT_CHANGED"));
    }
    fs_fresh(&f);f.link_change=true;fs_reject(&f,PM_FS_PYTHON,"/usr/bin/python3");
    CHECK(!strcmp(f.result.reason,"FS_ALIAS_CHANGED"));
    fs_fresh(&f);strcpy(f.nodes[4].name,"absent");
    fs_reject(&f,PM_FS_PYTHON,"/usr/bin/python3");CHECK(!strcmp(f.result.reason,"FS_OPEN"));
}
static void test_fs_read_handle_replacement(void) {
    struct fs_fixture f;fs_fresh(&f);
    f.replacement_node=fs_node_add(&f,-2,"python3.12",0100755);f.replace_on_read=true;
    fs_reject(&f,PM_FS_PYTHON,"/usr/bin/python3");
    CHECK(f.replacements==1&&!strcmp(f.result.reason,"FS_READ_HANDLE_CHANGED"));
    CHECK(f.route.count>=2);
    const struct pm_fs_hold *probe=&f.route.held[f.route.count-2];
    const struct pm_fs_hold *read=&f.route.held[f.route.count-1];
    CHECK(probe->ready&&read->ready&&probe->fd!=read->fd);
    CHECK(pm_identity_equal(&probe->meta.id,&f.nodes[4].meta.id));
    CHECK(pm_identity_equal(&read->meta.id,&f.nodes[f.replacement_node].meta.id));
    CHECK(probe->meta.id.inode!=read->meta.id.inode);
    CHECK(fs_find(&f,2,"python3.12")==f.replacement_node);
    /* fs_reject already checks unchanged caller output, partial/all-four-
     * false refusal and release. Each distinct FD was closed exactly once. */
    for(size_t i=0;i<f.route.count;i++)
        CHECK(f.route.held[i].close_attempted&&f.handles[f.route.held[i].fd]==-1);
    unsigned closes=f.closes;CHECK(closes==f.route.count);
    CHECK(pm_fs_release(&f.route)&&f.closes==closes);
}
static void test_fs_aliases(void) {
    struct fs_fixture f;struct pm_fs_object out;
    const char *bad[]={"../python3.12","/usr/bin/python3.11","/tmp/python3.12",
        "/usr//bin/python3.12","/usr/bin/./python3.12","/usr/bin/python3","missing"};
    for(size_t i=0;i<sizeof(bad)/sizeof(bad[0]);i++) {
        fs_fresh(&f);fs_target(&f,3,bad[i]);fs_reject(&f,PM_FS_PYTHON,"/usr/bin/python3");
    }
    fs_fresh(&f);fs_target(&f,3,"/usr/bin/python3.12");
    CHECK(fs_resolve(&f,PM_FS_PYTHON,"/usr/bin/python3",&out));CHECK(pm_fs_release(&f.route));
    for(unsigned field=0;field<4;field++) {
        fs_fresh(&f);
        if(field==0) f.nodes[3].meta.id.mode=0120755;
        if(field==1) f.nodes[3].meta.id.uid=10001;
        if(field==2) f.nodes[3].meta.id.nlink=2;
        if(field==3) fs_target(&f,3,"");
        fs_reject(&f,PM_FS_PYTHON,"/usr/bin/python3");
    }
    /* /lib is a held directory alias into the one allowed native root. */
    fs_fresh(&f);int lib=fs_node_add(&f,1,"lib",0040755);
    int native=fs_node_add(&f,lib,"x86_64-linux-gnu",0040755);
    fs_node_add(&f,native,"libc.so.6",0100644);
    int alias=fs_node_add(&f,0,"lib",0120777);fs_target(&f,alias,"usr/lib");
    CHECK(fs_resolve(&f,PM_FS_ELF,"/lib/x86_64-linux-gnu/libc.so.6",&out));
    CHECK(!strcmp(out.canonical,"/usr/lib/x86_64-linux-gnu/libc.so.6"));CHECK(pm_fs_release(&f.route));
    /* Exactly16 distinct symlinks works within the descriptor ceiling;
     * a17th alias refuses before reading/expanding it. */
    for(unsigned count=16;count<=17;count++) {
        fs_fresh(&f);lib=fs_node_add(&f,0,"lib64",0040755);
        for(unsigned i=0;i<count;i++) {
            char name[32],target[32];snprintf(name,sizeof(name),"a%u",i);
            snprintf(target,sizeof(target),"a%u",i+1);
            alias=fs_node_add(&f,lib,name,0120777);fs_target(&f,alias,target);
        }
        char name[32];snprintf(name,sizeof(name),"a%u",count);fs_node_add(&f,lib,name,0100444);
        if(count==16) {
            CHECK(fs_resolve(&f,PM_FS_ELF,"/lib64/a0",&out)&&f.route.aliases==16);
            CHECK(pm_fs_release(&f.route));
        } else {fs_reject(&f,PM_FS_ELF,"/lib64/a0");CHECK(!strcmp(f.result.reason,"FS_ALIAS_CAP"));}
    }
}
static void test_fs_syscall_faults(void) {
    struct fs_fixture f;struct pm_fs_object out;
    fs_fresh(&f);CHECK(fs_resolve(&f,PM_FS_PYTHON,"/usr/bin/python3",&out));
    unsigned baseline=f.calls,holds=(unsigned)f.route.count;CHECK(pm_fs_release(&f.route));
    for(unsigned at=1;at<=baseline;at++) for(unsigned fault=1;fault<=6;fault++) {
        fs_fresh(&f);f.fail_at=at;f.fault=fault;
        fs_reject(&f,PM_FS_PYTHON,"/usr/bin/python3");
    }
    for(unsigned at=1;at<=holds;at++) {
        fs_fresh(&f);f.close_fail=at;
        CHECK(fs_resolve(&f,PM_FS_PYTHON,"/usr/bin/python3",&out));
        CHECK(!pm_fs_release(&f.route)&&f.result.uncertain&&f.result.state==PM_RESULT_REFUSED);
        unsigned closes=f.closes;CHECK(pm_fs_release(&f.route)&&f.closes==closes);
    }
    fs_fresh(&f);struct pm_fs_ops ops=fs_ops;ops.inspect_at=NULL;f.route.ops=&ops;
    fs_reject(&f,PM_FS_PYTHON,"/usr/bin/python3");CHECK(!f.calls);
    fs_fresh(&f);f.nodes[3].meta.id.size++;
    fs_reject(&f,PM_FS_PYTHON,"/usr/bin/python3");CHECK(!strcmp(f.result.reason,"FS_LINK_READ"));
    for(unsigned missing=0;missing<6;missing++) {
        fs_fresh(&f);ops=fs_ops;
        if(missing==0) ops.open_root=NULL;
        if(missing==1) ops.open_at=NULL;
        if(missing==2) ops.inspect_fd=NULL;
        if(missing==3) ops.inspect_at=NULL;
        if(missing==4) ops.readlink_fd=NULL;
        if(missing==5) ops.close_fd=NULL;
        f.route.ops=&ops;
        struct pm_fs_object unchanged,prior;memset(&unchanged,0xa5,sizeof(unchanged));
        memcpy(&prior,&unchanged,sizeof(prior));
        CHECK(!fs_resolve(&f,PM_FS_PYTHON,"/usr/bin/python3",&unchanged));
        CHECK(!f.calls&&!memcmp(&unchanged,&prior,sizeof(unchanged)));elf_partial(&f.result);
    }
}
static void test_fs_bounds(void) {
    struct fs_fixture f;struct pm_fs_object out;char path[PM_FS_PATH+2];
    /* Lexical length/component exact caps and one over. */
    for(size_t i=0;i<16;i++) {path[i*256]='/';memset(path+i*256+1,'a',255);}
    path[4096]=0;CHECK(pm_fs_path(path,4096));path[4096]='a';path[4097]=0;
    CHECK(!pm_fs_path(path,4097));
    for(size_t i=0;i<25;i++) {path[i*2]='/';path[i*2+1]='a';}
    CHECK(pm_fs_path(path,48)&&!pm_fs_path(path,50));
    CHECK(!pm_fs_path("/a\0b",4));
    /* Actual4096-byte allowed ELF path; every component stays within255. */
    fs_fresh(&f);int parent=fs_node_add(&f,0,"lib64",0040755);strcpy(path,"/lib64");
    for(unsigned i=0;i<16;i++) {
        char name[256];size_t n=i==15?249:255;memset(name,'a',n);name[n]=0;
        strcat(path,"/");strcat(path,name);
        parent=fs_node_add(&f,parent,name,i==15?0100444:0040755);
    }
    CHECK(strlen(path)==4096&&fs_resolve(&f,PM_FS_ELF,path,&out));CHECK(pm_fs_release(&f.route));
    fs_fresh(&f);int lib=fs_node_add(&f,0,"lib64",0040755);
    int link=fs_node_add(&f,lib,"alias",0120777);fs_target(&f,link,path);
    fs_reject(&f,PM_FS_ELF,"/lib64/alias/a");CHECK(!strcmp(f.result.reason,"FS_EXPANSION_CAP"));
    /* A path with24 components resolves;25 refuses before the first callback. */
    for(unsigned depth=24;depth<=25;depth++) {
        fs_fresh(&f);int parent=fs_node_add(&f,0,"lib64",0040755);strcpy(path,"/lib64");
        for(unsigned i=1;i<depth;i++) {
            strcat(path,"/a");parent=fs_node_add(&f,parent,"a",i+1==depth?0100444:0040755);
        }
        if(depth==24) {CHECK(fs_resolve(&f,PM_FS_ELF,path,&out));CHECK(pm_fs_release(&f.route));}
        else {fs_reject(&f,PM_FS_ELF,path);CHECK(!f.calls);}
    }
    /* Distinct object cap independently from regular-file and route caps.
     * Preloaded entries are fabricated valid earlier observations. */
    for(unsigned which=0;which<3;which++) for(unsigned extra=0;extra<=1;extra++) {
        fs_fresh(&f);
        if(which==0) {
            f.ledger.objects.used=PM_FS_OBJECTS-5+extra;
            for(size_t i=0;i<f.ledger.objects.used;i++) {
                f.ledger.seen[i]=f.nodes[0].meta.id;f.ledger.seen[i].inode=1000+i;
            }
        }
        if(which==1) f.ledger.regulars.used=PM_REGULAR_FILES-1+extra;
        if(which==2) f.ledger.routes.used=127+extra;
        if(!extra) {CHECK(fs_resolve(&f,PM_FS_PYTHON,"/usr/bin/python3",&out));CHECK(pm_fs_release(&f.route));}
        else fs_reject(&f,PM_FS_PYTHON,"/usr/bin/python3");
    }
    fs_fresh(&f);f.next_fd=PM_MAX_FDS;fs_reject(&f,PM_FS_PYTHON,"/usr/bin/python3");
    /* The48th held descriptor succeeds;49th is refused before an open. */
    fs_fresh(&f);CHECK(fs_resolve(&f,PM_FS_PYTHON,"/usr/bin/python3",&out));
    size_t index;
    while(f.route.count<PM_FS_HOLDS)
        CHECK(pm_fs_open(&f.route,0,"usr",O_PATH|O_NOFOLLOW|O_CLOEXEC,&index));
    unsigned calls=f.calls;
    CHECK(!pm_fs_open(&f.route,0,"usr",O_PATH|O_NOFOLLOW|O_CLOEXEC,&index)&&f.calls==calls);
    CHECK(!strcmp(f.result.reason,"FS_HELD_CAP")&&pm_fs_release(&f.route));
}
/* Slice4 fabricated immutable resolver/ELF outputs; digest bytes are identity
 * labels, never a SHA256 implementation or native acquisition evidence. */
#define G_ENTRIES 80U
#define G_ELFS 16U
struct graph_entry {enum pm_fs_kind kind;struct pm_graph_candidate candidate;};
struct graph_fixture {
    struct pm_result result;struct pm_graph_builder builder;
    struct graph_entry entries[G_ENTRIES];size_t count;
    struct pm_elf elfs[G_ELFS];
    unsigned calls,fail_at,fault;
};
static int graph_lookup(void *ctx,enum pm_fs_kind kind,const char *path,
    const struct pm_graph_candidate **out) {
    struct graph_fixture *f=ctx;f->calls++;
    CHECK(f->builder.busy&&f->builder.routes.used==f->calls);
    CHECK(f->builder.work.route_count==f->calls); /* charge/record BEFORE callback */
    if(f->calls==f->fail_at) {
        if(f->fault==2) return 2;
        if(f->fault==3) {*out=&f->entries[0].candidate;return 1;}
        if(f->fault==4) return 0; /* found with NULL */
        if(f->fault==5) {struct pm_graph out_graph;CHECK(!pm_graph_build(&f->builder,&out_graph));}
        if(f->fault==6) pm_fail_code(&f->result,PM_ERROR_OTHER,"GRAPH_CALLBACK_REFUSED");
        return -1;
    }
    for(size_t i=0;i<f->count;i++) if(!strcmp(path,f->entries[i].candidate.object.requested)) {
        CHECK(kind==f->entries[i].kind);*out=&f->entries[i].candidate;return 0;
    }
    return 1;
}
static size_t graph_add(struct graph_fixture *f,enum pm_fs_kind kind,const char *path,
    const char *canonical,int elf) {
    CHECK(f->count<G_ENTRIES&&strlen(path)<=PM_FS_PATH&&strlen(canonical)<=PM_FS_PATH);
    CHECK(elf<0||(unsigned)elf<G_ELFS);
    size_t i=f->count++;struct graph_entry *e=&f->entries[i];e->kind=kind;
    strcpy(e->candidate.object.requested,path);strcpy(e->candidate.object.canonical,canonical);
    e->candidate.object.fd=3;e->candidate.object.identity=fabricated(32);
    e->candidate.object.identity.inode=100+i;
    memset(e->candidate.digest,(int)i+1,32);e->candidate.digest_valid=true;
    e->candidate.elf=elf<0?NULL:&f->elfs[elf];e->candidate.route_evidence=e;return i;
}
static size_t graph_native(struct graph_fixture *f,const char *name,int elf) {
    char path[512];int n=snprintf(path,sizeof(path),"/usr/lib/x86_64-linux-gnu/%s",name);
    CHECK(n>0&&(size_t)n<sizeof(path));return graph_add(f,PM_FS_ELF,path,path,elf);
}
static void graph_need(struct graph_fixture *f,size_t elf,const char *name) {
    CHECK(elf<G_ELFS);struct pm_elf *e=&f->elfs[elf];
    CHECK(e->needed_count<PM_ELF_NAMES&&strlen(name)<PM_ELF_NAME);
    strcpy(e->needed[e->needed_count++],name);
}
static void graph_fresh(struct graph_fixture *f) {
    memset(f,0,sizeof(*f));pm_result_init(&f->result);pm_graph_init(&f->builder,&f->result);
    f->builder.lookup=graph_lookup;f->builder.context=f;
    for(size_t i=0;i<G_ELFS;i++) {
        f->elfs[i].type=3;f->elfs[i].machine=62;f->elfs[i].version=1;
        f->elfs[i].size=32;f->elfs[i].parsed=true;f->elfs[i].has_dynamic=true;
    }
    f->elfs[0].type=2;graph_add(f,PM_FS_PYTHON,"/usr/bin/python3","/usr/bin/python3.12",0);
}
static void graph_reject(struct graph_fixture *f) {
    struct pm_graph out,prior;memset(&out,0xa5,sizeof(out));memcpy(&prior,&out,sizeof(out));
    CHECK(!pm_graph_build(&f->builder,&out)&&!memcmp(&out,&prior,sizeof(out)));
    CHECK(f->result.state==PM_RESULT_REFUSED&&!f->builder.busy&&!f->builder.work.built);
    elf_partial(&f->result);unsigned calls=f->calls;const char *why=f->result.reason;
    CHECK(!pm_graph_build(&f->builder,&out)&&f->calls==calls&&f->result.reason==why);
}
static void graph_alias(struct graph_fixture *f,size_t source,const char *path) {
    size_t i=graph_add(f,PM_FS_ELF,path,f->entries[source].candidate.object.canonical,1);
    f->entries[i].candidate=f->entries[source].candidate;
    strcpy(f->entries[i].candidate.object.requested,path);f->entries[i].candidate.route_evidence=&f->entries[i];
}
static void test_graph_shapes_and_order(void) {
    struct graph_fixture f;struct pm_graph g;
    graph_fresh(&f);graph_need(&f,0,"a");graph_need(&f,1,"b");
    graph_native(&f,"a",1);graph_native(&f,"b",2);
    CHECK(pm_graph_build(&f.builder,&g)&&g.built&&g.node_count==3&&g.edge_count==5&&g.route_count==9);
    CHECK(g.edges[1].parent==0&&g.edges[1].node==1&&g.edges[2].parent==1&&g.edges[2].node==2);
    CHECK(!strcmp(g.routes[1].requested,"/usr/lib/x86_64-linux-gnu/a"));
    CHECK(!strcmp(g.routes[2].requested,"/lib/x86_64-linux-gnu/a"));
    CHECK(!strcmp(g.routes[3].requested,"/lib64/a"));elf_partial(&f.result);CHECK(pm_pending(&f.result));
    graph_fresh(&f);graph_need(&f,0,"a");graph_need(&f,0,"b");
    graph_need(&f,1,"c");graph_need(&f,2,"c");
    graph_native(&f,"b",2);graph_native(&f,"c",3);graph_native(&f,"a",1); /* map storage unordered */
    CHECK(pm_graph_build(&f.builder,&g)&&g.node_count==4&&g.edge_count==7&&g.route_count==15);
    CHECK(g.edges[2].node==g.edges[4].node&&g.edges[2].parent!=g.edges[4].parent);
    CHECK(!strcmp(g.nodes[1].candidate->object.canonical,"/usr/lib/x86_64-linux-gnu/a"));
    CHECK(!strcmp(g.nodes[2].candidate->object.canonical,"/usr/lib/x86_64-linux-gnu/c"));
    CHECK(!strcmp(g.nodes[3].candidate->object.canonical,"/usr/lib/x86_64-linux-gnu/b"));
    for(size_t i=0;i<g.node_count;i++) CHECK(g.nodes[i].state==2);
    graph_fresh(&f);graph_need(&f,0,"a");graph_need(&f,1,"b");graph_need(&f,2,"a");
    graph_native(&f,"a",1);graph_native(&f,"b",2);
    CHECK(pm_graph_build(&f.builder,&g)&&g.node_count==3&&g.edge_count==6);
    CHECK(g.edges[3].node==g.edges[1].node&&g.nodes[1].state==2);
    graph_fresh(&f);f.elfs[0].has_interp=true;strcpy(f.elfs[0].interp,"/lib64/ld.so");graph_need(&f,0,"a");
    graph_native(&f,"a",2);graph_add(&f,PM_FS_ELF,"/lib64/ld.so","/lib64/ld.so",1);
    CHECK(pm_graph_build(&f.builder,&g)&&g.edges[1].kind==PM_G_INTERP&&g.edges[2].kind==PM_G_NEEDED);
    CHECK(g.edges[1].route_count==1&&g.edges[2].route_count==3);elf_partial(&f.result);
    graph_fresh(&f);f.elfs[0].has_dynamic=false;
    CHECK(pm_graph_build(&f.builder,&g)&&g.node_count==1&&g.edge_count==3);elf_partial(&f.result);
}
static void test_graph_identity_and_missing(void) {
    struct graph_fixture f;struct pm_graph g;
    graph_fresh(&f);graph_need(&f,0,"a");graph_need(&f,0,"a");size_t a=graph_native(&f,"a",1);
    graph_alias(&f,a,"/lib/x86_64-linux-gnu/a");graph_alias(&f,a,"/lib64/a");
    f.entries[2].candidate.elf=&f.elfs[2]; /* equal semantics in a different model */
    CHECK(pm_graph_build(&f.builder,&g)&&g.node_count==2&&g.edge_count==5&&g.route_count==9);
    CHECK(g.edges[1].node==g.edges[2].node&&f.builder.candidates.used==7);
    CHECK(g.routes[1].candidate!=g.routes[2].candidate&&g.routes[2].candidate!=g.routes[3].candidate);
    CHECK(g.edges[3].disposition==PM_G_UNOBSERVED&&g.edges[4].disposition==PM_G_UNOBSERVED);
    for(unsigned change=0;change<6;change++) {
        graph_fresh(&f);graph_need(&f,0,"a");a=graph_native(&f,"a",1);
        graph_alias(&f,a,"/lib/x86_64-linux-gnu/a");struct pm_graph_candidate *c=&f.entries[f.count-1].candidate;
        if(change==0) c->object.identity.mount++;
        if(change==1) c->object.identity.device++;
        if(change==2) c->object.identity.inode++;
        if(change==3) c->digest[0]^=1;
        if(change==4) c->object.identity.mtime_ns++;
        if(change==5) strcpy(c->object.canonical,"/lib/x86_64-linux-gnu/a");
        graph_reject(&f);
        CHECK(!strcmp(f.result.reason,change==5?"GRAPH_AMBIGUOUS":"GRAPH_IDENTITY_CONFLICT"));
    }
    graph_fresh(&f);graph_need(&f,0,"a");graph_native(&f,"a",1);
    graph_add(&f,PM_FS_ELF,"/lib64/a","/lib64/a",1);graph_reject(&f);
    CHECK(!strcmp(f.result.reason,"GRAPH_AMBIGUOUS"));
    graph_fresh(&f);graph_need(&f,0,"a");a=graph_native(&f,"a",1);
    graph_alias(&f,a,"/lib64/a");f.entries[2].candidate.elf=&f.elfs[2];graph_need(&f,2,"different");
    graph_reject(&f);CHECK(!strcmp(f.result.reason,"GRAPH_IDENTITY_CONFLICT"));
    graph_fresh(&f);graph_need(&f,0,"missing");graph_reject(&f);
    CHECK(!strcmp(f.result.reason,"GRAPH_REQUIRED_MISSING"));
    graph_fresh(&f);strcpy(f.entries[0].candidate.object.requested,"/absent");graph_reject(&f);
    CHECK(!strcmp(f.result.reason,"GRAPH_REQUIRED_MISSING"));
    graph_fresh(&f);graph_add(&f,PM_FS_OS,"/etc/os-release","/usr/lib/os-release",-1);
    CHECK(pm_graph_build(&f.builder,&g)&&g.node_count==2&&g.edges[1].disposition==PM_G_FOUND);
    CHECK(g.edges[2].disposition==PM_G_UNOBSERVED&&pm_pending(&f.result));
    graph_fresh(&f);f.fail_at=2;f.fault=1;graph_reject(&f);
    CHECK(!strcmp(f.result.reason,"GRAPH_LOOKUP_ERROR")); /* optional ERROR is not absence */
}
static void test_graph_faults_and_models(void) {
    struct graph_fixture f;struct pm_graph g;
    graph_fresh(&f);graph_need(&f,0,"a");graph_native(&f,"a",1);
    CHECK(pm_graph_build(&f.builder,&g));unsigned baseline=f.calls;
    for(unsigned at=1;at<=baseline;at++) for(unsigned fault=1;fault<=6;fault++) {
        graph_fresh(&f);graph_need(&f,0,"a");graph_native(&f,"a",1);f.fail_at=at;f.fault=fault;
        graph_reject(&f);
    }
    for(unsigned change=0;change<13;change++) {
        graph_fresh(&f);struct pm_graph_candidate *c=&f.entries[0].candidate;
        if(change==0) c->digest_valid=false;
        if(change==1) c->route_evidence=NULL;
        if(change==2) c->object.fd=64;
        if(change==3) c->object.identity.uid=10001;
        if(change==4) c->object.identity.nlink=2;
        if(change==5) strcpy(c->object.canonical,"/tmp/python3.12");
        if(change==6) c->elf=NULL;
        if(change==7) f.elfs[0].parsed=false;
        if(change==8) f.elfs[0].needed_count=PM_ELF_NAMES+1;
        if(change==9) {f.elfs[0].has_interp=true;strcpy(f.elfs[0].interp,"/etc/ld.so");}
        if(change==10) graph_need(&f,0,"../a");
        if(change==11) {f.elfs[0].has_dynamic=false;graph_need(&f,0,"a");}
        if(change==12) memset(c->object.canonical,'a',sizeof(c->object.canonical));
        graph_reject(&f);
    }
    graph_fresh(&f);f.builder.lookup=NULL;graph_reject(&f);CHECK(!f.calls);
    graph_fresh(&f);CHECK(!pm_graph_build(&f.builder,&f.builder.work)&&!f.calls);elf_partial(&f.result);
    graph_fresh(&f);graph_need(&f,0,"a");graph_native(&f,"a",1);f.elfs[1].type=2;
    graph_reject(&f);CHECK(!strcmp(f.result.reason,"GRAPH_ELF_MODEL"));
}
static void test_graph_depth_and_sharing(void) {
    struct graph_fixture f;struct pm_graph g;
    for(unsigned depth=8;depth<=9;depth++) {
        graph_fresh(&f);
        for(unsigned i=1;i<=depth;i++) {
            char name[32];snprintf(name,sizeof(name),"n%u",i);graph_need(&f,i-1,name);graph_native(&f,name,(int)i);
        }
        if(depth==8) {CHECK(pm_graph_build(&f.builder,&g)&&g.node_count==9);elf_partial(&f.result);}
        else {graph_reject(&f);CHECK(!strcmp(f.result.reason,"GRAPH_DEPTH_CAP"));}
    }
    /* a->z is first shallow; x1..x7->a later makes z a ninth-level node.
     * Node dedup must not omit this shared-path depth proof. */
    graph_fresh(&f);graph_need(&f,0,"a");graph_need(&f,0,"x1");graph_need(&f,1,"z");
    graph_native(&f,"a",1);graph_native(&f,"z",2);
    for(unsigned i=1;i<=7;i++) {
        char name[32],next[32];snprintf(name,sizeof(name),"x%u",i);
        snprintf(next,sizeof(next),"x%u",i+1);graph_native(&f,name,(int)i+2);
        graph_need(&f,i+2,i==7?"a":next);
    }
    graph_reject(&f);CHECK(!strcmp(f.result.reason,"GRAPH_SHARED_DEPTH_CAP"));
    graph_fresh(&f);graph_need(&f,0,"a");size_t node;
    CHECK(pm_graph_intern(&f.builder,&f.entries[0].candidate,&node));
    CHECK(!pm_graph_expand(&f.builder,node,UINT64_MAX));
    CHECK(!strcmp(f.result.reason,"GRAPH_DEPTH_OVERFLOW"));
}
static void test_graph_counter_boundaries(void) {
    struct graph_fixture f;struct pm_graph g;size_t node;
    /* Independent helper bounds remain meaningful even when the conservative
     * route ceiling would refuse a full graph before another cap is reached. */
    graph_fresh(&f);
    for(unsigned i=0;i<PM_GRAPH_NODES;i++) {
        char name[32];snprintf(name,sizeof(name),"n%u",i);size_t entry=graph_native(&f,name,1);
        CHECK(pm_graph_candidate_valid(&f.builder,&f.entries[entry].candidate,PM_FS_ELF,
            f.entries[entry].candidate.object.requested));
        CHECK(pm_graph_intern(&f.builder,&f.entries[entry].candidate,&node)&&node==i);
    }
    size_t extra=graph_native(&f,"extra",1);node=777;
    CHECK(!pm_graph_intern(&f.builder,&f.entries[extra].candidate,&node)&&node==777);
    CHECK(f.builder.work.node_count==64&&f.result.error==PM_ERROR_CAPACITY);
    graph_fresh(&f);f.builder.busy=true;
    for(unsigned i=0;i<PM_GRAPH_EDGES;i++)
        CHECK(pm_graph_request(&f.builder,SIZE_MAX,0,PM_G_OS,"/etc/os-release",false));
    CHECK(f.builder.work.edge_count==128&&f.builder.work.route_count==128);
    unsigned calls=f.calls;
    CHECK(!pm_graph_request(&f.builder,SIZE_MAX,0,PM_G_OS,"/etc/os-release",false)&&f.calls==calls);
    graph_fresh(&f);f.builder.busy=true;
    for(unsigned i=0;i<127;i++) CHECK(pm_graph_request(&f.builder,SIZE_MAX,0,PM_G_OS,"/etc/os-release",false));
    CHECK(!pm_graph_request(&f.builder,0,1,PM_G_NEEDED,"missing",true));
    CHECK(f.calls==128&&f.builder.routes.used==128&&f.builder.work.edges[127].route_count==1);
    /* All three roots hold equal candidates (covered above); local fourth,
     * global129th present candidate and work4097 each fail atomically. */
    graph_fresh(&f);struct pm_counter local={0,PM_GRAPH_CANDIDATES};
    CHECK(pm_counter_charge(&f.result,&local,3)&&!pm_counter_charge(&f.result,&local,1)&&local.used==3);
    graph_fresh(&f);CHECK(pm_counter_charge(&f.result,&f.builder.candidates,128));
    CHECK(!pm_counter_charge(&f.result,&f.builder.candidates,1)&&f.builder.candidates.used==128);
    graph_fresh(&f);f.builder.work.node_count=2;f.builder.work.edge_count=1;
    f.builder.work.edges[0]=(struct pm_graph_edge){.parent=0,.node=1};
    for(unsigned i=0;i<PM_GRAPH_WALKS;i++) CHECK(pm_graph_depth_check(&f.builder,0,0,0));
    CHECK(!pm_graph_depth_check(&f.builder,0,0,0)&&f.builder.walks.used==4096);
    /* Full build reaches exactly128 routes: root +41*3 dependencies +2
     * optional + two direct interpreter lookups from distinct nodes. */
    graph_fresh(&f);graph_need(&f,0,"a");size_t a=graph_native(&f,"a",1);(void)a;
    for(unsigned i=1;i<41;i++) graph_need(&f,0,"a");
    f.elfs[0].has_interp=true;strcpy(f.elfs[0].interp,"/lib64/ld0");
    f.elfs[1].has_interp=true;strcpy(f.elfs[1].interp,"/lib64/ld1");
    graph_add(&f,PM_FS_ELF,"/lib64/ld0","/lib64/ld0",2);
    graph_add(&f,PM_FS_ELF,"/lib64/ld1","/lib64/ld1",3);
    CHECK(pm_graph_build(&f.builder,&g)&&g.route_count==128);
    graph_fresh(&f);for(unsigned i=0;i<42;i++) graph_need(&f,0,"a");graph_native(&f,"a",1);
    graph_reject(&f);CHECK(f.builder.routes.used==128&&f.result.error==PM_ERROR_CAPACITY);
}
/* Slice5: all process/control operations below are fabricated. Evidence pins
 * and graph/digest labels are model inputs, never authenticated provenance. */
enum launch_op {L_CLOCK,L_CANCEL,L_PRE,L_SPAWN,L_NEXT,L_SETUP,L_RELEASE,L_ID,L_CONTINUE,L_CLEAN};
struct launch_fixture {
    struct pm_result result;struct pm_launch_ledger ledger;struct pm_launch state;
    struct pm_launch_plan plan;struct pm_graph graph;struct pm_graph_candidate candidate;struct pm_elf elf;
    struct pm_launch_precheck pre;struct pm_launch_setup setup;struct pm_launch_child child;
    struct pm_launch_event events[130];size_t event_count,next_event;
    uint64_t now,event_time,final_cpu,cleanup_time;unsigned calls,fail_at,fault,counts[10],id_fail_at,cleanup_bad;
    unsigned closed[PM_MAX_FDS];int continue_error,last_wait;
    bool cancel_after_event,cancel_if_consumed,cleanup_reentry,cancel_during_cleanup;unsigned cancel_at,time_at_event;
};
static bool launch_hit(struct launch_fixture *f,enum launch_op op) {
    f->calls++;f->counts[op]++;
    bool fail=f->calls==f->fail_at;
    if(fail&&f->fault==4) {struct pm_launch_report out;CHECK(!pm_launch_run(&f->state,&f->plan,&out));}
    if(fail&&f->fault==5) f->plan.argv[1]="--version";
    return fail;
}
static ssize_t launch_size(struct launch_fixture *f,bool fail,size_t n) {
    if(fail&&f->fault==1) return -1;
    if(fail&&f->fault==2) return (ssize_t)n-1;
    if(fail&&f->fault==3) return (ssize_t)n+1;
    return (ssize_t)n;
}
static int launch_clock(void *ctx,uint64_t *out) {
    struct launch_fixture *f=ctx;bool fail=launch_hit(f,L_CLOCK);*out=f->now;
    return fail&&f->fault<=3?-1:0;
}
static int launch_cancel(void *ctx) {
    struct launch_fixture *f=ctx;bool fail=launch_hit(f,L_CANCEL);
    if(fail&&f->fault<=3) return f->fault==1?-1:2;
    return (f->cancel_at&&f->counts[L_CANCEL]>=f->cancel_at)||
        (f->cancel_after_event&&f->next_event>=5)||
        (f->cancel_if_consumed&&f->state.report.consumed)||
        (f->cancel_during_cleanup&&f->counts[L_CLEAN]>0);
}
static ssize_t launch_pre(void *ctx,const struct pm_launch_plan *p,struct pm_launch_precheck *out) {
    struct launch_fixture *f=ctx;CHECK(p==&f->plan);bool fail=launch_hit(f,L_PRE);*out=f->pre;
    return launch_size(f,fail,sizeof(*out));
}
static ssize_t launch_spawn(void *ctx,const struct pm_launch_plan *p,struct pm_launch_child *out) {
    struct launch_fixture *f=ctx;CHECK(p==&f->plan&&f->state.spawn_attempted&&f->ledger.busy);
    CHECK(f->ledger.attempts.used>0&&f->ledger.attempts.used<=64);bool fail=launch_hit(f,L_SPAWN);
    *out=f->child;return launch_size(f,fail,sizeof(*out));
}
static ssize_t launch_next(void *ctx,const struct pm_launch_child *child,uint64_t deadline,struct pm_launch_event *out) {
    struct launch_fixture *f=ctx;CHECK(child->pid==1234&&child->handle==20&&deadline<=f->state.total_deadline);
    CHECK(f->state.events.used==f->counts[L_NEXT]+1);bool fail=launch_hit(f,L_NEXT);
    if(f->next_event<f->event_count) *out=f->events[f->next_event];
    else *out=(struct pm_launch_event){.kind=PM_L_RUNNING,.pid=1234,.handle=20};
    f->next_event++;
    if(f->event_time&&(!f->time_at_event||f->next_event==f->time_at_event)) f->now=f->event_time;
    if(out->kind==PM_L_EXIT) {out->cpu_ns=f->final_cpu;f->last_wait=out->code<<8;}
    if(out->kind==PM_L_SIGNAL) f->last_wait=out->signal;
    if(out->kind==PM_L_EXEC_FAILED) f->last_wait=127<<8;
    return launch_size(f,fail,sizeof(*out));
}
static ssize_t launch_setup(void *ctx,const struct pm_launch_child *child,struct pm_launch_setup *out) {
    struct launch_fixture *f=ctx;CHECK(child->pid==1234);bool fail=launch_hit(f,L_SETUP);*out=f->setup;
    return launch_size(f,fail,sizeof(*out));
}
static ssize_t launch_release(void *ctx,const struct pm_launch_child *child,const unsigned char record[16]) {
    struct launch_fixture *f=ctx;CHECK(child->pid==1234&&pm_record_valid(record,16,"AGE30GO!",1234));
    CHECK(f->state.release_attempted&&f->state.control.used==48);bool fail=launch_hit(f,L_RELEASE);
    return launch_size(f,fail,16);
}
static int launch_id(void *ctx,const struct pm_launch_child *child,uint64_t id) {
    struct launch_fixture *f=ctx;CHECK(child->pid==1234);(void)id;bool fail=launch_hit(f,L_ID);
    if(fail&&f->fault<=3) return f->fault==1?-1:(f->fault==2?0:2);
    return f->id_fail_at==f->counts[L_ID]?0:1;
}
static int launch_continue(void *ctx,const struct pm_launch_child *child,uint64_t id) {
    struct launch_fixture *f=ctx;CHECK(child->pid==1234&&id==77);
    CHECK(f->state.report.consumed&&f->result.consumed&&f->state.gate.continues==1);
    bool fail=launch_hit(f,L_CONTINUE);
    return fail&&f->fault<=3?-1:f->continue_error;
}
static ssize_t launch_cleanup(void *ctx,const struct pm_launch_child *child,const int *fds,
    size_t count,bool stop,struct pm_launch_cleanup *out) {
    struct launch_fixture *f=ctx;CHECK(f->state.cleanup_attempted&&count>0&&count<=6);
    bool fail=launch_hit(f,L_CLEAN);CHECK(f->counts[L_CLEAN]==1);
    for(size_t i=0;i<count;i++) {CHECK(fds[i]>=0&&fds[i]<64);CHECK(++f->closed[fds[i]]==1);}
    if(f->cleanup_reentry) CHECK(!pm_launch_cleanup_once(&f->state));
    *out=(struct pm_launch_cleanup){.pid=child->pid,.handle=child->handle,.kill_kind=stop?1:0,
        .reaped=true,.wait_status=stop?SIGKILL:f->last_wait,.closed_mask=(UINT64_C(1)<<count)-1};
    if(f->cleanup_bad==1) out->pid++;
    if(f->cleanup_bad==2) out->handle++;
    if(f->cleanup_bad==3) out->reaped=false;
    if(f->cleanup_bad==4) out->closed_mask=0;
    if(f->cleanup_bad==5) out->kill_kind=3;
    if(f->cleanup_bad==6) out->wait_status=0x7f;
    if(f->cleanup_bad==7) out->closed_mask|=UINT64_C(1)<<count;
    if(f->cleanup_bad==8) out->wait_status=-2;
    if(f->cleanup_bad==9) out->wait_status=65536;
    if(f->cleanup_bad==10) out->wait_status=SIGTERM; /* contradict known exit0 */
    if(f->cleanup_time) f->now=f->cleanup_time;
    return launch_size(f,fail,sizeof(*out));
}
static const struct pm_launch_ops launch_ops={launch_clock,launch_cancel,launch_pre,launch_spawn,
    launch_next,launch_setup,launch_release,launch_id,launch_continue,launch_cleanup};
static struct pm_launch_event launch_event(enum pm_launch_event_kind kind) {
    struct pm_launch_event e={.kind=kind,.pid=1234,.handle=20};
    if(kind==PM_L_TRANSFER) {
        pm_record(e.packet,"AGE30LST",1234);e.packet_size=16;e.controls=e.fd_count=1;e.fds[0]=0;e.cloexec=true;
    }
    if(kind==PM_L_READY) {pm_record(e.packet,"AGE30RDY",1234);e.packet_size=16;}
    if(kind==PM_L_EXIT||kind==PM_L_SIGNAL||kind==PM_L_EXEC_FAILED) e.reaped=true;
    if(kind==PM_L_SIGNAL) e.signal=SIGTERM;
    if(kind==PM_L_EXEC_FAILED) {e.exec_error=ENOEXEC;e.code=127;}
    if(kind==PM_L_EXECUTED) {e.exec_fd_mask=14;e.exec_flags=7;}
    return e;
}
static void launch_fresh(struct launch_fixture *f) {
    memset(f,0,sizeof(*f));pm_result_init(&f->result);f->now=1000;
    pm_launch_ledger_init(&f->ledger,&f->result,1000);f->state.ledger=&f->ledger;
    f->state.ops=&launch_ops;f->state.context=f;
    f->elf=(struct pm_elf){.type=2,.machine=62,.version=1,.size=32,.parsed=true};
    f->candidate.object.fd=3;f->candidate.object.identity=fabricated(32);
    strcpy(f->candidate.object.requested,"/usr/bin/python3");strcpy(f->candidate.object.canonical,"/usr/bin/python3.12");
    memset(f->candidate.digest,1,32);f->candidate.digest_valid=true;f->candidate.elf=&f->elf;f->candidate.route_evidence=f;
    f->graph.built=true;f->graph.node_count=1;f->graph.nodes[0]=(struct pm_graph_node){&f->candidate,2};
    CHECK(pm_launch_plan_make(&f->plan,&f->graph,0,f,&f->elf,&f->candidate,1,10,11,12));
    for(size_t i=0;i<3;i++) f->pre.uid[i]=f->pre.gid[i]=10001;
    f->pre.nofile=64;f->pre.address_space=PM_AS;f->pre.parent_mask=f->plan.parent_mask;f->pre.flags=PM_L_PRE_FLAGS;
    f->pre.notif_size=sizeof(struct seccomp_notif);f->pre.response_size=sizeof(struct seccomp_notif_resp);
    f->pre.data_size=sizeof(struct seccomp_data);
    f->child=(struct pm_launch_child){.pid=1234,.handle=20,.ownership=1};
    f->setup=(struct pm_launch_setup){.nofile=64,.address_space=PM_AS,.cpu_ns=2*PM_NS,.fd_mask=30,
        .flags=PM_L_SETUP_FLAGS,.target_fd=3,.ipc_fd=4,.closed_listener=0};
    const enum pm_launch_event_kind kinds[]={PM_L_TRANSFER,PM_L_READY,PM_L_NOTIFY,PM_L_EXECUTED,PM_L_EXIT};
    f->event_count=5;for(size_t i=0;i<5;i++) f->events[i]=launch_event(kinds[i]);
    f->events[2].notification=(struct seccomp_notif){.id=77,.pid=1234,
        .data={.nr=SYS_execve,.arch=AUDIT_ARCH_X86_64,.args={(uintptr_t)f->plan.tool,
            (uintptr_t)f->plan.argv,(uintptr_t)f->plan.envp,0,0,0}}};
}
static void launch_reject(struct launch_fixture *f) {
    struct pm_launch_report out,prior;memset(&out,0xa5,sizeof(out));memcpy(&prior,&out,sizeof(out));
    CHECK(!pm_launch_run(&f->state,&f->plan,&out)&&!memcmp(&out,&prior,sizeof(out)));
    CHECK(f->result.state==PM_RESULT_REFUSED&&!f->state.busy);elf_partial(&f->result);
    unsigned calls=f->calls;const char *reason=f->result.reason;
    CHECK(!pm_launch_run(&f->state,&f->plan,&out)&&f->calls==calls&&f->result.reason==reason);
    CHECK(f->counts[L_SPAWN]<=1&&f->counts[L_RELEASE]<=1&&f->counts[L_CONTINUE]<=1&&f->counts[L_CLEAN]<=1);
}
static void test_launch_valid_plan(void) {
    struct launch_fixture f;struct pm_launch_report out;
    launch_fresh(&f);CHECK(pm_launch_plan_valid(&f.plan)&&pm_launch_run(&f.state,&f.plan,&out));
    CHECK(out.disposition==PM_L_EXIT_ZERO&&out.reaped&&out.closed&&!out.uncertain&&out.consumed&&out.exec_confirmed);
    CHECK(f.state.gate.phase==PM_DISPOSITION&&f.state.control.used==48&&f.state.events.used==5);
    CHECK(f.counts[L_SPAWN]==1&&f.counts[L_RELEASE]==1&&f.counts[L_CONTINUE]==1&&f.counts[L_ID]==2&&f.counts[L_CLEAN]==1);
    CHECK(f.closed[0]==1&&f.closed[20]==1&&!f.ledger.busy&&pm_pending(&f.result));elf_partial(&f.result);
    unsigned calls=f.calls;CHECK(pm_launch_cleanup_once(&f.state)&&f.calls==calls);
    for(unsigned fd=5;fd<=63;fd+=58) {
        launch_fresh(&f);f.events[0].sender_listener=(int)fd;f.setup.closed_listener=(int)fd;
        f.events[0].fds[0]=63;CHECK(pm_launch_run(&f.state,&f.plan,&out)&&f.closed[63]==1);
    }
}
static void test_launch_malformed_plans(void) {
    struct launch_fixture f;
    for(unsigned change=0;change<35;change++) {
        launch_fresh(&f);
        if(change==0) f.plan.argc=6;
        if(change==1) f.plan.argc=8;
        if(change==2) f.plan.envc=3;
        if(change==3) f.plan.envc=5;
        if(change==4) f.plan.map_count=2;
        if(change==5) f.plan.map_count=4;
        if(change==6) f.plan.bytes++;
        if(change==7) f.plan.tool="/bin/sh";
        if(change==8) f.plan.cwd=".";
        if(change==9) f.plan.argv[1]="--version";
        if(change==10) f.plan.argv[7]="extra";
        if(change==11) f.plan.envp[4]="EXTRA=1";
        if(change==12) f.plan.envp[0]="PATH=/tmp";
        if(change==13) f.plan.trusted_writer=false;
        if(change==14) f.plan.observer_pin=NULL;
        if(change==15) f.plan.launcher_pin=NULL;
        if(change==16) f.plan.reservations=NULL;
        if(change==17) f.graph.built=false;
        if(change==18) f.plan.node=64;
        if(change==19) f.plan.maps[0].source=64;
        if(change==20) f.plan.maps[2].destination=4;
        if(change==21) f.plan.maps[2].access=O_RDWR;
        if(change==22) f.plan.maps[1].source=f.plan.maps[0].source;
        if(change==23) f.plan.target.inode++;
        if(change==24) f.plan.digest[0]^=1;
        if(change==25) memset(f.plan.canonical,'a',sizeof(f.plan.canonical));
        if(change==26) f.plan.identity=0;
        if(change==27) f.plan.nofile=65;
        if(change==28) f.plan.address_space++;
        if(change==29) f.plan.cpu_ns++;
        if(change==30) f.plan.child_ns++;
        if(change==31) f.plan.total_ns++;
        if(change==32) f.plan.stdin_closed=false;
        if(change==33) f.plan.child_ipc=3;
        if(change==34) f.plan.parent_mask=0;
        launch_reject(&f);CHECK(!f.calls&&!f.counts[L_SPAWN]);
    }
}
static void test_launch_adapter_faults(void) {
    struct launch_fixture f;struct pm_launch_report out;
    launch_fresh(&f);CHECK(pm_launch_run(&f.state,&f.plan,&out));unsigned baseline=f.calls;
    for(unsigned at=1;at<=baseline;at++) for(unsigned fault=1;fault<=5;fault++) {
        launch_fresh(&f);f.fail_at=at;f.fault=fault;launch_reject(&f);
    }
    for(unsigned field=0;field<10;field++) {
        launch_fresh(&f);
        if(field==0) f.pre.uid[2]++;
        if(field==1) f.pre.gid[1]++;
        if(field==2) f.pre.capabilities=1;
        if(field==3) f.pre.nofile++;
        if(field==4) f.pre.address_space++;
        if(field==5) f.pre.parent_mask^=1;
        if(field==6) f.pre.flags++;
        if(field==7) f.pre.notif_size++;
        if(field==8) f.pre.response_size++;
        if(field==9) f.pre.data_size++;
        launch_reject(&f);CHECK(!f.counts[L_SPAWN]);
    }
    for(unsigned field=0;field<8;field++) {
        launch_fresh(&f);
        if(field==0) f.setup.nofile++;
        if(field==1) f.setup.address_space++;
        if(field==2) f.setup.cpu_ns++;
        if(field==3) f.setup.fd_mask++;
        if(field==4) f.setup.flags++;
        if(field==5) f.setup.target_fd++;
        if(field==6) f.setup.ipc_fd++;
        if(field==7) f.setup.closed_listener++;
        launch_reject(&f);CHECK(!f.counts[L_RELEASE]&&!f.counts[L_CONTINUE]&&f.counts[L_CLEAN]==1);
    }
    for(unsigned which=0;which<10;which++) {
        launch_fresh(&f);
        if(which==0) f.child=(struct pm_launch_child){.ownership=0,.handle=-1,.error=EAGAIN};
        if(which==1) f.child.ownership=2;
        if(which==2) f.child.pid=0;
        if(which==3) f.child.pid=(int64_t)UINT32_MAX+1;
        if(which==4) f.child.handle=64;
        if(which==5) f.child.handle=3;
        if(which==6) f.child.error=EIO;
        if(which==7) f.child.handle=-1;
        if(which==8) f.child.ownership=3;
        if(which==9) f.child.pid=-1;
        launch_reject(&f);CHECK(f.counts[L_SPAWN]==1&&f.ledger.attempts.used==1&&!f.counts[L_CONTINUE]);
        if(which==0) CHECK(!f.result.uncertain&&!f.ledger.busy&&!f.counts[L_CLEAN]);
        else if(which!=6) CHECK(f.result.uncertain&&f.ledger.busy&&!f.counts[L_CLEAN]);
        else CHECK(f.counts[L_CLEAN]==1&&f.state.report.reaped);
    }
}
static void test_launch_protocol_and_permission(void) {
    struct launch_fixture f;
    for(unsigned change=0;change<15;change++) {
        launch_fresh(&f);struct pm_launch_event *e=&f.events[0];
        if(change==0) e->packet[0]^=1;
        if(change==1) e->packet[8]=2;
        if(change==2) e->packet[12]^=1;
        if(change==3) e->packet_size=15;
        if(change==4) e->packet_size=17;
        if(change==5) e->fd_count=0;
        if(change==6) {e->fd_count=2;e->fds[1]=21;}
        if(change==7) e->controls=2;
        if(change==8) e->cloexec=false;
        if(change==9) e->msg_flags=MSG_TRUNC;
        if(change==10) e->msg_flags=MSG_CTRUNC;
        if(change==11) e->sender_listener=3;
        if(change==12) e->sender_listener=64;
        if(change==13) e->fds[0]=64;
        if(change==14) f.events[0]=launch_event(PM_L_READY);
        launch_reject(&f);CHECK(!f.counts[L_RELEASE]&&!f.counts[L_CONTINUE]);
        if(change==6) CHECK(f.closed[0]==1&&f.closed[21]==1&&f.closed[20]==1);
    }
    launch_fresh(&f);f.events[1].fd_count=1;f.events[1].fds[0]=21;f.events[1].controls=1;
    launch_reject(&f);CHECK(f.closed[21]==1&&!f.counts[L_RELEASE]);
    launch_fresh(&f);f.events[1].fd_count=4;f.events[1].controls=1;
    for(size_t i=0;i<4;i++) f.events[1].fds[i]=21+(int)i;
    launch_reject(&f);CHECK(f.closed[0]==1&&f.closed[20]==1&&f.closed[24]==1);
    launch_fresh(&f);f.events[1]=f.events[0];f.events[1].fds[0]=21;
    launch_reject(&f);CHECK(!strcmp(f.result.reason,"LAUNCH_TRANSFER_STATE"));
    for(unsigned change=0;change<10;change++) {
        launch_fresh(&f);struct seccomp_notif *n=&f.events[2].notification;
        if(change==0) n->pid++;
        if(change==1) n->id=0;
        if(change==2) n->flags=1;
        if(change==3) n->data.arch=0;
        if(change==4) n->data.nr=SYS_execveat;
        if(change==5) n->data.nr=SYS_execve|0x40000000;
        if(change==6) n->data.args[0]++;
        if(change==7) n->data.args[1]++;
        if(change==8) n->data.args[2]++;
        if(change==9) n->data.args[3]=1;
        launch_reject(&f);CHECK(!f.state.report.consumed&&!f.counts[L_CONTINUE]);
    }
    launch_fresh(&f);f.id_fail_at=2;launch_reject(&f);
    CHECK(f.state.report.consumed&&!f.counts[L_CONTINUE]&&!strcmp(f.result.reason,"LAUNCH_STALE_CONSUMED"));
    launch_fresh(&f);f.continue_error=-1;launch_reject(&f);
    CHECK(f.state.report.consumed&&f.result.uncertain&&f.counts[L_CONTINUE]==1);
    launch_fresh(&f);f.events[4]=f.events[2];launch_reject(&f);
    CHECK(f.state.report.consumed&&f.counts[L_CONTINUE]==1); /* duplicate exec cannot reauthorize */
    launch_fresh(&f);f.events[3].exec_fd_mask|=1;launch_reject(&f);
    CHECK(!strcmp(f.result.reason,"LAUNCH_EXEC_STATE"));
}
static void test_launch_wait_time_cancel(void) {
    struct launch_fixture f;struct pm_launch_report out;
    launch_fresh(&f);f.events[4].code=7;launch_reject(&f);
    CHECK(f.state.report.disposition==PM_L_EXIT_NONZERO&&f.state.report.code==7&&f.state.report.reaped);
    launch_fresh(&f);f.events[4]=launch_event(PM_L_SIGNAL);launch_reject(&f);
    CHECK(f.state.report.disposition==PM_L_SIGNALED&&f.state.report.signal==SIGTERM);
    launch_fresh(&f);f.events[3]=launch_event(PM_L_EXEC_FAILED);launch_reject(&f);
    CHECK(f.state.report.disposition==PM_L_EXEC_ERROR&&f.state.report.consumed&&!f.state.report.exec_confirmed);
    launch_fresh(&f);f.events[0]=launch_event(PM_L_EXIT);launch_reject(&f);
    CHECK(f.state.report.reaped&&!f.state.report.consumed&&!f.counts[L_RELEASE]);
    launch_fresh(&f);f.event_time=1000+5*PM_NS;
    CHECK(pm_launch_run(&f.state,&f.plan,&out)&&out.reaped); /* exact deadline */
    launch_fresh(&f);f.event_time=1000+5*PM_NS+1;launch_reject(&f);
    CHECK(f.state.report.disposition==PM_L_TIMED_OUT&&!f.counts[L_RELEASE]&&f.state.report.reaped);
    launch_fresh(&f);f.event_time=1000+5*PM_NS+1;f.time_at_event=5;launch_reject(&f);
    CHECK(f.state.report.disposition==PM_L_TIMED_OUT&&f.state.report.exec_confirmed&&f.state.report.reaped);
    launch_fresh(&f);f.event_time=999;launch_reject(&f);CHECK(!strcmp(f.result.reason,"LAUNCH_CLOCK"));
    launch_fresh(&f);f.now=1000+30*PM_NS;CHECK(pm_launch_run(&f.state,&f.plan,&out));
    launch_fresh(&f);f.now=1000+30*PM_NS+1;launch_reject(&f);CHECK(!f.counts[L_SPAWN]);
    launch_fresh(&f);f.ledger.start=UINT64_MAX;f.now=UINT64_MAX;launch_reject(&f);
    CHECK(!f.calls&&!strcmp(f.result.reason,"LAUNCH_TIME_OVERFLOW"));
    launch_fresh(&f);f.cancel_at=1;launch_reject(&f);CHECK(!f.counts[L_SPAWN]);
    launch_fresh(&f);f.cancel_at=4;launch_reject(&f);CHECK(f.counts[L_SPAWN]==1&&!f.counts[L_RELEASE]);
    launch_fresh(&f);f.cancel_if_consumed=true;launch_reject(&f);
    CHECK(f.state.report.consumed&&!f.counts[L_CONTINUE]&&f.state.report.disposition==PM_L_CANCELLED);
    launch_fresh(&f);f.cancel_after_event=true;launch_reject(&f);
    CHECK(f.state.report.disposition==PM_L_CANCELLED&&f.state.report.reaped&&f.state.report.exec_confirmed);
    /* Cancellation observed after a terminal event wins classification while
     * retaining that terminal result; cleanup must not kill a reaped child. */
    CHECK(f.state.report.code==0&&f.state.report.closed);
    launch_fresh(&f);f.ledger.cpu.used=8*PM_NS;f.final_cpu=2*PM_NS;
    CHECK(pm_launch_run(&f.state,&f.plan,&out)&&f.ledger.cpu.used==10*PM_NS);
    launch_fresh(&f);f.ledger.cpu.used=8*PM_NS;f.final_cpu=2*PM_NS+1;launch_reject(&f);
    CHECK(f.result.error==PM_ERROR_CAPACITY&&f.state.report.reaped&&f.state.report.cpu_ns==2*PM_NS+1);
    for(unsigned field=0;field<11;field++) {
        launch_fresh(&f);
        if(field==0) f.events[4].pid++;
        if(field==1) f.events[4].handle++;
        if(field==2) f.events[4].reaped=false;
        if(field==3) f.events[4].code=256;
        if(field==4) f.events[4].signal=SIGTERM;
        if(field==5) f.events[4].exec_error=EIO;
        if(field==6) {f.events[4]=launch_event(PM_L_SIGNAL);f.events[4].signal=0;}
        if(field==7) {f.events[4]=launch_event(PM_L_SIGNAL);f.events[4].signal=65;}
        if(field==8) {f.events[4]=launch_event(PM_L_EXEC_FAILED);f.events[4].code=0;}
        if(field==9) f.events[4]=launch_event((enum pm_launch_event_kind)99);
        if(field==10) f.events[0].cpu_ns=1; /* next event's zero regresses */
        launch_reject(&f);
    }
}
static void test_launch_post_cleanup_guard(void) {
    struct launch_fixture f;struct pm_launch_report out;
    /* Total, not child, deadline applies after the terminal event and cleanup. */
    for(unsigned at=0;at<2;at++) {
        launch_fresh(&f);f.cleanup_time=f.ledger.start+30*PM_NS-(at?0:1);
        CHECK(pm_launch_run(&f.state,&f.plan,&out)&&pm_pending(&f.result));
        CHECK(out.disposition==PM_L_EXIT_ZERO&&out.code==0&&out.reaped&&out.closed&&
            out.consumed&&out.exec_confirmed&&!out.uncertain);
        CHECK(f.state.last==f.cleanup_time);elf_partial(&f.result);
        unsigned calls=f.calls;CHECK(pm_launch_cleanup_once(&f.state)&&f.calls==calls);
        CHECK(f.counts[L_CLEAN]==1&&f.closed[0]==1&&f.closed[20]==1);
    }
    /* Timeout beats simultaneous cancellation; either beats publishing exit0. */
    for(unsigned which=0;which<4;which++) {
        launch_fresh(&f);bool late=which==0||which==3;
        f.cleanup_time=f.ledger.start+30*PM_NS+(late?1:0)-(which==1?1:0);
        f.cancel_during_cleanup=which!=0;
        launch_reject(&f); /* unchanged caller bytes, first error, no retry or promotion */
        CHECK(!strcmp(f.result.reason,late?"LAUNCH_TIMEOUT":"LAUNCH_CANCELLED"));
        CHECK(f.state.report.disposition==(late?PM_L_TIMED_OUT:PM_L_CANCELLED));
        CHECK(f.state.report.reaped&&f.state.report.closed&&f.state.report.code==0&&
            f.state.report.cleanup_status==0&&f.state.report.consumed&&f.result.consumed&&
            f.state.report.exec_confirmed&&!f.state.report.uncertain&&!f.result.uncertain);
        CHECK(!f.ledger.busy&&f.state.last==f.cleanup_time);
        unsigned calls=f.calls;CHECK(pm_launch_cleanup_once(&f.state)&&f.calls==calls);
        CHECK(f.counts[L_CLEAN]==1&&f.closed[0]==1&&f.closed[20]==1);
    }
    /* A prior terminal refusal or cleanup uncertainty keeps its first error and
     * disposition; the publication guard cannot replace it or retry cleanup. */
    for(unsigned which=0;which<3;which++) {
        launch_fresh(&f);f.cleanup_time=f.ledger.start+30*PM_NS+1;f.cancel_during_cleanup=true;
        if(which==0) f.events[4].code=7;
        if(which==1) f.events[4]=launch_event(PM_L_SIGNAL);
        if(which==2) f.cleanup_bad=4;
        launch_reject(&f);
        CHECK(!strcmp(f.result.reason,which==2?"LAUNCH_CLEANUP_UNCERTAIN":"LAUNCH_CHILD_FAILED"));
        CHECK(f.state.report.disposition==(which==0?PM_L_EXIT_NONZERO:
            (which==1?PM_L_SIGNALED:PM_L_EXIT_ZERO)));
        CHECK(f.state.report.code==(which==0?7:0)&&f.state.report.signal==(which==1?SIGTERM:0));
        CHECK(f.state.report.cleanup_status==(which==0?(7<<8):(which==1?SIGTERM:0)));
        CHECK(f.state.report.reaped&&f.state.report.closed==(which!=2)&&
            f.state.report.consumed&&f.result.consumed&&f.state.report.exec_confirmed);
        CHECK(f.state.report.uncertain==(which==2)&&f.result.uncertain==(which==2));
        CHECK(f.ledger.busy==(which==2));
        unsigned calls=f.calls;CHECK(pm_launch_cleanup_once(&f.state)==(which!=2)&&f.calls==calls);
        CHECK(f.counts[L_CLEAN]==1&&f.closed[0]==1&&f.closed[20]==1);
    }
}
static void test_launch_bounds_and_cleanup(void) {
    struct launch_fixture f;struct pm_launch_report out;
    launch_fresh(&f);f.ledger.attempts.used=63;CHECK(pm_launch_run(&f.state,&f.plan,&out)&&f.ledger.attempts.used==64);
    launch_fresh(&f);f.ledger.attempts.used=64;launch_reject(&f);CHECK(!f.counts[L_SPAWN]);
    launch_fresh(&f);CHECK(pm_launch_plan_make(&f.plan,&f.graph,0,&f,&f.elf,&f.candidate,1,63,11,12));
    f.pre.parent_mask=f.plan.parent_mask;CHECK(pm_launch_run(&f.state,&f.plan,&out));
    launch_fresh(&f);CHECK(!pm_launch_plan_make(&f.plan,&f.graph,0,&f,&f.elf,&f.candidate,1,64,11,12));
    uint64_t bytes=PM_L_BYTES-(strlen("TZ=UTC")+1);
    CHECK(pm_launch_text("TZ=UTC","TZ=UTC",&bytes)&&bytes==PM_L_BYTES);
    CHECK(!pm_launch_text("TZ=UTC","TZ=UTC",&bytes)&&bytes==PM_L_BYTES);
    bytes=UINT64_MAX;CHECK(!pm_launch_text("TZ=UTC","TZ=UTC",&bytes)&&bytes==UINT64_MAX);
    /* The128th event can be terminal; a129th event is never polled. */
    launch_fresh(&f);for(size_t i=4;i<127;i++) f.events[i]=launch_event(PM_L_RUNNING);
    f.events[127]=launch_event(PM_L_EXIT);f.event_count=128;
    CHECK(pm_launch_run(&f.state,&f.plan,&out)&&f.counts[L_NEXT]==128);
    launch_fresh(&f);for(size_t i=4;i<128;i++) f.events[i]=launch_event(PM_L_RUNNING);f.event_count=128;
    launch_reject(&f);CHECK(f.counts[L_NEXT]==128&&f.state.events.used==128);
    launch_fresh(&f);for(unsigned bad=1;bad<=10;bad++) {
        launch_fresh(&f);f.cleanup_bad=bad;launch_reject(&f);
        CHECK(f.result.uncertain&&f.state.cleanup_attempted&&f.counts[L_CLEAN]==1);
        unsigned calls=f.calls;CHECK(!pm_launch_cleanup_once(&f.state)&&f.calls==calls);
    }
    launch_fresh(&f);f.cleanup_reentry=true;launch_reject(&f);CHECK(f.counts[L_CLEAN]==1);
    for(unsigned missing=0;missing<10;missing++) {
        launch_fresh(&f);struct pm_launch_ops ops=launch_ops;
        if(missing==0) ops.clock=NULL;
        if(missing==1) ops.cancelled=NULL;
        if(missing==2) ops.precheck=NULL;
        if(missing==3) ops.spawn=NULL;
        if(missing==4) ops.next=NULL;
        if(missing==5) ops.verify_setup=NULL;
        if(missing==6) ops.release=NULL;
        if(missing==7) ops.id_valid=NULL;
        if(missing==8) ops.continue_exec=NULL;
        if(missing==9) ops.cleanup=NULL;
        f.state.ops=&ops;launch_reject(&f);CHECK(!f.calls);
    }
}
/* Slice6 byte streams and durability operations are memory models only. */
struct capture_fixture {
    struct pm_result result;struct pm_capture state;struct pm_graph graph;
    struct pm_graph_candidate candidate;struct pm_elf elf;struct pm_launch_report launch;
    struct pm_sha256 hashes[PM_C_RECORDS+1];uint64_t sizes[PM_C_RECORDS+1];
    unsigned calls,fail_at,fault,created,closes[PM_C_RECORDS+1],publishes,relays,nested_op,mutation;
    uint64_t now,relay_time;bool cancel,reenter,cancel_on_relay,mutate_only;
};
static bool capture_hit(struct capture_fixture *f) {
    CHECK(pm_capture_owner==&f->state&&pm_capture_owner_result==&f->result&&f->state.entered);
    f->calls++;
    bool at=f->calls==f->fail_at;
    if(at&&(f->reenter||f->mutate_only)) {
        CHECK(pm_capture_owner==&f->state&&f->state.entered);
        if(f->mutation==1) f->state.entered=false;
        if(f->mutation==2) {f->state.busy=false;f->state.active=!f->state.active;}
        if(f->mutation==3) f->state.cleanup_attempted=true;
        if(f->mutation==4) f->state.children++;
        if(f->reenter) {
            unsigned calls=f->calls;struct pm_capture_receipt out;
            if(f->nested_op==1) CHECK(!pm_capture_begin(&f->state,f->state.children));
            else CHECK(!pm_capture_finish(&f->state,&out));
            CHECK(f->calls==calls); /* nested call never reaches an adapter */
        }
    }
    return at&&!f->reenter&&!f->mutate_only;
}
static int capture_clock(void *ctx,uint64_t *out) {
    struct capture_fixture *f=ctx;bool fail=capture_hit(f);*out=f->now;
    return fail?-1:0;
}
static int capture_cancel(void *ctx) {
    struct capture_fixture *f=ctx;return capture_hit(f)?2:(int)f->cancel;
}
static int capture_create(void *ctx,unsigned index) {
    struct capture_fixture *f=ctx;if(capture_hit(f)) return -1;
    CHECK(index<=PM_C_RECORDS);pm_sha_init(&f->hashes[index]);f->created++;
    /* Closed descriptor numbers can be reused; only two raw handles coexist. */
    return index==PM_C_RECORDS?7:(int)(5+index%2);
}
static unsigned capture_index(struct capture_fixture *f,int fd) {
    return fd==7?PM_C_RECORDS:(unsigned)(f->state.children*2+(size_t)(fd-5));
}
static ssize_t capture_write(void *ctx,int fd,const unsigned char *p,size_t n) {
    struct capture_fixture *f=ctx;bool fail=capture_hit(f);unsigned i=capture_index(f,fd);
    if(fail) {errno=ENOSPC;return f->fault==1?-1:(ssize_t)n+(f->fault==2?-1:1);}
    CHECK(pm_sha_update(&f->hashes[i],p,n));f->sizes[i]+=n;return (ssize_t)n;
}
static int capture_sync(void *ctx,int fd) {(void)fd;return capture_hit(ctx)?-1:0;}
static int capture_close(void *ctx,int fd) {
    struct capture_fixture *f=ctx;unsigned i=capture_index(f,fd);
    CHECK(++f->closes[i]==1);return capture_hit(f)?-1:0;
}
static ssize_t capture_readback(void *ctx,unsigned i,struct pm_capture_receipt *out) {
    struct capture_fixture *f=ctx;bool fail=capture_hit(f);
    out->bytes=f->sizes[i];pm_sha_finish(&f->hashes[i],out->digest);
    if(fail&&f->fault==3) {out->digest[0]^=1;return sizeof(*out);}
    return fail?(f->fault==1?-1:(ssize_t)sizeof(*out)-1):(ssize_t)sizeof(*out);
}
static int capture_publish(void *ctx,const unsigned char digest[32]) {
    struct capture_fixture *f=ctx;CHECK(!memcmp(digest,f->state.seal.digest,32));
    f->publishes++;return capture_hit(f)?(f->fault==1?-1:1):0;
}
static ssize_t capture_relay(void *ctx,const struct pm_capture_receipt *in,struct pm_capture_receipt *out) {
    struct capture_fixture *f=ctx;f->relays++;*out=*in;bool fail=capture_hit(f);
    if(f->relay_time) f->now=f->relay_time;
    if(f->cancel_on_relay) f->cancel=true;
    if(fail&&f->fault==3) {out->bytes++;return sizeof(*out);}
    return fail?(f->fault==1?-1:(ssize_t)sizeof(*out)-1):(ssize_t)sizeof(*out);
}
static int capture_decode(void *ctx,size_t node,const struct pm_capture_receipt *raw,const struct pm_elf *elf) {
    struct capture_fixture *f=ctx;CHECK(node<f->graph.node_count&&elf==&f->elf&&raw->bytes==3);
    return capture_hit(f)?-1:0; /* synthetic acceptance, NOT a GNU readelf decoder */
}
static int capture_final(void *ctx,const struct pm_graph *graph) {
    struct capture_fixture *f=ctx;CHECK(graph==&f->graph);return capture_hit(f)?-1:0;
}
static const struct pm_capture_ops capture_ops={capture_clock,capture_cancel,capture_create,capture_write,
    capture_sync,capture_close,capture_readback,capture_publish,capture_relay,capture_decode,capture_final};
static void capture_fresh(struct capture_fixture *f) {
    CHECK(pm_capture_owner==NULL&&pm_capture_owner_result==NULL); /* every prior exit released its guard */
    memset(f,0,sizeof(*f));pm_result_init(&f->result);f->now=1000;
    f->elf.parsed=true;f->candidate.elf=&f->elf;f->candidate.digest_valid=true;
    f->candidate.object.identity=fabricated(3);strcpy(f->candidate.object.canonical,"/usr/bin/python3.12");
    f->graph.built=true;f->graph.node_count=1;f->graph.nodes[0]=(struct pm_graph_node){&f->candidate,2};
    f->launch=(struct pm_launch_report){.disposition=PM_L_EXIT_ZERO,.reaped=true,.closed=true,
        .consumed=true,.exec_confirmed=true,.pid=1234,.handle=20};
}
static bool capture_drive(struct capture_fixture *f,struct pm_capture_receipt *out) {
    return pm_capture_init(&f->state,&f->result,&capture_ops,f,&f->graph,1000,0)&&
        pm_capture_begin(&f->state,0)&&pm_capture_frame(&f->state,0,0,(const unsigned char *)"a",1,false,false)&&
        pm_capture_frame(&f->state,1,1,NULL,0,true,false)&&
        pm_capture_frame(&f->state,2,0,(const unsigned char *)"bc",2,true,false)&&
        pm_capture_end(&f->state,&f->launch)&&pm_capture_finish(&f->state,out);
}
static void capture_refused(struct capture_fixture *f) {
    CHECK(f->result.state==PM_RESULT_REFUSED);elf_partial(&f->result);
    const char *first=f->result.reason;unsigned calls=f->calls;struct pm_capture_receipt out;
    CHECK(!pm_capture_finish(&f->state,&out)&&f->calls==calls&&f->result.reason==first);
    (void)pm_capture_cleanup_once(&f->state);calls=f->calls;
    (void)pm_capture_cleanup_once(&f->state);CHECK(f->calls==calls&&f->result.reason==first);
    CHECK(f->publishes<=1&&f->relays<=1);
    for(unsigned i=0;i<PM_C_RECORDS;i++) {
        CHECK(f->closes[i]==(f->state.streams[i].open?1U:0U));
        if(f->state.streams[i].open) CHECK(f->state.streams[i].closed);
    }
    CHECK(f->closes[PM_C_RECORDS]<=1&&!f->state.manifest_open);
    CHECK(!f->state.entered&&!f->state.busy&&pm_capture_owner==NULL&&pm_capture_owner_result==NULL);
}
static void test_capture_sha256(void) {
    struct pm_sha256 s;unsigned char digest[32];
    static const unsigned char empty[32]={0xe3,0xb0,0xc4,0x42,0x98,0xfc,0x1c,0x14,0x9a,0xfb,0xf4,0xc8,0x99,0x6f,0xb9,0x24,
        0x27,0xae,0x41,0xe4,0x64,0x9b,0x93,0x4c,0xa4,0x95,0x99,0x1b,0x78,0x52,0xb8,0x55};
    static const unsigned char abc[32]={0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad};
    pm_sha_init(&s);pm_sha_finish(&s,digest);CHECK(!memcmp(digest,empty,32));
    CHECK(pm_sha_update(&s,(const unsigned char *)"a",1)&&pm_sha_update(&s,(const unsigned char *)"bc",2));
    pm_sha_finish(&s,digest);CHECK(!memcmp(digest,abc,32));
    static const unsigned char long_hash[32]={0x24,0x8d,0x6a,0x61,0xd2,0x06,0x38,0xb8,0xe5,0xc0,0x26,0x93,0x0c,0x3e,0x60,0x39,
        0xa3,0x3c,0xe4,0x59,0x64,0xff,0x21,0x67,0xf6,0xec,0xed,0xd4,0x19,0xdb,0x06,0xc1};
    pm_sha_init(&s);CHECK(pm_sha_update(&s,(const unsigned char *)"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",56));
    pm_sha_finish(&s,digest);CHECK(!memcmp(digest,long_hash,32));
    s.bytes=UINT64_MAX/8;CHECK(!pm_sha_update(&s,(const unsigned char *)"x",1));
}
static void test_capture_transaction_and_faults(void) {
    struct capture_fixture f;struct pm_capture_receipt out,prior;
    capture_fresh(&f);CHECK(capture_drive(&f,&out));unsigned baseline=f.calls;
    CHECK(f.result.complete&&!f.result.admission&&!f.result.qualified&&!f.result.assumptions_verified&&
        !f.result.production_executed&&f.state.published&&f.state.finished&&f.result.consumed);
    CHECK(f.state.raw.used==3&&f.publishes==1&&f.relays==1&&f.closes[0]==1&&f.closes[1]==1&&f.closes[128]==1);
    for(unsigned at=1;at<=baseline;at++) for(unsigned fault=1;fault<=3;fault++) {
        capture_fresh(&f);f.fail_at=at;f.fault=fault;memset(&out,0xa5,sizeof(out));prior=out;
        CHECK(!capture_drive(&f,&out)&&!memcmp(&out,&prior,sizeof(out)));capture_refused(&f);
    }
    for(unsigned at=1;at<=baseline;at++) {
        capture_fresh(&f);f.fail_at=at;f.reenter=true;
        CHECK(!capture_drive(&f,&out));capture_refused(&f);
    }
}
static void test_capture_frames_and_bounds(void) {
    struct capture_fixture f;unsigned char bytes[65536]={0};
    for(unsigned bad=0;bad<8;bad++) {
        capture_fresh(&f);CHECK(pm_capture_init(&f.state,&f.result,&capture_ops,&f,&f.graph,1000,0));
        CHECK(pm_capture_begin(&f.state,0));
        if(bad==0) CHECK(!pm_capture_frame(&f.state,1,0,bytes,1,false,false));
        if(bad==1) CHECK(!pm_capture_frame(&f.state,0,2,bytes,1,false,false));
        if(bad==2) CHECK(!pm_capture_frame(&f.state,0,0,NULL,1,false,false));
        if(bad==3) CHECK(!pm_capture_frame(&f.state,0,0,bytes,65537,false,false));
        if(bad==4) CHECK(!pm_capture_frame(&f.state,0,0,bytes,0,false,false));
        if(bad==5) CHECK(!pm_capture_frame(&f.state,0,0,bytes,1,false,true));
        if(bad==6) {
            CHECK(pm_capture_frame(&f.state,0,0,NULL,0,true,false));
            CHECK(!pm_capture_frame(&f.state,1,0,bytes,1,false,false));
        }
        if(bad==7) CHECK(!pm_capture_end(&f.state,&f.launch));
        capture_refused(&f);
    }
    for(unsigned stream=0;stream<2;stream++) {
        capture_fresh(&f);CHECK(pm_capture_init(&f.state,&f.result,&capture_ops,&f,&f.graph,1000,0));
        CHECK(pm_capture_begin(&f.state,0));unsigned chunks=stream?1:16;
        for(unsigned i=0;i<chunks;i++) CHECK(pm_capture_frame(&f.state,i,stream,bytes,sizeof(bytes),false,false));
        CHECK(!pm_capture_frame(&f.state,chunks,stream,bytes,1,false,false));capture_refused(&f);
    }
    for(unsigned cap=0;cap<5;cap++) {
        capture_fresh(&f);CHECK(pm_capture_init(&f.state,&f.result,&capture_ops,&f,&f.graph,1000,0));
        CHECK(pm_capture_begin(&f.state,0));
        struct pm_counter *counter=cap==0?&f.state.raw:(cap==1?&f.state.storage:
            (cap==2?&f.state.events:(cap==3?&f.state.metadata:&f.state.files)));
        counter->used=counter->limit-1;CHECK(pm_counter_charge(&f.result,counter,1));
        CHECK(!pm_counter_charge(&f.result,counter,1));capture_refused(&f);
    }
}
static void test_capture_time_cancel_retention(void) {
    struct capture_fixture f;struct pm_capture_receipt out;
    capture_fresh(&f);f.now=1000+30*PM_NS;CHECK(capture_drive(&f,&out));
    capture_fresh(&f);f.now=1000+30*PM_NS+1;CHECK(!capture_drive(&f,&out));capture_refused(&f);
    capture_fresh(&f);f.cancel=true;CHECK(!capture_drive(&f,&out));capture_refused(&f);
    capture_fresh(&f);f.now=999;CHECK(!capture_drive(&f,&out));capture_refused(&f);
    capture_fresh(&f);CHECK(pm_capture_init(&f.state,&f.result,&capture_ops,&f,&f.graph,1000,0));
    CHECK(pm_capture_begin(&f.state,0));f.launch.uncertain=true;
    CHECK(!pm_capture_end(&f.state,&f.launch));CHECK(f.result.uncertain&&f.result.consumed&&f.result.reaped);
    capture_refused(&f);
    /* An abandoned context is never resumed/adopted/reset by init. */
    capture_fresh(&f);CHECK(pm_capture_init(&f.state,&f.result,&capture_ops,&f,&f.graph,1000,0));
    CHECK(pm_capture_begin(&f.state,0));unsigned calls=f.calls;
    CHECK(!pm_capture_init(&f.state,&f.result,&capture_ops,&f,&f.graph,1000,0)&&f.calls==calls);
    capture_refused(&f);
    for(unsigned late=0;late<3;late++) {
        capture_fresh(&f);f.relay_time=1000+30*PM_NS+(late==2?1:0)-(late==0?1:0);
        CHECK(capture_drive(&f,&out)==(late!=2));
        CHECK(f.state.published&&f.relays==1&&f.closes[128]==1);
        if(late==2) capture_refused(&f);
    }
    capture_fresh(&f);f.cancel_on_relay=true;CHECK(!capture_drive(&f,&out));
    CHECK(f.state.published&&!f.result.complete);capture_refused(&f);
    capture_fresh(&f);CHECK(pm_capture_init(&f.state,&f.result,&capture_ops,&f,&f.graph,1000,0));
    CHECK(pm_capture_begin(&f.state,0));CHECK(!pm_capture_frame(&f.state,1,0,NULL,0,true,false));
    const char *first=f.result.reason;f.launch.uncertain=true;
    CHECK(!pm_capture_end(&f.state,&f.launch)&&f.result.reason==first&&f.result.uncertain&&f.result.consumed);
    capture_refused(&f);
    capture_fresh(&f);CHECK(pm_capture_init(&f.state,&f.result,&capture_ops,&f,&f.graph,1000,0));
    CHECK(pm_capture_begin(&f.state,0));CHECK(!pm_capture_frame(&f.state,1,0,NULL,0,true,false));
    first=f.result.reason;f.fail_at=f.calls+1;
    CHECK(!pm_capture_cleanup_once(&f.state)&&f.result.uncertain&&f.result.reason==first);
    calls=f.calls;CHECK(!pm_capture_cleanup_once(&f.state)&&f.calls==calls);
    CHECK(f.closes[0]==1&&f.closes[1]==1);capture_refused(&f);
}
static void test_capture_multiple_children(void) {
    struct capture_fixture f;struct pm_capture_receipt out;
    capture_fresh(&f);f.graph.node_count=64;
    for(size_t i=1;i<64;i++) f.graph.nodes[i]=f.graph.nodes[0]; /* fabricated observation slots */
    CHECK(pm_capture_init(&f.state,&f.result,&capture_ops,&f,&f.graph,1000,0));
    for(size_t i=0;i<64;i++) {
        CHECK(pm_capture_begin(&f.state,i));
        CHECK(pm_capture_frame(&f.state,i*2,0,(const unsigned char *)"abc",3,true,false));
        CHECK(pm_capture_frame(&f.state,i*2+1,1,NULL,0,true,false));
        CHECK(pm_capture_end(&f.state,&f.launch));
    }
    CHECK(pm_capture_finish(&f.state,&out)&&f.state.files.used==129);
    for(size_t i=0;i<=128;i++) CHECK(f.closes[i]==1);
}
static void capture_prepare(struct capture_fixture *f,unsigned operation) {
    capture_fresh(f);
    if(operation==0) return; /* init will be the operation under review */
    CHECK(pm_capture_init(&f->state,&f->result,&capture_ops,f,&f->graph,1000,0));
    if(operation==1) return;
    CHECK(pm_capture_begin(&f->state,0));
    if(operation==2) return;
    CHECK(pm_capture_frame(&f->state,0,0,(const unsigned char *)"abc",3,true,false));
    CHECK(pm_capture_frame(&f->state,1,1,NULL,0,true,false));
    if(operation==3) return;
    CHECK(pm_capture_end(&f->state,&f->launch));
}
static void test_capture_cleanup_terminal(void) {
    struct capture_fixture f;struct pm_capture_receipt out,prior;
    for(unsigned stage=0;stage<4;stage++) for(unsigned operation=0;operation<6;operation++) {
        capture_prepare(&f,stage==0?1:(stage==1?2:4));
        if(stage==2) { /* cleanup between otherwise valid consecutive children */
            f.graph.node_count=2;f.graph.nodes[1]=f.graph.nodes[0];
        }
        CHECK(pm_capture_cleanup_once(&f.state)&&f.state.cleanup_attempted);
        unsigned calls=f.calls,created=f.created;uint64_t files=f.state.files.used,raw=f.state.raw.used;
        memset(&out,0xa5,sizeof(out));memcpy(&prior,&out,sizeof(prior));
        CHECK(pm_pending(&f.result)); /* each operation is first after cleanup */
        if(operation==0) CHECK(!pm_capture_begin(&f.state,f.state.children));
        if(operation==1) CHECK(!pm_capture_frame(&f.state,f.state.sequence,0,(const unsigned char *)"x",1,false,false));
        if(operation==2) CHECK(!pm_capture_end(&f.state,&f.launch));
        if(operation==3) CHECK(!pm_capture_finish(&f.state,&out));
        if(operation==4) CHECK(!pm_capture_guard(&f.state));
        if(operation==5) CHECK(!pm_capture_init(&f.state,&f.result,&capture_ops,&f,&f.graph,1000,0));
        CHECK(!memcmp(&out,&prior,sizeof(out)));
        const char *first=f.result.reason;CHECK(!strcmp(first,"CAPTURE_TERMINAL"));
        CHECK(f.calls==calls&&f.created==created&&!f.publishes&&f.result.reason==first);
        CHECK(f.state.files.used==files&&f.state.raw.used==raw&&!f.state.busy&&!f.state.entered);
        CHECK(pm_capture_owner==NULL&&pm_capture_cleanup_once(&f.state)&&f.calls==calls);
        /* Evidence-only merge remains available; it never reopens capture. */
        f.launch.uncertain=true;f.launch.cleanup_status=7<<8;
        CHECK(pm_capture_merge_launch(&f.state,&f.launch));
        CHECK(f.calls==calls&&f.result.reason==first&&f.result.uncertain&&f.result.consumed&&f.result.reaped);
        CHECK(f.result.wait_status==(7<<8));elf_partial(&f.result);
        CHECK(!pm_capture_cleanup_once(&f.state)&&f.calls==calls);
        for(unsigned i=0;i<PM_C_RECORDS;i++) CHECK(f.closes[i]==(f.state.streams[i].open?1U:0U));
        capture_refused(&f);
    }
}
static void test_capture_clock_cancel_reentry(void) {
    struct capture_fixture f;struct pm_capture_receipt out,prior;
    for(unsigned operation=0;operation<5;operation++) for(unsigned cancel=0;cancel<2;cancel++)
    for(unsigned nested=1;nested<=2;nested++) for(unsigned mutation=0;mutation<=4;mutation++) {
        capture_prepare(&f,operation);unsigned created=f.created,publishes=f.publishes;
        size_t children=f.state.children;
        f.fail_at=f.calls+1+cancel;f.reenter=true;f.nested_op=nested;f.mutation=mutation;
        memset(&out,0xa5,sizeof(out));memcpy(&prior,&out,sizeof(prior));
        if(operation==0) CHECK(!pm_capture_init(&f.state,&f.result,&capture_ops,&f,&f.graph,1000,0));
        if(operation==1) CHECK(!pm_capture_begin(&f.state,0));
        if(operation==2) CHECK(!pm_capture_frame(&f.state,0,0,(const unsigned char *)"abc",3,true,false));
        if(operation==3) CHECK(!pm_capture_end(&f.state,&f.launch));
        if(operation==4) CHECK(!pm_capture_finish(&f.state,&out));
        CHECK(!memcmp(&out,&prior,sizeof(out))&&f.created==created&&f.publishes==publishes);
        CHECK(f.state.children==children&&f.state.poisoned&&!f.state.entered&&!f.state.busy&&pm_capture_owner==NULL);
        CHECK(!strcmp(f.result.reason,"CAPTURE_REENTRY"));
        unsigned calls=f.calls;
        CHECK(!pm_capture_begin(&f.state,f.state.children)&&!pm_capture_finish(&f.state,&out)&&f.calls==calls);
        const char *first=f.result.reason;f.launch.uncertain=true;
        (void)pm_capture_merge_launch(&f.state,&f.launch);
        CHECK(f.calls==calls&&f.result.reason==first&&f.result.consumed&&f.result.uncertain&&f.result.reaped);
        capture_refused(&f);
        for(unsigned i=0;i<PM_C_RECORDS;i++) CHECK(f.closes[i]==(f.state.streams[i].open?1U:0U));
    }
    /* A callback that only mutates state also poisons the outer operation;
     * no incidental adapter error is needed for refusal. */
    for(unsigned operation=1;operation<=4;operation+=3) for(unsigned cancel=0;cancel<2;cancel++)
    for(unsigned mutation=1;mutation<=4;mutation++) {
        capture_prepare(&f,operation);unsigned created=f.created,publishes=f.publishes;
        f.fail_at=f.calls+1+cancel;f.mutate_only=true;f.mutation=mutation;
        if(operation==1) CHECK(!pm_capture_begin(&f.state,0));
        else CHECK(!pm_capture_finish(&f.state,&out));
        CHECK(!strcmp(f.result.reason,"CAPTURE_CALLBACK_STATE")&&f.state.poisoned);
        CHECK(f.created==created&&f.publishes==publishes&&!f.state.entered&&!f.state.busy&&pm_capture_owner==NULL);
        capture_refused(&f);
    }
}
/* Decoder fixtures are fabricated ASCII, never tool captures. snprintf below
 * constructs only these in-memory fixtures; decoder itself calls no adapters. */
struct rd_fixture {
    struct pm_result result;struct pm_rd_state state;enum pm_rd_kind kind;
    char bytes[PM_RD_BYTES+1];size_t size;
    struct pm_elf_rendered out,prior;unsigned char digest[32],prior_digest[32];
};
static void rd_fresh(struct rd_fixture *f) {memset(f,0,sizeof(*f));pm_result_init(&f->result);}
static void rd_append(struct rd_fixture *f,const char *format,...) {
    va_list args;va_start(args,format);size_t left=sizeof(f->bytes)-f->size;
    int n=vsnprintf(f->bytes+f->size,left,format,args);va_end(args);
    CHECK(n>=0&&(size_t)n<left);f->size+=(size_t)n;
}
static void rd_header(struct rd_fixture *f,enum pm_rd_kind kind,size_t programs,size_t sections) {
    f->kind=kind;
    rd_append(f,"ELF Header:\n  Magic:   7f 45 4c 46 02 01 01 00 00 00 00 00 00 00 00 00 \n"
        "  Class:                             ELF64\n"
        "  Data:                              2's complement, little endian\n"
        "  Version:                           1 (current)\n"
        "  OS/ABI:                            UNIX - System V\n"
        "  ABI Version:                       0\n"
        "  Type:                              %s\n"
        "  Machine:                           Advanced Micro Devices X86-64\n"
        "  Version:                           0x1\n"
        "  Entry point address:               0x400100\n"
        "  Start of program headers:          %u (bytes into file)\n"
        "  Start of section headers:          %u (bytes into file)\n"
        "  Flags:                             0x0\n"
        "  Size of this header:               64 (bytes)\n"
        "  Size of program headers:           %u (bytes)\n"
        "  Number of program headers:         %zu\n"
        "  Size of section headers:           %u (bytes)\n"
        "  Number of section headers:         %zu\n"
        "  Section header string table index: %u\n",
        kind==PM_RD_EXEC?"EXEC (Executable file)":(kind==PM_RD_DYN?"DYN (Shared object file)":"DYN (Position-Independent Executable file)"),
        programs?64U:0U,sections?32768U:0U,programs?56U:0U,programs,sections?64U:0U,sections,sections?1U:0U);
}
static void rd_program_heading(struct rd_fixture *f) {
    rd_append(f,"\nProgram Headers:\n  Type           Offset   VirtAddr           PhysAddr           FileSiz  MemSiz   Flg Align\n");
}
static void rd_program(struct rd_fixture *f,uint32_t type,uint64_t offset,uint64_t va,
    uint64_t size,const char *flags,const char *align) {
    CHECK(pm_elf_ph_name(type)&&strlen(flags)==3);
    rd_append(f,"  %-14s 0x%06" PRIx64 " 0x%016" PRIx64 " 0x%016" PRIx64 " 0x%06" PRIx64 " 0x%06" PRIx64 " %s %s\n",
        pm_elf_ph_name(type),offset,va,va,size,size,flags,align);
}
static void rd_dynamic_heading(struct rd_fixture *f,size_t count) {
    rd_append(f,"\nDynamic section at offset 0x200 contains %zu %s:\n  Tag        Type                         Name/Value\n",
        count,count==1?"entry":"entries");
}
static void rd_dynamic(struct rd_fixture *f,uint64_t tag,const char *body) {
    const char *name=pm_elf_dyn_name(tag);CHECK(name&&strlen(name)<=19);
    rd_append(f," 0x%016" PRIx64 " (%s)%*s%s\n",tag,name,(int)(19-strlen(name)),"",body);
}
static void rd_minimum(struct rd_fixture *f) {
    rd_fresh(f);rd_header(f,PM_RD_EXEC,0,0);
    rd_append(f,"\nThere are no program headers in this file.\n\nThere is no dynamic section in this file.\n");
}
static void rd_full(struct rd_fixture *f,enum pm_rd_kind kind,size_t needed,bool mapping) {
    rd_fresh(f);rd_header(f,kind,3,mapping?4:0);rd_program_heading(f);
    rd_program(f,1,0,0x400000,1024,"RWE","0x1000");
    rd_program(f,3,320,0x400140,13,"R  ","0x1");
    rd_append(f,"      [Requesting program interpreter: /lib64/ld.so]\n");
    size_t count=needed+3+(kind==PM_RD_PIE?1:0);
    rd_program(f,2,512,0x400200,count*16,"RW ","0x8");
    if(mapping) rd_append(f,"\n Section to Segment mapping:\n  Segment Sections...\n"
        "   00     .interp .dynamic \n   01     .interp \n   02     .dynamic \n");
    rd_dynamic_heading(f,count);
    for(size_t i=0;i<needed;i++) rd_dynamic(f,1,"Shared library: [libc.so.6]");
    rd_dynamic(f,5,"0x400300");rd_dynamic(f,10,"11 (bytes)");
    if(kind==PM_RD_PIE) rd_dynamic(f,0x6ffffffb,"Flags: NOW PIE");
    rd_dynamic(f,0,"0x0");
}
static void rd_custom_dynamic(struct rd_fixture *f,const uint64_t *tags,const char *const *bodies,size_t count) {
    rd_fresh(f);rd_header(f,PM_RD_EXEC,1,0);rd_program_heading(f);
    rd_program(f,2,512,0x400200,count*16,"RW ","0x8");rd_dynamic_heading(f,count);
    for(size_t i=0;i<count;i++) rd_dynamic(f,tags[i],bodies[i]);
}
static void rd_replace(struct rd_fixture *f,const char *old,const char *replacement) {
    char *at=strstr(f->bytes,old);CHECK(at);size_t offset=(size_t)(at-f->bytes),a=strlen(old),b=strlen(replacement);
    CHECK(b<=sizeof(f->bytes)-1-(f->size-a));
    memmove(at+b,at+a,f->size-offset-a+1);memcpy(at,replacement,b);f->size=f->size-a+b;
}
static void rd_digest(const void *bytes,size_t n,unsigned char out[32]) {
    struct pm_sha256 hash;pm_sha_init(&hash);CHECK(pm_sha_update(&hash,bytes,n));pm_sha_finish(&hash,out);
}
static bool rd_decode(struct rd_fixture *f) {
    return pm_readelf_decode(&f->result,&f->state,(const unsigned char *)f->bytes,f->size,f->kind,&f->out,f->digest);
}
static void rd_reject(struct rd_fixture *f) {
    unsigned char before[32],after[32];rd_digest(f->bytes,f->size,before);
    memset(&f->out,0xa5,sizeof(f->out));memcpy(&f->prior,&f->out,sizeof(f->out));
    memset(f->digest,0x5a,32);memcpy(f->prior_digest,f->digest,32);
    CHECK(!rd_decode(f)&&!memcmp(&f->out,&f->prior,sizeof(f->out))&&!memcmp(f->digest,f->prior_digest,32));
    CHECK(f->result.state==PM_RESULT_REFUSED&&!f->state.busy);elf_partial(&f->result);
    rd_digest(f->bytes,f->size,after);CHECK(!memcmp(before,after,32));
    const char *first=f->result.reason;struct pm_rd_state saved;memcpy(&saved,&f->state,sizeof(saved));
    CHECK(!rd_decode(f)&&f->result.reason==first&&!memcmp(&saved,&f->state,sizeof(saved)));
}
static void test_readelf_decoder_valid(void) {
    struct rd_fixture f;
    rd_minimum(&f);CHECK(rd_decode(&f)&&f.out.header_count==1&&!f.out.program_count&&!f.out.dynamic_count);
    CHECK(f.state.bytes.used==f.size&&!f.state.busy&&f.state.started);elf_partial(&f.result);
    for(unsigned kind=PM_RD_EXEC;kind<=PM_RD_PIE;kind++) for(unsigned map=0;map<2;map++) {
        rd_full(&f,(enum pm_rd_kind)kind,2,map!=0);CHECK(rd_decode(&f));
        CHECK(f.out.program_count==3&&f.out.interp_count==1&&f.out.dynamic_count==(kind==PM_RD_PIE?6U:5U));
        CHECK(pm_elf_text_equal(f.out.dynamic[0].string,"libc.so.6")&&pm_elf_text_equal(f.out.dynamic[1].string,"libc.so.6"));
        CHECK(pm_elf_text_equal(f.out.header[PM_E_TYPE],kind==PM_RD_EXEC?"EXEC":"DYN"));elf_partial(&f.result);
    }
    /* Same fabricated bytes also agree with the independent raw ELF model. */
    struct elf_fixture raw;struct pm_elf parsed;elf_fresh(&raw,2);
    CHECK(pm_elf_parse(&raw.result,&raw.input,false,&parsed));
    rd_full(&f,PM_RD_EXEC,1,false);CHECK(rd_decode(&f));
    CHECK(pm_elf_compare_records(&raw.result,&parsed,&f.out));
    rd_full(&f,PM_RD_DYN,0,false);CHECK(rd_decode(&f)); /* minimum dynamic table */
    rd_full(&f,PM_RD_EXEC,1,false);
    rd_replace(&f,"7f 45 4c 46 02 01 01 00","7f 45 4c 46 02 01 01 03");
    rd_replace(&f,"UNIX - System V","UNIX - GNU");CHECK(rd_decode(&f));
    const uint64_t tags[]={5,10,1,14,2,3,4,6,7,8,9,11,12,13,17,18,19,20,21,23,24,25,26,27,28,30,32,33,35,36,37,
        0x6ffffef5,0x6ffffff0,0x6ffffff9,0x6ffffffa,0x6ffffffb,0x6ffffffc,0x6ffffffd,0x6ffffffe,0x6fffffff,0};
    const char *bodies[]={"0x400300","11 (bytes)","Shared library: [liba.so]","Library soname: [libb.so]",
        "24 (bytes)","0x0","0x0","0x0","0x0","24 (bytes)","24 (bytes)","24 (bytes)","0x0","0x0",
        "0x0","16 (bytes)","16 (bytes)","RELA","0x0","0x0","0x0","0x0","0x0","8 (bytes)","8 (bytes)",
        "BIND_NOW STATIC_TLS","0x0","8 (bytes)","8 (bytes)","0x0","8 (bytes)","0x0","0x0","1","1",
        "Flags: NOW","0x0","1","0x0","1","0x0"};
    CHECK(sizeof(tags)/sizeof(tags[0])==sizeof(bodies)/sizeof(bodies[0]));
    rd_custom_dynamic(&f,tags,bodies,sizeof(tags)/sizeof(tags[0]));CHECK(rd_decode(&f));
    CHECK(pm_elf_text_equal(f.out.dynamic[17].value,"7")&&pm_elf_text_equal(f.out.dynamic[25].value,"24"));
    for(unsigned variant=0;variant<4;variant++) {
        const uint64_t flag_tags[]={5,10,30,0};
        const char *const flags[]={"","BIND_NOW","STATIC_TLS","BIND_NOW STATIC_TLS"};
        const char *flag_bodies[]={"0x400300","11 (bytes)",flags[variant],"0x0"};
        rd_custom_dynamic(&f,flag_tags,flag_bodies,4);CHECK(rd_decode(&f));
    }
}
static void test_readelf_decoder_bytes_and_lines(void) {
    struct rd_fixture f;
    for(unsigned bad=0;bad<10;bad++) {
        rd_full(&f,PM_RD_EXEC,1,false);
        if(bad<5) f.bytes[12]=(char)(bad==0?0:bad==1?128:bad==2?'\r':bad==3?'\t':127);
        if(bad==5) f.size--;
        if(bad==6) rd_append(&f,"\n");
        if(bad==7) rd_append(&f,"extra\n");
        if(bad==8) rd_replace(&f,"ELF Header:","En-tete ELF:");
        if(bad==9) rd_replace(&f,"ELF Header:\n","ELF Header:\n\n");
        rd_reject(&f);
    }
    rd_full(&f,PM_RD_EXEC,1,false);size_t size=f.size;
    /* Every proper prefix, including complete-line cuts, refuses atomically. */
    for(size_t n=1;n<size;n++) {
        f.size=n;pm_result_init(&f.result);memset(&f.state,0,sizeof(f.state));rd_reject(&f);
    }
}
static void test_readelf_decoder_header_program_rejections(void) {
    struct rd_fixture f;
    const char *old[]={"ELF Header:","ELF64","2's complement, little endian","1 (current)",
        "UNIX - System V","Executable file","Advanced Micro Devices X86-64",
        "64 (bytes into file)","64 (bytes)","56 (bytes)","program headers:         3",
        "0x000000 0x0000000000400000","RWE","0x1000","/lib64/ld.so","0x000140"};
    const char *bad[]={"ELF Header:\nELF Header:","ELF32","2's complement, big endian","2 (current)",
        "UNIX - Solaris","Unknown file","AArch64",
        "064 (bytes into file)","65 (bytes)","57 (bytes)","program headers:         2",
        "0x0000000 0x0000000000400000","RWX","0x01000","/lib64/../ld.so","0X000140"};
    for(size_t i=0;i<sizeof(old)/sizeof(old[0]);i++) {
        rd_full(&f,PM_RD_EXEC,1,false);rd_replace(&f,old[i],bad[i]);rd_reject(&f);
    }
    rd_full(&f,PM_RD_EXEC,1,false);rd_replace(&f,"  LOAD          ","  UNKNOWN       ");rd_reject(&f);
    rd_full(&f,PM_RD_EXEC,1,false);rd_replace(&f,"  INTERP        ","  DYNAMIC       ");rd_reject(&f);
    rd_full(&f,PM_RD_EXEC,1,false);rd_replace(&f,"  Class:                             ELF64\n","");rd_reject(&f);
    rd_full(&f,PM_RD_EXEC,1,false);rd_replace(&f,"  Data:                              2's complement, little endian",
        "  Machine:                           Advanced Micro Devices X86-64");rd_reject(&f);
    rd_minimum(&f);f.kind=PM_RD_DYN;rd_reject(&f);
    rd_full(&f,PM_RD_EXEC,1,false);rd_replace(&f,"7f 45 4c 46 02 01 01 00","7f 45 4c 46 02 01 01 03");rd_reject(&f);
    const char *numeric[]={"0x","0X400100","0x0400100","0x40010G","0x10000000000000000"};
    for(size_t i=0;i<sizeof(numeric)/sizeof(numeric[0]);i++) {
        rd_full(&f,PM_RD_EXEC,1,false);rd_replace(&f,"0x400100",numeric[i]);rd_reject(&f);
    }
    for(unsigned type=1;type<=4;type++) {
        if(type==3) continue;
        rd_fresh(&f);rd_header(&f,PM_RD_EXEC,2,0);rd_program_heading(&f);
        rd_program(&f,type,512,0x400200,64,"R  ","0x8");
        rd_program(&f,type,512,0x400200,64,"R  ","0x8");
        rd_append(&f,"\nThere is no dynamic section in this file.\n");rd_reject(&f);
    }
}
static void test_readelf_decoder_dynamic_and_mapping_rejections(void) {
    struct rd_fixture f;
    const char *old[]={"contains 4 entries:","0x200 contains","(NEEDED)","0x0000000000000001",
        "Shared library: [libc.so.6]","11 (bytes)","(NULL)","0x400300","  Tag        Type",
        "   01     .interp ",".interp .dynamic ",".dynamic \n   01"," Section to Segment mapping:"};
    const char *bad[]={"contains 04 entries:","0x0200 contains","(RPATH)","0x0000000000000002",
        "Shared library: [libc/so.6]","+11 (bytes)","(DEBUG)","0x0400300","  Tag        Unknown",
        "   00     .interp ",".interp .interp ",".dynamic  \n   01"," Section to Segment mapping:\n Section to Segment mapping:"};
    for(size_t i=0;i<sizeof(old)/sizeof(old[0]);i++) {
        rd_full(&f,PM_RD_EXEC,1,true);rd_replace(&f,old[i],bad[i]);rd_reject(&f);
    }
    rd_full(&f,PM_RD_EXEC,1,false);rd_replace(&f,"(STRTAB)","(NEEDED)");rd_reject(&f);
    rd_full(&f,PM_RD_EXEC,1,false);rd_replace(&f,"(STRTAB)","(STRSZ)");rd_reject(&f);
    rd_full(&f,PM_RD_EXEC,1,false);rd_replace(&f,"(bytes)","(octets)");rd_reject(&f);
    rd_full(&f,PM_RD_PIE,1,false);rd_replace(&f,"Flags: NOW PIE","Flags: PIE NOW");rd_reject(&f);
    rd_full(&f,PM_RD_PIE,1,false);rd_replace(&f,"Flags: NOW PIE","Flags: NOW NOW PIE");rd_reject(&f);
    rd_full(&f,PM_RD_PIE,1,false);rd_replace(&f,"Flags: NOW PIE","Flags: GLOBAL");rd_reject(&f);
    rd_full(&f,PM_RD_PIE,1,false);rd_replace(&f,"Flags: NOW PIE","Flags: None");rd_reject(&f);
    rd_full(&f,PM_RD_EXEC,1,true);rd_replace(&f,"   02     .dynamic \n","");rd_reject(&f);
    rd_full(&f,PM_RD_EXEC,1,true);rd_replace(&f,"   01     .interp \n   02     .dynamic \n",
        "   02     .dynamic \n   01     .interp \n");rd_reject(&f);
    const uint64_t duplicate[]={5,10,5,0};const char *dup_body[]={"0x400300","11 (bytes)","0x400300","0x0"};
    rd_custom_dynamic(&f,duplicate,dup_body,4);rd_reject(&f); /* matching numeric tag/name, reaches duplicate check */
    const uint64_t early_null[]={5,0,10};const char *early_body[]={"0x400300","0x0","11 (bytes)"};
    rd_custom_dynamic(&f,early_null,early_body,3);rd_reject(&f);
    const uint64_t null_value[]={5,10,0};const char *null_body[]={"0x400300","11 (bytes)","0x1"};
    rd_custom_dynamic(&f,null_value,null_body,3);rd_reject(&f);
    const uint64_t missing[]={5,0};const char *missing_body[]={"0x400300","0x0"};
    rd_custom_dynamic(&f,missing,missing_body,2);rd_reject(&f);
}
static void test_readelf_decoder_bounds(void) {
    struct rd_fixture f;
    for(size_t needed=128;needed<=129;needed++) {
        rd_full(&f,PM_RD_EXEC,needed,false);
        if(needed==128) CHECK(rd_decode(&f)&&f.out.dynamic_count==131);else rd_reject(&f);
    }
    for(size_t count=128;count<=129;count++) {
        rd_fresh(&f);rd_header(&f,PM_RD_EXEC,count,0);rd_program_heading(&f);
        for(size_t i=0;i<count;i++) rd_program(&f,4,i*16,0x400000+i*16,0,"   ","0");
        rd_append(&f,"\nThere is no dynamic section in this file.\n");
        if(count==128) CHECK(rd_decode(&f)&&f.out.program_count==128);else rd_reject(&f);
    }
    for(size_t n=255;n<=256;n++) {
        rd_full(&f,PM_RD_EXEC,1,false);char name[257];memset(name,'a',n);name[n]=0;
        rd_replace(&f,"libc.so.6",name);if(n==255) CHECK(rd_decode(&f));else rd_reject(&f);
    }
    for(size_t n=4096;n<=4097;n++) {
        char path[4098];
        for(size_t i=0;i<16;i++) {path[i*256]='/';memset(path+i*256+1,'a',255);}
        if(n==4097) path[4096]='a';
        path[n]=0;
        rd_full(&f,PM_RD_EXEC,1,false);rd_replace(&f,"/lib64/ld.so",path);
        rd_replace(&f,"0x00000d 0x00000d",n==4096?"0x001001 0x001001":"0x001002 0x001002");
        if(n==4096) CHECK(rd_decode(&f)&&f.out.interp.size==4096);else rd_reject(&f);
    }
    for(size_t count=1024;count<=1025;count++) {
        rd_fresh(&f);rd_header(&f,PM_RD_EXEC,1,0);rd_program_heading(&f);
        rd_program(&f,2,512,0x400200,count*16,"RW ","0x8");rd_dynamic_heading(&f,count);
        for(size_t i=0;i<count-3;i++) rd_dynamic(&f,1,"Shared library: [liba.so]");
        rd_dynamic(&f,5,"0x400300");rd_dynamic(&f,10,"11 (bytes)");rd_dynamic(&f,0,"0x0");rd_reject(&f);
        CHECK(f.state.records.used==(count==1024?1044U:20U)); /* declaration cap independent of128-name cap */
    }
    for(size_t n=PM_RD_BYTES;n<=PM_RD_BYTES+1;n++) {
        rd_fresh(&f);memset(f.bytes,'A',n);f.size=n;rd_reject(&f);
        CHECK(f.state.bytes.used==(n==PM_RD_BYTES?n:0)); /* exact raw precharge, not valid grammar */
    }
    /* Independent guard boundaries are reached before any materialization;
     * structural grammar limits can make joint maxima unattainable. */
    struct pm_result r;struct pm_rd_state s;struct pm_rd_parser p;
    for(unsigned which=0;which<6;which++) {
        memset(&s,0,sizeof(s));pm_result_init(&r);memset(&p,0,sizeof(p));p.result=&r;p.state=&s;
        struct pm_counter *counter=which==0?&s.bytes:which==1?&s.lines:which==2?&s.records:
            which==3?&s.tokens:which==4?&s.names:&s.name_bytes;
        counter->limit=which==0?PM_RD_BYTES:which==1?PM_RD_LINES:which==2?PM_RD_RECORDS:
            which==3?PM_RD_TOKENS:which==4?PM_RD_NAMES:PM_RD_NAME_BYTES;
        CHECK(pm_rd_charge(&p,counter,counter->limit)&&counter->used==counter->limit);
        CHECK(!pm_rd_charge(&p,counter,1)&&counter->used==counter->limit);elf_partial(&r);
    }
    uint64_t value=123;
    CHECK(pm_rd_number(pm_rd_text("18446744073709551615"),10,1,&value)&&value==UINT64_MAX);
    CHECK(pm_rd_number(pm_rd_text("0xffffffffffffffff"),16,16,&value)&&value==UINT64_MAX);
    const char *invalid[]={"18446744073709551616","00","01","+1","-1","1 ","0X1","0x01","0xg","0x10000000000000000"};
    for(size_t i=0;i<sizeof(invalid)/sizeof(invalid[0]);i++) {
        value=123;CHECK(!pm_rd_number(pm_rd_text(invalid[i]),i<6?10:16,1,&value)&&value==123);
    }
    for(size_t n=PM_RD_LINE;n<=PM_RD_LINE+1;n++) {
        rd_fresh(&f);memset(f.bytes,'A',n);f.bytes[n]='\n';f.size=n+1;
        memset(&p,0,sizeof(p));p.result=&f.result;p.state=&f.state;p.bytes=f.bytes;p.size=f.size;
        f.state.lines.limit=PM_RD_LINES;struct pm_elf_text line;
        CHECK(pm_rd_line(&p,&line)==(n==PM_RD_LINE));
    }
    /* Reach the full grammar's8192-byte line with256 distinct mapping names. */
    for(unsigned over=0;over<2;over++) {
        rd_fresh(&f);rd_header(&f,PM_RD_EXEC,1,300);rd_program_heading(&f);
        rd_program(&f,4,0,0x400000,0,"   ","0");
        rd_append(&f,"\n Section to Segment mapping:\n  Segment Sections...\n   00     ");
        for(size_t i=0;i<255;i++) rd_append(&f,"s%030zu ",i);
        rd_append(&f,"zxxxxxxxxxxxxxxxxxxxx%s \n\nThere is no dynamic section in this file.\n",over?"x":"");
        if(!over) CHECK(rd_decode(&f));else rd_reject(&f);
    }
    /* Aggregate names exactly1024 and one-over, without a per-row violation. */
    for(unsigned over=0;over<2;over++) {
        size_t programs=over?5:4;rd_fresh(&f);rd_header(&f,PM_RD_EXEC,programs,300);rd_program_heading(&f);
        for(size_t i=0;i<programs;i++) rd_program(&f,4,i*16,0x400000+i*16,0,"   ","0");
        rd_append(&f,"\n Section to Segment mapping:\n  Segment Sections...\n");
        for(size_t i=0;i<programs;i++) {
            rd_append(&f,"   %02zu     ",i);
            for(size_t j=0;j<(i==4?1U:256U);j++) rd_append(&f,"s%03zu ",j);
            rd_append(&f,"\n");
        }
        rd_append(&f,"\nThere is no dynamic section in this file.\n");
        if(!over) CHECK(rd_decode(&f)&&f.state.names.used==1024);else rd_reject(&f);
    }
    /* Aggregate counted name bytes65536/+1 across bounded mapping rows. */
    for(unsigned over=0;over<2;over++) {
        rd_fresh(&f);rd_header(&f,PM_RD_EXEC,9,300);rd_program_heading(&f);
        for(size_t i=0;i<9;i++) rd_program(&f,4,i*16,0x400000+i*16,0,"   ","0");
        rd_append(&f,"\n Section to Segment mapping:\n  Segment Sections...\n");
        for(size_t i=0;i<9;i++) {
            rd_append(&f,"   %02zu     ",i);
            for(size_t j=0;j<(i==8?9U:31U);j++) rd_append(&f,"s%0254zu ",j);
            if(i==8) rd_append(&f,"a %s",over?"b ":"");
            rd_append(&f,"\n");
        }
        rd_append(&f,"\nThere is no dynamic section in this file.\n");
        if(!over) CHECK(rd_decode(&f)&&f.state.name_bytes.used==65536);else rd_reject(&f);
    }
}
static void test_readelf_decoder_state_and_digest(void) {
    struct rd_fixture f;unsigned char first[32];struct pm_rd_state saved;
    rd_full(&f,PM_RD_EXEC,2,true);CHECK(rd_decode(&f));memcpy(first,f.digest,32);
    rd_full(&f,PM_RD_EXEC,2,true);CHECK(rd_decode(&f)&&!memcmp(first,f.digest,32));
    rd_full(&f,PM_RD_EXEC,2,true);rd_replace(&f,"libc.so.6","libd.so.6");CHECK(rd_decode(&f)&&memcmp(first,f.digest,32));
    rd_full(&f,PM_RD_EXEC,2,true);rd_replace(&f,".dynamic ",".changed ");CHECK(rd_decode(&f)&&memcmp(first,f.digest,32));
    rd_full(&f,PM_RD_EXEC,1,false);pm_fail(&f.result,"FIRST");memcpy(&saved,&f.state,sizeof(saved));
    CHECK(!rd_decode(&f)&&!strcmp(f.result.reason,"FIRST")&&!memcmp(&saved,&f.state,sizeof(saved)));
    rd_full(&f,PM_RD_EXEC,1,false);f.state.busy=true;memcpy(&saved,&f.state,sizeof(saved));
    CHECK(!rd_decode(&f)&&!memcmp(&saved,&f.state,sizeof(saved)));
    rd_full(&f,PM_RD_EXEC,1,false);CHECK(rd_decode(&f));memcpy(&saved,&f.state,sizeof(saved));
    memcpy(&f.prior,&f.out,sizeof(f.out));memcpy(first,f.digest,32);
    CHECK(!rd_decode(&f)&&!memcmp(&f.prior,&f.out,sizeof(f.out))&&!memcmp(first,f.digest,32)&&!memcmp(&saved,&f.state,sizeof(saved)));
    rd_full(&f,PM_RD_EXEC,1,false);memcpy(&f.prior,&f.out,sizeof(f.out));
    CHECK(!pm_readelf_decode(&f.result,&f.state,(const unsigned char *)f.bytes,f.size,(enum pm_rd_kind)99,&f.out,f.digest));
    CHECK(!memcmp(&f.prior,&f.out,sizeof(f.out))&&!f.state.started);
    CHECK(!pm_readelf_decode(&f.result,&f.state,(const unsigned char *)f.bytes,f.size,f.kind,&f.out,(unsigned char *)&f.out));
    CHECK(!memcmp(&f.prior,&f.out,sizeof(f.out))&&!f.state.started); /* overlapping outputs are never touched */
    rd_full(&f,PM_RD_EXEC,1,false);f.state.tokens.used=1;memcpy(&saved,&f.state,sizeof(saved));
    CHECK(!rd_decode(&f)&&!memcmp(&saved,&f.state,sizeof(saved))&&!strcmp(f.result.reason,"READELF_FRESH_STATE"));
    for(unsigned missing=0;missing<6;missing++) {
        rd_full(&f,PM_RD_EXEC,1,false);memcpy(&saved,&f.state,sizeof(saved));memcpy(&f.prior,&f.out,sizeof(f.out));
        CHECK(!pm_readelf_decode(missing==0?NULL:&f.result,missing==1?NULL:&f.state,
            missing==2?NULL:(const unsigned char *)f.bytes,missing==3?0:f.size,f.kind,
            missing==4?NULL:&f.out,missing==5?NULL:f.digest));
        CHECK(!memcmp(&saved,&f.state,sizeof(saved))&&!memcmp(&f.prior,&f.out,sizeof(f.out)));
    }
}
/* RD2 fixtures fabricate retained facts directly; no launch/read/capture ops
 * are called even synthetically. Existing builders only write local memory. */
struct join_fixture {
    struct launch_fixture launch;struct elf_fixture raw;struct rd_fixture rd;
    struct pm_result result;struct pm_join_state state;struct pm_join_input input;
    struct pm_join_slot slot;struct pm_join_receipt out,prior;
};
static void join_rehash(struct join_fixture *f) {
    struct pm_launch_plan *p=&f->launch.plan;
    rd_digest(f->raw.bytes,f->input.raw_size,f->input.raw_digest);
    memcpy(p->digest,f->input.raw_digest,32);memcpy(f->launch.candidate.digest,p->digest,32);
    memcpy(f->slot.raw_digest,p->digest,32);
    if(pm_launch_plan_valid(p)) CHECK(pm_join_plan_digest(p,f->slot.plan_digest));
}
static void join_fresh(struct join_fixture *f,enum pm_rd_kind kind) {
    memset(f,0,sizeof(*f));pm_result_init(&f->result);launch_fresh(&f->launch);elf_fresh(&f->raw,kind==PM_RD_EXEC?2:3);
    rd_full(&f->rd,kind,1,false);CHECK(rd_decode(&f->rd));
    struct pm_elf *e=&f->launch.elf;
    *e=(struct pm_elf){.type=kind==PM_RD_EXEC?2:3,.machine=62,.version=1,.entry=0x400100,
        .phoff=64,.ehsize=64,.phentsize=56,.phnum=3,.size=1024,.str_offset=768,.str_size=11,
        .dyn_count=kind==PM_RD_PIE?5:4,.dyn_slots=kind==PM_RD_PIE?5:4,.needed_count=1,
        .has_interp=true,.has_dynamic=true,.parsed=true};
    memcpy(e->ident,f->raw.bytes,16);strcpy(e->interp,"/lib64/ld.so");strcpy(e->needed[0],"libc.so.6");
    e->ph[0]=(struct pm_elf_ph){1,7,0,0x400000,0x400000,1024,1024,4096};
    e->ph[1]=(struct pm_elf_ph){3,4,320,0x400140,0x400140,13,13,1};
    e->ph[2]=(struct pm_elf_ph){2,6,512,0x400200,0x400200,e->dyn_slots*16,e->dyn_slots*16,8};
    e->dyn[0]=(struct pm_elf_dyn){1,1};e->dyn[1]=(struct pm_elf_dyn){5,0x400300};e->dyn[2]=(struct pm_elf_dyn){10,11};
    if(kind==PM_RD_PIE) {e->dyn[3]=(struct pm_elf_dyn){0x6ffffffb,0x8000001};e->dyn[4]=(struct pm_elf_dyn){0,0};
        elf_ph(&f->raw,2,2,6,512,0x400200,80,80,8);elf_dyn(&f->raw,512,3,0x6ffffffb,0x8000001);elf_dyn(&f->raw,512,4,0,0);
    } else e->dyn[3]=(struct pm_elf_dyn){0,0};
    f->launch.candidate.object.identity=fabricated(1024);f->launch.plan.target=f->launch.candidate.object.identity;
    f->input=(struct pm_join_input){.plan=&f->launch.plan,.held=f->launch.plan.target,
        .raw=f->raw.bytes,.raw_size=1024,.stdout_bytes=(const unsigned char *)f->rd.bytes,.stdout_size=f->rd.size,
        .elf=e,.decoded=&f->rd.out,.decoder=&f->rd.state,.kind=kind,.lifetime=17,.slot=&f->slot};
    memcpy(f->input.decoded_digest,f->rd.digest,32);
    f->slot=(struct pm_join_slot){.proofs=PM_J_PROOFS,.attempt=1,.plan_identity=1,.lifetime=17,.node=0,.kind=kind,
        .target=f->input.held,.child={.pid=1234,.handle=20,.ownership=1},
        .launch={.disposition=PM_L_EXIT_ZERO,.reaped=true,.closed=true,.consumed=true,.exec_confirmed=true,.pid=1234,.handle=20},
        .total_start=1000,.child_start=1000,.observed=1001,
        .eof={true,true},.closed={true,true},.synced={true,true}};
    f->slot.stream[0].bytes=f->rd.size;rd_digest(f->rd.bytes,f->rd.size,f->slot.stream[0].digest);
    rd_digest(NULL,0,f->slot.stream[1].digest);
    f->slot.readback[0]=f->slot.stream[0];f->slot.readback[1]=f->slot.stream[1];join_rehash(f);
}
static bool join_call(struct join_fixture *f) {return pm_evidence_join(&f->result,&f->state,&f->input,&f->out);}
static void join_reject(struct join_fixture *f) {
    memset(&f->out,0xa5,sizeof(f->out));memcpy(&f->prior,&f->out,sizeof(f->out));
    unsigned char raw[32],stdout_hash[32],after[32];rd_digest(f->raw.bytes,1024,raw);rd_digest(f->rd.bytes,f->rd.size,stdout_hash);
    CHECK(!join_call(f)&&!memcmp(&f->out,&f->prior,sizeof(f->out))&&!f->state.busy);
    CHECK(f->result.state==PM_RESULT_REFUSED||!f->state.started);elf_partial(&f->result);CHECK(!f->launch.calls&&!f->raw.calls);
    rd_digest(f->raw.bytes,1024,after);CHECK(!memcmp(raw,after,32));
    rd_digest(f->rd.bytes,f->rd.size,after);CHECK(!memcmp(stdout_hash,after,32));
    const char *first=f->result.reason;struct pm_join_state state=f->state;
    CHECK(!join_call(f)&&f->result.reason==first&&!memcmp(&state,&f->state,sizeof(state))&&!memcmp(&f->out,&f->prior,sizeof(f->out)));
}
static void test_join_valid_families(void) {
    struct join_fixture f;
    for(unsigned kind=PM_RD_EXEC;kind<=PM_RD_PIE;kind++) {
        join_fresh(&f,(enum pm_rd_kind)kind);CHECK(join_call(&f));elf_partial(&f.result);
        CHECK(f.out.kind==kind&&f.out.proofs==PM_J_PROOFS&&f.out.pid==1234&&f.out.handle==20&&f.out.raw_size==1024);
        CHECK(!memcmp(f.out.raw_digest,f.input.raw_digest,32)&&!memcmp(f.out.decoded_digest,f.rd.digest,32));
        CHECK(f.state.started&&!f.state.busy&&!f.launch.calls&&!f.raw.calls);
    }
}
static void test_join_identity_plan_matrix(void) {
    struct join_fixture f;
    for(unsigned change=0;change<32;change++) {
        join_fresh(&f,PM_RD_EXEC);struct pm_elf other=f.launch.elf;
        if(change==0) f.input.held.inode++;
        if(change==1) f.slot.target.mount++;
        if(change==2) f.input.held.size++;
        if(change==3) f.slot.plan_identity++;
        if(change==4) f.slot.node++;
        if(change==5) f.slot.raw_digest[0]^=1;
        if(change==6) f.input.raw_digest[0]^=1;
        if(change==7) f.slot.plan_digest[0]^=1;
        if(change==8) f.launch.plan.argv[1]="--help";
        if(change==9) f.launch.plan.envp[1]="LANG=other";
        if(change==10) f.launch.plan.cwd="/tmp";
        if(change==11) f.launch.plan.maps[2].source=7;
        if(change==12) f.launch.plan.maps[0].destination=2;
        if(change==13) f.launch.plan.maps[0].access=O_RDONLY;
        if(change==14) strcpy(f.launch.plan.canonical,"/usr/bin/other");
        if(change==15) f.launch.plan.identity++;
        if(change==16) f.launch.plan.target.device++;
        if(change==17) f.launch.candidate.digest[1]^=1;
        if(change==18) f.launch.candidate.elf=&other;
        if(change==19) f.launch.plan.observer_pin=NULL;
        if(change==20) f.launch.plan.launcher_pin=NULL;
        if(change==21) f.launch.plan.reservations=NULL;
        if(change==22) f.launch.plan.trusted_writer=false;
        if(change==23) f.slot.kind=PM_RD_DYN;
        if(change==24) f.slot.lifetime++;
        if(change==25) f.input.lifetime=0;
        if(change==26) f.slot.child.pid++;
        if(change==27) f.slot.child.handle++;
        if(change==28) f.slot.child.ownership=2;
        if(change==29) f.slot.child.error=EIO;
        if(change==30) f.slot.launch.pid=-1;
        if(change==31) f.slot.launch.handle=64;
        join_reject(&f);
    }
}
static void test_join_capture_terminal_matrix(void) {
    struct join_fixture f;
    for(unsigned change=0;change<33;change++) {
        join_fresh(&f,PM_RD_EXEC);
        if(change<8) f.slot.proofs&=~(UINT64_C(1)<<change);
        if(change==8) f.slot.proofs|=256;
        if(change==9) f.slot.uncertain=true;
        if(change==10) f.slot.cancelled=true;
        if(change==11) f.slot.launch.uncertain=true;
        if(change==12) f.slot.launch.reaped=false;
        if(change==13) f.slot.launch.closed=false;
        if(change==14) f.slot.launch.exec_confirmed=false;
        if(change==15) f.slot.launch.consumed=false;
        if(change==16) f.slot.launch.code=1;
        if(change==17) f.slot.launch.signal=SIGTERM;
        if(change==18) f.slot.launch.exec_error=ENOEXEC;
        if(change==19) f.slot.launch.cleanup_status=1<<8;
        if(change==20) f.slot.launch.disposition=PM_L_TIMED_OUT;
        if(change==21) f.slot.observed=f.slot.child_start+f.launch.plan.child_ns+1;
        if(change==22) f.slot.observed=f.slot.child_start-1;
        if(change==23) f.slot.child_start=f.slot.total_start-1;
        if(change==24) f.slot.eof[0]=false;
        if(change==25) f.slot.eof[1]=false;
        if(change==26) f.slot.truncated[0]=true;
        if(change==27) f.slot.truncated[1]=true;
        if(change==28) f.slot.closed[0]=false;
        if(change==29) f.slot.synced[1]=false;
        if(change==30) f.slot.stream[1].bytes=f.slot.readback[1].bytes=1;
        if(change==31) f.slot.readback[0].digest[0]^=1;
        if(change==32) f.result.uncertain=true;
        join_reject(&f);
    }
    for(unsigned stream=0;stream<2;stream++) {
        join_fresh(&f,PM_RD_EXEC);f.slot.stream[stream].digest[0]^=1;f.slot.readback[stream]=f.slot.stream[stream];join_reject(&f);
    }
}
static void test_join_raw_decoder_matrix(void) {
    struct join_fixture f;
    for(unsigned change=0;change<32;change++) {
        join_fresh(&f,PM_RD_EXEC);struct pm_elf *e=&f.launch.elf;
        if(change==0) f.raw.bytes[4]=1;
        if(change==1) e->entry++;
        if(change==2) e->type=3;
        if(change==3) e->machine=183;
        if(change==4) e->phnum--;
        if(change==5) {struct pm_elf_ph swap=e->ph[0];e->ph[0]=e->ph[1];e->ph[1]=swap;}
        if(change==6) e->ph[0].flags^=1;
        if(change==7) e->ph[0].filesz--;
        if(change==8) e->interp[1]='x';
        if(change==9) e->needed[0][0]='x';
        if(change==10) e->dyn[0].value=2;
        if(change==11) e->dyn_count--;
        if(change==12) e->dyn_slots++;
        if(change==13) e->str_offset++;
        if(change==14) e->str_size--;
        if(change==15) e->has_soname=true;
        if(change==16) e->parsed=false;
        if(change==17) f.input.decoded_digest[0]^=1;
        if(change==18) f.rd.out.dynamic[0].string.data="libc.so.6";
        if(change==19) f.rd.out.program_count++;
        if(change==20) f.rd.out.extra_records=true;
        if(change==21) f.rd.state.busy=true;
        if(change==22) f.rd.state.started=false;
        if(change==23) f.rd.state.tokens.used++;
        if(change==24) f.rd.bytes[0]='e';
        if(change==25) f.raw.bytes[769]='x';
        if(change==26) e->has_interp=false;
        if(change==27) e->has_dynamic=false;
        if(change==28) {e->shnum=1;e->shstr=0;e->shoff=960;e->shentsize=64;}
        if(change==29) e->dyn[1].tag=1;
        if(change==30) e->needed_count=2;
        if(change==31) e->size--;
        /* Rehash raw mutations to reach semantic mismatch, not just digest gate. */
        join_rehash(&f);join_reject(&f);
    }
    /* Raw byte and fact agree on a changed entry, but decoded stdout does not. */
    join_fresh(&f,PM_RD_EXEC);f.launch.elf.entry++;elf_put(&f.raw,24,f.launch.elf.entry,8);join_rehash(&f);join_reject(&f);
    /* A valid independent RD1 mapping remains unrepresentable in pm_elf. */
    join_fresh(&f,PM_RD_EXEC);rd_full(&f.rd,PM_RD_EXEC,1,true);CHECK(rd_decode(&f.rd));
    f.input.stdout_size=f.rd.size;memcpy(f.input.decoded_digest,f.rd.digest,32);
    f.slot.stream[0].bytes=f.rd.size;rd_digest(f.rd.bytes,f.rd.size,f.slot.stream[0].digest);f.slot.readback[0]=f.slot.stream[0];
    join_reject(&f);
}
static void test_join_bounds_state_identity(void) {
    struct join_fixture f;unsigned char digest[32];
    join_fresh(&f,PM_RD_EXEC);f.slot.attempt=64;f.slot.child.handle=f.slot.launch.handle=63;
    f.slot.launch.cpu_ns=f.launch.plan.cpu_ns;f.slot.observed=f.slot.child_start+f.launch.plan.child_ns;
    CHECK(join_call(&f));memcpy(digest,f.out.digest,32);elf_partial(&f.result);
    for(unsigned change=0;change<10;change++) {
        join_fresh(&f,PM_RD_EXEC);
        if(change==0) f.slot.attempt=65;
        if(change==1) f.slot.attempt=0;
        if(change==2) f.slot.child.handle=f.slot.launch.handle=64;
        if(change==3) f.slot.launch.cpu_ns=f.launch.plan.cpu_ns+1;
        if(change==4) f.input.stdout_size=PM_C_STDOUT+1;
        if(change==5) f.input.raw_size=PM_FILE_LIMIT+1;
        if(change==6) f.input.raw_size=63;
        if(change==7) f.input.stdout_size=0;
        if(change==8) f.slot.total_start=f.slot.child_start=f.slot.observed=UINT64_MAX;
        if(change==9) f.result.diagnostic_truncated=true;
        join_reject(&f);
    }
    for(unsigned change=0;change<6;change++) {
        join_fresh(&f,PM_RD_EXEC);CHECK(join_call(&f));memcpy(digest,f.out.digest,32);
        pm_result_init(&f.result);memset(&f.state,0,sizeof(f.state));
        if(change==0) f.slot.attempt++;
        if(change==1) f.slot.child.pid=f.slot.launch.pid=1235;
        if(change==2) f.slot.observed++;
        if(change==3) {f.slot.lifetime=f.input.lifetime=18;}
        if(change==4) {f.raw.bytes[900]=1;join_rehash(&f);}
        if(change==5) {
            strcpy(f.launch.plan.canonical,"/usr/bin/python3.13");strcpy(f.launch.candidate.object.canonical,f.launch.plan.canonical);
            CHECK(pm_join_plan_digest(&f.launch.plan,f.slot.plan_digest));
        }
        CHECK(join_call(&f)&&memcmp(digest,f.out.digest,32));
    }
    join_fresh(&f,PM_RD_EXEC);CHECK(join_call(&f));memcpy(&f.prior,&f.out,sizeof(f.out));
    CHECK(!join_call(&f)&&!memcmp(&f.out,&f.prior,sizeof(f.out)));elf_partial(&f.result);
    join_fresh(&f,PM_RD_EXEC);pm_fail(&f.result,"FIRST");f.result.uncertain=true;
    join_reject(&f);CHECK(!strcmp(f.result.reason,"FIRST")&&f.result.uncertain);
    join_fresh(&f,PM_RD_EXEC);f.state.busy=true;struct pm_join_state prior=f.state;
    CHECK(!join_call(&f)&&!memcmp(&prior,&f.state,sizeof(prior)));
    join_fresh(&f,PM_RD_EXEC);memcpy(&f.prior,&f.out,sizeof(f.out));
    CHECK(!pm_evidence_join(&f.result,&f.state,&f.input,(struct pm_join_receipt *)&f.input));
    CHECK(!f.state.started&&!memcmp(&f.prior,&f.out,sizeof(f.out)));
    /* Text-equivalent fresh buffer cannot borrow the old decoded view. */
    join_fresh(&f,PM_RD_EXEC);unsigned char copy[8192];CHECK(f.rd.size<sizeof(copy));memcpy(copy,f.rd.bytes,f.rd.size);
    f.input.stdout_bytes=copy;join_reject(&f);
    /* Every nullable input interface refuses before writes or adapters. */
    for(unsigned missing=0;missing<11;missing++) {
        join_fresh(&f,PM_RD_EXEC);memcpy(&f.prior,&f.out,sizeof(f.out));
        if(missing==4) f.input.plan=NULL;
        if(missing==5) f.input.slot=NULL;
        if(missing==6) f.input.elf=NULL;
        if(missing==7) f.input.decoded=NULL;
        if(missing==8) f.input.decoder=NULL;
        if(missing==9) f.input.raw=NULL;
        if(missing==10) f.input.stdout_bytes=NULL;
        CHECK(!pm_evidence_join(missing==0?NULL:&f.result,missing==1?NULL:&f.state,
            missing==2?NULL:&f.input,missing==3?NULL:&f.out));
        CHECK(!f.state.started&&!memcmp(&f.out,&f.prior,sizeof(f.out))&&!f.launch.calls&&!f.raw.calls);
    }
    join_fresh(&f,PM_RD_EXEC);struct pm_graph graph=f.launch.graph;
    CHECK(!pm_evidence_join(&f.result,&f.state,&f.input,(struct pm_join_receipt *)&f.launch.graph));
    CHECK(!f.state.started&&!memcmp(&graph,&f.launch.graph,sizeof(graph)));
}
static void test_join_order_and_exact_bounds(void) {
    struct join_fixture f;
    /* Minimum retained header with no program/dynamic/section records. */
    join_fresh(&f,PM_RD_EXEC);rd_minimum(&f.rd);CHECK(rd_decode(&f.rd));
    memset(&f.launch.elf,0,sizeof(f.launch.elf));struct pm_elf *minimum=&f.launch.elf;
    memcpy(minimum->ident,f.raw.bytes,16);minimum->type=2;minimum->machine=62;minimum->version=1;
    minimum->entry=0x400100;minimum->ehsize=64;minimum->size=64;minimum->parsed=true;
    elf_put(&f.raw,32,0,8);elf_put(&f.raw,54,0,2);elf_put(&f.raw,56,0,2);
    f.input.raw_size=64;f.input.stdout_size=f.rd.size;
    f.input.held.size=f.slot.target.size=f.launch.plan.target.size=f.launch.candidate.object.identity.size=64;
    memcpy(f.input.decoded_digest,f.rd.digest,32);f.slot.stream[0].bytes=f.rd.size;
    rd_digest(f.rd.bytes,f.rd.size,f.slot.stream[0].digest);f.slot.readback[0]=f.slot.stream[0];join_rehash(&f);
    CHECK(join_call(&f)&&f.out.raw_size==64);
    /* Exact retained raw limit is a successful public join. Extra retained
     * bytes are padding, not fabricated additional executable content. */
    static unsigned char retained[PM_FILE_LIMIT+1];
    join_fresh(&f,PM_RD_EXEC);memset(retained,0,sizeof(retained));memcpy(retained,f.raw.bytes,1024);
    f.input.raw=retained;f.input.raw_size=PM_FILE_LIMIT;f.launch.elf.size=PM_FILE_LIMIT;
    f.input.held.size=f.slot.target.size=f.launch.plan.target.size=f.launch.candidate.object.identity.size=PM_FILE_LIMIT;
    rd_digest(retained,PM_FILE_LIMIT,f.input.raw_digest);memcpy(f.launch.plan.digest,f.input.raw_digest,32);
    memcpy(f.slot.raw_digest,f.input.raw_digest,32);memcpy(f.launch.candidate.digest,f.input.raw_digest,32);
    CHECK(pm_join_plan_digest(&f.launch.plan,f.slot.plan_digest)&&join_call(&f)&&f.out.raw_size==PM_FILE_LIMIT);
    pm_result_init(&f.result);memset(&f.state,0,sizeof(f.state));f.input.raw_size=PM_FILE_LIMIT+1;
    f.input.held.size=f.slot.target.size=f.launch.plan.target.size=f.launch.candidate.object.identity.size=PM_FILE_LIMIT+1;
    memcpy(&f.prior,&f.out,sizeof(f.out));CHECK(!join_call(&f)&&!memcmp(&f.prior,&f.out,sizeof(f.out)));
    /* Exact stdout cap reaches the decoder and refuses malformed full bytes;
     * +1 is refused before any hash/decode. Neither is a valid RD1 maximum. */
    for(unsigned over=0;over<2;over++) {
        join_fresh(&f,PM_RD_EXEC);f.rd.size=PM_C_STDOUT+over;memset(f.rd.bytes,'A',f.rd.size);
        f.input.stdout_size=f.rd.size;f.slot.stream[0].bytes=f.rd.size;
        rd_digest(f.rd.bytes,f.rd.size,f.slot.stream[0].digest);f.slot.readback[0]=f.slot.stream[0];join_reject(&f);
    }
    for(unsigned swap=0;swap<2;swap++) {
        join_fresh(&f,PM_RD_EXEC);struct pm_elf *e=&f.launch.elf;
        rd_full(&f.rd,PM_RD_EXEC,2,false);char *first=strstr(f.rd.bytes,"libc.so.6");CHECK(first);
        char *second=strstr(first+1,"libc.so.6");CHECK(second);second[3]='d';CHECK(rd_decode(&f.rd));
        e->dyn_count=e->dyn_slots=5;e->needed_count=2;strcpy(e->needed[1],"libd.so.6");e->str_size=21;
        e->dyn[1]=(struct pm_elf_dyn){1,11};e->dyn[2]=(struct pm_elf_dyn){5,0x400300};
        e->dyn[3]=(struct pm_elf_dyn){10,21};e->dyn[4]=(struct pm_elf_dyn){0,0};
        e->ph[2].filesz=e->ph[2].memsz=80;elf_ph(&f.raw,2,2,6,512,0x400200,80,80,8);
        memcpy(f.raw.bytes+768,"\0libc.so.6\0libd.so.6",21);
        if(swap) {e->dyn[0].value=11;e->dyn[1].value=1;strcpy(e->needed[0],"libd.so.6");strcpy(e->needed[1],"libc.so.6");}
        for(size_t i=0;i<5;i++) elf_dyn(&f.raw,512,i,e->dyn[i].tag,e->dyn[i].value);
        f.input.stdout_size=f.rd.size;memcpy(f.input.decoded_digest,f.rd.digest,32);
        f.slot.stream[0].bytes=f.rd.size;rd_digest(f.rd.bytes,f.rd.size,f.slot.stream[0].digest);
        f.slot.readback[0]=f.slot.stream[0];join_rehash(&f);
        if(swap) join_reject(&f);else CHECK(join_call(&f));
    }
    /* Total-deadline exact and +1, independent of the child deadline. */
    for(unsigned over=0;over<2;over++) {
        join_fresh(&f,PM_RD_EXEC);f.slot.child_start=f.slot.total_start+f.launch.plan.total_ns-f.launch.plan.child_ns+1;
        f.slot.observed=f.slot.total_start+f.launch.plan.total_ns+over;
        if(over) join_reject(&f);else CHECK(join_call(&f));
    }
    /* Deterministic receipt from identical facts in the same lifetime. */
    join_fresh(&f,PM_RD_EXEC);CHECK(join_call(&f));unsigned char digest[32];memcpy(digest,f.out.digest,32);
    pm_result_init(&f.result);memset(&f.state,0,sizeof(f.state));CHECK(join_call(&f)&&!memcmp(digest,f.out.digest,32));
}
/* N1 syscall seam only. These fixtures never call pm_native_linux or open FDs. */
struct native_fixture {
    struct pm_result result;struct pm_read_ledger ledger;struct pm_read_file file;
    struct pm_native native;struct pm_native_sys sys;struct statx stat;
    struct pm_read_identity baseline;
    const unsigned char *data;size_t data_size;
    unsigned calls,stats,reads,flags,fail_at,fault,mutate_at,mutate_field;
    int fdflags,openflags,expected_fd;
    uint64_t requested;unsigned char digest[32];
};
static bool native_hit(struct native_fixture *f) {
    f->calls++;CHECK(f->native.in_call&&f->native.busy&&pm_native_owner==&f->native);
    if(f->calls!=f->fail_at) return false;
    if(f->fault==4) CHECK(!pm_native_hash_pass(&f->native,&f->ledger,&f->file,PM_HASH_INITIAL,f->digest));
    if(f->fault==5) f->native.fd++;
    if(f->fault==6) f->ledger.reads.used++;
    if(f->fault==7) f->sys.pread_fd=NULL;
    if(f->fault==8) {
        struct pm_elf out;CHECK(!pm_native_elf_parse(&f->native,false,&out));
    }
    if(f->fault==9) {
        struct pm_native fresh={0};CHECK(!pm_native_bind(&fresh,&f->result,3,&f->baseline,&f->sys,f));
        CHECK(!fresh.initialized);
    }
    if(f->fault==10) f->result.uncertain=true;
    if(f->fault==11) f->result.diagnostic_truncated=true;
    return true;
}
static int native_stat(void *context,int fd,const char *path,int flags,unsigned mask,struct statx *out) {
    struct native_fixture *f=context;CHECK(fd==f->expected_fd&&path&&!path[0]&&flags==(AT_EMPTY_PATH|AT_SYMLINK_NOFOLLOW)&&mask==PM_N_MASK);
    bool fail=native_hit(f);f->stats++;*out=f->stat;
    if(f->stats==f->mutate_at) {
        if(f->mutate_field==0) out->stx_mnt_id++;
        if(f->mutate_field==1) out->stx_dev_minor++;
        if(f->mutate_field==2) out->stx_ino++;
        if(f->mutate_field==3) out->stx_size++;
        if(f->mutate_field==4) out->stx_mode^=0100;
        if(f->mutate_field==5) out->stx_uid++;
        if(f->mutate_field==6) out->stx_gid++;
        if(f->mutate_field==7) out->stx_nlink++;
        if(f->mutate_field==8) out->stx_mtime.tv_nsec++;
        if(f->mutate_field==9) out->stx_ctime.tv_nsec++;
    }
    if(fail&&f->fault<=3) {errno=ENOSYS;return f->fault==1?-1:1;}
    return 0;
}
static int native_flags(void *context,int fd,int command) {
    struct native_fixture *f=context;CHECK(fd==f->expected_fd&&(command==F_GETFD||command==F_GETFL));
    bool fail=native_hit(f);f->flags++;
    if(fail&&f->fault<=3) {errno=EINTR;return f->fault==1?-1:(command==F_GETFD?0:O_RDWR);}
    return command==F_GETFD?f->fdflags:f->openflags;
}
static ssize_t native_pread(void *context,int fd,void *output,size_t n,off_t offset) {
    struct native_fixture *f=context;CHECK(fd==f->expected_fd&&offset>=0&&n&&n<=PM_READ_CHUNK);
    bool fail=native_hit(f);f->reads++;f->requested+=n;uint64_t off=(uint64_t)offset;
    CHECK(off<=f->baseline.size);
    bool eof=off==f->baseline.size;
    if(!eof) {
        CHECK(n<=f->baseline.size-off);
        for(size_t i=0;i<n;i++) {
            if(f->data) {CHECK(off+i<f->data_size);((unsigned char *)output)[i]=f->data[off+i];}
            else ((unsigned char *)output)[i]=(unsigned char)((off+i)%251);
        }
    }
    if(fail&&f->fault<=3) {errno=EIO;return f->fault==1?-1:f->fault==2?(eof?1:(ssize_t)n-1):(ssize_t)n+1;}
    return eof?0:(ssize_t)n;
}
static void native_fresh(struct native_fixture *f,uint64_t size) {
    memset(f,0,sizeof(*f));pm_result_init(&f->result);pm_ledger_init(&f->ledger,&f->result);
    f->sys=(struct pm_native_sys){native_stat,native_flags,native_pread};
    f->fdflags=FD_CLOEXEC;f->openflags=O_RDONLY;f->expected_fd=3;
    f->stat.stx_mask=PM_N_MASK;f->stat.stx_mode=0100444;f->stat.stx_nlink=1;
    f->stat.stx_ino=13;f->stat.stx_mnt_id=11;f->stat.stx_dev_major=8;f->stat.stx_dev_minor=1;
    f->stat.stx_size=size;f->stat.stx_mtime.tv_nsec=14;f->stat.stx_ctime.tv_nsec=15;
    CHECK(pm_native_identity(&f->stat,&f->baseline)&&pm_file_reserve(&f->ledger,&f->file,&f->baseline));
    CHECK(pm_native_bind(&f->native,&f->result,3,&f->baseline,&f->sys,f));memset(f->digest,0xa5,32);
    CHECK(!f->calls); /* bind is not a syscall/acquisition */
}
static bool native_pass(struct native_fixture *f) {
    return pm_native_hash_pass(&f->native,&f->ledger,&f->file,PM_HASH_INITIAL,f->digest);
}
static void native_rejected(struct native_fixture *f) {
    CHECK(!native_pass(f));for(unsigned i=0;i<32;i++) CHECK(f->digest[i]==0xa5);
    CHECK(!f->native.busy&&!f->native.in_call&&!pm_native_owner&&!f->ledger.busy);
    CHECK(f->result.state==PM_RESULT_REFUSED);nonadmitting(&f->result);
    const char *first=f->result.reason;unsigned calls=f->calls;
    CHECK(!native_pass(f)&&f->calls==calls&&f->result.reason==first);
}
static void test_native_hash_vectors_and_sizes(void) {
    struct native_fixture f;
    static const unsigned char empty[32]={0xe3,0xb0,0xc4,0x42,0x98,0xfc,0x1c,0x14,0x9a,0xfb,0xf4,0xc8,0x99,0x6f,0xb9,0x24,
        0x27,0xae,0x41,0xe4,0x64,0x9b,0x93,0x4c,0xa4,0x95,0x99,0x1b,0x78,0x52,0xb8,0x55};
    static const unsigned char abc[32]={0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad};
    native_fresh(&f,0);CHECK(native_pass(&f)&&!memcmp(f.digest,empty,32)&&f.reads==1&&f.stats==2&&f.requested==1);
    native_fresh(&f,3);f.data=(const unsigned char *)"abc";f.data_size=3;
    CHECK(native_pass(&f)&&!memcmp(f.digest,abc,32)&&f.requested==4&&f.native.endpoints==2);
    const uint64_t sizes[]={1,65535,65536,65537,PM_FILE_LIMIT};
    for(size_t j=0;j<sizeof(sizes)/sizeof(sizes[0]);j++) {
        native_fresh(&f,sizes[j]);CHECK(native_pass(&f)&&f.requested==sizes[j]+1&&f.ledger.reads.used==sizes[j]+1);
        struct pm_sha256 sha;pm_sha_init(&sha);unsigned char bytes[4096],expected[32];
        for(uint64_t off=0;off<sizes[j];) {
            size_t n=sizes[j]-off>sizeof(bytes)?sizeof(bytes):(size_t)(sizes[j]-off);
            for(size_t i=0;i<n;i++) bytes[i]=(unsigned char)((off+i)%251);
            CHECK(pm_sha_update(&sha,bytes,n));off+=n;
        }
        pm_sha_finish(&sha,expected);CHECK(!memcmp(expected,f.digest,32));nonadmitting(&f.result);
    }
}
static void test_native_statx_conversion(void) {
    struct native_fixture f;native_fresh(&f,3);struct pm_read_identity out,prior;
    const unsigned bits[]={STATX_TYPE,STATX_MODE,STATX_NLINK,STATX_UID,STATX_GID,STATX_INO,STATX_SIZE,STATX_MTIME,STATX_CTIME,STATX_MNT_ID};
    for(size_t i=0;i<sizeof(bits)/sizeof(bits[0]);i++) {
        struct statx stat=f.stat;stat.stx_mask&=~bits[i];memset(&out,0xa5,sizeof(out));prior=out;
        CHECK(!pm_native_identity(&stat,&out)&&!memcmp(&out,&prior,sizeof(out)));
    }
    for(unsigned change=0;change<13;change++) {
        struct statx stat=f.stat;memset(&out,0xa5,sizeof(out));prior=out;
        if(change==0) stat.stx_mtime.tv_nsec=1000000000;
        if(change==1) stat.stx_ctime.tv_nsec=UINT32_MAX;
        if(change==2) stat.stx_mtime.tv_sec=INT64_MAX;
        if(change==3) stat.stx_ctime.tv_sec=INT64_MIN;
        if(change==4) stat.stx_size=PM_FILE_LIMIT+1;
        if(change==5) stat.stx_uid=1;
        if(change==6) stat.stx_gid=1;
        if(change==7) stat.stx_nlink=2;
        if(change==8) stat.stx_mode=0120777;
        if(change==9) stat.stx_mode=0100666;
        if(change==10) stat.stx_mnt_id=0;
        if(change==11) stat.stx_ino=0;
        if(change==12) stat.stx_mask|=STATX__RESERVED;
        CHECK(!pm_native_identity(&stat,&out)&&!memcmp(&out,&prior,sizeof(out)));
    }
    int64_t value=0;CHECK(pm_native_time(9223372036,854775807,&value)&&value==INT64_MAX);
    CHECK(!pm_native_time(9223372036,854775808,&value)&&value==INT64_MAX);
    CHECK(pm_native_time(-9223372037,145224192,&value)&&value==INT64_MIN);
    CHECK(!pm_native_time(-9223372037,145224191,&value)&&value==INT64_MIN);
    CHECK(pm_native_time(-1,999999999,&value)&&value==-1);
    f.stat.stx_dev_major=f.stat.stx_dev_minor=UINT32_MAX;
    CHECK(pm_native_identity(&f.stat,&out)&&major((dev_t)out.device)==UINT32_MAX&&minor((dev_t)out.device)==UINT32_MAX);
    prior=out;CHECK(!pm_native_identity(&f.stat,(struct pm_read_identity *)&f.stat));
    CHECK(!pm_native_identity(NULL,&out)&&!pm_native_identity(&f.stat,NULL)&&pm_identity_equal(&out,&prior));
}
static void test_native_transport_faults(void) {
    struct native_fixture f;native_fresh(&f,3);CHECK(native_pass(&f));unsigned calls=f.calls;
    for(unsigned at=1;at<=calls;at++) for(unsigned fault=1;fault<=11;fault++) {
        native_fresh(&f,3);f.fail_at=at;f.fault=fault;native_rejected(&f);
        CHECK(f.calls==at&&f.result.uncertain&&!f.file.initial_digest_valid);
    }
    for(unsigned endpoint=1;endpoint<=2;endpoint++) for(unsigned field=0;field<10;field++) {
        native_fresh(&f,3);f.mutate_at=endpoint;f.mutate_field=field;native_rejected(&f);
    }
    for(unsigned change=0;change<5;change++) {
        native_fresh(&f,3);
        if(change==0) f.fdflags=0;
        if(change==1) f.fdflags=FD_CLOEXEC|2;
        if(change==2) f.openflags=O_PATH;
        if(change==3) f.openflags=O_WRONLY;
        if(change==4) f.stat.stx_mask&=~STATX_MNT_ID;
        native_rejected(&f);
    }
    /* EOF growth/error on an empty file also refuses before digest publication. */
    for(unsigned fault=1;fault<=3;fault++) {native_fresh(&f,0);f.fail_at=4;f.fault=fault;native_rejected(&f);}
}
static void test_native_interfaces_and_ranges(void) {
    struct native_fixture f;unsigned char out[32];struct pm_read_identity baseline;
    for(int fd=0;fd<=63;fd+=63) {
        native_fresh(&f,3);memset(&f.native,0,sizeof(f.native));f.expected_fd=fd;
        CHECK(pm_native_bind(&f.native,&f.result,fd,&f.baseline,&f.sys,&f)&&native_pass(&f));
    }
    for(int fd=-1;fd<=64;fd++) if(fd<0||fd==64) {
        native_fresh(&f,3);struct pm_native n={0};CHECK(!pm_native_bind(&n,&f.result,fd,&f.baseline,&f.sys,&f)&&!f.calls);
    }
    for(unsigned change=0;change<8;change++) {
        native_fresh(&f,3);struct pm_result other;pm_result_init(&other);
        if(change==0) f.native.fd=64;
        if(change==1) f.native.fd=4;
        if(change==2) f.native.baseline.mount++;
        if(change==3) f.file.baseline.size++;
        if(change==4) f.native.context=NULL;
        if(change==5) f.sys.statx_fd=NULL;
        if(change==6) f.native.requires_fs_revalidation=false;
        if(change==7) f.native.result=&other;
        native_rejected(&f);CHECK(!f.calls);
    }
    native_fresh(&f,3);baseline=f.baseline;
    CHECK(!pm_native_bind(&f.native,&f.result,3,&baseline,&f.sys,&f)&&!f.calls);
    native_fresh(&f,3);CHECK(!pm_native_hash_pass(&f.native,&f.ledger,&f.file,PM_HASH_INITIAL,(unsigned char *)&f.file));
    CHECK(!f.native.started&&!f.calls);
    native_fresh(&f,3);CHECK(!pm_native_hash_pass(&f.native,&f.ledger,&f.file,PM_HASH_INITIAL,NULL)&&!f.calls);
    CHECK(!pm_native_hash_pass(NULL,&f.ledger,&f.file,PM_HASH_INITIAL,out));
    native_fresh(&f,3);struct pm_native unbound={0};
    CHECK(!pm_native_bind(NULL,&f.result,3,&f.baseline,&f.sys,&f));
    CHECK(!pm_native_bind(&unbound,NULL,3,&f.baseline,&f.sys,&f));
    CHECK(!pm_native_bind(&unbound,&f.result,3,NULL,&f.sys,&f));
    CHECK(!pm_native_bind(&unbound,&f.result,3,&f.baseline,NULL,&f));
    CHECK(!pm_native_bind((struct pm_native *)&f.baseline,&f.result,3,&f.baseline,&f.sys,&f)&&!f.calls);
    native_fresh(&f,3);pm_fail(&f.result,"FIRST");native_rejected(&f);CHECK(!strcmp(f.result.reason,"FIRST"));
    for(unsigned change=0;change<5;change++) {
        native_fresh(&f,3);CHECK(pm_native_enter(&f.native,PM_N_ELF,out,sizeof(out)));
        uint64_t off=change==0?UINT64_MAX:change==1?4:change==2?2:0;
        size_t n=change==3?0:change==4?PM_READ_CHUNK+1:2;
        CHECK(pm_native_transport(&f.native,off,out,n,false)==-1&&!f.calls);CHECK(!pm_native_leave(&f.native,false));
    }
}
static void test_native_ledger_and_parser_continuity(void) {
    struct native_fixture f;struct elf_fixture raw;elf_fresh(&raw,2);
    native_fresh(&f,1024);
    CHECK(!pm_native_elf_parse(&f.native,false,NULL)&&!f.calls&&!f.native.started);
    CHECK(!pm_native_elf_parse(&f.native,false,(struct pm_elf *)&f.native)&&!f.calls&&!f.native.started);
    native_fresh(&f,1024);f.data=raw.bytes;f.data_size=sizeof(raw.bytes);
    CHECK(native_pass(&f));unsigned char initial[32];memcpy(initial,f.digest,32);
    struct pm_native final={0};CHECK(pm_native_bind(&final,&f.result,3,&f.baseline,&f.sys,&f));
    /* Seam asserts the currently active context, including a fresh final pass. */
    f.native=final;CHECK(pm_native_hash_pass(&f.native,&f.ledger,&f.file,PM_HASH_FINAL,f.digest));
    CHECK(!memcmp(initial,f.digest,32)&&f.file.state==PM_FILE_FINAL_DONE&&f.ledger.reserved_final==0);
    native_fresh(&f,1024);f.data=raw.bytes;f.data_size=sizeof(raw.bytes);
    struct pm_elf out,prior;memset(&out,0xa5,sizeof(out));prior=out;
    CHECK(pm_native_elf_parse(&f.native,false,&out)&&out.parsed&&out.size==1024&&f.stats==2);
    CHECK(out.phnum==3&&out.needed_count==1&&!strcmp(out.needed[0],"libc.so.6"));
    unsigned calls=f.calls;CHECK(!pm_native_elf_parse(&f.native,false,&out)&&f.calls==calls);
    for(unsigned at=1;at<=calls;at++) for(unsigned fault=1;fault<=11;fault++) if(fault!=6) {
        native_fresh(&f,1024);f.data=raw.bytes;f.data_size=sizeof(raw.bytes);f.fail_at=at;f.fault=fault;
        out=prior;CHECK(!pm_native_elf_parse(&f.native,false,&out)&&!memcmp(&out,&prior,sizeof(out)));
        CHECK(f.calls==at&&!pm_native_owner&&!f.native.busy&&f.result.uncertain);
        const char *first=f.result.reason;unsigned stopped=f.calls;
        CHECK(!pm_native_elf_parse(&f.native,false,&out)&&f.calls==stopped&&f.result.reason==first&&!memcmp(&out,&prior,sizeof(out)));
    }
    for(unsigned endpoint=1;endpoint<=2;endpoint++) {
        native_fresh(&f,1024);f.data=raw.bytes;f.data_size=sizeof(raw.bytes);f.mutate_at=endpoint;f.mutate_field=0;
        out=prior;CHECK(!pm_native_elf_parse(&f.native,false,&out)&&!memcmp(&out,&prior,sizeof(out)));
        CHECK(!f.native.busy&&!pm_native_owner&&f.result.uncertain);
    }
}
/* N2 memory-only syscall model; production transport is never invoked. */
struct acquire_model_hold {int fd,parent,flags;char name[256];struct statx stat;};
struct acquire_fixture {
    struct pm_result result;struct pm_acquire custody;struct pm_acquire_sys sys;
    struct acquire_model_hold model[48];size_t count;
    unsigned calls,opens,stats,links,closes,fail_at,fault;unsigned closed[128];int close_order[48];
    int forced_fd;unsigned change_field;bool change_named,change_fd,change_link,nul_link,replace_on_read;
    char link[PM_FS_PATH+1];size_t link_size;
};
static bool acquire_hit(struct acquire_fixture *f) {
    f->calls++;CHECK(f->custody.busy&&f->custody.in_call&&pm_acquire_owner==&f->custody);
    if(f->calls!=f->fail_at) return false;
    if(f->fault==4) {size_t out=99;CHECK(!pm_acquire_root(&f->custody,&out)&&out==99);}
    if(f->fault==5) f->custody.count++;
    if(f->fault==6) f->result.uncertain=true;
    if(f->fault==7) f->sys.close_fd=NULL;
    if(f->fault==8) CHECK(!pm_acquire_release(&f->custody));
    return true;
}
static struct acquire_model_hold *acquire_model(struct acquire_fixture *f,int fd) {
    for(size_t i=0;i<f->count;i++) if(f->model[i].fd==fd) return &f->model[i];
    CHECK(false);return NULL;
}
static int acquire_open(void *context,int parent,const char *name,int flags) {
    struct acquire_fixture *f=context;bool fail=acquire_hit(f);f->opens++;
    if(parent==AT_FDCWD) CHECK(!strcmp(name,"/")&&flags==PM_A_ROOT);
    else {CHECK(parent>=0&&name[0]!='/'&&strcmp(name,".")&&strcmp(name,".."));(void)acquire_model(f,parent);}
    if(fail&&f->fault==1) {errno=EMFILE;return -1;}
    int fd=f->forced_fd>=0?f->forced_fd:(int)f->count+3;
    if(fail&&f->fault==2) fd=64;
    if(fail&&f->fault==3) fd=65;
    for(size_t i=0;i<f->count;i++) if(f->model[i].fd==fd) return fd; /* impossible duplicate syscall result */
    CHECK(f->count<48);struct acquire_model_hold *h=&f->model[f->count];
    h->fd=fd;h->parent=parent;h->flags=flags;strcpy(h->name,name);
    h->stat.stx_mask=PM_N_MASK;h->stat.stx_mode=parent==AT_FDCWD||name[0]=='d'?0040755:name[0]=='s'?0120777:0100444;
    h->stat.stx_nlink=(h->stat.stx_mode&0170000)==0040000?2:1;
    h->stat.stx_size=(h->stat.stx_mode&0170000)==0120000?f->link_size:3;
    h->stat.stx_ino=100+f->count;h->stat.stx_mnt_id=11;h->stat.stx_dev_major=8;h->stat.stx_dev_minor=1;
    h->stat.stx_mtime.tv_nsec=14;h->stat.stx_ctime.tv_nsec=15;
    for(size_t i=0;i<f->count;i++) if(f->model[i].parent==parent&&!strcmp(f->model[i].name,name)) h->stat=f->model[i].stat;
    if(flags==PM_A_READ&&f->replace_on_read) h->stat.stx_ino++;
    f->count++;return fd;
}
static void acquire_mutate_stat(struct statx *s,unsigned field) {
    if(field==0) s->stx_mnt_id++;
    if(field==1) s->stx_dev_minor++;
    if(field==2) s->stx_ino++;
    if(field==3) s->stx_size++;
    if(field==4) s->stx_mode^=0100;
    if(field==5) s->stx_uid++;
    if(field==6) s->stx_gid++;
    if(field==7) s->stx_nlink++;
    if(field==8) s->stx_mtime.tv_nsec++;
    if(field==9) s->stx_ctime.tv_nsec++;
}
static int acquire_stat(void *context,int fd,const char *name,int flags,unsigned mask,struct statx *out) {
    struct acquire_fixture *f=context;bool fail=acquire_hit(f);f->stats++;CHECK(mask==PM_N_MASK);
    if(!name[0]) {CHECK(flags==(AT_EMPTY_PATH|AT_SYMLINK_NOFOLLOW));*out=acquire_model(f,fd)->stat;}
    else {
        CHECK(flags==AT_SYMLINK_NOFOLLOW);struct acquire_model_hold *h=NULL;
        for(size_t i=0;i<f->count;i++) if(f->model[i].parent==fd&&!strcmp(f->model[i].name,name)) h=&f->model[i];
        CHECK(h);*out=h->stat;
    }
    if((!name[0]&&f->change_fd)||(name[0]&&f->change_named)) acquire_mutate_stat(out,f->change_field);
    if(fail&&f->fault<=3) {errno=ENOSYS;return f->fault==1?-1:1;}
    return 0;
}
static int acquire_flags(void *context,int fd,int command) {
    struct acquire_fixture *f=context;bool fail=acquire_hit(f);struct acquire_model_hold *h=acquire_model(f,fd);
    if(fail&&f->fault<=3) {errno=EBADF;return f->fault==1?-1:command==F_GETFD?0:O_WRONLY;}
    CHECK(command==F_GETFD||command==F_GETFL);return command==F_GETFD?FD_CLOEXEC:h->flags&~O_CLOEXEC;
}
static ssize_t acquire_link(void *context,int fd,const char *name,char *out,size_t size) {
    struct acquire_fixture *f=context;bool fail=acquire_hit(f);f->links++;
    CHECK(!name[0]&&size==PM_FS_PATH+1&&(acquire_model(f,fd)->stat.stx_mode&0170000)==0120000);
    memcpy(out,f->link,f->link_size);if(f->change_link) out[0]^=1;if(f->nul_link) out[0]=0;
    if(fail&&f->fault<=3) {errno=EIO;return f->fault==1?-1:f->fault==2?(ssize_t)f->link_size-1:(ssize_t)size;}
    return (ssize_t)f->link_size;
}
static int acquire_close(void *context,int fd) {
    struct acquire_fixture *f=context;bool fail=acquire_hit(f);CHECK(fd>=0&&fd<128);
    CHECK(f->closes<48&&++f->closed[fd]==1);f->close_order[f->closes++]=fd;
    if(fail&&f->fault<=3) {errno=EINTR;return -1;}
    return 0;
}
/* Generation-aware preparation: lookup by address BEFORE fixture-field reads.
 * A terminal authority checkpoint needs no caller-storage read or transport;
 * this also avoids inspecting expired terminal stack contents at a reused address. */
static struct {
    unsigned live,terminal;uint64_t prior_lifetime;unsigned calls,closes;
    const char *first;bool uncertain;
} generation_prepared;
static void generation_prepare(struct acquire_fixture *f) {
    struct pm_generation_owner *g=pm_generation_find(&f->custody);
    if(!g) return;
    CHECK(!pm_acquire_owner&&!pm_native_owner);
    if(g->terminal) {
        CHECK(g->revoked&&g->shadow.count<=PM_FS_HOLDS&&!g->shadow.generation_live&&g->shadow.cleanup_attempted&&
            !g->shadow.busy&&!g->shadow.in_call);
        for(size_t i=0;i<g->shadow.count;i++)
            CHECK(!g->shadow.held[i].generation_live&&
                (!g->shadow.held[i].returned||g->shadow.held[i].close_attempted));
        generation_prepared.terminal++;
        return; /* authoritative terminal disposition; no stale fixture dereference */
    }
    CHECK(g->shadow.result==&f->result&&g->shadow.fixed_result==&f->result&&
        g->shadow.fixed_sys==&f->sys&&g->shadow.fixed_context==f);
    CHECK(pm_generation_auth(&f->custody,true)&&!g->revoked&&
        f->custody.context==f&&f->custody.fixed_context==f&&f->custody.sys==&f->sys&&
        f->custody.fixed_sys==&f->sys&&!f->custody.busy&&!f->custody.in_call&&
        !f->custody.cleanup_attempted&&f->count<=48&&f->closes==0);
    CHECK(!memcmp(&f->custody.fixed,&g->shadow.fixed,sizeof(f->custody.fixed)));
    for(size_t i=0;i<f->custody.count;i++) if(f->custody.held[i].returned) {
        bool found=false;
        for(size_t j=0;j<f->count;j++) if(f->model[j].fd==f->custody.held[i].fd) {
            CHECK(!found);found=true;
        }
        CHECK(found&&!f->custody.held[i].close_attempted);
    }
    const char *first=f->result.reason;bool uncertain=f->result.uncertain;
    (void)pm_acquire_release(&f->custody); /* real revocation/close, BEFORE any memset */
    CHECK(g->revoked&&g->terminal&&f->custody.cleanup_attempted&&
        !f->custody.busy&&!f->custody.in_call&&!pm_acquire_owner);
    if(first) CHECK(f->result.reason==first);
    if(uncertain) CHECK(f->result.uncertain);
    unsigned n=0;
    for(size_t i=f->custody.count;i>0;i--) {
        const struct pm_acquire_hold *h=&f->custody.held[i-1];
        CHECK(!h->generation_live);
        if(!h->returned) continue;
        CHECK(h->fd>=0&&h->fd<128&&h->close_attempted&&f->closed[h->fd]==1&&
            f->close_order[n++]==h->fd);
        if(h->close_result) CHECK(f->result.uncertain&&!h->closed);
    }
    CHECK(f->closes==n);
    generation_prepared.live++;generation_prepared.prior_lifetime=g->lifetime;
    generation_prepared.calls=f->calls;generation_prepared.closes=f->closes;
    generation_prepared.first=f->result.reason;generation_prepared.uncertain=f->result.uncertain;
    unsigned calls=f->calls;
    CHECK(pm_acquire_release(&f->custody)==f->custody.cleanup_ok&&f->calls==calls);
}
static void acquire_fresh(struct acquire_fixture *f) {
    generation_prepare(f);
    memset(f,0,sizeof(*f));pm_result_init(&f->result);f->forced_fd=-1;strcpy(f->link,"target");f->link_size=6;
    f->sys=(struct pm_acquire_sys){acquire_open,acquire_stat,acquire_flags,acquire_link,acquire_close};
    CHECK(pm_acquire_bind(&f->custody,&f->result,&f->sys,f)&&!f->calls&&f->custody.acl_capability_unproven);
}
static bool acquire_drive(struct acquire_fixture *f) {
    size_t root=99,dir=99,link=99,path=99,read=99;char bytes[PM_FS_PATH+1];
    return pm_acquire_root(&f->custody,&root)&&pm_acquire_component(&f->custody,root,"dir",3,PM_A_PATH,PM_A_DIRECTORY,&dir)&&
        pm_acquire_component(&f->custody,dir,"sym",3,PM_A_PATH,PM_A_LINK,&link)&&pm_acquire_link(&f->custody,link,bytes)&&
        pm_acquire_component(&f->custody,dir,"regular",7,PM_A_PATH,PM_A_REGULAR,&path)&&
        pm_acquire_component(&f->custody,dir,"regular",7,PM_A_READ,PM_A_REGULAR,&read)&&pm_acquire_observe(&f->custody,read);
}
static void acquire_cleanup_check(struct acquire_fixture *f) {
    unsigned calls=f->calls;(void)pm_acquire_release(&f->custody);CHECK(f->calls>=calls);
    unsigned count=0;
    for(size_t i=f->custody.count;i>0;i--) if(f->custody.held[i-1].returned) {
        struct pm_acquire_hold *h=&f->custody.held[i-1];CHECK(h->close_attempted&&f->closed[h->fd]==1);
        CHECK(f->close_order[count++]==h->fd);
    }
    CHECK(f->closes==count&&!f->custody.busy&&!f->custody.in_call&&!pm_acquire_owner);
    calls=f->calls;bool cached=f->custody.cleanup_ok;CHECK(pm_acquire_release(&f->custody)==cached&&f->calls==calls);
    size_t out=99;CHECK(!pm_acquire_root(&f->custody,&out)&&out==99&&f->calls==calls);
    CHECK(!pm_acquire_observe(&f->custody,0)&&f->calls==calls);nonadmitting(&f->result);
}
static void test_acquire_valid_models(void) {
    struct acquire_fixture f;acquire_fresh(&f);CHECK(acquire_drive(&f));
    CHECK(f.custody.count==5&&f.custody.held[2].link_seen&&!strcmp(f.custody.held[2].link,"target"));
    CHECK(f.custody.held[4].witness==3&&f.custody.acl_capability_unproven&&pm_pending(&f.result));
    nonadmitting(&f.result);acquire_cleanup_check(&f);
    for(int fd=0;fd<=63;fd+=63) {
        acquire_fresh(&f);f.forced_fd=fd;size_t root=99;CHECK(pm_acquire_root(&f.custody,&root)&&root==0&&f.custody.held[0].fd==fd);
        acquire_cleanup_check(&f);CHECK(f.closed[fd]==1);
    }
}
static void test_acquire_policy_and_bounds(void) {
    struct acquire_fixture f;size_t root,out;
    const char *bad[]={"","/absolute",".","..","a/b","a b","a\nb"};
    for(size_t i=0;i<sizeof(bad)/sizeof(bad[0]);i++) {
        acquire_fresh(&f);CHECK(pm_acquire_root(&f.custody,&root));unsigned calls=f.calls;out=99;
        CHECK(!pm_acquire_component(&f.custody,root,bad[i],strlen(bad[i]),PM_A_PATH,PM_A_ANY,&out)&&out==99&&f.calls==calls);
        acquire_cleanup_check(&f);
    }
    const int flags[]={PM_A_PATH|O_CREAT,PM_A_PATH&~O_NOFOLLOW,PM_A_READ|O_TRUNC,O_RDONLY,PM_A_ROOT};
    for(size_t i=0;i<sizeof(flags)/sizeof(flags[0]);i++) {
        acquire_fresh(&f);CHECK(pm_acquire_root(&f.custody,&root));unsigned calls=f.calls;out=99;
        CHECK(!pm_acquire_component(&f.custody,root,"regular",7,flags[i],PM_A_ANY,&out)&&out==99&&f.calls==calls);
        acquire_cleanup_check(&f);
    }
    for(size_t n=255;n<=256;n++) {
        acquire_fresh(&f);CHECK(pm_acquire_root(&f.custody,&root));char name[257];memset(name,'f',n);name[n]=0;out=99;
        if(n==255) CHECK(pm_acquire_component(&f.custody,root,name,n,PM_A_PATH,PM_A_REGULAR,&out));
        else {unsigned before=f.calls;CHECK(!pm_acquire_component(&f.custody,root,name,n,PM_A_PATH,PM_A_ANY,&out)&&out==99&&before==f.calls);}
        acquire_cleanup_check(&f);
    }
    acquire_fresh(&f);out=99;CHECK(!pm_acquire_open(&f.custody,-1,"/",1,PM_A_PATH,PM_A_DIRECTORY,&out)&&out==99&&!f.calls);
    acquire_cleanup_check(&f);
    acquire_fresh(&f);CHECK(pm_acquire_root(&f.custody,&root));
    for(size_t i=1;i<48;i++) {char name[32];int n=snprintf(name,sizeof(name),"f%zu",i);CHECK(n>0);
        CHECK(pm_acquire_component(&f.custody,root,name,(size_t)n,PM_A_PATH,PM_A_REGULAR,&out));}
    unsigned calls=f.calls;out=99;CHECK(f.custody.count==48&&!pm_acquire_component(&f.custody,root,"f49",3,PM_A_PATH,PM_A_ANY,&out));
    CHECK(out==99&&f.calls==calls);acquire_cleanup_check(&f);CHECK(f.closes==48);
    for(unsigned change=0;change<5;change++) {
        acquire_fresh(&f);CHECK(pm_acquire_root(&f.custody,&root));out=99;calls=f.calls;
        if(change==0) CHECK(!pm_acquire_component(&f.custody,48,"f",1,PM_A_PATH,PM_A_ANY,&out));
        if(change==1) CHECK(!pm_acquire_component(&f.custody,root,"f",1,PM_A_READ,PM_A_REGULAR,&out));
        if(change==2) {f.custody.context=NULL;CHECK(!pm_acquire_component(&f.custody,root,"f",1,PM_A_PATH,PM_A_ANY,&out));}
        if(change==3) {f.sys.stat_at=NULL;CHECK(!pm_acquire_observe(&f.custody,root));}
        if(change==4) CHECK(!pm_acquire_root(&f.custody,&out));
        CHECK(out==99&&f.calls==calls);acquire_cleanup_check(&f);
    }
}
static void test_acquire_fault_positions(void) {
    struct acquire_fixture f;acquire_fresh(&f);CHECK(acquire_drive(&f));unsigned calls=f.calls;
    for(unsigned at=1;at<=calls;at++) for(unsigned fault=1;fault<=8;fault++) {
        acquire_fresh(&f);f.fail_at=at;f.fault=fault;CHECK(!acquire_drive(&f));
        CHECK(f.result.state==PM_RESULT_REFUSED&&f.result.uncertain&&!f.custody.busy&&!pm_acquire_owner);
        const char *first=f.result.reason;unsigned stopped=f.calls;size_t out=99;
        CHECK(!pm_acquire_root(&f.custody,&out)&&out==99&&f.calls==stopped&&f.result.reason==first);
        acquire_cleanup_check(&f);CHECK(f.result.reason==first);
    }
    /* Duplicate return is not adopted/closed twice; out-of-range gets only
     * a quarantine disposition and one close attempt, never a usable index. */
    for(int fd=3;fd<=64;fd+=61) {
        acquire_fresh(&f);size_t root,out=99;CHECK(pm_acquire_root(&f.custody,&root));f.forced_fd=fd;
        CHECK(!pm_acquire_component(&f.custody,root,"f",1,PM_A_PATH,PM_A_REGULAR,&out)&&out==99);
        CHECK(f.custody.return_anomaly);acquire_cleanup_check(&f);CHECK(f.closed[fd]==1);
    }
}
static void test_acquire_identity_and_link_changes(void) {
    struct acquire_fixture f;size_t root,index;
    for(unsigned named=0;named<2;named++) for(unsigned field=0;field<10;field++) {
        acquire_fresh(&f);CHECK(pm_acquire_root(&f.custody,&root));
        f.change_named=named!=0;f.change_fd=!named;f.change_field=field;
        CHECK(!pm_acquire_observe(&f.custody,root));acquire_cleanup_check(&f);
    }
    acquire_fresh(&f);CHECK(pm_acquire_root(&f.custody,&root));
    CHECK(pm_acquire_component(&f.custody,root,"regular",7,PM_A_PATH,PM_A_REGULAR,&index));
    f.replace_on_read=true;size_t changed=99;
    CHECK(!pm_acquire_component(&f.custody,root,"regular",7,PM_A_READ,PM_A_REGULAR,&changed)&&changed==99);
    CHECK(!strcmp(f.result.reason,"ACQUIRE_READ_SUBSTITUTED"));acquire_cleanup_check(&f);
    for(unsigned change=0;change<4;change++) {
        acquire_fresh(&f);CHECK(pm_acquire_root(&f.custody,&root));
        CHECK(pm_acquire_component(&f.custody,root,"sym",3,PM_A_PATH,PM_A_LINK,&index));
        char out[PM_FS_PATH+1],prior[PM_FS_PATH+1];memset(out,0xa5,sizeof(out));memcpy(prior,out,sizeof(out));
        if(change==0) f.nul_link=true;
        if(change==1) f.link_size--;
        if(change==2) {CHECK(pm_acquire_link(&f.custody,index,out));f.change_link=true;memcpy(prior,out,sizeof(out));}
        if(change==3) f.link_size++;
        CHECK(!pm_acquire_link(&f.custody,index,out)&&!memcmp(out,prior,sizeof(out)));acquire_cleanup_check(&f);
    }
    acquire_fresh(&f);memset(f.link,'a',4096);f.link_size=4096;f.link[4096]=0;
    CHECK(pm_acquire_root(&f.custody,&root)&&pm_acquire_component(&f.custody,root,"sym",3,PM_A_PATH,PM_A_LINK,&index));
    char out[PM_FS_PATH+1];CHECK(pm_acquire_link(&f.custody,index,out)&&strlen(out)==4096);acquire_cleanup_check(&f);
}
static void test_acquire_close_and_aliases(void) {
    struct acquire_fixture f;size_t out=99;
    for(unsigned position=0;position<5;position++) for(unsigned fault=1;fault<=8;fault++) {
        acquire_fresh(&f);CHECK(acquire_drive(&f));f.fail_at=f.calls+position+1;f.fault=fault;
        CHECK(!pm_acquire_release(&f.custody));CHECK(f.closes==5&&f.result.uncertain);acquire_cleanup_check(&f);
    }
    acquire_fresh(&f);CHECK(!pm_acquire_root(&f.custody,NULL)&&!f.calls);
    CHECK(!pm_acquire_root(&f.custody,(size_t *)&f.custody)&&!f.calls&&!f.custody.root_attempted);
    CHECK(!pm_acquire_bind(&f.custody,&f.result,&f.sys,&f)&&!f.calls);
    acquire_fresh(&f);pm_fail(&f.result,"FIRST");CHECK(!pm_acquire_root(&f.custody,&out)&&out==99&&!f.calls);
    acquire_cleanup_check(&f);CHECK(!strcmp(f.result.reason,"FIRST"));
    acquire_fresh(&f);CHECK(pm_acquire_release(&f.custody));unsigned calls=f.calls;
    CHECK(!pm_acquire_root(&f.custody,&out)&&out==99&&f.calls==calls);
}
/* N3a: fixed-name, NULL/zero-size fgetxattr model. No production syscall. */
struct xattr_fixture {
    struct acquire_fixture base;struct pm_xattr_state state;struct pm_xattr_sys sys;
    struct pm_xattr_observation out,prior;size_t witness;
    unsigned gets,at,action,field;ssize_t value;int error;
};
static int xattr_flags(void *context,int fd,int command) {
    struct xattr_fixture *f=context;int result=acquire_flags(&f->base,fd,command);
    if(f->base.calls==f->at) {
        if(f->action==10) f->state.tried++;
        if(f->action==11) CHECK(!pm_xattr_probe_with(&f->base.custody,&f->state,f->witness,&f->sys,f,&f->out));
        if(f->action==12) result|=O_APPEND;
    }
    return result;
}
static ssize_t xattr_get(void *context,int fd,const char *name,void *value,size_t size) {
    struct xattr_fixture *f=context;struct acquire_fixture *b=&f->base;
    static const char *const names[]={"system.posix_acl_access","system.posix_acl_default","security.capability"};
    CHECK(f->gets<3&&b->custody.in_call&&b->custody.busy&&f->state.in_call&&f->state.busy);
    CHECK(pm_acquire_owner==&b->custody&&fd==b->custody.held[f->state.observer].fd&&!value&&!size);
    CHECK(!strcmp(name,names[f->gets++]));
    if(f->gets==f->at) {
        if(f->action==1) {errno=f->error;return f->value;}
        if(f->action==2) CHECK(!pm_xattr_probe_with(&b->custody,&f->state,f->witness,&f->sys,f,&f->out));
        if(f->action==3) CHECK(!pm_acquire_release(&b->custody));
        if(f->action==4) f->state.witness++;
        if(f->action==5) f->sys.get=NULL;
        if(f->action==6) acquire_mutate_stat(&acquire_model(b,fd)->stat,f->field);
        if(f->action==7) acquire_model(b,fd)->flags^=O_NONBLOCK;
        if(f->action==8) b->custody.count++;
        if(f->action==9) pm_fail(&b->result,"XATTR_FIRST");
    }
    errno=ENODATA;return -1;
}
static void xattr_fresh(struct xattr_fixture *f,unsigned type) {
    generation_prepare(&f->base); /* must precede the ENCLOSING memset */
    memset(f,0,sizeof(*f));size_t root;
    /* Select the synthetic callbacks BEFORE the single normal bind. */
    pm_result_init(&f->base.result);f->base.forced_fd=-1;strcpy(f->base.link,"target");f->base.link_size=6;
    f->base.sys=(struct pm_acquire_sys){acquire_open,acquire_stat,xattr_flags,acquire_link,acquire_close};
    CHECK(pm_acquire_bind(&f->base.custody,&f->base.result,&f->base.sys,&f->base)&&!f->base.calls&&
        f->base.custody.acl_capability_unproven);
    CHECK(pm_acquire_root(&f->base.custody,&root));
    const char *name=type==0?"regular":type==1?"dir":"sym";
    enum pm_acquire_intent intent=type==0?PM_A_REGULAR:type==1?PM_A_DIRECTORY:PM_A_LINK;
    CHECK(pm_acquire_component(&f->base.custody,root,name,strlen(name),PM_A_PATH,intent,&f->witness));
    f->sys.get=xattr_get;memset(&f->out,0xa5,sizeof(f->out));memcpy(&f->prior,&f->out,sizeof(f->out));
}
static bool xattr_call(struct xattr_fixture *f) {
    return pm_xattr_probe_with(&f->base.custody,&f->state,f->witness,&f->sys,f,&f->out);
}
static void xattr_rejected(struct xattr_fixture *f) {
    CHECK(!xattr_call(f)&&!memcmp(&f->out,&f->prior,sizeof(f->out)));
    CHECK(!f->state.busy&&!f->state.in_call&&!f->base.custody.busy&&!f->base.custody.in_call&&!pm_acquire_owner);
    unsigned calls=f->base.calls,gets=f->gets;const char *first=f->base.result.reason;
    CHECK(!xattr_call(f)&&f->base.calls==calls&&f->gets==gets&&f->base.result.reason==first);
    nonadmitting(&f->base.result);acquire_cleanup_check(&f->base);
    CHECK(f->base.result.reason==first);
}
static void test_xattr_regular_directory_observations(void) {
    struct xattr_fixture f;
    for(unsigned type=0;type<2;type++) {
        xattr_fresh(&f,type);CHECK(xattr_call(&f)&&f.gets==3&&f.state.tried==7);
        CHECK(f.out.enodata_mask==7&&f.out.witness==f.witness&&f.out.observer==2);
        CHECK(f.out.acl_capability_unproven&&f.out.custody_close_unproven&&f.out.symlinks_unproven);
        CHECK(f.base.custody.acl_capability_unproven&&pm_pending(&f.base.result));
        CHECK(pm_identity_equal(&f.out.identity,&f.base.custody.held[f.witness].identity));
        CHECK(f.base.custody.held[2].flags==(PM_A_READ|(type?O_DIRECTORY:0)));
        CHECK(f.base.custody.count==3&&!f.base.closes);
        for(unsigned i=0;i<3;i++) CHECK(f.state.returns[i]==-1&&f.state.errors[i]==ENODATA);
        memcpy(&f.prior,&f.out,sizeof(f.out));unsigned calls=f.base.calls;
        CHECK(!xattr_call(&f)&&f.base.calls==calls&&!memcmp(&f.out,&f.prior,sizeof(f.out)));
        acquire_cleanup_check(&f.base);CHECK(f.base.closes==3);
    }
}
static void test_xattr_present_and_errno_matrix(void) {
    struct xattr_fixture f;
    const int errors[]={0,ENOTSUP,EOPNOTSUPP,EBADF,EPERM,EACCES,ERANGE,EINTR,EIO,EINVAL,ENOSYS};
    for(unsigned type=0;type<2;type++) for(unsigned attr=1;attr<=3;attr++) {
        for(unsigned positive=0;positive<3;positive++) {
            xattr_fresh(&f,type);f.at=attr;f.action=1;f.value=positive==2?SSIZE_MAX:(ssize_t)positive;
            f.error=ENODATA;xattr_rejected(&f);CHECK(f.gets==attr&&f.state.tried==((1U<<attr)-1));
            CHECK(!strcmp(f.base.result.reason,"XATTR_PRESENT"));
        }
        for(size_t i=0;i<sizeof(errors)/sizeof(errors[0]);i++) {
            xattr_fresh(&f,type);f.at=attr;f.action=1;f.value=-1;f.error=errors[i];
            xattr_rejected(&f);CHECK(f.gets==attr&&f.state.errors[attr-1]==errors[i]);
        }
        xattr_fresh(&f,type);f.at=attr;f.action=1;f.value=-2;f.error=ENODATA;xattr_rejected(&f);
    }
}
static void test_xattr_transport_and_reentry_positions(void) {
    struct xattr_fixture f;
    for(unsigned type=0;type<2;type++) {
        xattr_fresh(&f,type);unsigned start=f.base.calls;CHECK(xattr_call(&f));unsigned calls=f.base.calls-start;
        acquire_cleanup_check(&f.base);
        for(unsigned at=1;at<=calls;at++) for(unsigned fault=1;fault<=8;fault++) {
            xattr_fresh(&f,type);f.base.fail_at=f.base.calls+at;f.base.fault=fault;
            unsigned start_calls=f.base.calls;xattr_rejected(&f);
            CHECK(f.base.calls==start_calls+at+f.base.closes);
        }
        for(unsigned attr=1;attr<=3;attr++) for(unsigned action=2;action<=9;action++) if(action!=6&&action!=7) {
            xattr_fresh(&f,type);f.at=attr;f.action=action;xattr_rejected(&f);CHECK(f.gets==attr);
            if(action==9) CHECK(!strcmp(f.base.result.reason,"XATTR_FIRST"));
        }
    }
}
static void test_xattr_identity_and_flags(void) {
    struct xattr_fixture f;
    for(unsigned type=0;type<2;type++) for(unsigned field=0;field<10;field++) {
        /* Independent held and named observations, before opening. */
        for(unsigned named=0;named<2;named++) {
            xattr_fresh(&f,type);f.base.change_named=named!=0;f.base.change_fd=!named;f.base.change_field=field;
            unsigned opens=f.base.opens;xattr_rejected(&f);CHECK(f.base.opens==opens&&!f.gets);
        }
        /* Change the observer after the last probe, before endpoint gates. */
        xattr_fresh(&f,type);f.at=3;f.action=6;f.field=field;xattr_rejected(&f);CHECK(f.gets==3);
    }
    for(unsigned type=0;type<2;type++) {
        xattr_fresh(&f,type);f.at=3;f.action=7;xattr_rejected(&f);
        for(unsigned action=10;action<=12;action++) {
            xattr_fresh(&f,type);f.action=action;f.at=f.base.calls+(action==12?2:1);
            unsigned start=f.base.calls;xattr_rejected(&f);
            CHECK(!f.gets&&f.base.calls==start+(action==12?2:1)+f.base.closes);
        }
    }
    xattr_fresh(&f,0);f.base.replace_on_read=true;xattr_rejected(&f);CHECK(!f.gets);
}
static void test_xattr_custody_bounds_and_close(void) {
    struct xattr_fixture f;
    for(unsigned duplicate=0;duplicate<2;duplicate++) {
        xattr_fresh(&f,0);f.base.forced_fd=duplicate?f.base.custody.held[f.witness].fd:64;
        xattr_rejected(&f);CHECK(f.base.custody.return_anomaly&&!f.gets);
        CHECK(f.base.closed[f.base.forced_fd]==1);
    }
    for(unsigned total=47;total<=48;total++) {
        xattr_fresh(&f,0);size_t index;
        while(f.base.custody.count<total) {
            char name[32];int n=snprintf(name,sizeof(name),"f%zu",f.base.custody.count);CHECK(n>0);
            CHECK(pm_acquire_component(&f.base.custody,0,name,(size_t)n,PM_A_PATH,PM_A_REGULAR,&index));
        }
        if(total==47) {CHECK(xattr_call(&f)&&f.base.custody.count==48);acquire_cleanup_check(&f.base);}
        else {unsigned calls=f.base.calls;xattr_rejected(&f);CHECK(f.base.calls==calls+48&&!f.gets);}
        CHECK(f.base.closes==48);
    }
    for(unsigned type=0;type<2;type++) for(unsigned position=0;position<3;position++) for(unsigned fault=1;fault<=8;fault++) {
        xattr_fresh(&f,type);CHECK(xattr_call(&f));memcpy(&f.prior,&f.out,sizeof(f.out));
        f.base.fail_at=f.base.calls+position+1;f.base.fault=fault;
        CHECK(!pm_acquire_release(&f.base.custody)&&f.base.result.uncertain&&f.base.closes==3);
        CHECK(f.out.custody_close_unproven&&f.out.acl_capability_unproven);
        unsigned calls=f.base.calls,gets=f.gets;CHECK(!xattr_call(&f)&&calls==f.base.calls&&gets==f.gets);
        CHECK(!memcmp(&f.out,&f.prior,sizeof(f.out)));acquire_cleanup_check(&f.base);
    }
}
static void test_xattr_unproven_and_interfaces(void) {
    struct xattr_fixture f;
    xattr_fresh(&f,2);unsigned calls=f.base.calls;xattr_rejected(&f);
    CHECK(f.base.calls==calls+2&&!f.gets&&!strcmp(f.base.result.reason,"XATTR_SYMLINK_UNPROVEN"));
    xattr_fresh(&f,0);f.witness=0;calls=f.base.calls;xattr_rejected(&f);CHECK(f.base.calls==calls+2&&!f.gets);
    xattr_fresh(&f,0);pm_fail(&f.base.result,"FIRST");xattr_rejected(&f);CHECK(!strcmp(f.base.result.reason,"FIRST"));
    xattr_fresh(&f,0);CHECK(pm_acquire_release(&f.base.custody));calls=f.base.calls;
    CHECK(!xattr_call(&f)&&f.base.calls==calls&&!f.gets&&!memcmp(&f.out,&f.prior,sizeof(f.out)));
    xattr_fresh(&f,0);calls=f.base.calls;
    CHECK(!pm_xattr_probe_with(NULL,&f.state,f.witness,&f.sys,&f,&f.out));
    CHECK(!pm_xattr_probe_with(&f.base.custody,NULL,f.witness,&f.sys,&f,&f.out));
    CHECK(!pm_xattr_probe_with(&f.base.custody,&f.state,f.witness,NULL,&f,&f.out));
    CHECK(!pm_xattr_probe_with(&f.base.custody,&f.state,f.witness,&f.sys,&f,NULL));
    CHECK(!pm_xattr_probe_with(&f.base.custody,&f.state,f.witness,&f.sys,&f,(struct pm_xattr_observation *)&f.state));
    CHECK(f.base.calls==calls&&!f.gets&&!f.state.started&&!memcmp(&f.out,&f.prior,sizeof(f.out)));
    acquire_cleanup_check(&f.base);
}
static void test_xattr_mixed_cached_link_no_transport(void) {
    struct xattr_fixture f;
    for(unsigned type=0;type<2;type++) {
        xattr_fresh(&f,type);size_t link;char text[PM_FS_PATH+1];
        CHECK(pm_acquire_component(&f.base.custody,0,"sym",3,PM_A_PATH,PM_A_LINK,&link));
        CHECK(pm_acquire_link(&f.base.custody,link,text)&&f.base.custody.held[link].link_seen);
        CHECK(link!=f.witness&&f.base.custody.held[f.witness].ready);
        CHECK((f.base.custody.held[f.witness].identity.mode&0170000)==(type?0040000:0100000));
        unsigned calls=f.base.calls,opens=f.base.opens,stats=f.base.stats,links=f.base.links,closes=f.base.closes;
        size_t count=f.base.custody.count;
        struct pm_acquire_hold prior[PM_FS_HOLDS];memcpy(prior,f.base.custody.held,sizeof(prior));
        CHECK(f.base.custody.acl_capability_unproven);
        for(unsigned attempt=0;attempt<2;attempt++) {
            CHECK(!xattr_call(&f)&&!memcmp(&f.out,&f.prior,sizeof(f.out)));
            CHECK(f.base.calls==calls&&f.base.opens==opens&&f.base.stats==stats&&f.base.links==links&&f.base.closes==closes);
            CHECK(!f.gets&&!f.state.tried&&!f.state.started&&f.state.poisoned);
            CHECK(f.base.custody.count==count&&!memcmp(prior,f.base.custody.held,sizeof(prior)));
            CHECK(f.base.custody.acl_capability_unproven&&f.base.result.uncertain);
            CHECK(!f.state.busy&&!f.state.in_call&&!f.base.custody.busy&&!f.base.custody.in_call&&!pm_acquire_owner);
            CHECK(!strcmp(f.base.result.reason,"XATTR_CACHED_LINK_CUSTODY_UNPROVEN"));
            nonadmitting(&f.base.result);
        }
        acquire_cleanup_check(&f.base); /* N2 disposition is separate from the zero-transport probe. */
    }
}
/* New generation groups: synthetic outcomes only; no production dispatch.
 * These callbacks are local test seams, not issuer reset/export APIs. */
static struct generation_fault_state {
    struct acquire_fixture *target;unsigned at,seen,action,close_checks;
} generation_fault;
static void generation_event(struct acquire_fixture *f) {
    if(generation_fault.target!=f) return;
    generation_fault.seen++;
    if(generation_fault.seen!=generation_fault.at) return;
    struct pm_generation_owner *g=pm_generation_find(&f->custody);CHECK(g);
    if(generation_fault.action==1) pm_generation_revoke(&f->custody);
    if(generation_fault.action==2) {
        uint64_t next;CHECK(pm_add_u64(pm_generation_rows,1,&next));pm_generation_rows=next;
    }
    if(generation_fault.action==3) g->shadow.count++;
    if(generation_fault.action==4) {
        size_t out=99;CHECK(!pm_acquire_root(&f->custody,&out)&&out==99);
    }
}
static int generation_open(void *ctx,int parent,const char *name,int flags) {
    int fd=acquire_open(ctx,parent,name,flags);generation_event(ctx);return fd;
}
static int generation_stat(void *ctx,int fd,const char *name,int flags,unsigned mask,struct statx *out) {
    int rc=acquire_stat(ctx,fd,name,flags,mask,out);generation_event(ctx);return rc;
}
static int generation_flags(void *ctx,int fd,int command) {
    int rc=acquire_flags(ctx,fd,command);generation_event(ctx);return rc;
}
static ssize_t generation_link(void *ctx,int fd,const char *name,char *out,size_t size) {
    ssize_t rc=acquire_link(ctx,fd,name,out,size);generation_event(ctx);return rc;
}
static int generation_close(void *ctx,int fd) {
    struct acquire_fixture *f=ctx;struct pm_generation_owner *g=pm_generation_find(&f->custody);
    CHECK(g&&g->revoked&&!g->terminal&&!f->custody.generation_live);
    for(size_t i=0;i<f->custody.count;i++) CHECK(!f->custody.held[i].generation_live);
    if(generation_fault.target==f) generation_fault.close_checks++;
    int rc=acquire_close(ctx,fd);generation_event(f);return rc;
}
static ssize_t generation_get(void *ctx,int fd,const char *name,void *out,size_t size) {
    struct xattr_fixture *f=ctx;ssize_t rc=xattr_get(ctx,fd,name,out,size);generation_event(&f->base);return rc;
}
static void generation_fresh(struct acquire_fixture *f) {
    generation_prepare(f);memset(f,0,sizeof(*f));pm_result_init(&f->result);
    f->forced_fd=-1;strcpy(f->link,"target");f->link_size=6;
    f->sys=(struct pm_acquire_sys){generation_open,generation_stat,generation_flags,generation_link,generation_close};
    CHECK(pm_acquire_bind(&f->custody,&f->result,&f->sys,f)&&!f->calls);
    generation_fault=(struct generation_fault_state){.target=f};
}
static void generation_xattr_fresh(struct xattr_fixture *f) {
    generation_prepare(&f->base);memset(f,0,sizeof(*f));
    generation_fresh(&f->base);size_t root;
    CHECK(pm_acquire_root(&f->base.custody,&root)&&
        pm_acquire_component(&f->base.custody,root,"regular",7,PM_A_PATH,PM_A_REGULAR,&f->witness));
    f->sys.get=generation_get;memset(&f->out,0xa5,sizeof(f->out));f->prior=f->out;
    generation_fault=(struct generation_fault_state){.target=&f->base};
}
static void test_acquire_generation_lifetime_reuse(void) {
    static struct acquire_fixture f;static struct xattr_fixture x;
    CHECK(!pm_generation_find(&f.custody)&&!pm_generation_find(&x.base.custody));
    generation_fresh(&f);CHECK(acquire_drive(&f));
    struct pm_acquire_reference old,current;CHECK(pm_acquire_reference_export(&f.custody,4,&old));
    uint64_t lifetime=f.custody.lifetime_generation;unsigned prepared=generation_prepared.live;
    acquire_fresh(&f); /* real five-row cleanup before memset; counters now start at zero */
    CHECK(generation_prepared.live==prepared+1&&generation_prepared.closes==5&&
        generation_fault.close_checks==5&&!f.calls&&!f.closes&&f.custody.lifetime_generation>lifetime);
    CHECK(acquire_drive(&f)&&pm_acquire_reference_export(&f.custody,4,&current));
    CHECK(old.fd==current.fd&&pm_identity_equal(&old.identity,&current.identity)&&
        old.lifetime!=current.lifetime&&old.row!=current.row&&!pm_acquire_reference_valid(&old));
    struct pm_acquire snapshot=f.custody;struct pm_result separate;pm_result_init(&separate);
    memset(&f.custody,0,sizeof(f.custody)); /* deliberately bypass preparation */
    CHECK(!pm_acquire_bind(&f.custody,&separate,&f.sys,&f)&&!f.custody.initialized);
    CHECK(pm_generation_find(&f.custody)->lifetime==current.lifetime);
    f.custody=snapshot;CHECK(pm_acquire_reference_valid(&current));acquire_cleanup_check(&f);
    unsigned closes=generation_fault.close_checks;acquire_fresh(&f);
    CHECK(generation_fault.close_checks==closes&&!f.calls); /* already-terminal no dispatch */
    CHECK(!pm_acquire_bind(&f.custody,&f.result,&f.sys,&f)); /* poisoned zero-row lifetime */
    prepared=generation_prepared.live;acquire_fresh(&f);
    CHECK(generation_prepared.live==prepared+1&&generation_prepared.uncertain&&
        generation_prepared.first&&!f.calls&&!f.closes);acquire_cleanup_check(&f);
    xattr_fresh(&x,0); /* genuinely unregistered outer fixture */
    CHECK(xattr_call(&x)&&pm_acquire_reference_export(&x.base.custody,x.witness,&old));
    lifetime=x.base.custody.lifetime_generation;prepared=generation_prepared.live;
    xattr_fresh(&x,0);
    CHECK(generation_prepared.live==prepared+1&&generation_prepared.closes==3&&
        x.base.custody.lifetime_generation>lifetime&&!pm_acquire_reference_valid(&old)&&x.base.closes==0);
    acquire_cleanup_check(&x.base);unsigned terminals=generation_prepared.terminal;
    xattr_fresh(&x,0);CHECK(generation_prepared.terminal>terminals&&x.base.closes==0);
    acquire_cleanup_check(&x.base);
    acquire_fresh(&x.base);CHECK(!x.base.custody.count);
    CHECK(!pm_acquire_bind(&x.base.custody,&x.base.result,&x.base.sys,&x.base));
    prepared=generation_prepared.live;xattr_fresh(&x,0);
    CHECK(generation_prepared.live==prepared+1&&generation_prepared.uncertain&&
        generation_prepared.closes==0&&x.base.closes==0);acquire_cleanup_check(&x.base);
    generation_fault.target=NULL;
}
static void test_acquire_generation_row_paths(void) {
    struct acquire_fixture f;acquire_fresh(&f);CHECK(acquire_drive(&f));
    uint64_t prior=0;
    for(size_t i=0;i<f.custody.count;i++) {
        struct pm_acquire_reference v;CHECK(pm_acquire_reference_export(&f.custody,i,&v));
        CHECK(v.row>prior&&v.lifetime==f.custody.lifetime_generation&&v.index==i&&v.fd==f.custody.held[i].fd);
        prior=v.row;CHECK(v.requires_fs_revalidation&&v.acl_capability_unproven&&v.custody_close_unproven&&v.symlinks_unproven);
    }
    acquire_cleanup_check(&f);
    for(unsigned failure=0;failure<3;failure++) {
        acquire_fresh(&f);size_t root=99,out=99;CHECK(pm_acquire_root(&f.custody,&root));
        uint64_t issued=pm_generation_rows;
        if(failure==0) {f.fail_at=f.calls+1;f.fault=1;}
        else f.forced_fd=failure==1?f.custody.held[root].fd:64;
        CHECK(!pm_acquire_component(&f.custody,root,"regular",7,PM_A_PATH,PM_A_REGULAR,&out));
        CHECK(out==99&&pm_generation_rows==issued+1&&f.custody.held[1].row_generation==issued+1);
        struct pm_acquire_reference v,unchanged;memset(&v,0xa5,sizeof(v));unchanged=v;
        CHECK(!pm_acquire_reference_export(&f.custody,1,&v)&&!memcmp(&v,&unchanged,sizeof(v)));
        acquire_cleanup_check(&f);CHECK(pm_generation_rows==issued+1);
    }
    struct xattr_fixture x;xattr_fresh(&x,0);prior=pm_generation_rows;
    CHECK(xattr_call(&x)&&pm_generation_rows==prior+1&&x.base.custody.held[2].row_generation==prior+1);
    struct pm_acquire_reference v;CHECK(pm_acquire_reference_export(&x.base.custody,2,&v)&&v.index==x.out.observer);
    acquire_cleanup_check(&x.base);
    xattr_fresh(&x,0);x.base.fail_at=x.base.calls+1;x.base.fault=1; /* pre-open observer validation */
    prior=pm_generation_rows;xattr_rejected(&x);CHECK(pm_generation_rows==prior);
    for(unsigned failure=0;failure<3;failure++) {
        xattr_fresh(&x,0);
        if(failure) x.base.forced_fd=failure==1?x.base.custody.held[x.witness].fd:64;
        else {
            /* Baseline observer open is after all existing custody endpoint calls. */
            x.base.fail_at=x.base.calls+4*(unsigned)x.base.custody.count+1;x.base.fault=1;
        }
        prior=pm_generation_rows;xattr_rejected(&x);CHECK(pm_generation_rows==prior+1);
    }
    acquire_fresh(&f);size_t root,out;CHECK(pm_acquire_root(&f.custody,&root));
    for(size_t i=1;i<PM_FS_HOLDS;i++) {
        char name[32];int n=snprintf(name,sizeof(name),"f%zu",i);
        CHECK(n>0&&pm_acquire_component(&f.custody,root,name,(size_t)n,PM_A_PATH,PM_A_REGULAR,&out));
    }
    prior=pm_generation_rows;unsigned calls=f.calls;out=99;
    CHECK(!pm_acquire_component(&f.custody,root,"extra",5,PM_A_PATH,PM_A_REGULAR,&out));
    CHECK(out==99&&f.calls==calls&&pm_generation_rows==prior);acquire_cleanup_check(&f);
}
static void test_acquire_generation_authentication(void) {
    struct acquire_fixture f,other;acquire_fresh(&f);CHECK(acquire_drive(&f));acquire_fresh(&other);
    struct pm_acquire_reference good,bad,out,unchanged;
    CHECK(pm_acquire_reference_export(&f.custody,4,&good));
    unsigned calls=f.calls;struct pm_acquire_reference zero={0};CHECK(!pm_acquire_reference_valid(&zero));
    for(unsigned field=0;field<21;field++) {
        bad=good;
        if(field==0) bad.owner=NULL;
        if(field==1) bad.owner=&other.custody;
        if(field==2) bad.lifetime=0;
        if(field==3) bad.lifetime++;
        if(field==4) bad.row++;
        if(field==5) bad.index=0;
        if(field==6) bad.fd++;
        if(field==7) bad.identity.mount++;
        if(field==8) bad.identity.device++;
        if(field==9) bad.identity.inode++;
        if(field==10) bad.identity.size++;
        if(field==11) bad.identity.mode++;
        if(field==12) bad.identity.uid++;
        if(field==13) bad.identity.gid++;
        if(field==14) bad.identity.nlink++;
        if(field==15) bad.identity.mtime_ns++;
        if(field==16) bad.identity.ctime_ns++;
        if(field==17) bad.requires_fs_revalidation=false;
        if(field==18) bad.acl_capability_unproven=false;
        if(field==19) bad.custody_close_unproven=false;
        if(field==20) bad.symlinks_unproven=false;
        CHECK(!pm_acquire_reference_valid(&bad)&&f.calls==calls);
    }
    memset(&out,0xa5,sizeof(out));unchanged=out;
    CHECK(!pm_acquire_reference_export(&f.custody,PM_FS_HOLDS,&out)&&!memcmp(&out,&unchanged,sizeof(out)));
    struct pm_acquire_hold saved=f.custody.held[4];
    for(unsigned field=0;field<6;field++) {
        f.custody.held[4]=saved;
        if(field==0) f.custody.held[4].quarantined=true;
        if(field==1) f.custody.held[4].ready=false;
        if(field==2) f.custody.held[4].returned=false;
        if(field==3) f.custody.held[4].close_attempted=true;
        if(field==4) f.custody.held[4].row_generation++;
        if(field==5) f.custody.held[4].generation_live=false;
        CHECK(!pm_acquire_reference_valid(&good)&&!pm_acquire_reference_export(&f.custody,4,&out)&&
            !memcmp(&out,&unchanged,sizeof(out))&&f.calls==calls);
    }
    f.custody.held[4]=saved;struct pm_acquire old=f.custody;
    acquire_cleanup_check(&f);struct pm_acquire terminal=f.custody;
    f.custody=old;CHECK(!pm_acquire_reference_valid(&good)&&!pm_acquire_release(&f.custody));
    f.custody=terminal;acquire_fresh(&f);
    f.custody=old;CHECK(!pm_acquire_reference_valid(&good)); /* old lifetime cannot revive at same address */
    f.custody=pm_generation_find(&f.custody)->shadow;acquire_cleanup_check(&f);acquire_cleanup_check(&other);
    acquire_fresh(&f);CHECK(acquire_drive(&f)&&pm_acquire_reference_export(&f.custody,4,&good));
    old=f.custody;pm_acquire_bad(&f.custody,"GENERATION_STICKY_REFUSAL");struct pm_result refused=f.result;
    f.custody=old;pm_result_init(&f.result); /* neither caller snapshot nor result reset revives borrowing */
    CHECK(pm_generation_find(&f.custody)->refused&&!pm_acquire_reference_valid(&good));
    f.result=refused;f.custody.poisoned=true;acquire_cleanup_check(&f);
    /* Current-lifetime result substitution refuses work but preserves real cleanup. */
    for(unsigned direct=0;direct<2;direct++) for(unsigned first=0;first<2;first++) for(unsigned both=0;both<2;both++) {
        acquire_fresh(&f);CHECK(acquire_drive(&f)&&pm_acquire_reference_export(&f.custody,4,&good));
        struct pm_result replacement,prior_result;pm_result_init(&replacement);prior_result=replacement;
        if(first) pm_fail(&f.result,"GENERATION_RESULT_PIN_FIRST");
        f.custody.result=&replacement;if(both) f.custody.fixed_result=&replacement;
        unsigned before=f.calls,opens=f.opens;size_t rows=f.custody.count,index=99;
        if(!direct) {
            CHECK(!pm_acquire_component(&f.custody,0,"another",7,PM_A_PATH,PM_A_REGULAR,&index));
            CHECK(index==99&&f.calls==before&&f.opens==opens&&f.custody.count==rows);
            memset(&out,0xa5,sizeof(out));unchanged=out;
            CHECK(!pm_acquire_reference_export(&f.custody,4,&out)&&!memcmp(&out,&unchanged,sizeof(out)));
        }
        CHECK(!pm_acquire_release(&f.custody)); /* direct path also repairs before preliminary auth */
        CHECK(f.custody.result==&f.result&&f.custody.fixed_result==&f.result&&f.result.uncertain&&
            !strcmp(f.result.reason,first?"GENERATION_RESULT_PIN_FIRST":"ACQUIRE_RESULT_PIN"));
        CHECK(!memcmp(&replacement,&prior_result,sizeof(replacement))&&f.calls==before+rows&&
            f.opens==opens&&f.custody.count==rows&&f.closes==rows&&!pm_acquire_reference_valid(&good));
        for(size_t i=0;i<rows;i++) {
            const struct pm_acquire_hold *h=&f.custody.held[rows-1-i];
            CHECK(h->returned&&h->close_attempted&&h->close_result==0&&h->closed&&
                f.closed[h->fd]==1&&f.close_order[i]==h->fd&&!h->generation_live);
        }
        struct pm_generation_owner *owner=pm_generation_find(&f.custody);
        CHECK(owner->revoked&&owner->terminal&&!f.custody.busy&&!f.custody.in_call&&!pm_acquire_owner);
        const char *reason=f.result.reason;unsigned stopped=f.calls;
        CHECK(!pm_acquire_release(&f.custody)&&f.calls==stopped&&f.result.reason==reason&&f.result.uncertain);
        acquire_cleanup_check(&f);
    }
    static struct acquire_fixture seeded;CHECK(!pm_generation_find(&seeded.custody));
    pm_result_init(&seeded.result);seeded.sys=(struct pm_acquire_sys){acquire_open,acquire_stat,acquire_flags,acquire_link,acquire_close};
    seeded.custody.lifetime_generation=good.lifetime;
    CHECK(!pm_acquire_bind(&seeded.custody,&seeded.result,&seeded.sys,&seeded)&&!seeded.custody.initialized);
    seeded.custody.lifetime_generation=0;seeded.custody.held[PM_FS_HOLDS-1].row_generation=1;
    pm_result_init(&seeded.result);
    CHECK(!pm_acquire_bind(&seeded.custody,&seeded.result,&seeded.sys,&seeded)&&!pm_generation_find(&seeded.custody));
}
static void test_acquire_generation_release_invalidation(void) {
    struct acquire_fixture f;struct pm_acquire_reference v;
    for(unsigned position=0;position<5;position++) for(unsigned failure=0;failure<2;failure++) {
        generation_fresh(&f);CHECK(acquire_drive(&f));
        CHECK(pm_acquire_reference_export(&f.custody,4,&v));
        if(failure) {f.fail_at=f.calls+position+1;f.fault=1;} /* EINTR retained, never retried */
        const char *first=f.result.reason;(void)pm_acquire_release(&f.custody);
        struct pm_generation_owner *g=pm_generation_find(&f.custody);
        CHECK(g->revoked&&g->terminal&&generation_fault.close_checks==5&&f.closes==5&&!pm_acquire_reference_valid(&v));
        if(failure) CHECK(f.result.uncertain&&!f.custody.cleanup_ok&&f.custody.held[4-position].close_result==-1);
        if(first) CHECK(f.result.reason==first);
        unsigned calls=f.calls;CHECK(pm_acquire_release(&f.custody)==f.custody.cleanup_ok&&f.calls==calls);
        acquire_cleanup_check(&f);acquire_fresh(&f);
        CHECK(!pm_acquire_reference_valid(&v)&&!f.calls&&!f.closes);acquire_cleanup_check(&f);
    }
    generation_fresh(&f);CHECK(acquire_drive(&f));f.fail_at=f.calls+1;f.fault=1;
    unsigned prepared=generation_prepared.live;acquire_fresh(&f); /* helper preserves failed-close uncertainty before reset */
    CHECK(generation_prepared.live==prepared+1&&generation_prepared.uncertain&&generation_prepared.closes==5);
    acquire_cleanup_check(&f);
    struct xattr_fixture x;xattr_fresh(&x,0);x.base.fail_at=x.base.calls+1;x.base.fault=1;
    prepared=generation_prepared.live;xattr_fresh(&x,0);
    CHECK(generation_prepared.live==prepared+1&&generation_prepared.uncertain&&generation_prepared.closes==2);
    acquire_cleanup_check(&x.base);generation_fault.target=NULL;
}
static void test_acquire_generation_callback_guards(void) {
    struct acquire_fixture f;generation_fresh(&f);CHECK(acquire_drive(&f));
    unsigned calls=generation_fault.seen;acquire_cleanup_check(&f);
    for(unsigned at=1;at<=calls;at++) for(unsigned action=1;action<=4;action++) {
        generation_fresh(&f);generation_fault.at=at;generation_fault.action=action;
        uint64_t before=pm_generation_rows;
        CHECK(!acquire_drive(&f)&&f.result.uncertain&&!f.custody.busy&&!f.custody.in_call&&!pm_acquire_owner);
        CHECK(pm_generation_find(&f.custody)->revoked&&pm_generation_rows>=before);
        if(action==2) CHECK(pm_generation_rows>before);
        uint64_t consumed=pm_generation_rows;acquire_cleanup_check(&f);
        CHECK(pm_generation_rows==consumed&&f.closes==f.count); /* every raw returned distinct FD retained */
    }
    struct xattr_fixture x;
    generation_xattr_fresh(&x);
    CHECK(xattr_call(&x));calls=generation_fault.seen;acquire_cleanup_check(&x.base);
    for(unsigned at=1;at<=calls;at++) for(unsigned action=1;action<=4;action++) {
        generation_xattr_fresh(&x);
        generation_fault.at=at;generation_fault.action=action;
        uint64_t before=pm_generation_rows;xattr_rejected(&x);
        CHECK(pm_generation_find(&x.base.custody)->revoked&&pm_generation_rows>=before&&
            !memcmp(&x.out,&x.prior,sizeof(x.out))&&x.base.closes==x.base.count);
    }
    for(unsigned position=1;position<=5;position++) {
        generation_fresh(&f);CHECK(acquire_drive(&f));
        generation_fault.at=generation_fault.seen+position;generation_fault.action=3;
        CHECK(!pm_acquire_release(&f.custody)&&f.closes==5&&f.result.uncertain);
        CHECK(pm_generation_find(&f.custody)->revoked&&pm_generation_find(&f.custody)->terminal);
        acquire_cleanup_check(&f);
    }
    generation_fault.target=NULL;
}
/* Private synthetic-only upward boundary injection. No issuer reset/rewind. */
static void generation_last_value(bool rows) {
    uint64_t *counter=rows?&pm_generation_rows:&pm_generation_lifetimes;
    CHECK(!pm_acquire_owner&&*counter<UINT64_MAX-1);*counter=UINT64_MAX-1;
}
static void test_acquire_generation_exhaustion(void) {
    static struct acquire_fixture owners[PM_GENERATION_OWNERS+1];
    for(size_t i=0;i<PM_GENERATION_OWNERS;i++) acquire_fresh(&owners[i]);
    struct acquire_fixture *extra=&owners[PM_GENERATION_OWNERS];
    CHECK(!pm_generation_find(&extra->custody));pm_result_init(&extra->result);
    extra->sys=(struct pm_acquire_sys){acquire_open,acquire_stat,acquire_flags,acquire_link,acquire_close};
    uint64_t lifetime=pm_generation_lifetimes;
    CHECK(!pm_acquire_bind(&extra->custody,&extra->result,&extra->sys,extra)&&
        !extra->custody.initialized&&!extra->calls&&pm_generation_lifetimes==lifetime);
    for(size_t i=0;i<PM_GENERATION_OWNERS;i++) acquire_cleanup_check(&owners[i]);
    struct acquire_fixture f;acquire_fresh(&f);generation_last_value(true);size_t root,out=99;
    CHECK(pm_acquire_root(&f.custody,&root)&&f.custody.held[root].row_generation==UINT64_MAX);
    unsigned calls=f.calls,opens=f.opens;size_t rows=f.custody.count;
    CHECK(!pm_acquire_component(&f.custody,root,"regular",7,PM_A_PATH,PM_A_REGULAR,&out));
    CHECK(out==99&&f.calls==calls+4&&f.opens==opens&&f.custody.count==rows&&f.count==rows&&
        pm_generation_rows==UINT64_MAX&&f.custody.poisoned&&f.result.uncertain&&
        pm_generation_find(&f.custody)->refused); /* four root revalidation calls, no new FD/observer open */
    const char *first=f.result.reason;unsigned stopped=f.calls;
    CHECK(!pm_acquire_component(&f.custody,root,"regular",7,PM_A_PATH,PM_A_REGULAR,&out));
    CHECK(out==99&&f.calls==stopped&&f.opens==opens&&f.custody.count==rows&&
        f.result.reason==first&&f.result.uncertain&&pm_generation_rows==UINT64_MAX);
    acquire_cleanup_check(&f);
    CHECK(f.closes==rows&&f.opens==opens&&pm_generation_rows==UINT64_MAX);
    generation_last_value(false);acquire_fresh(&f);
    CHECK(f.custody.lifetime_generation==UINT64_MAX&&!f.calls);acquire_cleanup_check(&f);
    memset(&extra->custody,0,sizeof(extra->custody));pm_result_init(&extra->result);
    CHECK(!pm_acquire_bind(&extra->custody,&extra->result,&extra->sys,extra)&&
        !extra->custody.initialized&&!extra->calls&&pm_generation_lifetimes==UINT64_MAX&&pm_generation_rows==UINT64_MAX);
    /* Last in main: exhaustion is process-terminal, never reset for more tests. */
}
/* C0 synthetic records only: no native read/hash/ELF dispatch. */
static int c0_model_open(void *ctx,int parent,const char *name,int flags) {
    int fd=acquire_open(ctx,parent,name,flags);
    if(fd>=0) {
        struct acquire_model_hold *h=acquire_model(ctx,fd);
        if((h->stat.stx_mode&0170000)==0100000) h->stat.stx_size=PM_FILE_LIMIT;
    }
    return fd;
}
static void c0_fresh(struct acquire_fixture *f,struct pm_c0_borrow *out) {
    generation_prepare(f);memset(f,0,sizeof(*f));pm_result_init(&f->result);
    f->forced_fd=-1;strcpy(f->link,"target");f->link_size=6;
    f->sys=(struct pm_acquire_sys){c0_model_open,acquire_stat,acquire_flags,acquire_link,acquire_close};
    CHECK(pm_acquire_bind(&f->custody,&f->result,&f->sys,f));
    size_t root,path,read;struct pm_acquire_reference ref;
    CHECK(pm_acquire_root(&f->custody,&root)&&
        pm_acquire_component(&f->custody,root,"regular",7,PM_A_PATH,PM_A_REGULAR,&path)&&
        pm_acquire_component(&f->custody,root,"regular",7,PM_A_READ,PM_A_REGULAR,&read));
    CHECK(read==2&&pm_acquire_reference_export(&f->custody,read,&ref)&&pm_c0_handoff(&ref,out));
}
static void c0_cleanup(struct acquire_fixture *f) {
    CHECK(!pm_c0.busy&&!pm_acquire_owner&&!pm_native_owner&&!pm_c0_test_hook);
    acquire_cleanup_check(f);
    struct pm_generation_owner *g=pm_generation_find(&f->custody);
    CHECK(g&&g->revoked&&g->terminal&&!g->shadow.busy&&!g->shadow.in_call);
}
static void c0_read_rejected(const struct pm_c0_borrow *v,uint64_t n,struct pm_c0_outcome in) {
    struct pm_c0_observation out,prior;memset(&out,0xa5,sizeof(out));memcpy(&prior,&out,sizeof(out));
    CHECK(!pm_c0_read(v,0,n,&in,&out)&&!memcmp(&out,&prior,sizeof(out)));
}
static void c0_handoff_rejected(const struct pm_acquire_reference *ref) {
    struct pm_c0_borrow out,prior;memset(&out,0xa5,sizeof(out));memcpy(&prior,&out,sizeof(out));
    CHECK(!pm_c0_handoff(ref,&out)&&!memcmp(&out,&prior,sizeof(out)));
}
static void test_c0_handoff_and_custody(void) {
    struct acquire_fixture f;struct pm_c0_borrow v,again;c0_fresh(&f,&v);
    unsigned calls=f.calls;size_t count=pm_c0.count;uint64_t attempts=pm_c0.attempts,charged=pm_c0.charged.low;
    CHECK(pm_c0_handoff(&v.source,&again)&&again.entry==v.entry&&pm_c0.count==count);
    CHECK(v.state==PM_RESULT_PARTIAL&&v.n1_fd==v.source.fd&&v.flags==PM_A_READ&&
        pm_identity_equal(&v.n1_baseline,&v.source.identity)&&v.filesystem_partial&&v.requires_fs_revalidation&&
        v.acl_capability_unproven&&v.custody_close_unproven&&v.symlinks_unproven);
    for(unsigned i=0;i<11;i++) {
        struct pm_acquire_reference bad=v.source;
        if(i==0) bad.owner=NULL;if(i==1) bad.lifetime=0;if(i==2) bad.lifetime++;
        if(i==3) bad.row++;if(i==4) bad.index=0;if(i==5) bad.fd++;if(i==6) bad.identity.inode++;
        if(i==7) bad.requires_fs_revalidation=false;if(i==8) bad.acl_capability_unproven=false;
        if(i==9) bad.custody_close_unproven=false;if(i==10) bad.symlinks_unproven=false;
        c0_handoff_rejected(&bad);
    }
    struct pm_acquire_hold held=f.custody.held[2];
    for(unsigned i=0;i<6;i++) {
        if(i==0) f.custody.held[2].quarantined=true;if(i==1) f.custody.held[2].ready=false;
        if(i==2) f.custody.held[2].returned=false;if(i==3) f.custody.held[2].close_attempted=true;
        if(i==4) f.custody.held[2].generation_live=false;if(i==5) f.custody.busy=true;
        c0_handoff_rejected(&v.source);c0_read_rejected(&v,1,(struct pm_c0_outcome){1,0});
        f.custody.held[2]=held;f.custody.busy=false;
    }
    for(unsigned i=0;i<8;i++) {
        struct pm_c0_borrow bad=v;
        if(i==0) bad.entry=PM_C0_ENTRIES;if(i==1) bad.n1_fd++;if(i==2) bad.flags^=O_NONBLOCK;
        if(i==3) bad.filesystem_partial=false;if(i==4) bad.requires_fs_revalidation=false;
        if(i==5) bad.acl_capability_unproven=false;if(i==6) bad.custody_close_unproven=false;
        if(i==7) bad.symlinks_unproven=false;
        c0_read_rejected(&bad,1,(struct pm_c0_outcome){1,0});
    }
    void *context=f.custody.context;struct pm_result *result=f.custody.result;
    for(unsigned i=0;i<3;i++) {
        if(i==0) f.custody.context=NULL;
        if(i==1) f.custody.result=NULL;
        if(i==2) f.sys.open_at=acquire_open;
        c0_read_rejected(&v,1,(struct pm_c0_outcome){1,0});
        f.custody.context=context;f.custody.result=result;f.sys.open_at=c0_model_open;
    }
    CHECK(f.calls==calls&&pm_c0.attempts==attempts&&pm_c0.charged.low==charged&&!pm_c0.busy);
    c0_cleanup(&f);c0_handoff_rejected(&v.source);c0_read_rejected(&v,1,(struct pm_c0_outcome){1,0});
    CHECK(pm_c0.attempts==attempts&&pm_c0.charged.low==charged);
    c0_fresh(&f,&v);size_t sentinel=99;f.forced_fd=64;
    CHECK(!pm_acquire_component(&f.custody,0,"quarantine",10,PM_A_PATH,PM_A_REGULAR,&sentinel)&&sentinel==99);
    c0_read_rejected(&v,1,(struct pm_c0_outcome){1,0});c0_cleanup(&f);CHECK(f.closed[64]==1);
    c0_fresh(&f,&v);size_t link;char text[PM_FS_PATH+1];
    CHECK(pm_acquire_component(&f.custody,0,"sym",3,PM_A_PATH,PM_A_LINK,&link)&&
        pm_acquire_link(&f.custody,link,text)&&f.custody.held[link].link_seen);
    calls=f.calls;attempts=pm_c0.attempts;
    c0_handoff_rejected(&v.source);c0_read_rejected(&v,1,(struct pm_c0_outcome){1,0});
    CHECK(f.calls==calls&&pm_c0.attempts==attempts);c0_cleanup(&f);
}
static void test_c0_alias_and_descriptor_reuse(void) {
    struct acquire_fixture f,other;struct pm_c0_borrow old,v;
    c0_fresh(&f,&old);struct pm_c0_observation out;struct pm_c0_outcome one={1,0};
    CHECK(pm_c0_read(&old,0,1,&one,&out));uint64_t charged=pm_c0.charged.low;c0_cleanup(&f);
    c0_fresh(&f,&v);
    CHECK(v.source.fd==old.source.fd&&v.source.lifetime!=old.source.lifetime&&v.entry!=old.entry&&
        pm_identity_equal(&v.source.identity,&old.source.identity)&&pm_c0.charged.low==charged);
    c0_read_rejected(&old,1,one);CHECK(pm_c0.charged.low==charged);
    acquire_fresh(&other);size_t root,path,read;
    CHECK(pm_acquire_root(&other.custody,&root)&&
        pm_acquire_component(&other.custody,root,"regular",7,PM_A_PATH,PM_A_REGULAR,&path)&&
        pm_acquire_component(&other.custody,root,"regular",7,PM_A_READ,PM_A_REGULAR,&read));
    struct pm_acquire_reference ref;CHECK(pm_acquire_reference_export(&other.custody,read,&ref));
    CHECK(ref.fd==v.source.fd&&ref.owner!=v.source.owner);c0_handoff_rejected(&ref);
    struct pm_c0_borrow cross=v;cross.source=ref;c0_read_rejected(&cross,1,one);
    c0_cleanup(&other);c0_cleanup(&f);
    struct xattr_fixture x;xattr_fresh(&x,0);CHECK(xattr_call(&x));
    CHECK(pm_acquire_reference_export(&x.base.custody,2,&ref)&&pm_c0_handoff(&ref,&v));
    CHECK(pm_acquire_component(&x.base.custody,0,"regular",7,PM_A_READ,PM_A_REGULAR,&read)&&
        pm_acquire_reference_export(&x.base.custody,read,&ref));
    CHECK(ref.fd!=v.source.fd&&pm_identity_equal(&ref.identity,&v.source.identity));
    c0_handoff_rejected(&ref);c0_cleanup(&x.base);
}
static void test_c0_failed_short_and_snapshots(void) {
    struct acquire_fixture f;struct pm_c0_borrow v,prior;
    const struct pm_c0_outcome outcomes[]={{-1,EIO},{0,0},{1,0},{3,0},{2,EINTR}};
    for(size_t i=0;i<sizeof(outcomes)/sizeof(outcomes[0]);i++) {
        c0_fresh(&f,&v);prior=v;uint64_t bytes=pm_c0.charged.low,attempts=pm_c0.attempts;
        unsigned calls=f.calls;
        c0_read_rejected(&v,2,outcomes[i]);
        CHECK(pm_c0.charged.low==bytes+2&&pm_c0.attempts==attempts+1&&pm_c0.entries[v.entry].refused);
        c0_handoff_rejected(&v.source);v=prior;
        c0_read_rejected(&v,2,(struct pm_c0_outcome){2,0});
        CHECK(pm_c0.charged.low==bytes+4&&pm_c0.attempts==attempts+2&&f.calls==calls);
        c0_cleanup(&f);
    }
    c0_fresh(&f,&v);prior=v;struct pm_c0_observation out;struct pm_c0_outcome two={2,0};
    CHECK(pm_c0_read(&v,0,2,&two,&out)&&out.state==PM_RESULT_PARTIAL&&out.filesystem_partial&&
        out.requires_fs_revalidation&&out.acl_capability_unproven&&out.custody_close_unproven&&out.symlinks_unproven&&
        out.accounting_uncertain);
    v=prior;size_t count=pm_c0.count;
    struct pm_c0_borrow again;CHECK(pm_c0_handoff(&v.source,&again)&&again.entry==prior.entry&&pm_c0.count==count);
    v=again;
    CHECK(pm_c0_read(&v,0,2,&two,&out)&&out.entry_attempts==2&&out.entry_charged.low==4);
    c0_cleanup(&f);
}
static const struct pm_c0_borrow *c0_hook_view;
static unsigned c0_hook_action;
static void c0_interrupt(void) {
    pm_c0_test_hook=NULL;
    if(c0_hook_action==0) c0_read_rejected(c0_hook_view,1,(struct pm_c0_outcome){1,0});
    else if(c0_hook_action==1) c0_handoff_rejected(&c0_hook_view->source);
    else (void)pm_acquire_release(c0_hook_view->source.owner); /* owner action, not C0 cleanup */
}
static void test_c0_reentry_and_cleanup(void) {
    struct acquire_fixture f;struct pm_c0_borrow v;
    for(unsigned action=0;action<4;action++) {
        c0_fresh(&f,&v);uint64_t bytes=pm_c0.charged.low,attempts=pm_c0.attempts;
        c0_hook_view=&v;c0_hook_action=action;pm_c0_test_hook=c0_interrupt;
        if(action==3) {f.fail_at=f.calls+1;f.fault=1;}
        c0_read_rejected(&v,1,(struct pm_c0_outcome){1,0});
        CHECK(pm_c0.charged.low==bytes+1&&pm_c0.attempts==attempts+1&&
            pm_c0.entries[v.entry].refused&&!pm_c0.busy&&!pm_c0_test_hook);
        if(action>=2) {
            struct pm_generation_owner *g=pm_generation_find(&f.custody);
            CHECK(g&&g->revoked&&g->terminal&&f.closes==f.count);
        }
        if(action==3) CHECK(f.result.uncertain&&!f.custody.cleanup_ok&&f.custody.held[2].close_result==-1);
        c0_hook_view=NULL;c0_cleanup(&f);
    }
    CHECK(!c0_hook_view&&!pm_c0_test_hook&&!pm_c0.busy&&!pm_acquire_owner&&!pm_native_owner);
}
/* C1 fixtures inject only outcomes below the fixed Linux N1 syscall table. */
struct c1_fixture {
    struct acquire_fixture base;struct pm_acquire_reference ref;struct pm_c0_borrow view;
    struct pm_read_ledger ledger;struct pm_read_file file;struct pm_c1_observation out;
    uint64_t size;int first_fd;unsigned stats,flags,reads,calls,action;bool fired;
};
static int c1_open(void *context,int parent,const char *name,int flags) {
    struct c1_fixture *f=context;f->base.forced_fd=f->first_fd+(int)f->base.count;
    int fd=acquire_open(&f->base,parent,name,flags);
    if(fd>=0) {
        struct acquire_model_hold *h=acquire_model(&f->base,fd);
        if((h->stat.stx_mode&0170000)==0100000) h->stat.stx_size=f->size;
        bool copied=false;
        for(size_t i=0;i+1<f->base.count;i++)
            if(f->base.model[i].parent==parent&&!strcmp(f->base.model[i].name,name)) copied=true;
        if(!copied) h->stat.stx_ino+=(uint64_t)f->first_fd*100;
    }
    return fd;
}
static void c1_fresh(struct c1_fixture *f,uint64_t size,int first_fd) {
    generation_prepare(&f->base);memset(f,0,sizeof(*f));f->size=size;f->first_fd=first_fd;
    pm_result_init(&f->base.result);f->base.forced_fd=-1;
    f->base.sys=(struct pm_acquire_sys){c1_open,acquire_stat,acquire_flags,acquire_link,acquire_close};
    CHECK(pm_acquire_bind(&f->base.custody,&f->base.result,&f->base.sys,&f->base));
    size_t root,path,read;
    CHECK(pm_acquire_root(&f->base.custody,&root)&&
        pm_acquire_component(&f->base.custody,root,"regular",7,PM_A_PATH,PM_A_REGULAR,&path)&&
        pm_acquire_component(&f->base.custody,root,"regular",7,PM_A_READ,PM_A_REGULAR,&read)&&
        pm_acquire_reference_export(&f->base.custody,read,&f->ref)&&pm_c0_handoff(&f->ref,&f->view));
    pm_ledger_init(&f->ledger,&f->base.result);
    CHECK(pm_file_reserve(&f->ledger,&f->file,&f->ref.identity));
    memset(&f->out,0xa5,sizeof(f->out));
}
static void c1_event(struct c1_fixture *f) {
    CHECK(pm_c1_native&&pm_native_owner==pm_c1_native&&pm_c0.busy);f->calls++;
    if(f->fired) return;
    if(f->reads==1&&(f->action==8||f->action==9||f->action==10||f->action==11||f->action==12)) {
        f->fired=true;
        if(f->action==8) {
            struct pm_c1_observation out,prior;memset(&out,0xa5,sizeof(out));memcpy(&prior,&out,sizeof(out));
            CHECK(!pm_c1_hash_pass(&f->ref,&f->ledger,&f->file,PM_HASH_INITIAL,&out)&&!memcmp(&out,&prior,sizeof(out)));
        }
        if(f->action==9) pm_c1_native->fd++;
        if(f->action==10) (void)pm_acquire_release(&f->base.custody);
        if(f->action==11) f->base.custody.context=NULL;
        if(f->action==12) {size_t extra;CHECK(pm_acquire_component(&f->base.custody,0,"other",5,PM_A_PATH,PM_A_REGULAR,&extra));}
    }
}
static int c1_stat(void *context,int fd,const char *path,int flags,unsigned mask,struct statx *out) {
    struct c1_fixture *f=context;CHECK(fd==f->ref.fd&&!path[0]&&flags==(AT_EMPTY_PATH|AT_SYMLINK_NOFOLLOW)&&mask==PM_N_MASK);
    f->stats++;*out=acquire_model(&f->base,fd)->stat;c1_event(f);
    if((f->action==4&&f->stats==1)||(f->action==5&&f->stats==2)) out->stx_ino++;
    return 0;
}
static int c1_flags(void *context,int fd,int command) {
    struct c1_fixture *f=context;CHECK(fd==f->ref.fd&&(command==F_GETFD||command==F_GETFL));f->flags++;c1_event(f);
    if((f->action==6&&f->flags==1)||(f->action==7&&f->flags==3)) return 0;
    return command==F_GETFD?FD_CLOEXEC:PM_A_READ&~O_CLOEXEC;
}
static ssize_t c1_pread(void *context,int fd,void *out,size_t size,off_t offset) {
    struct c1_fixture *f=context;CHECK(fd==f->ref.fd&&size&&size<=PM_READ_CHUNK&&offset>=0);f->reads++;c1_event(f);
    if(f->action==1) {errno=EIO;return -1;}
    if((uint64_t)offset==f->size) return f->action==3?1:0;
    CHECK((uint64_t)offset+size<=f->size);
    for(size_t i=0;i<size;i++) ((unsigned char *)out)[i]=f->size==3?(unsigned char)"abc"[(size_t)offset+i]:(unsigned char)(((uint64_t)offset+i)%251);
    return f->action==2?(ssize_t)size-1:(ssize_t)size;
}
static const struct pm_native_sys c1_outcomes={c1_stat,c1_flags,c1_pread};
static bool c1_pass(struct c1_fixture *f,enum pm_hash_kind kind) {
    CHECK(!pm_c1_test_sys&&!pm_c1_test_context&&!pm_c1_native&&!pm_c1_custody_count);
    pm_c1_test_sys=&c1_outcomes;pm_c1_test_context=f;
    bool ok=pm_c1_hash_pass(&f->ref,&f->ledger,&f->file,kind,&f->out);
    pm_c1_test_sys=NULL;pm_c1_test_context=NULL;
    CHECK(!pm_c1_native&&!pm_native_owner&&!pm_c0.busy&&!pm_acquire_owner&&!f->ledger.busy);
    return ok;
}
static void c1_rejected(struct c1_fixture *f,enum pm_hash_kind kind) {
    struct pm_c1_observation prior;memcpy(&prior,&f->out,sizeof(prior));
    CHECK(!c1_pass(f,kind)&&!memcmp(&f->out,&prior,sizeof(prior)));
}
static void c1_cleanup(struct c1_fixture *f) {
    CHECK(!pm_c1_test_sys&&!pm_c1_test_context&&!pm_c1_native);
    c0_cleanup(&f->base);
}
static void test_c1_hash_vectors(void) {
    struct c1_fixture f;const uint64_t sizes[]={0,3,65537};
    static const unsigned char empty[32]={0xe3,0xb0,0xc4,0x42,0x98,0xfc,0x1c,0x14,0x9a,0xfb,0xf4,0xc8,0x99,0x6f,0xb9,0x24,
        0x27,0xae,0x41,0xe4,0x64,0x9b,0x93,0x4c,0xa4,0x95,0x99,0x1b,0x78,0x52,0xb8,0x55};
    static const unsigned char abc[32]={0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad};
    for(size_t j=0;j<3;j++) {
        c1_fresh(&f,sizes[j],10);uint64_t bytes=pm_c0.charged.low,attempts=pm_c0.attempts;
        CHECK(c1_pass(&f,PM_HASH_INITIAL)&&pm_c0.charged.low==bytes+sizes[j]+1&&
            pm_c0.attempts==attempts+(sizes[j]?((sizes[j]+PM_READ_CHUNK-1)/PM_READ_CHUNK):0)+1&&
            f.reads==(sizes[j]?((sizes[j]+PM_READ_CHUNK-1)/PM_READ_CHUNK):0)+1&&!f.base.closes);
        CHECK(f.out.accounting.state==PM_RESULT_PARTIAL&&f.out.accounting.filesystem_partial&&
            f.out.accounting.requires_fs_revalidation&&f.out.accounting.acl_capability_unproven&&
            f.out.accounting.custody_close_unproven&&f.out.accounting.symlinks_unproven);
        if(j<2) CHECK(!memcmp(f.out.digest,j?abc:empty,32));
        else {
            struct pm_sha256 sha;unsigned char bytes[4096],digest[32];pm_sha_init(&sha);
            for(uint64_t off=0;off<f.size;) {
                size_t n=f.size-off>sizeof(bytes)?sizeof(bytes):(size_t)(f.size-off);
                for(size_t i=0;i<n;i++) bytes[i]=(unsigned char)((off+i)%251);
                CHECK(pm_sha_update(&sha,bytes,n));off+=n;
            }
            pm_sha_finish(&sha,digest);CHECK(!memcmp(digest,f.out.digest,32));
        }
        c1_cleanup(&f);
    }
}
static void test_c1_shared_passes(void) {
    struct c1_fixture a,b;c1_fresh(&a,3,10);c1_fresh(&b,0,20);
    uint64_t bytes=pm_c0.charged.low,attempts=pm_c0.attempts;size_t count=pm_c0.count;struct pm_c0_borrow again;
    CHECK(c1_pass(&a,PM_HASH_INITIAL)&&pm_c0_handoff(&a.ref,&again)&&again.entry==a.view.entry&&pm_c0.count==count);
    CHECK(c1_pass(&a,PM_HASH_ADDITIONAL)&&c1_pass(&b,PM_HASH_INITIAL));
    CHECK(pm_c0.charged.low==bytes+9&&pm_c0.attempts==attempts+5&&
        pm_c0.entries[a.view.entry].charged.low==8&&pm_c0.entries[b.view.entry].charged.low==1);
    c1_cleanup(&b);c1_cleanup(&a);
}
static void test_c1_authority_refusals(void) {
    struct c1_fixture f;c1_fresh(&f,3,10);struct pm_acquire_reference valid=f.ref;
    for(unsigned i=0;i<6;i++) {
        f.ref=valid;if(i==0) f.ref.owner=NULL;if(i==1) f.ref.lifetime++;if(i==2) f.ref.row++;
        if(i==3) f.ref.index=0;if(i==4) f.ref.fd++;if(i==5) f.ref.identity.inode++;
        uint64_t bytes=pm_c0.charged.low,attempts=pm_c0.attempts;c1_rejected(&f,PM_HASH_INITIAL);
        CHECK(!f.calls&&pm_c0.charged.low==bytes&&pm_c0.attempts==attempts);
    }
    f.ref=valid;c1_cleanup(&f);c1_rejected(&f,PM_HASH_INITIAL);CHECK(!f.calls);
    c1_fresh(&f,3,10);CHECK(f.ref.fd==valid.fd&&f.ref.lifetime!=valid.lifetime);
    struct pm_acquire_reference current=f.ref;f.ref=valid;c1_rejected(&f,PM_HASH_INITIAL);CHECK(!f.calls);
    f.ref=current;CHECK(c1_pass(&f,PM_HASH_INITIAL));c1_cleanup(&f);
}
static void test_c1_faults_and_guards(void) {
    struct c1_fixture f;
    for(unsigned action=1;action<=12;action++) {
        c1_fresh(&f,3,10);f.action=action;uint64_t bytes=pm_c0.charged.low,attempts=pm_c0.attempts;
        c1_rejected(&f,PM_HASH_INITIAL);
        uint64_t charged=action==1||action==2||action>=8?3:action==3||action==5||action==7?4:0;
        uint64_t calls=charged==4?2:charged?1:0;
        CHECK(pm_c0.charged.low==bytes+charged&&pm_c0.attempts==attempts+calls&&f.reads==calls);
        CHECK(pm_c0.entries[f.view.entry].refused&&f.base.result.uncertain);
        const char *first=f.base.result.reason;unsigned reads=f.reads,transport=f.calls;
        c1_rejected(&f,PM_HASH_INITIAL);
        CHECK(f.base.result.reason==first&&f.reads==reads&&f.calls==transport);
        c1_cleanup(&f);
    }
}

static void test_c0_shared_limit_and_overflow(void) {
    struct acquire_fixture f;struct pm_c0_borrow a,b;c0_fresh(&f,&a);
    size_t path,read;struct pm_acquire_reference ref;
    CHECK(pm_acquire_component(&f.custody,0,"regular2",8,PM_A_PATH,PM_A_REGULAR,&path)&&
        pm_acquire_component(&f.custody,0,"regular2",8,PM_A_READ,PM_A_REGULAR,&read)&&
        pm_acquire_reference_export(&f.custody,read,&ref)&&pm_c0_handoff(&ref,&b));
    CHECK(a.entry!=b.entry&&!pm_c0.charged.high&&!pm_c0.charged.debt&&
        !pm_c0.arithmetic_overflow&&pm_c0.charged.low<PM_READ_LIMIT);
    struct c1_fixture boundary;c1_fresh(&boundary,0,20);
    uint64_t headroom=PM_READ_LIMIT-pm_c0.charged.low,target;
    CHECK(headroom>1&&pm_add_u64(pm_c0.charged.low,headroom-1,&target)&&target==PM_READ_LIMIT-1);
    unsigned calls=f.calls,opens=f.opens;bool use_a=false;struct pm_c0_observation out;
    while(pm_c0.charged.low<target) {
        uint64_t n=target-pm_c0.charged.low;if(n>PM_READ_CHUNK) n=PM_READ_CHUNK;
        struct pm_c0_outcome exact={(int64_t)n,0};use_a=!use_a;
        CHECK(pm_c0_read(use_a?&a:&b,0,n,&exact,&out));
    }
    CHECK(pm_c0.charged.low==PM_READ_LIMIT-1);
    uint64_t c1_attempts=pm_c0.attempts;
    CHECK(c1_pass(&boundary,PM_HASH_INITIAL)&&boundary.reads==1&&
        pm_c0.attempts==c1_attempts+1&&pm_c0.charged.low==PM_READ_LIMIT);
    unsigned preads=boundary.reads,transport=boundary.calls;
    c1_rejected(&boundary,PM_HASH_ADDITIONAL);
    CHECK(boundary.reads==preads&&boundary.calls==transport+3&&pm_c0.charged.low==PM_READ_LIMIT+1&&
        pm_c0.attempts==c1_attempts+2&&pm_c0.entries[boundary.view.entry].charged.low==2&&
        pm_c0.entries[boundary.view.entry].attempts==2);
    CHECK(pm_c0.charged.low==PM_READ_LIMIT+1&&f.calls==calls&&f.opens==opens);
    c0_read_rejected(&a,1,(struct pm_c0_outcome){1,0});
    CHECK(pm_c0.charged.low==PM_READ_LIMIT+2&&pm_c0.entries[a.entry].refused&&pm_c0.uncertain);
    c0_read_rejected(&b,UINT64_MAX,(struct pm_c0_outcome){-1,EIO});
    CHECK(pm_c0.charged.high==1&&pm_c0.charged.low==PM_READ_LIMIT+1&&
        pm_c0.arithmetic_overflow&&!pm_c0.charged.debt);
    uint64_t attempts=pm_c0.attempts;c0_read_rejected(&a,1,(struct pm_c0_outcome){1,0});
    CHECK(pm_c0.charged.high==1&&pm_c0.charged.low==PM_READ_LIMIT+2&&
        pm_c0.attempts==attempts+1&&f.calls==calls&&f.opens==opens);
    /* Private, forward-only counter boundaries, after all positive C0 reads.
     * Neither process accounting nor issuer state is reset/refunded. */
    CHECK(pm_c0.attempts<UINT64_MAX&&pm_c0.entries[a.entry].attempts<UINT64_MAX&&
        pm_c0.entries[b.entry].attempts<UINT64_MAX);
    uint64_t bytes_before=pm_c0.charged.low,entry_before=pm_c0.entries[a.entry].charged.low;
    uint64_t entry_attempts=pm_c0.entries[a.entry].attempts;
    pm_c0.attempts=UINT64_MAX;
    c0_read_rejected(&a,1,(struct pm_c0_outcome){1,0});
    CHECK(pm_c0.attempts==UINT64_MAX&&pm_c0.entries[a.entry].attempts==entry_attempts+1&&
        pm_c0.charged.high==1&&pm_c0.charged.low==bytes_before+1&&
        pm_c0.entries[a.entry].charged.low==entry_before+1&&
        pm_c0.arithmetic_overflow&&pm_c0.uncertain&&pm_c0.entries[a.entry].refused);
    bytes_before=pm_c0.charged.low;entry_before=pm_c0.entries[b.entry].charged.low;
    uint64_t entry_high=pm_c0.entries[b.entry].charged.high;
    pm_c0.entries[b.entry].attempts=UINT64_MAX;
    c0_read_rejected(&b,1,(struct pm_c0_outcome){1,0});
    CHECK(pm_c0.attempts==UINT64_MAX&&pm_c0.entries[b.entry].attempts==UINT64_MAX&&
        pm_c0.charged.high==1&&pm_c0.charged.low==bytes_before+1&&
        pm_c0.entries[b.entry].charged.high==entry_high&&pm_c0.entries[b.entry].charged.low==entry_before+1&&
        pm_c0.arithmetic_overflow&&pm_c0.uncertain&&pm_c0.entries[b.entry].refused&&
        f.calls==calls&&f.opens==opens);
    /* Isolated mathematical vectors; never copied into the process ledger. */
    struct pm_c0_sum upper={UINT64_MAX,UINT64_MAX-1,false};
    CHECK(pm_c0_add(&upper,1)&&upper.high==UINT64_MAX&&upper.low==UINT64_MAX&&!upper.debt);
    CHECK(!pm_c0_add(&upper,1)&&upper.high==UINT64_MAX&&upper.low==UINT64_MAX&&upper.debt);
    CHECK(!pm_c0_add(&upper,7)&&upper.high==UINT64_MAX&&upper.low==UINT64_MAX&&upper.debt);
    c0_cleanup(&f);c1_cleanup(&boundary);
    /* Fill real persistent entries through public handoff, with genuine N2
     * lifetimes. Released entries stay allocated; same-reference lookup persists. */
    CHECK(pm_c0.count<PM_C0_ENTRIES);
    size_t prior_count=pm_c0.count;uint64_t capacity_bytes=pm_c0.charged.low;
    uint64_t capacity_high=pm_c0.charged.high,capacity_attempts=pm_c0.attempts;
    struct acquire_fixture capacity;struct pm_c0_borrow last,again;
    while(pm_c0.count<PM_C0_ENTRIES) {
        size_t before=pm_c0.count;c0_fresh(&capacity,&last);
        CHECK(last.entry==before&&pm_c0.count==before+1);
        CHECK(pm_c0_handoff(&last.source,&again)&&again.entry==last.entry&&pm_c0.count==before+1);
        CHECK(pm_c0.charged.low==capacity_bytes&&pm_c0.charged.high==capacity_high&&
            pm_c0.attempts==capacity_attempts&&!pm_c0.charged.debt);
        if(pm_c0.count==PM_C0_ENTRIES) CHECK(last.entry==63&&again.entry==63);
        c0_cleanup(&capacity);
    }
    CHECK(prior_count<64&&pm_c0.count==64);
    /* A 65th distinct, live authoritative reference: no existing live alias.
     * Acquisition is real N2 model setup; only C0 handoff must refuse capacity. */
    acquire_fresh(&capacity);size_t root,regular,observer;
    CHECK(pm_acquire_root(&capacity.custody,&root)&&
        pm_acquire_component(&capacity.custody,root,"regular",7,PM_A_PATH,PM_A_REGULAR,&regular)&&
        pm_acquire_component(&capacity.custody,root,"regular",7,PM_A_READ,PM_A_REGULAR,&observer)&&
        pm_acquire_reference_export(&capacity.custody,observer,&ref)&&pm_c0_reference(&ref));
    struct pm_c0_sum entry_charges[PM_C0_ENTRIES];uint64_t entry_counts[PM_C0_ENTRIES];
    for(size_t i=0;i<pm_c0.count;i++) {
        CHECK(!pm_c0_owner(pm_c0.entries[i].address,pm_c0.entries[i].source.lifetime));
        entry_charges[i]=pm_c0.entries[i].charged;entry_counts[i]=pm_c0.entries[i].attempts;
    }
    unsigned capacity_calls=capacity.calls;
    c0_handoff_rejected(&ref);
    CHECK(pm_c0.count==64&&pm_c0.charged.low==capacity_bytes&&pm_c0.charged.high==capacity_high&&
        pm_c0.attempts==capacity_attempts&&!pm_c0.charged.debt&&capacity.calls==capacity_calls);
    for(size_t i=0;i<pm_c0.count;i++) CHECK(pm_c0.entries[i].attempts==entry_counts[i]&&
        pm_c0.entries[i].charged.high==entry_charges[i].high&&
        pm_c0.entries[i].charged.low==entry_charges[i].low&&pm_c0.entries[i].charged.debt==entry_charges[i].debt);
    c0_cleanup(&capacity);
    CHECK(!c0_hook_view&&!pm_c0_test_hook&&!pm_c0.busy&&!pm_acquire_owner&&!pm_native_owner);
    for(size_t i=0;i<PM_GENERATION_OWNERS;i++)
        if(pm_generation_owners[i].address) CHECK(pm_generation_owners[i].revoked&&pm_generation_owners[i].terminal);
}

int main(void) {
    test_result_states();
    test_arithmetic_counters();
    test_registration();
    test_pass_boundaries();
    test_reservation_isolation();
    test_independent_files();
    test_read_faults();
    test_hash_faults();
    test_endpoint_faults();
    test_interfaces_and_states();
    test_invalid_ledger_and_requests();
    test_elf_valid_and_interfaces();
    test_elf_header_faults();
    test_elf_program_faults();
    test_elf_competing_load_mappings();
    test_elf_dynamic_string_faults();
    test_elf_dynamic_tables();
    test_elf_requested_read_faults();
    test_elf_rendered_disagreements();
    test_elf_helper_boundaries();
    test_fs_safe_and_namespace();
    test_fs_policy_and_substitution();
    test_fs_read_handle_replacement();
    test_fs_aliases();
    test_fs_syscall_faults();
    test_fs_bounds();
    test_graph_shapes_and_order();
    test_graph_identity_and_missing();
    test_graph_faults_and_models();
    test_graph_depth_and_sharing();
    test_graph_counter_boundaries();
    test_launch_valid_plan();
    test_launch_malformed_plans();
    test_launch_adapter_faults();
    test_launch_protocol_and_permission();
    test_launch_wait_time_cancel();
    test_launch_post_cleanup_guard();
    test_launch_bounds_and_cleanup();
    test_capture_sha256();
    test_capture_transaction_and_faults();
    test_capture_frames_and_bounds();
    test_capture_time_cancel_retention();
    test_capture_multiple_children();
    test_capture_cleanup_terminal();
    test_capture_clock_cancel_reentry();
    test_readelf_decoder_valid();
    test_readelf_decoder_bytes_and_lines();
    test_readelf_decoder_header_program_rejections();
    test_readelf_decoder_dynamic_and_mapping_rejections();
    test_readelf_decoder_bounds();
    test_readelf_decoder_state_and_digest();
    test_join_valid_families();
    test_join_identity_plan_matrix();
    test_join_capture_terminal_matrix();
    test_join_raw_decoder_matrix();
    test_join_bounds_state_identity();
    test_join_order_and_exact_bounds();
    test_native_hash_vectors_and_sizes();
    test_native_statx_conversion();
    test_native_transport_faults();
    test_native_interfaces_and_ranges();
    test_native_ledger_and_parser_continuity();
    test_acquire_valid_models();
    test_acquire_policy_and_bounds();
    test_acquire_fault_positions();
    test_acquire_identity_and_link_changes();
    test_acquire_close_and_aliases();
    test_xattr_regular_directory_observations();
    test_xattr_present_and_errno_matrix();
    test_xattr_transport_and_reentry_positions();
    test_xattr_identity_and_flags();
    test_xattr_custody_bounds_and_close();
    test_xattr_unproven_and_interfaces();
    test_xattr_mixed_cached_link_no_transport();
    test_acquire_generation_lifetime_reuse();
    test_acquire_generation_row_paths();
    test_acquire_generation_authentication();
    test_acquire_generation_release_invalidation();
    test_acquire_generation_callback_guards();
    test_c0_handoff_and_custody();
    test_c0_alias_and_descriptor_reuse();
    test_c0_failed_short_and_snapshots();
    test_c0_reentry_and_cleanup();
    test_c1_hash_vectors();
    test_c1_shared_passes();
    test_c1_authority_refusals();
    test_c1_faults_and_guards();
    test_c0_shared_limit_and_overflow();
    test_acquire_generation_exhaustion();
    puts("SLICE1_SYNTHETIC_ASSERTIONS_ONLY; RUNTIME_UNVERIFIED until separately authorized execution; v4 incomplete");
    puts("SLICE2_SYNTHETIC_ASSERTIONS_ONLY; RUNTIME_UNVERIFIED; rendered semantic records only; v4 incomplete");
    puts("SLICE3_SYNTHETIC_ASSERTIONS_ONLY; RUNTIME_UNVERIFIED; trusted filesystem adapter only; v4 incomplete");
    puts("SLICE4_SYNTHETIC_ASSERTIONS_ONLY; RUNTIME_UNVERIFIED; immutable semantic graph only; v4 incomplete");
    puts("SLICE5_SYNTHETIC_ASSERTIONS_ONLY; RUNTIME_UNVERIFIED; synthetic spawn/control adapters only; v4 incomplete");
    puts("SLICE6_SYNTHETIC_ASSERTIONS_ONLY; RUNTIME_UNVERIFIED; capture/evidence model only; v4 incomplete");
    puts("PYMETA_RESULT {\"claim\":\"PYTHON_IDENTITY_AND_STATIC_ELF_CANDIDATE_ONLY\",\"status\":\"UNKNOWN\","
        "\"admission\":false,\"qualified\":false,\"assumptionsVerified\":false,\"productionExecuted\":false,"
        "\"observationComplete\":false,\"syntheticAssertionsFinished\":true,\"runtimeVerified\":false}");
    return 0;
}
