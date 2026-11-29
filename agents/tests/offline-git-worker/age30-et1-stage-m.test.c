/* In-memory synthetic adapter only. SOURCE_ONLY_UNBUILT_UNTESTED.
 * No production syscall backend, filesystem fixtures, child, network, receiver
 * or verifier. Compiling/running this file requires separate owner authority.
 */
#define AGE30_SYNTHETIC_BUILD 1
#include "age30-et1-stage-m.c"

#define F_NODES 128U
#define CHECK(condition) do { if (!(condition) || ledger_suite_bad) { \
    fputs("SYNTHETIC_ASSERTION_FAILED\n", stderr); return 1; } } while (0)
struct f_node {
    struct m_identity id;
    int parent;
    char name[103];
    unsigned char type;
    unsigned cursor, named_calls, held_calls;
};
/* Independent ownership oracle: synthetic identities are node indices, including
 * slash fd 0. Only successful acquisition callbacks populate this ledger.
 * No descriptor reuse is modeled; reopening would require acquisition generations.
 */
struct f_ledger {
    bool acquired[F_NODES], finishing, bad;
    unsigned released[F_NODES], acquisitions;
};
static bool ledger_suite_bad; /* Sticky across f_reset, including callback failures. */
static bool f_ledger_release(struct f_ledger *ledger,int fd)
{
    if(!ledger->finishing)ledger->bad=true;
    if(fd<0 || (unsigned)fd>=F_NODES) {ledger->bad=true;return false;}
    if(!ledger->acquired[(unsigned)fd] || ledger->released[(unsigned)fd]!=0)
        ledger->bad=true;
    ++ledger->released[(unsigned)fd];
    return !ledger->bad;
}
static bool f_ledger_drained(const struct f_ledger *ledger,unsigned releases)
{
    unsigned i,acquisitions=0,total=0;
    if(!ledger->finishing || ledger->bad)return false;
    for(i=0;i<F_NODES;++i) {
        if(ledger->released[i]!=(ledger->acquired[i]?1U:0U))return false;
        if(ledger->acquired[i])++acquisitions;
        total+=ledger->released[i];
    }
    return acquisitions==ledger->acquisitions && total==acquisitions && releases==total;
}
struct f_model {
    struct f_node nodes[F_NODES];
    struct f_ledger ledger;
    unsigned count, opens, forbidden_open, metadata, releases, next_calls;
    unsigned root_noise, noise_length;
    bool overlength_direct;
    int duplicate_parent;
    unsigned duplicate_count;
    struct m_candidate duplicate_before[3];
    unsigned post_next_at, post_next_kind, post_next_cap;
    unsigned stopped_opens, stopped_metadata, stopped_next;
    uint64_t stopped_entries, stopped_names;
    uint64_t now, step, uid[3];
    int clock_error_at, clock_calls, reverse_at;
    int mutate_node, mutate_named_at, mutate_held_at;
    int stat_error_node, mount_missing_node, next_error_node;
    bool start_open_error, directory_open_error;
    int open_error_node, held_error_node, post_open_clock_fd;
    int send_error, uid_error;
    size_t retained, observed;
    char payload[M_REPORT+1], digest[65];
};
static struct f_model model;
static struct m_state state;
static struct m_identity f_identity(unsigned index, bool directory)
{
    struct m_identity id;
    memset(&id,0,sizeof(id));
    id.dev_major=8;id.dev_minor=1;id.inode=(uint64_t)index+100;
    id.mount_id=42;id.uid=10001;id.gid=10001;id.nlink=directory?2U:1U;
    id.mode=(uint64_t)(directory?(S_IFDIR|0700):(S_IFREG|0600));
    id.size=directory?4096U:10U;id.mtime_ns=-10;id.ctime_ns=100;
    return id;
}
static unsigned f_add(int parent,const char *name,unsigned char type)
{
    unsigned index=model.count++;
    struct f_node *n=&model.nodes[index];
    memset(n,0,sizeof(*n));n->parent=parent;n->type=type;
    memcpy(n->name,name,strlen(name)+1);n->id=f_identity(index,type==DT_DIR);
    return index;
}
static int f_clock(void *ctx,uint64_t *out)
{
    struct f_model *f=ctx;
    ++f->clock_calls;
    if(f->clock_error_at==f->clock_calls)return -1;
    if(f->reverse_at==f->clock_calls) { *out=0;return 0; }
    *out=f->now;
    if(f->step>UINT64_MAX-f->now)f->now=UINT64_MAX;else f->now+=f->step;
    return 0;
}
static int f_uids(void *ctx,uint64_t uid[3])
{struct f_model *f=ctx;if(f->uid_error)return -1;memcpy(uid,f->uid,sizeof(f->uid));return 0;}
static void f_acquire(struct f_model *f,int fd)
{
    if(fd<0 || (unsigned)fd>=F_NODES) {ledger_suite_bad=true;return;}
    if(f->ledger.finishing || f->ledger.acquired[(unsigned)fd])ledger_suite_bad=true;
    f->ledger.acquired[(unsigned)fd]=true;++f->ledger.acquisitions;
    /* Arm the next clock check from the successful callback, not a global count. */
    if(fd==f->post_open_clock_fd)f->clock_error_at=f->clock_calls+1;
}
static int f_slash(void *ctx)
{
    struct f_model *f=ctx;
    ++f->opens;
    if(f->start_open_error)return -1;
    f_acquire(f,0);return 0;
}
static int f_lookup(struct f_model *f,int parent,const char *name)
{
    unsigned i;
    for(i=1;i<f->count;++i)
        if(f->nodes[i].parent==parent && strcmp(f->nodes[i].name,name)==0)return (int)i;
    return -1;
}
static int f_get(struct f_model *f,int index,struct m_identity *id,bool named)
{
    struct f_node *n;
    unsigned calls;
    ++f->metadata;
    if(index<0 || (unsigned)index>=f->count)return -1;
    if(index==f->mount_missing_node)return -2;
    if(index==f->stat_error_node || (!named && index==f->held_error_node))return -1;
    n=&f->nodes[(unsigned)index];
    calls=named?++n->named_calls:++n->held_calls;
    *id=n->id;
    if(index==f->mutate_node &&
       ((named && (int)calls==f->mutate_named_at)||
        (!named && (int)calls==f->mutate_held_at))) ++id->ctime_ns;
    return 0;
}
static int f_named(void *ctx,int fd,const char *name,struct m_identity *id)
{struct f_model *f=ctx;return f_get(f,f_lookup(f,fd,name),id,true);}
static int f_held(void *ctx,int fd,struct m_identity *id)
{return f_get(ctx,fd,id,false);}
static int f_open(void *ctx,int fd,const char *name)
{
    struct f_model *f=ctx;
    int index=f_lookup(f,fd,name);
    ++f->opens;
    if(index<0)return -1;
    if(f->nodes[(unsigned)index].type!=DT_DIR){++f->forbidden_open;return -1;}
    if(f->directory_open_error || index==f->open_error_node)return -1;
    f_acquire(f,index);return index;
}
static int f_next(void *ctx,int fd,struct m_entry *out)
{
    struct f_model *f=ctx;
    struct f_node *n=&f->nodes[(unsigned)fd];
    unsigned cursor=n->cursor++,i,ordinal=0,noise=fd==6?f->root_noise:0;
    ++f->next_calls;
    if(fd==f->next_error_node)return -1;
    if(cursor<2) {
        strcpy(out->name,cursor==0?".":"..");out->type=DT_DIR;
    } else if(cursor<noise+2U) {
        size_t length=f->noise_length;
        if(length>=sizeof(out->name))return -1;
        memset(out->name,'x',length);out->name[length]='\0';out->type=DT_REG;
        if(f->overlength_direct && length>=6U)memcpy(out->name,"age30-",6);
    } else {
        cursor-=noise+2U;
        for(i=0;i<f->count;++i)if(f->nodes[i].parent==fd) {
            if(ordinal++==cursor) {
                strcpy(out->name,f->nodes[i].name);out->type=f->nodes[i].type;break;
            }
        }
        if(i==f->count) {
            if(fd!=f->duplicate_parent)return 0;
            f->duplicate_parent=-1;f->duplicate_count=state.candidate_count;
            if(f->duplicate_count==3)
                memcpy(f->duplicate_before,state.candidates,sizeof(f->duplicate_before));
            strcpy(out->name,"build.json");out->type=DT_REG;
        }
    }
    out->length=strlen(out->name);
    if(f->next_calls==f->post_next_at) {
        /* Inject only after a successful yield, immediately before post-op clock. */
        if(f->post_next_cap==1)state.entry_name_bytes=M_NAMES-2U;
        if(f->post_next_cap==2)state.entry_name_bytes=UINT64_MAX;
        f->stopped_entries=state.yielded_entries;f->stopped_names=state.entry_name_bytes;
        f->stopped_opens=f->opens;f->stopped_metadata=f->metadata;f->stopped_next=f->next_calls;
        if(f->post_next_kind==1)f->clock_error_at=f->clock_calls+1;
        if(f->post_next_kind==2)f->reverse_at=f->clock_calls+1;
        if(f->post_next_kind==3)f->now=state.deadline;
    }
    return 1;
}
static void f_release(void *ctx,int fd)
{
    struct f_model *f=ctx;
    ++f->releases;
    if(!f_ledger_release(&f->ledger,fd))ledger_suite_bad=true;
}
static int f_send(void *ctx,const char *report,size_t length,const char digest[65])
{
    struct f_model *f=ctx;
    /* Independently require cleanup before any sink result, including failure. */
    if(!f_ledger_drained(&f->ledger,f->releases))ledger_suite_bad=true;
    f->observed=length;
    f->retained=f->send_error?length/2U:length;
    memcpy(f->payload,report,f->retained);f->payload[f->retained]='\0';
    memcpy(f->digest,digest,65);
    return f->send_error?-1:0;
}
static const struct m_ops fake_ops={f_clock,f_uids,f_slash,f_named,f_held,f_open,
                                   f_next,f_release,f_send};
static void f_reset(void)
{
    static const char *const chain[]={"/","home","dormael","buzz-agents","developer-a","workspace",".scratch"};
    unsigned i;
    memset(&model,0,sizeof(model));memset(&state,0,sizeof(state));
    model.now=1000;model.step=1;model.uid[0]=model.uid[1]=model.uid[2]=10001;
    model.mutate_node=-1;model.stat_error_node=-1;model.mount_missing_node=-1;
    model.next_error_node=-1;model.duplicate_parent=-1;
    model.open_error_node=-1;model.held_error_node=-1;model.post_open_clock_fd=-1;
    for(i=0;i<7;++i) {
        unsigned index=f_add(i==0?-1:(int)i-1,chain[i],DT_DIR);
        if(index<6){model.nodes[index].id.uid=0;model.nodes[index].id.mode=S_IFDIR|0755;}
    }
    state.ops=&fake_ops;state.context=&model;
    memset(state.pins.nonce,'a',64);memset(state.pins.helper,'b',64);memset(state.pins.runtime,'c',64);
}
static int f_finish(struct m_state *s)
{
    struct f_model *f=s->context;
    unsigned i;
    int rc;
    if(f->ledger.finishing || f->releases!=0)ledger_suite_bad=true;
    for(i=0;i<F_NODES;++i)if(f->ledger.released[i]!=0)ledger_suite_bad=true;
    f->ledger.finishing=true;
    rc=m_finish(s);
    if(!f_ledger_drained(&f->ledger,f->releases))ledger_suite_bad=true;
    return rc; /* Preserve the collector's return code; suite failure is separate. */
}
static int f_run(void)
{m_collect(&state);return f_finish(&state);}
static unsigned f_age(const char *name) {return f_add(6,name,DT_DIR);}

/* Framing/nonce model only: no schema parser, receiver, storage, or live FD. */
static bool f_capture_model(size_t expected,size_t retained,const char *expected_nonce,
                            const char *seen_nonce,bool sink_error)
{return expected==retained && strcmp(expected_nonce,seen_nonce)==0 && !sink_error;}

static int test_scalars_sha_arguments(void)
{
    char hex[65], nonce[65],helper[65],runtime[65],long_name[104];
    struct m_pins pins;
    int64_t timestamp;
    uint64_t sum;
    char *args[]={"synthetic","--stage","M","--contract-sha256",M_CONTRACT,
        "--nonce",nonce,"--receiver-fd","3","--helper-sha256",helper,"--runtime-sha256",runtime};
    memset(nonce,'a',64);nonce[64]='\0';memset(helper,'b',64);helper[64]='\0';
    memset(runtime,'c',64);runtime[64]='\0';
    CHECK(m_arguments(13,args,&pins));
    args[7]="--nonce";CHECK(!m_arguments(13,args,&pins));args[7]="--receiver-fd";
    args[8]="4";CHECK(!m_arguments(13,args,&pins));args[8]="3";
    CHECK(!m_arguments(12,args,&pins));nonce[0]='A';CHECK(!m_arguments(13,args,&pins));nonce[0]='a';
    CHECK(m_timestamp(-1,999999990U,&timestamp) && timestamp==-10);
    CHECK(m_timestamp(-9223372037LL,145224192U,&timestamp) && timestamp==INT64_MIN);
    CHECK(!m_timestamp(INT64_MAX,0,&timestamp));
    CHECK(!m_timestamp(0,1000000000U,&timestamp));
    CHECK(!m_add(UINT64_MAX,1,&sum));
    m_sha256("",0,hex);CHECK(strcmp(hex,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")==0);
    m_sha256("abc",3,hex);CHECK(strcmp(hex,"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")==0);
    m_sha256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",56,hex);
    CHECK(strcmp(hex,"248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")==0);
    CHECK(m_component("age30-a",7,true));CHECK(!m_component("age30-",6,true));
    CHECK(!m_component("age30-.x",8,true));CHECK(m_component("a._-0",5,false));
    CHECK(!m_component("_x",2,false));CHECK(!m_component("a/b",3,false));
    CHECK(!m_component("a\x80",2,false));CHECK(!m_component("a\n",2,false));
    memset(long_name,'a',sizeof(long_name));memcpy(long_name,"age30-",6);
    long_name[102]='\0';CHECK(m_component(long_name,102,true));
    long_name[102]='a';long_name[103]='\0';CHECK(!m_component(long_name,103,true));
    memset(long_name,'a',sizeof(long_name));long_name[96]='\0';
    CHECK(m_component(long_name,96,false));long_name[96]='a';long_name[97]='\0';
    CHECK(!m_component(long_name,97,false));
    return 0;
}
/* Negative oracle checks use local copies so expected faults cannot erase or
 * contaminate the sticky suite result from the actual callback path.
 */
static int test_release_ledger_oracle(void)
{
    struct f_ledger ledger;
    memset(&ledger,0,sizeof(ledger));
    ledger.acquired[0]=true;ledger.acquisitions=1;ledger.finishing=true;
    CHECK(!f_ledger_drained(&ledger,0)); /* Missing release, including fd 0. */
    CHECK(f_ledger_release(&ledger,0) && f_ledger_drained(&ledger,1));
    CHECK(!f_ledger_release(&ledger,0) && !f_ledger_drained(&ledger,2));
    memset(&ledger,0,sizeof(ledger));ledger.finishing=true;
    CHECK(!f_ledger_release(&ledger,-1));
    memset(&ledger,0,sizeof(ledger));ledger.finishing=true;
    CHECK(!f_ledger_release(&ledger,(int)F_NODES));
    memset(&ledger,0,sizeof(ledger));ledger.finishing=true;
    CHECK(!f_ledger_release(&ledger,1)); /* Known range, never acquired. */
    memset(&ledger,0,sizeof(ledger));ledger.acquired[0]=true;ledger.acquisitions=1;
    CHECK(!f_ledger_release(&ledger,0)); /* Premature release. */
    return 0;
}
static int test_release_ownership_boundaries(void)
{
    static const int identities[]={0,3,7}; /* slash, mid-chain, scope child */
    unsigned i,kind;
    for(kind=0;kind<2;++kind)for(i=0;i<sizeof(identities)/sizeof(identities[0]);++i) {
        int fd=identities[i];
        f_reset();(void)f_age("age30-a");
        if(kind==0)model.post_open_clock_fd=fd;else model.held_error_node=fd;
        m_collect(&state);
        CHECK(!state.complete && state.reason==(kind==0?M_CLOCK_ERROR:M_IO_ERROR));
        CHECK(model.ledger.acquisitions==(unsigned)fd+1U && model.opens==(unsigned)fd+1U);
        CHECK(model.ledger.acquired[(unsigned)fd] && model.releases==0);
        CHECK(model.nodes[(unsigned)fd].held_calls==0);
        CHECK(f_finish(&state)==1 && model.ledger.released[(unsigned)fd]==1);
        CHECK(strstr(model.payload,"\"status\":\"UNKNOWN_INCOMPLETE\"")!=NULL);
    }
    /* Failed opens are attempts only; the successfully acquired prefix drains. */
    for(i=1;i<sizeof(identities)/sizeof(identities[0]);++i) {
        int fd=identities[i];
        f_reset();(void)f_age("age30-a");model.open_error_node=fd;
        CHECK(f_run()==1 && state.reason==M_IO_ERROR && !state.complete);
        CHECK(model.opens==(unsigned)fd+1U && model.ledger.acquisitions==(unsigned)fd);
        CHECK(!model.ledger.acquired[(unsigned)fd] && model.ledger.released[(unsigned)fd]==0);
    }
    return 0;
}
/* Independent golden oracle: R2 sections 3-4, Buzz
 * 0bccb0de373efacd662e0a5e5072d93568b94b71070e94af7b97b474d3b90870.
 * Literal values come from f_reset/f_add inputs, not serializer output or
 * production constants. Six ancestors precede the separate .scratch root.
 * Nodes 7/8/9 are age30-a/owner-entry.txt/build.json: reversed insertion
 * must sort build.json first. Linux octal modes are 040755/040700/0100600.
 * Root yields dot, dot-dot, age30-a; child yields dot, dot-dot and both files:
 * seven entries, 1+2+7+1+2+15+10=38 name bytes, two scope directories.
 * Fixed clock stays at 1000. SHA-256 was independently calculated with Node
 * crypto over these literal UTF-8 bytes including LF, excluding C NUL.
 */
static int test_canonical_report_vector(void)
{
    static const char expected_report[]=
        "{\"actor\":{\"effective_uid\":\"10001\",\"real_uid\":\"10001\",\"saved_uid\":\"10001\"},"
        "\"ancestors\":[{\"identity\":{\"ctime_ns\":\"100\",\"dev_major\":\"8\",\"dev_minor\":\"1\",\"gid\":\"10001\",\"inode\":\"100\",\"mode\":\"16877\",\"mount_id\":\"42\",\"mtime_ns\":\"-10\",\"nlink\":\"2\",\"size\":\"4096\",\"uid\":\"0\"},"
        "\"ordinal\":\"0\"},"
        "{\"identity\":{\"ctime_ns\":\"100\",\"dev_major\":\"8\",\"dev_minor\":\"1\",\"gid\":\"10001\",\"inode\":\"101\",\"mode\":\"16877\",\"mount_id\":\"42\",\"mtime_ns\":\"-10\",\"nlink\":\"2\",\"size\":\"4096\",\"uid\":\"0\"},"
        "\"ordinal\":\"1\"},"
        "{\"identity\":{\"ctime_ns\":\"100\",\"dev_major\":\"8\",\"dev_minor\":\"1\",\"gid\":\"10001\",\"inode\":\"102\",\"mode\":\"16877\",\"mount_id\":\"42\",\"mtime_ns\":\"-10\",\"nlink\":\"2\",\"size\":\"4096\",\"uid\":\"0\"},"
        "\"ordinal\":\"2\"},"
        "{\"identity\":{\"ctime_ns\":\"100\",\"dev_major\":\"8\",\"dev_minor\":\"1\",\"gid\":\"10001\",\"inode\":\"103\",\"mode\":\"16877\",\"mount_id\":\"42\",\"mtime_ns\":\"-10\",\"nlink\":\"2\",\"size\":\"4096\",\"uid\":\"0\"},"
        "\"ordinal\":\"3\"},"
        "{\"identity\":{\"ctime_ns\":\"100\",\"dev_major\":\"8\",\"dev_minor\":\"1\",\"gid\":\"10001\",\"inode\":\"104\",\"mode\":\"16877\",\"mount_id\":\"42\",\"mtime_ns\":\"-10\",\"nlink\":\"2\",\"size\":\"4096\",\"uid\":\"0\"},"
        "\"ordinal\":\"4\"},"
        "{\"identity\":{\"ctime_ns\":\"100\",\"dev_major\":\"8\",\"dev_minor\":\"1\",\"gid\":\"10001\",\"inode\":\"105\",\"mode\":\"16877\",\"mount_id\":\"42\",\"mtime_ns\":\"-10\",\"nlink\":\"2\",\"size\":\"4096\",\"uid\":\"0\"},"
        "\"ordinal\":\"5\"}],"
        "\"candidates\":[{\"basename\":\"build.json\",\"containing_directory\":{\"ctime_ns\":\"100\",\"dev_major\":\"8\",\"dev_minor\":\"1\",\"gid\":\"10001\",\"inode\":\"107\",\"mode\":\"16832\",\"mount_id\":\"42\",\"mtime_ns\":\"-10\",\"nlink\":\"2\",\"size\":\"4096\",\"uid\":\"10001\"},"
        "\"identity\":{\"ctime_ns\":\"100\",\"dev_major\":\"8\",\"dev_minor\":\"1\",\"gid\":\"10001\",\"inode\":\"109\",\"mode\":\"33152\",\"mount_id\":\"42\",\"mtime_ns\":\"-10\",\"nlink\":\"1\",\"size\":\"10\",\"uid\":\"10001\"},"
        "\"relative_path\":\"age30-a/build.json\"},"
        "{\"basename\":\"owner-entry.txt\",\"containing_directory\":{\"ctime_ns\":\"100\",\"dev_major\":\"8\",\"dev_minor\":\"1\",\"gid\":\"10001\",\"inode\":\"107\",\"mode\":\"16832\",\"mount_id\":\"42\",\"mtime_ns\":\"-10\",\"nlink\":\"2\",\"size\":\"4096\",\"uid\":\"10001\"},"
        "\"identity\":{\"ctime_ns\":\"100\",\"dev_major\":\"8\",\"dev_minor\":\"1\",\"gid\":\"10001\",\"inode\":\"108\",\"mode\":\"33152\",\"mount_id\":\"42\",\"mtime_ns\":\"-10\",\"nlink\":\"1\",\"size\":\"10\",\"uid\":\"10001\"},"
        "\"relative_path\":\"age30-a/owner-entry.txt\"}],"
        "\"complete\":true,\"counters\":{\"candidate_occurrences\":\"2\",\"entry_name_bytes\":\"38\",\"scope_directories\":\"2\",\"yielded_entries\":\"7\"},"
        "\"monotonic\":{\"end_ns\":\"1000\",\"start_ns\":\"1000\"},"
        "\"nonce\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"pins\":{\"contract_sha256\":\"7021e3138026803dbc0f13df48b024ade7ff7750869f5d426d7e88a48dc905d2\",\"helper_sha256\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"runtime_sha256\":\"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\"},"
        "\"reason\":\"NONE\",\"root\":{\"ctime_ns\":\"100\",\"dev_major\":\"8\",\"dev_minor\":\"1\",\"gid\":\"10001\",\"inode\":\"106\",\"mode\":\"16832\",\"mount_id\":\"42\",\"mtime_ns\":\"-10\",\"nlink\":\"2\",\"size\":\"4096\",\"uid\":\"10001\"},"
        "\"schema\":\"age30.et1.stage_m.report\",\"status\":\"COMPLETE_WITH_CANDIDATES\",\"version\":\"2\"}\n";
    static const char expected_digest[]=
        "a95a1ea99d10d899f81d16429871c555401cc255749706af84c18236fb1e95d8";
    const size_t length=sizeof(expected_report)-1U;
    unsigned parent;
    f_reset();model.step=0;
    parent=f_age("age30-a");
    (void)f_add((int)parent,"owner-entry.txt",DT_REG);
    (void)f_add((int)parent,"build.json",DT_REG);
    CHECK(f_run()==0 && state.complete && state.candidate_count==2);
    CHECK(length==2899U);
    CHECK(model.observed==length && model.retained==length);
    CHECK(memcmp(model.payload,expected_report,length)==0);
    CHECK(model.payload[length]=='\0');
    CHECK(model.payload[length-1U]=='\n');
    CHECK(memchr(model.payload,'\n',length-1U)==NULL);
    CHECK(strcmp(model.digest,expected_digest)==0);
    return 0;
}

static int test_empty_and_candidates(void)
{
    unsigned parent,child;
    char digest[65];
    f_reset();CHECK(f_run()==0);CHECK(state.complete && state.candidate_count==0);
    CHECK(state.scope_directories==1 && state.yielded_entries==2 && state.entry_name_bytes==3);
    CHECK(strstr(model.payload,"\"status\":\"NOT_FOUND_WITHIN_SCOPE\"")!=NULL);
    CHECK(model.payload[model.retained-1]=='\n' && model.retained<=M_REPORT);
    m_sha256(model.payload,model.retained,digest);CHECK(strcmp(model.digest,digest)==0);
    CHECK(model.forbidden_open==0 && model.releases==state.node_count);
    f_reset();parent=f_age("age30-z");
    (void)f_add((int)parent,"owner-entry.txt",DT_REG);
    (void)f_add((int)parent,"build.json",DT_REG);
    child=f_add((int)parent,"sub",DT_DIR);(void)f_add((int)child,"build.json",DT_REG);
    CHECK(f_run()==0 && state.candidate_count==3);
    CHECK(strcmp(state.candidates[0].relative,"age30-z/build.json")==0);
    CHECK(strcmp(state.candidates[2].relative,"age30-z/sub/build.json")==0);
    CHECK(strstr(model.payload,"\"mtime_ns\":\"-10\"")!=NULL);
    CHECK(model.forbidden_open==0);
    return 0;
}
static int test_max_name_and_duplicate(void)
{
    char name[103], expected[120];
    unsigned parent,child,i,metadata,opens;
    const char *first;
    memset(name,'a',102);memcpy(name,"age30-",6);name[102]='\0';
    f_reset();parent=f_age(name);(void)f_add((int)parent,"build.json",DT_REG);
    CHECK(f_run()==0 && state.complete && state.candidate_count==1);
    CHECK(state.scope_directories==2 && model.opens==8);
    CHECK(strcmp(state.nodes[7].name,name)==0 && model.nodes[parent].named_calls>=3);
    (void)snprintf(expected,sizeof(expected),"%s/build.json",name);
    CHECK(strcmp(state.candidates[0].relative,expected)==0);
    f_reset();CHECK(f_run()==0);metadata=model.metadata;opens=model.opens;
    f_reset();model.root_noise=1;model.noise_length=103;model.overlength_direct=true;
    CHECK(f_run()==0 && state.complete && state.candidate_count==0);
    CHECK(state.yielded_entries==3 && state.entry_name_bytes==106);
    CHECK(model.metadata==metadata && model.opens==opens);
    f_reset();parent=f_age("age30-a");
    (void)f_add((int)parent,"build.json",DT_REG);
    (void)f_add((int)parent,"owner-entry.txt",DT_REG);
    child=f_add((int)parent,"sub",DT_DIR);(void)f_add((int)child,"build.json",DT_REG);
    model.duplicate_parent=(int)parent;
    CHECK(f_run()==1 && state.reason==M_MUTATION && !state.complete);
    CHECK(model.duplicate_count==3 && state.candidate_count==3 && state.occurrences==4);
    CHECK(memcmp(model.duplicate_before,state.candidates,sizeof(model.duplicate_before))==0);
    CHECK(strstr(model.payload,"\"status\":\"UNKNOWN_INCOMPLETE\"")!=NULL);
    CHECK(strstr(model.payload,"\"reason\":\"MUTATION\"")!=NULL);
    for(i=0;i<3;++i) {
        if(i!=0)CHECK(strcmp(state.candidates[i-1].relative,state.candidates[i].relative)<0);
        first=strstr(model.payload,state.candidates[i].relative);CHECK(first!=NULL);
        CHECK(strstr(first+1,state.candidates[i].relative)==NULL);
    }
    CHECK(model.retained<=M_REPORT && model.payload[model.retained-1]=='\n');
    return 0;
}
static int test_post_next_accounting(void)
{
    unsigned kind,cap;
    for(kind=1;kind<=3;++kind)for(cap=0;cap<=2;++cap) {
        enum m_reason reason=kind==3?M_DEADLINE_HIT:M_CLOCK_ERROR;
        f_reset();(void)f_age("age30-a");
        model.post_next_at=3;model.post_next_kind=kind;model.post_next_cap=cap;
        m_collect(&state);
        CHECK(state.reason==reason && !state.complete && model.stopped_next==3);
        if(cap==2) {
            CHECK(state.yielded_entries==model.stopped_entries);
            CHECK(state.entry_name_bytes==UINT64_MAX); /* checked addition is atomic */
        } else {
            CHECK(state.yielded_entries==model.stopped_entries+1U);
            CHECK(state.entry_name_bytes==model.stopped_names+7U);
            if(cap==1)CHECK(state.entry_name_bytes==M_NAMES+5U);
        }
        CHECK(state.occurrences==0 && state.scope_directories==1);
        CHECK(model.opens==model.stopped_opens && model.metadata==model.stopped_metadata);
        CHECK(model.next_calls==model.stopped_next && model.nodes[7].named_calls==0);
        CHECK(f_finish(&state)==1 && state.reason==reason);
        CHECK(model.opens==model.stopped_opens && model.metadata==model.stopped_metadata);
        CHECK(model.next_calls==model.stopped_next);
        CHECK(strstr(model.payload,"\"status\":\"UNKNOWN_INCOMPLETE\"")!=NULL);
    }
    return 0;
}
static int test_depth_and_types(void)
{
    static const unsigned char types[]={DT_LNK,DT_FIFO,DT_SOCK,DT_CHR,DT_BLK,DT_DIR};
    unsigned i,parent,child,grandchild,index;
    for(i=0;i<sizeof(types)/sizeof(types[0]);++i) {
        f_reset();parent=f_age("age30-a");index=f_add((int)parent,"build.json",types[i]);
        if(types[i]!=DT_DIR)model.nodes[index].id.mode=(uint64_t)S_IFIFO|0600U;
        CHECK(f_run()==1 && state.reason==M_UNSAFE_CANDIDATE && state.occurrences==1);
        CHECK(model.forbidden_open==0);
    }
    f_reset();parent=f_age("age30-a");child=f_add((int)parent,"b",DT_DIR);
    grandchild=f_add((int)child,"c",DT_DIR);index=f_add((int)grandchild,"build.json",DT_REG);
    CHECK(f_run()==1 && state.reason==M_TRAVERSAL_LIMIT);
    CHECK(model.nodes[index].named_calls==0 && state.occurrences==0);
    f_reset();parent=f_age("age30-a");child=f_add((int)parent,"b",DT_DIR);
    grandchild=f_add((int)child,"c",DT_DIR);index=f_add((int)grandchild,"d",DT_DIR);
    CHECK(f_run()==1 && state.reason==M_TRAVERSAL_LIMIT && model.nodes[index].named_calls==0);
    f_reset();parent=f_age("age30-a");(void)f_add((int)parent,"ordinary",DT_UNKNOWN);
    CHECK(f_run()==1 && state.reason==M_TYPE_UNKNOWN);
    f_reset();parent=f_age("age30-a");(void)f_add((int)parent,"build.json",DT_UNKNOWN);
    CHECK(f_run()==0 && state.candidate_count==1); /* exact name resolves via allowed metadata */
    f_reset();(void)f_add(6,"age30-link",DT_LNK);CHECK(f_run()==1 && state.reason==M_UNSAFE_DIRECTORY);
    f_reset();(void)f_add(6,"unrelated",DT_FIFO);(void)f_add(6,"_unrelated",DT_UNKNOWN);
    CHECK(f_run()==0 && model.metadata>0);
    return 0;
}
static int test_custody_mount_mutation(void)
{
    unsigned parent,index,i;
    for(i=0;i<5;++i) {
        f_reset();parent=f_age("age30-a");index=f_add((int)parent,"build.json",DT_REG);
        if(i==0)model.nodes[index].id.uid=1000;
        if(i==1)model.nodes[index].id.mode|=0020;
        if(i==2)model.nodes[index].id.nlink=2;
        if(i==3)++model.nodes[index].id.mount_id;
        if(i==4)++model.nodes[index].id.dev_minor;
        CHECK(f_run()==1 && state.reason==M_UNSAFE_CANDIDATE);
    }
    f_reset();model.nodes[6].id.mode=S_IFDIR|0755;CHECK(f_run()==1 && state.reason==M_UNSAFE_DIRECTORY);
    f_reset();model.nodes[1].id.uid=900;CHECK(f_run()==1 && state.reason==M_UNSAFE_DIRECTORY);
    f_reset();parent=f_age("age30-a");model.nodes[parent].id.uid=1000;
    CHECK(f_run()==1 && state.reason==M_UNSAFE_DIRECTORY);
    f_reset();parent=f_age("age30-a");model.nodes[parent].id.mode|=0002;
    CHECK(f_run()==1 && state.reason==M_UNSAFE_DIRECTORY);
    f_reset();model.nodes[2].id.mount_id=99;CHECK(f_run()==0); /* normal ancestor transitions */
    f_reset();parent=f_age("age30-a");++model.nodes[parent].id.mount_id;
    CHECK(f_run()==1 && state.reason==M_UNSAFE_DIRECTORY);
    f_reset();model.mount_missing_node=6;CHECK(f_run()==1 && state.reason==M_UNSUPPORTED_MOUNT_ID);
    f_reset();parent=f_age("age30-a");index=f_age("age30-b");model.nodes[index].id=model.nodes[parent].id;
    CHECK(f_run()==1 && state.reason==M_REPEATED_DIRECTORY);
    for(i=1;i<=3;++i) {
        f_reset();parent=f_age("age30-a");model.mutate_node=(int)parent;model.mutate_held_at=(int)i;
        CHECK(f_run()==1 && state.reason==M_MUTATION);
    }
    for(i=2;i<=4;++i) {
        f_reset();parent=f_age("age30-a");model.mutate_node=(int)parent;model.mutate_named_at=(int)i;
        CHECK(f_run()==1 && state.reason==M_MUTATION);
    }
    f_reset();parent=f_age("age30-a");index=f_add((int)parent,"build.json",DT_REG);
    model.mutate_node=(int)index;model.mutate_named_at=2;
    CHECK(f_run()==1 && state.reason==M_MUTATION);
    return 0;
}
static int test_caps(void)
{
    unsigned i,parent,index;
    uint64_t meta;
    char name[20];
    f_reset();parent=f_age("age30-a");index=f_add((int)parent,"build.json",DT_REG);
    model.nodes[index].id.size=65536;CHECK(f_run()==0);
    f_reset();parent=f_age("age30-a");index=f_add((int)parent,"build.json",DT_REG);
    model.nodes[index].id.size=65537;CHECK(f_run()==1 && state.reason==M_OVERSIZED_CANDIDATE);
    f_reset();parent=f_age("age30-a");index=f_add((int)parent,"owner-entry.txt",DT_REG);
    model.nodes[index].id.size=16384;CHECK(f_run()==0);
    f_reset();parent=f_age("age30-a");index=f_add((int)parent,"owner-entry.txt",DT_REG);
    model.nodes[index].id.size=16385;CHECK(f_run()==1 && state.reason==M_OVERSIZED_CANDIDATE);
    f_reset();model.root_noise=4094;model.noise_length=1;
    CHECK(f_run()==0 && state.yielded_entries==4096);
    f_reset();model.root_noise=4095;model.noise_length=1;
    CHECK(f_run()==1 && state.reason==M_LIMIT_EXCEEDED && state.yielded_entries==4097);
    f_reset();state.entry_name_bytes=131062;CHECK(m_count_entry(&state,10));CHECK(state.entry_name_bytes==131072);
    f_reset();state.entry_name_bytes=131070;CHECK(!m_count_entry(&state,10));CHECK(state.entry_name_bytes==131080);
    CHECK(state.yielded_entries==1 && state.reason==M_LIMIT_EXCEEDED);
    f_reset();state.entry_name_bytes=UINT64_MAX;CHECK(!m_count_entry(&state,1));
    for(i=0;i<2;++i) {
        unsigned j;
        f_reset();
        for(j=0;j<63U+i;++j) {(void)snprintf(name,sizeof(name),"age30-%u",j);(void)f_age(name);}
        if(i==0)CHECK(f_run()==0 && state.scope_directories==64);
        else {CHECK(f_run()==1 && state.reason==M_LIMIT_EXCEEDED && state.scope_directories==64);
              CHECK(model.nodes[70].named_calls==0);
              CHECK(!model.ledger.acquired[70] && model.ledger.released[70]==0);}
    }
    for(i=0;i<2;++i) {
        unsigned j;
        f_reset();
        for(j=0;j<8;++j) {
            (void)snprintf(name,sizeof(name),"age30-%u",j);parent=f_age(name);
            (void)f_add((int)parent,"build.json",DT_REG);(void)f_add((int)parent,"owner-entry.txt",DT_REG);
        }
        if(i!=0){parent=f_age("age30-z");index=f_add((int)parent,"build.json",DT_REG);}
        if(i==0){CHECK(f_run()==0 && state.occurrences==16);}
        else {CHECK(f_run()==1 && state.occurrences==17 && state.reason==M_LIMIT_EXCEEDED);
              CHECK(model.nodes[index].named_calls==0);}
    }
    f_reset();state.scope_directories=64;state.node_count=7;state.nodes[6].fd=6;
    meta=model.metadata;CHECK(!m_open_node(&state,6,"unused","unused",1,true));
    CHECK(model.metadata==meta && model.opens==0);
    CHECK(model.ledger.acquisitions==0 && model.releases==0); /* Fabricated nodes confer no ownership. */
    return 0;
}
static void f_wide_identity(struct m_identity *id)
{
    /* Serializer-width stress only, not a claim of valid filesystem custody. */
    id->ctime_ns=INT64_MIN;id->mtime_ns=INT64_MIN;
    id->dev_major=id->dev_minor=id->gid=id->inode=id->mode=id->mount_id=UINT64_MAX;
    id->nlink=id->size=id->uid=UINT64_MAX;
}
static int test_errors_serialization_transport(void)
{
    struct m_json json;
    unsigned i;
    f_reset();model.clock_error_at=1;CHECK(f_run()==1 && state.reason==M_CLOCK_ERROR && model.opens==0);
    CHECK(model.ledger.acquisitions==0 && model.releases==0);
    f_reset();model.uid[2]=1000;CHECK(f_run()==1 && state.reason==M_UID_MISMATCH && model.opens==0);
    CHECK(model.ledger.acquisitions==0 && model.releases==0);
    f_reset();model.uid_error=1;CHECK(f_run()==2 && model.opens==0 && model.observed==0);
    CHECK(model.ledger.acquisitions==0 && model.releases==0);
    f_reset();model.reverse_at=2;CHECK(f_run()==1 && state.reason==M_CLOCK_ERROR && model.opens==0);
    CHECK(model.ledger.acquisitions==0 && model.releases==0);
    f_reset();model.step=M_DEADLINE;CHECK(f_run()==1 && state.reason==M_DEADLINE_HIT && model.opens==0);
    CHECK(model.ledger.acquisitions==0 && model.releases==0);
    f_reset();model.start_open_error=true;CHECK(f_run()==1 && state.reason==M_IO_ERROR);
    CHECK(model.opens==1 && model.ledger.acquisitions==0 && model.releases==0);
    f_reset();model.directory_open_error=true;CHECK(f_run()==1 && state.reason==M_IO_ERROR);
    f_reset();model.stat_error_node=2;CHECK(f_run()==1 && state.reason==M_IO_ERROR);
    f_reset();model.next_error_node=6;CHECK(f_run()==1 && state.reason==M_IO_ERROR);
    f_reset();m_collect(&state);CHECK(state.complete);
    model.step=M_DEADLINE;CHECK(f_finish(&state)==1 && state.reason==M_DEADLINE_HIT);
    f_reset();m_collect(&state);CHECK(state.complete);
    state.candidate_count=16;state.occurrences=16;
    for(i=0;i<16;++i) {
        struct m_candidate *c=&state.candidates[i];
        memset(c,0,sizeof(*c));c->identity=f_identity(i,false);c->containing=f_identity(i,true);
        strcpy(c->basename,"build.json");memset(c->relative,'a',M_PATH-1);c->relative[M_PATH-1]='\0';
        c->identity.inode=UINT64_MAX;c->containing.inode=UINT64_MAX;
    }
    m_serialize(&state,&json,true);
    CHECK(json.good && json.length<=M_REPORT); /* separate within-limit case */
    for(i=0;i<16;++i) {
        f_wide_identity(&state.candidates[i].identity);
        f_wide_identity(&state.candidates[i].containing);
    }
    m_serialize(&state,&json,true);
    CHECK(!json.good); /* sixteen full-width pairs demonstrably exceed 16384 */
    CHECK(f_finish(&state)==1 && state.reason==M_LIMIT_EXCEEDED);
    CHECK(strstr(model.payload,"\"candidates\":[]")!=NULL && model.retained<=M_REPORT);
    CHECK(strstr(model.payload,"\"candidate_occurrences\":\"16\"")!=NULL);
    CHECK(strstr(model.payload,"\"status\":\"UNKNOWN_INCOMPLETE\"")!=NULL);
    CHECK(strstr(model.payload,"\"reason\":\"LIMIT_EXCEEDED\"")!=NULL);
    CHECK(!state.complete && state.occurrences==16 && model.payload[model.retained-1]=='\n');
    f_reset();model.send_error=1;CHECK(f_run()==2 && model.retained<model.observed);
    CHECK(!f_capture_model(100,99,"a","a",false));
    CHECK(!f_capture_model(100,100,"a","b",false));
    CHECK(!f_capture_model(100,100,"a","a",true));
    CHECK(f_capture_model(100,100,"a","a",false));
    return 0;
}
int main(void)
{
    if(test_release_ledger_oracle()!=0 || test_release_ownership_boundaries()!=0 ||
       test_scalars_sha_arguments()!=0 || test_canonical_report_vector()!=0 ||
       test_empty_and_candidates()!=0 ||
       test_max_name_and_duplicate()!=0 || test_post_next_accounting()!=0 ||
       test_depth_and_types()!=0 || test_custody_mount_mutation()!=0 ||
       test_caps()!=0 || test_errors_serialization_transport()!=0 || ledger_suite_bad)return 1;
    fputs("SYNTHETIC_ONLY_PASS\n",stdout);return 0;
}
