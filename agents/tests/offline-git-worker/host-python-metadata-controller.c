/* AGE30 PYMETA-v2 / SOURCE-ALLOWANCE-v4. Source-only, nonadmitting.
 * No production trust pin is supplied by this source grant. The entry point
 * refuses without opening a target or dispatching an observer. Test dispatch
 * exists only in the separately compiled PM_TEST translation unit.
 */
#define _GNU_SOURCE 1
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>

#define PM_MIB UINT64_C(1048576)
#define PM_AS (256U*PM_MIB)
#define PM_MAX_FDS 64U
#define PM_NS UINT64_C(1000000000)
#define PM_CLAIM "PYTHON_IDENTITY_AND_STATIC_ELF_CANDIDATE_ONLY"
#define PM_CONTRACT "c547c5caceb2dda3cca941378a356d14c8af535da3d76b51d40dade6e74ca92c"
#define PM_ALLOWANCE "5f8e32d1caa25fc08ad7cbb259b414106142279a5e1802e6f0cd609e5b757af6"

/* Slice1 has no complete/qualified state. Initialization is for fresh contexts
 * only, never a retry/reset of a refused acquisition. */
enum pm_result_state {PM_RESULT_PARTIAL,PM_RESULT_REFUSED};
enum pm_error {
    PM_ERROR_NONE,PM_ERROR_OTHER,PM_ERROR_STATE,PM_ERROR_OVERFLOW,
    PM_ERROR_CAPACITY,PM_ERROR_FILE_SIZE,PM_ERROR_ENDPOINT,
    PM_ERROR_READ,PM_ERROR_HASH,PM_ERROR_INTERFACE,PM_ERROR_ELF,PM_ERROR_RENDERED,
    PM_ERROR_FS,PM_ERROR_GRAPH,PM_ERROR_LAUNCH,PM_ERROR_CAPTURE
};
struct pm_result {
    enum pm_result_state state;
    enum pm_error error;
    const char *reason;
    bool complete, consumed, uncertain, reaped, diagnostic_truncated;
    bool admission, qualified, assumptions_verified, production_executed;
    int wait_status;
    uint64_t stdout_bytes, stderr_bytes;
};
void pm_result_init(struct pm_result *r) {
    memset(r,0,sizeof(*r));
    r->state=PM_RESULT_PARTIAL;
}
bool pm_pending(const struct pm_result *r) {
    return r&&r->state==PM_RESULT_PARTIAL&&r->error==PM_ERROR_NONE&&
        !r->reason&&!r->complete&&!r->admission&&!r->qualified&&
        !r->assumptions_verified&&!r->production_executed;
}
bool pm_fail_code(struct pm_result *r,enum pm_error error,const char *reason) {
    if(!r) return false;
    if(r->error==PM_ERROR_NONE) {
        r->error=error==PM_ERROR_NONE?PM_ERROR_STATE:error;
        r->reason=reason?reason:"UNSPECIFIED_FAILURE";
    }
    r->state=PM_RESULT_REFUSED;
    r->complete=false;
    r->admission=r->qualified=r->assumptions_verified=r->production_executed=false;
    return false;
}
bool pm_fail(struct pm_result *r,const char *reason) {
    return pm_fail_code(r,PM_ERROR_OTHER,reason);
}

#define PM_READ_LIMIT (256U*PM_MIB)
#define PM_FILE_LIMIT (32U*PM_MIB)
#define PM_READ_CHUNK 65536U
#define PM_REGULAR_FILES 64U

bool pm_add_u64(uint64_t a,uint64_t b,uint64_t *out) {
    if(!out||b>UINT64_MAX-a) return false;
    *out=a+b;
    return true;
}
bool pm_mul_u64(uint64_t a,uint64_t b,uint64_t *out) {
    if(!out||(a&&b>UINT64_MAX/a)) return false;
    *out=a*b;
    return true;
}
struct pm_counter {uint64_t used,limit;};
/* A rejected charge is atomic. This primitive does not claim integration of
 * later graph/object/edge/capture counters. Zero charge at the cap is legal. */
bool pm_counter_charge(struct pm_result *r,struct pm_counter *c,uint64_t n) {
    uint64_t next;
    if(!pm_pending(r)) return pm_fail_code(r,PM_ERROR_STATE,"RESULT_NOT_PARTIAL");
    if(!c||c->used>c->limit) return pm_fail_code(r,PM_ERROR_STATE,"COUNTER_INVALID");
    if(!pm_add_u64(c->used,n,&next)) return pm_fail_code(r,PM_ERROR_OVERFLOW,"COUNTER_OVERFLOW");
    if(next>c->limit) return pm_fail_code(r,PM_ERROR_CAPACITY,"COUNTER_CAP");
    c->used=next;
    return true;
}

/* Target-issued reads only. Tool/bootstrap/internal IO is not in this ledger.
 * used: irrevocably charged requested bytes; reserved_pass: unspent initial/
 * additional/in-progress-final passes; reserved_final: unavailable final holds.
 * Their sum never exceeds reads.limit. No refund/release API is provided. */
struct pm_read_file;
struct pm_read_ledger {
    struct pm_result *result;
    struct pm_counter reads,files;
    uint64_t reserved_pass,reserved_final;
    bool busy;
    struct pm_read_file *slots[PM_REGULAR_FILES];
};
struct pm_read_identity {
    uint64_t mount,device,inode,size,mode,uid,gid,nlink;
    int64_t mtime_ns,ctime_ns;
};
enum pm_file_state {PM_FILE_NEW,PM_FILE_INITIAL_READY,PM_FILE_OPEN,PM_FILE_FINAL_DONE,PM_FILE_FAILED};
enum pm_hash_kind {PM_HASH_INITIAL,PM_HASH_ADDITIONAL,PM_HASH_FINAL};
struct pm_read_file {
    struct pm_read_ledger *owner;
    struct pm_read_identity baseline;
    enum pm_file_state state;
    unsigned slot;
    uint64_t unit,remaining;
    bool final_started,initial_digest_valid;
    unsigned char initial_digest[32];
};
/* Typed streaming interface, not a SHA256 implementation. Future integration
 * must supply a real authenticated digest engine and held-FD endpoint/read
 * adapter. Slice tests use an explicitly noncryptographic recording sink.
 * A missing adapter refuses; no production filesystem/target dispatch exists.
 * Callbacks must not mutate/reenter the ledger or destination file context. */
struct pm_hash_ops {
    int (*endpoint)(void *,struct pm_read_identity *);
    ssize_t (*read_at)(void *,uint64_t,unsigned char *,size_t);
    int (*begin)(void *);
    int (*update)(void *,const unsigned char *,size_t);
    int (*finish)(void *,unsigned char [32]);
};
void pm_ledger_init(struct pm_read_ledger *l,struct pm_result *r) {
    memset(l,0,sizeof(*l));
    l->result=r;l->reads.limit=PM_READ_LIMIT;l->files.limit=PM_REGULAR_FILES;
}
bool pm_identity_equal(const struct pm_read_identity *a,const struct pm_read_identity *b) {
    return a->mount==b->mount&&a->device==b->device&&a->inode==b->inode&&
        a->size==b->size&&a->mode==b->mode&&a->uid==b->uid&&a->gid==b->gid&&
        a->nlink==b->nlink&&a->mtime_ns==b->mtime_ns&&a->ctime_ns==b->ctime_ns;
}
bool pm_ledger_total(struct pm_read_ledger *l,uint64_t *total) {
    uint64_t sum,all;
    if(!l) return false;
    if(!pm_pending(l->result)) return pm_fail_code(l->result,PM_ERROR_STATE,"RESULT_NOT_PARTIAL");
    if(!total||l->reads.limit>PM_READ_LIMIT||l->files.limit>PM_REGULAR_FILES||
        l->files.used>l->files.limit||l->reads.used>l->reads.limit)
        return pm_fail_code(l->result,PM_ERROR_STATE,"LEDGER_INVALID");
    if(!pm_add_u64(l->reads.used,l->reserved_pass,&sum)||
        !pm_add_u64(sum,l->reserved_final,&all))
        return pm_fail_code(l->result,PM_ERROR_OVERFLOW,"LEDGER_OVERFLOW");
    if(all>l->reads.limit) return pm_fail_code(l->result,PM_ERROR_CAPACITY,"LEDGER_CAP");
    *total=all;
    return true;
}
bool pm_ledger_available(struct pm_read_ledger *l,uint64_t *available) {
    uint64_t total;
    if(!available) return l?pm_fail_code(l->result,PM_ERROR_INTERFACE,"NULL_AVAILABLE"):false;
    if(!pm_ledger_total(l,&total)) return false;
    *available=l->reads.limit-total;
    return true;
}
bool pm_file_reserve(struct pm_read_ledger *l,struct pm_read_file *f,
    const struct pm_read_identity *baseline) {
    uint64_t unit,both,available,pass,final;
    if(!l) return false;
    if(!pm_pending(l->result)) return pm_fail_code(l->result,PM_ERROR_STATE,"RESULT_NOT_PARTIAL");
    if(!f||!baseline||f->state!=PM_FILE_NEW||f->owner||l->busy)
        return pm_fail_code(l->result,PM_ERROR_STATE,"REGISTER_STATE");
    for(uint64_t i=0;i<l->files.used&&i<PM_REGULAR_FILES;i++)
        if(l->slots[i]==f) return pm_fail_code(l->result,PM_ERROR_STATE,"REGISTER_REUSE");
    if(baseline->size>PM_FILE_LIMIT)
        return pm_fail_code(l->result,PM_ERROR_FILE_SIZE,"FILE_SIZE_CAP");
    if(!pm_add_u64(baseline->size,1,&unit)||!pm_mul_u64(unit,2,&both))
        return pm_fail_code(l->result,PM_ERROR_OVERFLOW,"FILE_RESERVATION_OVERFLOW");
    if(!pm_ledger_available(l,&available)) return false;
    if(l->files.used==l->files.limit||both>available)
        return pm_fail_code(l->result,PM_ERROR_CAPACITY,"INITIAL_FINAL_CAP");
    if(!pm_add_u64(l->reserved_pass,unit,&pass)||!pm_add_u64(l->reserved_final,unit,&final))
        return pm_fail_code(l->result,PM_ERROR_OVERFLOW,"RESERVATION_OVERFLOW");
    /* Commit both reservations and the file slot together, before any callback. */
    f->slot=(unsigned)l->files.used;l->slots[f->slot]=f;
    l->reserved_pass=pass;l->reserved_final=final;l->files.used++;
    f->owner=l;f->baseline=*baseline;f->unit=unit;
    f->remaining=0;f->final_started=false;f->initial_digest_valid=false;
    memset(f->initial_digest,0,sizeof(f->initial_digest));f->state=PM_FILE_INITIAL_READY;
    return true;
}
bool pm_charge_read(struct pm_read_ledger *l,struct pm_read_file *f,size_t n) {
    uint64_t next,total;
    if(!l) return false;
    if(!pm_pending(l->result)) return pm_fail_code(l->result,PM_ERROR_STATE,"RESULT_NOT_PARTIAL");
    if(!f||f->owner!=l||f->slot>=l->files.used||f->slot>=PM_REGULAR_FILES||
        l->slots[f->slot]!=f||!l->busy||n==0||n>PM_READ_CHUNK||
        (uint64_t)n>f->remaining||(uint64_t)n>l->reserved_pass)
        return pm_fail_code(l->result,PM_ERROR_STATE,"READ_RESERVATION");
    if(!pm_ledger_total(l,&total)) return false;
    if(!pm_add_u64(l->reads.used,(uint64_t)n,&next))
        return pm_fail_code(l->result,PM_ERROR_OVERFLOW,"READ_CHARGE_OVERFLOW");
    l->reads.used=next;l->reserved_pass-=(uint64_t)n;f->remaining-=(uint64_t)n;
    return true;
}
bool pm_hash_pass(struct pm_read_ledger *l,struct pm_read_file *f,enum pm_hash_kind kind,
    const struct pm_hash_ops *ops,void *ctx,unsigned char digest[32]) {
    uint64_t available,pass,total,offset=0;
    struct pm_read_identity endpoint;
    unsigned char bytes[PM_READ_CHUNK],candidate[32]={0};
    if(!l) return false;
    if(!pm_pending(l->result)) return pm_fail_code(l->result,PM_ERROR_STATE,"RESULT_NOT_PARTIAL");
    if(!f||f->owner!=l||f->slot>=l->files.used||f->slot>=PM_REGULAR_FILES||
        l->slots[f->slot]!=f||l->busy||!digest||!ops||!ops->endpoint||
        !ops->read_at||!ops->begin||!ops->update||!ops->finish)
        return pm_fail_code(l->result,PM_ERROR_INTERFACE,"HASH_INTERFACE");
    if(!pm_ledger_total(l,&total)) return false;
    if(f->unit==0||f->baseline.size>PM_FILE_LIMIT||f->unit!=f->baseline.size+1||
        f->remaining||f->final_started||
        (kind==PM_HASH_INITIAL?(f->state!=PM_FILE_INITIAL_READY||f->initial_digest_valid):
          ((kind!=PM_HASH_ADDITIONAL&&kind!=PM_HASH_FINAL)||f->state!=PM_FILE_OPEN||!f->initial_digest_valid)))
        return pm_fail_code(l->result,PM_ERROR_STATE,"HASH_STATE");
    if(kind==PM_HASH_INITIAL) {
        if(l->reserved_pass<f->unit) return pm_fail_code(l->result,PM_ERROR_STATE,"INITIAL_HOLD_MISSING");
    } else if(kind==PM_HASH_ADDITIONAL) {
        if(!pm_ledger_available(l,&available)) return false;
        if(f->unit>available) return pm_fail_code(l->result,PM_ERROR_CAPACITY,"ADDITIONAL_PASS_CAP");
        if(!pm_add_u64(l->reserved_pass,f->unit,&pass))
            return pm_fail_code(l->result,PM_ERROR_OVERFLOW,"ADDITIONAL_OVERFLOW");
        l->reserved_pass=pass;
    } else {
        if(l->reserved_final<f->unit||!pm_add_u64(l->reserved_pass,f->unit,&pass))
            return pm_fail_code(l->result,PM_ERROR_STATE,"FINAL_HOLD_MISSING");
        l->reserved_final-=f->unit;l->reserved_pass=pass;f->final_started=true;
    }
    f->remaining=f->unit;l->busy=true;
    if(ops->endpoint(ctx,&endpoint)!=0||!pm_pending(l->result)||
        !pm_identity_equal(&endpoint,&f->baseline)) {
        pm_fail_code(l->result,PM_ERROR_ENDPOINT,"BEFORE_ENDPOINT");goto refused;
    }
    if(ops->begin(ctx)!=0||!pm_pending(l->result)) {
        pm_fail_code(l->result,PM_ERROR_HASH,"HASH_BEGIN");goto refused;
    }
    while(offset<f->baseline.size) {
        uint64_t left=f->baseline.size-offset;
        size_t n=left>PM_READ_CHUNK?PM_READ_CHUNK:(size_t)left;
        if(!pm_charge_read(l,f,n)) goto refused;
        ssize_t got=ops->read_at(ctx,offset,bytes,n);
        if(!pm_pending(l->result)||got<0||(uint64_t)got!=(uint64_t)n) {
            pm_fail_code(l->result,PM_ERROR_READ,"DATA_READ");goto refused;
        }
        if(ops->update(ctx,bytes,n)!=0||!pm_pending(l->result)) {
            pm_fail_code(l->result,PM_ERROR_HASH,"HASH_UPDATE");goto refused;
        }
        offset+=(uint64_t)n; /* bounded by the validated <=32MiB endpoint size */
    }
    if(!pm_charge_read(l,f,1)) goto refused;
    if(ops->read_at(ctx,f->baseline.size,bytes,1)!=0||!pm_pending(l->result)) {
        pm_fail_code(l->result,PM_ERROR_READ,"EOF_PROBE");goto refused;
    }
    if(ops->endpoint(ctx,&endpoint)!=0||!pm_pending(l->result)||
        !pm_identity_equal(&endpoint,&f->baseline)) {
        pm_fail_code(l->result,PM_ERROR_ENDPOINT,"AFTER_ENDPOINT");goto refused;
    }
    if(ops->finish(ctx,candidate)!=0||!pm_pending(l->result)) {
        pm_fail_code(l->result,PM_ERROR_HASH,"HASH_FINISH");goto refused;
    }
    if(f->remaining!=0) {pm_fail_code(l->result,PM_ERROR_STATE,"PASS_NOT_CONSUMED");goto refused;}
    if(kind!=PM_HASH_INITIAL&&memcmp(candidate,f->initial_digest,32)) {
        pm_fail_code(l->result,PM_ERROR_HASH,"HASH_CHANGED");goto refused;
    }
    if(kind==PM_HASH_INITIAL) {
        memcpy(f->initial_digest,candidate,32);f->initial_digest_valid=true;
    }
    memcpy(digest,candidate,32); /* Publish only this pass's digest, never completion. */
    f->state=kind==PM_HASH_FINAL?PM_FILE_FINAL_DONE:PM_FILE_OPEN;
    l->busy=false;
    return true;
refused:
    f->state=PM_FILE_FAILED;l->busy=false;
    return false; /* requested charges and every unused reservation are retained */
}
/* Slice2: no filesystem adapter or readelf dispatch. The reader is trusted,
 * nonmutating and nonreentrant. Its local requested-byte ceiling is NOT a
 * replacement for the Slice1 global ledger; the adapter joining them is absent.
 * Supported ABI is deliberately closed: ELF64 little-endian x86-64 Linux.
 * Unknown tags/encodings refuse rather than imply loader compatibility. */
#define PM_ELF_PH 128U
#define PM_ELF_DYN 1024U
#define PM_ELF_NAMES 128U
#define PM_ELF_NAME 256U
#define PM_ELF_INTERP 4097U
#define PM_ELF_READS (4U*PM_MIB)
struct pm_elf_input {
    uint64_t size,issued;
    ssize_t (*read_at)(void *,uint64_t,unsigned char *,size_t);
    void *context;
    bool busy;
};
struct pm_elf_ph {uint32_t type,flags;uint64_t offset,va,pa,filesz,memsz,align;};
struct pm_elf_dyn {uint64_t tag,value;};
struct pm_elf {
    unsigned char ident[16];
    uint16_t type,machine,ehsize,phentsize,phnum,shentsize,shnum,shstr;
    uint32_t version,flags;
    uint64_t entry,phoff,shoff,size,str_offset,str_size;
    struct pm_elf_ph ph[PM_ELF_PH];
    struct pm_elf_dyn dyn[PM_ELF_DYN];
    size_t dyn_count,dyn_slots,needed_count;
    char interp[PM_ELF_INTERP],needed[PM_ELF_NAMES][PM_ELF_NAME],soname[PM_ELF_NAME];
    bool has_interp,has_dynamic,has_soname,parsed;
};
uint64_t pm_elf_le(const unsigned char *p,unsigned n) {
    uint64_t v=0;
    for(unsigned i=0;i<n;i++) v|=(uint64_t)p[i]<<(8*i);
    return v;
}
bool pm_elf_bad(struct pm_result *r,const char *why) {
    return pm_fail_code(r,PM_ERROR_ELF,why);
}
bool pm_elf_range(uint64_t offset,uint64_t n,uint64_t size) {
    uint64_t end;
    return pm_add_u64(offset,n,&end)&&end<=size;
}
bool pm_elf_read(struct pm_result *r,struct pm_elf_input *in,uint64_t off,
    unsigned char *dst,size_t n) {
    uint64_t next;
    if(!pm_pending(r)) return pm_fail_code(r,PM_ERROR_STATE,"ELF_RESULT_STATE");
    if(!in||!in->busy||!in->read_at||!dst||!n||n>PM_READ_CHUNK||
        in->size>PM_FILE_LIMIT||!pm_elf_range(off,n,in->size))
        return pm_elf_bad(r,"ELF_READ_RANGE");
    if(!pm_add_u64(in->issued,n,&next)||next>PM_ELF_READS)
        return pm_elf_bad(r,"ELF_READ_CAP");
    in->issued=next; /* charge requested length BEFORE callback, never refund */
    ssize_t got=in->read_at(in->context,off,dst,n);
    if(!pm_pending(r)||got<0||(uint64_t)got!=n)
        return pm_fail_code(r,PM_ERROR_READ,"ELF_SHORT_OR_FAILED_READ");
    return true;
}
bool pm_elf_overlap(uint64_t a,uint64_t n,uint64_t b,uint64_t m) {
    /* Only called after both ranges have been checked. */
    return n&&m&&a<b+m&&b<a+n;
}
const char *pm_elf_ph_name(uint32_t type) {
    switch(type) {
    case 0:return "NULL";case 1:return "LOAD";case 2:return "DYNAMIC";
    case 3:return "INTERP";case 4:return "NOTE";case 6:return "PHDR";
    case 7:return "TLS";case 0x6474e550:return "GNU_EH_FRAME";
    case 0x6474e551:return "GNU_STACK";case 0x6474e552:return "GNU_RELRO";
    case 0x6474e553:return "GNU_PROPERTY";default:return NULL;
    }
}
const char *pm_elf_dyn_name(uint64_t tag) {
    switch(tag) {
    case 0:return "NULL";case 1:return "NEEDED";case 2:return "PLTRELSZ";
    case 3:return "PLTGOT";case 4:return "HASH";case 5:return "STRTAB";
    case 6:return "SYMTAB";case 7:return "RELA";case 8:return "RELASZ";
    case 9:return "RELAENT";case 10:return "STRSZ";case 11:return "SYMENT";
    case 12:return "INIT";case 13:return "FINI";case 14:return "SONAME";
    case 17:return "REL";case 18:return "RELSZ";case 19:return "RELENT";
    case 20:return "PLTREL";case 21:return "DEBUG";case 23:return "JMPREL";
    case 24:return "BIND_NOW";case 25:return "INIT_ARRAY";
    case 26:return "FINI_ARRAY";case 27:return "INIT_ARRAYSZ";
    case 28:return "FINI_ARRAYSZ";case 30:return "FLAGS";
    case 32:return "PREINIT_ARRAY";case 33:return "PREINIT_ARRAYSZ";
    case 35:return "RELRSZ";case 36:return "RELR";case 37:return "RELRENT";
    case 0x6ffffef5:return "GNU_HASH";case 0x6ffffff0:return "VERSYM";
    case 0x6ffffff9:return "RELACOUNT";case 0x6ffffffa:return "RELCOUNT";
    case 0x6ffffffb:return "FLAGS_1";case 0x6ffffffc:return "VERDEF";
    case 0x6ffffffd:return "VERDEFNUM";case 0x6ffffffe:return "VERNEED";
    case 0x6fffffff:return "VERNEEDNUM";default:return NULL;
    }
}
bool pm_elf_map(const struct pm_elf *e,uint64_t va,uint64_t size,uint64_t *off) {
    unsigned matches=0;uint64_t candidate=0;size_t owner=SIZE_MAX;
    if(!size||!pm_elf_range(va,size,UINT64_MAX)) return false;
    for(size_t i=0;i<e->phnum;i++) {
        const struct pm_elf_ph *p=&e->ph[i];
        if(p->type!=1||!pm_elf_overlap(va,size,p->va,p->filesz)) continue;
        /* Even partial overlap would give some bytes two interpretations. */
        if(va<p->va||!pm_elf_range(va-p->va,size,p->filesz)) return false;
        if(!pm_add_u64(p->offset,va-p->va,&candidate)||
            !pm_elf_range(candidate,size,e->size)) return false;
        matches++;owner=i;
    }
    if(matches!=1) return false;
    /* The supported x86-64 mapping granule is 4096 bytes, independent of
     * p_align. Another LOAD can overwrite bytes through its zero-fill tail
     * or the surrounding mapped page even without declared filesz overlap.
     * Use inclusive page ends to avoid rounding UINT64_MAX upward. */
    uint64_t last=va+size-1;
    for(size_t i=0;i<e->phnum;i++) {
        const struct pm_elf_ph *p=&e->ph[i];uint64_t end;
        if(i==owner||p->type!=1||!p->memsz) continue;
        if(!pm_add_u64(p->va,p->memsz,&end)) return false;
        uint64_t first=p->va&~UINT64_C(4095);
        uint64_t page_last=(end-1)|UINT64_C(4095);
        if(va<=page_last&&first<=last) return false;
    }
    *off=candidate;return true;
}
bool pm_elf_basename(const char *s,size_t n) {
    if(!n||n>=PM_ELF_NAME||(n==1&&s[0]=='.')||
        (n==2&&s[0]=='.'&&s[1]=='.')) return false;
    for(size_t i=0;i<n;i++) {
        unsigned char c=(unsigned char)s[i];
        if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||
            c=='.'||c=='_'||c=='+'||c=='-')) return false;
    }
    return true;
}
bool pm_elf_interp_name(const char *s,size_t n) {
    if(n<2||n>=PM_ELF_INTERP||s[0]!='/') return false;
    size_t start=1;unsigned components=0;
    for(size_t i=1;i<=n;i++) {
        if(i<n&&s[i]!='/') continue;
        if(!pm_elf_basename(s+start,i-start)||++components>24) return false;
        start=i+1;
    }
    return true;
}
bool pm_elf_string(struct pm_result *r,struct pm_elf_input *in,
    const struct pm_elf *e,uint64_t index,char out[PM_ELF_NAME]) {
    unsigned char c;
    if(index>=e->str_size) return pm_elf_bad(r,"ELF_STRING_OFFSET");
    for(size_t i=0;i<PM_ELF_NAME;i++) {
        if((uint64_t)i>=e->str_size-index) return pm_elf_bad(r,"ELF_STRING_TRUNCATED");
        if(!pm_elf_read(r,in,e->str_offset+index+i,&c,1)) return false;
        out[i]=(char)c;
        if(!c) return pm_elf_basename(out,i)||pm_elf_bad(r,"ELF_STRING_NAME");
    }
    return pm_elf_bad(r,"ELF_STRING_CAP");
}
bool pm_elf_find(const struct pm_elf *e,uint64_t tag,uint64_t *v) {
    for(size_t i=0;i<e->dyn_count;i++) if(e->dyn[i].tag==tag) {
        *v=e->dyn[i].value;return true;
    }
    return false;
}
/* Validate pointer/size/entry triples without interpreting relocation contents.
 * A present empty table still requires its companion size and entry records. */
bool pm_elf_table(const struct pm_elf *e,uint64_t pt,uint64_t st,uint64_t et,uint64_t unit) {
    uint64_t p=0,s=0,v=0,off;bool hp=pm_elf_find(e,pt,&p),hs=pm_elf_find(e,st,&s);
    bool he=et?pm_elf_find(e,et,&v):false;
    if(!hp&&!hs&&!he) return true;
    if(!hp||!hs||(et&&(!he||v!=unit))||s%unit) return false;
    return s?pm_elf_map(e,p,s,&off):(!p||pm_elf_map(e,p,1,&off));
}
bool pm_elf_parse(struct pm_result *r,struct pm_elf_input *in,bool dependency,
    struct pm_elf *out) {
    struct pm_elf e={0};unsigned char h[64],b[56];uint64_t phbytes,shbytes,off;
    size_t dynamic=SIZE_MAX,interp=SIZE_MAX;bool terminated=false;
    if(!pm_pending(r)) return pm_fail_code(r,PM_ERROR_STATE,"ELF_RESULT_STATE");
    if(!in||!out||!in->read_at||in->busy||in->issued||in->size>PM_FILE_LIMIT)
        return pm_fail_code(r,PM_ERROR_INTERFACE,"ELF_INPUT_STATE");
    in->busy=true;e.size=in->size;
#define PM_ELF_REQUIRE(c,why) do {if(!(c)){pm_elf_bad(r,why);goto refused;}} while(0)
    if(!pm_elf_read(r,in,0,h,sizeof(h))) goto refused;
    memcpy(e.ident,h,16);
    PM_ELF_REQUIRE(h[0]==127&&h[1]=='E'&&h[2]=='L'&&h[3]=='F'&&
        h[4]==2&&h[5]==1&&h[6]==1&&(h[7]==0||h[7]==3)&&h[8]==0,"ELF_IDENT");
    for(size_t i=9;i<16;i++) PM_ELF_REQUIRE(h[i]==0,"ELF_IDENT_PADDING");
    e.type=pm_elf_le(h+16,2);e.machine=pm_elf_le(h+18,2);e.version=pm_elf_le(h+20,4);
    e.entry=pm_elf_le(h+24,8);e.phoff=pm_elf_le(h+32,8);e.shoff=pm_elf_le(h+40,8);
    e.flags=pm_elf_le(h+48,4);e.ehsize=pm_elf_le(h+52,2);e.phentsize=pm_elf_le(h+54,2);
    e.phnum=pm_elf_le(h+56,2);e.shentsize=pm_elf_le(h+58,2);
    e.shnum=pm_elf_le(h+60,2);e.shstr=pm_elf_le(h+62,2);
    PM_ELF_REQUIRE((e.type==2||e.type==3)&&(!dependency||e.type==3)&&
        e.machine==62&&e.version==1&&e.flags==0&&e.ehsize==64,"ELF_HEADER_ABI");
    PM_ELF_REQUIRE(e.phnum<=PM_ELF_PH&&pm_mul_u64(e.phnum,e.phentsize,&phbytes)&&
        pm_mul_u64(e.shnum,e.shentsize,&shbytes),"ELF_TABLE_COUNT");
    PM_ELF_REQUIRE(e.phnum?(e.phentsize==56&&e.phoff>=64&&e.phoff%8==0&&
        pm_elf_range(e.phoff,phbytes,e.size)):
        (e.phoff==0&&(e.phentsize==0||e.phentsize==56)),"ELF_PH_TABLE");
    PM_ELF_REQUIRE(e.shnum?(e.shnum<0xff00&&e.shentsize==64&&e.shoff>=64&&
        e.shoff%8==0&&e.shstr<e.shnum&&pm_elf_range(e.shoff,shbytes,e.size)):
        (e.shoff==0&&e.shstr==0&&(e.shentsize==0||e.shentsize==64)),"ELF_SH_TABLE");
    PM_ELF_REQUIRE(!pm_elf_overlap(e.phoff,phbytes,e.shoff,shbytes),"ELF_TABLE_OVERLAP");
    for(size_t i=0;i<e.phnum;i++) {
        struct pm_elf_ph *p=&e.ph[i];
        if(!pm_elf_read(r,in,e.phoff+i*56,b,56)) goto refused;
        p->type=pm_elf_le(b,4);p->flags=pm_elf_le(b+4,4);
        p->offset=pm_elf_le(b+8,8);p->va=pm_elf_le(b+16,8);p->pa=pm_elf_le(b+24,8);
        p->filesz=pm_elf_le(b+32,8);p->memsz=pm_elf_le(b+40,8);p->align=pm_elf_le(b+48,8);
        PM_ELF_REQUIRE(pm_elf_ph_name(p->type)&&!(p->flags&~7U)&&
            pm_elf_range(p->offset,p->filesz,e.size)&&pm_elf_range(p->va,p->memsz,UINT64_MAX)&&
            pm_elf_range(p->pa,p->memsz,UINT64_MAX)&&
            (p->align<=1||(!(p->align&(p->align-1))&&p->va%p->align==p->offset%p->align)),
            "ELF_PROGRAM_RANGE");
        PM_ELF_REQUIRE((p->type!=1&&p->type!=2&&p->type!=3)||p->filesz<=p->memsz,
            "ELF_FILE_MEMORY_SIZE");
        if(p->type==2) {PM_ELF_REQUIRE(dynamic==SIZE_MAX,"ELF_DUP_DYNAMIC");dynamic=i;}
        if(p->type==3) {PM_ELF_REQUIRE(interp==SIZE_MAX,"ELF_DUP_INTERP");interp=i;}
    }
    e.has_interp=interp!=SIZE_MAX;e.has_dynamic=dynamic!=SIZE_MAX;
    PM_ELF_REQUIRE(e.has_dynamic||(!e.has_interp&&e.type==2),"ELF_MISSING_DYNAMIC");
    if(e.has_interp) {
        const struct pm_elf_ph *p=&e.ph[interp];
        PM_ELF_REQUIRE(p->filesz>=3&&p->filesz<=PM_ELF_INTERP&&
            pm_elf_map(&e,p->va,p->filesz,&off)&&off==p->offset,"ELF_INTERP_RANGE");
        if(!pm_elf_read(r,in,p->offset,(unsigned char *)e.interp,(size_t)p->filesz)) goto refused;
        PM_ELF_REQUIRE(e.interp[p->filesz-1]==0&&
            !memchr(e.interp,0,(size_t)p->filesz-1)&&
            pm_elf_interp_name(e.interp,(size_t)p->filesz-1),"ELF_INTERP_NAME");
    }
    if(e.has_dynamic) {
        const struct pm_elf_ph *p=&e.ph[dynamic];
        PM_ELF_REQUIRE(p->filesz&&p->filesz%16==0&&p->filesz/16<=PM_ELF_DYN&&
            p->offset%8==0&&p->va%8==0&&
            pm_elf_map(&e,p->va,p->filesz,&off)&&off==p->offset,"ELF_DYNAMIC_RANGE");
        e.dyn_slots=(size_t)(p->filesz/16);
        for(size_t i=0;i<e.dyn_slots;i++) {
            if(!pm_elf_read(r,in,p->offset+i*16,b,16)) goto refused;
            uint64_t tag=pm_elf_le(b,8),v=pm_elf_le(b+8,8),old;
            if(terminated) {PM_ELF_REQUIRE(tag==0&&v==0,"ELF_DYNAMIC_PADDING");continue;}
            PM_ELF_REQUIRE(pm_elf_dyn_name(tag),"ELF_DYNAMIC_UNSUPPORTED_TAG");
            PM_ELF_REQUIRE(tag==1||!pm_elf_find(&e,tag,&old),"ELF_DYNAMIC_DUPLICATE");
            e.dyn[e.dyn_count++]=(struct pm_elf_dyn){tag,v};
            if(tag==0) {PM_ELF_REQUIRE(v==0,"ELF_NULL_VALUE");terminated=true;}
        }
        PM_ELF_REQUIRE(terminated,"ELF_MISSING_NULL");
        uint64_t strva=0,v=0;
        PM_ELF_REQUIRE(pm_elf_find(&e,5,&strva)&&pm_elf_find(&e,10,&e.str_size)&&
            e.str_size&&pm_elf_map(&e,strva,e.str_size,&e.str_offset),"ELF_STRTAB_RANGE");
        if(!pm_elf_read(r,in,e.str_offset,b,1)||
            !pm_elf_read(r,in,e.str_offset+e.str_size-1,b+1,1)) goto refused;
        PM_ELF_REQUIRE(b[0]==0&&b[1]==0,"ELF_STRTAB_TERMINATORS");
        for(size_t i=0;i<e.dyn_count;i++) {
            uint64_t tag=e.dyn[i].tag,value=e.dyn[i].value;
            if(tag==1) {
                PM_ELF_REQUIRE(e.needed_count<PM_ELF_NAMES,"ELF_NEEDED_CAP");
                if(!pm_elf_string(r,in,&e,value,e.needed[e.needed_count])) goto refused;
                e.needed_count++;
            } else if(tag==14) {
                if(!pm_elf_string(r,in,&e,value,e.soname)) goto refused;
                e.has_soname=true;
            }
        }
        PM_ELF_REQUIRE(pm_elf_table(&e,7,8,9,24)&&pm_elf_table(&e,17,18,19,16)&&
            pm_elf_table(&e,36,35,37,8)&&pm_elf_table(&e,25,27,0,8)&&
            pm_elf_table(&e,26,28,0,8)&&pm_elf_table(&e,32,33,0,8),"ELF_DYNAMIC_TABLE");
        bool j=pm_elf_find(&e,23,&v),sz=pm_elf_find(&e,2,&strva),kind=pm_elf_find(&e,20,&off);
        PM_ELF_REQUIRE((!j&&!sz&&!kind)||(j&&sz&&kind&&(off==7||off==17)&&
            strva%(off==7?24:16)==0&&
            (strva?pm_elf_map(&e,v,strva,&off):(!v||pm_elf_map(&e,v,1,&off)))),"ELF_PLT_TABLE");
        PM_ELF_REQUIRE(!pm_elf_find(&e,11,&v)||v==24,"ELF_SYMENT");
        PM_ELF_REQUIRE(!pm_elf_find(&e,21,&v)||v==0,"ELF_DEBUG");
        PM_ELF_REQUIRE(!pm_elf_find(&e,24,&v)||v==0,"ELF_BIND_NOW");
        PM_ELF_REQUIRE(!pm_elf_find(&e,30,&v)||(v&~UINT64_C(24))==0,"ELF_FLAGS");
        PM_ELF_REQUIRE(!pm_elf_find(&e,0x6ffffffb,&v)||
            (v&~UINT64_C(0x08000001))==0,"ELF_FLAGS_1");
        /* These records declare pointers, not decoded payload validation. */
        const uint64_t pointers[][2]={{3,8},{4,8},{6,24},{12,1},{13,1},
            {0x6ffffef5,16},{0x6ffffff0,2},{0x6ffffffc,20},{0x6ffffffe,16}};
        for(size_t i=0;i<sizeof(pointers)/sizeof(pointers[0]);i++)
            PM_ELF_REQUIRE(!pm_elf_find(&e,pointers[i][0],&v)||
                pm_elf_map(&e,v,pointers[i][1],&off),"ELF_POINTER_RANGE");
    }
    e.parsed=true;*out=e;in->busy=false;return true;
refused:
    in->busy=false;return false; /* out is untouched; all-four-false is retained */
#undef PM_ELF_REQUIRE
}

/* Fabricated semantic readelf records ONLY. No stdout tokenizer is supplied.
 * A future adapter must preserve all records and reject unknown text rather
 * than silently dropping it. Counted spans prohibit NUL/control ambiguity.
 * Numeric fields accept decimal or 0x hex, never signs/whitespace/trailing text.
 * Header sequence below includes every decoded ELF header field and full ident.
 * Program sequence: type,flags,offset,va,pa,filesz,memsz,align.
 * Dynamic strings have empty numeric spans because readelf renders their names,
 * not raw string offsets. Those offsets are independently raw-validated. */
struct pm_elf_text {const char *data;size_t size;};
enum {PM_E_IDENT,PM_E_CLASS,PM_E_DATA,PM_E_IDENTVER,PM_E_OSABI,PM_E_ABIVER,
    PM_E_TYPE,PM_E_MACHINE,PM_E_VERSION,PM_E_ENTRY,PM_E_PHOFF,PM_E_SHOFF,
    PM_E_FLAGS,PM_E_EHSIZE,PM_E_PHENT,PM_E_PHNUM,PM_E_SHENT,PM_E_SHNUM,PM_E_SHSTR,
    PM_E_HEADER_FIELDS};
struct pm_elf_render_dyn {struct pm_elf_text tag,value,string;};
struct pm_elf_rendered {
    size_t header_count,program_count,dynamic_count,interp_count,dynamic_table_count;
    bool truncated,extra_records;
    struct pm_elf_text header[PM_E_HEADER_FIELDS];
    struct pm_elf_text program[PM_ELF_PH][8];
    struct pm_elf_render_dyn dynamic[PM_ELF_DYN];
    struct pm_elf_text interp,dynamic_offset;
};
bool pm_elf_text_valid(struct pm_elf_text t,uint64_t *total) {
    uint64_t next;
    if((!t.data&&t.size)||t.size>PM_ELF_INTERP||!pm_add_u64(*total,t.size,&next)||next>PM_MIB)
        return false;
    *total=next;
    for(size_t i=0;i<t.size;i++) if((unsigned char)t.data[i]<32||(unsigned char)t.data[i]>126) return false;
    return true;
}
bool pm_elf_text_equal(struct pm_elf_text t,const char *s) {
    size_t n=strlen(s);return t.size==n&&(!n||!memcmp(t.data,s,n));
}
bool pm_elf_text_number(struct pm_elf_text t,uint64_t expected) {
    uint64_t v=0;size_t i=0;unsigned base=10;
    if(t.size>2&&t.data[0]=='0'&&t.data[1]=='x') {base=16;i=2;}
    if(i==t.size||!t.size) return false;
    for(;i<t.size;i++) {
        unsigned char c=(unsigned char)t.data[i];unsigned d;
        if(c>='0'&&c<='9') d=c-'0';
        else if(c>='a'&&c<='f') d=c-'a'+10;
        else if(c>='A'&&c<='F') d=c-'A'+10;
        else return false;
        if(d>=base||!pm_mul_u64(v,base,&v)||!pm_add_u64(v,d,&v)) return false;
    }
    return v==expected;
}
bool pm_elf_compare_records(struct pm_result *r,const struct pm_elf *e,
    const struct pm_elf_rendered *v) {
    uint64_t total=0;size_t needed=0;char ident[48],flags[4];const char hex[]="0123456789abcdef";
    if(!pm_pending(r)) return pm_fail_code(r,PM_ERROR_STATE,"RENDERED_RESULT_STATE");
#define PM_RENDER(c) do {if(!(c)) return pm_fail_code(r,PM_ERROR_RENDERED,"ELF_RENDERED_DISAGREEMENT");} while(0)
    PM_RENDER(e&&v&&e->parsed&&e->phnum<=PM_ELF_PH&&e->dyn_count<=PM_ELF_DYN&&
        e->needed_count<=PM_ELF_NAMES&&v->header_count==1&&v->program_count==e->phnum&&
        v->dynamic_count==e->dyn_count&&v->dynamic_table_count==(size_t)e->has_dynamic&&
        v->interp_count==(size_t)e->has_interp&&!v->truncated&&!v->extra_records);
    for(size_t i=0;i<PM_E_HEADER_FIELDS;i++) PM_RENDER(pm_elf_text_valid(v->header[i],&total));
    for(size_t i=0;i<e->phnum;i++) for(size_t j=0;j<8;j++)
        PM_RENDER(pm_elf_text_valid(v->program[i][j],&total));
    for(size_t i=0;i<e->dyn_count;i++) PM_RENDER(pm_elf_text_valid(v->dynamic[i].tag,&total)&&
        pm_elf_text_valid(v->dynamic[i].value,&total)&&pm_elf_text_valid(v->dynamic[i].string,&total));
    PM_RENDER(pm_elf_text_valid(v->interp,&total)&&pm_elf_text_valid(v->dynamic_offset,&total));
    for(size_t i=0;i<16;i++) {ident[i*3]=hex[e->ident[i]>>4];ident[i*3+1]=hex[e->ident[i]&15];
        if(i<15) ident[i*3+2]=' ';}
    ident[47]=0;
    PM_RENDER(pm_elf_text_equal(v->header[PM_E_IDENT],ident)&&
        pm_elf_text_equal(v->header[PM_E_CLASS],"ELF64")&&
        pm_elf_text_equal(v->header[PM_E_DATA],"2's complement, little endian")&&
        pm_elf_text_number(v->header[PM_E_IDENTVER],1)&&
        pm_elf_text_equal(v->header[PM_E_OSABI],e->ident[7]==0?"UNIX - System V":"UNIX - GNU")&&
        pm_elf_text_number(v->header[PM_E_ABIVER],0)&&
        pm_elf_text_equal(v->header[PM_E_TYPE],e->type==2?"EXEC":"DYN")&&
        pm_elf_text_equal(v->header[PM_E_MACHINE],"Advanced Micro Devices X86-64"));
    const uint64_t numbers[]={e->version,e->entry,e->phoff,e->shoff,e->flags,e->ehsize,
        e->phentsize,e->phnum,e->shentsize,e->shnum,e->shstr};
    for(size_t i=0;i<sizeof(numbers)/sizeof(numbers[0]);i++)
        PM_RENDER(pm_elf_text_number(v->header[PM_E_VERSION+i],numbers[i]));
    for(size_t i=0;i<e->phnum;i++) {
        const struct pm_elf_ph *p=&e->ph[i];const char *name=pm_elf_ph_name(p->type);
        flags[0]=p->flags&4?'R':' ';flags[1]=p->flags&2?'W':' ';flags[2]=p->flags&1?'E':' ';flags[3]=0;
        PM_RENDER(name&&pm_elf_text_equal(v->program[i][0],name)&&pm_elf_text_equal(v->program[i][1],flags));
        const uint64_t n[]={p->offset,p->va,p->pa,p->filesz,p->memsz,p->align};
        for(size_t j=0;j<6;j++) PM_RENDER(pm_elf_text_number(v->program[i][j+2],n[j]));
    }
    PM_RENDER(e->has_interp?pm_elf_text_equal(v->interp,e->interp):v->interp.size==0);
    if(e->has_dynamic) {
        size_t at=0;
        while(at<e->phnum&&e->ph[at].type!=2) at++;
        PM_RENDER(at<e->phnum&&pm_elf_text_number(v->dynamic_offset,e->ph[at].offset));
    } else PM_RENDER(v->dynamic_offset.size==0);
    for(size_t i=0;i<e->dyn_count;i++) {
        const struct pm_elf_render_dyn *d=&v->dynamic[i];const char *name=pm_elf_dyn_name(e->dyn[i].tag);
        PM_RENDER(name&&pm_elf_text_equal(d->tag,name));
        if(e->dyn[i].tag==1||e->dyn[i].tag==14) {
            const char *s=e->dyn[i].tag==1?(needed<e->needed_count?e->needed[needed++]:NULL):e->soname;
            PM_RENDER(s&&d->value.size==0&&pm_elf_text_equal(d->string,s));
        } else PM_RENDER(d->string.size==0&&pm_elf_text_number(d->value,e->dyn[i].value));
    }
    PM_RENDER(needed==e->needed_count);return true; /* still partial, never complete */
#undef PM_RENDER
}
/* Slice3: trusted descriptor/syscall adapter interface, no production dispatch.
 * open_root opens literal /; open_at accepts ONE lexical component. Both must
 * implement the supplied flags exactly. inspect_at is AT_SYMLINK_NOFOLLOW;
 * parent=-1/name=/ is the sole absolute root observation. Metadata callbacks
 * return EXACTLY sizeof(pm_fs_meta), never partial success. ACL booleans mean
 * positively established absence (including default ACL on directories), not
 * an error/unsupported query. readlink_fd means readlinkat(held_link,"",...).
 * Adapters/context must be trusted, stable, nonreentrant and nonmutating.
 * No native adapter, observer, filesystem scan or runtime manifest is supplied.
 */
#define PM_FS_PATH 4096U
#define PM_FS_COMPONENTS 24U
#define PM_FS_LINKS 16U
#define PM_FS_OBJECTS 128U
#define PM_FS_HOLDS 48U
enum pm_fs_kind {PM_FS_PYTHON,PM_FS_ELF,PM_FS_OS,PM_FS_STATUS};
struct pm_fs_meta {
    struct pm_read_identity id;
    bool access_acl_absent,default_acl_absent,capability_absent;
};
struct pm_fs_ops {
    int (*open_root)(void *,int);
    int (*open_at)(void *,int,const char *,int);
    ssize_t (*inspect_fd)(void *,int,struct pm_fs_meta *);
    ssize_t (*inspect_at)(void *,int,const char *,int,struct pm_fs_meta *);
    ssize_t (*readlink_fd)(void *,int,char *,size_t);
    int (*close_fd)(void *,int);
};
struct pm_fs_ledger {
    struct pm_result *result;
    struct pm_counter objects,regulars,routes;
    struct pm_read_identity seen[PM_FS_OBJECTS];
    bool busy;
};
struct pm_fs_hold {
    int fd,parent,link;
    char name[256];
    struct pm_fs_meta meta;
    bool ready,close_attempted;
};
struct pm_fs_route {
    struct pm_fs_ledger *ledger;
    const struct pm_fs_ops *ops;
    void *context;
    struct pm_read_identity root_pin;
    struct pm_fs_hold held[PM_FS_HOLDS];
    char links[PM_FS_LINKS][PM_FS_PATH+1];
    size_t count,aliases;
    bool started,busy,resolved;
};
struct pm_fs_object {
    int fd; /* borrowed from route, valid only while every route hold remains */
    struct pm_read_identity identity;
    char requested[PM_FS_PATH+1],canonical[PM_FS_PATH+1];
};
void pm_fs_ledger_init(struct pm_fs_ledger *l,struct pm_result *r) {
    memset(l,0,sizeof(*l));l->result=r;
    l->objects.limit=PM_FS_OBJECTS;l->regulars.limit=PM_REGULAR_FILES;l->routes.limit=128;
}
bool pm_fs_bad(struct pm_fs_route *q,const char *why) {
    q->resolved=false;
    return pm_fail_code(q->ledger->result,PM_ERROR_FS,why);
}
bool pm_fs_meta_equal(const struct pm_fs_meta *a,const struct pm_fs_meta *b) {
    return pm_identity_equal(&a->id,&b->id)&&
        a->access_acl_absent==b->access_acl_absent&&
        a->default_acl_absent==b->default_acl_absent&&
        a->capability_absent==b->capability_absent;
}
bool pm_fs_path(const char *s,size_t n) {
    if(!s||n<2||n>PM_FS_PATH||s[0]!='/'||memchr(s,0,n)) return false;
    size_t start=1,components=0;
    for(size_t i=1;i<=n;i++) if(i==n||s[i]=='/') {
        if(++components>PM_FS_COMPONENTS||!pm_elf_basename(s+start,i-start)) return false;
        start=i+1;
    }
    return true;
}
bool pm_fs_beneath(const char *s,const char *root) {
    size_t n=strlen(root);return !strncmp(s,root,n)&&s[n]=='/'&&s[n+1];
}
bool pm_fs_namespace(enum pm_fs_kind kind,const char *s,bool initial) {
    switch(kind) {
    case PM_FS_PYTHON:return !strcmp(s,"/usr/bin/python3")||
        (!initial&&!strcmp(s,"/usr/bin/python3.12"));
    case PM_FS_ELF:return pm_fs_beneath(s,"/usr/lib/x86_64-linux-gnu")||
        pm_fs_beneath(s,"/lib/x86_64-linux-gnu")||pm_fs_beneath(s,"/lib64");
    case PM_FS_OS:return !strcmp(s,"/etc/os-release")||!strcmp(s,"/usr/lib/os-release");
    case PM_FS_STATUS:return !strcmp(s,"/var/lib/dpkg/status");
    default:return false;
    }
}
bool pm_fs_policy(struct pm_fs_route *q,const struct pm_fs_meta *m) {
    const struct pm_read_identity *v=&m->id;
    uint64_t type=v->mode&0170000,mode=v->mode&07777;
    if((v->mode&~UINT64_C(0177777))||!v->mount||!v->inode||v->mount!=q->root_pin.mount||
        v->device!=q->root_pin.device||v->uid||v->gid||!v->nlink||
        !m->access_acl_absent||!m->default_acl_absent||!m->capability_absent)
        return pm_fs_bad(q,"FS_IDENTITY_ACL_MOUNT");
    if(type==0040000) return (mode==0555||mode==0755)||pm_fs_bad(q,"FS_DIRECTORY_MODE");
    if(type==0120000) return (mode==0777&&v->nlink==1&&v->size&&v->size<=PM_FS_PATH)||
        pm_fs_bad(q,"FS_LINK_MODE_SIZE");
    if(type==0100000) return ((mode==0444||mode==0644||mode==0555||mode==0755)&&
        v->nlink==1&&v->size<=PM_FILE_LIMIT)||pm_fs_bad(q,"FS_REGULAR_POLICY");
    return pm_fs_bad(q,"FS_UNSUPPORTED_TYPE");
}
bool pm_fs_register(struct pm_fs_route *q,const struct pm_fs_meta *m) {
    struct pm_fs_ledger *l=q->ledger;
    for(size_t i=0;i<l->objects.used;i++) {
        const struct pm_read_identity *v=&l->seen[i];
        if(v->mount==m->id.mount&&v->device==m->id.device&&v->inode==m->id.inode)
            return pm_identity_equal(v,&m->id)||pm_fs_bad(q,"FS_OBJECT_CHANGED");
    }
    if(!pm_counter_charge(l->result,&l->objects,1)) return false;
    l->seen[l->objects.used-1]=m->id;
    return (m->id.mode&0170000)!=0100000||pm_counter_charge(l->result,&l->regulars,1);
}
bool pm_fs_observe(struct pm_fs_route *q,size_t i,bool first) {
    struct pm_fs_hold *h=&q->held[i];struct pm_fs_meta a={0},b={0};
    int parent=h->parent<0?-1:q->held[h->parent].fd;
    ssize_t n=q->ops->inspect_fd(q->context,h->fd,&a);
    if(!pm_pending(q->ledger->result)||n!=(ssize_t)sizeof(a)) return pm_fs_bad(q,"FS_FD_STAT");
    n=q->ops->inspect_at(q->context,parent,h->name,AT_SYMLINK_NOFOLLOW,&b);
    if(!pm_pending(q->ledger->result)||n!=(ssize_t)sizeof(b)) return pm_fs_bad(q,"FS_NAMED_STAT");
    if(!pm_fs_meta_equal(&a,&b)||(!first&&!pm_fs_meta_equal(&a,&h->meta)))
        return pm_fs_bad(q,"FS_ENDPOINT_CHANGED");
    if(!pm_fs_policy(q,&a)) return false;
    if(first) {
        if(!pm_fs_register(q,&a)) return false;
        h->meta=a;h->ready=true;
    }
    return true;
}
bool pm_fs_open(struct pm_fs_route *q,int parent,const char *name,int flags,size_t *index) {
    if(q->count>=PM_FS_HOLDS) return pm_fs_bad(q,"FS_HELD_CAP");
    int fd=parent<0?q->ops->open_root(q->context,flags):
        q->ops->open_at(q->context,q->held[parent].fd,name,flags);
    if(fd<0) return pm_fs_bad(q,"FS_OPEN");
    /* Retain any returned handle before later checks, including refused FDs.
     * A backend returning an already-owned descriptor violates the interface. */
    for(size_t i=0;i<q->count;i++) if(q->held[i].fd==fd) return pm_fs_bad(q,"FS_DUP_FD");
    size_t i=q->count++;struct pm_fs_hold *h=&q->held[i];
    h->fd=fd;h->parent=parent;h->link=-1;strcpy(h->name,name);
    if(!pm_pending(q->ledger->result)||fd>=(int)PM_MAX_FDS) return pm_fs_bad(q,"FS_FD_CAP");
    if(!pm_fs_observe(q,i,true)) return false;
    *index=i;return true;
}
bool pm_fs_link_read(struct pm_fs_route *q,size_t i,char text[PM_FS_PATH+1]) {
    ssize_t n=q->ops->readlink_fd(q->context,q->held[i].fd,text,PM_FS_PATH+1);
    if(!pm_pending(q->ledger->result)||n<=0||n>PM_FS_PATH||
        (uint64_t)n!=q->held[i].meta.id.size||memchr(text,0,(size_t)n))
        return pm_fs_bad(q,"FS_LINK_READ");
    text[n]=0;return true;
}
/* Revalidate EVERY retained name binding and descriptor, including abandoned
 * alias prefixes, and each held symlink's exact bytes. No reopen-and-adopt.
 * Endpoint observations cannot prove absence of a restored-between-checks
 * mutation; the external trusted-writer/no-concurrent-mutation premise remains.
 */
bool pm_fs_validate_all(struct pm_fs_route *q) {
    char text[PM_FS_PATH+1];
    for(size_t i=0;i<q->count;i++) {
        if(!q->held[i].ready||q->held[i].close_attempted) return pm_fs_bad(q,"FS_HOLD_STATE");
        if(!pm_fs_observe(q,i,false)) return false;
        int link=q->held[i].link;
        if(link>=0&&(!pm_fs_link_read(q,i,text)||strcmp(text,q->links[link])))
            return pm_fs_bad(q,"FS_ALIAS_CHANGED");
    }
    return true;
}
bool pm_fs_revalidate(struct pm_fs_route *q) {
    if(!q||!q->ledger) return false;
    if(!pm_pending(q->ledger->result)||!q->resolved||q->busy||q->ledger->busy) {
        q->resolved=false;
        return pm_fail_code(q->ledger->result,PM_ERROR_STATE,"FS_REVALIDATE_STATE");
    }
    q->busy=q->ledger->busy=true;
    bool ok=pm_fs_validate_all(q);
    q->busy=q->ledger->busy=false;
    if(!ok) q->resolved=false;
    return ok;
}
bool pm_fs_resolve(struct pm_fs_route *q,enum pm_fs_kind kind,const char *requested,
    size_t length,struct pm_fs_object *out) {
    char work[PM_FS_PATH+1],prefix[PM_FS_PATH+1],next[PM_FS_PATH+1];
    size_t parent=0,index=0;bool ok=false;struct pm_fs_object result={0};
    if(!q||!q->ledger) return false;
    struct pm_fs_ledger *l=q->ledger;
    if(!pm_pending(l->result)||q->started||q->busy||l->busy) {
        q->resolved=false;
        return pm_fail_code(l->result,PM_ERROR_STATE,"FS_RESULT_STATE");
    }
    q->started=true;
    if(!out||!q->ops||!q->ops->open_root||!q->ops->open_at||!q->ops->inspect_fd||
        !q->ops->inspect_at||!q->ops->readlink_fd||!q->ops->close_fd||
        q->count||q->aliases||l->objects.used>PM_FS_OBJECTS||
        l->regulars.used>PM_REGULAR_FILES||l->routes.used>128||
        l->objects.limit!=PM_FS_OBJECTS||l->regulars.limit!=PM_REGULAR_FILES||l->routes.limit!=128)
        return pm_fs_bad(q,"FS_INTERFACE");
    if(!pm_fs_path(requested,length)) return pm_fs_bad(q,"FS_PATH");
    memcpy(work,requested,length);work[length]=0;
    if(!pm_fs_namespace(kind,work,true)) return pm_fs_bad(q,"FS_NAMESPACE");
    if(!pm_counter_charge(l->result,&l->routes,1)) return false;
    q->busy=l->busy=true;
    if(!pm_fs_open(q,-1,"/",O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC,&index)) goto done;
    if(!pm_identity_equal(&q->held[0].meta.id,&q->root_pin)||
        (q->held[0].meta.id.mode&0170000)!=0040000) {pm_fs_bad(q,"FS_ROOT_PIN");goto done;}
restart:
    parent=0;prefix[0]=0;
    for(size_t pos=1;work[pos];) {
        size_t end=pos;while(work[end]&&work[end]!='/') end++;
        char name[256];memcpy(name,work+pos,end-pos);name[end-pos]=0;
        if(!pm_fs_open(q,(int)parent,name,O_PATH|O_NOFOLLOW|O_CLOEXEC,&index)) goto done;
        uint64_t type=q->held[index].meta.id.mode&0170000;
        if(type==0120000) {
            if(q->aliases==PM_FS_LINKS) {pm_fs_bad(q,"FS_ALIAS_CAP");goto done;}
            for(size_t j=0;j<index;j++) if(q->held[j].link>=0&&
                q->held[j].meta.id.mount==q->held[index].meta.id.mount&&
                q->held[j].meta.id.device==q->held[index].meta.id.device&&
                q->held[j].meta.id.inode==q->held[index].meta.id.inode) {
                pm_fs_bad(q,"FS_ALIAS_CYCLE");goto done;
            }
            char *link=q->links[q->aliases];
            if(!pm_fs_link_read(q,index,link)) goto done;
            q->held[index].link=(int)q->aliases++;
            size_t a=link[0]=='/'?0:strlen(prefix),b=strlen(link),c=strlen(work+end);
            if(a+(link[0]=='/'?0:1)+b+c>PM_FS_PATH) {pm_fs_bad(q,"FS_EXPANSION_CAP");goto done;}
            size_t n=0;if(link[0]!='/') {memcpy(next,prefix,a);n=a;next[n++]='/';}
            memcpy(next+n,link,b);n+=b;memcpy(next+n,work+end,c+1);n+=c;
            if(!pm_fs_path(next,n)||!pm_fs_namespace(kind,next,false)) {
                pm_fs_bad(q,"FS_ALIAS_ESCAPE");goto done;
            }
            memcpy(work,next,n+1);goto restart;
        }
        size_t n=strlen(prefix);prefix[n++]='/';memcpy(prefix+n,name,end-pos+1);
        if(work[end]) {
            if(type!=0040000) {pm_fs_bad(q,"FS_NOT_DIRECTORY");goto done;}
            parent=index;pos=end+1;continue;
        }
        if(type!=0100000||(kind==PM_FS_PYTHON&&strcmp(work,"/usr/bin/python3.12"))) {
            pm_fs_bad(q,"FS_FINAL_TYPE_PATH");goto done;
        }
        /* Separate read-only handle, matched to the held nofollow object. */
        size_t object=index;
        if(!pm_fs_open(q,(int)parent,name,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK,&index)) goto done;
        if(!pm_fs_meta_equal(&q->held[object].meta,&q->held[index].meta)) {
            pm_fs_bad(q,"FS_READ_HANDLE_CHANGED");goto done;
        }
        if(!pm_fs_validate_all(q)) goto done;
        result.fd=q->held[index].fd;result.identity=q->held[index].meta.id;
        memcpy(result.requested,requested,length);result.requested[length]=0;
        strcpy(result.canonical,work);*out=result;q->resolved=true;ok=true;goto done;
    }
    pm_fs_bad(q,"FS_EMPTY_RESOLUTION");
done:
    q->busy=l->busy=false;return ok;
}
/* One close attempt per acquired handle, even after refusal; failed close is
 * retained as uncertain evidence, never retried or silently adopted. */
bool pm_fs_release(struct pm_fs_route *q) {
    if(!q||!q->ledger||!q->ops||!q->ops->close_fd) return false;
    if(q->busy||q->ledger->busy) return pm_fs_bad(q,"FS_CLOSE_REENTRY");
    bool was_pending=pm_pending(q->ledger->result),ok=true;
    q->busy=q->ledger->busy=true;q->resolved=false;
    for(size_t i=q->count;i>0;i--) if(!q->held[i-1].close_attempted) {
        q->held[i-1].close_attempted=true;
        if(q->ops->close_fd(q->context,q->held[i-1].fd)!=0) {
            pm_fs_bad(q,"FS_CLOSE_UNCERTAIN");q->ledger->result->uncertain=true;ok=false;
        }
    }
    q->busy=q->ledger->busy=false;
    return ok&&(!was_pending||pm_pending(q->ledger->result));
}

/* Slice4: graph-only semantic interface. Candidates, resolver evidence, digest
 * and parsed ELF models are trusted immutable inputs retained for the lifetime
 * of builder/output. lookup returns 0+candidate, 1+NULL for proven absence, or
 * error; unsupported/permission/stat/read errors MUST NOT become absence.
 * No native resolver/read/hash/tool adapter or runtime manifest is supplied.
 */
#define PM_GRAPH_NODES 64U
#define PM_GRAPH_EDGES 128U
#define PM_GRAPH_ROUTES 128U
#define PM_GRAPH_CANDIDATES 3U
#define PM_GRAPH_DEPTH 8U
#define PM_GRAPH_WALKS 4096U
enum pm_graph_edge_kind {PM_G_ROOT,PM_G_INTERP,PM_G_NEEDED,PM_G_OS,PM_G_STATUS};
enum pm_graph_disposition {PM_G_FOUND,PM_G_UNOBSERVED};
struct pm_graph_candidate {
    struct pm_fs_object object;
    unsigned char digest[32];bool digest_valid;
    const struct pm_elf *elf;
    const void *route_evidence; /* retained prior resolver ancestry, not proof */
};
struct pm_graph_node {const struct pm_graph_candidate *candidate;unsigned state;};
struct pm_graph_edge {
    size_t parent,node,first_route,route_count;uint64_t depth;
    enum pm_graph_edge_kind kind;enum pm_graph_disposition disposition;
};
struct pm_graph_route {
    char requested[PM_FS_PATH+1];const struct pm_graph_candidate *candidate;
    bool missing;
};
struct pm_graph {
    size_t node_count,edge_count,route_count;
    struct pm_graph_node nodes[PM_GRAPH_NODES];
    struct pm_graph_edge edges[PM_GRAPH_EDGES];
    struct pm_graph_route routes[PM_GRAPH_ROUTES];
    bool built;
};
struct pm_graph_builder {
    struct pm_result *result;
    int (*lookup)(void *,enum pm_fs_kind,const char *,const struct pm_graph_candidate **);
    void *context;
    struct pm_counter nodes,edges,routes,candidates,walks;
    struct pm_graph work;
    bool started,busy;
};
void pm_graph_init(struct pm_graph_builder *b,struct pm_result *r) {
    memset(b,0,sizeof(*b));b->result=r;b->nodes.limit=PM_GRAPH_NODES;
    b->edges.limit=PM_GRAPH_EDGES;b->routes.limit=PM_GRAPH_ROUTES;
    b->candidates.limit=PM_GRAPH_ROUTES;b->walks.limit=PM_GRAPH_WALKS;
}
bool pm_graph_bad(struct pm_graph_builder *b,const char *why) {
    return pm_fail_code(b->result,PM_ERROR_GRAPH,why);
}
bool pm_graph_string(const char *s,size_t cap,size_t *length) {
    if(!s) return false;
    size_t n=strnlen(s,cap);if(!n||n==cap) return false;
    *length=n;return true;
}
bool pm_graph_candidate_valid(struct pm_graph_builder *b,const struct pm_graph_candidate *c,
    enum pm_fs_kind kind,const char *path) {
    size_t n;const struct pm_read_identity *id=c?&c->object.identity:NULL;
    if(!c||!c->digest_valid||!c->route_evidence||c->object.fd<0||c->object.fd>=(int)PM_MAX_FDS||
        !pm_graph_string(c->object.requested,PM_FS_PATH+1,&n)||strcmp(c->object.requested,path)||
        !pm_graph_string(c->object.canonical,PM_FS_PATH+1,&n)||
        !pm_fs_path(c->object.canonical,n)||!pm_fs_namespace(kind,c->object.canonical,false)||
        (kind==PM_FS_PYTHON&&strcmp(c->object.canonical,"/usr/bin/python3.12"))||
        !id->mount||!id->inode||id->uid||id->gid||id->nlink!=1||id->size>PM_FILE_LIMIT||
        (id->mode!=0100444&&id->mode!=0100644&&id->mode!=0100555&&id->mode!=0100755))
        return pm_graph_bad(b,"GRAPH_CANDIDATE");
    const struct pm_elf *e=c->elf;
    if(kind==PM_FS_OS||kind==PM_FS_STATUS)
        return !e||pm_graph_bad(b,"GRAPH_IDENTITY_ELF");
    if(!e||!e->parsed||e->size!=id->size||e->machine!=62||e->version!=1||
        (e->type!=2&&e->type!=3)||(kind==PM_FS_ELF&&e->type!=3)||
        (e->type==3&&!e->has_dynamic)||e->needed_count>PM_ELF_NAMES||
        (!e->has_dynamic&&(e->needed_count||e->has_interp||e->has_soname)))
        return pm_graph_bad(b,"GRAPH_ELF_MODEL");
    if(e->has_interp&&(!pm_graph_string(e->interp,PM_ELF_INTERP,&n)||
        !pm_fs_path(e->interp,n)||!pm_fs_namespace(PM_FS_ELF,e->interp,false)))
        return pm_graph_bad(b,"GRAPH_INTERP");
    for(size_t i=0;i<e->needed_count;i++)
        if(!pm_graph_string(e->needed[i],PM_ELF_NAME,&n)||!pm_elf_basename(e->needed[i],n))
            return pm_graph_bad(b,"GRAPH_NEEDED");
    if(e->has_soname&&(!pm_graph_string(e->soname,PM_ELF_NAME,&n)||!pm_elf_basename(e->soname,n)))
        return pm_graph_bad(b,"GRAPH_SONAME");
    return true;
}
/* Compare the dependency semantics consumed here, not struct padding. Other
 * raw ELF consistency is the prior parser/digest adapter's responsibility. */
bool pm_graph_semantics_equal(const struct pm_elf *a,const struct pm_elf *b) {
    if(!a||!b) return a==b;
    if(a->type!=b->type||a->machine!=b->machine||a->version!=b->version||a->size!=b->size||
        a->has_dynamic!=b->has_dynamic||a->has_interp!=b->has_interp||
        a->has_soname!=b->has_soname||a->needed_count!=b->needed_count) return false;
    if(a->has_interp&&strcmp(a->interp,b->interp)) return false;
    if(a->has_soname&&strcmp(a->soname,b->soname)) return false;
    for(size_t i=0;i<a->needed_count;i++) if(strcmp(a->needed[i],b->needed[i])) return false;
    return true;
}
bool pm_graph_same(struct pm_graph_builder *b,const struct pm_graph_candidate *a,
    const struct pm_graph_candidate *c,bool *same) {
    const struct pm_read_identity *x=&a->object.identity,*y=&c->object.identity;
    bool path=!strcmp(a->object.canonical,c->object.canonical);
    bool inode=x->mount==y->mount&&x->device==y->device&&x->inode==y->inode;
    *same=false;
    if(!path&&!inode) return true;
    if(!inode||!pm_identity_equal(x,y)||memcmp(a->digest,c->digest,32)||
        !pm_graph_semantics_equal(a->elf,c->elf)) return pm_graph_bad(b,"GRAPH_IDENTITY_CONFLICT");
    *same=path;return true; /* differing canonical paths never deduplicate */
}
bool pm_graph_intern(struct pm_graph_builder *b,const struct pm_graph_candidate *c,size_t *node) {
    for(size_t i=0;i<b->work.node_count;i++) {
        bool same;if(!pm_graph_same(b,b->work.nodes[i].candidate,c,&same)) return false;
        if(same) {*node=i;return true;}
    }
    if(!pm_counter_charge(b->result,&b->nodes,1)) return false;
    *node=b->work.node_count++;b->work.nodes[*node]=(struct pm_graph_node){c,0};return true;
}
bool pm_graph_request(struct pm_graph_builder *,size_t,uint64_t,enum pm_graph_edge_kind,
    const char *,bool);
bool pm_graph_expand(struct pm_graph_builder *b,size_t node,uint64_t depth) {
    struct pm_graph_node *n=&b->work.nodes[node];
    if(n->state) return true; /* retain cycle/shared edges without recursion */
    n->state=1;const struct pm_elf *e=n->candidate->elf;uint64_t child;
    if(e&&(e->has_interp||e->needed_count)) {
        if(!pm_add_u64(depth,1,&child)) return pm_graph_bad(b,"GRAPH_DEPTH_OVERFLOW");
        if(e->has_interp&&!pm_graph_request(b,node,child,PM_G_INTERP,e->interp,true)) return false;
        for(size_t i=0;i<e->needed_count;i++)
            if(!pm_graph_request(b,node,child,PM_G_NEEDED,e->needed[i],true)) return false;
    }
    n->state=2;return true;
}
bool pm_graph_request(struct pm_graph_builder *b,size_t parent,uint64_t depth,
    enum pm_graph_edge_kind kind,const char *name,bool required) {
    static const char *const roots[]={"/usr/lib/x86_64-linux-gnu","/lib/x86_64-linux-gnu","/lib64"};
    size_t length;
    if(depth>PM_GRAPH_DEPTH) return pm_graph_bad(b,"GRAPH_DEPTH_CAP");
    if(!pm_graph_string(name,kind==PM_G_NEEDED?PM_ELF_NAME:PM_FS_PATH+1,&length))
        return pm_graph_bad(b,"GRAPH_REQUEST_NAME");
    if(kind==PM_G_NEEDED&&!pm_elf_basename(name,length)) return pm_graph_bad(b,"GRAPH_NEEDED");
    enum pm_fs_kind fs=kind==PM_G_ROOT?PM_FS_PYTHON:
        (kind==PM_G_OS?PM_FS_OS:(kind==PM_G_STATUS?PM_FS_STATUS:PM_FS_ELF));
    if(!pm_counter_charge(b->result,&b->edges,1)) return false;
    size_t edge=b->work.edge_count++;struct pm_graph_edge *g=&b->work.edges[edge];
    *g=(struct pm_graph_edge){.parent=parent,.node=SIZE_MAX,.first_route=b->work.route_count,
        .depth=depth,.kind=kind,.disposition=PM_G_UNOBSERVED};
    const struct pm_graph_candidate *chosen=NULL;struct pm_counter local={0,PM_GRAPH_CANDIDATES};
    size_t count=kind==PM_G_NEEDED?PM_GRAPH_CANDIDATES:1;
    for(size_t i=0;i<count;i++) {
        char path[PM_FS_PATH+1];
        if(!pm_counter_charge(b->result,&local,1)) return false;
        if(kind==PM_G_NEEDED) {
            uint64_t total;
            if(!pm_add_u64(strlen(roots[i]),1,&total)||!pm_add_u64(total,length,&total)||total>PM_FS_PATH)
                return pm_graph_bad(b,"GRAPH_PATH_CAP");
            int wrote=snprintf(path,sizeof(path),"%s/%s",roots[i],name);
            if(wrote<0||(uint64_t)wrote!=total) return pm_graph_bad(b,"GRAPH_PATH_FORMAT");
        } else memcpy(path,name,length+1);
        if(!pm_fs_path(path,strlen(path))||!pm_fs_namespace(fs,path,true))
            return pm_graph_bad(b,"GRAPH_REQUEST_NAMESPACE");
        if(!pm_counter_charge(b->result,&b->routes,1)) return false;
        struct pm_graph_route *route=&b->work.routes[b->work.route_count++];
        strcpy(route->requested,path);g->route_count++;
        const struct pm_graph_candidate *c=NULL;int status=b->lookup(b->context,fs,path,&c);
        route->candidate=c;route->missing=status==1;
        if(!pm_pending(b->result)||status<0||status>1||(status==1&&c))
            return pm_graph_bad(b,"GRAPH_LOOKUP_ERROR");
        if(status==1) continue;
        if(!pm_counter_charge(b->result,&b->candidates,1)||!pm_graph_candidate_valid(b,c,fs,path)) return false;
        if(chosen) {
            bool same;if(!pm_graph_same(b,chosen,c,&same)) return false;
            if(!same) return pm_graph_bad(b,"GRAPH_AMBIGUOUS");
        } else chosen=c;
    }
    if(!chosen) return !required||pm_graph_bad(b,"GRAPH_REQUIRED_MISSING");
    size_t node;if(!pm_graph_intern(b,chosen,&node)) return false;
    g->node=node;g->disposition=PM_G_FOUND;
    return pm_graph_expand(b,node,depth);
}
/* Check all simple dependency paths as well as discovery depth: a node first
 * visited on a shallow route can later be shared from a deeper branch. Cycle
 * backedges stop on the current path. A separate finite work cap bounds this
 * conservative check; exhaustion refuses rather than omits a depth proof. */
bool pm_graph_depth_check(struct pm_graph_builder *b,size_t node,uint64_t depth,uint64_t path) {
    if(depth>PM_GRAPH_DEPTH) return pm_graph_bad(b,"GRAPH_SHARED_DEPTH_CAP");
    path|=UINT64_C(1)<<node;
    for(size_t i=0;i<b->work.edge_count;i++) {
        const struct pm_graph_edge *e=&b->work.edges[i];
        if(e->parent!=node||e->node==SIZE_MAX||(path&(UINT64_C(1)<<e->node))) continue;
        uint64_t child;
        if(!pm_counter_charge(b->result,&b->walks,1)||!pm_add_u64(depth,1,&child))
            return pm_graph_bad(b,"GRAPH_DEPTH_WORK");
        if(!pm_graph_depth_check(b,e->node,child,path)) return false;
    }
    return true;
}
bool pm_graph_build(struct pm_graph_builder *b,struct pm_graph *out) {
    if(!b) return false;
    if(!pm_pending(b->result)||b->started||b->busy)
        return pm_fail_code(b->result,PM_ERROR_STATE,"GRAPH_STATE");
    b->started=true;
    if(!out||out==&b->work||!b->lookup||b->work.built||b->work.node_count||b->work.edge_count||b->work.route_count||
        b->nodes.used||b->edges.used||b->routes.used||b->candidates.used||b->walks.used||
        b->nodes.limit!=PM_GRAPH_NODES||b->edges.limit!=PM_GRAPH_EDGES||
        b->routes.limit!=PM_GRAPH_ROUTES||b->candidates.limit!=PM_GRAPH_ROUTES||b->walks.limit!=PM_GRAPH_WALKS)
        return pm_graph_bad(b,"GRAPH_INTERFACE");
    b->busy=true;
    bool ok=pm_graph_request(b,SIZE_MAX,0,PM_G_ROOT,"/usr/bin/python3",true)&&
        pm_graph_request(b,SIZE_MAX,0,PM_G_OS,"/etc/os-release",false)&&
        pm_graph_request(b,SIZE_MAX,0,PM_G_STATUS,"/var/lib/dpkg/status",false)&&
        pm_graph_depth_check(b,0,0,0);
    if(ok&&pm_pending(b->result)) {b->work.built=true;*out=b->work;}
    else ok=false;
    b->busy=false;return ok;
}

uint64_t pm_now(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC,&t)||t.tv_sec<0) return 0;
    return (uint64_t)t.tv_sec*PM_NS+(uint64_t)t.tv_nsec;
}
bool pm_limit(int resource,rlim_t value) {
    struct rlimit lim={value,value},got;
    return setrlimit(resource,&lim)==0&&getrlimit(resource,&got)==0&&
        got.rlim_cur==value&&got.rlim_max==value;
}
bool pm_limit_child(pid_t child,int resource,rlim_t value) {
    struct rlimit got;
    return prlimit(child,resource,NULL,&got)==0&&got.rlim_cur==value&&got.rlim_max==value;
}
bool pm_identity(void) {
    uid_t a,b,c;gid_t d,e,f;
    return getresuid(&a,&b,&c)==0&&getresgid(&d,&e,&f)==0&&
        a==10001&&b==10001&&c==10001&&d==10001&&e==10001&&f==10001;
}
bool pm_single_thread(void) {
    DIR *dir=opendir("/proc/self/task");
    if(!dir) return false;
    struct dirent *de;unsigned count=0;errno=0;
    while((de=readdir(dir))) if(strcmp(de->d_name,".")&&strcmp(de->d_name,"..")) count++;
    int saved=errno;
    return closedir(dir)==0&&saved==0&&count==1;
}
bool pm_kernel_abi(void) {
    struct seccomp_notif_sizes sizes={0};
    uint32_t action=SECCOMP_RET_USER_NOTIF;
    return syscall(SYS_seccomp,SECCOMP_GET_ACTION_AVAIL,0,&action)==0&&
        syscall(SYS_seccomp,SECCOMP_GET_NOTIF_SIZES,0,&sizes)==0&&
        sizes.seccomp_notif==sizeof(struct seccomp_notif)&&
        sizes.seccomp_notif_resp==sizeof(struct seccomp_notif_resp)&&
        sizes.seccomp_data==sizeof(struct seccomp_data);
}

/* Finite native x86-64 policy. Unknown syscalls return EPERM. The bootstrap
 * allowed set is source construction, not authentication of an observer closure.
 * No process/thread creation or alternate exec operation is allowed.
 */
#define PM_ALLOW(n) BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(n),0,1),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)
int pm_filter(void) {
#if !defined(__x86_64__)
    errno=ENOTSUP;return -1;
#else
    struct sock_filter rules[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,arch)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,AUDIT_ARCH_X86_64,1,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        BPF_JUMP(BPF_JMP|BPF_JSET|BPF_K,0x40000000U,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_PROCESS),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_execve,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_USER_NOTIF),
        PM_ALLOW(SYS_read),PM_ALLOW(SYS_write),PM_ALLOW(SYS_close),
        PM_ALLOW(SYS_fstat),PM_ALLOW(SYS_newfstatat),PM_ALLOW(SYS_lseek),
        PM_ALLOW(SYS_pread64),PM_ALLOW(SYS_mmap),PM_ALLOW(SYS_mprotect),
        PM_ALLOW(SYS_munmap),PM_ALLOW(SYS_brk),PM_ALLOW(SYS_rt_sigaction),
        PM_ALLOW(SYS_rt_sigprocmask),PM_ALLOW(SYS_rt_sigreturn),
        PM_ALLOW(SYS_arch_prctl),PM_ALLOW(SYS_set_tid_address),
        PM_ALLOW(SYS_set_robust_list),PM_ALLOW(SYS_rseq),
        PM_ALLOW(SYS_getpid),PM_ALLOW(SYS_getuid),PM_ALLOW(SYS_geteuid),
        PM_ALLOW(SYS_getgid),PM_ALLOW(SYS_getegid),PM_ALLOW(SYS_getrlimit),
        PM_ALLOW(SYS_prlimit64),PM_ALLOW(SYS_fcntl),PM_ALLOW(SYS_getcwd),
        PM_ALLOW(SYS_readlink),PM_ALLOW(SYS_readlinkat),
        PM_ALLOW(SYS_clock_gettime),PM_ALLOW(SYS_exit),PM_ALLOW(SYS_exit_group),
        PM_ALLOW(SYS_openat),PM_ALLOW(SYS_access),PM_ALLOW(SYS_getrandom),
        PM_ALLOW(SYS_sendmsg),PM_ALLOW(SYS_recvmsg),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM)
    };
    struct sock_fprog p={.len=(unsigned short)(sizeof(rules)/sizeof(rules[0])),.filter=rules};
    if(prctl(PR_SET_NO_NEW_PRIVS,1L,0L,0L,0L)||prctl(PR_GET_NO_NEW_PRIVS,0L,0L,0L,0L)!=1) return -1;
    return (int)syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,SECCOMP_FILTER_FLAG_NEW_LISTENER,&p);
#endif
}
#undef PM_ALLOW

void pm_record(unsigned char out[16],const char tag[8],uint32_t pid) {
    memcpy(out,tag,8);out[8]=1;out[9]=out[10]=out[11]=0;
    for(unsigned i=0;i<4;i++) out[12+i]=(unsigned char)(pid>>(i*8));
}
bool pm_record_valid(const unsigned char *b,size_t n,const char tag[8],uint32_t pid) {
    unsigned char expected[16];pm_record(expected,tag,pid);
    return pid>0&&n==16&&!memcmp(b,expected,16);
}
bool pm_send_record(int socket,const char tag[8],uint32_t pid,int fd) {
    unsigned char b[16];pm_record(b,tag,pid);
    struct iovec iov={b,sizeof(b)};
    union {struct cmsghdr align;unsigned char b[CMSG_SPACE(sizeof(int))];} control={0};
    struct msghdr msg={.msg_iov=&iov,.msg_iovlen=1};
    if(fd>=0) {
        msg.msg_control=control.b;msg.msg_controllen=sizeof(control.b);
        struct cmsghdr *c=CMSG_FIRSTHDR(&msg);
        c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(c),&fd,sizeof(fd));
    }
    /* No send retry, including EINTR and ambiguous/short transfer. */
    return sendmsg(socket,&msg,MSG_NOSIGNAL)==16;
}
bool pm_recv_record(int socket,const char tag[8],uint32_t pid,bool rights,int *received) {
    unsigned char b[16];
    struct iovec iov={b,sizeof(b)};
    union {struct cmsghdr align;unsigned char b[CMSG_SPACE(sizeof(int))];} control={0};
    struct msghdr msg={.msg_iov=&iov,.msg_iovlen=1,.msg_control=control.b,.msg_controllen=sizeof(control.b)};
    ssize_t n=recvmsg(socket,&msg,MSG_CMSG_CLOEXEC|MSG_DONTWAIT);
    if(received) *received=-1;
    unsigned handles=0,records=0;int held=-1;bool valid=true;
    if(n<0) return false;
    for(struct cmsghdr *c=CMSG_FIRSTHDR(&msg);c;c=CMSG_NXTHDR(&msg,c)) {
        records++;
        if(c->cmsg_level!=SOL_SOCKET||c->cmsg_type!=SCM_RIGHTS||c->cmsg_len<CMSG_LEN(0)) {valid=false;continue;}
        size_t bytes=c->cmsg_len-CMSG_LEN(0);
        if(bytes!=sizeof(int)||c->cmsg_len!=CMSG_LEN(sizeof(int))) valid=false;
        for(size_t i=0;i+sizeof(int)<=bytes;i+=sizeof(int)) {
            int got;memcpy(&got,(unsigned char *)CMSG_DATA(c)+i,sizeof(got));handles++;
            if(held<0) held=got;else {if(close(got)) valid=false;}
        }
    }
    valid=valid&&!(msg.msg_flags&(MSG_TRUNC|MSG_CTRUNC))&&
        pm_record_valid(b,(size_t)n,tag,pid)&&
        (rights?(handles==1&&records==1):(handles==0&&records==0));
    if(valid&&held>=0) {
        int flags=fcntl(held,F_GETFD);
        valid=flags>=0&&(flags&FD_CLOEXEC)!=0;
    }
    if(!valid) {if(held>=0) (void)close(held);return false;}
    if(received) *received=held;else if(held>=0) { (void)close(held);return false; }
    return true;
}

/* Irreversible permission state, shared by injected and live transaction tests. */
enum pm_phase {PM_PRECHECK,PM_SETUP_CHILD,PM_TRANSFER_RECEIVED,PM_READY_RECEIVED,
    PM_SETUP_VERIFIED,PM_EXEC_PENDING,PM_AUTHORIZATION_CONSUMED,PM_RUNNING_OR_EXEC_FAILED,PM_DISPOSITION,PM_REFUSED};
struct pm_gate {enum pm_phase phase;uint32_t pid;bool consumed;unsigned continues;};
bool pm_transition(struct pm_gate *g,enum pm_phase expected,enum pm_phase next) {
    if(g->phase!=expected||g->phase==PM_REFUSED) {g->phase=PM_REFUSED;return false;}
    g->phase=next;return true;
}
bool pm_notification(struct pm_gate *g,const struct seccomp_notif *n,
    uintptr_t path,uintptr_t argv,uintptr_t envp,bool id_valid) {
    if(g->phase!=PM_EXEC_PENDING||g->consumed||!id_valid||n->id==0||n->pid!=g->pid||n->flags||
        n->data.arch!=AUDIT_ARCH_X86_64||n->data.nr!=SYS_execve||
        n->data.args[0]!=path||n->data.args[1]!=argv||n->data.args[2]!=envp||
        n->data.args[3]||n->data.args[4]||n->data.args[5]) {
        g->phase=PM_REFUSED;return false;
    }
    /* This precedes the sole NOTIF_SEND, including a failing send. */
    g->consumed=true;g->continues++;g->phase=PM_AUTHORIZATION_CONSUMED;return true;
}

/* Slice5 model control only: NO native spawn/control adapter is supplied.
 * Evidence pointers denote separately authenticated bootstrap/reservations;
 * nonnull is an interface gate, never independent authentication. The trusted
 * launcher, graph/candidates and string storage remain immutable/alive through
 * disposition. Pointer matching does not authenticate hostile process memory.
 */
#define PM_L_ARGS 7U
#define PM_L_ENVS 4U
#define PM_L_MAPS 3U
#define PM_L_BYTES 512U
#define PM_L_EVENTS 128U
#define PM_L_CONTROL 48U
#define PM_L_PRE_FLAGS 15U /* groups recorded, single-thread, ABI, reservations */
#define PM_L_SETUP_FLAGS 63U /* limits, readonly target, stdin/listener close, NNP, filter */
struct pm_launch_map {int source,destination,access;};
struct pm_launch_plan {
    uint64_t identity;const struct pm_graph *graph;size_t node;
    const void *observer_pin,*launcher_pin,*reservations;
    const char *tool,*cwd,*argv[PM_L_ARGS+1],*envp[PM_L_ENVS+1];
    size_t argc,envc,map_count;uint64_t bytes,parent_mask;
    struct pm_launch_map maps[PM_L_MAPS];int parent_ipc,child_ipc;
    bool stdin_closed,trusted_writer;
    uint64_t nofile,address_space,cpu_ns,child_ns,total_ns;
    struct pm_read_identity target;unsigned char digest[32];char canonical[PM_FS_PATH+1];
};
struct pm_launch_child {int64_t pid;int handle;unsigned ownership;int error;};
/* ownership0 proves no child ONLY with exact result, pid0/handle-1/error>0;
 * ownership1 is a uniquely owned pidfd-like handle;2 is uncertain. Native
 * adapters must never target a reusable numeric PID alone during cleanup. */
struct pm_launch_precheck {
    uint32_t uid[3],gid[3];uint64_t capabilities,nofile,address_space,parent_mask;
    unsigned flags,notif_size,response_size,data_size;
};
struct pm_launch_setup {
    uint64_t nofile,address_space,cpu_ns,fd_mask;unsigned flags;
    int target_fd,ipc_fd,closed_listener;
};
enum pm_launch_event_kind {PM_L_TRANSFER,PM_L_READY,PM_L_NOTIFY,PM_L_EXECUTED,
    PM_L_RUNNING,PM_L_EXIT,PM_L_SIGNAL,PM_L_EXEC_FAILED};
struct pm_launch_event {
    enum pm_launch_event_kind kind;int64_t pid;int handle;
    uint64_t cpu_ns;int code,signal,exec_error;bool reaped;
    unsigned char packet[16];size_t packet_size,fd_count,controls;
    int fds[4],sender_listener;unsigned msg_flags;bool cloexec;
    struct seccomp_notif notification;
    uint64_t exec_fd_mask;unsigned exec_flags; /* stdin/IPC/listener closed */
};
struct pm_launch_cleanup {
    int64_t pid;int handle;unsigned kill_kind; /*0 not needed,1 sent,2 already gone,3 failed */
    bool reaped;int wait_status;uint64_t closed_mask;
};
struct pm_launch_ops {
    int (*clock)(void *,uint64_t *);
    int (*cancelled)(void *); /* exactly0/1; negative/other is error */
    ssize_t (*precheck)(void *,const struct pm_launch_plan *,struct pm_launch_precheck *);
    ssize_t (*spawn)(void *,const struct pm_launch_plan *,struct pm_launch_child *);
    ssize_t (*next)(void *,const struct pm_launch_child *,uint64_t,struct pm_launch_event *);
    ssize_t (*verify_setup)(void *,const struct pm_launch_child *,struct pm_launch_setup *);
    ssize_t (*release)(void *,const struct pm_launch_child *,const unsigned char [16]);
    int (*id_valid)(void *,const struct pm_launch_child *,uint64_t);
    int (*continue_exec)(void *,const struct pm_launch_child *,uint64_t);
    ssize_t (*cleanup)(void *,const struct pm_launch_child *,const int *,size_t,bool,struct pm_launch_cleanup *);
};
struct pm_launch_ledger {
    struct pm_result *result;struct pm_counter attempts,cpu;
    uint64_t start;bool busy;
};
enum pm_launch_disposition {PM_L_NO_CHILD,PM_L_EXIT_ZERO,PM_L_EXIT_NONZERO,PM_L_SIGNALED,
    PM_L_EXEC_ERROR,PM_L_TIMED_OUT,PM_L_CANCELLED,PM_L_CONTROL_ERROR};
struct pm_launch_report {
    enum pm_launch_disposition disposition;int code,signal,exec_error,cleanup_status;
    bool reaped,closed,uncertain,consumed,exec_confirmed;
    int64_t pid;int handle;uint64_t cpu_ns;
};
struct pm_launch {
    struct pm_launch_ledger *ledger;const struct pm_launch_ops *ops;void *context;
    const struct pm_launch_plan *plan;struct pm_launch_plan frozen;
    struct pm_gate gate;struct pm_launch_child child;struct pm_launch_report report;
    struct pm_counter events,control;uint64_t last,total_deadline,child_deadline;
    int owned[6],sender_listener;size_t owned_count;
    bool started,busy,clock_seen,spawn_attempted,child_owned,possibly_spawned;
    bool release_attempted,cleanup_attempted,cleaning,cleanup_ok;
};
void pm_launch_ledger_init(struct pm_launch_ledger *l,struct pm_result *r,uint64_t start) {
    memset(l,0,sizeof(*l));l->result=r;l->start=start;l->attempts.limit=64;l->cpu.limit=10*PM_NS;
}
bool pm_launch_bad(struct pm_launch *s,const char *why) {
    return pm_fail_code(s->ledger->result,PM_ERROR_LAUNCH,why);
}
bool pm_launch_text(const char *s,const char *fixed,uint64_t *bytes) {
    uint64_t next;if(!s||strnlen(s,32)==32||strcmp(s,fixed)||
        !pm_add_u64(*bytes,strlen(s)+1,&next)||next>PM_L_BYTES) return false;
    *bytes=next;return true;
}
bool pm_launch_plan_valid(const struct pm_launch_plan *p) {
    static const char *const args[]={"/usr/bin/readelf","--wide","--file-header",
        "--program-headers","--dynamic","--","/proc/self/fd/3"};
    static const char *const env[]={"PATH=/usr/bin:/bin","LANG=C","LC_ALL=C","TZ=UTC"};
    uint64_t bytes=0;
    if(!p||!p->identity||!p->graph||!p->graph->built||p->graph->node_count>PM_GRAPH_NODES||
        p->node>=p->graph->node_count||p->graph->nodes[p->node].state!=2||
        !p->observer_pin||!p->launcher_pin||!p->reservations||!p->trusted_writer||
        p->argc!=PM_L_ARGS||p->envc!=PM_L_ENVS||p->map_count!=PM_L_MAPS||
        p->argv[PM_L_ARGS]||p->envp[PM_L_ENVS]||!p->stdin_closed||p->child_ipc!=4||
        p->parent_ipc<0||p->parent_ipc>=(int)PM_MAX_FDS||p->nofile!=64||
        p->address_space!=PM_AS||p->cpu_ns!=2*PM_NS||p->child_ns!=5*PM_NS||p->total_ns!=30*PM_NS||
        !pm_launch_text(p->tool,args[0],&bytes)||!pm_launch_text(p->cwd,"/",&bytes)) return false;
    for(size_t i=0;i<PM_L_ARGS;i++) if(!pm_launch_text(p->argv[i],args[i],&bytes)) return false;
    for(size_t i=0;i<PM_L_ENVS;i++) if(!pm_launch_text(p->envp[i],env[i],&bytes)) return false;
    if(bytes!=p->bytes) return false;
    uint64_t required=(UINT64_C(1)<<1)|(UINT64_C(1)<<2)|(UINT64_C(1)<<p->parent_ipc);
    for(size_t i=0;i<PM_L_MAPS;i++) {
        const struct pm_launch_map *m=&p->maps[i];
        if(m->source<0||m->source>=(int)PM_MAX_FDS||m->source==p->parent_ipc||
            m->destination!=(int)i+1||m->access!=(i==2?O_RDONLY:O_WRONLY)) return false;
        for(size_t j=0;j<i;j++) if(m->source==p->maps[j].source) return false;
        required|=UINT64_C(1)<<m->source;
    }
    const struct pm_graph_candidate *c=p->graph->nodes[p->node].candidate;
    return (p->parent_mask&required)==required&&c&&c->elf&&c->elf->parsed&&c->digest_valid&&
        c->route_evidence&&c->object.fd==p->maps[2].source&&
        pm_identity_equal(&p->target,&c->object.identity)&&!memcmp(p->digest,c->digest,32)&&
        strnlen(p->canonical,sizeof(p->canonical))<sizeof(p->canonical)&&
        strnlen(c->object.canonical,sizeof(c->object.canonical))<sizeof(c->object.canonical)&&
        !strcmp(p->canonical,c->object.canonical);
}
bool pm_launch_plan_make(struct pm_launch_plan *p,const struct pm_graph *graph,size_t node,
    const void *observer,const void *launcher,const void *reservation,uint64_t identity,
    int stdout_fd,int stderr_fd,int ipc_fd) {
    if(!p||!graph||node>=graph->node_count||graph->node_count>PM_GRAPH_NODES||!graph->nodes[node].candidate) return false;
    memset(p,0,sizeof(*p));p->identity=identity;p->graph=graph;p->node=node;
    p->observer_pin=observer;p->launcher_pin=launcher;p->reservations=reservation;p->trusted_writer=true;
    p->tool="/usr/bin/readelf";p->cwd="/";p->argc=PM_L_ARGS;p->envc=PM_L_ENVS;p->map_count=PM_L_MAPS;
    const char *args[]={"/usr/bin/readelf","--wide","--file-header","--program-headers","--dynamic","--","/proc/self/fd/3"};
    const char *env[]={"PATH=/usr/bin:/bin","LANG=C","LC_ALL=C","TZ=UTC"};
    if(!pm_launch_text(p->tool,"/usr/bin/readelf",&p->bytes)||!pm_launch_text(p->cwd,"/",&p->bytes)) return false;
    for(size_t i=0;i<PM_L_ARGS;i++) {p->argv[i]=args[i];if(!pm_launch_text(args[i],args[i],&p->bytes)) return false;}
    for(size_t i=0;i<PM_L_ENVS;i++) {p->envp[i]=env[i];if(!pm_launch_text(env[i],env[i],&p->bytes)) return false;}
    const struct pm_graph_candidate *c=graph->nodes[node].candidate;
    p->maps[0]=(struct pm_launch_map){stdout_fd,1,O_WRONLY};p->maps[1]=(struct pm_launch_map){stderr_fd,2,O_WRONLY};
    p->maps[2]=(struct pm_launch_map){c->object.fd,3,O_RDONLY};p->parent_ipc=ipc_fd;p->child_ipc=4;p->stdin_closed=true;
    p->nofile=64;p->address_space=PM_AS;p->cpu_ns=2*PM_NS;p->child_ns=5*PM_NS;p->total_ns=30*PM_NS;
    p->target=c->object.identity;memcpy(p->digest,c->digest,32);
    if(strnlen(c->object.canonical,sizeof(c->object.canonical))==sizeof(c->object.canonical)) return false;
    strcpy(p->canonical,c->object.canonical);
    int fds[]={1,2,stdout_fd,stderr_fd,c->object.fd,ipc_fd};
    for(size_t i=0;i<sizeof(fds)/sizeof(fds[0]);i++) {
        if(fds[i]<0||fds[i]>=(int)PM_MAX_FDS) return false;
        p->parent_mask|=UINT64_C(1)<<fds[i];
    }
    return pm_launch_plan_valid(p);
}
bool pm_launch_frozen(struct pm_launch *s) {
    return (pm_launch_plan_valid(s->plan)&&!memcmp(s->plan,&s->frozen,sizeof(s->frozen)))||
        pm_launch_bad(s,"LAUNCH_PLAN_CHANGED");
}
bool pm_launch_guard(struct pm_launch *s,uint64_t deadline) {
    uint64_t now=0;
    if(!pm_pending(s->ledger->result)||!pm_launch_frozen(s)) return false;
    int rc=s->ops->clock(s->context,&now);
    if(!pm_pending(s->ledger->result)||!pm_launch_frozen(s)||rc!=0||
        now<s->ledger->start||(s->clock_seen&&now<s->last)) return pm_launch_bad(s,"LAUNCH_CLOCK");
    s->last=now;s->clock_seen=true;
    if(now>deadline) {s->report.disposition=PM_L_TIMED_OUT;return pm_launch_bad(s,"LAUNCH_TIMEOUT");}
    rc=s->ops->cancelled(s->context);
    if(!pm_pending(s->ledger->result)||!pm_launch_frozen(s)||rc<0||rc>1) return pm_launch_bad(s,"LAUNCH_CANCEL_QUERY");
    if(rc) {s->report.disposition=PM_L_CANCELLED;return pm_launch_bad(s,"LAUNCH_CANCELLED");}
    return true;
}
bool pm_launch_own_fd(struct pm_launch *s,int fd) {
    if(fd<0||fd>=(int)PM_MAX_FDS||(s->frozen.parent_mask&(UINT64_C(1)<<fd))) {
        s->report.uncertain=true;s->ledger->result->uncertain=true;return pm_launch_bad(s,"LAUNCH_FD_OWNERSHIP");
    }
    for(size_t i=0;i<s->owned_count;i++) if(s->owned[i]==fd) {
        s->report.uncertain=true;s->ledger->result->uncertain=true;return pm_launch_bad(s,"LAUNCH_DUP_FD");
    }
    if(s->owned_count>=6) {
        s->report.uncertain=true;s->ledger->result->uncertain=true;return pm_launch_bad(s,"LAUNCH_OWNED_CAP");
    }
    s->owned[s->owned_count++]=fd;return true;
}
bool pm_launch_cleanup_impl(struct pm_launch *s) {
    if(s->cleaning) return pm_launch_bad(s,"LAUNCH_CLEANUP_REENTRY");
    if(s->cleanup_attempted) return s->cleanup_ok;
    if(!s->child_owned) return !s->possibly_spawned;
    s->cleanup_attempted=true;s->cleaning=true;
    struct pm_launch_cleanup c={0};bool stop=!s->report.reaped;
    ssize_t got=s->ops->cleanup(s->context,&s->child,s->owned,s->owned_count,stop,&c);
    s->cleaning=false;
    bool exact=got==(ssize_t)sizeof(c)&&c.pid==s->child.pid&&c.handle==s->child.handle;
    bool exited=c.wait_status>=0&&c.wait_status<=65535&&WIFEXITED(c.wait_status)&&(c.wait_status&255)==0;
    bool signaled=c.wait_status>=0&&c.wait_status<=65535&&WIFSIGNALED(c.wait_status)&&
        (c.wait_status&65280)==0&&WTERMSIG(c.wait_status)<=64;
    bool consistent=!s->report.reaped||(s->report.signal?
        (signaled&&WTERMSIG(c.wait_status)==s->report.signal):
        (exited&&WEXITSTATUS(c.wait_status)==s->report.code));
    bool reaped=exact&&c.reaped&&(exited||signaled)&&consistent;
    bool closed=exact&&c.closed_mask==((UINT64_C(1)<<s->owned_count)-1);
    bool killed=exact&&(stop?(c.kill_kind==1||c.kill_kind==2):c.kill_kind==0);
    s->report.reaped=s->report.reaped||reaped;s->report.closed=closed;
    s->report.cleanup_status=c.wait_status;s->cleanup_ok=reaped&&closed&&killed;
    if(!s->cleanup_ok) {s->report.uncertain=true;s->ledger->result->uncertain=true;pm_launch_bad(s,"LAUNCH_CLEANUP_UNCERTAIN");}
    if(!pm_launch_frozen(s)) s->cleanup_ok=false;
    return s->cleanup_ok;
}
bool pm_launch_cleanup_once(struct pm_launch *s) {
    if(!s||!s->ledger) return false;
    if(s->busy||s->cleaning) return pm_fail_code(s->ledger->result,PM_ERROR_STATE,"LAUNCH_CLEANUP_STATE");
    return pm_launch_cleanup_impl(s);
}
bool pm_launch_run(struct pm_launch *s,const struct pm_launch_plan *p,struct pm_launch_report *out) {
    if(!s||!s->ledger) return false;
    struct pm_launch_ledger *l=s->ledger;bool ok=false;
    if(!pm_pending(l->result)||s->started||s->busy||l->busy)
        return pm_fail_code(l->result,PM_ERROR_STATE,"LAUNCH_STATE");
    s->started=true;
    if(!out||out==&s->report||!pm_launch_plan_valid(p)||!s->ops||!s->ops->clock||!s->ops->cancelled||
        !s->ops->precheck||!s->ops->spawn||!s->ops->next||!s->ops->verify_setup||!s->ops->release||
        !s->ops->id_valid||!s->ops->continue_exec||!s->ops->cleanup||s->spawn_attempted||s->owned_count||
        s->child_owned||s->possibly_spawned||s->release_attempted||s->cleanup_attempted||s->cleaning||
        s->clock_seen||s->events.used||s->control.used||s->gate.phase!=PM_PRECHECK||s->gate.pid||
        s->gate.consumed||s->gate.continues||
        l->attempts.limit!=64||l->cpu.limit!=10*PM_NS||l->attempts.used>64||l->cpu.used>l->cpu.limit)
        return pm_launch_bad(s,"LAUNCH_INTERFACE_PLAN");
    s->plan=p;memcpy(&s->frozen,p,sizeof(*p));s->busy=true;
    s->report.disposition=PM_L_CONTROL_ERROR;s->report.handle=-1;s->events.limit=PM_L_EVENTS;s->control.limit=PM_L_CONTROL;
    if(!pm_add_u64(l->start,p->total_ns,&s->total_deadline)) {pm_launch_bad(s,"LAUNCH_TIME_OVERFLOW");goto done;}
    if(!pm_launch_guard(s,s->total_deadline)) goto done;
    struct pm_launch_precheck pre={0};ssize_t got=s->ops->precheck(s->context,p,&pre);
    if(!pm_pending(l->result)||!pm_launch_frozen(s)||got!=(ssize_t)sizeof(pre)||pre.capabilities||
        pre.nofile!=64||pre.address_space!=PM_AS||pre.parent_mask!=p->parent_mask||pre.flags!=PM_L_PRE_FLAGS||
        pre.notif_size!=sizeof(struct seccomp_notif)||pre.response_size!=sizeof(struct seccomp_notif_resp)||
        pre.data_size!=sizeof(struct seccomp_data)) {pm_launch_bad(s,"LAUNCH_PRECHECK");goto done;}
    for(size_t i=0;i<3;i++) if(pre.uid[i]!=10001||pre.gid[i]!=10001) {pm_launch_bad(s,"LAUNCH_IDENTITY");goto done;}
    if(!pm_launch_guard(s,s->total_deadline)) goto done;
    if(!pm_add_u64(s->last,p->child_ns,&s->child_deadline)) {pm_launch_bad(s,"LAUNCH_TIME_OVERFLOW");goto done;}
    if(s->child_deadline>s->total_deadline) s->child_deadline=s->total_deadline;
    if(!pm_counter_charge(l->result,&l->attempts,1)) goto done;
    s->spawn_attempted=true;s->possibly_spawned=true;l->busy=true;s->child.handle=-1;
    got=s->ops->spawn(s->context,p,&s->child);
    if(got==(ssize_t)sizeof(s->child)&&s->child.ownership==0&&s->child.pid==0&&s->child.handle==-1&&s->child.error>0) {
        s->possibly_spawned=false;s->report.disposition=PM_L_NO_CHILD;pm_launch_bad(s,"LAUNCH_SPAWN_NONE");goto done;
    }
    if(got==(ssize_t)sizeof(s->child)&&s->child.ownership==1&&s->child.pid>0&&
        (uint64_t)s->child.pid<=UINT32_MAX&&pm_launch_own_fd(s,s->child.handle)) {
        s->child_owned=true;s->report.pid=s->child.pid;s->report.handle=s->child.handle;
    }
    if(!s->child_owned) {s->report.uncertain=true;l->result->uncertain=true;pm_launch_bad(s,"LAUNCH_SPAWN_UNCERTAIN");goto done;}
    if(!pm_pending(l->result)||!pm_launch_frozen(s)||s->child.error) {pm_launch_bad(s,"LAUNCH_SPAWN_ERROR");goto done;}
    s->gate=(struct pm_gate){.phase=PM_SETUP_CHILD,.pid=(uint32_t)s->child.pid};
    for(;;) {
        if(!pm_launch_guard(s,s->child_deadline)||!pm_counter_charge(l->result,&s->events,1)) goto done;
        struct pm_launch_event e={0};got=s->ops->next(s->context,&s->child,s->child_deadline,&e);
        /* Retain actually delivered handles even if the record later refuses. */
        bool fds_ok=true;
        for(size_t i=0;i<e.fd_count&&i<4;i++) if(!pm_launch_own_fd(s,e.fds[i])) fds_ok=false;
        if(e.fd_count>4) {s->report.uncertain=true;l->result->uncertain=true;fds_ok=false;}
        if(!pm_pending(l->result)||!pm_launch_frozen(s)||got!=(ssize_t)sizeof(e)||!fds_ok||
            e.pid!=s->child.pid||e.handle!=s->child.handle||e.cpu_ns<s->report.cpu_ns) {
            pm_launch_bad(s,"LAUNCH_WAIT_RESULT");goto done;
        }
        uint64_t delta=e.cpu_ns-s->report.cpu_ns;s->report.cpu_ns=e.cpu_ns;
        bool terminal=e.kind==PM_L_EXIT||e.kind==PM_L_SIGNAL||e.kind==PM_L_EXEC_FAILED;
        if(terminal) {
            if(!e.reaped||e.code<0||e.code>255||e.signal<0||e.signal>64||
                (e.kind==PM_L_EXIT&&(e.signal||e.exec_error))||
                (e.kind==PM_L_SIGNAL&&(!e.signal||e.code||e.exec_error))||
                (e.kind==PM_L_EXEC_FAILED&&(e.exec_error<=0||e.signal||e.code!=127))) {
                pm_launch_bad(s,"LAUNCH_TERMINAL_RESULT");goto done;
            }
            s->report.reaped=true;s->report.code=e.code;s->report.signal=e.signal;s->report.exec_error=e.exec_error;
        } else if(e.reaped||e.code||e.signal||e.exec_error) {pm_launch_bad(s,"LAUNCH_NONTERMINAL_RESULT");goto done;}
        if(!pm_counter_charge(l->result,&l->cpu,delta)) goto done;
        if(!pm_launch_guard(s,s->child_deadline)) goto done;
        if(e.kind!=PM_L_TRANSFER&&e.kind!=PM_L_READY&&
            (e.fd_count||e.controls||e.packet_size||e.msg_flags||e.cloexec||e.sender_listener)) {
            pm_launch_bad(s,"LAUNCH_UNEXPECTED_CONTROL");goto done;
        }
        if(e.kind!=PM_L_EXECUTED&&(e.exec_fd_mask||e.exec_flags)) {pm_launch_bad(s,"LAUNCH_EXEC_FIELDS");goto done;}
        if(e.kind==PM_L_TRANSFER||e.kind==PM_L_READY) {
            if(!pm_counter_charge(l->result,&s->control,e.packet_size)) goto done;
            bool transfer=e.kind==PM_L_TRANSFER;
            if(e.msg_flags||!pm_record_valid(e.packet,e.packet_size,transfer?"AGE30LST":"AGE30RDY",s->gate.pid)||
                (transfer?(e.fd_count!=1||e.controls!=1||!e.cloexec):(e.fd_count||e.controls||e.cloexec))) {
                pm_launch_bad(s,"LAUNCH_RECORD");goto done;
            }
            if(transfer) {
                if(e.sender_listener<0||e.sender_listener>=64||(e.sender_listener>0&&e.sender_listener<5)||
                    !pm_transition(&s->gate,PM_SETUP_CHILD,PM_TRANSFER_RECEIVED)) {pm_launch_bad(s,"LAUNCH_TRANSFER_STATE");goto done;}
                s->sender_listener=e.sender_listener;continue;
            }
            if(!pm_transition(&s->gate,PM_TRANSFER_RECEIVED,PM_READY_RECEIVED)) {pm_launch_bad(s,"LAUNCH_READY_STATE");goto done;}
            struct pm_launch_setup setup={0};got=s->ops->verify_setup(s->context,&s->child,&setup);
            if(!pm_pending(l->result)||!pm_launch_frozen(s)||got!=(ssize_t)sizeof(setup)||setup.nofile!=64||
                setup.address_space!=PM_AS||setup.cpu_ns!=2*PM_NS||setup.fd_mask!=30||setup.flags!=PM_L_SETUP_FLAGS||
                setup.target_fd!=3||setup.ipc_fd!=4||setup.closed_listener!=s->sender_listener) {
                pm_launch_bad(s,"LAUNCH_SETUP");goto done;
            }
            if(!pm_transition(&s->gate,PM_READY_RECEIVED,PM_SETUP_VERIFIED)) {pm_launch_bad(s,"LAUNCH_VERIFY_STATE");goto done;}
            if(!pm_launch_guard(s,s->child_deadline)) goto done;
            unsigned char release[16];pm_record(release,"AGE30GO!",s->gate.pid);
            if(!pm_counter_charge(l->result,&s->control,16)) goto done;
            s->release_attempted=true;got=s->ops->release(s->context,&s->child,release);
            if(!pm_pending(l->result)||!pm_launch_frozen(s)||got!=16) {pm_launch_bad(s,"LAUNCH_RELEASE");goto done;}
            if(!pm_transition(&s->gate,PM_SETUP_VERIFIED,PM_EXEC_PENDING)) {pm_launch_bad(s,"LAUNCH_RELEASE_STATE");goto done;}
        } else if(e.kind==PM_L_NOTIFY) {
            int valid=s->ops->id_valid(s->context,&s->child,e.notification.id);
            if(!pm_pending(l->result)||!pm_launch_frozen(s)||valid!=1||
                !pm_notification(&s->gate,&e.notification,(uintptr_t)p->tool,(uintptr_t)p->argv,(uintptr_t)p->envp,true)) {
                pm_launch_bad(s,"LAUNCH_NOTIFICATION");goto done;
            }
            s->report.consumed=true;l->result->consumed=true; /* BEFORE any possible CONTINUE */
            if(!pm_launch_guard(s,s->child_deadline)) goto done;
            valid=s->ops->id_valid(s->context,&s->child,e.notification.id);
            if(!pm_pending(l->result)||!pm_launch_frozen(s)||valid!=1) {pm_launch_bad(s,"LAUNCH_STALE_CONSUMED");goto done;}
            int rc=s->ops->continue_exec(s->context,&s->child,e.notification.id);
            if(!pm_pending(l->result)||!pm_launch_frozen(s)||rc!=0) {
                s->report.uncertain=true;l->result->uncertain=true;pm_launch_bad(s,"LAUNCH_CONTINUE_UNCERTAIN");goto done;
            }
            if(!pm_transition(&s->gate,PM_AUTHORIZATION_CONSUMED,PM_RUNNING_OR_EXEC_FAILED)) {pm_launch_bad(s,"LAUNCH_CONTINUE_STATE");goto done;}
        } else if(e.kind==PM_L_EXECUTED) {
            if(s->gate.phase!=PM_RUNNING_OR_EXEC_FAILED||!s->report.consumed||s->report.exec_confirmed||
                e.exec_fd_mask!=14||e.exec_flags!=7) {
                pm_launch_bad(s,"LAUNCH_EXEC_STATE");goto done;
            }
            s->report.exec_confirmed=true;
        } else if(e.kind==PM_L_RUNNING) {
            if(!s->report.exec_confirmed) {pm_launch_bad(s,"LAUNCH_RUNNING_STATE");goto done;}
        } else if(terminal) {
            s->report.disposition=e.kind==PM_L_SIGNAL?PM_L_SIGNALED:
                (e.kind==PM_L_EXEC_FAILED?PM_L_EXEC_ERROR:(e.code?PM_L_EXIT_NONZERO:PM_L_EXIT_ZERO));
            if(e.kind!=PM_L_EXIT||e.code||!s->report.exec_confirmed) {pm_launch_bad(s,"LAUNCH_CHILD_FAILED");goto done;}
            s->gate.phase=PM_DISPOSITION;ok=true;goto done;
        } else {pm_launch_bad(s,"LAUNCH_EVENT_KIND");goto done;}
    }
done:
    if(s->child_owned&&!pm_launch_cleanup_impl(s)) ok=false;
    /* Cleanup consumes total time too. Refusal retains its terminal evidence;
     * this final guard must never branch back into cleanup. */
    if(ok&&pm_pending(l->result)&&!pm_launch_guard(s,s->total_deadline)) ok=false;
    if(s->possibly_spawned&&!s->report.reaped) {s->report.uncertain=true;l->result->uncertain=true;}
    l->busy=s->possibly_spawned&&(!s->report.reaped||!s->report.closed);
    s->busy=false;
    if(ok&&pm_pending(l->result)) {*out=s->report;return true;}
    return false;
}

/* Slice6 capture/evidence model. These are TRUSTED adapter boundaries, not
 * native implementations. Production main cannot bind or dispatch them.
 * A native receiver must drain bounded pipes while servicing launch/control,
 * report every byte (including malformed output), and never deliver text in
 * place of raw bytes. File creation must be exclusive/no-follow mode0600 in a
 * validated private0700 capture directory; the child must not inherit it.
 * sync/close/publish/relay are one-attempt, no retry or automatic recovery.
 * publish means renameat2(RENAME_NOREPLACE) plus directory fsync, and must
 * distinguish an uncertain rename/fsync from a proved no-publication error.
 */
#define PM_C_STDOUT PM_MIB
#define PM_C_STDERR UINT64_C(65536)
#define PM_C_RAW (4U*PM_MIB)
#define PM_C_METADATA (4U*PM_MIB)
#define PM_C_CAPTURE (16U*PM_MIB)
#define PM_C_RESERVE PM_MIB
#define PM_C_MANIFEST (896U*UINT64_C(1024))
#define PM_C_EVENTS 8192U
#define PM_C_RECORDS 128U
struct pm_sha256 {uint32_t h[8];uint64_t bytes;unsigned char block[64];size_t used;};
static uint32_t pm_rotr(uint32_t x,unsigned n) {return (x>>n)|(x<<(32-n));}
static void pm_sha_block(struct pm_sha256 *s,const unsigned char *p) {
    static const uint32_t k[64]={
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
    uint32_t w[64];
    for(unsigned i=0;i<16;i++) w[i]=(uint32_t)p[i*4]<<24|(uint32_t)p[i*4+1]<<16|
        (uint32_t)p[i*4+2]<<8|p[i*4+3];
    for(unsigned i=16;i<64;i++) {
        uint32_t a=w[i-15],b=w[i-2];
        w[i]=w[i-16]+(pm_rotr(a,7)^pm_rotr(a,18)^(a>>3))+w[i-7]+(pm_rotr(b,17)^pm_rotr(b,19)^(b>>10));
    }
    uint32_t a=s->h[0],b=s->h[1],c=s->h[2],d=s->h[3],e=s->h[4],f=s->h[5],g=s->h[6],h=s->h[7];
    for(unsigned i=0;i<64;i++) {
        uint32_t t=h+(pm_rotr(e,6)^pm_rotr(e,11)^pm_rotr(e,25))+((e&f)^(~e&g))+k[i]+w[i];
        uint32_t u=(pm_rotr(a,2)^pm_rotr(a,13)^pm_rotr(a,22))+((a&b)^(a&c)^(b&c));
        h=g;g=f;f=e;e=d+t;d=c;c=b;b=a;a=t+u;
    }
    const uint32_t v[]={a,b,c,d,e,f,g,h};for(unsigned i=0;i<8;i++) s->h[i]+=v[i];
}
void pm_sha_init(struct pm_sha256 *s) {
    *s=(struct pm_sha256){.h={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
        0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19}};
}
bool pm_sha_update(struct pm_sha256 *s,const unsigned char *p,size_t n) {
    uint64_t total;if((!p&&n)||!pm_add_u64(s->bytes,n,&total)||total>UINT64_MAX/8) return false;
    s->bytes=total;
    while(n) {
        size_t take=64-s->used;if(take>n) take=n;
        memcpy(s->block+s->used,p,take);s->used+=take;p+=take;n-=take;
        if(s->used==64) {pm_sha_block(s,s->block);s->used=0;}
    }
    return true;
}
void pm_sha_finish(const struct pm_sha256 *input,unsigned char out[32]) {
    struct pm_sha256 s=*input;uint64_t bits=s.bytes*8;
    s.block[s.used++]=0x80;
    if(s.used>56) {memset(s.block+s.used,0,64-s.used);pm_sha_block(&s,s.block);s.used=0;}
    memset(s.block+s.used,0,56-s.used);
    for(unsigned i=0;i<8;i++) s.block[63-i]=(unsigned char)(bits>>(8*i));
    pm_sha_block(&s,s.block);
    for(unsigned i=0;i<8;i++) for(unsigned j=0;j<4;j++) out[i*4+j]=(unsigned char)(s.h[i]>>(24-8*j));
}
struct pm_capture_receipt {uint64_t bytes;unsigned char digest[32];};
struct pm_capture_ops {
    int (*clock)(void *,uint64_t *);
    int (*cancelled)(void *);
    int (*create)(void *,unsigned); /* index0..127 raw,128 manifest; exclusive */
    ssize_t (*write)(void *,int,const unsigned char *,size_t);
    int (*sync)(void *,int);
    int (*close)(void *,int); /* a failed close is uncertain; never retry */
    ssize_t (*readback)(void *,unsigned,struct pm_capture_receipt *);
    int (*publish)(void *,const unsigned char [32]); /*0 durable,1 no rename,-1 uncertain */
    ssize_t (*relay)(void *,const struct pm_capture_receipt *,struct pm_capture_receipt *);
    /* decoder must bind FULL raw stdout bytes/digest, strict GNU readelf grammar
     * and Slice2 rendered comparison. No implementation is supplied here. */
    int (*decode)(void *,size_t,const struct pm_capture_receipt *,const struct pm_elf *);
    /* Must run Slice3 ALL-route revalidation, Slice1 ALL reserved final hashes,
     * check each Slice4 identity/digest and revalidate routes again, in order.
     * No native resolver/hash adapter or end-to-end join is supplied here. */
    int (*final_targets)(void *,const struct pm_graph *);
};
struct pm_capture_stream {
    int fd;bool open,closed,eof;
    uint64_t bytes;struct pm_sha256 hash;struct pm_capture_receipt receipt;
};
struct pm_capture {
    struct pm_result *result;const struct pm_capture_ops *ops;void *context;
    const struct pm_graph *graph;
    struct pm_capture_stream streams[PM_C_RECORDS];
    struct pm_counter raw,storage,metadata,events,files;
    uint64_t start,last,deadline,sequence;size_t children;
    bool started,busy,active,sealing,seal_attempted,published,finished,cleanup_attempted;
    bool entered,poisoned;
    bool manifest_open;int manifest_fd;
    unsigned char manifest[65536];size_t manifest_size;
    struct pm_capture_receipt seal;
};
bool pm_capture_bad(struct pm_capture *c,const char *why) {
    return pm_fail_code(c->result,PM_ERROR_CAPTURE,why);
}
/* The lifecycle lock spans the WHOLE public operation, including pre/post
 * clock/cancel guards. A rejected nested call never releases its caller's lock.
 * Only cleanup and non-acquiring evidence merge may enter a terminal context. */
/* Single-threaded controller premise: ownership lives outside adapter-visible
 * context fields. Clearing entered/busy inside a callback cannot unlock it. */
static struct pm_capture *pm_capture_owner;
static struct pm_result *pm_capture_owner_result;
static bool pm_capture_enter(struct pm_capture *c,struct pm_result *r,bool terminal) {
    if(!c||!r) return false;
    if(pm_capture_owner) {
        pm_capture_owner->poisoned=true;
        pm_fail_code(pm_capture_owner_result,PM_ERROR_STATE,"CAPTURE_REENTRY");
        if(c!=pm_capture_owner) pm_fail_code(r,PM_ERROR_STATE,"CAPTURE_REENTRY");
        return false;
    }
    if(c->entered) {c->poisoned=true;return pm_capture_bad(c,"CAPTURE_LIFECYCLE");}
    if(!terminal&&(c->cleanup_attempted||c->poisoned))
        return pm_fail_code(r,PM_ERROR_STATE,"CAPTURE_TERMINAL");
    c->entered=true;pm_capture_owner=c;pm_capture_owner_result=r;return true;
}
static bool pm_capture_leave(struct pm_capture *c,bool ok) {
    if(!c->entered||pm_capture_owner!=c) {c->poisoned=true;pm_capture_bad(c,"CAPTURE_LIFECYCLE");ok=false;}
    c->busy=false;c->entered=false;pm_capture_owner=NULL;pm_capture_owner_result=NULL;
    return ok&&!c->poisoned;
}
/* Adapters may update their own context and report errors through result, but
 * may not mutate controller state. Restore the held-handle ledger on mutation
 * so a refused outer call can still close each actually acquired handle once.
 * Resource returns are adopted by the outer call before it observes refusal. */
static void pm_capture_callback_check(struct pm_capture *c,const struct pm_capture *before) {
    if(pm_capture_owner!=c||memcmp(c,before,sizeof(*c))) {
        memcpy(c,before,sizeof(*c));c->poisoned=true;c->result->uncertain=true;
        pm_capture_owner=c;pm_capture_owner_result=c->result;
        pm_capture_bad(c,"CAPTURE_CALLBACK_STATE");
    }
}
#define PM_CAPTURE_CALL(c,value,expression) do { \
    struct pm_capture pm_capture_before; \
    memcpy(&pm_capture_before,(c),sizeof(pm_capture_before)); \
    (value)=(expression); \
    pm_capture_callback_check((c),&pm_capture_before); \
} while(0)
static bool pm_capture_guard_impl(struct pm_capture *c) {
    uint64_t now=0;
    if(pm_capture_owner!=c||!c->entered||c->cleanup_attempted||c->poisoned||!pm_pending(c->result)) return false;
    int rc;PM_CAPTURE_CALL(c,rc,c->ops->clock(c->context,&now));
    if(!pm_pending(c->result)||rc||now<c->last||now<c->start) return pm_capture_bad(c,"CAPTURE_CLOCK");
    c->last=now;
    if(now>c->deadline) return pm_capture_bad(c,"CAPTURE_TIMEOUT");
    PM_CAPTURE_CALL(c,rc,c->ops->cancelled(c->context));
    if(!pm_pending(c->result)||rc<0||rc>1) return pm_capture_bad(c,"CAPTURE_CANCEL_QUERY");
    return !rc||pm_capture_bad(c,"CAPTURE_CANCELLED");
}
static bool pm_capture_init_impl(struct pm_capture *c,struct pm_result *r,const struct pm_capture_ops *ops,
    void *context,const struct pm_graph *graph,uint64_t start,uint64_t retained) {
    if(!c||!r) return false;
    if(c->started||!pm_pending(r)) return pm_fail_code(r,PM_ERROR_STATE,"CAPTURE_STATE");
    c->started=true;c->result=r;c->ops=ops;c->context=context;c->graph=graph;
    if(!ops||!ops->clock||!ops->cancelled||!ops->create||!ops->write||!ops->sync||!ops->close||
        !ops->readback||!ops->publish||!ops->relay||!ops->decode||!ops->final_targets||
        !graph||!graph->built||!graph->node_count||graph->node_count>64||
        retained>PM_C_CAPTURE-PM_C_RESERVE||!pm_add_u64(start,30*PM_NS,&c->deadline))
        return pm_capture_bad(c,"CAPTURE_INTERFACE");
    c->start=c->last=start;c->raw.limit=PM_C_RAW;c->storage.limit=PM_C_CAPTURE-PM_C_RESERVE;
    c->storage.used=retained;c->metadata.limit=PM_C_METADATA-PM_C_RESERVE;
    c->events.limit=PM_C_EVENTS;c->files.limit=PM_C_RECORDS+1;
    return pm_capture_guard_impl(c);
}
/* Charge acceptance before callbacks. No failed write/read/hash refunds. */
static bool pm_capture_begin_impl(struct pm_capture *c,size_t node) {
    if(!c||!c->started||!pm_pending(c->result)||!c->graph||c->busy||c->active||c->sealing||c->finished||node!=c->children||
        node>=c->graph->node_count) return c?pm_capture_bad(c,"CAPTURE_BEGIN_STATE"):false;
    if(!pm_capture_guard_impl(c)) return false;
    c->busy=true;c->active=true;
    for(unsigned i=0;i<2;i++) {
        struct pm_capture_stream *s=&c->streams[node*2+i];
        if(!pm_counter_charge(c->result,&c->files,1)) {c->busy=false;return false;}
        int fd;PM_CAPTURE_CALL(c,fd,c->ops->create(c->context,(unsigned)node*2+i));
        if(fd>=0&&fd<64) {
            for(size_t j=0;j<node*2+i;j++) if(c->streams[j].open&&!c->streams[j].closed&&c->streams[j].fd==fd) {
                c->result->uncertain=true;c->busy=false;return pm_capture_bad(c,"CAPTURE_DUP_HANDLE");
            }
            s->fd=fd;s->open=true;pm_sha_init(&s->hash);
        }
        if(fd>=64) c->result->uncertain=true;
        if(!pm_pending(c->result)||fd<0||fd>=64) {c->busy=false;return pm_capture_bad(c,"CAPTURE_CREATE");}
    }
    c->busy=false;return pm_capture_guard_impl(c);
}
static bool pm_capture_frame_impl(struct pm_capture *c,uint64_t sequence,unsigned stream,
    const unsigned char *bytes,size_t n,bool eof,bool truncated) {
    if(!c||!c->active||c->busy||c->sealing||c->finished) return c?pm_capture_bad(c,"CAPTURE_FRAME_STATE"):false;
    if(!pm_capture_guard_impl(c)||!pm_counter_charge(c->result,&c->events,1)) return false;
    if(stream>1||sequence!=c->sequence||c->sequence==UINT64_MAX||n>65536||(!bytes&&n)||
        (!n&&!eof)||truncated) return pm_capture_bad(c,"CAPTURE_FRAME");
    struct pm_capture_stream *s=&c->streams[c->children*2+stream];uint64_t next;
    if(!s->open||s->closed||s->eof||!pm_add_u64(s->bytes,n,&next)||next>(stream?PM_C_STDERR:PM_C_STDOUT))
        return pm_capture_bad(c,"CAPTURE_STREAM_CAP_STATE");
    if(!pm_counter_charge(c->result,&c->raw,n)||!pm_counter_charge(c->result,&c->storage,n)) return false;
    c->sequence++;s->bytes=next;c->busy=true;
    if(n) {
        if(!pm_sha_update(&s->hash,bytes,n)) {c->busy=false;return pm_capture_bad(c,"CAPTURE_WRITE");}
        ssize_t wrote;PM_CAPTURE_CALL(c,wrote,c->ops->write(c->context,s->fd,bytes,n));
        if(wrote!=(ssize_t)n||
            !pm_pending(c->result)) {c->busy=false;return pm_capture_bad(c,"CAPTURE_WRITE");}
    }
    s->eof=eof;c->busy=false;
    c->result->stdout_bytes=c->streams[c->children*2].bytes;
    c->result->stderr_bytes=c->streams[c->children*2+1].bytes;
    return pm_capture_guard_impl(c);
}
bool pm_capture_same(const struct pm_capture_receipt *a,const struct pm_capture_receipt *b) {
    return a->bytes==b->bytes&&!memcmp(a->digest,b->digest,32);
}
static bool pm_capture_merge_launch_impl(struct pm_capture *c,const struct pm_launch_report *launch) {
    if(!c->started||!launch) return pm_capture_bad(c,"CAPTURE_MERGE_STATE");
    if(launch) {c->result->consumed|=launch->consumed;c->result->uncertain|=launch->uncertain;
        c->result->reaped|=launch->reaped;c->result->wait_status=launch->cleanup_status;}
    if(c->result->complete&&c->result->uncertain) return pm_capture_bad(c,"CAPTURE_LATE_UNCERTAINTY");
    return true;
}
static bool pm_capture_end_impl(struct pm_capture *c,const struct pm_launch_report *launch) {
    if(!c||!c->active||c->busy||c->sealing) return c?pm_capture_bad(c,"CAPTURE_END_STATE"):false;
    /* Late observations after cleanup use the separate merge-only operation. */
    if(launch) (void)pm_capture_merge_launch_impl(c,launch);
    if(!pm_pending(c->result)) return false;
    if(!launch||launch->disposition!=PM_L_EXIT_ZERO||!launch->reaped||!launch->closed||launch->uncertain||
        !launch->consumed||!launch->exec_confirmed||launch->code||launch->signal||launch->exec_error) {
        return pm_capture_bad(c,"CAPTURE_LAUNCH");
    }
    c->result->consumed|=launch->consumed;c->result->reaped=true;c->result->wait_status=launch->cleanup_status;
    if(!pm_capture_guard_impl(c)) return false;
    c->busy=true;
    for(unsigned i=0;i<2;i++) {
        struct pm_capture_stream *s=&c->streams[c->children*2+i];
        if(!s->open||s->closed||!s->eof) {c->busy=false;return pm_capture_bad(c,"CAPTURE_MISSING_EOF");}
        s->receipt.bytes=s->bytes;pm_sha_finish(&s->hash,s->receipt.digest);
        int rc;PM_CAPTURE_CALL(c,rc,c->ops->sync(c->context,s->fd));
        if(rc!=0||!pm_pending(c->result)) {c->busy=false;return pm_capture_bad(c,"CAPTURE_FSYNC");}
        s->closed=true;
        PM_CAPTURE_CALL(c,rc,c->ops->close(c->context,s->fd));
        if(rc) c->result->uncertain=true;
        if(rc||!pm_pending(c->result)) {c->busy=false;return pm_capture_bad(c,"CAPTURE_CLOSE");}
        struct pm_capture_receipt got={0};
        ssize_t size;PM_CAPTURE_CALL(c,size,c->ops->readback(c->context,(unsigned)c->children*2+i,&got));
        if(size!=(ssize_t)sizeof(got)||
            !pm_pending(c->result)||!pm_capture_same(&got,&s->receipt)) {c->busy=false;return pm_capture_bad(c,"CAPTURE_READBACK_HASH");}
    }
    const struct pm_graph_candidate *candidate=c->graph->nodes[c->children].candidate;
    int decoded=-1;
    if(candidate&&candidate->elf) PM_CAPTURE_CALL(c,decoded,c->ops->decode(c->context,c->children,
        &c->streams[c->children*2].receipt,candidate->elf));
    if(decoded!=0||!pm_pending(c->result)) {
        c->busy=false;return pm_capture_bad(c,"CAPTURE_DECODE");
    }
    c->children++;c->active=false;c->busy=false;return pm_capture_guard_impl(c);
}
/* Canonical binary manifest: explicit little-endian fields, no C padding,
 * addresses, unbounded prose or target-derived executable text. A sealed
 * manifest describes retained evidence, NEVER an already-published success. */
bool pm_capture_manifest_bytes(struct pm_capture *c,const void *p,size_t n) {
    if(c->manifest_size>sizeof(c->manifest)||(!p&&n)||n>sizeof(c->manifest)-c->manifest_size||
        !pm_counter_charge(c->result,&c->metadata,n)||
        !pm_counter_charge(c->result,&c->storage,n)) return pm_capture_bad(c,"CAPTURE_MANIFEST_CAP");
    memcpy(c->manifest+c->manifest_size,p,n);c->manifest_size+=n;return true;
}
bool pm_capture_manifest_u64(struct pm_capture *c,uint64_t v) {
    unsigned char b[8];for(unsigned i=0;i<8;i++) b[i]=(unsigned char)(v>>(8*i));
    return pm_capture_manifest_bytes(c,b,8);
}
static bool pm_capture_finish_impl(struct pm_capture *c,struct pm_capture_receipt *out) {
    if(!c||!c->started||!pm_pending(c->result)||!c->graph||c->busy||c->active||c->sealing||c->finished||c->seal_attempted||
        !out||out==&c->seal||c->children!=c->graph->node_count)
        return c?pm_capture_bad(c,"CAPTURE_FINISH_STATE"):false;
    if(!pm_capture_guard_impl(c)) return false;
    c->sealing=true;c->busy=true;c->seal_attempted=true;
    int rc;PM_CAPTURE_CALL(c,rc,c->ops->final_targets(c->context,c->graph));
    if(rc!=0||!pm_pending(c->result)) {
        c->busy=false;return pm_capture_bad(c,"CAPTURE_FINAL_TARGETS");
    }
    const char tag[]="AGE30-PYMETA-RETAINED-v1\n";
    bool ok=pm_capture_manifest_bytes(c,tag,sizeof(tag)-1)&&
        pm_capture_manifest_bytes(c,PM_CONTRACT,64)&&pm_capture_manifest_bytes(c,PM_ALLOWANCE,64)&&
        pm_capture_manifest_bytes(c,PM_CLAIM,sizeof(PM_CLAIM)-1)&&
        pm_capture_manifest_u64(c,c->children)&&pm_capture_manifest_u64(c,c->raw.used);
    for(size_t i=0;ok&&i<c->children*2;i++) ok=pm_capture_manifest_u64(c,c->streams[i].receipt.bytes)&&
        pm_capture_manifest_bytes(c,c->streams[i].receipt.digest,32);
    if(!ok||!pm_capture_guard_impl(c)||!pm_counter_charge(c->result,&c->files,1)) {c->busy=false;return false;}
    struct pm_sha256 hash;pm_sha_init(&hash);
    if(!pm_sha_update(&hash,c->manifest,c->manifest_size)) {c->busy=false;return pm_capture_bad(c,"CAPTURE_MANIFEST_HASH");}
    c->seal.bytes=c->manifest_size;pm_sha_finish(&hash,c->seal.digest);
    int fd;PM_CAPTURE_CALL(c,fd,c->ops->create(c->context,PM_C_RECORDS));
    if(fd>=0&&fd<64) {c->manifest_fd=fd;c->manifest_open=true;}
    if(fd>=64) c->result->uncertain=true;
    if(fd<0||fd>=64||!pm_pending(c->result)) {c->busy=false;return pm_capture_bad(c,"CAPTURE_MANIFEST_CREATE");}
    ssize_t size;PM_CAPTURE_CALL(c,size,c->ops->write(c->context,fd,c->manifest,c->manifest_size));
    if(size!=(ssize_t)c->manifest_size||!pm_pending(c->result)) {
        c->busy=false;return pm_capture_bad(c,"CAPTURE_MANIFEST_WRITE_SYNC");
    }
    PM_CAPTURE_CALL(c,rc,c->ops->sync(c->context,fd));
    if(rc!=0||!pm_pending(c->result)) {
        c->busy=false;return pm_capture_bad(c,"CAPTURE_MANIFEST_WRITE_SYNC");
    }
    c->manifest_open=false;
    PM_CAPTURE_CALL(c,rc,c->ops->close(c->context,fd));
    if(rc) c->result->uncertain=true;
    if(rc||!pm_pending(c->result)) {c->busy=false;return pm_capture_bad(c,"CAPTURE_MANIFEST_CLOSE");}
    struct pm_capture_receipt got={0};
    PM_CAPTURE_CALL(c,size,c->ops->readback(c->context,PM_C_RECORDS,&got));
    if(size!=(ssize_t)sizeof(got)||
        !pm_pending(c->result)||!pm_capture_same(&got,&c->seal)) {c->busy=false;return pm_capture_bad(c,"CAPTURE_MANIFEST_READBACK");}
    if(!pm_capture_guard_impl(c)) {c->busy=false;return false;}
    PM_CAPTURE_CALL(c,rc,c->ops->publish(c->context,c->seal.digest));c->published=rc==0;
    if(rc!=0&&rc!=1) c->result->uncertain=true;
    if(rc||!pm_pending(c->result)) {c->busy=false;return pm_capture_bad(c,"CAPTURE_RENAME_SYNC");}
    memset(&got,0,sizeof(got));
    PM_CAPTURE_CALL(c,size,c->ops->relay(c->context,&c->seal,&got));
    if(size!=(ssize_t)sizeof(got)||
        !pm_pending(c->result)||!pm_capture_same(&got,&c->seal)) {c->busy=false;return pm_capture_bad(c,"CAPTURE_RELAY");}
    /* A durable provisional seal may survive refusal/crash. Never adopt it. */
    if(!pm_capture_guard_impl(c)||c->result->uncertain) {c->busy=false;return pm_capture_bad(c,"CAPTURE_UNCERTAIN");}
    c->busy=false;c->finished=true;*out=c->seal;c->result->complete=true;
    return true; /* status UNKNOWN and all four qualifying flags stay false */
}
static bool pm_capture_cleanup_impl(struct pm_capture *c) {
    if(!c||!c->started||c->busy) return c?pm_capture_bad(c,"CAPTURE_CLEANUP_STATE"):false;
    if(c->cleanup_attempted) return !c->result->uncertain;
    c->cleanup_attempted=true;c->busy=true;bool ok=true;
    for(size_t i=0;i<PM_C_RECORDS;i++) if(c->streams[i].open&&!c->streams[i].closed) {
        c->streams[i].closed=true;
        int rc;PM_CAPTURE_CALL(c,rc,c->ops->close(c->context,c->streams[i].fd));
        if(rc!=0) ok=false;
    }
    if(c->manifest_open) {
        c->manifest_open=false;int rc;PM_CAPTURE_CALL(c,rc,c->ops->close(c->context,c->manifest_fd));
        if(rc!=0) ok=false;
    }
    c->busy=false;
    if(!ok) {c->result->uncertain=true;return pm_capture_bad(c,"CAPTURE_CLEANUP_UNCERTAIN");}
    return true;
}
/* Public entry points: no callback is reachable until the lifecycle lock is
 * held. Impl helpers are internal; production has no dispatcher to them. */
bool pm_capture_guard(struct pm_capture *c) {
    if(!pm_capture_enter(c,c?c->result:NULL,false)) return false;
    return pm_capture_leave(c,pm_capture_guard_impl(c));
}
bool pm_capture_init(struct pm_capture *c,struct pm_result *r,const struct pm_capture_ops *ops,
    void *context,const struct pm_graph *graph,uint64_t start,uint64_t retained) {
    if(!pm_capture_enter(c,r,false)) return false;
    return pm_capture_leave(c,pm_capture_init_impl(c,r,ops,context,graph,start,retained));
}
bool pm_capture_begin(struct pm_capture *c,size_t node) {
    if(!pm_capture_enter(c,c?c->result:NULL,false)) return false;
    return pm_capture_leave(c,pm_capture_begin_impl(c,node));
}
bool pm_capture_frame(struct pm_capture *c,uint64_t sequence,unsigned stream,
    const unsigned char *bytes,size_t n,bool eof,bool truncated) {
    if(!pm_capture_enter(c,c?c->result:NULL,false)) return false;
    return pm_capture_leave(c,pm_capture_frame_impl(c,sequence,stream,bytes,n,eof,truncated));
}
bool pm_capture_end(struct pm_capture *c,const struct pm_launch_report *launch) {
    if(!pm_capture_enter(c,c?c->result:NULL,false)) return false;
    return pm_capture_leave(c,pm_capture_end_impl(c,launch));
}
bool pm_capture_finish(struct pm_capture *c,struct pm_capture_receipt *out) {
    if(!pm_capture_enter(c,c?c->result:NULL,false)) return false;
    return pm_capture_leave(c,pm_capture_finish_impl(c,out));
}
bool pm_capture_merge_launch(struct pm_capture *c,const struct pm_launch_report *launch) {
    if(!pm_capture_enter(c,c?c->result:NULL,true)) return false;
    return pm_capture_leave(c,pm_capture_merge_launch_impl(c,launch));
}
bool pm_capture_cleanup_once(struct pm_capture *c) {
    if(!pm_capture_enter(c,c?c->result:NULL,true)) return false;
    return pm_capture_leave(c,pm_capture_cleanup_impl(c));
}
#undef PM_CAPTURE_CALL

/* Pure GNU readelf --wide -h -l -d byte grammar, profile RD1. No adapters.
 * The captured buffer is immutable and outlives every emitted borrowed span.
 * Only the documented C-locale ELF64/x86-64 presentation is accepted. Tool/
 * GNU-version compatibility is UNVERIFIED; this is not a native join. */
#define PM_RD_BYTES PM_MIB
#define PM_RD_LINE 8192U
#define PM_RD_LINES 2048U
#define PM_RD_RECORDS 2048U
#define PM_RD_TOKENS 16384U
#define PM_RD_TOKEN 4096U
#define PM_RD_NAMES 1024U
#define PM_RD_NAME_BYTES 65536U
enum pm_rd_kind {PM_RD_EXEC,PM_RD_DYN,PM_RD_PIE};
struct pm_rd_state {
    bool started,busy;
    struct pm_counter bytes,lines,records,tokens,names,name_bytes;
};
struct pm_rd_parser {
    struct pm_result *result;struct pm_rd_state *state;
    enum pm_rd_kind kind;
    const char *bytes;size_t size,at;
    struct pm_elf_rendered view;struct pm_elf facts;
    struct pm_sha256 maps;bool mapped;
};
static bool pm_rd_bad(struct pm_rd_parser *p,const char *why) {
    return pm_fail_code(p->result,PM_ERROR_RENDERED,why);
}
static struct pm_elf_text pm_rd_text(const char *s) {return (struct pm_elf_text){s,strlen(s)};}
static bool pm_rd_charge(struct pm_rd_parser *p,struct pm_counter *counter,uint64_t n) {
    return pm_counter_charge(p->result,counter,n);
}
/* Parsing may inspect a bounded token; no model field is assigned until its
 * token/name/record charges have succeeded. Failed charges are never reset. */
static bool pm_rd_token(struct pm_rd_parser *p,struct pm_elf_text t) {
    return t.size<=PM_RD_TOKEN&&pm_rd_charge(p,&p->state->tokens,1);
}
static bool pm_rd_name(struct pm_rd_parser *p,struct pm_elf_text t,bool path) {
    return pm_rd_token(p,t)&&pm_rd_charge(p,&p->state->names,1)&&
        pm_rd_charge(p,&p->state->name_bytes,t.size)&&
        (path?pm_elf_interp_name(t.data,t.size):pm_elf_basename(t.data,t.size));
}
static bool pm_rd_number(struct pm_elf_text t,unsigned base,unsigned width,uint64_t *out) {
    size_t at=0;uint64_t value=0;
    if(base==16) {if(t.size<3||t.data[0]!='0'||t.data[1]!='x') return false;at=2;}
    size_t digits=t.size-at;
    if(!digits||digits>(base==16?16U:20U)) return false;
    for(size_t i=at;i<t.size;i++) {
        unsigned char c=(unsigned char)t.data[i];unsigned d;
        if(c>='0'&&c<='9') d=c-'0';else if(base==16&&c>='a'&&c<='f') d=c-'a'+10;else return false;
        if(d>=base||!pm_mul_u64(value,base,&value)||!pm_add_u64(value,d,&value)) return false;
    }
    uint64_t copy=value;size_t canonical=1;while(copy>=base) {copy/=base;canonical++;}
    if(canonical<width) canonical=width;
    if(digits!=canonical) return false;
    *out=value;return true;
}
static bool pm_rd_numeric(struct pm_rd_parser *p,struct pm_elf_text t,unsigned base,unsigned width,uint64_t *v) {
    return pm_rd_token(p,t)&&pm_rd_number(t,base,width,v);
}
static bool pm_rd_line(struct pm_rd_parser *p,struct pm_elf_text *line) {
    if(!pm_rd_charge(p,&p->state->lines,1)) return false;
    size_t start=p->at;
    while(p->at<p->size&&p->bytes[p->at]!='\n'&&p->at-start<=PM_RD_LINE) p->at++;
    if(p->at==p->size||p->at-start>PM_RD_LINE) return pm_rd_bad(p,"READELF_LINE_OR_EOF");
    *line=(struct pm_elf_text){p->bytes+start,p->at-start};p->at++;return true;
}
static bool pm_rd_literal(struct pm_rd_parser *p,const char *s) {
    struct pm_elf_text line;return pm_rd_line(p,&line)&&pm_elf_text_equal(line,s);
}
static bool pm_rd_slice(struct pm_elf_text line,const char *prefix,const char *suffix,struct pm_elf_text *out) {
    size_t a=strlen(prefix),b=strlen(suffix);
    if(a>line.size||b>line.size-a||memcmp(line.data,prefix,a)||
        (b&&memcmp(line.data+line.size-b,suffix,b))) return false;
    *out=(struct pm_elf_text){line.data+a,line.size-a-b};return true;
}
static bool pm_rd_field(struct pm_rd_parser *p,size_t field,const char *prefix,const char *suffix,
    unsigned base,uint64_t *number) {
    struct pm_elf_text line,t;
    if(!pm_rd_line(p,&line)||!pm_rd_slice(line,prefix,suffix,&t)||
        !pm_rd_charge(p,&p->state->records,1)) return false;
    if(base?!pm_rd_numeric(p,t,base,1,number):!pm_rd_token(p,t)) return false;
    p->view.header[field]=t;return true;
}
static bool pm_rd_header(struct pm_rd_parser *p,enum pm_rd_kind kind) {
    struct pm_elf *e=&p->facts;uint64_t n[11]={0};struct pm_elf_text line,t;
    if(!pm_rd_literal(p,"ELF Header:")||!pm_rd_line(p,&line)||
        !pm_rd_slice(line,"  Magic:   "," ",&t)||t.size!=47||!pm_rd_token(p,t)||
        !pm_rd_charge(p,&p->state->records,1)) return false;
    for(unsigned i=0;i<16;i++) {
        unsigned value=0;
        for(unsigned j=0;j<2;j++) {
            char c=t.data[i*3+j];unsigned d;
            if(c>='0'&&c<='9') d=(unsigned)(c-'0');else if(c>='a'&&c<='f') d=(unsigned)(c-'a'+10);else return false;
            value=value*16+d;
        }
        if(i<15&&t.data[i*3+2]!=' ') return false;
        e->ident[i]=(unsigned char)value;
    }
    static const unsigned char ident[]={0x7f,'E','L','F',2,1,1};
    if(memcmp(e->ident,ident,7)||(e->ident[7]!=0&&e->ident[7]!=3)) return false;
    for(unsigned i=8;i<16;i++) if(e->ident[i]) return false;
    p->view.header[PM_E_IDENT]=t;
    const char *prefix[]={"  Class:                             ","  Data:                              ",
        "  Version:                           ","  OS/ABI:                            ",
        "  ABI Version:                       ","  Type:                              ",
        "  Machine:                           "};
    const char *value[]={"ELF64","2's complement, little endian","1 (current)",
        e->ident[7]?"UNIX - GNU":"UNIX - System V","0",
        kind==PM_RD_EXEC?"EXEC (Executable file)":(kind==PM_RD_DYN?"DYN (Shared object file)":"DYN (Position-Independent Executable file)"),
        "Advanced Micro Devices X86-64"};
    for(size_t i=0;i<7;i++) {
        if(!pm_rd_field(p,PM_E_CLASS+i,prefix[i],"",0,NULL)||
            !pm_elf_text_equal(p->view.header[PM_E_CLASS+i],value[i])) return false;
    }
    p->view.header[PM_E_IDENTVER]=pm_rd_text("1");
    p->view.header[PM_E_TYPE]=pm_rd_text(kind==PM_RD_EXEC?"EXEC":"DYN");
    const char *numeric_prefix[]={"  Version:                           ","  Entry point address:               ",
        "  Start of program headers:          ","  Start of section headers:          ",
        "  Flags:                             ","  Size of this header:               ",
        "  Size of program headers:           ","  Number of program headers:         ",
        "  Size of section headers:           ","  Number of section headers:         ",
        "  Section header string table index: "};
    const char *suffix[]={"",""," (bytes into file)"," (bytes into file)",""," (bytes)"," (bytes)",""," (bytes)","",""};
    for(size_t i=0;i<11;i++) if(!pm_rd_field(p,PM_E_VERSION+i,numeric_prefix[i],suffix[i],
        (i==0||i==1||i==4)?16:10,&n[i])) return false;
    uint64_t phbytes,shbytes;
    if(n[0]!=1||n[4]||n[5]!=64||n[7]>PM_ELF_PH||n[9]>=0xff00||
        !pm_mul_u64(n[6],n[7],&phbytes)||!pm_mul_u64(n[8],n[9],&shbytes)||
        !pm_elf_range(n[2],phbytes,UINT64_MAX)||!pm_elf_range(n[3],shbytes,UINT64_MAX)||
        pm_elf_overlap(n[2],phbytes,n[3],shbytes)||
        (n[7]?(n[6]!=56||n[2]<64||n[2]%8):(n[2]||(n[6]&&n[6]!=56)))||
        (n[9]?(n[8]!=64||n[3]<64||n[3]%8||n[10]>=n[9]):(n[3]||n[10]||(n[8]&&n[8]!=64)))) return false;
    e->type=kind==PM_RD_EXEC?2:3;e->machine=62;e->version=1;e->entry=n[1];e->phoff=n[2];e->shoff=n[3];
    e->ehsize=64;e->phentsize=(uint16_t)n[6];e->phnum=(uint16_t)n[7];e->shentsize=(uint16_t)n[8];
    e->shnum=(uint16_t)n[9];e->shstr=(uint16_t)n[10];e->size=UINT64_MAX;
    p->view.header_count=1;return true;
}
static bool pm_rd_take(struct pm_elf_text *line,size_t n,struct pm_elf_text *out) {
    if(n>line->size) return false;
    *out=(struct pm_elf_text){line->data,n};line->data+=n;line->size-=n;return true;
}
static bool pm_rd_spaces(struct pm_elf_text *line,size_t n) {
    if(n>line->size) return false;
    for(size_t i=0;i<n;i++) if(line->data[i]!=' ') return false;
    line->data+=n;line->size-=n;return true;
}
static bool pm_rd_word(struct pm_elf_text *line,struct pm_elf_text *out) {
    size_t n=0;while(n<line->size&&line->data[n]!=' ') n++;
    return n&&pm_rd_take(line,n,out);
}
static bool pm_rd_programs(struct pm_rd_parser *p) {
    struct pm_elf *e=&p->facts;
    if(!pm_rd_literal(p,"")) return false;
    if(!e->phnum) return e->type==2&&pm_rd_literal(p,"There are no program headers in this file.");
    if(!pm_rd_literal(p,"Program Headers:")||!pm_rd_literal(p,
        "  Type           Offset   VirtAddr           PhysAddr           FileSiz  MemSiz   Flg Align")||
        !pm_rd_charge(p,&p->state->records,e->phnum)) return false;
    static const uint32_t types[]={0,1,2,3,4,6,7,0x6474e550,0x6474e551,0x6474e552,0x6474e553};
    for(size_t i=0;i<e->phnum;i++) {
        struct pm_elf_text line,name,field;struct pm_elf_ph *ph=&e->ph[i];uint64_t nums[6];
        if(!pm_rd_line(p,&line)||!pm_rd_spaces(&line,2)||!pm_rd_take(&line,14,&field)||
            !pm_rd_spaces(&line,1)) return false;
        name=field;while(name.size&&name.data[name.size-1]==' ') name.size--;
        bool found=false;
        for(size_t j=0;j<sizeof(types)/sizeof(types[0]);j++) if(pm_elf_text_equal(name,pm_elf_ph_name(types[j]))) {
            ph->type=types[j];found=true;break;
        }
        if(!found||!pm_rd_token(p,name)) return false;
        p->view.program[i][0]=name;
        for(size_t j=0;j<5;j++) {
            if(!pm_rd_word(&line,&field)||!pm_rd_numeric(p,field,16,(j==1||j==2)?16:6,&nums[j])||
                !pm_rd_spaces(&line,1)) return false;
            p->view.program[i][j+2]=field;
        }
        if(!pm_rd_take(&line,3,&field)||!pm_rd_token(p,field)||!pm_rd_spaces(&line,1)||
            (field.data[0]!='R'&&field.data[0]!=' ')||(field.data[1]!='W'&&field.data[1]!=' ')||
            (field.data[2]!='E'&&field.data[2]!=' ')) return false;
        ph->flags=(field.data[0]=='R'?4U:0U)|(field.data[1]=='W'?2U:0U)|(field.data[2]=='E'?1U:0U);
        p->view.program[i][1]=field;
        if(pm_elf_text_equal(line,"0")) nums[5]=0;
        else if(!pm_rd_numeric(p,line,16,1,&nums[5])||!nums[5]) return false;
        if(pm_elf_text_equal(line,"0")&&!pm_rd_token(p,line)) return false;
        p->view.program[i][7]=line; /* zero is decimal0, matching GNU %#lx */
        ph->offset=nums[0];ph->va=nums[1];ph->pa=nums[2];ph->filesz=nums[3];ph->memsz=nums[4];ph->align=nums[5];
        if(!pm_elf_range(ph->offset,ph->filesz,UINT64_MAX)||!pm_elf_range(ph->va,ph->memsz,UINT64_MAX)||
            !pm_elf_range(ph->pa,ph->memsz,UINT64_MAX)||
            (ph->align>1&&((ph->align&(ph->align-1))||ph->va%ph->align!=ph->offset%ph->align))||
            ((ph->type==1||ph->type==2||ph->type==3)&&ph->filesz>ph->memsz)) return false;
        for(size_t j=0;j<i;j++) {
            const struct pm_elf_ph *a=&e->ph[j];
            if(a->type==ph->type&&((ph->type!=1&&ph->type!=4&&ph->type!=0)||
                (a->flags==ph->flags&&a->offset==ph->offset&&a->va==ph->va&&a->pa==ph->pa&&
                 a->filesz==ph->filesz&&a->memsz==ph->memsz&&a->align==ph->align))) return false;
        }
        if(ph->type==2) e->has_dynamic=true;
        if(ph->type==3) {
            if(!pm_rd_line(p,&line)||!pm_rd_slice(line,"      [Requesting program interpreter: ","]",&field)||
                !pm_rd_charge(p,&p->state->records,1)||!pm_rd_name(p,field,true)||ph->filesz!=field.size+1) return false;
            memcpy(e->interp,field.data,field.size);e->interp[field.size]=0;e->has_interp=true;
            p->view.interp=field;p->view.interp_count=1;
        }
    }
    p->view.program_count=e->phnum;
    return e->has_dynamic||(!e->has_interp&&e->type==2);
}
static bool pm_rd_hash_u64(struct pm_sha256 *hash,uint64_t v) {
    unsigned char b[8];for(unsigned i=0;i<8;i++) b[i]=(unsigned char)(v>>(8*i));
    return pm_sha_update(hash,b,8);
}
static bool pm_rd_hash_text(struct pm_sha256 *hash,struct pm_elf_text text) {
    return pm_rd_hash_u64(hash,text.size)&&pm_sha_update(hash,(const unsigned char *)text.data,text.size);
}
/* The auxiliary mapping is syntax-checked and digest-bound, never interpreted
 * as dependency or filesystem authority. Repeated names across rows are legal;
 * repeated names in one row and repeated/reordered indices are not. */
static bool pm_rd_mapping(struct pm_rd_parser *p) {
    if(!p->facts.phnum||!p->facts.shstr) return true;
    if(!pm_rd_literal(p,"")||!pm_rd_literal(p," Section to Segment mapping:")||
        !pm_rd_literal(p,"  Segment Sections...")||!pm_rd_charge(p,&p->state->records,p->facts.phnum)) return false;
    p->mapped=true;
    for(size_t i=0;i<p->facts.phnum;i++) {
        struct pm_elf_text line,index,names[256];uint64_t value;size_t count=0;
        if(!pm_rd_line(p,&line)||!pm_rd_spaces(&line,3)||!pm_rd_word(&line,&index)||
            !pm_rd_numeric(p,index,10,2,&value)||value!=i||!pm_rd_spaces(&line,5)) return false;
        while(line.size) {
            struct pm_elf_text name;
            if(count==256||count+1>=p->facts.shnum||!pm_rd_word(&line,&name)||
                !pm_rd_spaces(&line,1)||!pm_rd_name(p,name,false)) return false;
            for(size_t j=0;j<count;j++) if(names[j].size==name.size&&!memcmp(names[j].data,name.data,name.size)) return false;
            names[count++]=name;
        }
        if(!pm_rd_hash_u64(&p->maps,i)||!pm_rd_hash_u64(&p->maps,count)) return false;
        for(size_t j=0;j<count;j++) if(!pm_rd_hash_text(&p->maps,names[j])) return false;
    }
    return true;
}
static bool pm_rd_dynamic(struct pm_rd_parser *p) {
    struct pm_elf *e=&p->facts;struct pm_elf_text line,t,offset,count_text;uint64_t count;
    if(!pm_rd_literal(p,"")) return false;
    if(!e->has_dynamic) return pm_rd_literal(p,"There is no dynamic section in this file.");
    if(!pm_rd_line(p,&line)||!pm_rd_slice(line,"Dynamic section at offset ","",&t)||
        !pm_rd_word(&t,&offset)||!pm_rd_numeric(p,offset,16,1,&e->str_offset)||!e->str_offset||
        !pm_rd_slice(t," contains ","",&t)||!pm_rd_word(&t,&count_text)||
        !pm_rd_numeric(p,count_text,10,1,&count)||!count||count>PM_ELF_DYN||
        !pm_elf_text_equal(t,count==1?" entry:":" entries:")||
        !pm_rd_literal(p,"  Tag        Type                         Name/Value")||
        !pm_rd_charge(p,&p->state->records,count)) return false;
    size_t segment=0;while(segment<e->phnum&&e->ph[segment].type!=2) segment++;
    if(segment==e->phnum||e->str_offset!=e->ph[segment].offset||
        e->ph[segment].filesz%16||count>e->ph[segment].filesz/16) return false;
    p->view.dynamic_offset=offset;p->view.dynamic_table_count=1;
    static const uint64_t tags[]={0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,17,18,19,20,21,23,24,25,26,27,28,30,32,33,35,36,37,
        0x6ffffef5,0x6ffffff0,0x6ffffff9,0x6ffffffa,0x6ffffffb,0x6ffffffc,0x6ffffffd,0x6ffffffe,0x6fffffff};
    for(size_t i=0;i<count;i++) {
        struct pm_elf_render_dyn *d=&p->view.dynamic[i];uint64_t tag,value=0;struct pm_elf_text tag_text,name,body;
        if(!pm_rd_line(p,&line)||!pm_rd_spaces(&line,1)||!pm_rd_word(&line,&tag_text)||
            !pm_rd_numeric(p,tag_text,16,16,&tag)||!pm_rd_spaces(&line,1)||!line.size||line.data[0]!='(') return false;
        line.data++;line.size--;size_t n=0;while(n<line.size&&line.data[n]!=')') n++;
        if(n==line.size||!pm_rd_take(&line,n,&name)||!pm_rd_token(p,name)) return false;
        line.data++;line.size--;
        bool found=false;for(size_t j=0;j<sizeof(tags)/sizeof(tags[0]);j++) if(tags[j]==tag) {
            found=pm_elf_text_equal(name,pm_elf_dyn_name(tag));break;
        }
        if(!found||name.size>19||!pm_rd_spaces(&line,19-name.size)) return false;
        for(size_t j=0;j<i;j++) if(tag!=1&&e->dyn[j].tag==tag) return false;
        if((tag==0)!=(i+1==count)) return false;
        if(tag==1||tag==14) {
            if(!pm_rd_slice(line,tag==1?"Shared library: [":"Library soname: [","]",&body)||!pm_rd_name(p,body,false)) return false;
            if(tag==1) {
                if(e->needed_count==PM_ELF_NAMES) return false;
                memcpy(e->needed[e->needed_count],body.data,body.size);e->needed[e->needed_count++][body.size]=0;
            } else {memcpy(e->soname,body.data,body.size);e->soname[body.size]=0;e->has_soname=true;}
            d->string=body;
        } else if(tag==20||tag==30||tag==0x6ffffffb) {
            const char *rendered[4],*canonical[4];size_t variants;
            if(tag==20) {rendered[0]="RELA";rendered[1]="REL";canonical[0]="7";canonical[1]="17";variants=2;}
            else if(tag==30) {rendered[0]="";rendered[1]="BIND_NOW";rendered[2]="STATIC_TLS";rendered[3]="BIND_NOW STATIC_TLS";
                canonical[0]="0";canonical[1]="8";canonical[2]="16";canonical[3]="24";variants=4;}
            else {rendered[0]="Flags: None";rendered[1]="Flags: NOW";rendered[2]="Flags: PIE";rendered[3]="Flags: NOW PIE";
                canonical[0]="0";canonical[1]="1";canonical[2]="134217728";canonical[3]="134217729";variants=4;}
            bool matched=false;
            for(size_t j=0;j<variants;j++) if(pm_elf_text_equal(line,rendered[j])) {
                if(!pm_rd_token(p,line)||!pm_rd_number(pm_rd_text(canonical[j]),10,1,&value)) return false;
                d->value=pm_rd_text(canonical[j]);matched=true;break;
            }
            if(!matched) return false;
        } else {
            bool bytes=tag==2||tag==8||tag==9||tag==10||tag==11||tag==18||tag==19||tag==27||tag==28||tag==33||tag==35||tag==37;
            bool decimal=bytes||tag==0x6ffffff9||tag==0x6ffffffa||tag==0x6ffffffd||tag==0x6fffffff;
            if(!pm_rd_slice(line,"",bytes?" (bytes)":"",&body)||!pm_rd_numeric(p,body,decimal?10:16,1,&value)||
                ((tag==0||tag==21||tag==24)&&value)||(tag==11&&value!=24)) return false;
            d->value=body;
        }
        d->tag=name;e->dyn[e->dyn_count++]=(struct pm_elf_dyn){tag,value};
    }
    p->view.dynamic_count=e->dyn_count;
    uint64_t strtab,strsz,flags=0;
    (void)pm_elf_find(e,0x6ffffffb,&flags);
    return pm_elf_find(e,5,&strtab)&&pm_elf_find(e,10,&strsz)&&strsz>0&&
        ((flags&UINT64_C(0x08000000))!=0)==(p->kind==PM_RD_PIE);
}
static bool pm_rd_canonical(struct pm_rd_parser *p,enum pm_rd_kind kind,unsigned char digest[32]) {
    struct pm_sha256 hash;unsigned char maps[32];pm_sha_init(&hash);pm_sha_finish(&p->maps,maps);
    if(!pm_rd_hash_text(&hash,pm_rd_text("AGE30-READELF-RD1"))||!pm_rd_hash_u64(&hash,(unsigned)kind)||
        !pm_rd_hash_u64(&hash,p->view.header_count)||!pm_rd_hash_u64(&hash,p->view.program_count)||
        !pm_rd_hash_u64(&hash,p->view.dynamic_count)||!pm_rd_hash_u64(&hash,p->view.interp_count)||
        !pm_rd_hash_u64(&hash,p->view.dynamic_table_count)) return false;
    for(size_t i=0;i<PM_E_HEADER_FIELDS;i++) if(!pm_rd_hash_text(&hash,p->view.header[i])) return false;
    for(size_t i=0;i<p->view.program_count;i++) for(size_t j=0;j<8;j++) if(!pm_rd_hash_text(&hash,p->view.program[i][j])) return false;
    if(!pm_rd_hash_text(&hash,p->view.interp)||!pm_rd_hash_text(&hash,p->view.dynamic_offset)) return false;
    for(size_t i=0;i<p->view.dynamic_count;i++) if(!pm_rd_hash_text(&hash,p->view.dynamic[i].tag)||
        !pm_rd_hash_text(&hash,p->view.dynamic[i].value)||!pm_rd_hash_text(&hash,p->view.dynamic[i].string)) return false;
    if(!pm_rd_hash_u64(&hash,p->mapped)||!pm_sha_update(&hash,maps,32)) return false;
    pm_sha_finish(&hash,digest);return true;
}
static bool pm_rd_overlaps(const void *a,size_t an,const void *b,size_t bn) {
    uintptr_t x=(uintptr_t)a,y=(uintptr_t)b;
    if(an>UINTPTR_MAX-x||bn>UINTPTR_MAX-y) return true;
    return an&&bn&&x<y+bn&&y<x+an;
}
bool pm_readelf_decode(struct pm_result *result,struct pm_rd_state *state,const unsigned char *bytes,
    size_t size,enum pm_rd_kind kind,struct pm_elf_rendered *out,unsigned char digest[32]) {
    if(!result||!state) return false;
    /* All storage is separate. Borrowed input spans must never be overwritten
     * by result/state accounting or the final atomic output copies. */
    const void *objects[]={result,state,bytes,out,digest};const size_t sizes[]={sizeof(*result),sizeof(*state),size,sizeof(*out),32};
    if(!bytes||!size||!out||!digest||(unsigned)kind>(unsigned)PM_RD_PIE) return false;
    for(size_t i=0;i<5;i++) for(size_t j=i+1;j<5;j++) if(pm_rd_overlaps(objects[i],sizes[i],objects[j],sizes[j]))
        return false; /* no safe error write if result aliases input/output */
    if(!pm_pending(result)||state->started||state->busy) return pm_fail_code(result,PM_ERROR_STATE,"READELF_STATE");
    const struct pm_counter *fresh[]={&state->bytes,&state->lines,&state->records,&state->tokens,&state->names,&state->name_bytes};
    for(size_t i=0;i<sizeof(fresh)/sizeof(fresh[0]);i++) if(fresh[i]->used||fresh[i]->limit)
        return pm_fail_code(result,PM_ERROR_STATE,"READELF_FRESH_STATE");
    state->started=true;state->busy=true;
    state->bytes.limit=PM_RD_BYTES;state->lines.limit=PM_RD_LINES;state->records.limit=PM_RD_RECORDS;
    state->tokens.limit=PM_RD_TOKENS;state->names.limit=PM_RD_NAMES;state->name_bytes.limit=PM_RD_NAME_BYTES;
    struct pm_rd_parser p={.result=result,.state=state,.kind=kind,.bytes=(const char *)bytes,.size=size};unsigned char canonical[32];
    pm_sha_init(&p.maps);
    if(!pm_rd_charge(&p,&state->bytes,size)) goto refused;
    for(size_t i=0;i<size;i++) if(bytes[i]!='\n'&&(bytes[i]<32||bytes[i]>126)) {pm_rd_bad(&p,"READELF_ASCII");goto refused;}
    if(!pm_rd_header(&p,kind)||!pm_rd_programs(&p)||!pm_rd_mapping(&p)||!pm_rd_dynamic(&p)||p.at!=size) {
        pm_rd_bad(&p,"READELF_GRAMMAR");goto refused;
    }
    p.facts.parsed=true;
    if(!pm_elf_compare_records(result,&p.facts,&p.view)||!pm_rd_canonical(&p,kind,canonical)) goto refused;
    memcpy(out,&p.view,sizeof(*out));memcpy(digest,canonical,32);state->busy=false;return true;
refused:
    state->busy=false;return false;
}

/* RD2: pure retained evidence join. Presence bits describe supplied model
 * evidence, never authentication. No callbacks, borrowed receipt pointers or
 * native acquisition. Section membership is not represented by pm_elf: refuse
 * section tables rather than assert unproved GNU segment membership. */
enum pm_join_proof {PM_J_PLAN=1,PM_J_TARGET=2,PM_J_RAW=4,PM_J_DECODER=8,
    PM_J_CHILD=16,PM_J_TERMINAL=32,PM_J_STREAMS=64,PM_J_RETAINED=128};
#define PM_J_PROOFS UINT64_C(255)
struct pm_join_slot {
    uint64_t proofs,attempt,plan_identity,lifetime;
    size_t node;enum pm_rd_kind kind;
    struct pm_read_identity target;
    unsigned char plan_digest[32],raw_digest[32];
    struct pm_launch_child child;struct pm_launch_report launch;
    uint64_t total_start,child_start,observed;
    bool cancelled,uncertain;
    bool eof[2],truncated[2],closed[2],synced[2];
    struct pm_capture_receipt stream[2],readback[2];
};
struct pm_join_input {
    const struct pm_launch_plan *plan;
    struct pm_read_identity held;
    const unsigned char *raw,*stdout_bytes;size_t raw_size,stdout_size;
    const struct pm_elf *elf;const struct pm_elf_rendered *decoded;
    const struct pm_rd_state *decoder;
    enum pm_rd_kind kind;uint64_t lifetime;
    unsigned char raw_digest[32],decoded_digest[32];
    const struct pm_join_slot *slot;
};
struct pm_join_state {bool started,busy;};
struct pm_join_receipt {
    uint64_t proofs,attempt,plan_identity,node,lifetime,kind,raw_size,stdout_size;
    uint64_t total_start,child_start,observed,cpu_ns;
    struct pm_read_identity target;int64_t pid;int handle;
    unsigned char plan_digest[32],raw_digest[32],stdout_digest[32],decoded_digest[32],digest[32];
};
static bool pm_join_hash(const unsigned char *bytes,size_t n,unsigned char digest[32]) {
    struct pm_sha256 hash;pm_sha_init(&hash);
    if(!pm_sha_update(&hash,bytes,n)) return false;
    pm_sha_finish(&hash,digest);return true;
}
static bool pm_join_id(struct pm_sha256 *h,const struct pm_read_identity *id) {
    const uint64_t v[]={id->mount,id->device,id->inode,id->size,id->mode,id->uid,id->gid,id->nlink,
        (uint64_t)id->mtime_ns,(uint64_t)id->ctime_ns};
    for(size_t i=0;i<sizeof(v)/sizeof(v[0]);i++) if(!pm_rd_hash_u64(h,v[i])) return false;
    return true;
}
/* Semantic plan hash, no pointer addresses or padding. Pin/route provenance
 * remains external; required presence is validated by plan_valid. */
static bool pm_join_plan_digest(const struct pm_launch_plan *p,unsigned char digest[32]) {
    if(!pm_launch_plan_valid(p)) return false;
    struct pm_sha256 h;pm_sha_init(&h);
    if(!pm_rd_hash_text(&h,pm_rd_text("AGE30-RD2-PLAN"))||!pm_join_id(&h,&p->target)||
        !pm_sha_update(&h,p->digest,32)||!pm_rd_hash_text(&h,pm_rd_text(p->canonical))) return false;
    const uint64_t v[]={p->identity,p->node,p->argc,p->envc,p->map_count,p->bytes,p->parent_mask,
        (uint64_t)p->parent_ipc,(uint64_t)p->child_ipc,p->stdin_closed,p->trusted_writer,p->nofile,
        p->address_space,p->cpu_ns,p->child_ns,p->total_ns};
    for(size_t i=0;i<sizeof(v)/sizeof(v[0]);i++) if(!pm_rd_hash_u64(&h,v[i])) return false;
    if(!pm_rd_hash_text(&h,pm_rd_text(p->tool))||!pm_rd_hash_text(&h,pm_rd_text(p->cwd))) return false;
    for(size_t i=0;i<p->argc;i++) if(!pm_rd_hash_text(&h,pm_rd_text(p->argv[i]))) return false;
    for(size_t i=0;i<p->envc;i++) if(!pm_rd_hash_text(&h,pm_rd_text(p->envp[i]))) return false;
    for(size_t i=0;i<p->map_count;i++) if(!pm_rd_hash_u64(&h,(unsigned)p->maps[i].source)||
        !pm_rd_hash_u64(&h,(unsigned)p->maps[i].destination)||!pm_rd_hash_u64(&h,(unsigned)p->maps[i].access)) return false;
    pm_sha_finish(&h,digest);return true;
}
static bool pm_join_text_same(struct pm_elf_text a,struct pm_elf_text b) {
    /* Require the actual accepted view, including its retained-buffer lifetime,
     * not a text-equivalent copy referring to unrelated/freed backing storage. */
    return a.data==b.data&&a.size==b.size;
}
static bool pm_join_view_same(const struct pm_elf_rendered *a,const struct pm_elf_rendered *b) {
    if(a->header_count!=b->header_count||a->program_count!=b->program_count||a->dynamic_count!=b->dynamic_count||
        a->interp_count!=b->interp_count||a->dynamic_table_count!=b->dynamic_table_count||a->truncated||a->extra_records) return false;
    for(size_t i=0;i<PM_E_HEADER_FIELDS;i++) if(!pm_join_text_same(a->header[i],b->header[i])) return false;
    for(size_t i=0;i<b->program_count;i++) for(size_t j=0;j<8;j++) if(!pm_join_text_same(a->program[i][j],b->program[i][j])) return false;
    for(size_t i=0;i<b->dynamic_count;i++) if(!pm_join_text_same(a->dynamic[i].tag,b->dynamic[i].tag)||
        !pm_join_text_same(a->dynamic[i].value,b->dynamic[i].value)||!pm_join_text_same(a->dynamic[i].string,b->dynamic[i].string)) return false;
    return pm_join_text_same(a->interp,b->interp)&&pm_join_text_same(a->dynamic_offset,b->dynamic_offset);
}
static bool pm_join_raw_string(const struct pm_elf *e,const unsigned char *raw,uint64_t index,const char *name) {
    size_t n=strnlen(name,PM_ELF_NAME);
    return n<PM_ELF_NAME&&pm_elf_basename(name,n)&&index<e->str_size&&
        n<e->str_size-index&&!memcmp(raw+e->str_offset+index,name,n)&&raw[e->str_offset+index+n]==0;
}
static bool pm_join_raw(const struct pm_elf *e,const unsigned char *b,size_t size) {
    uint64_t bytes,off;size_t dynamic=SIZE_MAX,interp=SIZE_MAX;
    if(!e->parsed||size<64||size>PM_FILE_LIMIT||e->size!=size||e->phnum>PM_ELF_PH||
        e->dyn_count>PM_ELF_DYN||e->needed_count>PM_ELF_NAMES||e->shnum||e->shstr||e->shoff||
        (e->shentsize&&e->shentsize!=64)||memcmp(e->ident,b,16)) return false;
    const uint64_t v[]={e->type,e->machine,e->version,e->entry,e->phoff,e->shoff,e->flags,e->ehsize,
        e->phentsize,e->phnum,e->shentsize,e->shnum,e->shstr};
    const unsigned at[]={16,18,20,24,32,40,48,52,54,56,58,60,62},width[]={2,2,4,8,8,8,4,2,2,2,2,2,2};
    for(size_t i=0;i<sizeof(v)/sizeof(v[0]);i++) if(pm_elf_le(b+at[i],width[i])!=v[i]) return false;
    if(!pm_mul_u64(e->phnum,56,&bytes)||!pm_elf_range(e->phoff,bytes,size)) return false;
    for(size_t i=0;i<e->phnum;i++) {
        const struct pm_elf_ph *p=&e->ph[i];const unsigned char *q=b+e->phoff+i*56;
        const uint64_t a[]={p->type,p->flags,p->offset,p->va,p->pa,p->filesz,p->memsz,p->align};
        const unsigned offsets[]={0,4,8,16,24,32,40,48};
        for(size_t j=0;j<8;j++) if(pm_elf_le(q+offsets[j],j<2?4:8)!=a[j]) return false;
        if(!pm_elf_range(p->offset,p->filesz,size)) return false;
        if(p->type==2) {if(dynamic!=SIZE_MAX) return false;dynamic=i;}
        if(p->type==3) {if(interp!=SIZE_MAX) return false;interp=i;}
    }
    if(e->has_dynamic!=(dynamic!=SIZE_MAX)||e->has_interp!=(interp!=SIZE_MAX)) return false;
    if(e->has_interp) {
        const struct pm_elf_ph *p=&e->ph[interp];size_t n=strnlen(e->interp,sizeof(e->interp));
        if(n==sizeof(e->interp)||!pm_elf_interp_name(e->interp,n)||p->filesz!=n+1||
            !pm_elf_map(e,p->va,p->filesz,&off)||off!=p->offset||memcmp(b+p->offset,e->interp,n+1)) return false;
    }
    if(!e->has_dynamic) return !e->dyn_count&&!e->dyn_slots&&!e->needed_count&&!e->has_soname&&!e->str_offset&&!e->str_size;
    const struct pm_elf_ph *p=&e->ph[dynamic];
    if(!p->filesz||p->filesz%16||p->filesz/16>PM_ELF_DYN||e->dyn_slots!=p->filesz/16||
        !e->dyn_count||e->dyn_count>e->dyn_slots||p->offset%8||p->va%8||
        !pm_elf_map(e,p->va,p->filesz,&off)||off!=p->offset) return false;
    for(size_t i=0;i<e->dyn_slots;i++) {
        uint64_t tag=pm_elf_le(b+p->offset+i*16,8),value=pm_elf_le(b+p->offset+i*16+8,8);
        if(i>=e->dyn_count) {if(tag||value) return false;continue;}
        if(tag!=e->dyn[i].tag||value!=e->dyn[i].value||!pm_elf_dyn_name(tag)||
            ((tag==0)!=(i+1==e->dyn_count))||(tag==0&&value)) return false;
        for(size_t j=0;j<i;j++) if(tag!=1&&tag==e->dyn[j].tag) return false;
    }
    uint64_t strva,strsz;
    if(!pm_elf_find(e,5,&strva)||!pm_elf_find(e,10,&strsz)||!strsz||e->str_size!=strsz||
        !pm_elf_map(e,strva,strsz,&off)||off!=e->str_offset||!pm_elf_range(off,strsz,size)||b[off]||b[off+strsz-1]) return false;
    size_t needed=0;bool soname=false;
    for(size_t i=0;i<e->dyn_count;i++) {
        if(e->dyn[i].tag==1) {
            if(needed>=e->needed_count||!pm_join_raw_string(e,b,e->dyn[i].value,e->needed[needed++])) return false;
        } else if(e->dyn[i].tag==14) {
            if(!pm_join_raw_string(e,b,e->dyn[i].value,e->soname)) return false;
            soname=true;
        }
    }
    if(needed!=e->needed_count||soname!=e->has_soname) return false;
    /* Reuse only pure semantic range helpers; never the callback raw parser. */
    if(!pm_elf_table(e,7,8,9,24)||!pm_elf_table(e,17,18,19,16)||!pm_elf_table(e,36,35,37,8)||
        !pm_elf_table(e,25,27,0,8)||!pm_elf_table(e,26,28,0,8)||!pm_elf_table(e,32,33,0,8)) return false;
    uint64_t value=0,sz=0,kind=0;bool j=pm_elf_find(e,23,&value),s=pm_elf_find(e,2,&sz),k=pm_elf_find(e,20,&kind);
    if((j||s||k)&&!(j&&s&&k&&(kind==7||kind==17)&&sz%(kind==7?24:16)==0&&
        (sz?pm_elf_map(e,value,sz,&off):(!value||pm_elf_map(e,value,1,&off))))) return false;
    const uint64_t pointers[][2]={{3,8},{4,8},{6,24},{12,1},{13,1},{0x6ffffef5,16},{0x6ffffff0,2},{0x6ffffffc,20},{0x6ffffffe,16}};
    for(size_t i=0;i<sizeof(pointers)/sizeof(pointers[0]);i++) if(pm_elf_find(e,pointers[i][0],&value)&&
        !pm_elf_map(e,value,pointers[i][1],&off)) return false;
    return true;
}
bool pm_evidence_join(struct pm_result *r,struct pm_join_state *state,const struct pm_join_input *in,
    struct pm_join_receipt *out) {
    if(!r||!state||!in||!out) return false;
    const void *objects[]={r,state,in,out,in->plan,in->slot,in->elf,in->decoded,in->decoder,in->raw,in->stdout_bytes};
    const size_t sizes[]={sizeof(*r),sizeof(*state),sizeof(*in),sizeof(*out),sizeof(*in->plan),sizeof(*in->slot),
        sizeof(*in->elf),sizeof(*in->decoded),sizeof(*in->decoder),in->raw_size,in->stdout_size};
    for(size_t i=0;i<sizeof(objects)/sizeof(objects[0]);i++) {
        if(!objects[i]) return false;
        for(size_t j=0;j<i;j++) if(pm_rd_overlaps(objects[i],sizes[i],objects[j],sizes[j])) return false;
    }
    /* Protect reachable read-only plan storage as well as top-level inputs.
     * All supplied pointers must address live readable objects; this pure API
     * cannot probe or authenticate arbitrary addresses or memory lifetimes. */
    const struct pm_launch_plan *plan_input=in->plan;
    if(plan_input->graph) {
        for(size_t i=0;i<4;i++) if(i!=2&&pm_rd_overlaps(objects[i],sizes[i],plan_input->graph,sizeof(*plan_input->graph))) return false;
        if(plan_input->graph->node_count<=PM_GRAPH_NODES&&plan_input->node<plan_input->graph->node_count) {
            const struct pm_graph_candidate *candidate=plan_input->graph->nodes[plan_input->node].candidate;
            if(candidate) for(size_t i=0;i<4;i++) if(i!=2&&pm_rd_overlaps(objects[i],sizes[i],candidate,sizeof(*candidate))) return false;
        }
    }
    const char *texts[2+PM_L_ARGS+PM_L_ENVS];texts[0]=plan_input->tool;texts[1]=plan_input->cwd;
    for(size_t i=0;i<PM_L_ARGS;i++) texts[2+i]=plan_input->argv[i];
    for(size_t i=0;i<PM_L_ENVS;i++) texts[2+PM_L_ARGS+i]=plan_input->envp[i];
    for(size_t t=0;t<sizeof(texts)/sizeof(texts[0]);t++) if(texts[t]) {
        size_t n=strnlen(texts[t],32);if(n<32) n++;
        for(size_t i=0;i<4;i++) if(i!=2&&pm_rd_overlaps(objects[i],sizes[i],texts[t],n)) return false;
    }
    if(!pm_pending(r)||state->started||state->busy) return pm_fail_code(r,PM_ERROR_STATE,"JOIN_STATE");
    state->started=state->busy=true;
#define PM_JOIN(c,why) do {if(!(c)) {pm_fail_code(r,PM_ERROR_RENDERED,why);goto refused;}} while(0)
    const struct pm_launch_plan *p=in->plan;const struct pm_join_slot *s=in->slot;
    unsigned char raw[32],plan[32],stdout_hash[32],empty[32],decoded_digest[32];
    PM_JOIN(!r->uncertain&&!r->diagnostic_truncated,"JOIN_PRIOR_UNCERTAINTY");
    PM_JOIN(in->raw_size>=64&&in->raw_size<=PM_FILE_LIMIT&&in->stdout_size&&in->stdout_size<=PM_C_STDOUT,"JOIN_BYTE_BOUNDS");
    PM_JOIN((unsigned)in->kind<=(unsigned)PM_RD_PIE&&s->kind==in->kind&&in->lifetime&&s->lifetime==in->lifetime,"JOIN_KIND_LIFETIME");
    PM_JOIN(s->proofs==PM_J_PROOFS&&s->attempt&&s->attempt<=64&&!s->uncertain&&!s->cancelled,"JOIN_PROOFS");
    PM_JOIN(pm_join_plan_digest(p,plan)&&s->plan_identity==p->identity&&s->node==p->node&&
        !memcmp(plan,s->plan_digest,32),"JOIN_PLAN");
    PM_JOIN(pm_identity_equal(&in->held,&p->target)&&pm_identity_equal(&s->target,&p->target)&&
        in->held.size==in->raw_size&&p->graph->nodes[p->node].candidate->elf==in->elf,"JOIN_TARGET");
    PM_JOIN(pm_join_hash(in->raw,in->raw_size,raw)&&!memcmp(raw,in->raw_digest,32)&&
        !memcmp(raw,p->digest,32)&&!memcmp(raw,s->raw_digest,32),"JOIN_RAW_DIGEST");
    const struct pm_launch_report *l=&s->launch;
    PM_JOIN(s->child.ownership==1&&!s->child.error&&s->child.pid>0&&s->child.pid<=INT32_MAX&&
        s->child.handle>=0&&s->child.handle<64&&l->pid==s->child.pid&&l->handle==s->child.handle&&
        l->disposition==PM_L_EXIT_ZERO&&!l->code&&!l->signal&&!l->exec_error&&!l->cleanup_status&&
        l->reaped&&l->closed&&!l->uncertain&&l->consumed&&l->exec_confirmed&&l->cpu_ns<=p->cpu_ns,"JOIN_LAUNCH");
    uint64_t total_deadline,child_deadline;
    PM_JOIN(s->total_start<=s->child_start&&s->child_start<=s->observed&&
        pm_add_u64(s->total_start,p->total_ns,&total_deadline)&&pm_add_u64(s->child_start,p->child_ns,&child_deadline)&&
        s->observed<=total_deadline&&s->observed<=child_deadline,"JOIN_DEADLINE");
    PM_JOIN(pm_join_hash(in->stdout_bytes,in->stdout_size,stdout_hash)&&pm_join_hash(NULL,0,empty),"JOIN_HASH");
    for(unsigned i=0;i<2;i++) PM_JOIN(s->eof[i]&&!s->truncated[i]&&s->closed[i]&&s->synced[i]&&
        pm_capture_same(&s->stream[i],&s->readback[i])&&s->stream[i].bytes==(i?0:in->stdout_size)&&
        !memcmp(s->stream[i].digest,i?empty:stdout_hash,32),"JOIN_STREAM");
    PM_JOIN(in->decoder->started&&!in->decoder->busy,"JOIN_DECODER_STATE");
    struct pm_result parsed;struct pm_rd_state fresh={0};struct pm_elf_rendered view;
    pm_result_init(&parsed);
    PM_JOIN(pm_readelf_decode(&parsed,&fresh,in->stdout_bytes,in->stdout_size,in->kind,&view,decoded_digest)&&
        !memcmp(decoded_digest,in->decoded_digest,32)&&pm_join_view_same(in->decoded,&view),"JOIN_DECODER_BINDING");
    PM_JOIN(in->decoder->bytes.used==fresh.bytes.used&&in->decoder->bytes.limit==fresh.bytes.limit&&
        in->decoder->lines.used==fresh.lines.used&&in->decoder->lines.limit==fresh.lines.limit&&
        in->decoder->records.used==fresh.records.used&&in->decoder->records.limit==fresh.records.limit&&
        in->decoder->tokens.used==fresh.tokens.used&&in->decoder->tokens.limit==fresh.tokens.limit&&
        in->decoder->names.used==fresh.names.used&&in->decoder->names.limit==fresh.names.limit&&
        in->decoder->name_bytes.used==fresh.name_bytes.used&&in->decoder->name_bytes.limit==fresh.name_bytes.limit,"JOIN_DECODER_COUNTS");
    PM_JOIN(pm_join_raw(in->elf,in->raw,in->raw_size),"JOIN_RAW_FACTS_OR_MAPPING_UNREPRESENTABLE");
    PM_JOIN(pm_elf_compare_records(r,in->elf,&view),"JOIN_ELF_RECORDS");
    struct pm_join_receipt receipt;memset(&receipt,0,sizeof(receipt));
    receipt.proofs=s->proofs;receipt.attempt=s->attempt;receipt.plan_identity=p->identity;receipt.node=p->node;
    receipt.lifetime=in->lifetime;receipt.kind=in->kind;receipt.raw_size=in->raw_size;receipt.stdout_size=in->stdout_size;
    receipt.target=in->held;receipt.pid=l->pid;receipt.handle=l->handle;receipt.total_start=s->total_start;
    receipt.child_start=s->child_start;receipt.observed=s->observed;receipt.cpu_ns=l->cpu_ns;
    memcpy(receipt.plan_digest,plan,32);memcpy(receipt.raw_digest,raw,32);memcpy(receipt.stdout_digest,stdout_hash,32);
    memcpy(receipt.decoded_digest,decoded_digest,32);
    struct pm_sha256 hash;pm_sha_init(&hash);
    PM_JOIN(pm_rd_hash_text(&hash,pm_rd_text("AGE30-RD2-JOIN"))&&pm_join_id(&hash,&receipt.target),"JOIN_RECEIPT");
    const uint64_t numbers[]={receipt.proofs,receipt.attempt,receipt.plan_identity,receipt.node,receipt.lifetime,receipt.kind,
        receipt.raw_size,receipt.stdout_size,(uint64_t)receipt.pid,(unsigned)receipt.handle,
        receipt.total_start,receipt.child_start,receipt.observed,receipt.cpu_ns};
    for(size_t i=0;i<sizeof(numbers)/sizeof(numbers[0]);i++) PM_JOIN(pm_rd_hash_u64(&hash,numbers[i]),"JOIN_RECEIPT");
    PM_JOIN(pm_sha_update(&hash,plan,32)&&pm_sha_update(&hash,raw,32)&&pm_sha_update(&hash,stdout_hash,32)&&
        pm_sha_update(&hash,decoded_digest,32)&&pm_sha_update(&hash,empty,32),"JOIN_RECEIPT");
    pm_sha_finish(&hash,receipt.digest);memcpy(out,&receipt,sizeof(receipt));state->busy=false;return true;
refused:
    state->busy=false;return false;
#undef PM_JOIN
}

/* N1: one already-held regular FD only. No traversal, acquisition, close,
 * adoption or production dispatch. Synthetic transport is a trusted,
 * single-threaded syscall seam, never an errno-to-success compatibility shim. */
#define PM_N_MASK (STATX_TYPE|STATX_MODE|STATX_NLINK|STATX_UID|STATX_GID|STATX_INO|STATX_SIZE|STATX_MTIME|STATX_CTIME|STATX_MNT_ID)
struct pm_native_sys {
    int (*statx_fd)(void *,int,const char *,int,unsigned,struct statx *);
    int (*get_flags)(void *,int,int);
    ssize_t (*pread_fd)(void *,int,void *,size_t,off_t);
};
enum pm_native_mode {PM_N_NONE,PM_N_HASH,PM_N_ELF};
struct pm_native {
    struct pm_result *result,*fixed_result;const struct pm_native_sys *sys;void *context;
    int fd;struct pm_read_identity baseline;
    int fixed_fd;struct pm_read_identity fixed_baseline;
    const struct pm_native_sys *fixed_sys;struct pm_native_sys fixed_ops;void *fixed_context;
    bool initialized,started,busy,in_call,poisoned,begun,eof,requires_fs_revalidation;
    enum pm_native_mode mode;unsigned endpoints;
    uint64_t next,requested;size_t pending;unsigned char pending_hash[32];
    struct pm_sha256 sha;
    struct pm_read_ledger *ledger;struct pm_read_file *file;
};
static struct pm_native *pm_native_owner;
static struct pm_native *pm_c1_native;
static bool pm_c1_call_guard(struct pm_native *);
static bool pm_c1_reserve(struct pm_native *,size_t);
#ifdef PM_TEST
/* Outcome injection at the fixed syscall boundary; never a C1 binder. */
static const struct pm_native_sys *pm_c1_test_sys;
static void *pm_c1_test_context;
#endif
static bool pm_native_bad(struct pm_native *n,const char *why) {
    if(!n) return false;
    n->poisoned=true;
    if(n->result) n->result->uncertain=true;
    return pm_fail_code(n->result,PM_ERROR_READ,why);
}
static bool pm_native_time(int64_t sec,uint32_t ns,int64_t *out) {
    uint64_t product;
    if(ns>=1000000000U) return false;
    if(sec>=0) {
        if(!pm_mul_u64((uint64_t)sec,PM_NS,&product)||product>(uint64_t)INT64_MAX-ns) return false;
        *out=(int64_t)(product+ns);return true;
    }
    uint64_t magnitude=(uint64_t)(-(sec+1))+1;
    if(!pm_mul_u64(magnitude,PM_NS,&product)||product<ns||product-ns>UINT64_C(9223372036854775808)) return false;
    magnitude=product-ns;*out=magnitude==UINT64_C(9223372036854775808)?INT64_MIN:-(int64_t)magnitude;
    return true;
}
static bool pm_native_policy(const struct pm_read_identity *id) {
    uint64_t mode=id->mode&07777;
    return !(id->mode&~UINT64_C(0177777))&&(id->mode&0170000)==0100000&&
        (mode==0444||mode==0644||mode==0555||mode==0755)&&!id->uid&&!id->gid&&id->nlink==1&&
        id->mount&&id->inode&&id->size<=PM_FILE_LIMIT;
}
/* device is Linux makedev(dev_major,dev_minor), not stx_rdev_*. Baselines
 * supplied by future resolver integration must use this same representation. */
static bool pm_native_identity(const struct statx *s,struct pm_read_identity *out) {
    if(!s||!out||pm_rd_overlaps(s,sizeof(*s),out,sizeof(*out))||
        (s->stx_mask&PM_N_MASK)!=PM_N_MASK||(s->stx_mask&STATX__RESERVED)) return false;
    dev_t device=makedev(s->stx_dev_major,s->stx_dev_minor);
    if(sizeof(dev_t)>sizeof(uint64_t)||major(device)!=s->stx_dev_major||minor(device)!=s->stx_dev_minor||
        (dev_t)(uint64_t)device!=device) return false;
    struct pm_read_identity id={.mount=s->stx_mnt_id,.device=(uint64_t)device,.inode=s->stx_ino,
        .size=s->stx_size,.mode=s->stx_mode,.uid=s->stx_uid,.gid=s->stx_gid,.nlink=s->stx_nlink};
    if(!pm_native_time(s->stx_mtime.tv_sec,s->stx_mtime.tv_nsec,&id.mtime_ns)||
        !pm_native_time(s->stx_ctime.tv_sec,s->stx_ctime.tv_nsec,&id.ctime_ns)||!pm_native_policy(&id)) return false;
    memcpy(out,&id,sizeof(id));return true;
}
static int pm_native_linux_statx(void *unused,int fd,const char *path,int flags,unsigned mask,struct statx *out) {
    (void)unused;
#ifdef PM_TEST
    if(pm_c1_native&&pm_c1_test_sys) return pm_c1_test_sys->statx_fd(pm_c1_test_context,fd,path,flags,mask,out);
#endif
#if defined(__linux__) && defined(__x86_64__) && defined(SYS_statx)
    return (int)syscall(SYS_statx,fd,path,flags,mask,out);
#else
    (void)fd;(void)path;(void)flags;(void)mask;(void)out;errno=ENOSYS;return -1;
#endif
}
static int pm_native_linux_flags(void *unused,int fd,int command) {
    (void)unused;
#ifdef PM_TEST
    if(pm_c1_native&&pm_c1_test_sys) return pm_c1_test_sys->get_flags(pm_c1_test_context,fd,command);
#endif
#if defined(__linux__) && defined(__x86_64__) && defined(SYS_fcntl)
    return (int)syscall(SYS_fcntl,fd,command);
#else
    (void)fd;(void)command;errno=ENOSYS;return -1;
#endif
}
static ssize_t pm_native_linux_pread(void *unused,int fd,void *out,size_t n,off_t offset) {
    (void)unused;
#ifdef PM_TEST
    if(pm_c1_native&&pm_c1_test_sys) return pm_c1_test_sys->pread_fd(pm_c1_test_context,fd,out,n,offset);
#endif
#if defined(__linux__) && defined(__x86_64__) && defined(SYS_pread64)
    if(sizeof(off_t)!=8||offset<0) {errno=EOVERFLOW;return -1;}
    return (ssize_t)syscall(SYS_pread64,fd,out,n,offset);
#else
    (void)fd;(void)out;(void)n;(void)offset;errno=ENOSYS;return -1;
#endif
}
static const struct pm_native_sys pm_native_linux={pm_native_linux_statx,pm_native_linux_flags,pm_native_linux_pread};
/* Keep context and the accepted ledger/file stable across every transport
 * callback. Restore only illicit callback mutations, never prior read charges. */
#define PM_N_CALL(n,ret,call) do { \
    struct pm_native pm_n_before=*(n);struct pm_result *pm_n_result=(n)->result; \
    struct pm_read_ledger pm_n_ledger={0};struct pm_read_file pm_n_file={0}; \
    struct pm_native_sys pm_n_ops=*(n)->sys; \
    if((n)->ledger) {pm_n_ledger=*(n)->ledger;pm_n_file=*(n)->file;} \
    if(!pm_c1_call_guard(n)) {pm_native_bad(n,"C1_CALLBACK_AUTHORITY");(ret)=-1;break;} \
    (n)->in_call=true;struct pm_native pm_n_during=*(n);(ret)=(call); \
    bool pm_n_mutated=memcmp((n),&pm_n_during,sizeof(*(n)))!=0|| \
        memcmp(pm_n_before.sys,&pm_n_ops,sizeof(pm_n_ops))!=0||pm_native_owner!=(n); \
    if(pm_n_before.ledger) { \
        if(memcmp(pm_n_before.ledger,&pm_n_ledger,sizeof(pm_n_ledger))||memcmp(pm_n_before.file,&pm_n_file,sizeof(pm_n_file))) { \
            *pm_n_before.ledger=pm_n_ledger;*pm_n_before.file=pm_n_file;pm_n_mutated=true;} } \
    if(pm_n_mutated) {*(n)=pm_n_before;pm_native_owner=(n);(n)->poisoned=true;pm_n_result->uncertain=true; \
        pm_fail_code(pm_n_result,PM_ERROR_STATE,"NATIVE_CALLBACK_MUTATION_OR_REENTRY");} \
    if(!pm_c1_call_guard(n)) pm_native_bad(n,"C1_CALLBACK_POSTCHECK"); \
    (n)->in_call=false; \
    if(pm_n_mutated||!pm_pending(pm_n_result)||pm_n_result->uncertain||pm_n_result->diagnostic_truncated||(n)->poisoned) (ret)=-1; \
} while(0)
static bool pm_native_reentry(void) {
    if(!pm_native_owner) return false;
    pm_native_bad(pm_native_owner,"NATIVE_REENTRY");return true;
}
static bool pm_native_bind(struct pm_native *n,struct pm_result *r,int fd,const struct pm_read_identity *baseline,
    const struct pm_native_sys *sys,void *context) {
    if(pm_native_reentry()) return false;
    if(!n||!r||!baseline||!sys||pm_rd_overlaps(n,sizeof(*n),r,sizeof(*r))||
        pm_rd_overlaps(n,sizeof(*n),baseline,sizeof(*baseline))||pm_rd_overlaps(n,sizeof(*n),sys,sizeof(*sys))||
        pm_rd_overlaps(r,sizeof(*r),baseline,sizeof(*baseline))||pm_rd_overlaps(r,sizeof(*r),sys,sizeof(*sys))||
        pm_rd_overlaps(baseline,sizeof(*baseline),sys,sizeof(*sys))) return false;
    if(n->initialized||n->started||n->busy||n->in_call) return pm_native_bad(n,"NATIVE_BIND_REUSE");
    if(n->initialized||n->started||n->busy||n->in_call||n->poisoned||n->result||n->sys||n->requested||n->next||
        !pm_pending(r)||r->uncertain||r->diagnostic_truncated||fd<0||fd>=64||
        !pm_native_policy(baseline)||!sys->statx_fd||!sys->get_flags||!sys->pread_fd||
        sizeof(off_t)!=8||sizeof(void *)!=8||sizeof(long)!=8)
        return pm_fail_code(r,PM_ERROR_INTERFACE,"NATIVE_BIND");
    memset(n,0,sizeof(*n));n->result=r;n->sys=sys;n->context=context;n->fd=fd;n->baseline=*baseline;n->initialized=true;
    n->fixed_fd=fd;n->fixed_baseline=*baseline;n->fixed_sys=sys;n->fixed_ops=*sys;n->fixed_context=context;n->fixed_result=r;
    n->requires_fs_revalidation=true;
    return true; /* no descriptor acquisition or syscall */
}
bool pm_native_bind_linux(struct pm_native *n,struct pm_result *r,int fd,const struct pm_read_identity *baseline) {
    return pm_native_bind(n,r,fd,baseline,&pm_native_linux,NULL);
}
static bool pm_native_endpoint_impl(struct pm_native *n,struct pm_read_identity *out) {
    struct statx stat={0};struct pm_read_identity id;int rc,flags;
    PM_N_CALL(n,rc,n->sys->get_flags(n->context,n->fd,F_GETFD));
    if(rc!=FD_CLOEXEC) return pm_native_bad(n,"NATIVE_FD_CLOEXEC");
    PM_N_CALL(n,flags,n->sys->get_flags(n->context,n->fd,F_GETFL));
    if(flags<0||(flags&O_ACCMODE)!=O_RDONLY||(flags&O_PATH)) return pm_native_bad(n,"NATIVE_FD_READONLY");
    PM_N_CALL(n,rc,n->sys->statx_fd(n->context,n->fd,"",AT_EMPTY_PATH|AT_SYMLINK_NOFOLLOW,PM_N_MASK,&stat));
    if(rc||!pm_native_identity(&stat,&id)||!pm_identity_equal(&id,&n->baseline)) return pm_native_bad(n,"NATIVE_STATX_IDENTITY");
    memcpy(out,&id,sizeof(id));return true;
}
static ssize_t pm_native_transport(struct pm_native *n,uint64_t offset,unsigned char *out,size_t size,bool eof) {
    uint64_t end;unsigned char scratch[PM_READ_CHUNK];ssize_t got;
    if(!out||!size||size>PM_READ_CHUNK||offset>INT64_MAX||
        !pm_add_u64(offset,size,&end)||(eof?(offset!=n->baseline.size||size!=1):end>n->baseline.size)) {
        pm_native_bad(n,"NATIVE_PREAD_RANGE");return -1;
    }
    if(!pm_c1_reserve(n,size)) return -1;
    PM_N_CALL(n,got,n->sys->pread_fd(n->context,n->fd,scratch,size,(off_t)offset));
    if(got!=(eof?0:(ssize_t)size)) {pm_native_bad(n,"NATIVE_PREAD_EXACT");return -1;}
    if(!eof) memcpy(out,scratch,size);
    return got;
}
static bool pm_native_callback(struct pm_native *n,enum pm_native_mode mode) {
    return (n&&pm_native_owner==n&&n->busy&&!n->in_call&&!n->poisoned&&n->mode==mode&&pm_pending(n->result))||
        pm_native_bad(n,"NATIVE_CALLBACK_STATE");
}
static int pm_native_hash_endpoint(void *context,struct pm_read_identity *out) {
    struct pm_native *n=context;
    if(!pm_native_callback(n,PM_N_HASH)||!out||n->endpoints>=2||
        (n->endpoints==1&&(!n->begun||!n->eof||n->pending||n->next!=n->baseline.size))) return -1;
    if(!pm_native_endpoint_impl(n,out)) return -1;
    n->endpoints++;return 0;
}
static int pm_native_hash_begin(void *context) {
    struct pm_native *n=context;
    if(!pm_native_callback(n,PM_N_HASH)||n->begun||n->endpoints!=1) return -1;
    pm_sha_init(&n->sha);n->begun=true;return 0;
}
static ssize_t pm_native_hash_read(void *context,uint64_t off,unsigned char *out,size_t size) {
    struct pm_native *n=context;
    if(!pm_native_callback(n,PM_N_HASH)||!n->begun||n->endpoints!=1||n->pending||n->eof||off!=n->next) return -1;
    bool eof=off==n->baseline.size;ssize_t got=pm_native_transport(n,off,out,size,eof);
    if(got<0) return -1;
    uint64_t requested;
    if(!pm_add_u64(n->requested,size,&requested)||requested>n->baseline.size+1) {
        pm_native_bad(n,"NATIVE_HASH_COUNT");return -1;
    }
    n->requested=requested;
    if(eof) n->eof=true;
    else {n->pending=size;if(!pm_join_hash(out,size,n->pending_hash)) return -1;}
    return got;
}
static int pm_native_hash_update(void *context,const unsigned char *bytes,size_t size) {
    struct pm_native *n=context;unsigned char digest[32];
    if(!pm_native_callback(n,PM_N_HASH)||!bytes||size!=n->pending||!size||n->eof||
        !pm_join_hash(bytes,size,digest)||memcmp(digest,n->pending_hash,32)||!pm_sha_update(&n->sha,bytes,size)) return -1;
    uint64_t next;if(!pm_add_u64(n->next,size,&next)||next>n->baseline.size) return -1;
    n->next=next;n->pending=0;return 0;
}
static int pm_native_hash_finish(void *context,unsigned char digest[32]) {
    struct pm_native *n=context;
    if(!pm_native_callback(n,PM_N_HASH)||!digest||n->endpoints!=2||!n->eof||n->pending||
        n->sha.bytes!=n->baseline.size||n->requested!=n->baseline.size+1) return -1;
    pm_sha_finish(&n->sha,digest);return 0;
}
static const struct pm_hash_ops pm_native_hash_ops={pm_native_hash_endpoint,pm_native_hash_read,pm_native_hash_begin,
    pm_native_hash_update,pm_native_hash_finish};
static bool pm_native_enter(struct pm_native *n,enum pm_native_mode mode,const void *out,size_t bytes) {
    if(pm_native_reentry()) return false;
    if(n&&n->initialized&&n->result!=n->fixed_result) {
        n->result=n->fixed_result;return pm_native_bad(n,"NATIVE_RESULT_PIN");
    }
    if(!n||!n->result||!out||pm_rd_overlaps(n,sizeof(*n),out,bytes)||
        pm_rd_overlaps(n->result,sizeof(*n->result),out,bytes)||
        (n->sys&&pm_rd_overlaps(n->sys,sizeof(*n->sys),out,bytes))) return false;
    if(!n->initialized||n->started||n->busy||n->poisoned||!pm_pending(n->result)||n->result->uncertain||n->result->diagnostic_truncated)
        return pm_native_bad(n,"NATIVE_ONESHOT_STATE");
    if(n->fd<0||n->fd>=64||n->fd!=n->fixed_fd||!pm_identity_equal(&n->baseline,&n->fixed_baseline)||
        !n->requires_fs_revalidation||!pm_native_policy(&n->baseline)||n->sys!=n->fixed_sys||n->context!=n->fixed_context||!n->sys||
        memcmp(n->sys,&n->fixed_ops,sizeof(n->fixed_ops))) return pm_native_bad(n,"NATIVE_PIN_MUTATED");
    n->started=n->busy=true;n->mode=mode;pm_native_owner=n;return true;
}
static bool pm_native_leave(struct pm_native *n,bool ok) {
    n->busy=false;n->in_call=false;pm_native_owner=NULL;
    return ok&&!n->poisoned&&pm_pending(n->result)&&!n->result->uncertain&&!n->result->diagnostic_truncated;
}
bool pm_native_hash_pass(struct pm_native *n,struct pm_read_ledger *ledger,struct pm_read_file *file,
    enum pm_hash_kind kind,unsigned char out[32]) {
    if(pm_native_reentry()) return false;
    if(n&&n->initialized&&n->result!=n->fixed_result) {
        n->result=n->fixed_result;return pm_native_bad(n,"NATIVE_RESULT_PIN");
    }
    if(!n||!ledger||!file||!out||pm_rd_overlaps(ledger,sizeof(*ledger),out,32)||pm_rd_overlaps(file,sizeof(*file),out,32)||
        pm_rd_overlaps(n,sizeof(*n),ledger,sizeof(*ledger))||pm_rd_overlaps(n,sizeof(*n),file,sizeof(*file))||
        pm_rd_overlaps(ledger,sizeof(*ledger),file,sizeof(*file))||!n->result||
        pm_rd_overlaps(n->result,sizeof(*n->result),ledger,sizeof(*ledger))||
        pm_rd_overlaps(n->result,sizeof(*n->result),file,sizeof(*file))||
        (n->sys&&(pm_rd_overlaps(n->sys,sizeof(*n->sys),ledger,sizeof(*ledger))||
        pm_rd_overlaps(n->sys,sizeof(*n->sys),file,sizeof(*file))))) return false;
    if(ledger->result!=n->result||!pm_identity_equal(&file->baseline,&n->baseline)) return pm_native_bad(n,"NATIVE_LEDGER_BASELINE");
    if(!pm_native_enter(n,PM_N_HASH,out,32)) return false;
    n->ledger=ledger;n->file=file;unsigned char digest[32];
    bool ok=pm_hash_pass(ledger,file,kind,&pm_native_hash_ops,n,digest);
    if(!ok) pm_native_bad(n,"NATIVE_HASH_PASS");
    ok=pm_native_leave(n,ok);if(ok) memcpy(out,digest,32);return ok;
}
static ssize_t pm_native_elf_read(void *context,uint64_t offset,unsigned char *out,size_t size) {
    struct pm_native *n=context;uint64_t next;
    if(!pm_native_callback(n,PM_N_ELF)||!pm_add_u64(n->requested,size,&next)||next>PM_ELF_READS) return -1;
    n->requested=next;return pm_native_transport(n,offset,out,size,false);
}
bool pm_native_elf_parse(struct pm_native *n,bool dependency,struct pm_elf *out) {
    if(!pm_native_enter(n,PM_N_ELF,out,sizeof(*out))) return false;
    struct pm_read_identity id;struct pm_elf candidate;unsigned char eof;
    struct pm_elf_input input={.size=n->baseline.size,.read_at=pm_native_elf_read,.context=n};
    bool ok=pm_native_endpoint_impl(n,&id)&&pm_elf_parse(n->result,&input,dependency,&candidate)&&
        pm_native_transport(n,n->baseline.size,&eof,1,true)==0&&pm_native_endpoint_impl(n,&id);
    if(!ok) pm_native_bad(n,"NATIVE_ELF_PASS");
    ok=pm_native_leave(n,ok);if(ok) memcpy(out,&candidate,sizeof(candidate));return ok;
}
#undef PM_N_CALL

/* N2 is below pm_fs_ops: identity/custody only, never ACL/capability evidence.
 * Each handle originates in this fixed open transport; no adopt-existing API. */
#define PM_A_ROOT (O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)
#define PM_A_PATH (O_PATH|O_NOFOLLOW|O_CLOEXEC)
#define PM_A_READ (O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK)
enum pm_acquire_intent {PM_A_ANY,PM_A_DIRECTORY,PM_A_LINK,PM_A_REGULAR};
struct pm_acquire_sys {
    int (*open_at)(void *,int,const char *,int);
    int (*stat_at)(void *,int,const char *,int,unsigned,struct statx *);
    int (*flags)(void *,int,int);
    ssize_t (*link_at)(void *,int,const char *,char *,size_t);
    int (*close_fd)(void *,int);
};
struct pm_acquire_hold {
    int fd,parent,flags,witness;enum pm_acquire_intent intent;
    char name[256];struct pm_read_identity identity;
    bool returned,quarantined,ready,close_attempted,closed,link_seen;
    int close_result;size_t link_size;char link[PM_FS_PATH+1];
    uint64_t row_generation;bool generation_live; /* references, not authority */
};
struct pm_acquire {
    struct pm_result *result,*fixed_result;const struct pm_acquire_sys *sys,*fixed_sys;
    struct pm_acquire_sys fixed;void *context,*fixed_context;
    struct pm_acquire_hold held[PM_FS_HOLDS];size_t count;
    bool initialized,root_attempted,busy,in_call,poisoned,cleanup_attempted,cleanup_ok;
    bool acl_capability_unproven,return_anomaly;int anomalous_fd;
    uint64_t lifetime_generation;bool generation_live; /* process-local reference */
};
static struct pm_acquire *pm_acquire_owner;
static void pm_generation_poison(struct pm_acquire *a);
static bool pm_acquire_bad(struct pm_acquire *a,const char *why) {
    if(!a) return false;
    a->poisoned=true;if(a->result) a->result->uncertain=true;
    bool refused=pm_fail_code(a->result,PM_ERROR_FS,why);pm_generation_poison(a);return refused;
}
/* N2 generation prerequisite. Issuer/records survive caller memset.
 * Exclusive single-threaded live storage is required, not arbitrary-memory
 * safety. References are process-local/nonserializable; restart invalidates
 * them. Terminal slots may be reused; issued generation values NEVER are. */
#define PM_GENERATION_OWNERS 64
struct pm_generation_owner {
    uintptr_t address;uint64_t lifetime;bool revoked,terminal,refused;
    struct pm_acquire shadow; /* private row/disposition checkpoint */
};
static struct pm_generation_owner pm_generation_owners[PM_GENERATION_OWNERS];
static uint64_t pm_generation_lifetimes,pm_generation_rows;
static struct pm_generation_owner *pm_generation_find(const struct pm_acquire *a) {
    if(!a) return NULL;
    for(size_t i=0;i<PM_GENERATION_OWNERS;i++)
        if(pm_generation_owners[i].address==(uintptr_t)a) return &pm_generation_owners[i];
    return NULL;
}
static void pm_generation_poison(struct pm_acquire *a) {
    struct pm_generation_owner *g=pm_generation_find(a);
    if(g&&a->lifetime_generation==g->lifetime) g->refused=true;
}
static bool pm_generation_auth(const struct pm_acquire *a,bool cleanup) {
    const struct pm_generation_owner *g=pm_generation_find(a);
    if(!a||!g||!g->lifetime||a->lifetime_generation!=g->lifetime||
        a->result!=g->shadow.result||a->fixed_result!=g->shadow.fixed_result||
        a->fixed_sys!=g->shadow.fixed_sys||a->fixed_context!=g->shadow.fixed_context||
        memcmp(&a->fixed,&g->shadow.fixed,sizeof(a->fixed))||
        a->count!=g->shadow.count||a->count>PM_FS_HOLDS||
        a->generation_live!=!g->revoked||(!cleanup&&(g->revoked||g->terminal||g->refused))) return false;
    for(size_t i=0;i<a->count;i++)
        if(!a->held[i].row_generation||memcmp(&a->held[i],&g->shadow.held[i],sizeof(a->held[i]))) return false;
    return true;
}
/* Restore only the private result pin for this exact current lifetime.
 * Full row/transport authentication still follows; recovery grants no work. */
static bool pm_generation_recover_result(struct pm_acquire *a) {
    struct pm_generation_owner *g=pm_generation_find(a);
    if(!a||!g||!g->lifetime||a->lifetime_generation!=g->lifetime) return false;
    struct pm_result *pin=g->shadow.fixed_result;
    if(!pin||g->shadow.result!=pin) return false;
    if(a->result!=pin||a->fixed_result!=pin) {
        a->result=a->fixed_result=pin;pm_acquire_bad(a,"ACQUIRE_RESULT_PIN");
    }
    return true;
}
static void pm_generation_checkpoint(struct pm_acquire *a) {
    struct pm_generation_owner *g=pm_generation_find(a);
    if(!g||g->terminal||a->lifetime_generation!=g->lifetime) return;
    if(g->revoked) {
        a->generation_live=false;
        for(size_t i=0;i<a->count&&i<PM_FS_HOLDS;i++) a->held[i].generation_live=false;
    }
    g->shadow=*a;
}
static void pm_generation_revoke(struct pm_acquire *a) {
    struct pm_generation_owner *g=pm_generation_find(a);
    if(!g||a->lifetime_generation!=g->lifetime) return;
    g->revoked=true;a->generation_live=false;
    for(size_t i=0;i<a->count&&i<PM_FS_HOLDS;i++) a->held[i].generation_live=false;
    pm_generation_checkpoint(a);
}
static bool pm_generation_register(struct pm_acquire *a,struct pm_result *r,uint64_t *lifetime) {
    struct pm_generation_owner *slot=pm_generation_find(a);
    if(slot&&!slot->terminal) return pm_fail_code(r,PM_ERROR_STATE,"GENERATION_LIVE_ADDRESS");
    if(!slot) for(size_t i=0;i<PM_GENERATION_OWNERS;i++)
        if(!pm_generation_owners[i].address||pm_generation_owners[i].terminal) {slot=&pm_generation_owners[i];break;}
    if(!slot) return pm_fail_code(r,PM_ERROR_CAPACITY,"GENERATION_REGISTRY_CAP");
    uint64_t next;
    if(!pm_add_u64(pm_generation_lifetimes,1,&next))
        return pm_fail_code(r,PM_ERROR_OVERFLOW,"GENERATION_LIFETIME_EXHAUSTED");
    pm_generation_lifetimes=next; /* never reset/refund */
    memset(slot,0,sizeof(*slot));slot->address=(uintptr_t)a;slot->lifetime=next;
    *lifetime=next;return true;
}
static bool pm_generation_reserve_row(struct pm_acquire *a,size_t *index) {
    struct pm_generation_owner *g=pm_generation_find(a);uint64_t next;
    if(!g||g->revoked||g->terminal||!pm_generation_auth(a,false))
        return pm_acquire_bad(a,"GENERATION_ROW_AUTHORITY");
    if(a->count>=PM_FS_HOLDS) return pm_acquire_bad(a,"GENERATION_ROW_CAP");
    if(!pm_add_u64(pm_generation_rows,1,&next)) return pm_acquire_bad(a,"GENERATION_ROW_EXHAUSTED");
    pm_generation_rows=next; /* reserve BEFORE either open; never recycled */
    *index=a->count++;a->held[*index].row_generation=next;a->held[*index].generation_live=true;
    pm_generation_checkpoint(a);return true;
}
struct pm_generation_guard {
    struct pm_generation_owner *slot;unsigned char saved[sizeof(struct pm_generation_owner)];
    uint64_t lifetimes,rows;
};
static struct pm_generation_guard pm_generation_guard_begin(struct pm_acquire *a) {
    pm_generation_checkpoint(a);
    struct pm_generation_owner *g=pm_generation_find(a);
    struct pm_generation_guard guard={.slot=g,.lifetimes=pm_generation_lifetimes,.rows=pm_generation_rows};
    memcpy(guard.saved,g,sizeof(*g));return guard;
}
static bool pm_generation_guard_same(struct pm_acquire *a,const struct pm_generation_guard *guard) {
    return guard->slot->address==(uintptr_t)a&&!memcmp(guard->slot,guard->saved,sizeof(*guard->slot))&&
        pm_generation_lifetimes==guard->lifetimes&&pm_generation_rows==guard->rows;
}
static void pm_generation_guard_refuse(struct pm_acquire *a,const struct pm_generation_guard *guard) {
    /* Only disposition is restored. Revocation is sticky and issued counters
     * cannot move backwards. No restored snapshot becomes borrowable. */
    memcpy(guard->slot,guard->saved,sizeof(*guard->slot));guard->slot->revoked=true;
    if(pm_generation_lifetimes<guard->lifetimes) pm_generation_lifetimes=guard->lifetimes;
    if(pm_generation_rows<guard->rows) pm_generation_rows=guard->rows;
    pm_generation_revoke(a);
}
struct pm_acquire_reference {
    struct pm_acquire *owner;uint64_t lifetime,row;size_t index;int fd;
    struct pm_read_identity identity;
    bool requires_fs_revalidation,acl_capability_unproven,custody_close_unproven,symlinks_unproven;
};
bool pm_acquire_reference_valid(const struct pm_acquire_reference *v) {
    if(!v||!v->owner) return false;
    struct pm_acquire *a=v->owner;
    if(!pm_generation_auth(a,false)||!a->initialized||a->busy||a->in_call||pm_acquire_owner||
        a->poisoned||a->cleanup_attempted||!pm_pending(a->result)||a->result->uncertain||
        a->result->diagnostic_truncated||!a->acl_capability_unproven||v->index>=a->count||
        v->lifetime!=a->lifetime_generation||!v->requires_fs_revalidation||
        !v->acl_capability_unproven||!v->custody_close_unproven||!v->symlinks_unproven) return false;
    const struct pm_generation_owner *g=pm_generation_find(a);
    if(a->sys!=a->fixed_sys||a->context!=a->fixed_context||a->sys!=g->shadow.sys||
        a->context!=g->shadow.context||memcmp(&a->fixed,&g->shadow.fixed,sizeof(a->fixed))||
        !a->sys||memcmp(a->sys,&a->fixed,sizeof(a->fixed))) return false;
    const struct pm_acquire_hold *h=&a->held[v->index];
    return h->generation_live&&h->ready&&h->returned&&!h->quarantined&&!h->close_attempted&&!h->closed&&
        h->fd>=0&&h->fd<64&&v->row==h->row_generation&&v->fd==h->fd&&pm_identity_equal(&v->identity,&h->identity);
}
bool pm_acquire_reference_export(struct pm_acquire *a,size_t index,struct pm_acquire_reference *out) {
    if(!a||!out||!pm_generation_auth(a,false)||index>=a->count||
        pm_rd_overlaps(a,sizeof(*a),out,sizeof(*out))||pm_rd_overlaps(a->result,sizeof(*a->result),out,sizeof(*out))||
        pm_rd_overlaps(a->sys,sizeof(*a->sys),out,sizeof(*out))) return false;
    struct pm_acquire_reference v={.owner=a,.lifetime=a->lifetime_generation,
        .row=a->held[index].row_generation,.index=index,.fd=a->held[index].fd,.identity=a->held[index].identity,
        .requires_fs_revalidation=true,.acl_capability_unproven=true,.custody_close_unproven=true,.symlinks_unproven=true};
    if(!pm_acquire_reference_valid(&v)) return false;
    *out=v;return true; /* PARTIAL/unproven only; no read, adoption or final metadata */
}
static int pm_acquire_linux_open(void *ctx,int parent,const char *name,int flags) {
    (void)ctx;
#if defined(__linux__) && defined(__x86_64__) && defined(SYS_openat)
    return (int)syscall(SYS_openat,parent,name,flags,0);
#else
    (void)parent;(void)name;(void)flags;errno=ENOSYS;return -1;
#endif
}
static ssize_t pm_acquire_linux_link(void *ctx,int fd,const char *name,char *out,size_t n) {
    (void)ctx;
#if defined(__linux__) && defined(__x86_64__) && defined(SYS_readlinkat)
    return (ssize_t)syscall(SYS_readlinkat,fd,name,out,n);
#else
    (void)fd;(void)name;(void)out;(void)n;errno=ENOSYS;return -1;
#endif
}
static int pm_acquire_linux_close(void *ctx,int fd) {
    (void)ctx;
#if defined(__linux__) && defined(__x86_64__) && defined(SYS_close)
    return (int)syscall(SYS_close,fd);
#else
    (void)fd;errno=ENOSYS;return -1;
#endif
}
static const struct pm_acquire_sys pm_acquire_linux={pm_acquire_linux_open,pm_native_linux_statx,
    pm_native_linux_flags,pm_acquire_linux_link,pm_acquire_linux_close};
/* Returned handles must survive a poisoned callback. Do NOT overwrite the
 * syscall return value: open records it before any subsequent refusal gate. */
#define PM_A_CALL(a,ret,call) do { \
    struct pm_acquire pm_a_before=*(a);struct pm_result *pm_a_result=(a)->result; \
    struct pm_generation_guard pm_a_authority=pm_generation_guard_begin(a); \
    (a)->in_call=true;(ret)=(call);bool pm_a_guard=(a)->in_call;(a)->in_call=false; \
    bool pm_a_changed=!pm_a_guard||!pm_generation_guard_same(a,&pm_a_authority)|| \
        memcmp((a),&pm_a_before,sizeof(*(a)))!=0||pm_acquire_owner!=(a)|| \
        memcmp(pm_a_before.sys,&pm_a_before.fixed,sizeof(pm_a_before.fixed))!=0; \
    if(pm_a_changed) {*(a)=pm_a_before;pm_acquire_owner=(a);pm_generation_guard_refuse(a,&pm_a_authority); \
        (a)->poisoned=true;pm_a_result->uncertain=true;pm_fail_code(pm_a_result,PM_ERROR_STATE,"ACQUIRE_CALLBACK_STATE");} \
} while(0)
static bool pm_acquire_reentry(void) {
    if(!pm_acquire_owner) return false;
    pm_acquire_bad(pm_acquire_owner,"ACQUIRE_REENTRY");return true;
}
static bool pm_acquire_bind(struct pm_acquire *a,struct pm_result *r,const struct pm_acquire_sys *sys,void *ctx) {
    if(pm_acquire_reentry()) return false;
    if(!a||!r||!sys||pm_rd_overlaps(a,sizeof(*a),r,sizeof(*r))||pm_rd_overlaps(a,sizeof(*a),sys,sizeof(*sys))||
        pm_rd_overlaps(r,sizeof(*r),sys,sizeof(*sys))) return false;
    struct pm_generation_owner *prior=pm_generation_find(a);
    if(prior&&!prior->terminal) {
        if(a->lifetime_generation==prior->lifetime&&a->result==prior->shadow.result)
            return pm_acquire_bad(a,"ACQUIRE_BIND_REUSE");
        return pm_fail_code(r,PM_ERROR_STATE,"GENERATION_LIVE_ADDRESS");
    }
    if(a->initialized||a->root_attempted||a->busy||a->cleanup_attempted) return pm_acquire_bad(a,"ACQUIRE_BIND_REUSE");
    if(!pm_pending(r)||r->uncertain||r->diagnostic_truncated||a->poisoned||a->count||a->lifetime_generation||a->generation_live||
        !sys->open_at||!sys->stat_at||!sys->flags||!sys->link_at||!sys->close_fd)
        return pm_fail_code(r,PM_ERROR_INTERFACE,"ACQUIRE_BIND");
    for(size_t i=0;i<PM_FS_HOLDS;i++) if(a->held[i].row_generation||a->held[i].generation_live)
        return pm_fail_code(r,PM_ERROR_INTERFACE,"GENERATION_CALLER_SEED");
    uint64_t lifetime;if(!pm_generation_register(a,r,&lifetime)) return false;
    memset(a,0,sizeof(*a));a->lifetime_generation=lifetime;a->generation_live=true;
    a->result=a->fixed_result=r;a->sys=a->fixed_sys=sys;a->fixed=*sys;
    a->context=a->fixed_context=ctx;a->acl_capability_unproven=true;
    a->initialized=true;pm_generation_checkpoint(a);return true;
}
bool pm_acquire_bind_linux(struct pm_acquire *a,struct pm_result *r) {
    return pm_acquire_bind(a,r,&pm_acquire_linux,NULL);
}
static bool pm_acquire_enter(struct pm_acquire *a,const void *out,size_t n,bool cleanup) {
    if(pm_acquire_reentry()) return false;
    if(!a||!pm_generation_recover_result(a)) return false;
    if(!pm_generation_auth(a,cleanup)) {
        struct pm_generation_owner *g=pm_generation_find(a);
        if(g&&g->shadow.result) {g->refused=true;g->shadow.result->uncertain=true;
            pm_fail_code(g->shadow.result,PM_ERROR_STATE,"GENERATION_ENTRY_AUTHORITY");}
        return false;
    }
    if(!a->result) return false;
    if(out&&(pm_rd_overlaps(a,sizeof(*a),out,n)||pm_rd_overlaps(a->result,sizeof(*a->result),out,n)||
        (a->sys&&pm_rd_overlaps(a->sys,sizeof(*a->sys),out,n)))) return false;
    if(!a->initialized||a->busy||a->in_call||a->count>PM_FS_HOLDS||!a->acl_capability_unproven)
        return pm_acquire_bad(a,"ACQUIRE_STATE");
    if(!cleanup&&(a->cleanup_attempted||a->poisoned||!pm_pending(a->result)||a->result->uncertain||a->result->diagnostic_truncated))
        return pm_acquire_bad(a,"ACQUIRE_TERMINAL");
    if(a->sys!=a->fixed_sys||a->context!=a->fixed_context||!a->sys||memcmp(a->sys,&a->fixed,sizeof(a->fixed))) {
        pm_acquire_bad(a,"ACQUIRE_TRANSPORT_PIN");if(!cleanup) return false;
        a->sys=a->fixed_sys;a->context=a->fixed_context;
    }
    a->busy=true;pm_acquire_owner=a;return true;
}
static bool pm_acquire_good(const struct pm_acquire *a) {
    return !a->poisoned&&pm_pending(a->result)&&!a->result->uncertain&&!a->result->diagnostic_truncated;
}
static bool pm_acquire_leave(struct pm_acquire *a,bool ok) {
    a->busy=a->in_call=false;pm_acquire_owner=NULL;pm_generation_checkpoint(a);return ok&&pm_acquire_good(a);
}
/* N1 regular policy is unchanged. Directories/symlinks add separate checked
 * conversion using the SAME mask/device/time representation, no ACL fields. */
static bool pm_acquire_identity(const struct statx *s,struct pm_read_identity *out) {
    if((s->stx_mode&0170000)==0100000) return pm_native_identity(s,out);
    if((s->stx_mask&PM_N_MASK)!=PM_N_MASK||(s->stx_mask&STATX__RESERVED)||s->stx_uid||s->stx_gid||
        !s->stx_ino||!s->stx_mnt_id||!s->stx_nlink||s->stx_size>PM_FILE_LIMIT) return false;
    uint64_t type=s->stx_mode&0170000,mode=s->stx_mode&07777;
    if(type==0040000) {if(mode!=0555&&mode!=0755) return false;}
    else if(type==0120000) {if(mode!=0777||s->stx_nlink!=1||!s->stx_size||s->stx_size>PM_FS_PATH) return false;}
    else return false;
    dev_t device=makedev(s->stx_dev_major,s->stx_dev_minor);
    if(sizeof(dev_t)>8||major(device)!=s->stx_dev_major||minor(device)!=s->stx_dev_minor||(dev_t)(uint64_t)device!=device) return false;
    struct pm_read_identity id={.mount=s->stx_mnt_id,.device=(uint64_t)device,.inode=s->stx_ino,.size=s->stx_size,
        .mode=s->stx_mode,.uid=s->stx_uid,.gid=s->stx_gid,.nlink=s->stx_nlink};
    if(!pm_native_time(s->stx_mtime.tv_sec,s->stx_mtime.tv_nsec,&id.mtime_ns)||
        !pm_native_time(s->stx_ctime.tv_sec,s->stx_ctime.tv_nsec,&id.ctime_ns)) return false;
    *out=id;return true;
}
static bool pm_acquire_observe_impl(struct pm_acquire *a,size_t index,bool first) {
    if(index>=a->count) return pm_acquire_bad(a,"ACQUIRE_INDEX");
    struct pm_acquire_hold *h=&a->held[index];int flags,rc;
    if(!h->returned||h->quarantined||h->close_attempted||(!first&&!h->ready)) return pm_acquire_bad(a,"ACQUIRE_HOLD");
    PM_A_CALL(a,flags,a->fixed.flags(a->context,h->fd,F_GETFD));
    if(!pm_acquire_good(a)||flags!=FD_CLOEXEC) return pm_acquire_bad(a,"ACQUIRE_CLOEXEC");
    PM_A_CALL(a,flags,a->fixed.flags(a->context,h->fd,F_GETFL));
    int relevant=O_PATH|O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK|O_ACCMODE;
    if(!pm_acquire_good(a)||flags<0||(flags&relevant)!=(h->flags&relevant)) return pm_acquire_bad(a,"ACQUIRE_FLAGS");
    struct statx fdstat={0},named={0};struct pm_read_identity fdid,nameid;
    PM_A_CALL(a,rc,a->fixed.stat_at(a->context,h->fd,"",AT_EMPTY_PATH|AT_SYMLINK_NOFOLLOW,PM_N_MASK,&fdstat));
    if(!pm_acquire_good(a)||rc||!pm_acquire_identity(&fdstat,&fdid)) return pm_acquire_bad(a,"ACQUIRE_FD_STATX");
    int parent=h->parent<0?AT_FDCWD:a->held[h->parent].fd;
    PM_A_CALL(a,rc,a->fixed.stat_at(a->context,parent,h->name,AT_SYMLINK_NOFOLLOW,PM_N_MASK,&named));
    if(!pm_acquire_good(a)||rc||!pm_acquire_identity(&named,&nameid)||!pm_identity_equal(&fdid,&nameid)||
        (!first&&!pm_identity_equal(&fdid,&h->identity))) return pm_acquire_bad(a,"ACQUIRE_NAMED_CHANGED");
    uint64_t type=fdid.mode&0170000;
    if((h->intent==PM_A_DIRECTORY&&type!=0040000)||(h->intent==PM_A_LINK&&type!=0120000)||
        (h->intent==PM_A_REGULAR&&type!=0100000)||
        (index&&(fdid.mount!=a->held[0].identity.mount||fdid.device!=a->held[0].identity.device)))
        return pm_acquire_bad(a,"ACQUIRE_TYPE_MOUNT");
    if(h->witness>=0&&!pm_identity_equal(&fdid,&a->held[h->witness].identity)) return pm_acquire_bad(a,"ACQUIRE_READ_SUBSTITUTED");
    if(h->link_seen) {
        char text[PM_FS_PATH+1];ssize_t n;
        PM_A_CALL(a,n,a->fixed.link_at(a->context,h->fd,"",text,sizeof(text)));
        if(!pm_acquire_good(a)||n<=0||n>PM_FS_PATH||(size_t)n!=h->link_size||
            (uint64_t)n!=fdid.size||memchr(text,0,(size_t)n)||memcmp(text,h->link,(size_t)n))
            return pm_acquire_bad(a,"ACQUIRE_RETAINED_LINK_CHANGED");
    }
    if(first) {h->identity=fdid;h->ready=true;}
    return true;
}
static bool pm_acquire_all(struct pm_acquire *a) {
    for(size_t i=0;i<a->count;i++) if(!pm_acquire_observe_impl(a,i,false)) return false;
    return true;
}
static bool pm_acquire_open_impl(struct pm_acquire *a,int parent,const char *name,size_t length,int flags,
    enum pm_acquire_intent intent,size_t *out) {
    if(!out||!name) return pm_acquire_bad(a,"ACQUIRE_OPEN_INTERFACE");
    bool root=parent==-1;int witness=-1;
    if(a->count==PM_FS_HOLDS||(unsigned)intent>(unsigned)PM_A_REGULAR||
        (root?(a->root_attempted||a->count||length!=1||name[0]!='/'||name[1]||flags!=PM_A_ROOT||intent!=PM_A_DIRECTORY):
        (parent<0||(size_t)parent>=a->count||!pm_elf_basename(name,length)||length>255||name[length]||
         (flags!=PM_A_PATH&&flags!=PM_A_READ)||!a->held[parent].ready||a->held[parent].close_attempted||
         (a->held[parent].identity.mode&0170000)!=0040000))) return pm_acquire_bad(a,"ACQUIRE_OPEN_POLICY");
    if(pm_rd_overlaps(a,sizeof(*a),name,length+1)||pm_rd_overlaps(a->result,sizeof(*a->result),name,length+1))
        return pm_acquire_bad(a,"ACQUIRE_NAME_ALIAS");
    if(!root&&flags==PM_A_READ) {
        if(intent!=PM_A_REGULAR) return pm_acquire_bad(a,"ACQUIRE_READ_INTENT");
        for(size_t i=0;i<a->count;i++) if(a->held[i].ready&&a->held[i].parent==parent&&a->held[i].flags==PM_A_PATH&&
            !strcmp(a->held[i].name,name)&&(a->held[i].identity.mode&0170000)==0100000) witness=(int)i;
        if(witness<0) return pm_acquire_bad(a,"ACQUIRE_READ_WITNESS");
    }
    if(!root&&!pm_acquire_all(a)) return false;
    size_t index;if(!pm_generation_reserve_row(a,&index)) return false;
    struct pm_acquire_hold *h=&a->held[index];
    h->fd=-1;h->parent=parent;h->witness=witness;h->flags=flags;h->intent=intent;memcpy(h->name,name,length+1);
    if(root) a->root_attempted=true;
    int fd;PM_A_CALL(a,fd,a->fixed.open_at(a->context,root?AT_FDCWD:a->held[parent].fd,h->name,flags));
    if(fd<0) return pm_acquire_bad(a,"ACQUIRE_OPEN_FAILED");
    for(size_t i=0;i<index;i++) if(a->held[i].returned&&a->held[i].fd==fd) {
        a->return_anomaly=true;a->anomalous_fd=fd;return pm_acquire_bad(a,"ACQUIRE_DUPLICATE_RETURN");
    }
    h->fd=fd;h->returned=true;h->quarantined=fd>=64;
    if(h->quarantined) {a->return_anomaly=true;a->anomalous_fd=fd;}
    if(!pm_acquire_good(a)||h->quarantined) return pm_acquire_bad(a,"ACQUIRE_RETURN_QUARANTINE");
    if(!pm_acquire_observe_impl(a,index,true)||!pm_acquire_all(a)) return false;
    *out=index;return true; /* partial custody only, never pm_fs_meta/pm_fs_ops */
}
static bool pm_acquire_open(struct pm_acquire *a,int parent,const char *name,size_t length,int flags,
    enum pm_acquire_intent intent,size_t *out) {
    if(name&&out&&length<=255&&pm_rd_overlaps(name,length+1,out,sizeof(*out))) return false;
    if(!out||!pm_acquire_enter(a,out,sizeof(*out),false)) return false;
    bool ok=pm_acquire_open_impl(a,parent,name,length,flags,intent,out);return pm_acquire_leave(a,ok);
}
bool pm_acquire_root(struct pm_acquire *a,size_t *out) {
    return pm_acquire_open(a,-1,"/",1,PM_A_ROOT,PM_A_DIRECTORY,out);
}
bool pm_acquire_component(struct pm_acquire *a,size_t parent,const char *name,size_t length,int flags,
    enum pm_acquire_intent intent,size_t *out) {
    if(parent>=PM_FS_HOLDS) return a?pm_acquire_bad(a,"ACQUIRE_PARENT_BOUND"):false;
    return pm_acquire_open(a,(int)parent,name,length,flags,intent,out);
}
bool pm_acquire_observe(struct pm_acquire *a,size_t index) {
    if(!pm_acquire_enter(a,NULL,0,false)) return false;
    bool ok=index<a->count&&pm_acquire_all(a);if(!ok) pm_acquire_bad(a,"ACQUIRE_OBSERVE");
    return pm_acquire_leave(a,ok);
}
bool pm_acquire_link(struct pm_acquire *a,size_t index,char out[PM_FS_PATH+1]) {
    if(!out||!pm_acquire_enter(a,out,PM_FS_PATH+1,false)) return false;
    bool ok=false;char text[PM_FS_PATH+1];ssize_t got;
    if(index>=a->count||!a->held[index].ready||(a->held[index].identity.mode&0170000)!=0120000) {
        pm_acquire_bad(a,"ACQUIRE_LINK_STATE");goto done;
    }
    if(!pm_acquire_all(a)) goto done;
    struct pm_acquire_hold *h=&a->held[index];
    PM_A_CALL(a,got,a->fixed.link_at(a->context,h->fd,"",text,sizeof(text)));
    if(!pm_acquire_good(a)||got<=0||got>PM_FS_PATH||(uint64_t)got!=h->identity.size||memchr(text,0,(size_t)got)) {
        pm_acquire_bad(a,"ACQUIRE_LINK_LENGTH_BYTES");goto done;
    }
    if(h->link_seen&&(h->link_size!=(size_t)got||memcmp(h->link,text,(size_t)got))) {
        pm_acquire_bad(a,"ACQUIRE_LINK_CHANGED");goto done;
    }
    if(!pm_acquire_all(a)) goto done;
    text[got]=0;memcpy(h->link,text,(size_t)got+1);h->link_size=(size_t)got;h->link_seen=true;
    memcpy(out,text,(size_t)got+1);ok=true;
done:
    return pm_acquire_leave(a,ok);
}
bool pm_acquire_release(struct pm_acquire *a) {
    if(pm_acquire_reentry()) return false;
    if(!a) return false;
    struct pm_generation_owner *generation=pm_generation_find(a);
    if(!generation||!pm_generation_recover_result(a)||!pm_generation_auth(a,true)) return false;
    if(generation->terminal) return generation->shadow.cleanup_ok;
    if(!pm_acquire_enter(a,NULL,0,true)) return false;
    pm_generation_revoke(a); /* irrevocable BEFORE the first close callback */
    a->cleanup_attempted=true;a->cleanup_ok=true;
    for(size_t i=a->count;i>0;i--) {
        struct pm_acquire_hold *h=&a->held[i-1];
        if(!h->returned||h->close_attempted) continue;
        h->close_attempted=true;int rc;PM_A_CALL(a,rc,a->fixed.close_fd(a->context,h->fd));
        h->close_result=rc;h->closed=rc==0;
        if(rc||!pm_acquire_good(a)) {a->cleanup_ok=false;pm_acquire_bad(a,"ACQUIRE_CLOSE_UNCERTAIN");}
    }
    bool ok=a->cleanup_ok;a->busy=a->in_call=false;pm_acquire_owner=NULL;
    pm_generation_checkpoint(a);generation->terminal=true;return ok;
}
#undef PM_A_CALL

/* N3a: provisional regular/directory ENODATA observations, NOT pm_fs_meta.
 * Observer FDs remain in N2 custody until its reverse one-shot release. */
struct pm_xattr_sys {ssize_t (*get)(void *,int,const char *,void *,size_t);};
struct pm_xattr_state {
    bool started,busy,in_call,poisoned;unsigned tried;
    size_t witness,observer;ssize_t returns[3];int errors[3];
};
struct pm_xattr_observation {
    size_t witness,observer;struct pm_read_identity identity;unsigned enodata_mask;
    bool acl_capability_unproven,custody_close_unproven,symlinks_unproven;
};
static ssize_t pm_xattr_linux_get(void *ctx,int fd,const char *name,void *value,size_t size) {
    (void)ctx;
#if defined(__linux__) && defined(__x86_64__) && defined(SYS_fgetxattr)
    return (ssize_t)syscall(SYS_fgetxattr,fd,name,value,size);
#else
    (void)fd;(void)name;(void)value;(void)size;errno=ENOSYS;return -1;
#endif
}
static const struct pm_xattr_sys pm_xattr_linux={pm_xattr_linux_get};
static bool pm_xattr_bad(struct pm_acquire *a,struct pm_xattr_state *x,const char *why) {
    x->poisoned=true;return pm_acquire_bad(a,why);
}
/* Preserve raw open returns and capture errno BEFORE any guard/check work.
 * Snapshot both the existing custody and new provisional progress state. */
#define PM_X_CALL(a,x,ret,error,call) do { \
    struct pm_acquire pm_x_a=*(a);struct pm_xattr_state pm_x_x=*(x); \
    struct pm_generation_guard pm_x_authority=pm_generation_guard_begin(a); \
    (a)->in_call=(x)->in_call=true;errno=0;(ret)=(call);(error)=errno; \
    bool pm_x_guard=(a)->in_call&&(x)->in_call;(a)->in_call=(x)->in_call=false; \
    if(!pm_x_guard||!pm_generation_guard_same(a,&pm_x_authority)|| \
        memcmp((a),&pm_x_a,sizeof(*(a)))||memcmp((x),&pm_x_x,sizeof(*(x)))|| \
        pm_acquire_owner!=(a)||memcmp(pm_x_a.sys,&pm_x_a.fixed,sizeof(pm_x_a.fixed))||sys->get!=fixed) { \
        *(a)=pm_x_a;*(x)=pm_x_x;pm_acquire_owner=(a);pm_generation_guard_refuse(a,&pm_x_authority); \
        pm_xattr_bad(a,x,"XATTR_CALLBACK_STATE");} \
} while(0)
static bool pm_xattr_observe_one(struct pm_acquire *a,struct pm_xattr_state *x,size_t index,bool first,
    const struct pm_xattr_sys *sys,ssize_t (*fixed)(void *,int,const char *,void *,size_t)) {
    if(index>=a->count) return pm_xattr_bad(a,x,"XATTR_INDEX");
    struct pm_acquire_hold *h=&a->held[index];int flags,rc,error;
    if(!h->returned||h->quarantined||h->close_attempted||(!first&&!h->ready))
        return pm_xattr_bad(a,x,"XATTR_HOLD");
    PM_X_CALL(a,x,flags,error,a->fixed.flags(a->context,h->fd,F_GETFD));
    if(!pm_acquire_good(a)||x->poisoned||flags!=FD_CLOEXEC) return pm_xattr_bad(a,x,"XATTR_CLOEXEC");
    PM_X_CALL(a,x,flags,error,a->fixed.flags(a->context,h->fd,F_GETFL));
    if(!pm_acquire_good(a)||x->poisoned||flags<0||flags!=(h->flags&~O_CLOEXEC))
        return pm_xattr_bad(a,x,"XATTR_FLAGS");
    struct statx fdstat={0},named={0};struct pm_read_identity fdid,nameid;
    PM_X_CALL(a,x,rc,error,a->fixed.stat_at(a->context,h->fd,"",AT_EMPTY_PATH|AT_SYMLINK_NOFOLLOW,PM_N_MASK,&fdstat));
    if(!pm_acquire_good(a)||x->poisoned||rc||!pm_acquire_identity(&fdstat,&fdid))
        return pm_xattr_bad(a,x,"XATTR_FD_STATX");
    int parent=h->parent<0?AT_FDCWD:a->held[h->parent].fd;
    PM_X_CALL(a,x,rc,error,a->fixed.stat_at(a->context,parent,h->name,AT_SYMLINK_NOFOLLOW,PM_N_MASK,&named));
    if(!pm_acquire_good(a)||x->poisoned||rc||!pm_acquire_identity(&named,&nameid)||!pm_identity_equal(&fdid,&nameid)||
        (!first&&!pm_identity_equal(&fdid,&h->identity))) return pm_xattr_bad(a,x,"XATTR_NAMED_CHANGED");
    uint64_t type=fdid.mode&0170000;
    if((h->intent==PM_A_DIRECTORY&&type!=0040000)||(h->intent==PM_A_LINK&&type!=0120000)||
        (h->intent==PM_A_REGULAR&&type!=0100000)||
        (index&&(fdid.mount!=a->held[0].identity.mount||fdid.device!=a->held[0].identity.device))||
        (h->witness>=0&&!pm_identity_equal(&fdid,&a->held[h->witness].identity)))
        return pm_xattr_bad(a,x,"XATTR_WITNESS_IDENTITY");
    if(h->link_seen) {
        char text[PM_FS_PATH+1];ssize_t n;
        PM_X_CALL(a,x,n,error,a->fixed.link_at(a->context,h->fd,"",text,sizeof(text)));
        if(!pm_acquire_good(a)||x->poisoned||n<=0||n>PM_FS_PATH||(size_t)n!=h->link_size||
            (uint64_t)n!=fdid.size||memchr(text,0,(size_t)n)||memcmp(text,h->link,(size_t)n))
            return pm_xattr_bad(a,x,"XATTR_RETAINED_LINK_CHANGED");
    }
    (void)error;if(first) {h->identity=fdid;h->ready=true;}return true;
}
static bool pm_xattr_observe_all(struct pm_acquire *a,struct pm_xattr_state *x,
    const struct pm_xattr_sys *sys,ssize_t (*fixed)(void *,int,const char *,void *,size_t)) {
    for(size_t i=0;i<a->count;i++) if(!pm_xattr_observe_one(a,x,i,false,sys,fixed)) return false;
    return true;
}
static bool pm_xattr_probe_with(struct pm_acquire *a,struct pm_xattr_state *x,size_t witness,
    const struct pm_xattr_sys *sys,void *context,struct pm_xattr_observation *out) {
    if(pm_acquire_reentry()) return false;
    if(!a||!x||!sys||!out||!a->result) return false;
    const void *objects[]={a,x,sys,out,a->result};
    const size_t sizes[]={sizeof(*a),sizeof(*x),sizeof(*sys),sizeof(*out),sizeof(*a->result)};
    for(size_t i=0;i<5;i++) for(size_t j=0;j<i;j++) if(pm_rd_overlaps(objects[i],sizes[i],objects[j],sizes[j])) return false;
    if(!pm_acquire_enter(a,out,sizeof(*out),false)) return false;
    bool ok=false;ssize_t (*fixed)(void *,int,const char *,void *,size_t)=sys->get;
    if(x->started||x->busy||x->in_call||x->poisoned||x->tried||!fixed||witness>=a->count||a->count>=PM_FS_HOLDS) {
        pm_xattr_bad(a,x,"XATTR_STATE_OR_BOUND");goto done;
    }
    /* Cached links require readlinkat during custody revalidation. N3a's
     * closed transport contract excludes it, even for a different witness. */
    for(size_t i=0;i<a->count;i++) if(a->held[i].link_seen) {
        pm_xattr_bad(a,x,"XATTR_CACHED_LINK_CUSTODY_UNPROVEN");goto done;
    }
    x->started=x->busy=true;x->witness=witness;x->observer=SIZE_MAX;
    struct pm_acquire_hold *source=&a->held[witness];uint64_t type=source->identity.mode&0170000;
    if(type==0120000) {pm_xattr_bad(a,x,"XATTR_SYMLINK_UNPROVEN");goto done;}
    if(!source->ready||source->close_attempted||source->flags!=PM_A_PATH||source->parent<0||
        (size_t)source->parent>=witness||(type!=0040000&&type!=0100000)) {
        pm_xattr_bad(a,x,"XATTR_OWNED_PARENT_WITNESS_REQUIRED");goto done;
    }
    const struct pm_acquire_hold *parent=&a->held[source->parent];
    if(!parent->ready||parent->close_attempted||(parent->identity.mode&0170000)!=0040000) {
        pm_xattr_bad(a,x,"XATTR_PARENT_CUSTODY");goto done;
    }
    if(!pm_xattr_observe_all(a,x,sys,fixed)) goto done;
    size_t index;if(!pm_generation_reserve_row(a,&index)) goto done;
    struct pm_acquire_hold *h=&a->held[index];
    h->fd=-1;h->parent=source->parent;h->witness=(int)witness;
    h->intent=type==0040000?PM_A_DIRECTORY:PM_A_REGULAR;
    h->flags=PM_A_READ|(type==0040000?O_DIRECTORY:0);memcpy(h->name,source->name,sizeof(h->name));
    int fd,error;
    PM_X_CALL(a,x,fd,error,a->fixed.open_at(a->context,a->held[h->parent].fd,h->name,h->flags));
    (void)error;
    if(fd<0) {pm_xattr_bad(a,x,"XATTR_OBSERVER_OPEN");goto done;}
    for(size_t i=0;i<index;i++) if(a->held[i].returned&&a->held[i].fd==fd) {
        a->return_anomaly=true;a->anomalous_fd=fd;pm_xattr_bad(a,x,"XATTR_DUPLICATE_RETURN");goto done;
    }
    h->fd=fd;h->returned=true;h->quarantined=fd>=64;x->observer=index;
    if(h->quarantined) {a->return_anomaly=true;a->anomalous_fd=fd;}
    if(!pm_acquire_good(a)||x->poisoned||sys->get!=fixed||h->quarantined) {
        pm_xattr_bad(a,x,"XATTR_OBSERVER_QUARANTINE");goto done;
    }
    /* N2 identity policy, with BOTH lifecycle states checked per callback. */
    if(!pm_xattr_observe_one(a,x,index,true,sys,fixed)) goto done;
    if(!pm_xattr_observe_all(a,x,sys,fixed)) goto done;
    static const char *const names[]={"system.posix_acl_access","system.posix_acl_default","security.capability"};
    for(unsigned i=0;i<3;i++) {
        ssize_t result;int saved_errno;x->tried|=1U<<i;
        PM_X_CALL(a,x,result,saved_errno,fixed(context,h->fd,names[i],NULL,0));
        x->returns[i]=result;x->errors[i]=saved_errno;
        if(!pm_acquire_good(a)||x->poisoned||sys->get!=fixed||result!=-1||saved_errno!=ENODATA) {
            pm_xattr_bad(a,x,result>=0?"XATTR_PRESENT":"XATTR_ABSENCE_UNPROVEN");goto done;
        }
    }
    if(!pm_xattr_observe_all(a,x,sys,fixed)) goto done;
    struct pm_xattr_observation candidate;memset(&candidate,0,sizeof(candidate));
    candidate.witness=witness;candidate.observer=index;candidate.identity=h->identity;candidate.enodata_mask=7;
    candidate.acl_capability_unproven=candidate.custody_close_unproven=candidate.symlinks_unproven=true;
    memcpy(out,&candidate,sizeof(candidate));ok=true;
done:
    x->busy=x->in_call=false;if(!ok) x->poisoned=true;
    return pm_acquire_leave(a,ok);
}
bool pm_xattr_probe_linux(struct pm_acquire *a,struct pm_xattr_state *x,size_t witness,
    struct pm_xattr_observation *out) {
    return pm_xattr_probe_with(a,x,witness,&pm_xattr_linux,NULL,out);
}
#undef PM_X_CALL

/* C0: typed N1-compatible borrowed input and synthetic read accounting only.
 * No native/Linux bind, read/hash/ELF execution, close or ownership transfer.
 * Private process-lifetime accounting cannot be reset by caller snapshots. */
#define PM_C0_ENTRIES 64
struct pm_c0_sum {uint64_t high,low;bool debt;};
struct pm_c0_borrow {
    size_t entry;struct pm_acquire_reference source;int n1_fd,flags;
    struct pm_read_identity n1_baseline;enum pm_result_state state;
    bool filesystem_partial,requires_fs_revalidation,acl_capability_unproven,custody_close_unproven,symlinks_unproven;
    struct pm_c0_sum charged;uint64_t attempts; /* informational snapshots only */
};
struct pm_c0_outcome {int64_t returned;int error;};
struct pm_c0_observation {
    enum pm_result_state state;struct pm_c0_sum charged,entry_charged;uint64_t attempts,entry_attempts;
    bool filesystem_partial,requires_fs_revalidation,acl_capability_unproven,custody_close_unproven,symlinks_unproven;
    bool accounting_uncertain;
};
struct pm_c0_entry {
    uintptr_t address;struct pm_acquire_reference source;int flags;
    const struct pm_acquire_sys *sys;struct pm_acquire_sys fixed;void *context;struct pm_result *result;
    struct pm_c0_sum charged;uint64_t attempts;bool refused;
};
static struct {
    struct pm_c0_entry entries[PM_C0_ENTRIES];size_t count,active;
    struct pm_c0_sum charged;uint64_t attempts;
    bool busy,uncertain,arithmetic_overflow;
} pm_c0;
#ifdef PM_TEST
/* Only the native source model can inject an interruption between reservation
 * and publication. Production has no callback or read transport here. */
static void (*pm_c0_test_hook)(void);
#endif
static bool pm_c0_ref_equal(const struct pm_acquire_reference *a,const struct pm_acquire_reference *b) {
    return a->owner==b->owner&&a->lifetime==b->lifetime&&a->row==b->row&&a->index==b->index&&a->fd==b->fd&&
        pm_identity_equal(&a->identity,&b->identity)&&a->requires_fs_revalidation==b->requires_fs_revalidation&&
        a->acl_capability_unproven==b->acl_capability_unproven&&a->custody_close_unproven==b->custody_close_unproven&&
        a->symlinks_unproven==b->symlinks_unproven;
}
static const struct pm_generation_owner *pm_c0_owner(uintptr_t address,uint64_t lifetime) {
    for(size_t i=0;i<PM_GENERATION_OWNERS;i++) {
        const struct pm_generation_owner *g=&pm_generation_owners[i];
        if(g->address==address&&g->lifetime==lifetime&&!g->revoked&&!g->terminal&&!g->refused) return g;
    }
    return NULL; /* no dereference of historical owner storage */
}
static bool pm_c0_reference(const struct pm_acquire_reference *v) {
    if(!v||!v->owner||!pm_c0_owner((uintptr_t)v->owner,v->lifetime)||(pm_native_owner&&pm_native_owner!=pm_c1_native)||
        !pm_acquire_reference_valid(v)) return false;
    struct pm_acquire_reference fresh;
    if(!pm_acquire_reference_export(v->owner,v->index,&fresh)||!pm_c0_ref_equal(v,&fresh)||
        !pm_native_policy(&v->identity)||v->owner->held[v->index].flags!=PM_A_READ) return false;
    for(size_t i=0;i<v->owner->count;i++) if(v->owner->held[i].link_seen) return false;
    return true;
}
static bool pm_c0_pinned(const struct pm_c0_entry *e) {
    if(!pm_c0_owner(e->address,e->source.lifetime)) return false;
    if(!pm_c0_reference(&e->source)) return false;
    const struct pm_acquire *a=e->source.owner;
    return e->flags==a->held[e->source.index].flags&&e->sys==a->fixed_sys&&e->sys==a->sys&&
        e->context==a->fixed_context&&e->context==a->context&&e->result==a->fixed_result&&e->result==a->result&&
        !memcmp(&e->fixed,&a->fixed,sizeof(e->fixed))&&!memcmp(e->sys,&e->fixed,sizeof(e->fixed));
}
static bool pm_c0_enter(void) {
    if(pm_c0.busy) {
        pm_c0.uncertain=true;
        if(pm_c0.active<pm_c0.count) pm_c0.entries[pm_c0.active].refused=true;
        return false;
    }
    pm_c0.busy=true;pm_c0.active=SIZE_MAX;return true;
}
static bool pm_c0_leave(bool ok) {
    if(!ok) pm_c0.uncertain=true;
    pm_c0.busy=false;pm_c0.active=SIZE_MAX;return ok;
}
/* Exact two-limb sum. The mathematically unrepresentable tail is absorbing
 * positive debt, never zero/wrap/remaining budget. All later reads refuse. */
static bool pm_c0_add(struct pm_c0_sum *s,uint64_t n) {
    uint64_t low,high;
    if(s->debt) return false;
    if(pm_add_u64(s->low,n,&low)) {s->low=low;return true;}
    low=n-(UINT64_MAX-s->low)-1;
    if(!pm_add_u64(s->high,1,&high)) {s->high=s->low=UINT64_MAX;s->debt=true;return false;}
    s->high=high;s->low=low;return false; /* charged carry is a uint64 overflow attempt */
}
static bool pm_c0_charge(struct pm_c0_entry *e,uint64_t n) {
    uint64_t next;bool exact=true;
    if(pm_add_u64(pm_c0.attempts,1,&next)) pm_c0.attempts=next;else exact=false;
    if(pm_add_u64(e->attempts,1,&next)) e->attempts=next;else exact=false;
    if(!pm_c0_add(&pm_c0.charged,n)) exact=false;
    if(!pm_c0_add(&e->charged,n)) exact=false;
    if(!exact) pm_c0.arithmetic_overflow=true;
    return exact&&!pm_c0.arithmetic_overflow&&!pm_c0.charged.debt&&!pm_c0.charged.high&&
        pm_c0.charged.low<=PM_READ_LIMIT;
}
static bool pm_c0_output_safe(const struct pm_acquire_reference *v,const void *out,size_t size) {
    const struct pm_acquire *a=v->owner;
    return !pm_rd_overlaps(out,size,&pm_c0,sizeof(pm_c0))&&!pm_rd_overlaps(out,size,a,sizeof(*a))&&
        !pm_rd_overlaps(out,size,a->result,sizeof(*a->result))&&!pm_rd_overlaps(out,size,a->sys,sizeof(*a->sys));
}
bool pm_c0_handoff(const struct pm_acquire_reference *v,struct pm_c0_borrow *out) {
    if(!pm_c0_enter()) return false;
    bool ok=false;size_t index=SIZE_MAX;
    if(!v||!out||pm_rd_overlaps(v,sizeof(*v),out,sizeof(*out))||
        !pm_c0_reference(v)||!pm_c0_output_safe(v,out,sizeof(*out))) goto done;
    for(size_t i=0;i<pm_c0.count;i++) {
        struct pm_c0_entry *e=&pm_c0.entries[i];
        if(e->address==(uintptr_t)v->owner&&e->source.lifetime==v->lifetime&&
            pm_c0_ref_equal(&e->source,v)) {index=i;break;}
        if(pm_c0_owner(e->address,e->source.lifetime)&&
            (e->source.fd==v->fd||(e->source.identity.mount==v->identity.mount&&
             e->source.identity.device==v->identity.device&&e->source.identity.inode==v->identity.inode))) goto done;
    }
    if(index==SIZE_MAX) {
        if(pm_c0.count==PM_C0_ENTRIES) goto done;
        index=pm_c0.count++;struct pm_c0_entry *e=&pm_c0.entries[index];
        e->address=(uintptr_t)v->owner;e->source=*v;e->flags=v->owner->held[v->index].flags;
        e->sys=v->owner->fixed_sys;e->fixed=v->owner->fixed;e->context=v->owner->fixed_context;
        e->result=v->owner->fixed_result;
    }
    struct pm_c0_entry *e=&pm_c0.entries[index];pm_c0.active=index;
    if(e->refused||!pm_c0_pinned(e)) goto done;
    struct pm_c0_borrow candidate={0};
    candidate.entry=index;candidate.source=e->source;candidate.n1_fd=e->source.fd;candidate.flags=e->flags;
    candidate.n1_baseline=e->source.identity;candidate.state=PM_RESULT_PARTIAL;
    candidate.filesystem_partial=candidate.requires_fs_revalidation=candidate.acl_capability_unproven=
        candidate.custody_close_unproven=candidate.symlinks_unproven=true;
    candidate.charged=pm_c0.charged;candidate.attempts=pm_c0.attempts;*out=candidate;ok=true;
done:
    return pm_c0_leave(ok);
}
static bool pm_c0_reserve_current(struct pm_c0_entry *,uint64_t);
bool pm_c0_read(const struct pm_c0_borrow *v,uint64_t offset,uint64_t requested,
    const struct pm_c0_outcome *outcome,struct pm_c0_observation *out) {
    if(!pm_c0_enter()) return false;
    bool ok=false;uint64_t end;
    if(!v||!outcome||!out||v->entry>=pm_c0.count||
        pm_rd_overlaps(v,sizeof(*v),out,sizeof(*out))||pm_rd_overlaps(outcome,sizeof(*outcome),out,sizeof(*out))||
        pm_rd_overlaps(v,sizeof(*v),&pm_c0,sizeof(pm_c0))) goto done;
    struct pm_c0_entry *e=&pm_c0.entries[v->entry];
    if(!pm_c0_pinned(e)||!pm_c0_ref_equal(&v->source,&e->source)||v->flags!=e->flags||
        v->n1_fd!=e->source.fd||!pm_identity_equal(&v->n1_baseline,&e->source.identity)||
        v->state!=PM_RESULT_PARTIAL||!v->filesystem_partial||!v->requires_fs_revalidation||
        !v->acl_capability_unproven||!v->custody_close_unproven||!v->symlinks_unproven||
        !pm_c0_output_safe(&v->source,out,sizeof(*out))) goto done;
    pm_c0.active=v->entry;
    /* Charge BEFORE range/outcome validation and before the synthetic seam.
     * Even already-refused entry attempts retain their authenticated charge. */
    bool charged=pm_c0_reserve_current(e,requested);
    if(!charged||!requested||requested>PM_READ_CHUNK||
        !pm_add_u64(offset,requested,&end)||end>e->source.identity.size) {e->refused=true;goto done;}
    struct pm_c0_outcome injected=*outcome;
#ifdef PM_TEST
    if(pm_c0_test_hook) pm_c0_test_hook();
#endif
    if(e->refused||!pm_c0_pinned(e)||injected.error||injected.returned<0||
        (uint64_t)injected.returned!=requested) {e->refused=true;goto done;}
    struct pm_c0_observation candidate={0};
    candidate.state=PM_RESULT_PARTIAL;candidate.charged=pm_c0.charged;candidate.entry_charged=e->charged;
    candidate.attempts=pm_c0.attempts;candidate.entry_attempts=e->attempts;candidate.accounting_uncertain=pm_c0.uncertain;
    candidate.filesystem_partial=candidate.requires_fs_revalidation=candidate.acl_capability_unproven=
        candidate.custody_close_unproven=candidate.symlinks_unproven=true;
    *out=candidate;ok=true;
done:
    return pm_c0_leave(ok);
}

/* C1: custody-bound use of the existing N1 hash pipeline. */
struct pm_c1_observation {unsigned char digest[32];struct pm_c0_observation accounting;};
static size_t pm_c1_custody_count;
static bool pm_c0_reserve_current(struct pm_c0_entry *e,uint64_t requested) {
    if(!pm_c0.busy||pm_c0.active>=pm_c0.count||e!=&pm_c0.entries[pm_c0.active]||!pm_c0_pinned(e)) return false;
    bool charged=pm_c0_charge(e,requested);
    if(!charged||e->refused) {e->refused=true;return false;}
    return true;
}
static bool pm_c1_call_guard(struct pm_native *n) {
    if(!pm_c1_native) return true; /* standalone N1 remains unchanged */
    if(n!=pm_c1_native||!pm_c0.busy||pm_c0.active>=pm_c0.count||
        pm_native_owner!=n||n->sys!=&pm_native_linux||n->fixed_sys!=&pm_native_linux||
        n->context||n->fixed_context||memcmp(&n->fixed_ops,&pm_native_linux,sizeof(pm_native_linux))) return false;
    struct pm_c0_entry *e=&pm_c0.entries[pm_c0.active];
    return !e->refused&&pm_c0_pinned(e)&&e->source.owner->count==pm_c1_custody_count&&n->fd==e->source.fd&&n->fixed_fd==e->source.fd&&
        n->result==e->result&&n->fixed_result==e->result&&
        pm_identity_equal(&n->baseline,&e->source.identity)&&
        pm_identity_equal(&n->fixed_baseline,&e->source.identity)&&n->requires_fs_revalidation;
}
static bool pm_c1_reserve(struct pm_native *n,size_t requested) {
    if(!pm_c1_native) return true;
    if(!pm_c1_call_guard(n)) return pm_native_bad(n,"C1_READ_AUTHORITY");
    if(!pm_c0_reserve_current(&pm_c0.entries[pm_c0.active],requested))
        return pm_native_bad(n,"C1_SHARED_RESERVATION");
    return true;
}
bool pm_c1_hash_pass(const struct pm_acquire_reference *reference,struct pm_read_ledger *ledger,
    struct pm_read_file *file,enum pm_hash_kind kind,struct pm_c1_observation *out) {
    if(pm_c1_native||pm_c0.busy) {
        (void)pm_c0_enter(); /* sticky reentry; never clear the outer operation */
        if(pm_c1_native) pm_native_bad(pm_c1_native,"C1_REENTRY");
        return false;
    }
    if(!reference||!ledger||!file||!out||pm_native_owner||pm_acquire_owner||
        pm_rd_overlaps(out,sizeof(*out),reference,sizeof(*reference))||
        pm_rd_overlaps(out,sizeof(*out),ledger,sizeof(*ledger))||
        pm_rd_overlaps(out,sizeof(*out),file,sizeof(*file))) return false;
    struct pm_c0_borrow view;
    if(!pm_c0_handoff(reference,&view)||!pm_c0_output_safe(reference,out,sizeof(*out))||
        !pm_c0_output_safe(reference,ledger,sizeof(*ledger))||!pm_c0_output_safe(reference,file,sizeof(*file))||
        pm_rd_overlaps(reference,sizeof(*reference),ledger,sizeof(*ledger))||
        pm_rd_overlaps(reference,sizeof(*reference),file,sizeof(*file))) return false;
    if(!pm_c0_enter()) return false;
    bool ok=false;struct pm_native native={0};struct pm_c1_observation candidate={0};
    pm_c0.active=view.entry;struct pm_c0_entry *e=&pm_c0.entries[view.entry];
    if(!pm_c0_pinned(e)||!pm_c0_ref_equal(reference,&e->source)||ledger->result!=e->result||
        !pm_identity_equal(&file->baseline,&e->source.identity)) goto done;
    /* Internal fixed Linux bind only: caller FD, syscall table, context or
     * supplied C0 outcome cannot authorize this facade. */
    if(!pm_native_bind_linux(&native,e->result,e->source.fd,&e->source.identity)) goto done;
    pm_c1_custody_count=e->source.owner->count;pm_c1_native=&native;
    ok=pm_native_hash_pass(&native,ledger,file,kind,candidate.digest);
    if(!pm_c0_pinned(e)||e->source.owner->count!=pm_c1_custody_count||e->refused||!pm_pending(e->result)||e->result->uncertain||
        e->result->diagnostic_truncated||native.poisoned) ok=false;
    pm_c1_native=NULL;pm_c1_custody_count=0;
    if(!ok) goto done;
    candidate.accounting=(struct pm_c0_observation){.state=PM_RESULT_PARTIAL,.charged=pm_c0.charged,
        .entry_charged=e->charged,.attempts=pm_c0.attempts,.entry_attempts=e->attempts,
        .filesystem_partial=true,.requires_fs_revalidation=true,.acl_capability_unproven=true,
        .custody_close_unproven=true,.symlinks_unproven=true,.accounting_uncertain=pm_c0.uncertain};
    *out=candidate;
done:
    pm_c1_native=NULL;pm_c1_custody_count=0;
    if(!ok) {e->refused=true;e->result->uncertain=true;pm_fail_code(e->result,PM_ERROR_READ,"C1_HASH_PASS");}
    return pm_c0_leave(ok);
}

#ifndef PM_TEST
int main(int argc,char **argv) {
    (void)argv;
    const char *reason=argc==1?"EXTERNAL_OBSERVER_BOOTSTRAP_UNAUTHENTICATED":"NO_ARGUMENT_INTERFACE";
    printf("{\"claim\":\"%s\",\"status\":\"UNKNOWN\",\"admission\":false,\"qualified\":false,"
        "\"assumptionsVerified\":false,\"productionExecuted\":false,\"observationComplete\":false,"
        "\"reason\":\"%s\",\"startup\":\"UNOBSERVED\",\"imports\":\"UNOBSERVED\","
        "\"sourcePyc\":\"UNOBSERVED\",\"nativeExtensions\":\"UNOBSERVED\",\"dynamicLoads\":\"UNOBSERVED\","
        "\"writeBehavior\":\"UNOBSERVED\",\"fullRuntime\":\"UNOBSERVED\",\"DEquivalence\":\"UNOBSERVED\"}\n",PM_CLAIM,reason);
    return 2;
}
#endif
