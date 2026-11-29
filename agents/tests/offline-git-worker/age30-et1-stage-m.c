/* AGE30 ET1 Stage M. SOURCE_ONLY_UNBUILT_UNTESTED.
 * Linux C17; no candidate-content open, subprocess, network, environment,
 * self-read, root override, receiver implementation, or automatic retry.
 * External launch custody and reviewed framing remain invocation gates.
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>
#include <inttypes.h>
#include <limits.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <dirent.h>

#define M_CONTRACT "7021e3138026803dbc0f13df48b024ade7ff7750869f5d426d7e88a48dc905d2"
#define M_ROOT "/home/dormael/buzz-agents/developer-a/workspace/.scratch"
#define M_DIRS 64U
#define M_NODES 70U
#define M_ENTRIES UINT64_C(4096)
#define M_NAMES UINT64_C(131072)
#define M_CANDIDATES 16U
#define M_REPORT 16384U
#define M_NS UINT64_C(1000000000)
#define M_DEADLINE UINT64_C(2000000000)
#define M_PATH 400U

enum m_reason {
    M_NONE, M_INVALID_ARGUMENT, M_UID_MISMATCH, M_TRAVERSAL_LIMIT,
    M_UNSAFE_CANDIDATE, M_UNSAFE_DIRECTORY, M_OVERSIZED_CANDIDATE,
    M_LIMIT_EXCEEDED, M_DEADLINE_HIT, M_MUTATION, M_REPEATED_DIRECTORY,
    M_UNSUPPORTED_MOUNT_ID, M_TYPE_UNKNOWN, M_CLOCK_ERROR, M_IO_ERROR,
    M_SERIALIZATION_ERROR
};
static const char *const m_reasons[] = {
    "NONE", "INVALID_ARGUMENT", "UID_MISMATCH", "TRAVERSAL_LIMIT",
    "UNSAFE_CANDIDATE", "UNSAFE_DIRECTORY", "OVERSIZED_CANDIDATE",
    "LIMIT_EXCEEDED", "DEADLINE", "MUTATION", "REPEATED_DIRECTORY",
    "UNSUPPORTED_MOUNT_ID", "TYPE_UNKNOWN", "CLOCK_ERROR", "IO_ERROR",
    "SERIALIZATION_ERROR"
};
struct m_identity {
    int64_t ctime_ns;
    uint64_t dev_major, dev_minor, gid, inode, mode, mount_id;
    int64_t mtime_ns;
    uint64_t nlink, size, uid;
};
struct m_entry { char name[256]; size_t length; unsigned char type; };
struct m_ops {
    int (*clock_ns)(void *, uint64_t *);
    int (*uids)(void *, uint64_t [3]);
    int (*open_slash)(void *);
    int (*named)(void *, int, const char *, struct m_identity *);
    int (*held)(void *, int, struct m_identity *);
    int (*open_directory)(void *, int, const char *);
    int (*next)(void *, int, struct m_entry *); /* 1 entry, 0 EOF, -1 error */
    void (*release)(void *, int); /* descriptor release only; no observations */
    int (*send)(void *, const char *, size_t, const char [65]);
};
struct m_node {
    struct m_identity baseline;
    int fd, parent;
    unsigned depth;
    char name[103], relative[M_PATH];
    bool scope, validated;
};
struct m_candidate {
    struct m_identity identity, containing;
    unsigned parent;
    char basename[16], relative[M_PATH];
};
struct m_pins { char nonce[65], helper[65], runtime[65]; };
struct m_state {
    const struct m_ops *ops;
    void *context;
    struct m_pins pins;
    uint64_t uid[3], start, last, deadline;
    uint64_t scope_directories, yielded_entries, entry_name_bytes, occurrences;
    unsigned node_count, candidate_count, ancestor_count;
    struct m_node nodes[M_NODES];
    struct m_candidate candidates[M_CANDIDATES];
    enum m_reason reason;
    bool actor_known, clock_started, complete, root_valid;
};

static bool m_fail(struct m_state *s, enum m_reason reason)
{
    if (s->reason == M_NONE) s->reason = reason;
    s->complete = false;
    return false;
}
static bool m_add(uint64_t a, uint64_t b, uint64_t *out)
{
    if (b > UINT64_MAX - a) return false;
    *out = a + b;
    return true;
}
static bool m_timestamp(int64_t seconds, uint32_t nanos, int64_t *out)
{
    const int64_t billion = INT64_C(1000000000);
    int64_t a, b;
    if (nanos >= UINT32_C(1000000000)) return false;
    if (seconds >= 0) {
        if (seconds > INT64_MAX / billion) return false;
        a = seconds * billion;
        b = (int64_t)nanos;
        if (a > INT64_MAX - b) return false;
        *out = a + b;
    } else {
        /* Avoid overflowing seconds*billion at the negative boundary. */
        a = seconds + 1;
        if (a < INT64_MIN / billion) return false;
        a *= billion;
        b = billion - (int64_t)nanos;
        if (a < INT64_MIN + b) return false;
        *out = a - b;
    }
    return true;
}
static bool m_tick(struct m_state *s)
{
    uint64_t now;
    if (s->reason != M_NONE) return false;
    if (s->ops->clock_ns(s->context, &now) != 0 || now < s->last)
        return m_fail(s, M_CLOCK_ERROR);
    s->last = now;
    if (now >= s->deadline) return m_fail(s, M_DEADLINE_HIT);
    return true;
}
static bool m_identity_equal(const struct m_identity *a, const struct m_identity *b)
{
    return a->ctime_ns == b->ctime_ns && a->dev_major == b->dev_major &&
        a->dev_minor == b->dev_minor && a->gid == b->gid &&
        a->inode == b->inode && a->mode == b->mode && a->mount_id == b->mount_id &&
        a->mtime_ns == b->mtime_ns && a->nlink == b->nlink &&
        a->size == b->size && a->uid == b->uid;
}
static bool m_same_directory(const struct m_identity *a, const struct m_identity *b)
{
    return a->dev_major == b->dev_major && a->dev_minor == b->dev_minor &&
        a->inode == b->inode && a->mount_id == b->mount_id;
}
static bool m_same_mount(const struct m_identity *a, const struct m_identity *b)
{
    return a->dev_major == b->dev_major && a->dev_minor == b->dev_minor &&
        a->mount_id == b->mount_id;
}
static bool m_metadata(struct m_state *s, int fd, const char *name,
                       struct m_identity *out)
{
    int rc;
    if (!m_tick(s)) return false;
    rc = name ? s->ops->named(s->context, fd, name, out) :
                s->ops->held(s->context, fd, out);
    if (!m_tick(s)) return false;
    if (rc == -2) return m_fail(s, M_UNSUPPORTED_MOUNT_ID);
    if (rc != 0) return m_fail(s, M_IO_ERROR);
    return true;
}
static bool m_safe_directory(struct m_state *s, const struct m_identity *id,
                             bool scope, bool root)
{
    if ((id->mode & (uint64_t)S_IFMT) != (uint64_t)S_IFDIR ||
        (id->mode & UINT64_C(0022)) != 0)
        return m_fail(s, M_UNSAFE_DIRECTORY);
    if (scope) {
        if (id->uid != UINT64_C(10001) ||
            (root && (id->mode & UINT64_C(07777)) != UINT64_C(0700)))
            return m_fail(s, M_UNSAFE_DIRECTORY);
        if (!root && !m_same_mount(id, &s->nodes[6].baseline))
            return m_fail(s, M_UNSAFE_DIRECTORY);
    } else if (id->uid != 0 && id->uid != UINT64_C(1000) &&
               id->uid != UINT64_C(10001)) return m_fail(s, M_UNSAFE_DIRECTORY);
    return true;
}
static bool m_recheck_node(struct m_state *s, unsigned index)
{
    const struct m_node *n = &s->nodes[index];
    struct m_identity held, named;
    if (!m_metadata(s, n->fd, NULL, &held)) return false;
    if (!m_identity_equal(&held, &n->baseline)) return m_fail(s, M_MUTATION);
    if (n->parent >= 0) {
        if (!m_metadata(s, s->nodes[(unsigned)n->parent].fd, n->name, &named))
            return false;
        if (!m_identity_equal(&named, &n->baseline)) return m_fail(s, M_MUTATION);
    }
    return true;
}
static bool m_open_node(struct m_state *s, int parent, const char *name,
                        const char *relative, unsigned depth, bool scope)
{
    struct m_identity baseline, held, named;
    struct m_node *n;
    unsigned i;
    int fd;
    if (scope && s->scope_directories >= M_DIRS) return m_fail(s, M_LIMIT_EXCEEDED);
    if (s->node_count >= M_NODES || strlen(name) >= sizeof(s->nodes[0].name) ||
        strlen(relative) >= M_PATH) return m_fail(s, M_LIMIT_EXCEEDED);
    if (!m_metadata(s, s->nodes[(unsigned)parent].fd, name, &baseline) ||
        !m_safe_directory(s, &baseline, scope, scope && depth == 0)) return false;
    for (i = 0; i < s->node_count; ++i)
        if (m_same_directory(&baseline, &s->nodes[i].baseline))
            return m_fail(s, M_REPEATED_DIRECTORY);
    if (!m_tick(s)) return false;
    fd = s->ops->open_directory(s->context, s->nodes[(unsigned)parent].fd, name);
    /* Retain even a just-opened descriptor before checking the post-op clock. */
    if (fd >= 0) {
        n = &s->nodes[s->node_count++];
        memset(n, 0, sizeof(*n));
        n->fd = fd; n->parent = parent; n->depth = depth; n->scope = scope;
        n->baseline = baseline;
        memcpy(n->name, name, strlen(name) + 1);
        memcpy(n->relative, relative, strlen(relative) + 1);
        if (scope) ++s->scope_directories;
    }
    if (!m_tick(s)) return false;
    if (fd < 0) return m_fail(s, M_IO_ERROR);
    if (!m_metadata(s, fd, NULL, &held) ||
        !m_metadata(s, s->nodes[(unsigned)parent].fd, name, &named)) return false;
    if (!m_identity_equal(&baseline, &held) || !m_identity_equal(&baseline, &named))
        return m_fail(s, M_MUTATION);
    s->nodes[s->node_count - 1].validated = true;
    return true;
}
static bool m_component(const char *name, size_t length, bool direct)
{
    size_t i = direct ? 6U : 0U;
    if (direct && (length < 7U || memcmp(name, "age30-", 6) != 0)) return false;
    if (length <= i || length - i > 96U) return false;
    for (; i < length; ++i) {
        unsigned char c = (unsigned char)name[i];
        bool alnum = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                     (c >= '0' && c <= '9');
        if (!alnum && ((direct && i == 6U) || (!direct && i == 0U) ||
            (c != '.' && c != '_' && c != '-'))) return false;
    }
    return true;
}
static bool m_count_entry(struct m_state *s, size_t length)
{
    uint64_t entries, bytes;
    if (!m_add(s->yielded_entries, 1, &entries) ||
        !m_add(s->entry_name_bytes, (uint64_t)length, &bytes))
        return m_fail(s, M_LIMIT_EXCEEDED);
    s->yielded_entries = entries; s->entry_name_bytes = bytes;
    if (entries > M_ENTRIES || bytes > M_NAMES) return m_fail(s, M_LIMIT_EXCEEDED);
    return true;
}
static bool m_candidate(struct m_state *s, unsigned parent, const char *name,
                         const char *relative)
{
    struct m_identity id;
    struct m_candidate c;
    uint64_t count;
    unsigned pos, i;
    if (!m_add(s->occurrences, 1, &count)) return m_fail(s, M_LIMIT_EXCEEDED);
    s->occurrences = count;
    if (count > M_CANDIDATES) return m_fail(s, M_LIMIT_EXCEEDED);
    if (!m_metadata(s, s->nodes[parent].fd, name, &id)) return false;
    if ((id.mode & (uint64_t)S_IFMT) != (uint64_t)S_IFREG ||
        id.uid != UINT64_C(10001) || id.nlink != 1 || (id.mode & UINT64_C(0022)) != 0 ||
        !m_same_mount(&id, &s->nodes[6].baseline)) return m_fail(s, M_UNSAFE_CANDIDATE);
    if (id.size > (strcmp(name, "build.json") == 0 ? UINT64_C(65536) : UINT64_C(16384)))
        return m_fail(s, M_OVERSIZED_CANDIDATE);
    memset(&c, 0, sizeof(c)); c.identity = id;
    c.containing = s->nodes[parent].baseline; c.parent = parent;
    memcpy(c.basename, name, strlen(name) + 1);
    memcpy(c.relative, relative, strlen(relative) + 1);
    pos = 0;
    while (pos < s->candidate_count && strcmp(s->candidates[pos].relative, c.relative) < 0)
        ++pos;
    if (pos < s->candidate_count && strcmp(s->candidates[pos].relative, c.relative) == 0)
        return m_fail(s, M_MUTATION);
    for (i = s->candidate_count; i > pos; --i)
        s->candidates[i] = s->candidates[i - 1];
    s->candidates[pos] = c; ++s->candidate_count;
    return true;
}
static bool m_walk(struct m_state *s, unsigned parent)
{
    struct m_entry e;
    struct m_node *n = &s->nodes[parent];
    int rc;
    while (s->reason == M_NONE) {
        char relative[M_PATH];
        unsigned depth = n->depth + 1;
        bool exact, post_ok;
        int length;
        if (!m_tick(s)) return false;
        memset(&e, 0, sizeof(e));
        rc = s->ops->next(s->context, n->fd, &e);
        post_ok = m_tick(s);
        /* A yielded entry is already observed, even if its post-op clock fails.
         * Validate and charge only bounded in-memory data before stopping.
         * m_fail preserves the first reason if accounting also exceeds a cap.
         */
        if (rc == 1) {
            if (e.length >= sizeof(e.name) || e.name[e.length] != '\0' ||
                memchr(e.name, '\0', e.length) != NULL) return m_fail(s, M_IO_ERROR);
            if (!m_count_entry(s, e.length)) return false;
        }
        if (!post_ok) return false;
        if (rc < 0) return m_fail(s, M_IO_ERROR);
        if (rc == 0) return m_recheck_node(s, parent);
        if (rc != 1) return m_fail(s, M_IO_ERROR);
        if (!m_tick(s)) return false;
        if (strcmp(e.name, ".") == 0 || strcmp(e.name, "..") == 0) continue;
        if (!m_component(e.name, e.length, n->depth == 0)) continue;
        exact = n->depth != 0 &&
            (strcmp(e.name, "build.json") == 0 || strcmp(e.name, "owner-entry.txt") == 0);
        if (depth > 3 && (exact || e.type == DT_DIR || e.type == DT_LNK))
            return m_fail(s, M_TRAVERSAL_LIMIT);
        if (!exact && e.type == DT_UNKNOWN) return m_fail(s, M_TYPE_UNKNOWN);
        if (!exact && e.type != DT_DIR && e.type != DT_LNK) continue;
        if (!exact && e.type == DT_LNK) return m_fail(s, M_UNSAFE_DIRECTORY);
        length = snprintf(relative, sizeof(relative), "%s%s%s", n->relative,
                          n->relative[0] ? "/" : "", e.name);
        if (length < 0 || (size_t)length >= sizeof(relative)) return m_fail(s, M_LIMIT_EXCEEDED);
        if (exact) {
            if (!m_candidate(s, parent, e.name, relative)) return false;
        } else {
            unsigned child = s->node_count;
            if (!m_open_node(s, (int)parent, e.name, relative, depth, true) ||
                !m_walk(s, child)) return false;
        }
    }
    return false;
}
static void m_collect(struct m_state *s)
{
    static const char *const chain[] = {"home", "dormael", "buzz-agents",
                                       "developer-a", "workspace", ".scratch"};
    unsigned i;
    int fd;
    uint64_t now;
    struct m_identity id;
    if (s->ops->uids(s->context, s->uid) != 0) { (void)m_fail(s, M_UID_MISMATCH); return; }
    s->actor_known = true;
    if (s->uid[0] != UINT64_C(10001) || s->uid[1] != UINT64_C(10001) ||
        s->uid[2] != UINT64_C(10001)) { (void)m_fail(s, M_UID_MISMATCH); return; }
    if (s->ops->clock_ns(s->context, &now) != 0 || !m_add(now, M_DEADLINE, &s->deadline)) {
        (void)m_fail(s, M_CLOCK_ERROR); return;
    }
    s->clock_started = true; s->start = now; s->last = now;
    if (!m_tick(s)) return;
    fd = s->ops->open_slash(s->context);
    if (fd >= 0) { s->nodes[0].fd = fd; s->nodes[0].parent = -1; s->node_count = 1; }
    if (!m_tick(s)) return;
    if (fd < 0) { (void)m_fail(s, M_IO_ERROR); return; }
    if (!m_metadata(s, fd, NULL, &id) || !m_safe_directory(s, &id, false, false)) return;
    s->nodes[0].baseline = id; s->nodes[0].validated = true; s->ancestor_count = 1;
    for (i = 0; i < 6; ++i) {
        if (!m_open_node(s, (int)i, chain[i], "", 0, i == 5)) return;
        if (i < 5) ++s->ancestor_count; else s->root_valid = true;
    }
    if (!m_walk(s, 6)) return;
    for (i = 0; i < s->node_count; ++i) if (!m_recheck_node(s, i)) return;
    for (i = 0; i < s->candidate_count; ++i) {
        struct m_candidate *c = &s->candidates[i];
        if (!m_metadata(s, s->nodes[c->parent].fd, c->basename, &id)) return;
        if (!m_identity_equal(&id, &c->identity)) { (void)m_fail(s, M_MUTATION); return; }
    }
    if (m_tick(s)) s->complete = true;
}

/* Dependency-free SHA-256; only serialized report bytes enter this function. */
static uint32_t m_rotr(uint32_t x, unsigned n) { return (x >> n) | (x << (32U - n)); }
static void m_sha_block(uint32_t h[8], const unsigned char block[64])
{
    static const uint32_t k[64] = {
        0x428a2f98U,0x71374491U,0xb5c0fbcfU,0xe9b5dba5U,0x3956c25bU,0x59f111f1U,0x923f82a4U,0xab1c5ed5U,
        0xd807aa98U,0x12835b01U,0x243185beU,0x550c7dc3U,0x72be5d74U,0x80deb1feU,0x9bdc06a7U,0xc19bf174U,
        0xe49b69c1U,0xefbe4786U,0x0fc19dc6U,0x240ca1ccU,0x2de92c6fU,0x4a7484aaU,0x5cb0a9dcU,0x76f988daU,
        0x983e5152U,0xa831c66dU,0xb00327c8U,0xbf597fc7U,0xc6e00bf3U,0xd5a79147U,0x06ca6351U,0x14292967U,
        0x27b70a85U,0x2e1b2138U,0x4d2c6dfcU,0x53380d13U,0x650a7354U,0x766a0abbU,0x81c2c92eU,0x92722c85U,
        0xa2bfe8a1U,0xa81a664bU,0xc24b8b70U,0xc76c51a3U,0xd192e819U,0xd6990624U,0xf40e3585U,0x106aa070U,
        0x19a4c116U,0x1e376c08U,0x2748774cU,0x34b0bcb5U,0x391c0cb3U,0x4ed8aa4aU,0x5b9cca4fU,0x682e6ff3U,
        0x748f82eeU,0x78a5636fU,0x84c87814U,0x8cc70208U,0x90befffaU,0xa4506cebU,0xbef9a3f7U,0xc67178f2U
    };
    uint32_t w[64], a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],z=h[7];
    unsigned i;
    for (i=0;i<16;++i) w[i]=((uint32_t)block[i*4]<<24)|((uint32_t)block[i*4+1]<<16)|
        ((uint32_t)block[i*4+2]<<8)|(uint32_t)block[i*4+3];
    for (i=16;i<64;++i) {
        uint32_t x=w[i-15],y=w[i-2];
        w[i]=w[i-16]+(m_rotr(x,7)^m_rotr(x,18)^(x>>3))+w[i-7]+(m_rotr(y,17)^m_rotr(y,19)^(y>>10));
    }
    for(i=0;i<64;++i) {
        uint32_t t=z+(m_rotr(e,6)^m_rotr(e,11)^m_rotr(e,25))+((e&f)^((~e)&g))+k[i]+w[i];
        uint32_t u=(m_rotr(a,2)^m_rotr(a,13)^m_rotr(a,22))+((a&b)^(a&c)^(b&c));
        z=g;g=f;f=e;e=d+t;d=c;c=b;b=a;a=t+u;
    }
    h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=z;
}
static void m_sha256(const char *data, size_t length, char hex[65])
{
    uint32_t h[8]={0x6a09e667U,0xbb67ae85U,0x3c6ef372U,0xa54ff53aU,0x510e527fU,0x9b05688cU,0x1f83d9abU,0x5be0cd19U};
    unsigned char tail[128]={0};
    const unsigned char *p=(const unsigned char *)data;
    const char digits[]="0123456789abcdef";
    size_t full=length/64,remain=length%64,blocks=remain<56?1U:2U,i;
    uint64_t bits=(uint64_t)length*8U;
    for(i=0;i<full;++i) m_sha_block(h,p+i*64);
    memcpy(tail,p+full*64,remain);tail[remain]=0x80;
    for(i=0;i<8;++i) tail[blocks*64-1-i]=(unsigned char)(bits>>(i*8));
    for(i=0;i<blocks;++i) m_sha_block(h,tail+i*64);
    for(i=0;i<32;++i) {
        unsigned char byte=(unsigned char)(h[i/4]>>(24U-(unsigned)(i%4)*8U));
        hex[i*2]=digits[byte>>4];hex[i*2+1]=digits[byte&15U];
    }
    hex[64]='\0';
}
struct m_json { char data[M_REPORT+1]; size_t length; bool good; };
static void m_jprintf(struct m_json *j, const char *format, ...)
{
    va_list args;
    int rc;
    size_t available;
    if (!j->good) return;
    available=sizeof(j->data)-j->length;
    va_start(args,format);rc=vsnprintf(j->data+j->length,available,format,args);va_end(args);
    if(rc<0 || (size_t)rc>=available) {j->good=false;return;}
    j->length+=(size_t)rc;
}
static void m_json_identity(struct m_json *j, const struct m_identity *id)
{
    m_jprintf(j,"{\"ctime_ns\":\"%" PRId64 "\",\"dev_major\":\"%" PRIu64
        "\",\"dev_minor\":\"%" PRIu64 "\",\"gid\":\"%" PRIu64
        "\",\"inode\":\"%" PRIu64 "\",\"mode\":\"%" PRIu64
        "\",\"mount_id\":\"%" PRIu64 "\",\"mtime_ns\":\"%" PRId64
        "\",\"nlink\":\"%" PRIu64 "\",\"size\":\"%" PRIu64 "\",\"uid\":\"%" PRIu64 "\"}",
        id->ctime_ns,id->dev_major,id->dev_minor,id->gid,id->inode,id->mode,id->mount_id,
        id->mtime_ns,id->nlink,id->size,id->uid);
}
static const char *m_status(const struct m_state *s)
{
    return !s->complete?"UNKNOWN_INCOMPLETE":s->candidate_count?
        "COMPLETE_WITH_CANDIDATES":"NOT_FOUND_WITHIN_SCOPE";
}
static void m_serialize(const struct m_state *s, struct m_json *j, bool candidates)
{
    unsigned i;
    memset(j,0,sizeof(*j));j->good=true;
    m_jprintf(j,"{\"actor\":{\"effective_uid\":\"%" PRIu64 "\",\"real_uid\":\"%" PRIu64
        "\",\"saved_uid\":\"%" PRIu64 "\"},\"ancestors\":[",s->uid[1],s->uid[0],s->uid[2]);
    for(i=0;i<s->ancestor_count;++i) {
        m_jprintf(j,"%s{\"identity\":",i?",":"");m_json_identity(j,&s->nodes[i].baseline);
        m_jprintf(j,",\"ordinal\":\"%u\"}",i);
    }
    m_jprintf(j,"],\"candidates\":[");
    for(i=0;candidates && i<s->candidate_count;++i) {
        const struct m_candidate *c=&s->candidates[i];
        m_jprintf(j,"%s{\"basename\":\"%s\",\"containing_directory\":",i?",":"",c->basename);
        m_json_identity(j,&c->containing);m_jprintf(j,",\"identity\":");m_json_identity(j,&c->identity);
        m_jprintf(j,",\"relative_path\":\"%s\"}",c->relative);
    }
    m_jprintf(j,"],\"complete\":%s,\"counters\":{\"candidate_occurrences\":\"%" PRIu64
        "\",\"entry_name_bytes\":\"%" PRIu64 "\",\"scope_directories\":\"%" PRIu64
        "\",\"yielded_entries\":\"%" PRIu64 "\"},\"monotonic\":{\"end_ns\":",
        s->complete?"true":"false",s->occurrences,s->entry_name_bytes,s->scope_directories,s->yielded_entries);
    if(s->clock_started) m_jprintf(j,"\"%" PRIu64 "\",\"start_ns\":\"%" PRIu64 "\"}",s->last,s->start);
    else m_jprintf(j,"null,\"start_ns\":null}");
    m_jprintf(j,",\"nonce\":\"%s\",\"pins\":{\"contract_sha256\":\"%s\",\"helper_sha256\":\"%s\","
        "\"runtime_sha256\":\"%s\"},\"reason\":\"%s\",\"root\":",s->pins.nonce,M_CONTRACT,
        s->pins.helper,s->pins.runtime,m_reasons[s->reason]);
    if(s->root_valid) m_json_identity(j,&s->nodes[6].baseline);else m_jprintf(j,"null");
    m_jprintf(j,",\"schema\":\"age30.et1.stage_m.report\",\"status\":\"%s\",\"version\":\"2\"}\n",m_status(s));
}
static bool m_hex(const char *p)
{
    size_t i;
    if(strlen(p)!=64) return false;
    for(i=0;i<64;++i) if(!((p[i]>='0'&&p[i]<='9')||(p[i]>='a'&&p[i]<='f'))) return false;
    return true;
}
static bool m_arguments(int argc, char **argv, struct m_pins *pins)
{
    unsigned mask=0;
    int i;
    if(argc!=13) return false;
    memset(pins,0,sizeof(*pins));
    for(i=1;i<argc;i+=2) {
        unsigned bit;
        char *destination=NULL;
        if(strcmp(argv[i],"--stage")==0) {bit=1;if(strcmp(argv[i+1],"M")!=0)return false;}
        else if(strcmp(argv[i],"--contract-sha256")==0) {bit=2;if(strcmp(argv[i+1],M_CONTRACT)!=0)return false;}
        else if(strcmp(argv[i],"--nonce")==0) {bit=4;destination=pins->nonce;}
        else if(strcmp(argv[i],"--receiver-fd")==0) {bit=8;if(strcmp(argv[i+1],"3")!=0)return false;}
        else if(strcmp(argv[i],"--helper-sha256")==0) {bit=16;destination=pins->helper;}
        else if(strcmp(argv[i],"--runtime-sha256")==0) {bit=32;destination=pins->runtime;}
        else return false;
        if((mask&bit)!=0)return false;
        mask|=bit;
        if(destination) {if(!m_hex(argv[i+1]))return false;memcpy(destination,argv[i+1],65);}
    }
    return mask==63;
}
static int m_finish(struct m_state *s)
{
    struct m_json report;
    char digest[65];
    unsigned i;
    bool include=true;
    /* The closed schema cannot encode an unavailable actor as a made-up UID. */
    if(!s->actor_known)return 2;
    if(s->reason==M_NONE) (void)m_tick(s);
    m_serialize(s,&report,include);
    if(!report.good) {
        (void)m_fail(s,M_LIMIT_EXCEEDED);include=false;m_serialize(s,&report,include);
    }
    if(s->reason==M_NONE && !m_tick(s)) m_serialize(s,&report,include);
    if(!report.good) return 2;
    m_sha256(report.data,report.length,digest);
    if(s->reason==M_NONE && !m_tick(s)) {
        m_serialize(s,&report,include);
        if(!report.good)return 2;
        m_sha256(report.data,report.length,digest);
    }
    /* Failure fixes status: release descriptors, never perform more target checks. */
    for(i=0;i<s->node_count;++i) s->ops->release(s->context,s->nodes[i].fd);
    if(s->ops->send(s->context,report.data,report.length,digest)!=0)return 2;
    return s->complete?0:1;
}

#ifndef AGE30_SYNTHETIC_BUILD
/* Production syscall boundary. All opens are directories, including literal '/'. */
struct m_stream { int fd; size_t used, position; unsigned char buffer[4096]; };
struct m_linux { struct m_stream streams[M_NODES]; unsigned count; };
struct m_linux_dirent { uint64_t ino; int64_t offset; unsigned short reclen; unsigned char type; char name[]; };
static int m_linux_clock(void *context, uint64_t *out)
{
    struct timespec t;
    (void)context;
    if(clock_gettime(CLOCK_MONOTONIC,&t)!=0 || t.tv_sec<0 || t.tv_nsec<0 ||
       t.tv_nsec>=1000000000L || (uint64_t)t.tv_sec>UINT64_MAX/M_NS)return -1;
    return m_add((uint64_t)t.tv_sec*M_NS,(uint64_t)t.tv_nsec,out)?0:-1;
}
static int m_linux_uids(void *context,uint64_t uid[3])
{
    uid_t a,b,c;(void)context;
    if(getresuid(&a,&b,&c)!=0)return -1;
    uid[0]=(uint64_t)a;uid[1]=(uint64_t)b;uid[2]=(uint64_t)c;return 0;
}
static int m_linux_open_slash(void *context) { (void)context;return open("/",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC); }
static int m_linux_stat(int fd,const char *name,int flags,struct m_identity *id)
{
    struct statx x;
    unsigned required=STATX_TYPE|STATX_MODE|STATX_NLINK|STATX_UID|STATX_GID|STATX_MTIME|STATX_CTIME|STATX_INO|STATX_SIZE|STATX_MNT_ID;
    memset(&x,0,sizeof(x));
    if(statx(fd,name,flags|AT_NO_AUTOMOUNT,required,&x)!=0)
        return (errno==ENOSYS||errno==EOPNOTSUPP||errno==EINVAL)?-2:-1;
    if((x.stx_mask&required)!=required)return -2;
    memset(id,0,sizeof(*id));
    if(!m_timestamp(x.stx_ctime.tv_sec,x.stx_ctime.tv_nsec,&id->ctime_ns)||
       !m_timestamp(x.stx_mtime.tv_sec,x.stx_mtime.tv_nsec,&id->mtime_ns))return -1;
    id->dev_major=x.stx_dev_major;id->dev_minor=x.stx_dev_minor;id->gid=x.stx_gid;
    id->inode=x.stx_ino;id->mode=x.stx_mode;id->mount_id=x.stx_mnt_id;
    id->nlink=x.stx_nlink;id->size=x.stx_size;id->uid=x.stx_uid;return 0;
}
static int m_linux_named(void *context,int fd,const char *name,struct m_identity *id)
{(void)context;return m_linux_stat(fd,name,AT_SYMLINK_NOFOLLOW,id);}
static int m_linux_held(void *context,int fd,struct m_identity *id)
{(void)context;return m_linux_stat(fd,"",AT_EMPTY_PATH|AT_SYMLINK_NOFOLLOW,id);}
static int m_linux_open(void *context,int fd,const char *name)
{(void)context;return openat(fd,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);}
static int m_linux_next(void *context,int fd,struct m_entry *entry)
{
    struct m_linux *l=context;
    struct m_stream *stream=NULL;
    unsigned i;
    size_t prefix=offsetof(struct m_linux_dirent,name),length;
    struct m_linux_dirent *d;
    for(i=0;i<l->count;++i)if(l->streams[i].fd==fd)stream=&l->streams[i];
    if(!stream) {
        if(l->count>=M_NODES)return -1;
        stream=&l->streams[l->count++];memset(stream,0,sizeof(*stream));stream->fd=fd;
    }
    if(stream->position==stream->used) {
        long got=syscall(SYS_getdents64,fd,stream->buffer,sizeof(stream->buffer));
        if(got<0)return -1;
        if(got==0)return 0;
        stream->used=(size_t)got;stream->position=0;
    }
    if(stream->used-stream->position<prefix+1)return -1;
    d=(struct m_linux_dirent *)(void *)(stream->buffer+stream->position);
    if(d->reclen<prefix+1 || (size_t)d->reclen>stream->used-stream->position)return -1;
    length=strnlen(d->name,(size_t)d->reclen-prefix);
    if(length==(size_t)d->reclen-prefix || length>=sizeof(entry->name))return -1;
    memcpy(entry->name,d->name,length+1);entry->length=length;entry->type=d->type;
    stream->position+=(size_t)d->reclen;return 1;
}
static void m_linux_release(void *context,int fd) {(void)context;(void)close(fd);}
static int m_linux_send(void *context,const char *report,size_t length,const char digest[65])
{
    /* Framing is deliberately not invented here. No bytes may be emitted until
     * a separate owner-approved source amendment specifies reviewed framing.
     * This closed transport gate prevents this draft being an invokable collector.
     * The synthetic adapter exercises complete/partial sender outcomes instead.
     */
    (void)context;(void)report;(void)length;(void)digest;return -1;
}
int main(int argc,char **argv)
{
    static struct m_state state;
    static struct m_linux linux_context;
    static const struct m_ops ops={m_linux_clock,m_linux_uids,m_linux_open_slash,
        m_linux_named,m_linux_held,m_linux_open,m_linux_next,m_linux_release,m_linux_send};
    state.ops=&ops;state.context=&linux_context;
    if(!m_arguments(argc,argv,&state.pins))return 2;
    /* Closed launch/transport gate: no target access until its future amendment. */
    if(ops.send(&linux_context,NULL,0,NULL)!=0)return 2;
    m_collect(&state);return m_finish(&state);
}
#endif
