/* Copyright (C) 2007-2019 Open Information Security Foundation
 *
 * You can copy, redistribute or modify this Program under the terms of
 * the GNU General Public License version 2 as published by the Free
 * Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * version 2 along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
 * 02110-1301, USA.
 */

/**
 * \file
 *
 * \author William Metcalf <william.metcalf@gmail.com>
 * \author Eric Leblond <eric@regit.org>
 *
 * PF_RING packet acquisition support
 *
 * \todo remove requirement for setting cluster so old 3.x versions are supported
 * \todo implement DNA support
 * \todo Allow ring options such as snaplen etc, to be user configurable.
 */

#include "suricata-common.h"
#include "suricata-plugin.h"

#include "suricata.h"
#include "conf.h"
#include "decode.h"
#include "packet-queue.h"
#include "threads.h"
#include "threadvars.h"
#include "tm-queuehandlers.h"
#include "tm-threads.h"
#include "source-pfring.h"
#include "util-debug.h"
#include "util-checksum.h"
#include "util-privs.h"
#include "util-datalink.h"
#include "util-device.h"
#include "util-host-info.h"
#include "runmodes.h"
#include "util-profiling.h"

#include "util-print.h"

TmEcode ReceivePfringLoop(ThreadVars *tv, void *data, void *slot);
TmEcode PfringBreakLoop(ThreadVars *tv, void *data);
TmEcode ReceivePfringThreadInit(ThreadVars *, const void *, void **);
void ReceivePfringThreadExitStats(ThreadVars *, void *);
TmEcode ReceivePfringThreadDeinit(ThreadVars *, void *);

TmEcode DecodePfringThreadInit(ThreadVars *, const void *, void **);
TmEcode DecodePfring(ThreadVars *, Packet *, void *);
TmEcode DecodePfringThreadDeinit(ThreadVars *tv, void *data);

extern uint32_t max_pending_packets;

#include <pfring.h>
#include <arpa/inet.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>

#define MSEC_PER_SEC 1000L
#define NSEC_PER_MSEC 1000000L

/* ================================================================
 * jhash - userspace implementation matching the Linux kernel jhash
 * (Bob Jenkins lookup3, little-endian byte order)
 * ================================================================ */

#ifndef JHASH_INITVAL
#define JHASH_INITVAL 0xdeadbeef
#endif

#define __jhash_rol32(x, k) (((x) << (k)) | ((x) >> (32 - (k))))

#define __jhash_mix(a, b, c) {                               \
    (a) -= (c); (a) ^= __jhash_rol32((c),  4); (c) += (b);  \
    (b) -= (a); (b) ^= __jhash_rol32((a),  6); (a) += (c);  \
    (c) -= (b); (c) ^= __jhash_rol32((b),  8); (b) += (a);  \
    (a) -= (c); (a) ^= __jhash_rol32((c), 16); (c) += (b);  \
    (b) -= (a); (b) ^= __jhash_rol32((a), 19); (a) += (c);  \
    (c) -= (b); (c) ^= __jhash_rol32((b),  4); (b) += (a);  \
}

#define __jhash_final(a, b, c) {                        \
    (c) ^= (b); (c) -= __jhash_rol32((b), 14);          \
    (a) ^= (c); (a) -= __jhash_rol32((c), 11);          \
    (b) ^= (a); (b) -= __jhash_rol32((a), 25);          \
    (c) ^= (b); (c) -= __jhash_rol32((b), 16);          \
    (a) ^= (c); (a) -= __jhash_rol32((c),  4);          \
    (b) ^= (a); (b) -= __jhash_rol32((a), 14);          \
    (c) ^= (b); (c) -= __jhash_rol32((b), 24);          \
}

static inline uint32_t jhash(const void *key, uint32_t length, uint32_t initval)
{
    const uint8_t *k = (const uint8_t *)key;
    uint32_t a, b, c;

    a = b = c = JHASH_INITVAL + length + initval;

    while (length > 12) {
        a += (uint32_t)k[0]  | ((uint32_t)k[1]  <<  8)
           | ((uint32_t)k[2]  << 16) | ((uint32_t)k[3]  << 24);
        b += (uint32_t)k[4]  | ((uint32_t)k[5]  <<  8)
           | ((uint32_t)k[6]  << 16) | ((uint32_t)k[7]  << 24);
        c += (uint32_t)k[8]  | ((uint32_t)k[9]  <<  8)
           | ((uint32_t)k[10] << 16) | ((uint32_t)k[11] << 24);
        __jhash_mix(a, b, c);
        k += 12; length -= 12;
    }
    switch (length) {
    case 12: c += (uint32_t)k[11] << 24; /* fall through */
    case 11: c += (uint32_t)k[10] << 16; /* fall through */
    case 10: c += (uint32_t)k[9]  <<  8; /* fall through */
    case  9: c +=            k[8];        /* fall through */
    case  8: b += (uint32_t)k[7]  << 24; /* fall through */
    case  7: b += (uint32_t)k[6]  << 16; /* fall through */
    case  6: b += (uint32_t)k[5]  <<  8; /* fall through */
    case  5: b +=            k[4];        /* fall through */
    case  4: a += (uint32_t)k[3]  << 24; /* fall through */
    case  3: a += (uint32_t)k[2]  << 16; /* fall through */
    case  2: a += (uint32_t)k[1]  <<  8; /* fall through */
    case  1: a +=            k[0];
        __jhash_final(a, b, c); break;
    case  0: break;
    }
    return c;
}

#undef __jhash_rol32
#undef __jhash_mix
#undef __jhash_final

/* ================================================================
 * cctrack - connection hash table
 * Open addressing, linear probing, no runtime dynamic allocation.
 * ================================================================ */

#define CCTRACK_TIMEOUT 60
#define HT_BUCKETS 524288


/* log-once helper */
#define cctrack_log_once(fmt, ...) do {                     \
    static bool _once_ = false;                             \
    if (!_once_) { _once_ = true;                           \
        SCLogWarning(fmt, ##__VA_ARGS__); }                 \
} while (0)

static inline uint32_t cctrack_endian_swap(uint32_t x) {
    return (x >> 24) | ((x << 8) & 0x00FF0000) |
           ((x >> 8) & 0x0000FF00) | (x << 24);
}

static inline int cctrack_is_power_of_two(uint32_t x) {
    return x && !((x - 1) & x);
}

/* -- types -- */

typedef union {
    struct in6_addr v6;  /* IPv6 (network byte order) */
    uint32_t        v4;  /* IPv4 */
} cc_ip_addr;

struct connection {
    struct cctrack_key {
        uint8_t    ip_type;          /* 4 or 6 */
        cc_ip_addr ip_src, ip_dst;
        uint16_t   l4_src_port, l4_dst_port;
        uint8_t    l4_proto;
    } key;
    /* 0 = empty, >1 = Unix timestamp of last packet */
    int64_t  timestamp;
    uint32_t bytes_sampled; /* 0xFFFFFFFF = fully sampled */
};

typedef struct connection bucket;

#define sizeof_cctrack_KeyV4 \
    (sizeof(uint32_t)*2 + sizeof(uint16_t)*2 + sizeof(uint8_t))
#define sizeof_cctrack_KeyV6 \
    (sizeof(struct in6_addr)*2 + sizeof(uint16_t)*2 + sizeof(uint8_t))

struct cctrack_ht {
    bucket  *ht;
    size_t   size;          /* power of two */
    uint32_t size_bitmask;  /* size - 1 */
    uint32_t initval1;
    uint32_t initval2;
};

/* -- forward declarations -- */
static int     cctrack_isIPv6(struct connection *con);
static size_t  cctrack_get_number_of_buckets(size_t bytes);
static int     cc_create_hashtable(struct cctrack_ht *ht, size_t size);
static bucket *cctrack_qiuConnection(struct cctrack_ht *ht, struct connection *con);
static void    cctrack_dbg_printTable(struct cctrack_ht *ht);

/* -- private key struct used only for hashing IPv4 -- */
struct cctrack_key_v4 {
    uint8_t  ip_type;
    uint32_t ip_src, ip_dst;
    uint16_t l4_src_port, l4_dst_port;
    uint8_t  l4_proto;
} __attribute__((packed)); // Must be packed since its used for hashing

/* -- internal helpers -- */

static inline uint32_t cctrack_do_hash(const void *key, uint32_t len,
                                       uint32_t iv, uint32_t mask) {
    return jhash(key, len, iv) & mask;
}

static inline uint32_t cctrack_do_hash_collision(uint32_t h, uint32_t j,
                                                  uint32_t mask) {
    return (h + j) & mask;
}

static inline void cctrack_gen_key(void **kp, uint32_t *klen, int ipv6,
                                   struct connection *con,
                                   struct cctrack_key_v4 *kv4) {
    if (ipv6) {
        *klen = sizeof_cctrack_KeyV6;
        *kp   = &con->key;
    } else {
        kv4->ip_type     = con->key.ip_type;
        kv4->ip_src      = con->key.ip_src.v4;
        kv4->ip_dst      = con->key.ip_dst.v4;
        kv4->l4_src_port = con->key.l4_src_port;
        kv4->l4_dst_port = con->key.l4_dst_port;
        kv4->l4_proto    = con->key.l4_proto;
        *klen = sizeof_cctrack_KeyV4;
        *kp   = kv4;
    }
}

static int cctrack_isIPv6(struct connection *con) {
    if (con->key.ip_type == 4) return 0;
    if (con->key.ip_type == 6) return 1;
    // SCLogError("cctrack: undefined ip_type %d", con->key.ip_type);
    return 0;
}

static inline int cctrack_ipv6_eq(struct in6_addr *a, struct in6_addr *b) {
    return memcmp(a->s6_addr, b->s6_addr, sizeof(a->s6_addr)) == 0;
}

static inline int cctrack_conn_eq(struct connection *a, struct connection *b,
                                  int ipv6) {
    return (a->key.ip_type == b->key.ip_type &&
            ((ipv6 && cctrack_ipv6_eq(&a->key.ip_src.v6, &b->key.ip_src.v6)) ||
              a->key.ip_src.v4 == b->key.ip_src.v4) &&
            ((ipv6 && cctrack_ipv6_eq(&a->key.ip_dst.v6, &b->key.ip_dst.v6)) ||
              a->key.ip_dst.v4 == b->key.ip_dst.v4) &&
            a->key.l4_src_port == b->key.l4_src_port &&
            a->key.l4_dst_port == b->key.l4_dst_port &&
            a->key.l4_proto    == b->key.l4_proto);
}

static inline int cctrack_is_empty(struct connection *con) {
    return con->timestamp == 0;
}

static inline int cctrack_is_timeouted(struct connection *con,
                                       int64_t timeout, int64_t now) {
    if (con->timestamp == 0 || con->timestamp == 1) return 0;
    return (now - con->timestamp) > timeout;
}

static inline void cctrack_init_bucket(struct connection *con, bucket *b) {
    b->key.ip_type = con->key.ip_type;
    if (cctrack_isIPv6(con)) {
        b->key.ip_src.v6 = con->key.ip_src.v6;
        b->key.ip_dst.v6 = con->key.ip_dst.v6;
    } else {
        b->key.ip_src.v4 = con->key.ip_src.v4;
        b->key.ip_dst.v4 = con->key.ip_dst.v4;
    }
    b->key.l4_src_port = con->key.l4_src_port;
    b->key.l4_dst_port = con->key.l4_dst_port;
    b->key.l4_proto    = con->key.l4_proto;
    b->timestamp       = 0;
    b->bytes_sampled   = 0;
}

static void cctrack_remove_connection(struct connection *con, uint32_t index,
                                      struct cctrack_ht *ht,
                                      struct cctrack_key_v4 *kv4) {
    uint32_t err_index = index;
    bucket  *next;
    uint32_t next_hash, next_index;
    void    *next_key;
    uint32_t next_key_len;
    int      next_ipv6, i = 0;

    next_index = index;
    memset(con, 0, sizeof(bucket));

    do {
        if (i++ > (int)ht->size) {
            cctrack_log_once("[cctrack] table full during remove, possible corruption");
            memset(&ht->ht[err_index], 0, sizeof(bucket));
            break;
        }
        next_index = cctrack_do_hash_collision(next_index, 1, ht->size_bitmask);
        next       = &ht->ht[next_index];

        if (cctrack_is_empty(next)) break;

        next_ipv6 = cctrack_isIPv6(next);
        cctrack_gen_key(&next_key, &next_key_len, next_ipv6, next, kv4);
        next_hash = cctrack_do_hash(next_key, next_key_len,
                                    ht->initval1, ht->size_bitmask);

        if (!( (index <= next_index) ?
                   ((index < next_hash) && (next_hash <= next_index)) :
                   ((index < next_hash) || (next_hash <= next_index)) )) {
            memcpy(con, next, sizeof(bucket));
            index = next_index;
            con   = next;
            memset(con, 0, sizeof(bucket));
        }
    } while (true);
}

/* -- public API -- */

static size_t cctrack_get_number_of_buckets(size_t bytes) {
    size_t n = bytes / sizeof(bucket);
    if (n == 0) return 0;
    size_t p = 1;
    while ((p << 1) <= n) p <<= 1;
    return p;
}

static int cc_create_hashtable(struct cctrack_ht *ht, size_t size) {
    if (size == 0 || !cctrack_is_power_of_two((uint32_t)size)) {
        SCLogError("cctrack: size must be a non-zero power of two");
        return -1;
    }
    ht->size_bitmask = (uint32_t)(size - 1);
    ht->size         = size;
    SCLogInfo("cctrack: allocating %zu buckets (%zu KB)",
              size, size * sizeof(bucket) / 1024);
    ht->ht = calloc(size, sizeof(bucket));
    if (ht->ht == NULL) {
        SCLogError("cctrack: calloc failed");
        return -1;
    }
    return 0;
}

static bucket *cctrack_qiuConnection(struct cctrack_ht *ht, struct connection *con) {
    int      ipv6 = cctrack_isIPv6(con);
    uint32_t hash1, collision_hash;
    int64_t  my_timeout = CCTRACK_TIMEOUT;
    struct   cctrack_key_v4 kv4;
    uint32_t key_len = 0;
    void    *key_ptr = NULL;
    struct   timespec now;
    int      i = 1;

    clock_gettime(CLOCK_REALTIME, &now);
    cctrack_gen_key(&key_ptr, &key_len, ipv6, con, &kv4);
    hash1         = cctrack_do_hash(key_ptr, key_len, ht->initval1, ht->size_bitmask);
    collision_hash = hash1;
    bucket *entry  = &ht->ht[hash1];
    // printf("cctrack: hash1=%u\n", hash1);

    do {
        if (i > (int)(ht->size / 2)) return NULL;

        if (cctrack_is_timeouted(entry, my_timeout, now.tv_sec))
            cctrack_remove_connection(entry, collision_hash, ht, &kv4);

        if (cctrack_is_empty(entry)) {
            cctrack_init_bucket(con, entry);
            return entry;
        }
        if (cctrack_conn_eq(entry, con, ipv6))
            return entry;

        collision_hash = cctrack_do_hash_collision(hash1, (uint32_t)i,
                                                   ht->size_bitmask);
        entry = &ht->ht[collision_hash];
        ++i;
    } while (true);
}

static void cctrack_dbg_printTable(struct cctrack_ht *ht) {
    struct timespec tv;
    int64_t timeout = CCTRACK_TIMEOUT;
    clock_gettime(CLOCK_REALTIME, &tv);

    printf("cctrack: table dump (%zu buckets):", ht->size);
    for (size_t i = 0; i < ht->size; ++i) {
        bucket *c = &ht->ht[i];
        if (cctrack_is_empty(c)) continue;
        if (cctrack_is_timeouted(c, timeout, tv.tv_sec)) {
            printf("  [%zu] TIMED OUT", i);
            continue;
        }
        if (cctrack_isIPv6(c)) {
            char s[INET6_ADDRSTRLEN], d[INET6_ADDRSTRLEN];
            inet_ntop(AF_INET6, &c->key.ip_src.v6, s, sizeof(s));
            inet_ntop(AF_INET6, &c->key.ip_dst.v6, d, sizeof(d));
            printf("  [%zu] %s.%u -> %s.%u proto=%u bytes=%u",
                      i, s, c->key.l4_src_port, d, c->key.l4_dst_port,
                      c->key.l4_proto, c->bytes_sampled);
        } else {
            char s[INET_ADDRSTRLEN], d[INET_ADDRSTRLEN];
            uint32_t sn = cctrack_endian_swap(c->key.ip_src.v4);
            uint32_t dn = cctrack_endian_swap(c->key.ip_dst.v4);
            inet_ntop(AF_INET, &sn, s, sizeof(s));
            inet_ntop(AF_INET, &dn, d, sizeof(d));
            printf("  [%zu] %s:%u -> %s:%u proto=%u bytes=%u",
                      i, s, c->key.l4_src_port, d, c->key.l4_dst_port,
                      c->key.l4_proto, c->bytes_sampled);
        }
    }
}

/* ================================================================
 * cctrack - sampling algorithm
 * ================================================================ */
 
static float cctrack_ideal_fill_level = 0.25f; /* 25% or 1/4 */
static uint32_t cctrack_k_p = 3333335;
static float cctrack_k_i = 0.00093f;
static uint32_t cctrack_k_d = 1500;
static uint32_t cctrack_const = 1100000;
static float cctrack_alpha = 0.2f;

/*
 * Optional environment variables for runtime tuning:
 * CCTRACK_IDEAL_FILL_LEVEL (float)
 * CCTRACK_K_P             (uint32)
 * CCTRACK_K_I             (float)
 * CCTRACK_K_D             (uint32)
 * CCTRACK_CONST           (uint32)
 * CCTRACK_ALPHA           (float)
 */
static void cctrack_load_sampling_params_from_env(void){
    static bool initialized = false;
    char *end = NULL;
    const char *v = NULL;

    if (initialized) {
        return;
    }
    initialized = true;

    v = getenv("CCTRACK_IDEAL_FILL_LEVEL");
    if (v != NULL && *v != '\0') {
        float tmp = strtof(v, &end);
        if (end != v) {
            cctrack_ideal_fill_level = tmp;
        }
    }

    v = getenv("CCTRACK_K_P");
    if (v != NULL && *v != '\0') {
        unsigned long tmp = strtoul(v, &end, 10);
        if (end != v && tmp <= 0xFFFFFFFFUL) {
            cctrack_k_p = (uint32_t)tmp;
        }
    }

    v = getenv("CCTRACK_K_I");
    if (v != NULL && *v != '\0') {
        float tmp = strtof(v, &end);
        if (end != v) {
            cctrack_k_i = tmp;
        }
    }

    v = getenv("CCTRACK_K_D");
    if (v != NULL && *v != '\0') {
        unsigned long tmp = strtoul(v, &end, 10);
        if (end != v && tmp <= 0xFFFFFFFFUL) {
            cctrack_k_d = (uint32_t)tmp;
        }
    }

    v = getenv("CCTRACK_CONST");
    if (v != NULL && *v != '\0') {
        unsigned long tmp = strtoul(v, &end, 10);
        if (end != v && tmp <= 0xFFFFFFFFUL) {
            cctrack_const = (uint32_t)tmp;
        }
    }

    v = getenv("CCTRACK_ALPHA");
    if (v != NULL && *v != '\0') {
        float tmp = strtof(v, &end);
        if (end != v) {
            cctrack_alpha = tmp;
        }
    }
}

typedef struct previous_state {
    uint64_t prev_ns;
    float P;
    float integral;
    uint32_t sampling_limit;
} previous_state;

static void cctrack_update_sampling_limit(pfring *ring, uint64_t now_ns, previous_state *prev_state, struct timespec *before);
static uint32_t get_ring_free_space(pfring *ring);

static uint32_t get_ring_free_space(pfring *ring){
	long free = 0;
	uint64_t insert_off;
	uint64_t remove_off;

	insert_off = ring->slots_info->insert_off; // Insetion offset in the ring buffer
	remove_off = ring->slots_info->remove_off; // Removal offset in the ring buffer

    /* Calculate free space in the ring buffer */
	if(insert_off == remove_off) {
        /* Either the buffer is empty or full, i.e. free = 0  or free = tot_mem - sizeof(FlowSlotInfo) */
		if(pfring_get_num_queued_pkts(ring) < ring->slots_info->min_num_slots){
			free = ring->slots_info->tot_mem - sizeof(FlowSlotInfo);
		}
	}else if(insert_off > remove_off){
		free = ring->slots_info->tot_mem - insert_off;
		free += remove_off;
		free -= sizeof(FlowSlotInfo); // Why?
	}else if(insert_off < remove_off){
		free = remove_off - insert_off;
	}

    return free;
}

static void cctrack_update_sampling_limit(pfring *ring, uint64_t now_ns, previous_state *prev_state, struct timespec *before) {
    if (prev_state->prev_ns == 0) {
        prev_state->prev_ns = now_ns;
    }

    uint64_t delta_t_ns = (now_ns >= prev_state->prev_ns)
        ? (now_ns - prev_state->prev_ns)
        : (prev_state->prev_ns - now_ns);  

    uint64_t delta_t_ms = delta_t_ns / NSEC_PER_MSEC;
    if (delta_t_ms == 0) delta_t_ms = 1;

    uint64_t ring_size = ring->slots_info->tot_mem - sizeof(FlowSlotInfo);
    uint64_t ring_free_space = get_ring_free_space(ring);
    
    float P = ring_size*cctrack_ideal_fill_level - (ring_size - ring_free_space);
    float integral = prev_state->integral + ((P * (delta_t_ms))/ (float)MSEC_PER_SEC);
    float derivate = ((P - prev_state->P)*MSEC_PER_SEC)/(float)(delta_t_ms);

    int64_t new_limit = cctrack_const + (cctrack_k_p*P + cctrack_k_i*integral + cctrack_k_d*derivate);
    if(new_limit < 64) new_limit = 64;
    if(new_limit >= 0x80000000L) new_limit = 0x7FFFFFFFL;

    int64_t next_pkt_sampling_limit = (prev_state->sampling_limit*(1.0-cctrack_alpha) + new_limit*(cctrack_alpha));
    if(next_pkt_sampling_limit < 64) next_pkt_sampling_limit = 64;
    if(next_pkt_sampling_limit >= 0x80000000L) next_pkt_sampling_limit = 0x7FFFFFFFL;

    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);

    int64_t elapsed_ns =
    (int64_t)(now.tv_sec - before->tv_sec) * 1000000000LL +
    (int64_t)(now.tv_nsec - before->tv_nsec);

    if (elapsed_ns >= 100000000LL){
        *before = now;
        SCLogInfo("ID %u, ring_size: %lu, used: %lu, ring_size*ideal_fill_level: %f, delta_t_ms %lu, P: %f, integral: %f, NEW LIMIT: %ld, NEW LIMIT (alpha): %ld", 
            pfring_get_ring_id(ring), ring_size, (ring_size - ring_free_space), (ring_size*cctrack_ideal_fill_level), delta_t_ms, P, integral, new_limit, next_pkt_sampling_limit);
    }
    
    prev_state->prev_ns = now_ns;
    prev_state->integral = integral;
    prev_state->P = P;
    prev_state->sampling_limit = (uint32_t)next_pkt_sampling_limit;

    return;
}



/** protect pfring_set_bpf_filter, as it is not thread safe */
static SCMutex pfring_bpf_set_filter_lock = SCMUTEX_INITIALIZER;

/* XXX replace with user configurable options */
#define LIBPFRING_PROMISC           1
#define LIBPFRING_REENTRANT         0
#define LIBPFRING_WAIT_FOR_INCOMING 1

/* PfringThreadVars flags */
#define PFRING_FLAGS_ZERO_COPY (1 << 0)
#define PFRING_FLAGS_BYPASS    (1 << 1)

/**
 * \brief Structure to hold thread specific variables.
 */
struct PfringThreadVars_ {
    /* thread specific handle */
    pfring *pd;

    /* counters */
    uint64_t bytes;
    uint64_t pkts;

    StatsCounterId capture_kernel_packets;
    StatsCounterId capture_kernel_drops;
    StatsCounterId capture_bypassed;

    uint32_t flags;

    ThreadVars *tv;
    TmSlot *slot;

    int vlan_in_ext_header;

    /* threads count */
    int threads;

    cluster_type ctype;

    uint8_t cluster_id;
    char *interface;
    LiveDevice *livedev;

    char *bpf_filter;

    ChecksumValidationMode checksum_mode;

    bool vlan_hdr_warned;
};

/**
 * \brief Registration Function for ReceivePfring.
 * \todo Unit tests are needed for this module.
 */
void TmModuleReceivePfringRegister(int slot)
{
    tmm_modules[slot].name = "ReceivePfring";
    tmm_modules[slot].ThreadInit = ReceivePfringThreadInit;
    tmm_modules[slot].Func = NULL;
    tmm_modules[slot].PktAcqLoop = ReceivePfringLoop;
    tmm_modules[slot].PktAcqBreakLoop = PfringBreakLoop;
    tmm_modules[slot].ThreadExitPrintStats = ReceivePfringThreadExitStats;
    tmm_modules[slot].ThreadDeinit = ReceivePfringThreadDeinit;
    tmm_modules[slot].flags = TM_FLAG_RECEIVE_TM;
}

/**
 * \brief Registration Function for DecodePfring.
 * \todo Unit tests are needed for this module.
 */
void TmModuleDecodePfringRegister(int slot)
{
    tmm_modules[slot].name = "DecodePfring";
    tmm_modules[slot].ThreadInit = DecodePfringThreadInit;
    tmm_modules[slot].Func = DecodePfring;
    tmm_modules[slot].ThreadExitPrintStats = NULL;
    tmm_modules[slot].ThreadDeinit = DecodePfringThreadDeinit;
    tmm_modules[slot].flags = TM_FLAG_DECODE_TM;
}

static inline void PfringDumpCounters(PfringThreadVars *ptv)
{
    pfring_stat pfring_s;
    if (likely((pfring_stats(ptv->pd, &pfring_s) >= 0))) {
        /* pfring counter is per socket and is not cleared after read.
         * So to get the number of packet on the interface we can add
         * the newly seen packets and drops for this thread and add it
         * to the interface counter */
        uint64_t th_pkts = StatsCounterGetLocalValue(&ptv->tv->stats, ptv->capture_kernel_packets);
        uint64_t th_drops = StatsCounterGetLocalValue(&ptv->tv->stats, ptv->capture_kernel_drops);
        LiveDevicePktsAdd(ptv->livedev, pfring_s.recv - th_pkts);
        LiveDeviceDropAdd(ptv->livedev, pfring_s.drop - th_drops);
        StatsCounterSetI64(&ptv->tv->stats, ptv->capture_kernel_packets, pfring_s.recv);
        StatsCounterSetI64(&ptv->tv->stats, ptv->capture_kernel_drops, pfring_s.drop);

#ifdef HAVE_PF_RING_FLOW_OFFLOAD
        if (ptv->flags & PFRING_FLAGS_BYPASS) {
            uint64_t th_bypassed =
                    StatsCounterGetLocalValue(&ptv->tv->stats, ptv->capture_bypassed);
            LiveDeviceBypassedAdd(ptv->livedev, pfring_s.shunt - th_bypassed);
            StatsCounterSetI64(&ptv->tv->stats, ptv->capture_bypassed, pfring_s.shunt);
        }
#endif
    }
}

/**
 * \brief Pfring Packet Process function.
 *
 * This function fills in our packet structure from libpfring.
 * From here the packets are picked up by the DecodePfring thread.
 *
 * \param user pointer to PfringThreadVars
 * \param h pointer to pfring packet header
 * \param p pointer to the current packet
 */
static inline void PfringProcessPacket(void *user, struct pfring_pkthdr *h, Packet *p)
{
    PfringThreadVars *ptv = (PfringThreadVars *)user;

    ptv->bytes += h->caplen;
    ptv->pkts++;
    p->livedev_id = LiveDeviceGetId(ptv->livedev);

    /* PF_RING may fail to set timestamp */
    if (h->ts.tv_sec == 0) {
        struct timeval tmp_ts;
        gettimeofday(&tmp_ts, NULL);
        h->ts = tmp_ts;
    }

    p->ts = SCTIME_FROM_TIMEVAL(&h->ts);

    /* PF_RING all packets are marked as a link type of ethernet
     * so that is what we do here. */
    p->datalink = LINKTYPE_ETHERNET;


    /* In the past, we needed this vlan handling in cases
     * where the vlan header was stripped from the raw packet.
     * With modern (at least >= 6) versions of PF_RING, the
     * 'copy_data_to_ring' function (kernel/pf_ring.c) makes
     * sure that if the hardware stripped the vlan header,
     * it is put back by PF_RING.
     *
     * PF_RING should put it back in all cases, but as a extra
     * precaution keep the check here. If the vlan header is
     * part of the raw packet, the vlan_offset will be set.
     * So if it is not set, use the parsed info from PF_RING's
     * extended header.
     */
    if (ptv->vlan_in_ext_header && h->extended_hdr.parsed_pkt.offset.vlan_offset == 0 &&
            h->extended_hdr.parsed_pkt.vlan_id) {
        p->vlan_id[0] = h->extended_hdr.parsed_pkt.vlan_id & 0x0fff;
        p->vlan_idx = 1;

        if (!ptv->vlan_hdr_warned) {
            SCLogWarning("no VLAN header in the raw "
                         "packet. See ticket #2355.");
            ptv->vlan_hdr_warned = true;
        }
    }

    switch (ptv->checksum_mode) {
        case CHECKSUM_VALIDATION_RXONLY:
            if (h->extended_hdr.rx_direction == 0) {
                p->flags |= PKT_IGNORE_CHECKSUM;
            }
            break;
        case CHECKSUM_VALIDATION_DISABLE:
            p->flags |= PKT_IGNORE_CHECKSUM;
            break;
        case CHECKSUM_VALIDATION_AUTO:
            if (ChecksumAutoModeCheck(ptv->pkts, LiveDevicePktsGet(ptv->livedev),
                        LiveDeviceInvalidChecksumsGet(ptv->livedev))) {
                ptv->checksum_mode = CHECKSUM_VALIDATION_DISABLE;
                p->flags |= PKT_IGNORE_CHECKSUM;
            }
            break;
        default:
            break;
    }

    SET_PKT_LEN(p, h->caplen);
}

#ifdef HAVE_PF_RING_FLOW_OFFLOAD
/**
 * \brief Pfring bypass callback function
 *
 * \param p a Packet to use information from to trigger bypass
 * \return 1 if bypass is successful, 0 if not
 */
static int PfringBypassCallback(Packet *p)
{
    hw_filtering_rule r;

    /* Only bypass TCP and UDP */
    if (!(PacketIsTCP(p) || PacketIsUDP(p))) {
        return 0;
    }

    /* Bypassing tunneled packets is currently not supported */
    if (PacketIsTunnel(p)) {
        return 0;
    }

    PfringPacketVars *vars = (PfringPacketVars *)&p->plugin_v;

    r.rule_family_type = generic_flow_id_rule;
    r.rule_family.flow_id_rule.action = flow_drop_rule;
    r.rule_family.flow_id_rule.thread = 0;
    r.rule_family.flow_id_rule.flow_id = vars->flow_id;

    SCLogDebug("Bypass set for flow ID = %u", vars->flow_id);

    if (pfring_add_hw_rule(vars->ptv->pd, &r) < 0) {
        return 0;
    }

    return 1;
}
#endif

uint32_t packets_discarded = 0;
/**
 * \brief Receives packets from an interface via libpfring.
 *
 *  This function receives packets from an interface and passes
 *  the packet on to the pfring callback function.
 *
 * \param tv pointer to ThreadVars
 * \param data pointer that gets cast into PfringThreadVars for ptv
 * \param slot slot containing task information
 * \retval TM_ECODE_OK on success
 * \retval TM_ECODE_FAILED on failure
 */
TmEcode ReceivePfringLoop(ThreadVars *tv, void *data, void *slot)
{
    SCEnter();

    PfringThreadVars *ptv = (PfringThreadVars *)data;
    Packet *p = NULL;
    struct pfring_pkthdr hdr;
    TmSlot *s = (TmSlot *)slot;
    SCTime_t last_dump = SCTIME_INITIALIZER;
    u_int buffer_size;
    u_char *pkt_buffer;

    struct timespec before;
    clock_gettime(CLOCK_REALTIME, &before);

    ptv->slot = s->slot_next;

    /* we have to enable the ring here as we need to do it after all
     * the threads have called pfring_set_cluster(). */
    int rc = pfring_enable_ring(ptv->pd);
    if (rc != 0) {
        SCLogError("pfring_enable_ring failed returned %d ", rc);
        SCReturnInt(TM_ECODE_FAILED);
    }

    // Indicate that the thread is actually running its application level code (i.e., it can poll packets)
    TmThreadsSetFlag(tv, THV_RUNNING);

    uint32_t ring_size = ptv->pd->slots_info->tot_mem - sizeof(FlowSlotInfo);
    SCLogInfo("Ring size: %u bytes", ring_size);

    /* Initialize connection tracking hash table */
    struct cctrack_ht ht;
    bucket *b;

    if (cc_create_hashtable(&ht, HT_BUCKETS) != 0) {
        fprintf(stderr, "Failed to create hash table\n");
        SCReturnInt(TM_ECODE_FAILED);
    }
    ht.initval1 = 0;
    ht.initval2 = 0x12345678;

    cctrack_load_sampling_params_from_env();

    SCLogInfo("cctrack: ideal_fill_level=%f, k_p=%u, k_i=%f, k_d=%u, const=%u, alpha=%f",
              cctrack_ideal_fill_level, cctrack_k_p, cctrack_k_i,
              cctrack_k_d, cctrack_const, cctrack_alpha);

    previous_state prev_state;
    prev_state.prev_ns = 0;
    prev_state.integral = 0;
    prev_state.P = 0;
    prev_state.sampling_limit = cctrack_const; // Allow initial sampling limit to be 1500 bytes, per paper logic

    while (1) {
        if (suricata_ctl_flags & SURICATA_STOP) {
            SCReturnInt(TM_ECODE_OK);
        }

        /* make sure we have at least one packet in the packet pool, to prevent
         * us from alloc'ing packets at line rate */
        PacketPoolWait();

        p = PacketGetFromQueueOrAlloc();
        if (p == NULL) {
            SCReturnInt(TM_ECODE_FAILED);
        }
        PKT_SET_SRC(p, PKT_SRC_WIRE);

        /* Some flavours of PF_RING may fail to set timestamp - see PF-RING-enabled libpcap code*/
        hdr.ts.tv_sec = hdr.ts.tv_usec = 0;

        /* Check for Zero-copy mode */
        if (ptv->flags & PFRING_FLAGS_ZERO_COPY) {
            buffer_size = 0;
            pkt_buffer = NULL;
        } else {
            buffer_size = GET_PKT_DIRECT_MAX_SIZE(p);
            pkt_buffer = GET_PKT_DIRECT_DATA(p);
        }

        int r = pfring_recv(ptv->pd, &pkt_buffer, buffer_size, &hdr, LIBPFRING_WAIT_FOR_INCOMING);
        if (likely(r == 1)) {
            /* profiling started before blocking pfring_recv call, so
             * reset it here */
            PACKET_PROFILING_RESTART(p);

#ifdef HAVE_PF_RING_FLOW_OFFLOAD
            if (ptv->flags & PFRING_FLAGS_BYPASS) {
                PfringPacketVars *vars = (PfringPacketVars *)&p->plugin_v;
                /* pkt hash contains the flow id in this configuration */
                vars->flow_id = hdr.extended_hdr.pkt_hash;
                vars->ptv = ptv;
                p->BypassPacketsFlow = PfringBypassCallback;
            }
#endif

            /* Check for Zero-copy mode */
            if (ptv->flags & PFRING_FLAGS_ZERO_COPY) {
                PacketSetData(p, pkt_buffer, hdr.caplen);
            }

            PfringProcessPacket(ptv, &hdr, p);

            uint64_t now_ns = hdr.extended_hdr.timestamp_ns;

            struct connection con;
            memset(&con, 0, sizeof(con));
            con.key.ip_type = hdr.extended_hdr.parsed_pkt.ip_version;
            if (con.key.ip_type == 4) {
                con.key.ip_src.v4 = hdr.extended_hdr.parsed_pkt.ipv4_src;
                con.key.ip_dst.v4 = hdr.extended_hdr.parsed_pkt.ipv4_dst;
            } else if (con.key.ip_type == 6) {
                memcpy(&con.key.ip_src.v6, &hdr.extended_hdr.parsed_pkt.ipv6_src, sizeof(struct in6_addr));
                memcpy(&con.key.ip_dst.v6, &hdr.extended_hdr.parsed_pkt.ipv6_dst, sizeof(struct in6_addr));
            }else{
                // Pass non-IPv4/IPv6 packets to the next module without connection tracking
                TmqhOutputPacketpool(ptv->tv, p);
                StatsSyncCountersIfSignalled(&tv->stats);
                continue;
            }

            con.key.l4_src_port = hdr.extended_hdr.parsed_pkt.l4_src_port;
            con.key.l4_dst_port = hdr.extended_hdr.parsed_pkt.l4_dst_port;
            con.key.l4_proto = hdr.extended_hdr.parsed_pkt.l3_proto; // Note: l3_proto is used for l4_proto here, as per PF_RING's extended header structure

            b = cctrack_qiuConnection(&ht, &con);
            if (b == NULL) {
                SCLogError("cctrack: failed to insert connection into hash table");
                TmqhOutputPacketpool(ptv->tv, p);
                StatsSyncCountersIfSignalled(&tv->stats);
                continue;
            }

            bool drop_packet = false;
            if (b->bytes_sampled > prev_state.sampling_limit) {
                drop_packet = true;
            }

            b->timestamp = hdr.ts.tv_sec;
            b->bytes_sampled += (hdr.caplen - hdr.extended_hdr.parsed_pkt.offset.l4_offset);
            cctrack_update_sampling_limit(ptv->pd, now_ns, &prev_state, &before);

            if(drop_packet) {
                TmqhOutputPacketpool(ptv->tv, p);
                StatsSyncCountersIfSignalled(&tv->stats);
                continue;
            }
            
            if (TmThreadsSlotProcessPkt(ptv->tv, ptv->slot, p) != TM_ECODE_OK) {
                SCReturnInt(TM_ECODE_FAILED);
            }

            /* Trigger one dump of stats every second */
            if (SCTIME_CMP_NEQ(p->ts, last_dump)) {
                PfringDumpCounters(ptv);
                last_dump = p->ts;
            }

        } else if (unlikely(r == 0)) {
            if (suricata_ctl_flags & SURICATA_STOP) {
                TmqhOutputPacketpool(ptv->tv, p);
                SCReturnInt(TM_ECODE_OK);
            }

            /* pfring didn't use the packet yet */
            TmThreadsCaptureHandleTimeout(tv, p);

        } else {
            SCLogError("pfring_recv error  %" PRId32 "", r);
            TmqhOutputPacketpool(ptv->tv, p);
            SCReturnInt(TM_ECODE_FAILED);
        }
        StatsSyncCountersIfSignalled(&tv->stats);
    }


    return TM_ECODE_OK;
}

/**
 * \brief Stop function for ReceivePfringLoop.
 *
 * This function forces ReceivePfringLoop to stop the
 * execution, exiting the packet capture loop.
 *
 * \param tv pointer to ThreadVars
 * \param data pointer that gets cast into PfringThreadVars for ptv
 * \retval TM_ECODE_OK on success
 * \retval TM_ECODE_FAILED on failure
 */
TmEcode PfringBreakLoop(ThreadVars *tv, void *data)
{
    PfringThreadVars *ptv = (PfringThreadVars *)data;

    // SCLogInfo("Packets discarded due to sampling limit: %u", packets_discarded);

    /* Safety check */
    if (ptv->pd == NULL) {
        return TM_ECODE_FAILED;
    }

    pfring_breakloop(ptv->pd);

    return TM_ECODE_OK;
}

/**
 * \brief Init function for ReceivePfring.
 *
 * This is a setup function for receiving packets
 * via libpfring.
 *
 * \param tv pointer to ThreadVars
 * \param initdata pointer to the interface passed from the user
 * \param data pointer gets populated with PfringThreadVars
 * \todo add a config option for setting cluster id
 * \todo Create a general pfring setup function.
 * \retval TM_ECODE_OK on success
 * \retval TM_ECODE_FAILED on error
 */
TmEcode ReceivePfringThreadInit(ThreadVars *tv, const void *initdata, void **data)
{
    int rc;
    uint32_t version = 0;
    PfringIfaceConfig *pfconf = (PfringIfaceConfig *)initdata;
    unsigned int opflag;
    char const *active_runmode = RunmodeGetActive();

    if (pfconf == NULL)
        return TM_ECODE_FAILED;

    PfringThreadVars *ptv = SCCalloc(1, sizeof(PfringThreadVars));
    if (unlikely(ptv == NULL)) {
        pfconf->DerefFunc(pfconf);
        return TM_ECODE_FAILED;
    }

    ptv->tv = tv;
    ptv->threads = 1;

    ptv->interface = SCStrdup(pfconf->iface);
    if (unlikely(ptv->interface == NULL)) {
        SCLogError("Unable to allocate device string");
        SCFree(ptv);
        SCReturnInt(TM_ECODE_FAILED);
    }

    ptv->livedev = LiveGetDevice(pfconf->iface);
    if (ptv->livedev == NULL) {
        SCLogError("Unable to find Live device");
        SCFree(ptv);
        SCReturnInt(TM_ECODE_FAILED);
    }

    /* enable zero-copy mode for workers runmode */
    if (active_runmode && strcmp("workers", active_runmode) == 0) {
        ptv->flags |= PFRING_FLAGS_ZERO_COPY;
        SCLogPerf("Enabling zero-copy for %s", ptv->interface);
    }

    ptv->checksum_mode = pfconf->checksum_mode;

    /* If kernel is older than 3.0, VLAN is not stripped so we don't
     * get the info from packet extended header but we will use a standard
     * parsing */
    ptv->vlan_in_ext_header = 1;
    if (!SCKernelVersionIsAtLeast(3, 0)) {
        ptv->vlan_in_ext_header = 0;
    }

    opflag = PF_RING_PROMISC;

    /* if we have a recent kernel, we need to use parsed_pkt to get VLAN info */
    if (ptv->vlan_in_ext_header) {
        opflag |= PF_RING_LONG_HEADER;
    }

    if (ptv->checksum_mode == CHECKSUM_VALIDATION_RXONLY) {
        if (strncmp(ptv->interface, "dna", 3) == 0) {
            SCLogWarning("Can't use rxonly checksum-checks on DNA interface,"
                         " resetting to auto");
            ptv->checksum_mode = CHECKSUM_VALIDATION_AUTO;
        } else {
            opflag |= PF_RING_LONG_HEADER;
        }
    }

#ifdef HAVE_PF_RING_FLOW_OFFLOAD
    if (pfconf->flags & PFRING_CONF_FLAGS_BYPASS) {
        opflag |= PF_RING_FLOW_OFFLOAD | PF_RING_FLOW_OFFLOAD_NOUPDATES;
        ptv->flags |= PFRING_FLAGS_BYPASS;
    }
#endif

    ptv->pd = pfring_open(ptv->interface, (uint32_t)default_packet_size, opflag);
    if (ptv->pd == NULL) {
        SCLogError("Failed to open %s: pfring_open error."
                   " Check if %s exists and pf_ring module is loaded.",
                ptv->interface, ptv->interface);
        pfconf->DerefFunc(pfconf);
        SCFree(ptv);
        return TM_ECODE_FAILED;
    }

    uint32_t ring_id = pfring_get_ring_id(ptv->pd);
    SCLogInfo("PF_RING ring id: %u", ring_id);

    pfring_set_application_name(ptv->pd, (char *)PROG_NAME);
    pfring_version(ptv->pd, &version);

    /* We only set cluster info if the number of pfring threads is greater than 1 */
    ptv->threads = pfconf->threads;

    ptv->cluster_id = pfconf->cluster_id;

    if ((ptv->threads == 1) && (strncmp(ptv->interface, "dna", 3) == 0)) {
        SCLogInfo("DNA interface detected, not adding thread to cluster");
    } else if (strncmp(ptv->interface, "zc", 2) == 0) {
        SCLogInfo("ZC interface detected, not adding thread to cluster");
    } else {
        ptv->ctype = (cluster_type)pfconf->ctype;
        rc = pfring_set_cluster(ptv->pd, ptv->cluster_id, ptv->ctype);

        if (rc != 0) {
            SCLogError("pfring_set_cluster "
                       "returned %d for cluster-id: %d",
                    rc, ptv->cluster_id);
            if (rc != PF_RING_ERROR_NOT_SUPPORTED || (pfconf->flags & PFRING_CONF_FLAGS_CLUSTER)) {
                /* cluster is mandatory as explicitly specified in the configuration */
                pfconf->DerefFunc(pfconf);
                return TM_ECODE_FAILED;
            }
        }
    }

    if (ptv->threads > 1) {
        SCLogPerf("(%s) Using PF_RING v.%d.%d.%d, interface %s, cluster-id %d", tv->name,
                (version & 0xFFFF0000) >> 16, (version & 0x0000FF00) >> 8, version & 0x000000FF,
                ptv->interface, ptv->cluster_id);
    } else {
        SCLogPerf(
                "(%s) Using PF_RING v.%d.%d.%d, interface %s, cluster-id %d, single-pfring-thread",
                tv->name, (version & 0xFFFF0000) >> 16, (version & 0x0000FF00) >> 8,
                version & 0x000000FF, ptv->interface, ptv->cluster_id);
    }

    if (pfconf->bpf_filter) {
        ptv->bpf_filter = SCStrdup(pfconf->bpf_filter);
        if (unlikely(ptv->bpf_filter == NULL)) {
            SCLogError("Set PF_RING bpf filter failed.");
        } else {
            SCMutexLock(&pfring_bpf_set_filter_lock);
            rc = pfring_set_bpf_filter(ptv->pd, ptv->bpf_filter);
            SCMutexUnlock(&pfring_bpf_set_filter_lock);

            if (rc < 0) {
                SCLogError("Failed to compile BPF \"%s\"", ptv->bpf_filter);
                return TM_ECODE_FAILED;
            }
        }
    }

    ptv->capture_kernel_packets = StatsRegisterCounter("capture.kernel_packets", &ptv->tv->stats);
    ptv->capture_kernel_drops = StatsRegisterCounter("capture.kernel_drops", &ptv->tv->stats);
#ifdef HAVE_PF_RING_FLOW_OFFLOAD
    ptv->capture_bypassed = StatsRegisterCounter("capture.bypassed", &ptv->tv->stats);
#endif

    /* If kernel is older than 3.0, VLAN is not stripped so we don't
     * get the info from packet extended header but we will use a standard
     * parsing */
    ptv->vlan_in_ext_header = 1;
    if (!SCKernelVersionIsAtLeast(3, 0)) {
        ptv->vlan_in_ext_header = 0;
    }

    /* If VLAN tags are not in the extended header, set cluster type to 5-tuple
     * or in case of a ZC interface, do nothing */
    if ((!ptv->vlan_in_ext_header) && ptv->ctype == CLUSTER_FLOW &&
            strncmp(ptv->interface, "zc", 2) != 0) {
        SCLogPerf("VLAN not in extended header, setting cluster type to CLUSTER_FLOW_5_TUPLE");
        rc = pfring_set_cluster(ptv->pd, ptv->cluster_id, CLUSTER_FLOW_5_TUPLE);

        if (rc != 0) {
            SCLogError("pfring_set_cluster "
                       "returned %d for cluster-id: %d",
                    rc, ptv->cluster_id);
            pfconf->DerefFunc(pfconf);
            return TM_ECODE_FAILED;
        }
    }

    DatalinkSetGlobalType(LINKTYPE_ETHERNET);

    *data = (void *)ptv;
    pfconf->DerefFunc(pfconf);

    return TM_ECODE_OK;
}

/**
 * \brief This function prints stats to the screen at exit.
 * \param tv pointer to ThreadVars
 * \param data pointer that gets cast into PfringThreadVars for ptv
 */
void ReceivePfringThreadExitStats(ThreadVars *tv, void *data)
{
    PfringThreadVars *ptv = (PfringThreadVars *)data;

    PfringDumpCounters(ptv);
    SCLogPerf("(%s) Kernel: Packets %" PRIi64 ", dropped %" PRIi64 "", tv->name,
            StatsCounterGetLocalValue(&tv->stats, ptv->capture_kernel_packets),
            StatsCounterGetLocalValue(&tv->stats, ptv->capture_kernel_drops));
    SCLogPerf("(%s) Packets %" PRIu64 ", bytes %" PRIu64 "", tv->name, ptv->pkts, ptv->bytes);
#ifdef HAVE_PF_RING_FLOW_OFFLOAD
    if (ptv->flags & PFRING_FLAGS_BYPASS) {
        SCLogPerf("(%s) Bypass: Packets %" PRIi64 "", tv->name,
                StatsCounterGetLocalValue(&tv->stats, ptv->capture_bypassed));
    }
#endif
}

/**
 * \brief DeInit function closes pd at exit.
 * \param tv pointer to ThreadVars
 * \param data pointer that gets cast into PfringThreadVars for ptvi
 * \retval TM_ECODE_OK is always returned
 */
TmEcode ReceivePfringThreadDeinit(ThreadVars *tv, void *data)
{
    PfringThreadVars *ptv = (PfringThreadVars *)data;
    if (ptv->interface)
        SCFree(ptv->interface);
    pfring_remove_from_cluster(ptv->pd);

    if (ptv->bpf_filter) {
        pfring_remove_bpf_filter(ptv->pd);
        SCFree(ptv->bpf_filter);
    }

    pfring_close(ptv->pd);
    SCFree(ptv);
    return TM_ECODE_OK;
}

/**
 * \brief This function passes off to link type decoders.
 *
 * DecodePfring decodes raw packets from PF_RING. Inside of libpcap version of
 * PF_RING all packets are marked as a link type of ethernet so that is what we do here.
 *
 * \param tv pointer to ThreadVars
 * \param p pointer to the current packet
 * \param data pointer that gets cast into PfringThreadVars for ptv
 *
 * \todo Verify that PF_RING only deals with ethernet traffic
 *
 * \warning This function bypasses the pkt buf and len macro's
 *
 * \retval TM_ECODE_OK is always returned
 */
TmEcode DecodePfring(ThreadVars *tv, Packet *p, void *data)
{
    DecodeThreadVars *dtv = (DecodeThreadVars *)data;

    BUG_ON(PKT_IS_PSEUDOPKT(p));

    /* update counters */
    DecodeUpdatePacketCounters(tv, dtv, p);

    /* If suri has set vlan during reading, we increase vlan counter */
    if (p->vlan_idx) {
        StatsCounterIncr(&tv->stats, dtv->counter_vlan);
    }

    DecodeEthernet(tv, dtv, p, GET_PKT_DATA(p), GET_PKT_LEN(p));

    PacketDecodeFinalize(tv, dtv, p);

    return TM_ECODE_OK;
}

/**
 * \brief This an Init function for DecodePfring
 *
 * \param tv pointer to ThreadVars
 * \param initdata pointer to initialization data.
 * \param data pointer that gets cast into PfringThreadVars for ptv
 * \retval TM_ECODE_OK is returned on success
 * \retval TM_ECODE_FAILED is returned on error
 */
TmEcode DecodePfringThreadInit(ThreadVars *tv, const void *initdata, void **data)
{
    DecodeThreadVars *dtv = NULL;

    dtv = DecodeThreadVarsAlloc(tv);
    if (dtv == NULL)
        SCReturnInt(TM_ECODE_FAILED);

    DecodeRegisterPerfCounters(dtv, tv);

    *data = (void *)dtv;

    return TM_ECODE_OK;
}

TmEcode DecodePfringThreadDeinit(ThreadVars *tv, void *data)
{
    if (data != NULL)
        DecodeThreadVarsFree(tv, data);
    SCReturnInt(TM_ECODE_OK);
}