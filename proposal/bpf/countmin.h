#ifndef COUNTMIN_H
#define COUNTMIN_H

#include <bpf/bpf_tracing.h>
#include <bpf/bpf_helpers.h>

#include <stdbool.h>

#include "fast_hash.h"
#include "hash.h"

#define UINT_MAX 4294967295U

#define N_HASHES 5
#define COUNTMIN_SIZE 100000

#define FLOW_WINDOW_SIZE_NS 10000000000 /* 10 seconds in nanoseconds */

typedef struct __attribute__((__packed__)) {
    __u32 packets;
    __u64 last_seen;
} countmin_entry;

typedef struct {
    countmin_entry values[N_HASHES*COUNTMIN_SIZE];
} countmin_array;

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, countmin_array);
    __uint(max_entries, 1);
} countmin SEC(".maps");


typedef struct __attribute__((__packed__)) {
    const __u32 percentage_to_sample;
    const __u32 scale; /* Scale to convert percentage to a value between 0 and scale to deal with floats in user space */
} sampling_entry;

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, sampling_entry);
    __uint(max_entries, N_HASHES*COUNTMIN_SIZE);
} cm_pos_to_sample SEC(".maps");

static __u32 hash_flow_key(five_tuple *flow_key, __u32 hash_index) {
    if (!flow_key) return 0;

    switch (hash_index) {
        case 0:
            return djb2_hash((__u8 *)flow_key, sizeof(*flow_key));
        case 1:
            return fnv1a_hash((__u8 *)flow_key, sizeof(*flow_key));
        case 2:
            return bernstein_hash((__u8 *)flow_key, sizeof(*flow_key));
        case 3:
            return oat_hash((__u8 *)flow_key, sizeof(*flow_key));
        case 4: 
            return fasthash32((__u8 *)flow_key, sizeof(*flow_key), 0);
        default:
            return fnv1a_hash((__u8 *)flow_key, sizeof(*flow_key));
    }

    return 0;
}


static void countmin_add(five_tuple *key){
    __u32 countmin_key = 0;
    countmin_array *array = bpf_map_lookup_elem(&countmin, &countmin_key);
    if (!array) return;

    __u64 now = bpf_ktime_get_ns();
    __u32 i = 0;
    __u32 min_count = UINT_MAX;
    bpf_repeat(N_HASHES) {
        __u32 position = (hash_flow_key(key, i) % COUNTMIN_SIZE) + (i * COUNTMIN_SIZE);
        if (position >= N_HASHES*COUNTMIN_SIZE) continue;

        if (now >= array->values[position].last_seen) {
            if (now - array->values[position].last_seen > FLOW_WINDOW_SIZE_NS) {
                array->values[position].packets = 0;
            }
            array->values[position].last_seen = now;
        }

        __sync_fetch_and_add(&array->values[position].packets, 1);

        if (array->values[position].packets < min_count) {
            min_count = array->values[position].packets;
        }

        i++;
        if (i >= N_HASHES) break;
    }
}


static __u32 sampling_lookup(five_tuple *key, __u32 *sampling_scale){
    __u32 min_sampling_percentage = UINT_MAX;
    __u32 i = 0;
    bpf_repeat(N_HASHES) {
        __u32 position = (hash_flow_key(key, i) % COUNTMIN_SIZE) + (i * COUNTMIN_SIZE);
        if (position >= N_HASHES*COUNTMIN_SIZE) return 0;

        sampling_entry *entry = bpf_map_lookup_elem(&cm_pos_to_sample, &position);
        if (entry && entry->percentage_to_sample < min_sampling_percentage) {
            min_sampling_percentage = entry->percentage_to_sample;
            *sampling_scale = entry->scale;
        }

        i++;
        if (i >= N_HASHES) break;
    }
    return min_sampling_percentage;
}

#endif 
