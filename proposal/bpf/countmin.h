#ifndef COUNTMIN_H
#define COUNTMIN_H

#include <stdbool.h>

#include "hash.h"

#define UINT_MAX 4294967295U

#define N_HASHES 4
#define COUNTMIN_SIZE 32768

#define FLOW_WINDOW_SIZE_NS 10000000000 /* 10 seconds in nanoseconds */

typedef struct __attribute__((__packed__)) {
    __u32 packets;
    __u64 last_seen;
} countmin_entry;

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, countmin_entry);
    __uint(max_entries, N_HASHES*COUNTMIN_SIZE);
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

    static __u8 data[FLOW_KEY_SIZE] = {0}; // 16 bytes for src IP, 16 bytes for dst IP, 2 bytes for src port, 2 bytes for dst port, 1 byte for protocol
    memcpy(data + 0, &flow_key->saddr, sizeof(flow_key->saddr));
    memcpy(data + 16, &flow_key->daddr, sizeof(flow_key->daddr));
    memcpy(data + 32, &flow_key->sport, sizeof(flow_key->sport));
    memcpy(data + 34, &flow_key->dport, sizeof(flow_key->dport));
    data[36] = flow_key->protocol;

    switch (hash_index) {
        case 0:
            return fnv1a_hash(data, FLOW_KEY_SIZE);
        case 1:
            return djb2_hash(data, FLOW_KEY_SIZE);
        case 2:
            return bernstein_hash(data, FLOW_KEY_SIZE);
        case 3:
            return oat_hash(data, FLOW_KEY_SIZE);
        default:
            return fnv1a_hash(data, FLOW_KEY_SIZE);
    }

    return 0;
}


static void countmin_add(five_tuple *key, __u64 current_time){
    __u32 i = 0;
    bpf_repeat(N_HASHES) {
        __u32 position = (hash_flow_key(key, i) % COUNTMIN_SIZE) + (i * COUNTMIN_SIZE);
        if (position >= N_HASHES*COUNTMIN_SIZE) continue;

        countmin_entry *entry = bpf_map_lookup_elem(&countmin, &position);
        if (!entry) continue;

        __u64 inactive_time = current_time - entry->last_seen;
        if (inactive_time > FLOW_WINDOW_SIZE_NS) {
            entry->packets = 0;
        }

        __sync_fetch_and_add(&entry->packets, 1);
        entry->last_seen = current_time;
        bpf_map_update_elem(&countmin, &position, entry, BPF_ANY);

        i++;
        if (i >= N_HASHES) break;
    }

    bpf_printk("-----------------------------\n");
}


static __u32 sampling_lookup(five_tuple *key, __u32 *sampling_scale){
    __u32 min_sampling_percentage = UINT_MAX;
    __u32 i = 0;
    bpf_repeat(N_HASHES) {
        __u32 position = (hash_flow_key(key, i) % COUNTMIN_SIZE) + (i * COUNTMIN_SIZE);
        if (position >= N_HASHES*COUNTMIN_SIZE) continue;

        sampling_entry *entry = bpf_map_lookup_elem(&cm_pos_to_sample, &position);
        if (!entry) continue;

        if (entry->percentage_to_sample < min_sampling_percentage) {
            min_sampling_percentage = entry->percentage_to_sample;
            *sampling_scale = entry->scale;
        }

        i++;
        if (i >= N_HASHES) break;
    }
    
    return min_sampling_percentage;
}

#endif 
