// Taken from https://gitlab.com/federicodeiaco1/bacon_sketch

#ifndef HASHLIB_H
#define HASHLIB_H

#include <linux/if_ether.h>
#include <bpf/bpf_endian.h>

#include "five_tuple.h"

#define FLOW_KEY_SIZE 37 


//h_bm function
__u32 fnv1a_hash(__u8 *data, __u8 len) {
    __u32 hash = 2166136261U; // FNV offset basis

    for (__u8 i = 0; i < len; i++) {
        if (i > FLOW_KEY_SIZE) break; // Prevent reading beyond the flow key size

        hash ^= data[i];
        hash *= 16777619U; // FNV prime
    }

    return hash;
}

//h_cm first function
__u32 djb2_hash(__u8 *data, __u8 len) {
    __u32 hash = 5381;

    for (__u8 i = 0; i < len; i++) {
        if (i > FLOW_KEY_SIZE) break; // Prevent reading beyond the flow key size

        hash = ((hash << 5) + hash) + data[i];
    }

    return hash;
}

//h_cm second function
__u32 bernstein_hash(__u8 *data, __u8 len) {
    __u32 hash = 5381;

    for (__u8 i = 0; i < len; i++) {
        if (i > FLOW_KEY_SIZE) break; // Prevent reading beyond the flow key size

        hash = 33 * hash ^ data[i];
    }

    return hash;
}

//h_cm third function
__u32 oat_hash(__u8 *data, __u8 len) {
    __u32 hash = 0;

    for (__u8 i = 0; i < len; i++) {
        if (i > FLOW_KEY_SIZE) break; // Prevent reading beyond the flow key size
        
        hash += data[i];
        hash += (hash << 10);
        hash ^= (hash >> 6);
    }

    hash += (hash << 3);
    hash ^= (hash >> 11);
    hash += (hash << 15);

    return hash;
}

#endif
