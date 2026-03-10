#ifndef HASHLIB_H
#define HASHLIB_H

__uint hash_flow_key(five_tuple *flow_key, int id) {
    __u8 data[37]; // 16 bytes for src IP, 16 bytes for dst IP, 2 bytes for src port, 2 bytes for dst port, 1 byte for protocol
    __builtin_memcpy(data, &flow_key->saddr, 16);
    __builtin_memcpy(data + 16, &flow_key->daddr, 16);
    __builtin_memcpy(data + 32, &flow_key->sport, 2);
    __builtin_memcpy(data + 34, &flow_key->dport, 2);
    data[36] = flow_key->protocol;

    switch (id) {
        case 0:
            return fnv1a_hash(data, sizeof(data));
        case 1:
            return djb2_hash(data, sizeof(data));
        case 2:
            return bernstein_hash(data, sizeof(data));
        case 3:
            return oat_hash(data, sizeof(data));
        default:
            return fnv1a_hash(data, sizeof(data)); // Default to FNV-1a
    }
    return 0; 
}

//h_bm function
__uint fnv1a_hash(__u8 *data, int len) {
    __uint hash = 2166136261U; // FNV offset basis

    for (int i = 0; i < len; i++) {
        hash ^= data[i];
        hash *= 16777619U; // FNV prime
    }

    return hash;
}

//h_cm first function
__uint djb2_hash(__u8 *data, int len) {
    __uint hash = 5381;

    for (int i = 0; i < len; i++) {
        hash = ((hash << 5) + hash) + data[i];
    }

    return hash;
}

//h_cm second function
__uint bernstein_hash(__u8 *data, int len) {
    __uint hash = 5381;

    for (int i = 0; i < len; i++) {
        hash = 33 * hash ^ data[i];
    }

    return hash;
}

//h_cm third function
__uint oat_hash(__u8 *data, int len) {
    __uint hash = 0;

    for (int i = 0; i < len; i++) {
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
