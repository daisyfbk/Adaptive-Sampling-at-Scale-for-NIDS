// typedef struct {
//     five_tuple flow_key;
//     __u32 count;
// } min_heap_entry;

// struct {
//     __uint(type, BPF_MAP_TYPE_ARRAY);
//     __type(key, __u32);
//     __type(value, min_heap_entry);
//     __uint(max_entries, TOP_K_FLOWS);
// } min_heap;

// struct {
//     __u32 count;
//     __u64 last_updated;
//     five_tuple flow_key;
// } bucket_info;

// struct {
//     __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
//     __type(key, __u32);
//     __type(value, __u32);
//     __uint(max_entries, NUM_ARRAYS); // What value
//     _array(values, struct {
//         __uint(type, BPF_MAP_TYPE_ARRAY);
//         __type(key, __u32);
//         __type(value, bucket_info);
//         __uint(max_entries, ARRAY_SIZE); // What value
//     });
// } countmin SEC(".maps");



// int same_flow(five_tuple *a, five_tuple *b){
//     return memcmp(a->saddr, b->saddr, 16) == 0 &&
//            memcmp(a->daddr, b->daddr, 16) == 0 &&
//            a->sport == b->sport &&
//            a->dport == b->dport &&
//            a->protocol == b->protocol;
// }

// // __u8 reduce_probability(__u32 count){
// //     return B << count;
// // }

// // int insert_heavykeeper(countmin *cm, five_tuple *flow_key){
// //     for (int i = 0; i < NUM_ARRAYS; i++){
// //         __u32 hash = hash_flow_key(flow_key, i); 
// //         void *array = bpf_map_lookup_elem(cm, &i);
// //         if (!array) {
// //             return -1; // Array not found, should not happen
// //         }

// //         bucket_info *info = bpf_map_lookup_elem(array, &hash);
// //         if (!info) {
// //             bucket_info new_info = {.count = 1, .last_updated = bpf_ktime_get_ns()};
// //             bpf_map_update_elem(array, &hash, &new_info, BPF_ANY);
// //             continue;
// //         }

// //         if (info->count > 0 && same_flow(&info->flow_key, flow_key)){
// //             info->count++;
// //             bpf_map_update_elem(array, &hash, info, BPF_ANY);
// //         } else {
// //             if (bpf_get_prandom_u32()%reduce_probability(info->count)){
// //                 info->count--;
// //                 bpf_map_update_elem(array, &hash, info, BPF_ANY);
// //             }

// //             if (info->count == 0)   {
// //                 info->flow_key = *flow_key;
// //                 info->count = 1;
// //                 info->last_updated = bpf_ktime_get_ns();
// //                 bpf_map_update_elem(array, &hash, info, BPF_ANY);
// //             }
// //         }

       
// //     }
// //     return 0;
// // }


// int insert_countmin(countmin *cm, min_heap *min, five_tuple *flow_key){
//     __u32 min_count = 0xFFFFFFFF; // Initialize to max value
//     for (int i = 0; i < NUM_ARRAYS; i++){
//         __u32 hash = hash_flow_key(flow_key, i); 
//         void *array = bpf_map_lookup_elem(cm, &i);
//         if (!array) {
//             return -1; // Array not found, should not happen
//         }

//         bucket_info *info = bpf_map_lookup_elem(array, &hash);
//         if (!info) {
//             bucket_info new_info = {.count = 1, .last_updated = bpf_ktime_get_ns()};
//             bpf_map_update_elem(array, &hash, &new_info, BPF_ANY);
//             min_count = min_count < 1 ? min_count : 1;
//             continue;
//         }

//         if (info->last_updated + FLOW_TIMEOUT_NS < bpf_ktime_get_ns()){
//             info->count = 0;
//         }
//         __u32 new_count = info->count + 1;
//         bpf_map_update_elem(array, &hash, &new_count, BPF_ANY);
//         info->last_updated = bpf_ktime_get_ns();

//         min_count = min_count < new_count ? min_count : new_count;
//     }



//     return 0;
// }
