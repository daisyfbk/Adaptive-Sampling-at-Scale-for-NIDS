#include <linux/bpf.h>
#include <linux/ipv6.h>

#include <bpf/bpf_helpers.h>

#include <string.h>
#include <stdbool.h>

#define DEFAULT_PERCENTAGE_TO_SAMPLE 10000 // Foward 100% of all packets by default
#define SAMPLING_SCALE 10000

/* Map to count total packets processed */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 1);
} total_packet_count SEC(".maps");
/* ----------------------------- */

/* Map to store queue sampling information */
typedef struct __attribute__((__packed__)){
    __u32 sampling_percentage;
}queue_info;

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, queue_info);
    __uint(max_entries, 128);
}queue_monitor SEC(".maps");
/* ----------------------------- */


SEC("xdp")
int sample(struct xdp_md *ctx) {
    __u64 curr_time = bpf_ktime_get_ns();
    __u32 key = 0;
    __u64 *counter = bpf_map_lookup_elem(&total_packet_count, &key);
    if (counter){
        __sync_fetch_and_add(counter, 1);
    }

    __u32 if_index = ctx->ingress_ifindex;
    __u32 queue_id = ctx->rx_queue_index;

    queue_info *s = bpf_map_lookup_elem(&queue_monitor, &queue_id);
    if (!s) {
        queue_info new_s = {.sampling_percentage = DEFAULT_PERCENTAGE_TO_SAMPLE};
        s = &new_s;
        bpf_map_update_elem(&queue_monitor, &queue_id, &new_s, BPF_ANY);
    }
    
    if (s){
        if (bpf_get_prandom_u32() % SAMPLING_SCALE >= s->sampling_percentage){
            return XDP_DROP;
        }
    }

    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";