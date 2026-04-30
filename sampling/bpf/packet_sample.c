#include <linux/bpf.h>
#include <linux/ipv6.h>

#include <bpf/bpf_helpers.h>

#include <string.h>
#include <stdbool.h>

#define DEFAULT_PACKETS_TO_SAMPLE 100
#define DEFAULT_WINDOW_SIZE_NS 1000000000 /* 1 second in nanoseconds */

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, 1);
} counter_map SEC(".maps");


typedef struct __attribute__((__packed__)){
    __u32 packets_to_sample;
    __u64 window_size_ns;
    __u32 packets;
    __u64 last_window;
}queue_info;

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, queue_info);
    __uint(max_entries, 64);
}queue_monitor SEC(".maps");


SEC("xdp")
int sample(struct xdp_md *ctx) {
    __u64 curr_time = bpf_ktime_get_ns();
    __u32 key = 0;
    __u32 *counter = bpf_map_lookup_elem(&counter_map, &key);
    if (counter){
        __sync_fetch_and_add(counter, 1);
    }


    __u32 if_index = ctx->ingress_ifindex;
    __u32 queue_id = ctx->rx_queue_index;

    queue_info *s = bpf_map_lookup_elem(&queue_monitor, &queue_id);
    if (!s) {
        queue_info new_s = { .packets_to_sample = DEFAULT_PACKETS_TO_SAMPLE, .window_size_ns = DEFAULT_WINDOW_SIZE_NS, .packets = 0, .last_window = curr_time };
        s = &new_s;
        bpf_map_update_elem(&queue_monitor, &queue_id, &new_s, BPF_ANY);
    }

    /* Reset Sampling */
    if (s && curr_time - s->last_window >= s->window_size_ns){
        s->packets = 0;
        s->last_window = curr_time;
    }

    /* Sampling logic */
    if (s && s->packets < s->packets_to_sample) {
        s->packets++;
        bpf_map_update_elem(&queue_monitor, &queue_id, s, BPF_ANY);
        return XDP_PASS;
    }

    return XDP_DROP;
}

char _license[] SEC("license") = "GPL";