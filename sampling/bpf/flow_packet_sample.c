#include <linux/bpf.h>
#include <linux/ipv6.h>

#include <bpf/bpf_helpers.h>

#include <string.h>
#include <stdbool.h>

#include "parser.h"

#define DEFAULT_PACKETS_TO_SAMPLE 100
#define DEFAULT_WINDOW_SIZE_NS 10000000000 /* 10 second in nanoseconds */

#define FLOW_ENTRIES 2100000 // 54612

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, 1);
} counter_map SEC(".maps");

typedef struct __attribute__((__packed__)) {
    __u32 packets_to_sample;
    __u64 window_size_ns;
}sampler_data;

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, sampler_data);
    __uint(max_entries, 1);
}sampler_map SEC(".maps");

typedef struct __attribute__((__packed__)){
    __u8 saddr[16]; 
    __u8 daddr[16];
    __u16 sport;
    __u16 dport;
    __u8 protocol;
}five_tuple;

typedef struct __attribute__((__packed__)) {
    __u32 packets;
    __u64 last_seen;
}flow_info;

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH); /* Could be another type with a different eviction logic */
    __type(key, five_tuple);
    __type(value, flow_info);
    __uint(max_entries, FLOW_ENTRIES);
}flow_monitor SEC(".maps");

SEC("xdp")
int sample(struct xdp_md *ctx) {
    __u64 curr_time = bpf_ktime_get_ns();
    parser_hdr parser = {   .data = (void *)(unsigned long)ctx->data,
                            .data_end = (void *)(unsigned long)ctx->data_end,
                            .head = (void *)(unsigned long)ctx->data };
    
    __u32 key = 0;
    __u32 *counter = bpf_map_lookup_elem(&counter_map, &key);
    if (counter){
        __sync_fetch_and_add(counter, 1);
    }

    __u16 ethertype;
    __u16 vlan;
    if (!parse_eth_and_vlan(&parser, &ethertype, &vlan))
        return XDP_PASS;

    five_tuple flow_key;
    memset(&flow_key.saddr, 0, sizeof(flow_key.saddr));
    memset(&flow_key.daddr, 0, sizeof(flow_key.daddr));

    if (ethertype == ETH_P_IP) {
        struct iphdr *iph;
        if (!parse_ipv4(&parser, &iph))
            return XDP_PASS;

        flow_key.protocol = iph->protocol;
        memcpy(flow_key.saddr,  &iph->saddr, sizeof(iph->saddr));
        memcpy(flow_key.daddr, &iph->daddr, sizeof(iph->daddr));
    } else if (ethertype == ETH_P_IPV6) {
        struct ipv6hdr *ip6h = parser.head;
        if (parser.head + sizeof(*ip6h) > parser.data_end)
            return XDP_PASS;
        parser.head += sizeof(*ip6h);

        flow_key.protocol = ip6h->nexthdr;
        memcpy(flow_key.saddr, &ip6h->saddr.in6_u.u6_addr8, sizeof(ip6h->saddr.in6_u.u6_addr8));
        memcpy(flow_key.daddr, &ip6h->daddr.in6_u.u6_addr8, sizeof(ip6h->daddr.in6_u.u6_addr8));

    } else {
        return XDP_PASS;
    } 

    __u16 sport = 0;
    __u16 dport = 0;
    if (flow_key.protocol == 0x06){
        struct tcphdr *tcp;
        if (!parse_tcp(&parser, &tcp))
            return XDP_PASS;

        sport = bpf_htons(tcp->source);
        dport = bpf_htons(tcp->dest);
    } else if (flow_key.protocol == 0x11){
        struct udphdr *udp = parser.head;
        if (parser.head + sizeof(*udp) > parser.data_end)
            return XDP_PASS;
        parser.head += sizeof(*udp);

        sport = bpf_htons(udp->source);
        dport = bpf_htons(udp->dest);
    } 

    flow_key.sport = sport;
    flow_key.dport = dport;

    flow_info *flow = bpf_map_lookup_elem(&flow_monitor, &flow_key);
    if (!flow) {       
        flow_info new_flow = {.packets = 0, .last_seen = curr_time};

        __u32 return_value = bpf_map_update_elem(&flow_monitor, &flow_key, &new_flow, BPF_ANY);  
        flow = bpf_map_lookup_elem(&flow_monitor, &flow_key);
    }

    if (flow){
        __u32 key = 0;
        sampler_data *sampler = bpf_map_lookup_elem(&sampler_map, &key);
        if (!sampler) {
            sampler_data default_sampler = {.packets_to_sample = DEFAULT_PACKETS_TO_SAMPLE, .window_size_ns = DEFAULT_WINDOW_SIZE_NS};
            bpf_map_update_elem(&sampler_map, &key, &default_sampler, BPF_ANY);
            sampler = &default_sampler;
        }

        if (sampler->window_size_ns != 0 && curr_time - flow->last_seen >= sampler->window_size_ns) {
            flow->packets = 0;
        }

        if (sampler->packets_to_sample == 0 || flow->packets < sampler->packets_to_sample) {
            // flow->packets++; //  Use sync_fetch_and_add if concurrent updates are expected?
            // flow->last_seen = curr_time;
            // bpf_map_update_elem(&flow_monitor, &flow_key, flow, BPF_ANY);
            __sync_fetch_and_add(&flow->packets, 1);
            return XDP_PASS;
        }

        return XDP_DROP;
    }

    return XDP_PASS; // Flow not monitored, pass it
}

char _license[] SEC("license") = "GPL";