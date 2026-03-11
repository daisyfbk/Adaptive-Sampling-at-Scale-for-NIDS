#include <linux/bpf.h>
#include <linux/ipv6.h>

#include <bpf/bpf_helpers.h>

#include <string.h>
#include <stdbool.h>

#include "parser.h"

#define DEFAULT_percentage_to_sample 10
#define FLOW_WINDOW_SIZE_NS 100000000000 /* 1 second in nanoseconds */

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, 1);
} total_packet_count SEC(".maps");

typedef struct __attribute__((__packed__)){
    __u8 saddr[16]; 
    __u8 daddr[16];
    __u16 sport;
    __u16 dport;
    __u8 protocol;
} five_tuple;

typedef struct __attribute__((__packed__)) {
    __u32 packets;
    __u64 last_seen;
} flow_info;

struct {
    __uint(type, BPF_MAP_TYPE_HASH); /* Could be another type with a different eviction logic */
    __type(key, five_tuple);
    __type(value, flow_info);
    __uint(max_entries, 65535); 
} flow_monitor SEC(".maps");


typedef struct __attribute__((__packed__)) {
    const __u32 packets_to_sample;
    __u32 packets_sampled;
    const __u64 window_size_ns;
    __u64 last_sampled;
} flow_sampling_config;

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, five_tuple);
    __type(value, flow_sampling_config);
    __uint(max_entries, 65535); 
} flows_to_sample SEC(".maps");



SEC("xdp")
int dynamic_sampling(struct xdp_md *ctx) {
    __u64 curr_time = bpf_ktime_get_ns();
    parser_hdr parser = {   .data = (void *)(unsigned long)ctx->data,
                            .data_end = (void *)(unsigned long)ctx->data_end,
                            .head = (void *)(unsigned long)ctx->data };
    
    __u32 key = 0;
    __u32 *counter = bpf_map_lookup_elem(&total_packet_count, &key);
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
    if (flow){
        /* Age flow, start again couting flow */
        if (curr_time - flow->last_seen >= FLOW_WINDOW_SIZE_NS) {
            flow->packets = 0;
        }

        flow->packets++;
        flow->last_seen = curr_time;
        bpf_map_update_elem(&flow_monitor, &flow_key, flow, BPF_ANY);
    }else{
        flow_info new_flow = {.packets = 1, .last_seen = curr_time};
        bpf_map_update_elem(&flow_monitor, &flow_key, &new_flow, BPF_ANY);
    }

    flow_sampling_config *sampling_config = bpf_map_lookup_elem(&flows_to_sample, &flow_key);
    if (sampling_config){
        /* Sampling interval is being reset */
        if (curr_time - sampling_config->last_sampled >= sampling_config->window_size_ns) {
            sampling_config->packets_sampled = 0;
            sampling_config->last_sampled = curr_time;
        }

        if (sampling_config->packets_sampled < sampling_config->packets_to_sample){ 
            sampling_config->packets_sampled++;
            bpf_map_update_elem(&flows_to_sample, &flow_key, sampling_config, BPF_ANY);
            return XDP_PASS; 
        }
        return XDP_DROP;
    } 

    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";