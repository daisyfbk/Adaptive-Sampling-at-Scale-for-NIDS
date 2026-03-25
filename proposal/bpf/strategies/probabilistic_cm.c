#include <linux/bpf.h>
#include <linux/ipv6.h>

#include <bpf/bpf_helpers.h>

#include <string.h>
#include <stdbool.h>

#include "../parser.h"
#include "../countmin.h"

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, 1);
} total_packet_count SEC(".maps");


SEC("xdp")
int probabilistic_cm_sampling(struct xdp_md *ctx) {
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

    countmin_add(&flow_key, curr_time);

    __u32 sampling_scale = 0;
    __u32 sampling_percentage = sampling_lookup(&flow_key, &sampling_scale);
    if (sampling_percentage > 0) {
        __u32 prandom = bpf_get_prandom_u32() % 100;
        if (bpf_get_prandom_u32() % sampling_scale < sampling_percentage) {
            return XDP_DROP;
        }
    }
   
    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";