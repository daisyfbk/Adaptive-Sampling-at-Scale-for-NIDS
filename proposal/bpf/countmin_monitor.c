#include <linux/bpf.h>
#include <linux/ipv6.h>

#include <bpf/bpf_tracing.h>
#include <bpf/bpf_helpers.h>

#include <string.h>
#include <stdbool.h>

#include "utils/fast_hash.h"
#include "utils/hash.h"
#include "utils/parser.h"
#include "utils/five_tuple.h"

#define UINT_MAX 4294967295U

#define FLOW_WINDOW_SIZE_NS 15000000000 /* 15 seconds in nanoseconds */
#define ALERT_FLOWS_ENTRIES 100000

#define N_HASHES 5
#define COUNTMIN_SIZE 82000

const __u64 SCALE = 1000000; 

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 1);
} total_packet_count SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 1);
} total_packets_dropped SEC(".maps");

/* Count-Min structs and functions */
typedef struct __attribute__((__packed__)) {
    __u64 packets;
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


typedef struct __attribute__((__packed__)){
    __u8 first_occurence;
    __u64 start;
} alert_value;

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH); /* Could be another type with a different eviction logic */
    __type(key, five_tuple);
    __type(value, alert_value);
    __uint(max_entries, ALERT_FLOWS_ENTRIES); 
} alerted_flows SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, 1);
} sampling_value SEC(".maps");


SEC("xdp")
int sampling(struct xdp_md *ctx) {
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

    __u64 min_count = UINT_MAX;
    __u32 countmin_key = 0;
    countmin_array *array = bpf_map_lookup_elem(&countmin, &countmin_key);
    if (!array) return XDP_PASS;

    __u64 now = bpf_ktime_get_ns();
    __u32 i = 0;
    __u8 remove_alert_entry = 0;
    bpf_repeat(N_HASHES) {
        __u32 position = (hash_flow_key(&flow_key, i) % COUNTMIN_SIZE) + (i * COUNTMIN_SIZE);
        if (position >= N_HASHES*COUNTMIN_SIZE) continue;

        if (now >= array->values[position].last_seen) {
            if (now - array->values[position].last_seen > FLOW_WINDOW_SIZE_NS) {
                array->values[position].packets = 0;
                remove_alert_entry = 1;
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

    alert_value *alerted = bpf_map_lookup_elem(&alerted_flows, &flow_key);
    if (alerted){
        if (remove_alert_entry) {
            bpf_map_delete_elem(&alerted_flows, &flow_key);
        }else{
            return XDP_PASS;
        }
    }
      
    __u32 *packets_to_sample = bpf_map_lookup_elem(&sampling_value, &key);
    if (packets_to_sample && *packets_to_sample > 0 && min_count > *packets_to_sample){
        __u64 *dropped = bpf_map_lookup_elem(&total_packets_dropped, &key);
        if (dropped){
            __sync_fetch_and_add(dropped, 1);
        }
        return XDP_DROP;
    }

    return XDP_PASS;
}
char _license[] SEC("license") = "GPL";
