#pragma once

#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/bpf.h>


#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include <stdbool.h>


#define MAX_OPTIONS_LEN 40 // Maximum size of IPv4 or TCP options

typedef struct{
    const void* data;
    const void* data_end;
    void* head;
}parser_hdr;

/* Structs to parse VLAN */
typedef struct{
    __u16 vlan_id;
    __be16 ethertype;
}vlan_hdr;

/* Parse ETH and VLAN headers, and returns the layer 3 protocol */
static __always_inline bool parse_eth_and_vlan(parser_hdr* parser, __u16 *ethertype, __u16 *vlan_id){      
    /* Parse eth header */
    struct ethhdr *eth = parser->head; 
    if (parser->head + sizeof(*eth) > parser->data_end)
        return false;
    parser->head += sizeof(*eth);

    /* Check for the VLAN tag */
    *ethertype = bpf_htons(eth->h_proto);
    if (*ethertype == ETH_P_8021Q || *ethertype == ETH_P_8021AD) {
        vlan_hdr *vlan = parser->head;
        if (parser->head + sizeof(*vlan) > parser->data_end)
            return false;
        parser->head += sizeof(*vlan);
        *ethertype = bpf_htons(vlan->ethertype);
        *vlan_id = bpf_htons(vlan->vlan_id);
    } 
    return true;
}


static __always_inline bool parse_ipv4(parser_hdr* parser,  struct iphdr** iph){
    struct iphdr *local_iph = parser->head;
    if (parser->head + sizeof(*local_iph) > parser->data_end)
        return false;
    parser->head += sizeof(*local_iph);

    __u8 ip_options_size = local_iph->ihl*4 - sizeof(*local_iph);
    if (ip_options_size > MAX_OPTIONS_LEN || parser->head + ip_options_size > parser->data_end) // Pass TCP options
        return false;
    parser->head += ip_options_size;

    *iph = local_iph;
    return true;
}


static __always_inline bool parse_tcp(parser_hdr* parser, struct tcphdr** tcp){
    struct tcphdr *local_tcp = parser->head;
    if (parser->head + sizeof(*local_tcp) > parser->data_end)
        return false;
    parser->head += sizeof(*local_tcp);

    __u16 tcp_options_size = local_tcp->doff*4 - sizeof(*local_tcp);
    if (tcp_options_size > MAX_OPTIONS_LEN || parser->head + tcp_options_size > parser->data_end) // Pass TCP options
        return false;
    parser->head += tcp_options_size;

    *tcp = local_tcp;
    return true;
}


static __always_inline bool parse_udp(parser_hdr* parser, struct udphdr** udp){
    struct udphdr *local_udp = parser->head;
    if (parser->head + sizeof(*local_udp) > parser->data_end)
        return false;
    parser->head += sizeof(*local_udp);

    __u16 udp_options_size = 0; // UDP has no options
    if (udp_options_size > MAX_OPTIONS_LEN || parser->head + udp_options_size > parser->data_end) // Pass UDP options
        return false;
    parser->head += udp_options_size;

    *udp = local_udp;
    return true;
}
