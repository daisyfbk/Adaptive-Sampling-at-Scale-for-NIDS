#include <linux/bpf.h>

typedef struct __attribute__((__packed__)) {
    __u8 saddr[16]; 
    __u8 daddr[16];
    __u16 sport;
    __u16 dport;
    __u8 protocol;
} five_tuple;