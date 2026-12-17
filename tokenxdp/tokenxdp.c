//
// Created by Javid Rzayev 12/17/2026
//
//go:build ignore

#include <linux/bpf.h>
#include "../common/bpf_helpers.h"

char _license[] SEC("license") = "Dual MIT/GPL";

struct stats {
    __u64 packets;
    __u64 bytes;
};

const struct stats *unused __attribute__((unused));

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct stats);
} stats_map SEC(".maps");


SEC("xdp")
int xdp_handler(struct xdp_md *ctx)
{
    struct stats *s;
    __u32 key = 0;

    s = bpf_map_lookup_elem(&stats_map, &key);
    if (!s) {
        return XDP_PASS;
    }

    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    __u64 packet_size = (__u64)(data_end - data);

    __sync_fetch_and_add(&s->packets, 1);
    __sync_fetch_and_add(&s->bytes, packet_size);

    return XDP_PASS;
}
