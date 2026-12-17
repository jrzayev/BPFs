//
// Created by Javid Rzayev 12/17/2026
//
//go:build ignore

#include "../common/vmlinux.h"
#include "../common/bpf_helpers.h"
#include "../common/bpf_experimental.h"

char _license[] SEC("license") = "Dual MIT/GPL";

volatile const __u64 delay_ns = 0;

#define CLOCK_MONOTONIC 1
#define EBUSY 16

struct event {
    __u32 kind;
    __u64 latency_ns;
    char comm[16];
};

const struct event *unused __attribute__((unused));

struct elem {
    struct bpf_timer timer;
    struct bpf_wq wq;
    __u64 t0;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct elem);
} elem_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} rb SEC(".maps");

static int wq_callback(void *map, int *key, void *value)
{
    struct elem *e = value;
    struct event *ee = bpf_ringbuf_reserve(&rb, sizeof(*ee), 0);
    if (!ee) {
        return 0;
    }

    ee->kind = 1;
    ee->latency_ns = bpf_ktime_get_ns() - e->t0;
    bpf_get_current_comm(&ee->comm, sizeof(ee->comm));

    bpf_ringbuf_submit(ee, 0);
	return 0;
}

static int timer_callback(void *map, int *key, struct elem *e)
{
    struct event *ee = bpf_ringbuf_reserve(&rb, sizeof(*ee), 0);
    if (!ee) {
        return 0;
    }

    ee->kind = 0;
    ee->latency_ns = bpf_ktime_get_ns() - e->t0;
    bpf_get_current_comm(&ee->comm, sizeof(ee->comm));

    bpf_ringbuf_submit(ee, 0);
	return 0;
}

SEC("syscall")
int kick(void *ctx)
{
    __u32 key = 0;
    long res;
    struct elem *e = bpf_map_lookup_elem(&elem_map, &key);

    if (!e) {
        return 0;
    }

    res = bpf_timer_init(&e->timer, &elem_map, CLOCK_MONOTONIC);
    if (res && res != -EBUSY) {
        return 0;
    }

    res = bpf_wq_init(&e->wq, &elem_map, 0);
    if (res && res != -EBUSY) {
        return 0;
    }

    res = bpf_wq_set_callback(&e->wq, wq_callback, 0);
    if (res) {
        return 0;
    }

    res = bpf_timer_set_callback(&e->timer, timer_callback);
    if (res) {
        return 0;
    }

    e->t0 = bpf_ktime_get_ns();
    bpf_wq_start(&e->wq, 0);
    bpf_timer_start(&e->timer, delay_ns, 0);
    return 0;
}
