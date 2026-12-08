//
// Created by Javid Rzayev 12/8/2026
//
//go:build ignore

#include "../common/vmlinux.h"
#include "../common/bpf_helpers.h"

char _license[] SEC("license") = "Dual MIT/GPL";

#define TASK_COMM_LEN 16

struct key_t {
    __u32 pid;
    __u32 cpu;
    char comm[TASK_COMM_LEN];
};

struct val_t {
    __u64 cycles;
    __u64 instructions;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, struct key_t);
    __type(value, struct val_t);
} stats SEC(".maps");

static __always_inline struct val_t *get_val(void)
{
    struct key_t key = {};
    key.pid = bpf_get_current_pid_tgid() >> 32;
    key.cpu = bpf_get_smp_processor_id();
    bpf_get_current_comm(&key.comm, sizeof(key.comm));

    struct val_t *val = bpf_map_lookup_elem(&stats, &key);
    if (val)
        return val;

    struct val_t zero = {};
    bpf_map_update_elem(&stats, &key, &zero, BPF_NOEXIST);
    return bpf_map_lookup_elem(&stats, &key);
}

SEC("perf_event")
int on_cycles(struct bpf_perf_event_data *ctx)
{
    struct val_t *val = get_val();
    if (val)
        __sync_fetch_and_add(&val->cycles, ctx->sample_period);
    return 0;
}

SEC("perf_event")
int on_instructions(struct bpf_perf_event_data *ctx)
{
    struct val_t *val = get_val();
    if (val)
        __sync_fetch_and_add(&val->instructions, ctx->sample_period);
    return 0;
}
