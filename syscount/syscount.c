//
// Created by Javid Rzayev 11/28/2026
//
//go:build ignore

#include "../common/vmlinux.h"
#include "../common/bpf_helpers.h"

#ifndef EEXIST
#define EEXIST 17
#endif

char _license[] SEC("license") = "Dual MIT/GPL";
volatile __u32 self_pid = 0;

struct m_key {
    __u32 pid;
    __u32 syscall_id;
};

struct m_val {
    __u64 count;
    char comm[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct m_key);
    __type(value, struct m_val);
    __uint(max_entries, 256 * 1024);
} stat_map SEC(".maps");

SEC("tracepoint/raw_syscalls/sys_enter")
int tp_raw_syscalls_sys_enter(struct trace_event_raw_sys_enter *ctx)
{
    __u32 pid;
    pid = bpf_get_current_pid_tgid() >> 32;
    if (pid == self_pid) {
        return 0;
    }

    __u32 syscall_id;
    syscall_id = ctx->id;

    struct m_key curr_key = {};
    curr_key.pid = pid;
    curr_key.syscall_id = syscall_id;

    struct m_val *exist_val = bpf_map_lookup_elem(&stat_map, &curr_key);
    if (!exist_val) {
        struct m_val curr_val = {};
        curr_val.count = 1;
        bpf_get_current_comm(&curr_val.comm, sizeof(curr_val.comm));
        int status = bpf_map_update_elem(&stat_map, &curr_key, &curr_val, BPF_NOEXIST);
        if (status == -EEXIST) {
            exist_val = bpf_map_lookup_elem(&stat_map, &curr_key);
            if (exist_val) {
                __sync_fetch_and_add(&exist_val->count, 1);
            }
        }
    } else {
        __sync_fetch_and_add(&exist_val->count, 1);
    }

    return 0;
}
