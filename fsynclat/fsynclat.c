//
// Created by Javid Rzayev 12/6/2026
//
//go:build ignore

#include "../common/vmlinux.h"
#include "../common/bpf_helpers.h"

char _license[] SEC("license") = "Dual MIT/GPL";

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, __u32);
    __type(value, __u64);
} enter_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 64);
    __type(key, __u32);
    __type(value, __u64);
} array_map SEC(".maps");

static __always_inline __u32 log2_u32(__u32 v)
{
    __u32 r, shift;
    r = (v > 0xFFFF) << 4; v >>= r;
    shift = (v > 0xFF) << 3; v >>= shift; r |= shift;
    shift = (v > 0xF) << 2;  v >>= shift; r |= shift;
    shift = (v > 0x3) << 1;  v >>= shift; r |= shift;
    r |= (v >> 1);
    return r;
}

static __always_inline __u32 log2_u64(__u64 v)
{
    __u32 hi = v >> 32;
    return hi ? log2_u32(hi) + 32 : log2_u32((__u32)v);
}

SEC("fentry/vfs_fsync_range")
int fsync_enter(void *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tid = pid_tgid & 0xFFFFFFFF;
    __u64 ts = bpf_ktime_get_ns();

    bpf_map_update_elem(&enter_map, &tid, &ts, BPF_ANY);
    return 0;
}

SEC("fexit/vfs_fsync_range")
int fsync_exit(void *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tid = pid_tgid & 0xFFFFFFFF;
    __u64 curr_ts = bpf_ktime_get_ns();
    __u64 *prev_ts = bpf_map_lookup_elem(&enter_map, &tid);
    if (!prev_ts) {
        return 0;
    }

    __u64 delta_ns = curr_ts - *prev_ts;
    __u64 delta_us = delta_ns / 1000;
    __u32 bucket = log2_u64(delta_us);
    if (bucket >= 64)
        bucket = 63;

    __u64 *cnt = bpf_map_lookup_elem(&array_map, &bucket);
    if (cnt)
        __sync_fetch_and_add(cnt, 1);

    bpf_map_delete_elem(&enter_map, &tid);
    return 0;
}
