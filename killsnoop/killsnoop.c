//
// Created by Javid Rzayev 11/30/2026
//
//go:build ignore

#include "../common/vmlinux.h"
#include "../common/bpf_helpers.h"

char _license[] SEC("license") = "Dual MIT/GPL";

struct event {
    __u32 pid;
    __s32 tpid;
    __s32 sig;
    __s32 ret;
    char comm[16];
};

const struct event *unused __attribute__((unused));

struct s_val {
    __s32 tpid;
    __s32 sig;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, __u32);
    __type(value, struct s_val);
} sig_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} rb SEC(".maps");

SEC("tracepoint/syscalls/sys_enter_kill")
int sig_enter(struct trace_event_raw_sys_enter *ctx)
{
    struct s_val curr_val = {};

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tid = pid_tgid & 0xFFFFFFFF;

    __s32 tpid = ctx->args[0];
    __s32 sig = ctx->args[1];

    curr_val.tpid = tpid;
    curr_val.sig = sig;
    bpf_map_update_elem(&sig_map, &tid, &curr_val, BPF_ANY);

    return 0;
}

SEC("tracepoint/syscalls/sys_exit_kill")
int sig_exit(struct trace_event_raw_sys_exit *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tid = pid_tgid & 0xFFFFFFFF;
    __u32 pid = pid_tgid >> 32;
    struct s_val *exist_val = bpf_map_lookup_elem(&sig_map, &tid);
    if (exist_val) {
        struct event *e;
        e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
        if (!e) {
            bpf_map_delete_elem(&sig_map, &tid);
            return 0;
        }
        e->pid = pid;
        e->tpid = exist_val->tpid;
        e->sig = exist_val->sig;
        e->ret = ctx->ret;
        bpf_get_current_comm(e->comm, sizeof(e->comm));
        bpf_ringbuf_submit(e, 0);
        bpf_map_delete_elem(&sig_map, &tid);
    }

    return 0;
}
