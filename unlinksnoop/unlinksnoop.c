//
// Created by Javid Rzayev 11/29/2026
//
//go:build ignore

#include "../common/vmlinux.h"
#include "../common/bpf_helpers.h"
#include "../common/bpf_tracing.h"
#include "../common/bpf_core_read.h"

char _license[] SEC("license") = "Dual MIT/GPL";

struct event {
    __u32 pid;
    __u32 uid;
    __s32 ret;
    char comm[16];
    char filename[256];
};

const struct event *unused __attribute__((unused));

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} rb SEC(".maps");

SEC("fexit/filename_unlinkat")
int BPF_PROG(handle_exit, int dfd, struct filename *name, long ret)
{
    struct event *e;
    const char *kname;
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    __u64 uid_gid = bpf_get_current_uid_gid();
    __u32 uid = uid_gid & 0xFFFFFFFF;

    e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) {
        return 0;
    }

    e->pid = pid;
    e->uid = uid;
    e->ret = ret;
    bpf_get_current_comm(e->comm, sizeof(e->comm));

    kname = BPF_CORE_READ(name, name);
    long len = bpf_probe_read_kernel_str(e->filename, sizeof(e->filename), kname);
    if (len <= 0) {
        bpf_ringbuf_discard(e, 0);
        return 0;
    }
    bpf_ringbuf_submit(e, 0);

    return 0;
}
