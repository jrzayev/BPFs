//
// Created by Javid Rzayev 12/14/2026
//
//go:build ignore

#include "../common/vmlinux.h"
#include "../common/bpf_helpers.h"
#include "../common/bpf_tracing.h"
#include "../common/bpf_core_read.h"

char _license[] SEC("license") = "Dual MIT/GPL";

struct event {
    __u32 trig_pid;
    __u32 victim_pid;
    __u64 totalpages;
    __s16 oom_score_adj;
    __u32 constraint;
    char trig_comm[16];
    char victim_comm[16];
    char message[64];
};

const struct event *unused __attribute__((unused));

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1024 * 256);
} rb SEC(".maps");

SEC("kprobe/oom_kill_process")
int BPF_KPROBE(oom_kill_process, struct oom_control *oc, const char *message)
{
    struct event *e;
    e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) {
        return 0;
    }

    e->trig_pid = bpf_get_current_pid_tgid() >> 32;
    e->victim_pid = BPF_CORE_READ(oc, chosen, tgid);
    e->totalpages = BPF_CORE_READ(oc, totalpages);
    e->oom_score_adj = BPF_CORE_READ(oc, chosen, signal, oom_score_adj);
    e->constraint = BPF_CORE_READ(oc, constraint);

    bpf_get_current_comm(e->trig_comm, sizeof(e->trig_comm));
    BPF_CORE_READ_STR_INTO(&e->victim_comm, oc, chosen, comm);
    bpf_probe_read_kernel_str(e->message, sizeof(e->message), message);

    bpf_ringbuf_submit(e, 0);
    return 0;
}
