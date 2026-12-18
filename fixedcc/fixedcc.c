//
// Created by Javid Rzayev 12/18/2026
//
//go:build ignore

#include "../common/vmlinux.h"
#include "../common/bpf_helpers.h"
#include "../common/bpf_tracing.h"

char _license[] SEC("license") = "GPL";

volatile const __u32 cwnd = 2;

SEC("struct_ops")
void BPF_PROG(fixed_cong_avoid, struct sock *sk, __u32 ack, __u32 acked)
{
    struct tcp_sock *tp = (struct tcp_sock *)sk;

    tp->snd_cwnd = cwnd;
}

SEC("struct_ops")
__u32 BPF_PROG(fixed_ssthresh, struct sock *sk)
{
    return cwnd;
}

SEC("struct_ops")
__u32 BPF_PROG(fixed_undo_cwnd, struct sock *sk)
{
    struct tcp_sock *tp = (struct tcp_sock *)sk;

    return tp->snd_cwnd;
}

SEC(".struct_ops.link")
struct tcp_congestion_ops fixed = {
    .cong_avoid = (void *)fixed_cong_avoid,
    .ssthresh   = (void *)fixed_ssthresh,
    .undo_cwnd  = (void *)fixed_undo_cwnd,
    .name       = "bpf_fixed",
};
