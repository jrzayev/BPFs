//
// Created by Javid Rzayev 12/15/2026
//
//go:build ignore

#include "../common/vmlinux.h"
#include "../common/bpf_helpers.h"

char _license[] SEC("license") = "Dual MIT/GPL";

#define TASK_RUNNING         0x0000
#define TASK_INTERRUPTIBLE   0x0001
#define TASK_UNINTERRUPTIBLE 0x0002
#define TASK_NOLOAD          0x0400

__u64 R = 0;
__u64 S = 0;
__u64 D = 0;
__u64 I = 0;
__u64 OTHER = 0;

SEC("iter/task")
int dump(struct bpf_iter__task *ctx)
{
    struct seq_file *seq = ctx->meta->seq;
    struct task_struct *task = ctx->task;

    if (task == NULL) {
		BPF_SEQ_PRINTF(seq, "R: %8llu S: %8llu D: %8llu I: %8llu other: %8llu\n",
            R, S, D, I, OTHER);
		return 0;
	}

    if (ctx->meta->seq_num == 0) {
		BPF_SEQ_PRINTF(seq, "%8s %8s %-16s\n", "TID", "TGID", "COMM");
        R = 0;
        S = 0;
        D = 0;
        I = 0;
        OTHER = 0;
	}

    if (task->__state == TASK_RUNNING) {
        R++;
    } else if (task->__state & TASK_NOLOAD) {
        I++;
    } else if (task->__state & TASK_INTERRUPTIBLE) {
        S++;
    } else if (task->__state & TASK_UNINTERRUPTIBLE) {
        D++;
        BPF_SEQ_PRINTF(seq, "%8d %8d %-16s\n", task->pid, task->tgid, task->comm);
    } else {
        OTHER++;
    }

	return 0;
}
