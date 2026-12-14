//
// Created by Javid Rzayev 12/12/2026
//
//go:build ignore

#define BPF_NO_KFUNC_PROTOTYPES

#include "../common/vmlinux.h"
#include "../common/bpf_helpers.h"
#include "../common/bpf_tracing.h"
#include "../common/bpf_core_read.h"
#include "../common/bpf_experimental.h"
#include "../common/bpf_arena_common.h"

char _license[] SEC("license") = "Dual MIT/GPL";

#define NR_PAGES 16384

struct {
    __uint(type, BPF_MAP_TYPE_ARENA);
    __uint(max_entries, NR_PAGES);
    __uint(map_flags, BPF_F_MMAPABLE);
    __ulong(map_extra, 0x100000000ULL);
} arena SEC(".maps");

struct pnode {
    struct pnode __arena *parent;
    struct pnode __arena *children;
    struct pnode __arena *next_sibling;
    __u64 start_ns;
    __u64 exit_ns;
    __u32 pid;
    __s32 exit_code;
    __u32 exited;
    char comm[16];
};

#define POOL_PAGES 1024
#define MAX_NODES (POOL_PAGES * 4096 / sizeof(struct pnode))

struct pnode __arena *pool;
struct pnode __arena *root;
__u64 next_idx;
__u64 dropped;

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u32);
    __type(value, __u64);
} pid_nodes SEC(".maps");

static struct pnode __arena *node_alloc(void)
{
    __u64 idx = __sync_fetch_and_add(&next_idx, 1);
    if (idx >= MAX_NODES) {
        __sync_fetch_and_add(&dropped, 1);
        return NULL;
    }
    return &pool[idx];
}

SEC("syscall")
int init(void *ctx)
{
    pool = bpf_arena_alloc_pages(&arena, NULL, POOL_PAGES, NUMA_NO_NODE, 0);
    if (!pool) {
        return 1;
    }

    root = node_alloc();
    if (!root) {
        return 2;
    }
    root->comm[0] = '?';
    return 0;
}


static void copy_comm(struct pnode __arena *n, struct task_struct *t)
{
    for (int i = 0; i < 16; i++) {
        n->comm[i] = t->comm[i];
    }
}

static struct pnode __arena *node_get(__u32 tgid)
{
    __u64 *val = bpf_map_lookup_elem(&pid_nodes, &tgid);
    if (!val) {
        return NULL;
    }
    return (struct pnode __arena *)*val;
}

static void node_put(__u32 tgid, struct pnode __arena *n)
{
    __u64 val = (__u64)n;
    bpf_map_update_elem(&pid_nodes, &tgid, &val, BPF_ANY);
}

static void add_child(struct pnode __arena *parent, struct pnode __arena *n)
{
    for (int i = 0; i < 8; i++) {
        struct pnode __arena *old = parent->children;
        n->next_sibling = old;
        if (__sync_val_compare_and_swap(&parent->children, old, n) == old) {
            return;
        }
    }
}

static __always_inline void use_arena(void)
{
    asm volatile("" :: "r"(&arena));
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(on_fork, struct task_struct *parent, struct task_struct *child)
{
    use_arena();
    if (!root) {
        return 0;
    }

    if (child->pid != child->tgid) {
        return 0;
    }

    __u32 ptgid = parent->tgid;
    __u32 ctgid = child->tgid;

    struct pnode __arena *pn = node_get(ptgid);

    if (!pn) {
        pn = node_alloc();
        if (!pn) {
            return 0;
        }
        pn->pid = ptgid;
        pn->parent = root;

        copy_comm(pn, parent);
        node_put(ptgid, pn);
        add_child(root, pn);
    }

    struct pnode __arena *cn = node_alloc();
    if (!cn) {
        return 0;
    }
    cn->pid = ctgid;
    cn->parent = pn;
    cn->start_ns = bpf_ktime_get_ns();
    copy_comm(cn, child);
    node_put(ctgid, cn);
    add_child(pn, cn);

    return 0;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(on_exec, struct task_struct *p, pid_t old_pid, struct linux_binprm *bprm)
{
    use_arena();
    struct pnode __arena *n = node_get(p->tgid);
    if (!n) {
        return 0;
    }

    copy_comm(n, p);
    return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(on_exit, struct task_struct *p)
{
    use_arena();
    if (p->pid != p->tgid) {
        return 0;
    }

    __u32 tgid = p->tgid;
    struct pnode __arena *n = node_get(tgid);
    if (!n) {
        return 0;
    }

    n->exit_ns   = bpf_ktime_get_ns();
    n->exit_code = p->exit_code;
    n->exited    = 1;

    bpf_map_delete_elem(&pid_nodes, &tgid);
    return 0;
}
