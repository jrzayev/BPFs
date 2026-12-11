//
// Created by Javid Rzayev 12/11/2026
//
//go:build ignore

#include "../common/vmlinux.h"
#include "../common/bpf_helpers.h"

#ifndef EEXIST
#define EEXIST 17
#endif

char _license[] SEC("license") = "Dual MIT/GPL";
volatile __u32 self_pid = 0;

struct val_t {
    __u64 faults;
    __u64 writes;
    char comm[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, 10240);
    __type(key, __u32);
    __type(value, struct val_t);
} pchm SEC(".maps");

SEC("tp/exceptions/page_fault_user")
int get_pg_fault(struct trace_event_raw_x86_exceptions *ctx) {
    __u64 error_code = ctx->error_code;
    __u32 tgid = bpf_get_current_pid_tgid() >> 32;
    if (tgid == self_pid) {
        return 0;
    }

    struct val_t *exist_val = bpf_map_lookup_elem(&pchm, &tgid);
    if (!exist_val) {
        struct val_t curr_val = {};
        curr_val.faults = 1;
        if (error_code & 0x2) {
            curr_val.writes = 1;
        }
        bpf_get_current_comm(&curr_val.comm, sizeof(curr_val.comm));

        int ret = bpf_map_update_elem(&pchm, &tgid, &curr_val, BPF_NOEXIST);
        if (ret != -EEXIST) {
            return 0;
        }
        exist_val = bpf_map_lookup_elem(&pchm, &tgid);
        if (!exist_val) {
            return 0;
        }
    }

    exist_val->faults++;
    if (error_code & 0x2) {
        exist_val->writes++;
    }

    return 0;
}
