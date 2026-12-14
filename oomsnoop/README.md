# oomsnoop

Shows every OOM kill as it happens: which process was killed, which process triggered it, and why.

When memory runs out, the kernel's OOM killer picks a victim and kills it. The only trace is usually a few lines in `dmesg`, and by then the process is gone. oomsnoop catches the kill live and shows the two sides of it: the process whose allocation failed (the trigger) and the process that got killed (the victim). They're often not the same: a small shell asks for memory, a big service gets killed.

## How it works

- `kprobe/oom_kill_process`: called once the OOM killer has chosen a victim. Its arguments are `struct oom_control *oc` and a `message` string.
- The trigger is the current task (`bpf_get_current_pid_tgid`, `bpf_get_current_comm`).
- The victim and the details come from `oc` with CO-RE reads, including a chain of pointers: `oc → chosen → signal → oom_score_adj`.
  - `oc->chosen`: the victim's PID and comm
  - `oc->totalpages`: how much memory the OOM domain (whole system or cgroup) has, in pages
  - `oc->constraint`: system, cpuset, memory policy or memory cgroup
  - `message`: the kernel's reason, read with `bpf_probe_read_kernel_str`
- One event per kill goes to a ring buffer, Go prints it.

## Building

Standard bpf2go flow, see the [main README](../README.md#gobpf2go-tools).

```bash
cd oomsnoop
go mod tidy
go generate ./...
GOOS=linux GOARCH=amd64 go build -o oomsnoop
```

## Running

```bash
sudo ./oomsnoop
```

No flags. `Ctrl+C` to stop.

Want to see it work without hurting the system? Limit one command's memory with a cgroup and let it go over:

```bash
sudo systemd-run --scope -p MemoryMax=50M -p MemorySwapMax=0 python3 -c "b = bytearray(200 * 1024 * 1024)"
```

## Output

```
TIME      TRIGGER                  VICTIM                   ADJ    CONSTRAINT     PAGES     REASON
23:45:19  python3(323766)          python3(323766)          100    memcg          12800     Memory cgroup out of memory
```

- **TRIGGER**: the process whose allocation failed
- **VICTIM**: the process the OOM killer killed
- **ADJ**: the victim's `oom_score_adj` (-1000 to 1000). Higher means "kill me first"
- **CONSTRAINT**: `none` (the whole system ran out), `cpuset`, `memory_policy` or `memcg` (a cgroup hit its limit)
- **PAGES**: the size of the OOM domain in pages. In the example that's the 50 MB cgroup limit (12800 × 4 KB), not the victim's size
- **REASON**: the kernel's message

## Things to keep in mind

- **Swap can hide an OOM.** With swap on, a cgroup over `MemoryMax` gets swapped out instead of killed, so nothing happens. That's why the test sets `MemorySwapMax=0`.
- **ADJ is often 100 for desktop processes.** systemd gives processes in a user session `oom_score_adj=100`, so they get killed before system services. Check yours with `cat /proc/self/oom_score_adj`.
- `oom_kill_process` is a static kernel function. It can be inlined or renamed on other kernels, then the kprobe fails to attach. Check with `sudo bpftrace -l 'kprobe:oom_kill_process'`. The stable alternative is the `oom:mark_victim` tracepoint.
- The constraint numbers follow `enum oom_constraint` in the kernel (`vmlinux.h`).
- A cgroup killed by the OOM killer stays in `systemctl list-units` as `failed`. `sudo systemctl reset-failed` clears it.
