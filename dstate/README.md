# dstate

A snapshot of every task's state (running, sleeping, uninterruptible, idle) plus the list of tasks stuck in **D** state, collected in one pass by a BPF iterator.

High load average with an idle CPU is a classic puzzle. The usual answer is tasks in **D** (uninterruptible sleep): they wait for a disk, NFS or a lock inside the kernel, they can't be killed, and Linux counts them in the load average. dstate shows how many there are and which ones, without reading thousands of `/proc/*/stat` files.

## How it works

- `SEC("iter/task")`: a BPF iterator. The kernel calls the program once for every task (thread) on the system, and once more at the end with `task == NULL`.
- Output goes straight to text with `BPF_SEQ_PRINTF`, no maps or ring buffer. Go reads it like a file.
- On the first call (`seq_num == 0`) the program prints the header and resets the counters, so every pass counts from zero.
- For each task it checks `task->__state` and bumps R, S, D, I or other. Tasks in D also get a line with TID, TGID and comm.
- On the final `NULL` call it prints the summary.
- Go attaches the iterator with `link.AttachIter`, then `Open()` + `io.ReadAll` for each pass.

## Building

Standard bpf2go flow, see the [main README](../README.md#gobpf2go-tools).

```bash
cd dstate
go mod tidy
go generate ./...
GOOS=linux GOARCH=amd64 go build -o dstate
```

## Running

```bash
sudo ./dstate -i 0    # one pass and exit
sudo ./dstate -i 1    # every second
```

| Flag | Default | Meaning |
|------|---------|---------|
| `-i` | `5` | refresh interval in seconds, `0` = run once |

Compare the summary with `ps`, which also counts threads:

```bash
ps -eLo stat= | cut -c1 | sort | uniq -c
```

The numbers should match within one or two: states change between the two commands.

## Output

```
     TID     TGID COMM
   90292    90292 kworker/2:0
R:        1 S:       93 D:        1 I:       63 other:        1
```

- The list: tasks in **D** state at that moment.
- **R** running or runnable, **S** sleeping (interruptible), **D** uninterruptible, **I** idle kernel threads, **other** anything else (stopped, traced, dead).

## Things to keep in mind

- **`__state` is a bit mask.** Check flags with `&`, not `==` (only `TASK_RUNNING` is `0`).
- **Idle kernel threads look like D.** An idle `kworker` is `TASK_UNINTERRUPTIBLE | TASK_NOLOAD` (`0x402`). It isn't counted in the load average and `ps` shows it as `I`. That's why `TASK_NOLOAD` is checked before `TASK_UNINTERRUPTIBLE`.
- `TASK_KILLABLE` sleeps (`TASK_UNINTERRUPTIBLE | TASK_WAKEKILL`, `0x102`) are real D and are counted as D.
- The iterator walks **threads**, not processes, so a multi-threaded program can show up several times. TGID tells which process a thread belongs to.
- The state values are `#define`s in the kernel, not in `vmlinux.h`, so they're defined at the top of `dstate.c`.
- Needs kernel BTF (`/sys/kernel/btf/vmlinux`). Without it loading fails with `load kernel spec: btf: not found`.
- A D task seen once is normal (a short disk wait). A task that stays in D across many passes is the one to look at.
