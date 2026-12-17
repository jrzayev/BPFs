# deferlat

Measures how late deferred work really runs in eBPF, and who runs it: a `bpf_timer` callback versus a `bpf_wq` (BPF workqueue) callback, started at the same moment.

eBPF has two ways to say "do this later". `bpf_timer` runs the callback in softirq, where nothing may sleep. `bpf_wq` (Linux 6.10+) runs it in a kernel worker thread (`kworker`), in process context, where sleeping and sleepable kfuncs are allowed. deferlat starts both again and again and shows the delay of each and the process each callback ran in.

## How it works

- One `ARRAY` map with one element: `struct bpf_timer`, `struct bpf_wq` and the start time `t0`. Both have to live in a map value, because their callbacks run after the program that started them has returned.
- `SEC("syscall") kick`: a program that isn't attached to any event. Go runs it with `BPF_PROG_RUN` (`objs.Kick.Run()`).
  - `bpf_timer_init` and `bpf_wq_init` on every run. From the second run on they return `-EBUSY` (already initialized), which is fine.
  - set both callbacks, write `t0 = bpf_ktime_get_ns()`, start the workqueue and the timer (delay 0).
- Each callback sends one event to a ring buffer: `{kind, latency_ns = now - t0, comm}`.
- Go kicks `-n` times, 10 ms apart, reads both events after each kick and prints min / avg / max and the last `comm` for each.

## Building

Standard bpf2go flow, see the [main README](../README.md#gobpf2go-tools).

```bash
cd deferlat
go mod tidy
go generate ./...
GOOS=linux GOARCH=amd64 go build -o deferlat
```

## Running

```bash
sudo ./deferlat
```

| Flag | Default | Meaning |
|---|---|---|
| `-n` | `1000` | how many times to start both |

Run it once on an idle system and once with load in another terminal:

```bash
stress-ng --cpu $(nproc)
```

## Output

Idle:

```
timer  min 3.202µs    avg 10.741µs   max 30.009µs   comm deferlat
wq     min 4.775µs    avg 29.837µs   max 88.447µs   comm kworker/13:1
```

Under `stress-ng`:

```
timer  min 1.827µs    avg 2.201µs    max 5.553µs    comm kworker/2:1
wq     min 1.031µs    avg 1.327µs    max 7.253µs    comm kworker/2:1
```

- **min / avg / max**: time from `t0` until the callback started
- **comm**: the process the callback ran in (from the last event)

## What it shows

- **The timer has no process of its own.** Softirq runs on top of whatever task is on the CPU at that moment, so its `comm` is just that task: `deferlat`, `kworker`, `swapper` or anything else. The workqueue callback always runs in its own `kworker`.
- **Load made both faster.** On an idle system CPUs sit in deep sleep states (C-states), and waking one up costs tens of microseconds. Under `stress-ng` they never sleep.
- **The workqueue wasn't slower than the timer.** It's often said that timers take microseconds and workqueues milliseconds. Here both take microseconds: waking a `kworker` is fast while the CPU is free for it. Workqueue latency grows when `kworker`s are busy with other work or the CPU belongs to higher priority tasks.
- **So the choice isn't about speed but about context.** Need to sleep or wait (allocate memory, talk to a device, call a sleepable kfunc)? Use `bpf_wq`. Short, non-blocking work at a precise time? Use `bpf_timer`.

## Things to keep in mind

- **Kernel 6.10+ with BTF.** The `bpf_wq_*` kfuncs are resolved through kernel BTF (`/sys/kernel/btf/vmlinux`). Without it the program doesn't load.
- **Not in every program type.** The verifier rejects `bpf_timer` and `bpf_wq` in kprobe, tracepoint and perf_event programs (`tracing progs cannot use bpf_wq yet`). fentry/fexit, `syscall`, XDP and tc are fine.
- **The workqueue callback's third argument must be `void *value`.** `bpf_experimental.h` declares the callback as `int (void *map, int *key, void *value)`, and clang refuses any other pointer type there. `bpf_timer_set_callback` takes a plain `void *`, so the timer callback isn't checked by the compiler.
- **`const struct event *unused`.** `struct event` isn't the value of any map (the ring buffer has no type), so without this line it isn't in BTF and `bpf2go -type event` fails with `type event: not found`.
- **`delay_ns` stays 0.** A workqueue has no delay, so the comparison is fair only when the timer has none either.
- If one callback never fires, Go stops with a `read` error after 1 second instead of hanging.
