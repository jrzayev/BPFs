# ebpf-gostat

Shows CPU on/off time for every goroutine of a running Go process, live, without touching the program or restarting it.

`pprof` tells you where CPU time goes in code. This tells you something different: for each goroutine, how long it was actually running, how long it sat runnable waiting for the Go scheduler, how long it was parked (channels, locks, sleep), and how long the kernel kept its thread off the CPU.

Based on these tutorials:
- https://eunomia.dev/tutorials/31-goroutine/
- https://eunomia.dev/tutorials/32-wallclock-profiler/

## How it works

Two layers are glued together:

- **Go runtime side**: a `uprobe` on `runtime.casgstatus`, the function the Go scheduler calls every time a goroutine changes state. It reads the goroutine pointer and the old/new state from registers, and the goroutine ID from the `g` struct at offset `0x98`. That's how it knows which goroutine is on which thread and how long each one spent runnable or waiting.
- **Kernel side**: a `tp_btf/sched_switch` program tracks when each thread of the target process goes on and off the CPU. On-CPU time is charged to the goroutine currently running on that thread. Off-CPU time while a goroutine is running is charged as `KERN_OFF`.

When a goroutine dies, a summary for it is sent through a second ring buffer and printed as a `[done]` line.

## Building

Standard bpf2go flow, see the [main README](../README.md#gobpf2go-tools).

```bash
cd ebpf-gostat
go mod tidy
go generate ./...
GOOS=linux GOARCH=amd64 go build -o ebpf-gostat
```

## Running

You need the PID of a running Go program. There's a small test app in [`test/`](test/main.go) with a busy-loop goroutine, a sleeper, a goroutine blocked on a channel, and a pprof HTTP server on `localhost:8585`:

```bash
cd test
go run main.go &        # or build it and run the binary
cd ..
sudo ./ebpf-gostat $(pgrep -n main)
```

Add `-v` to also print every single goroutine state change (a lot of output):

```bash
sudo ./ebpf-gostat -v <pid>
```

## Output

Every second, two tables. Per thread:

```
TID        GOID           ON(ms)      OFF(ms)     ON%
```

Per goroutine:

```
GOID      STATE           ON(ms)     RUNNABLE      WAITING     KERN_OFF
```

- **ON**: time on CPU
- **RUNNABLE**: ready to run, waiting for the Go scheduler to pick it up
- **WAITING**: parked (channel, mutex, `time.Sleep`, network...)
- **KERN_OFF**: the goroutine was "running" from Go's point of view, but the kernel had its thread off the CPU (preempted, blocked in the kernel, page faults)
- The `runtime` row (goid 0) is CPU time spent on the thread with no user goroutine running: scheduler, GC workers and so on

At the bottom, `sum threads` vs `sum goroutines` is a sanity check, they should roughly match.

## Things to keep in mind

- **amd64 only in practice.** It reads the Go register ABI straight from x86 registers (`ax`, `bx`, `cx`), even though `gen.go` also builds for arm64.
- **The goroutine ID offset (`0x98`) depends on the Go version.** If goroutine IDs look like garbage, the `runtime.g` layout of your target's Go version is different and `GOID_OFFSET` in `ebpf-gostat.c` needs adjusting.
- The target binary needs its symbol table. Stripped builds (`-ldflags="-s -w"`) won't have `runtime.casgstatus` to attach to.
- You only see a goroutine after its first state change since the tool started. A goroutine that's been blocked the whole time won't appear until it wakes up.
- One target process at a time.
