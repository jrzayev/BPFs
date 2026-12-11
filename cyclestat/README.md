# cyclestat

A small `perf top`-ish view built on BPF: for every process it shows CPU cycles, instructions retired, and **IPC** (instructions per cycle), split per CPU.

IPC is a cheap way to tell *how* a process is using the CPU. High IPC (say above 1.5–2) usually means it's crunching happily. Low IPC (below ~0.5) often means it's stalling on memory, cache misses or branch mispredictions. Two processes at 100% CPU can look identical in `top` and completely different here.

## How it works

- `main.go` opens two hardware perf events on every online CPU: `PERF_COUNT_HW_CPU_CYCLES` and `PERF_COUNT_HW_INSTRUCTIONS`, each firing once every N events (the sample period).
- Each event has a `perf_event` BPF program attached. When it fires, it adds the sample period to a hash keyed by `(pid, cpu, comm)`.
- Every interval, Go reads the map, sorts by cycles, prints the top rows and clears the map.

## Building

Standard bpf2go flow, see the [main README](../README.md#gobpf2go-tools). Needs `clang` and Go.

```bash
cd cyclestat
go mod tidy
go generate ./...
GOOS=linux GOARCH=amd64 go build -o cyclestat
```

## Running

```bash
sudo ./cyclestat                    # every 5s, top 10
sudo ./cyclestat -i 1 -t 20         # every second, top 20
sudo ./cyclestat -p 100000          # finer sampling (more overhead)
sudo ./cyclestat -t 0               # show all rows
```

| Flag | Default | Meaning |
|------|---------|---------|
| `-i` | `5` | print interval in seconds |
| `-p` | `1000000` | sample period, one sample every N cycles/instructions |
| `-t` | `10` | top N rows, `0` for all |

`Ctrl+C` prints one last report and exits.

## Output

```
PID     COMM              CPU          CYCLES           INSTR    IPC
...
total: cycles ...  instr ...  IPC ...
```

The `total` line covers all rows, not only the ones shown.

## Things to keep in mind

- **Needs a real hardware PMU.** Most VMs and many cloud instances don't expose one, and you'll get `hardware PMU event not supported (VM without PMU?)`. Bare metal or a VM with PMU passthrough works.
- Numbers are sampled, so they're multiples of the sample period. Short-lived or light processes might not show up at all with a big `-p`.
- A process that moves between CPUs shows up as several rows, one per CPU.
- PID 0 / `swapper` is the idle loop.
- The BPF object is built for `amd64` only (see `gen.go`).
