# pftop

A `top` for page faults: which processes take the most user-space page faults, and how many of them were writes.

Page faults are how memory actually gets used. A process that allocates a big buffer doesn't get RAM until it touches it, one fault per page. A process with a huge fault rate is usually allocating and freeing memory over and over, mapping files, or running into copy-on-write after `fork()`. This shows who it is.

## How it works

- `tracepoint/exceptions/page_fault_user`: fires on every page fault taken from user mode.
- Counts per PID in a `PERCPU_HASH` map: total faults, write faults (bit `0x2` of `error_code`) and the comm. Each CPU has its own copy of the value, so the BPF side uses a plain `++`, no atomics.
- The tool's own PID is written into the BPF program (`self_pid`) so it doesn't count itself.
- Every interval, Go drains the map with `BatchLookupAndDelete`, sums the per-CPU copies for each PID, sorts by faults and prints the top N. So each report covers only the last interval.

## Building

Standard bpf2go flow, see the [main README](../README.md#gobpf2go-tools).

```bash
cd pftop
go mod tidy
go generate ./...
GOOS=linux GOARCH=amd64 go build -o pftop
```

## Running

```bash
sudo ./pftop              # top 20 every 5 seconds
sudo ./pftop -i 1 -n 10   # top 10 every second
```

| Flag | Default | Meaning |
|------|---------|---------|
| `-i` | `5` | refresh interval in seconds |
| `-n` | `20` | how many rows to show |

Want to see it work? In another terminal touch 500 MB of fresh memory:

```bash
python3 -c "b = bytearray(500 * 1024 * 1024); import time; time.sleep(3)"
```

`python3` should be at the top with around 128,000 faults (500 MB / 4 KB pages), almost all of them writes.

## Output

```
PID        COMM                   FAULTS       WRITES
-----------------------------------------------------
```

- **FAULTS**: all user-space page faults in the last interval
- **WRITES**: the ones caused by a write. The rest are reads (or instruction fetches)

## Things to keep in mind

- **x86 only.** The `exceptions:page_fault_user` tracepoint exists only on x86. The BPF object is built for `amd64` only (see `gen.go`).
- **Transparent Huge Pages change the numbers a lot.** With THP on, one 2 MB huge page is one fault instead of 512. If the test above shows hundreds instead of ~128k, check `cat /sys/kernel/mm/transparent_hugepage/enabled`.
- It doesn't tell minor faults (page already in RAM, cheap) from major faults (had to read from disk, slow). A high count isn't automatically a problem.
- Kernel-mode faults (e.g. while a syscall copies data to user memory) aren't counted.
- Batch map operations need kernel 5.6+.
