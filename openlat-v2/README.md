# openlat (v2)

Second take on [openlat-v1](../openlat-v1), rewritten as a normal libbpf tool with a proper CLI.

It does two things at once:

1. Prints a **live line for every slow `openat()`** (1 ms and up by default), with PID, command, latency and the file name.
2. When you stop it (or the duration runs out), prints a **log2 latency histogram** of all successful opens, either system wide or per process.

So you get the "which file was slow" detail and the overall distribution in one run.

## How it works

- `tp/syscalls/sys_enter_openat`: applies the PID and command filters, then stores the start time and the file name (read from user memory) per thread.
- `tp/syscalls/sys_exit_openat`: skips failed opens, computes latency, adds it to the histogram, and if it's slower than the live threshold, pushes an event into a ring buffer.

All filters and settings are read-only globals set before load, so filtering happens in the kernel.

## Building

Needs `clang`, `bpftool`, `libbpf-dev`, `libelf-dev`, `zlib1g-dev` and a BTF-enabled kernel.

```bash
cd openlat-v2
make
```

Heads up: the BPF code includes `../common/vmlinux.h` and `../common/bpf_helpers.h` from the repo root, not the `vmlinux.h` the Makefile generates. There's also a `make verify-bpf` target that just tries to load the BPF object with `bpftool` to see if the verifier is happy.

## Running

```bash
sudo ./openlat               # run until Ctrl+C, then print one histogram
sudo ./openlat 5             # run for 5 seconds
sudo ./openlat -P            # one histogram per process
sudo ./openlat -M            # histogram buckets in ms instead of µs
sudo ./openlat -p 8585       # only PID 8585
sudo ./openlat -c nginx      # only processes named nginx
sudo ./openlat -m 0.1        # histogram only counts opens slower than 0.1 ms
sudo ./openlat -s 5          # live events only for opens slower than 5 ms
```

| Flag | Meaning |
|------|---------|
| `[duration]` | how many seconds to run, default is basically forever |
| `-s MS` | live event threshold in ms, default `1` |
| `-m MS` | histogram only counts opens slower than this, in ms (decimals ok) |
| `-p PID` | trace one PID |
| `-c COMM` | trace one command name (max 15 chars) |
| `-P` | per-process histograms |
| `-M` | millisecond buckets |
| `-v` | show libbpf debug output |

## Output

While running:

```
PID     COMM             DELTA(us)  FILENAME
```

At the end, the histogram:

```
=========================== open() latency summary ===========================
              usecs      : count    distribution
         1 -> 1          : ...      |****                                    |
         2 -> 3          : ...      |****************************************|
```

With `-P` you get one block per `PID (comm)`.

## Things to keep in mind

- The `-c` filter uses the `bpf_strcmp` kfunc, which only exists on recent kernels. If the build fails on `bpf_strcmp`, regenerate `common/vmlinux.h` with a recent `bpftool` on such a kernel.
- The help text calls `-m` `MIN_US`, but it's parsed as **milliseconds**.
- The first bucket is printed as `1 -> 1` but also holds the sub-microsecond (0) opens.
- File names longer than 126 characters are cut.
- Only `openat()` is traced, not `open()` or `openat2()`.
