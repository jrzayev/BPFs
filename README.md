# BPF Learning/Testing

This is my playground for BPF on Linux. Over time it's turned into a collection of small tools for looking inside a running system (CPU, scheduling, files, disks, TCP) plus a few XDP/TC programs that actually do something with packets.

Most tools are small on purpose: a hook or two, a map, and some code to print the result. They're meant to be read, changed and broken as much as run. Each tool has its own README that explains what it measures, how it works, how to build and run it, and what to watch out for.

## Tools

### CPU and scheduling

| Tool | What it does | Built with |
|------|--------------|------------|
| [tsastat](tsastat) | Thread state analysis: time each PID spent waiting for CPU, sleeping, or in D state | BCC |
| [cyclestat](cyclestat) | CPU cycles, instructions and IPC per process, from hardware counters | Go |
| [syscount](syscount) | Top syscalls per process, every few seconds | Go |
| [ebpf-gostat](ebpf-gostat) | On-CPU / runnable / waiting time for every goroutine of a Go process | Go |
| [dstate](dstate) | Task state summary (R/S/D/I) and the tasks stuck in D, via a BPF task iterator | Go |
| [deferlat](deferlat) | Compares bpf_timer and bpf_wq callbacks: how late they run and in which process | Go |

### Processes and signals

| Tool | What it does | Built with |
|------|--------------|------------|
| [whoexec](whoexec) | Every program executed on the system, with UID and path | libbpf (make) |
| [exitstream](exitstream) | Live stream of process and thread exits | Go |
| [spawnwatch](spawnwatch) | How many children each process creates | Go |
| [killsnoop](killsnoop) | Every `kill()`: sender, target, signal, result | Go |
| [killwatch](killwatch) | Just counts `kill()` calls, a kprobe hello-world | Go |
| [sensor](sensor) | Alerts on root activity or processes that spawn/delete/exec too much, tunable at runtime | Go |
| [forktree](forktree) | Live process tree with history: short-lived processes, exit codes and run times, kept in a BPF arena | Go |

### Files and storage

| Tool | What it does | Built with |
|------|--------------|------------|
| [ampstat](ampstat) | Logical (VFS) vs physical (block) I/O and the amplification between them | BCC |
| [writestat](writestat) | Sync vs async writes per process: IOPS, MB/s, latency | BCC |
| [fsynclat](fsynclat) | Latency histogram of fsync/fdatasync flushes | Go |
| [vfs_slowread](vfs_slowread) | Every `read()` slower than 100 µs, with the file name | BCC |
| [openlat-v1](openlat-v1) | `openat()` latency histogram per process | eunomia (ecc/ecli) |
| [openlat-v2](openlat-v2) | `openat()` latency with filters, slow-open events and a final histogram | libbpf (make) |
| [scsinonrw](scsinonrw) | SCSI control commands (flush, TRIM, inquiry...) and their latency | BCC |
| [unlinksnoop](unlinksnoop) | Every file deletion: who, what, and whether it worked | Go |
| [delwatch](delwatch) | Counts file deletions, total vs one specific user | Go |

### Memory

| Tool | What it does | Built with |
|------|--------------|------------|
| [numafaults](numafaults) | Local vs remote NUMA faults and locality % per process | BCC |
| [pftop](pftop) | Top processes by user-space page faults, with write faults counted separately | Go |
| [oomsnoop](oomsnoop) | Every OOM kill live: victim, trigger, oom_score_adj and the reason (system or cgroup) | Go |

### TCP

| Tool | What it does | Built with |
|------|--------------|------------|
| [acceptlat](acceptlat) | How long new connections wait in the accept queue | libbpf (make) |
| [tcp_accept](tcp_accept) | Every accepted connection: process, client, local port | BCC |
| [tcp_backlog_drop](tcp_backlog_drop) | Accept queue overflows on listening sockets | BCC |
| [tcp_cong](tcp_cong) | Congestion control state changes and cwnd | BCC |
| [tcp_drop](tcp_drop) | Packets dropped by the kernel that belong to a socket | BCC |
| [tcp_latency](tcp_latency) | Slow spots in the local TCP stack, RX and TX | BCC |
| [tcp_retrans](tcp_retrans) | Outbound connections that had to retransmit | BCC |
| [tcp_states](tcp_states) | Every TCP state transition | BCC |
| [tcp_ttfb](tcp_ttfb) | Handshake time and time to first byte for outbound connections | BCC |

### Packet processing (XDP, TC, sk_lookup)

| Tool | What it does | Built with |
|------|--------------|------------|
| [ebpf-firewall](ebpf-firewall) | Drops packets from blocklisted IPv4/IPv6 sources | Go |
| [ebpf-rate-limiter](ebpf-rate-limiter) | Per-source-IP packets per second limit | Go |
| [ebpf-load-balancer-l4](ebpf-load-balancer-l4) | Small IPv4 L4 load balancer with conntrack | Go |
| [local-port-forward](local-port-forward) | Forwards one local TCP port to another without a proxy | Go |
| [xdpmeter](xdpmeter) | Live packet/byte counters by protocol | Go |
| [tcledger](tcledger) | RX/TX packets and bytes per remote IP, top 10 talkers | Go |
| [tokenxdp](tokenxdp) | Loads an XDP counter from an unprivileged user namespace through a BPF token, with only the allowed map and program types | Go |

## Prerequisites

Everything here needs Linux and root (`sudo`). macOS won't run any of it, a Linux VM is fine for most tools.

- A kernel with eBPF and BTF. 5.x works for a lot of things, but I'd go with 6.x or newer. Some tools use newer features (fentry/fexit, ring buffers, TCX, sk_lookup), and their READMEs say which kernel they need.
- Check BTF with `ls /sys/kernel/btf/vmlinux`.

Then, depending on the tool:

- **BCC (Python)**: Python 3 and BCC (`bpfcc-tools` + `python3-bpfcc` on Debian/Ubuntu, `bcc-tools` on Fedora/RHEL)
- **libbpf (make)**: `clang`, `llvm`, `libbpf-dev`, `bpftool`, `libelf-dev`, `zlib1g-dev`
- **eunomia**: the [eunomia-bpf](https://github.com/eunomia-bpf/eunomia-bpf) toolchain, `ecc` (compiler) and `ecli` (runner)
- **Go**: Go and `clang`. bpf2go is pulled in through `go.mod`

## How the tools are built

There are four flavors. The per-tool READMEs have the exact commands, this is just the general idea.

### BCC tools

A `.py` file plus a `.c` file. BCC compiles the C at startup, so there's no build step. Run the script **from inside the tool's folder**, since it loads the `.c` file by a relative path.

### libbpf tools (make)

A `.bpf.c` (kernel side), a `.c` loader (user side) and a `Makefile`. `make` generates `vmlinux.h` from your kernel, compiles the BPF object, generates a skeleton with `bpftool` and links the binary. `make clean` cleans up.

### eunomia tools (ecc + ecli)

Just the BPF side. `ecc` compiles it into a `package.json`, and `ecli run package.json` loads it and prints the maps for you.

### Go/bpf2go tools

A `.c` file for the BPF side, `gen.go` with the `go:generate` line, and `main.go`. They all build the same way:

```bash
go mod tidy
go generate ./...
GOOS=linux GOARCH=amd64 go build -o <tool-name>
sudo ./<tool-name>
```

`go generate` runs bpf2go, which compiles the C with clang and generates Go bindings for the maps and programs.

## Repo layout

- **`common/`**: shared headers (`vmlinux.h` and the libbpf helper headers) that the Go tools and `openlat-v2` include as `../common/...`. The `vmlinux.h` there was generated on x86_64. If you're on another arch or need newer kernel types, regenerate it with `make vmlinux`. It also holds `bpf_arena_common.h` and `bpf_experimental.h` from the kernel's BPF selftests, used by `forktree`.
- **`Makefile`**: repo housekeeping. Run `make` to see the targets.
  - `make new TOOL=mytool` scaffolds a new Go tool: creates the folder with empty `mytool.c`, `gen.go` and `main.go`, runs `go mod init` and pulls in cilium/ebpf and bpf2go.
  - `make build TOOL=mytool` builds one tool. Go tools get `go mod tidy`, `go generate` and `go build`. Tools with their own Makefile get `make`. BCC tools have nothing to build.
  - `make build-all` builds every Go and libbpf tool and lists the ones that failed.
  - `make tidy` runs `go mod tidy` in every Go tool.
  - `make fmt` runs `gofmt` over the repo.
  - `make vet` runs `go generate` and `go vet` in every Go tool.
  - `make vmlinux` regenerates `common/vmlinux.h` from the running kernel (Linux with `bpftool` only).
  - `make prepush` is the one to run before `git push`: `tidy`, then `vet`, then `clean`, then shows `git status`. If `vet` finds problems, `clean` still runs, and it tells you at the end.
  - `make clean` tidies up before a push: removes compiled binaries, eBPF object files (both endians) and generated `*_bpfel.go`/`*_bpfeb.go` files, then runs `gofmt`.
  - Go builds default to `GOARCH=amd64`, override with e.g. `make build TOOL=syscount GOARCH=arm64`.

## Acknowledgements

Special thanks to Brendan Gregg for his work and inspiration in systems performance, and especially in BPF. Several tools here (tsastat being the obvious one) follow ideas from his books and talks.

Thanks to the [eunomia-bpf](https://github.com/eunomia-bpf/eunomia-bpf) project for the `ecc`/`ecli` toolchain and the [bpf-developer-tutorial](https://github.com/eunomia-bpf/bpf-developer-tutorial), which the C/libbpf tools here are built with and learned from.

## Disclaimer

All code in this repository was written by me for testing and educational purposes. The README files and the tool descriptions, however, were rewritten and corrected with the help of Claude AI.

Some of the code was copied from the [bpf-developer-tutorial](https://github.com/eunomia-bpf/bpf-developer-tutorial) and then modified by me for learning and experimenting. The original code and project are credited above.
