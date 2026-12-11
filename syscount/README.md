# syscount

Counts syscalls per process and shows the top ones every few seconds.

When something is burning CPU in `sys` time and you don't know why, this is usually the first thing to run. A process doing 200k `futex` calls per second or hammering `stat` on the same file jumps out right away.

## How it works

- `tracepoint/raw_syscalls/sys_enter`: one hook for every syscall on the system. Counts per `(PID, syscall number)` in a hash map, and remembers the comm.
- The tool's own PID is written into the BPF program (`self_pid`) so it doesn't count itself.
- Every interval, Go drains the map with `BatchLookupAndDelete`, sorts by count and prints the top N. So each report covers only the last interval.
- Syscall numbers are turned into names by parsing `unistd_64.h` from your system headers.

## Building

Mostly the standard bpf2go flow (see the [main README](../README.md#gobpf2go-tools)), with one difference: `gen.go` uses `go tool bpf2go`, so bpf2go is pinned as a tool in `go.mod`. That needs Go 1.24 or newer.

```bash
cd syscount
go mod tidy
go generate ./...
GOOS=linux GOARCH=amd64 go build -o syscount
```

## Running

```bash
sudo ./syscount              # top 20 every 5 seconds
sudo ./syscount -i 1 -n 10   # top 10 every second
```

| Flag | Default | Meaning |
|------|---------|---------|
| `-i` | `5` | refresh interval in seconds |
| `-n` | `20` | how many rows to show |

## Output

```
PID      COMM             SYSCALL                  COUNT
```

Counts are for the last interval only, not since start.

## Things to keep in mind

- Syscall names come from `/usr/include/x86_64-linux-gnu/asm/unistd_64.h` or `/usr/include/asm/unistd_64.h`. If neither is there (install `linux-libc-dev` on Debian/Ubuntu, `kernel-headers` on Fedora), you'll see `unknown_<n>` instead of names.
- Those are x86_64 numbers. On another architecture the names would be wrong.
- The map holds 256k `(pid, syscall)` pairs, plenty for most boxes.
- Batch map operations need kernel 5.6+.
