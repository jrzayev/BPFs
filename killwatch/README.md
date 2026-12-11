# killwatch

The tiniest tool in the repo: counts how many `kill()` syscalls happen on the system and prints the running total every second.

It's more of a hello-world for kprobes with Go and cilium/ebpf than a real diagnostic tool. If you want details (who, what signal, which target), use [killsnoop](../killsnoop).

## How it works

- `kprobe/__x64_sys_kill`: every call bumps a single counter in a hash map.
- Go reads the counter once a second and logs it.

## Building

Standard bpf2go flow, see the [main README](../README.md#gobpf2go-tools).

```bash
cd killwatch
go mod tidy
go generate ./...
GOOS=linux GOARCH=amd64 go build -o killwatch
```

## Running

```bash
sudo ./killwatch
```

No flags. `Ctrl+C` to stop, it prints the final total on the way out.

## Output

```
kill() calls since start: 3
kill() calls since start: 3
kill() calls since start: 5
```

The number is cumulative since the tool started.

## Things to keep in mind

- The probe is on `__x64_sys_kill`, which is the x86_64 syscall entry. On arm64 that symbol is called `__arm64_sys_kill`, so attaching fails there even though `gen.go` also builds for arm64.
