# killsnoop

Shows every `kill()` syscall on the system: who sent which signal to whom, and whether it worked.

Great for the "who keeps killing my process?" kind of mystery. Also shows `kill -0` health checks, which some supervisors do a lot.

## How it works

- `tracepoint/syscalls/sys_enter_kill`: saves the target PID and signal number per thread.
- `tracepoint/syscalls/sys_exit_kill`: grabs the return value, joins it with the saved data and pushes one event to a ring buffer.
- Go prints each event, turning signal numbers and errno codes into names.

## Building

Standard bpf2go flow, see the [main README](../README.md#gobpf2go-tools).

```bash
cd killsnoop
go mod tidy
go generate ./...
GOOS=linux GOARCH=amd64 go build -o killsnoop
```

## Running

```bash
sudo ./killsnoop
```

No flags. Test it with `sleep 100 & kill $!` in another terminal.

## Output

```
TIME      PID     COMM             TPID     SIG       RET
```

- **PID / COMM**: the sender
- **TPID**: target PID. `0` means the sender's own process group, `-1` means "everyone I'm allowed to signal", any other negative number is a process group
- **SIG**: signal name, like `SIGTERM` or `SIGKILL`. Signal `0` is not a real signal, it's just a "does this process exist?" check
- **RET**: `OK` on success, otherwise the errno name (`ESRCH` = no such process, `EPERM` = not allowed)

## Things to keep in mind

- Only the `kill()` syscall. `tkill()`, `tgkill()` and `pidfd_send_signal()` aren't covered, and neither are signals the kernel sends itself (`Ctrl+C` from a terminal, `SIGSEGV`, OOM killer, `SIGCHLD`...).
- Built for `amd64` only (see `gen.go`).
