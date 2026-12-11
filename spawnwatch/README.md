# spawnwatch

Counts how many children (processes and threads) each PID creates, and prints the counts every second.

Useful for spotting a fork-happy process: a shell script spawning thousands of `grep`s, a service creating threads in a loop, that kind of thing.

## How it works

- `kprobe/kernel_clone`: every `fork()`, `vfork()`, `clone()` and thread creation goes through here. The program bumps a counter keyed by the parent's PID.
- The map only holds **8** PIDs (`MAX_TRACKED_PIDS`). Once it's full, new parents can't get a slot and are counted in `lost_count` instead.
- Go iterates the map once a second and logs every tracked PID.

## Building

Standard bpf2go flow, see the [main README](../README.md#gobpf2go-tools).

```bash
cd spawnwatch
go mod tidy
go generate ./...
GOOS=linux GOARCH=amd64 go build -o spawnwatch
```

## Running

```bash
sudo ./spawnwatch
```

No flags. `Ctrl+C` to stop, you'll see the total "lost" number on exit.

## Output

```
 PID 1234: created 17 childrens
 PID 987: created 3 childrens
```

Counts are cumulative since start.

## Things to keep in mind

- Thread creation counts as a child too, since threads are made with `clone()` as well.
- The map is never cleared, so the first 8 PIDs that spawn something keep their slots for the whole run. On a busy box that's usually things like `systemd` or your shell. Raise `MAX_TRACKED_PIDS` in `spawnwatch.c` if you need more.
- `kernel_clone` is the name since kernel 5.10. Older kernels call it `_do_fork` and the attach fails.
