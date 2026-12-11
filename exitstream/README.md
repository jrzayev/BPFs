# exitstream

Streams every process and thread exit on the system, live.

Handy to catch short-lived processes that come and go too fast for `ps`/`top`, or to see if something is crash-looping. Each line has a relative timestamp, so bursts are easy to spot.

## How it works

- `tracepoint/sched/sched_process_exit`: fires when any task exits. It records PID, TID, UID, comm and a timestamp into a ring buffer.
- If the ring buffer is full, the event is dropped and a `drops` counter goes up instead, so you know you missed some.
- Go reads the ring buffer and prints each event.

## Building

Standard bpf2go flow, see the [main README](../README.md#gobpf2go-tools).

```bash
cd exitstream
go mod tidy
go generate ./...
GOOS=linux GOARCH=amd64 go build -o exitstream
```

## Running

```bash
sudo ./exitstream
```

No flags. `Ctrl+C` to stop.

## Output

```
+0.000s pid=4123 tid=4123 uid=1000 comm=ls
+0.012s pid=4100 tid=4108 uid=1000 comm=worker (thread)
...

events=128 dropped=0
```

- The `+X.XXXs` is time since the first event seen
- `(thread)` means only a thread exited (TID differs from PID), not the whole process
- On exit you get the total events printed and how many were dropped

## Things to keep in mind

- No exit code. It's just who exited and when.
- Kernel threads show up as well.
- If `dropped` isn't zero, the box is producing exits faster than userspace reads them. Bump the ring buffer size in `exitstream.c` if that matters to you.
