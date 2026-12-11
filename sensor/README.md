# sensor

A tiny host "intrusion sensor" with three tripwires: process **spawns**, file **deletes**, and program **execs**. It raises an alert when root does any of those, or when a single process hits a configured limit. You can change the settings live while it runs.

It's not a real EDR, obviously. But it's a nice small example of hooking a few different kernel events, keeping per-process state in BPF, and controlling the BPF side from userspace on the fly.

## How it works

Three programs share one config map and one per-PID counter map:

| Hook | Counts | Root alert | Limit alert |
|------|--------|------------|-------------|
| `kprobe/kernel_clone` | spawns (fork, clone, threads) | `ROOT_SPAWN` | `SPAWN_LIMIT` |
| `fentry/do_unlinkat` | file deletes | `ROOT_DELETE` | `DELETE_LIMIT` |
| `tp/sched/sched_process_exec` | execs | `ROOT_EXEC` | `EXEC_LIMIT` |

- **Root alert**: if root mode is on and the caller's UID is 0, every single event raises an alert.
- **Limit alert**: counts are kept per PID in an LRU hash (1024 PIDs). When a PID's count reaches the limit **exactly**, one alert is raised.
- Alerts go through a ring buffer. If it's full, a per-type `losts` counter is bumped so you know what you missed.
- Settings (`root`, `status`, the three limits) live in an array map that Go rewrites whenever you type a command.

## Building

Standard bpf2go flow, see the [main README](../README.md#gobpf2go-tools). The BPF side is built with `-mcpu=v3`.

```bash
cd sensor
go mod tidy
go generate ./...
GOOS=linux GOARCH=amd64 go build -o sensor
```

## Running

```bash
sudo ./sensor
```

It starts with: root alerts **on**, all three limits at **30**, monitoring **on**.

While it runs, type commands on stdin and hit Enter:

| Command | What it does |
|---------|--------------|
| `root on` / `root off` | turn root alerts on or off |
| `spawn-limit <n>` | set the spawn limit |
| `delete-limit <n>` | set the delete limit |
| `exec-limit <n>` | set the exec limit (works, just not listed in the built-in help) |
| `pause` / `resume` | stop / start all checks |

`Ctrl+C` to stop, it prints the total alerts and drops.

## Output

Alerts, one per line, with time since the first alert:

```
+0.000s ROOT_EXEC pid=4120 uid=0 comm=bash
+1.204s SPAWN_LIMIT pid=3001 uid=1000 comm=make
```

And every 10 seconds, the top 5 busiest PIDs:

```
-- stats --  tracked=57 dropped=0
   PID 3001 make: exec=0 del=0 spawn=112
```

## Things to keep in mind

- With `root on`, expect a *lot* of alerts. Root does a lot of things on a normal system. Try `root off` first if you only care about limits.
- Counters never reset, so a long-running process will eventually hit a limit just by living long enough.
- Because the check is "equals the limit", lowering a limit below a PID's current count won't fire for that PID.
- Exec counts are per PID, and most processes exec once. `EXEC_LIMIT` really only catches something that keeps re-executing itself.
- Needs `kernel_clone` (5.10+) and `do_unlinkat` (see the note in [unlinksnoop](../unlinksnoop) about newer kernels renaming it).
