# tsastat

Thread State Analysis, the idea from Brendan Gregg's TSA method. For every PID it shows how long it spent waiting off the CPU and *why*: was it ready to run but kicked off the CPU, sleeping on something, or stuck in disk / uninterruptible wait.

Handy when a process is "slow" and you want a first hint whether it's CPU contention, I/O, or just idle waiting.

## How it works

One hook: the `sched:sched_switch` tracepoint.

- When a thread is switched **out**, it remembers the timestamp and the `prev_state` it left with.
- When that thread is switched back **in**, the time it was off the CPU goes into a bucket based on that saved state:
  - state `0` (still runnable, it got preempted) goes to **RUN**
  - state has the `TASK_UNINTERRUPTIBLE` bit (`2`) goes to **DISK**
  - anything else goes to **SLEEP**

Totals are kept in a per-CPU hash keyed by PID and printed/cleared every second.

## Running

```bash
cd tsastat
sudo ./tsastat.py
```

Run from this folder (it loads `tsastat.c` by relative path). `Ctrl+C` to quit.

## Output

```
PID        RUN(ms)    SLEEP(ms)  DISK(ms)
```

One line per PID that had anything non-zero in the last second, in milliseconds.

## Things to keep in mind

- **RUN is not on-CPU time.** It's the time a thread was runnable but waiting to get the CPU back after being preempted, basically run queue latency. High RUN means CPU saturation.
- **DISK** is really "uninterruptible sleep" (D state). Disk I/O is the common reason, but some locks and NFS waits land here too.
- The "PID" here is what the kernel calls a PID, which is a thread ID. Multi-threaded apps show up as many lines.
- A thread has to be switched out once after the tool starts before it can show up.
- The `start` map holds up to 10240 entries. On a box with tons of threads, some may get dropped.
