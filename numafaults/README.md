# numafaults

On a multi-socket (NUMA) machine, memory that lives on the "wrong" node is slower to access. This tool shows per process how many NUMA hinting faults hit local memory vs remote memory, and gives you a locality percentage.

If a latency-sensitive service sits at 50% locality, pinning it (`numactl`, cpusets) is usually worth a try.

## How it works

`kprobe` on `task_numa_fault()`. That's the function the kernel's automatic NUMA balancing calls when it takes a NUMA hinting fault. The probe compares:

- `mem_node`: the node the page lives on
- `bpf_get_numa_node_id()`: the node of the CPU the task is running on right now

Same node means local, different means remote. Counted per PID (process, not thread) in a per-CPU hash.

## Running

```bash
cd numafaults
sudo ./numafaults.py
```

Run it from this folder. `Ctrl+C` to stop.

## Output

```
PID        COMM       LOCAL FAULTS    REMOTE FAULTS   LOCALITY %
```

Refreshes every second. Higher locality is better.

## Things to keep in mind

- **You need automatic NUMA balancing turned on**, otherwise `task_numa_fault` never fires and you'll see nothing:
  ```bash
  cat /proc/sys/kernel/numa_balancing   # should be 1
  sudo sysctl kernel.numa_balancing=1
  ```
- On a single-node machine (most laptops, many VMs) everything is local by definition. Not much to see there.
- These are sampled hinting faults, not every memory access. Treat it as a trend, not an exact count.
- `COMM` is whatever thread name triggered the last fault for that PID.
