# writestat

Splits writes into **sync** and **async** per process and shows how many there were, how many MB, and how long they took.

The point: async writes land in the page cache and are cheap. Sync writes (`O_SYNC`, `O_DSYNC`, `O_DIRECT`, `fsync`, `fdatasync`) have to wait for storage. If a database or logger feels slow, this tells you quickly who is forcing data to disk and how much it costs.

## How it works

- `kprobe`/`kretprobe` on `vfs_write`. On entry it checks the file flags: anything with `O_SYNC`, `O_DSYNC` or `O_DIRECT` is SYNC, everything else ASYNC. On return it records latency and bytes written.
- `kprobe`/`kretprobe` on `vfs_fsync` and the `fdatasync` syscall. These are always SYNC and count as calls with 0 bytes.

Stats are grouped by `(PID, COMM, TYPE)` in a per-CPU hash and printed/cleared every second. Failed calls (negative return) are ignored.

## Running

```bash
cd writestat
sudo ./writestat.py
```

Run from this folder. `Ctrl+C` to quit.

## Output

```
PID        COMM       TYPE       IOPS       MB/s       AVG_LAT    MAX_LAT
```

- **IOPS**: calls in the last second (write + fsync calls together for SYNC)
- **MB/s**: bytes written in the last second
- **AVG_LAT / MAX_LAT**: in milliseconds

## Things to keep in mind

- `vfs_write` covers everything, not only files: pipes, sockets, ttys all show up as ASYNC.
- Both probes share one in-flight slot per thread, and `fdatasync` ends up calling `vfs_fsync` anyway, so a `fdatasync()` is counted once with the `vfs_fsync` timing.
- `fsync()` called straight via the syscall is caught by the `vfs_fsync` probe. `sync()`/`syncfs()` are not covered.
- ASYNC latency is just the time to copy into the page cache. The real disk cost of those writes comes later during writeback and is not attributed to the process here.
