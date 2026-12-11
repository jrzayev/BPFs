# ampstat

Tells you how much data your programs *ask* to read and write, compared to how much actually goes to the disk. The ratio between the two is the I/O amplification.

Why care? If an app reads 10 MB/s but the disk is doing 80 MB/s of reads, something in between (readahead, small random reads, a filesystem doing extra work) is costing you. And the other way round: physical reads way below logical reads usually means the page cache is doing its job.

## How it works

Two layers, four counters:

- **Logical**: `kretprobe` on `vfs_read` and `vfs_write`. Adds up the return value (bytes actually read or written) of every successful call.
- **Physical**: the `block:block_rq_complete` tracepoint. Takes `nr_sector * 512` and puts it in the read or write bucket based on the first letter of `rwbs`.

Counters live in a per-CPU array, so there is no locking. Python sums them up, prints, then clears them every second.

## Running

Needs BCC (`bpfcc-tools` / `python3-bpfcc` on Debian/Ubuntu, `bcc-tools` on Fedora/RHEL).

```bash
cd ampstat
sudo ./ampstat.py
```

Run it from inside this folder: the script loads `ampstat.c` by a relative path. Stop with `Ctrl+C`.

## Output

Every second you get two rows:

```
METRIC     LOGICAL (MB/s)   PHYSICAL (MB/s)   AMPLIFICATION
Read       ...              ...               ...
Write      ...              ...               ...
```

- **LOGICAL**: what applications got from (or handed to) the VFS
- **PHYSICAL**: what the block devices actually completed
- **AMPLIFICATION**: physical / logical. Shows `-` when there was no logical I/O in that second

## Things to keep in mind

- This is system wide. No per-process split.
- `vfs_read`/`vfs_write` also see pipes, sockets, `/proc`, ttys and so on, not just regular files. A chatty app writing to a pipe will push logical numbers up without ever touching a disk.
- Writes are almost never 1:1 in time. Your app writes into the page cache now, writeback flushes it to disk a few seconds later. So the write ratio jumps around a lot second to second. Look at it over a longer stretch.
- Only requests starting with `R` or `W` in `rwbs` are counted. Flushes, discards and the like are skipped.
- Reads coming from the page cache count as logical but not physical, so a ratio below `1.00x` is normal and good.
