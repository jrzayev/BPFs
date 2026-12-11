# vfs_slowread

Prints every `read()` that took longer than **100 µs**, with the process and the file name.

Most reads come out of the page cache in a few microseconds. Anything slower usually means it had to wait on disk, a network filesystem, a lock, or a slow pseudo file. Good for answering "which file is this thing blocking on?"

## How it works

- `kprobe` on `vfs_read`: saves the start time, the process name and the file name (from the dentry).
- `kretprobe` on `vfs_read`: if the call took 100 µs or more, sends an event to userspace, otherwise just drops it.

## Running

```bash
cd vfs_slowread
sudo ./vfs_slowread.py
```

Run from this folder. `Ctrl+C` to stop.

## Output

```
PID      COMM              LATENCY (us)   FILE NAME
```

One line per slow read.

## Things to keep in mind

- The 100 µs threshold is hardcoded in `vfs_slowread.c` (`curr_latency < 100`). Change it there if you want more or less noise.
- The file name comes from the dentry's inline name buffer, which only holds short names. Long file names may show up empty or cut off. It's also only the base name, not the full path.
- Reads from pipes, sockets and ttys go through `vfs_read` too. A shell waiting for keyboard input will happily show up as a "slow read".
