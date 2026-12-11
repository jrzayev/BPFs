# openlat (v1)

Shows how long `openat()` calls take, as a log2 histogram per process, refreshed every second.

Opening a file is usually fast. When it isn't (cold dentry cache, slow network filesystem, overloaded overlayfs, huge directories) it can quietly add up. This is the first, simple version. Have a look at [openlat-v2](../openlat-v2) for the one with filters and live slow-open events.

## How it works

- `tp/syscalls/sys_enter_openat`: save a start timestamp per thread.
- `tp/syscalls/sys_exit_openat`: compute the latency in µs and bump the matching log2 bucket in a per-PID histogram.

The `/// @sample {"interval": 1000, "type" : "log2_hist"}` comment above the `hists` map tells `ecli` to print that map as a histogram every second, so there is no userspace code at all.

## Building and running

This one uses the [eunomia-bpf](https://github.com/eunomia-bpf/eunomia-bpf) toolchain: `ecc` to compile and `ecli` to run.

```bash
cd openlat-v1
ecc openlat.c openlat.h
sudo ecli run package.json
```

To trace only one process, set the `pid_target` global:

```bash
sudo ecli run package.json --pid_target 1234
```

(`sudo ecli run package.json -h` shows what options `ecli` generated.)

## Output

Every second `ecli` prints a histogram per PID: buckets in microseconds, a count, and a bar.

## Things to keep in mind

- Only `openat()` is traced. Old style `open()` and `openat2()` aren't, though most libcs use `openat()` anyway.
- Failed opens (e.g. `ENOENT`) are counted too. v2 skips them.
- `bits.bpf.h` and `maps.bpf.h` are small helpers borrowed from libbpf-tools (log2 and lookup-or-init).
