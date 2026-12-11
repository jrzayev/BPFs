# whoexec

A tiny exec snooper. Every time any process runs a new program, you get a line with the time, the user ID, the PID, the command name and the path of the binary.

Good for "what is this box actually running?", catching cron jobs, seeing what a script spawns, or just watching a build system go.

## How it works

One tracepoint: `sched/sched_process_exec`. It fires after a successful `execve()`. The program reads the filename from the tracepoint data, grabs UID, PID and comm, and pushes it through a BPF ring buffer to userspace.

## Building

Needs `clang`, `bpftool`, `libbpf-dev`, `libelf-dev`, `zlib1g-dev`, and a kernel with BTF and ring buffer support (5.8+).

```bash
cd whoexec
make
```

`make clean` to remove build output (including the generated `vmlinux.h`).

## Running

```bash
sudo ./whoexec
```

No options. `Ctrl+C` to stop.

## Output

```
TIME     UID      PID     COMM             FILENAME
```

- **UID**: numeric user ID (`0` is root)
- **COMM**: the new program's name (exec already happened at this point)
- **FILENAME**: path passed to exec, as the kernel saw it

## Things to keep in mind

- Only successful execs are reported. A failed `execve()` (file not found, no permission) won't show up.
- No arguments, just the binary path. Long paths are cut at 126 characters.
- libbpf debug logs go to stderr. Use `2>/dev/null` or uncomment the filter in `libbpf_print_fn` if they bother you.
