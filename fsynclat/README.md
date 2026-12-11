# fsynclat

A latency histogram for `fsync`-style flushes, printed every few seconds.

`fsync()` is where "the disk is slow" actually hurts applications. Databases, message queues, editors saving files, all of them wait on it. Averages hide the bad tail, so this shows the full log2 distribution instead: if most flushes take 200 µs but a few take 300 ms, you'll see both.

## How it works

- `fentry/vfs_fsync_range`: save the start time per thread.
- `fexit/vfs_fsync_range`: compute the time in µs and bump the matching log2 bucket in an array map (64 slots).
- Go reads the 64 slots every interval, prints the histogram and zeroes them.

`vfs_fsync_range` is the common path behind `fsync()`, `fdatasync()`, `msync(MS_SYNC)` and also the implicit flush after writes on files opened with `O_SYNC`/`O_DSYNC`. So it catches all of those.

## Building

Standard bpf2go flow, see the [main README](../README.md#gobpf2go-tools).

```bash
cd fsynclat
go mod tidy
go generate ./...
GOOS=linux GOARCH=amd64 go build -o fsynclat
```

## Running

```bash
sudo ./fsynclat          # histogram every 5 seconds
sudo ./fsynclat -i 1     # every second
```

| Flag | Default | Meaning |
|------|---------|---------|
| `-i` | `5` | interval in seconds |

`Ctrl+C` prints the last histogram and exits.

Want to generate some load? `dd if=/dev/zero of=/tmp/x bs=4k count=1000 oflag=dsync` in another terminal.

## Output

```
     usecs           : count    distribution
         0 -> 1      : ...      |                                        |
       128 -> 255    : ...      |****************************************|
       256 -> 511    : ...      |*******                                 |
total: ...
```

Only the range from the first to the last non-empty bucket is printed. If nothing happened, you just get `total: 0`.

## Things to keep in mind

- It's one histogram for the whole system. No per-process or per-device breakdown.
- Each interval starts from zero, it's not cumulative.
- `fentry`/`fexit` need a BTF-enabled kernel (5.5+). Built for `amd64` only (see `gen.go`).
- Pair it with [writestat](../writestat) if you want to know *who* is doing the syncing.
