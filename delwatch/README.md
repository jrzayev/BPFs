# delwatch

Counts file deletions on the system and tells you how many came from one specific user.

Small and simple: a quick "is someone deleting a lot of files right now?" check. Also a nice example of passing config from Go into BPF through a map.

## How it works

- `fentry/do_unlinkat`: runs on every file delete (`unlink()`, `unlinkat()`).
- Settings come from `parm_map`, filled by `main.go` at startup: enabled flag, target UID, and a "match all users" switch.
- For each call it bumps three counters in `counter_map`:
  - **seen**: every delete
  - **matched**: delete done by the target UID (or everything, if match-all is on)
  - **skipped**: delete by some other user

Go reads the counters every 2 seconds and logs them.

## Building

Standard bpf2go flow, see the [main README](../README.md#gobpf2go-tools).

```bash
cd delwatch
go mod tidy
go generate ./...
GOOS=linux GOARCH=amd64 go build -o delwatch
```

## Running

```bash
sudo ./delwatch
```

There are no flags. The target UID is hardcoded to `1000` in `main.go`:

```go
prm := bpfParm{
    Enabled:       1,
    TargetUid:     1000,
    MatchAllUsers: 0,
}
```

Change `TargetUid`, or set `MatchAllUsers: 1`, and rebuild.

## Output

```
seen=42  matched=40  skipped=2
```

Every 2 seconds. Counters are totals since start, they never reset.

## Things to keep in mind

- Directory removal (`rmdir`, `unlinkat` with `AT_REMOVEDIR`) goes through `do_rmdir`, not `do_unlinkat`, so it's not counted.
- It only counts. No file names, no PIDs. For that, check [unlinksnoop](../unlinksnoop).
- `fentry` needs a BTF-enabled kernel (5.5+).
