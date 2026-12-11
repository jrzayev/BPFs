# unlinksnoop

Prints every file deletion on the system: who deleted what, and whether it worked.

"Who deleted my file?" is a surprisingly common question, and logs usually don't help. Leave this running and you'll catch it.

## How it works

- `fexit/filename_unlinkat`: runs after the kernel finishes an `unlink()` / `unlinkat()`. At that point both the file name and the return value are known.
- The event (PID, UID, comm, return value, file name) goes into a ring buffer, and Go prints it.

## Building

Standard bpf2go flow, see the [main README](../README.md#gobpf2go-tools).

```bash
cd unlinksnoop
go mod tidy
go generate ./...
GOOS=linux GOARCH=amd64 go build -o unlinksnoop
```

## Running

```bash
sudo ./unlinksnoop
```

No flags. Try `touch /tmp/hello && rm /tmp/hello` in another terminal.

## Output

```
TIME      PID     UID    COMM             RET      FILENAME
```

- **RET**: `OK`, or the errno name like `ENOENT` (didn't exist) or `EACCES`/`EPERM` (not allowed)
- **FILENAME**: the path exactly as the program passed it. Can be relative (e.g. `hello` when `rm` was run inside `/tmp`)

## Things to keep in mind

- It hooks `filename_unlinkat()`, which is what recent kernels call this function. Older kernels name it `do_unlinkat` (that's what [delwatch](../delwatch) uses). Check with `grep -w filename_unlinkat /proc/kallsyms`.
- Failed attempts are shown too, which is often useful in itself.
- Directory removal goes through a different path, so `rmdir` doesn't show up.
- File names are cut at 255 characters.
