# tokenxdp

Loads an XDP packet counter from a process that has no BPF rights on the host, using a BPF token. The token lets it create only the map and program types that root allowed.

Normally, loading eBPF needs `CAP_BPF` (plus `CAP_NET_ADMIN` for XDP) on the host. That's all or nothing: whoever can load one XDP program can load any program, including tracing ones that read kernel memory. A BPF token (Linux 6.9+) fixes this. Root mounts a special bpffs with a list of what's allowed, and a process in its own user namespace gets a token from it. The kernel then checks every `map_create` and `prog_load` against that list instead of the host capabilities.

tokenxdp shows this end to end: the child is `root` only inside its own namespace (on the host it's your normal user), and it can load exactly what the token allows and nothing more.

## How it works

The binary runs twice: as a **parent** (real root on the host) and as a **child** (started by the parent with `-child`).

```
parent (root on host)                     child (own user/mount/net namespace)
                                          1. fsopen("bpf")
         ◄─────────── fs fd ─────────────
2. delegate_cmds/maps/progs/attachs
3. fsconfig create + fsmount
         ──────────── mount fd ─────────►
                                          4. move_mount to /sys/fs/bpf
                                          5. load + attach XDP to lo (token)
                                          6. send UDP, read the counter
```

- **Namespaces.** The child is started with `CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWNET`. uid/gid 0 inside maps to your user (`SUDO_UID`/`SUDO_GID`) outside.
- **Why two processes.** The bpffs must belong to the child's user namespace, so the child creates it (`fsopen`). But only real root may set the `delegate_*` options, so the parent sets them. The fds go back and forth over a `socketpair` with `SCM_RIGHTS`.
- **Token.** Nothing token-specific is in the BPF loading code. cilium/ebpf finds the bpffs in `/sys/fs/bpf`, creates a token from it and attaches it to every `map_create`, `prog_load` and `btf_load`.
- **Kernel side.** One `ARRAY` map with `packets` and `bytes`, updated with `__sync_fetch_and_add`. The program returns `XDP_PASS`.
- **Traffic.** `lo` in the new net namespace starts down, so the child brings it up, attaches XDP in generic mode and sends 5 UDP packets to `127.0.0.1:9`.

## Building

Standard bpf2go flow, see the [main README](../README.md#gobpf2go-tools).

```bash
cd tokenxdp
go mod tidy
go generate ./...
GOOS=linux GOARCH=amd64 go build -o tokenxdp
```

## Running

```bash
sudo ./tokenxdp
```

| Flag | Default | Meaning |
|---|---|---|
| `-cmds` | `map_create:prog_load:btf_load` | `delegate_cmds` |
| `-maps` | `array` | `delegate_maps` |
| `-progs` | `xdp:socket_filter` | `delegate_progs` |
| `-attachs` | `any` | `delegate_attachs` |

Values are names separated by `:`, `any`, or a hex bit mask. **Names only work on kernels with BTF** (`/sys/kernel/btf/vmlinux`), because the kernel looks them up there. Without BTF, use masks (bit = value in the kernel enum):

```bash
sudo ./tokenxdp -cmds 0x40021 -maps 0x4 -progs 0x42
```

## Output

Allowed (`array` + `xdp`):

```
I am parent
parent: child started
I am child
         0       1000          1
000001ffffffffff
child fsopen fd: 7
parent got fd: 5
XDP attached to lo (generic mode)
Packets: 6, Bytes: 366
757 740 0:62 / /sys/fs/bpf rw,relatime - bpf none rw,uid=1000,gid=1000,delegate_cmds=0x40021,delegate_maps=0x4,delegate_progs=0x42,delegate_attachs=any
```

- `uid_map` `0 1000 1`: root inside, uid 1000 outside
- `CapEff`: full capabilities, but only inside the child's namespace
- the last line is the delegated bpffs, as the child sees it

Not allowed:

```bash
sudo ./tokenxdp -progs socket_filter
```
```
loading BPF objects: ... program type BPF_PROG_TYPE_XDP: token insufficiently privileged: operation not permitted
```

```bash
sudo ./tokenxdp -maps hash
```
```
loading BPF objects: ... map type BPF_MAP_TYPE_ARRAY: token insufficiently privileged: operation not permitted
```

## Things to keep in mind

- **6 packets for 5 sent.** Nothing listens on port 9, so the kernel answers with ICMP port unreachable, which also goes through `lo`. After that the socket holds the error, and the next `Write` fails with `connection refused` instead of sending. So it's 3 UDP (47 bytes) + 3 ICMP (75 bytes) = 366 bytes.
- **No `vmlinux.h`.** It turns every struct access into a CO-RE relocation, and those need kernel BTF. `<linux/bpf.h>` has `struct xdp_md` without CO-RE, so the tool also runs on kernels without BTF.
- **No `rlimit.RemoveMemlock()`.** Raising the limit needs root on the host, so it fails in the child. Also, cilium/ebpf looks for a token once (on the first BPF call) and remembers the result. A BPF call before the bpffs is mounted would make it remember "no token".
- **`Credential{Uid: 0}` is needed.** Without it the child keeps its host uid, which isn't in the map, and loses all capabilities after exec.
- **A token doesn't make tracing safe.** If you delegate `kprobe` or `tracepoint`, the process can read kernel memory again. Delegating network types like XDP or tc is the safe use.
- `token insufficiently privileged` with the type name comes from cilium/ebpf, using token info from the kernel (6.17+). On older kernels you just get `operation not permitted`.
