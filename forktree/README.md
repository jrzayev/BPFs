# forktree

A live process tree with history: every process that was forked while the tool runs, including the ones that lived for a few milliseconds, with exit codes and run times.

`pstree` only shows what is alive right now. A `make` that runs a hundred compiler processes, a cron job, a shell script calling `grep` in a loop: all of that is gone before `pstree` can see it. forktree catches every `fork`, `exec` and `exit` and keeps the tree in a **BPF arena**, so the BPF side builds it with real C pointers and Go reads it straight from shared memory, without a syscall per node.

## How it works

- `tp_btf/sched_process_fork`: a new process (threads are skipped) gets a node, linked to its parent's node. A parent forktree hasn't seen (started before the tool) gets a stub node under the `?` root.
- `tp_btf/sched_process_exec`: updates the node's name (`bash` → `sleep`), since a child starts with its parent's name.
- `tp_btf/sched_process_exit`: marks the node finished, stores the exit time and `exit_code`. The node stays in the tree.
- Nodes live in an **arena map** (`BPF_MAP_TYPE_ARENA`). Each node has `parent`, `children` and `next_sibling` pointers. A new child is pushed to the front of its parent's list with `cmpxchg`, so two CPUs forking children of the same parent don't lose one.
- A `HASH` map `tgid → node` finds a process's node. The entry is deleted on exit, since PIDs get reused.
- `SEC("syscall") init`, run once from Go with `BPF_PROG_RUN`, allocates a pool of nodes and the root. Hooks take nodes from the pool with one atomic increment.
- Go maps the arena with `objs.Arena.Memory()` and walks the tree from the root. A pointer turns into an offset with `uint32(ptr) - uint32(base)` (inside an arena only the low 32 bits differ between user and kernel addresses), and each node is read with `ReadAt` at that offset.

## Building

Mostly the standard bpf2go flow (see the [main README](../README.md#gobpf2go-tools)), with a few extra requirements:

- **clang 19+**, for `__arena` pointers.
- **cilium/ebpf with two fixes:**
  - `addr_space_cast` marshaling, fixed in cilium/ebpf#2113 (in `main`, not in v0.22.0). Without it the verifier rejects the programs with `BPF_MOV uses reserved fields`.
  - `Memory()` for arenas created with `map_extra`, proposed in [cilium/ebpf#2170](https://github.com/cilium/ebpf/pull/2170) and not merged yet. Without it `Memory()` fails with `invalid argument`.

  Until #2170 is merged, `go.mod` on this branch replaces cilium/ebpf with the fork that has both fixes. Once it's merged, drop the `replace` and use `main` or the next release.
- `common/bpf_arena_common.h` and `common/bpf_experimental.h`, taken from `tools/testing/selftests/bpf/` of the kernel you build for. `bpf_experimental.h` includes `<bpf/...>` headers, so the libbpf headers must be installed (`libbpf-dev`).
- `gen.go` passes `-mcpu=v3` to clang (bpf2go defaults to `v1`).

```bash
cd forktree
go mod tidy
go generate ./...
GOOS=linux GOARCH=amd64 go build -o forktree
```

## Running

```bash
sudo ./forktree            # redraw every 2 seconds
sudo ./forktree -i 1       # every second
sudo ./forktree -p 4120    # only the subtree of PID 4120
sudo ./forktree -alive     # hide finished processes without live descendants
```

| Flag | Default | Meaning |
|------|---------|---------|
| `-i` | `2` | refresh interval in seconds |
| `-p` | `0` | show only this PID's subtree |
| `-alive` | `false` | hide finished branches |

Want to see it work? In another terminal:

```bash
bash -c 'for i in 1 2 3; do sleep 0.1; done'
sh -c 'exit 3'
```

## Output

```
forktree  17:06:59   (+ running, x finished)

? (started before forktree)
└─ + bash(257560)
   ├─ x bash(267999)               exit=0     308ms
   │  ├─ x sleep(268000)              exit=0     101ms
   │  ├─ x sleep(268001)              exit=0     102ms
   │  └─ x sleep(268002)              exit=0     102ms
   └─ x sh(268003)                 exit=3     2ms

nodes: 7  dropped: 0
```

- **`+`** running, with uptime. **`x`** finished, with the exit status (`exit=N` or the signal, e.g. `SIGKILL`) and how long it ran.
- **`?`** is the root for processes that started before forktree. Their parents are unknown.
- **nodes / dropped**: nodes used, and forks that didn't fit into the pool.

## Things to keep in mind

- **Kernel 6.9+** for arenas. Tested on 6.12.
- **Every BPF program that touches arena pointers must reference the `arena` map itself**, otherwise the verifier says `addr_space_cast insn can only be used in a program that has an associated arena`. That's what `use_arena()` is for.
- **On 6.12, arena pages can only be allocated from sleepable programs.** That's why the node pool is allocated once in `init` and the tracepoints only take nodes from it.
- **BPF helpers can't write into arena memory**, so the process name is copied byte by byte (`copy_comm`).
- **The arena must be mapped at exactly `map_extra`**: with `map_extra` set, the kernel rejects an mmap at any other address. cilium/ebpf v0.22.0 and `main` map at address 0 and fail with `invalid argument`. That's what cilium/ebpf#2170 fixes, and why this branch needs the fork for now.
- bpf2go can't generate Go types for structs with pointer fields, so `pnode` is written by hand in `main.go` and must match the C struct (72 bytes, checked at startup).
- Nodes are never freed. The pool is 4 MB, about 58,000 processes. After that new forks are counted in `dropped`.
- Go reads while BPF writes, with no locking, so a node can occasionally be caught half-written. It's only displayed, so that's fine.
- If the main thread exits before other threads of the process, the process shows as finished a bit early.
