# acceptlat

Measures how long a new TCP connection sits in the server's accept queue before the application actually picks it up with `accept()`.

The handshake is done by the kernel on its own. After that the connection just waits until the app gets around to calling `accept()`. If your server is overloaded, that wait grows, and clients feel it as slow connects even though the network is fine. This tool shows exactly that wait, per connection.

## How it works

Two programs:

- **`tracepoint/sock/inet_sock_set_state`**: when a TCP socket goes `SYN_RECV -> ESTABLISHED` (server side, handshake done), save a timestamp and the ports, keyed by the socket pointer.
- **`fexit/inet_csk_accept`**: when `accept()` returns a socket, look it up, compute the delta and send an event with the process name, PID and both addresses.

Works with IPv4 and IPv6. Filters (`-P`, `-p`, `-m`) are passed into the BPF program as read-only globals, so filtering happens in the kernel.

## Building

You need `clang`, `bpftool`, `libbpf-dev`, `libelf-dev` and `zlib1g-dev`, plus a kernel with BTF (`/sys/kernel/btf/vmlinux` should exist).

```bash
cd acceptlat
make
```

The Makefile generates `vmlinux.h` from your running kernel, builds the BPF object, generates the skeleton with `bpftool` and links the loader. `make clean` removes all of it.

## Running

```bash
sudo ./acceptlat                 # everything
sudo ./acceptlat -P 8080         # only connections to local port 8080
sudo ./acceptlat -p 1234         # only connections accepted by PID 1234
sudo ./acceptlat -m 500          # only waits longer than 500 µs
```

| Flag | Meaning |
|------|---------|
| `-P PORT` | local (server) port |
| `-p PID` | PID of the process calling `accept()` |
| `-m MIN-US` | minimum wait, in **microseconds** |

## Output

```
TIME     COMM             PID     LADDR                LPORT  RADDR                RPORT  LAT(ms)
```

`LAT(ms)` is the time in the accept queue, in milliseconds with 3 decimals. Note that `-m` takes microseconds but the output is in milliseconds.

## Things to keep in mind

- The `fexit` program uses the newer `inet_csk_accept(sk, struct proto_accept_arg *arg)` signature, which landed in kernel **6.10**. On older kernels it won't load as is.
- libbpf debug messages are printed to stderr by default. Run with `2>/dev/null` for clean output, or uncomment the two lines in `libbpf_print_fn`.
- Connections that are never accepted (app crashed, queue overflowed) just stay in the map until it fills up. For overflow, see [tcp_backlog_drop](../tcp_backlog_drop).
