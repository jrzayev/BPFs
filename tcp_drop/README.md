# tcp_drop

Shows packets the kernel freed that belonged to a socket, with the connection details and the socket state at that moment.

It's a "where are my packets going?" tool. If a connection keeps losing packets locally (full buffers, a firewall rule, a closed socket), you'll see it here.

## How it works

- `kprobe` on `tcp_v4_connect()` remembers which PID/command opened each outbound socket.
- The `skb:kfree_skb` tracepoint fires when the kernel frees a packet as a drop. If the packet has a socket attached, the tool reads source/dest address, dest port and the socket state, and reports it. For sockets opened via `connect()` the original PID is used, otherwise whatever process is on the CPU.

## Running

```bash
cd tcp_drop
sudo ./tcp_drop.py
```

Run from this folder. `Ctrl+C` to stop.

## Output

```
PID      COMM             SADDR           DADDR           DPORT      STATE
```

`STATE` is the TCP state number from [`include/net/tcp_states.h`](https://github.com/torvalds/linux/blob/master/include/net/tcp_states.h):

| # | State       | # | State      |
|---|-------------|---|------------|
| 1 | ESTABLISHED | 7 | CLOSE      |
| 2 | SYN_SENT    | 8 | CLOSE_WAIT |
| 3 | SYN_RECV    | 9 | LAST_ACK   |
| 4 | FIN_WAIT1   | 10 | LISTEN    |
| 5 | FIN_WAIT2   | 11 | CLOSING   |
| 6 | TIME_WAIT   | 12 | NEW_SYN_RECV |

## Things to keep in mind

- `kfree_skb` is not TCP-only. Any packet with a socket attached shows up, UDP included.
- On older kernels `kfree_skb` also fired for some normal frees, so expect noise there. Newer kernels (5.17+) track a drop reason, which this tool doesn't print, check `perf trace -e skb:kfree_skb` if you need it.
- The connect map entry is removed on the first drop, so later drops on the same socket fall back to the on-CPU PID.
- IPv4 addresses only.
