# tcp_states

Follows TCP connections through their state machine and prints every transition, e.g. `SYN_SENT -> ESTABLISHED -> FIN_WAIT1 -> ...`.

Nice for understanding connection lifecycles, spotting connections stuck in CLOSE_WAIT (app forgot to close) or lots of short-lived connections.

## How it works

- `kprobe` on `tcp_v4_connect()` remembers the PID/command of client sockets.
- `kretprobe` on `inet_csk_accept()` does the same for server sockets once they're accepted.
- `kprobe` on `tcp_set_state()` fires on every transition and prints the old state (current `skc_state`) and the new one. When a socket hits CLOSE (7) it's removed from the map.

## Running

```bash
cd tcp_states
sudo ./tcp_states.py
```

Run from this folder. `Ctrl+C` to stop.

## Output

```
PID      COMM             LPORT      DPORT      OLD_STATE  NEW_STATE
```

States are numbers, from [`include/net/tcp_states.h`](https://github.com/torvalds/linux/blob/master/include/net/tcp_states.h):

| # | State       | # | State      |
|---|-------------|---|------------|
| 1 | ESTABLISHED | 7 | CLOSE      |
| 2 | SYN_SENT    | 8 | CLOSE_WAIT |
| 3 | SYN_RECV    | 9 | LAST_ACK   |
| 4 | FIN_WAIT1   | 10 | LISTEN    |
| 5 | FIN_WAIT2   | 11 | CLOSING   |
| 6 | TIME_WAIT   | 12 | NEW_SYN_RECV |

## Things to keep in mind

- Transitions that happen before a socket is known (e.g. the server-side handshake before `accept()`) are reported with whatever PID was on the CPU, often a softirq.
- `tcp_set_state` sees IPv6 sockets too, but PID tracking via connect is IPv4 only.
- It's chatty on a busy box. Pipe through `grep` for a port if needed.
