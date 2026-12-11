# tcp_retrans

Prints the outgoing TCP connections that had to retransmit, with the process that opened them.

Retransmits mean lost packets or a peer that's too slow to ACK. Seeing *which* app and *which* destination is having them is usually the first step.

## How it works

- `kprobe` on `tcp_v4_connect()` remembers PID and command for each socket opened via `connect()`.
- `kprobe` on `tcp_retransmit_skb()` looks the socket up. If found, it fills in local and remote address/port and sends the event.

## Running

```bash
cd tcp_retrans
sudo ./tcp_retrans.py
```

Run from this folder. `Ctrl+C` to stop.

Want to force some retransmits for testing? `sudo tc qdisc add dev eth0 root netem loss 10%` (and `tc qdisc del dev eth0 root` afterwards).

## Output

```
PID      COMM             LADDR            DADDR            DPORT
```

## Things to keep in mind

- **Only outbound IPv4 connections opened after the tool started** are tracked. Server-side (accepted) sockets and connections that existed before won't show.
- Each socket is reported **once**, on its first retransmit, then forgotten. It tells you "this connection retransmitted", not how many times.
- For a full count, `nstat -az TcpRetransSegs` is your friend.
