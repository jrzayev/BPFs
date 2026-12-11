# tcp_cong

Logs every time a TCP connection changes its congestion control state, with the current congestion window.

Useful when throughput to some host is bad and you want to see if the connection keeps falling into Recovery or Loss.

## How it works

`kprobe` on `tcp_set_ca_state()`. For each call it grabs the remote address/port, the new state, and `snd_cwnd` from the `tcp_sock`, and sends it to userspace.

## Running

```bash
cd tcp_cong
sudo ./tcp_cong.py
```

Run from this folder. `Ctrl+C` to stop.

## Output

```
PID      COMM             DADDR           DPORT      CA_STATE   CWND
```

`CA_STATE` is a number. From [`include/uapi/linux/tcp.h`](https://github.com/torvalds/linux/blob/master/include/uapi/linux/tcp.h):

| Value | State    | Meaning                                       |
|-------|----------|-----------------------------------------------|
| 0     | Open     | All good                                      |
| 1     | Disorder | Got dup ACKs / SACKs, something is reordered  |
| 2     | CWR      | Window reduced (ECN or local congestion)      |
| 3     | Recovery | Fast retransmit in progress                   |
| 4     | Loss     | RTO fired, cwnd collapsed                     |

`CWND` is in segments and is the value at the moment of the change, before the new state has done anything to it.

## Things to keep in mind

- State changes usually happen while processing incoming ACKs in softirq context, so `PID`/`COMM` is often just whatever happened to be on the CPU (`swapper`, `ksoftirqd`, a random process). Trust the address/port more than the PID.
- IPv4 addresses only.
- A healthy connection bouncing Open → Disorder → Open now and then is normal. Lots of Loss is not.
