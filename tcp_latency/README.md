# tcp_latency

Tries to answer "is the network slow, or is it my app?" by measuring time spent inside the local TCP stack, on both sides:

- **RX**: data arrived on the socket, but the app took a long time to come and read it
- **TX**: TCP built a packet, but it took a long time to reach the network device queue

Only shows events slower than 1 ms, so you get the interesting stuff and not a firehose.

## How it works

RX:
- `kprobe` on `tcp_data_queue()` saves a timestamp the first time data is queued on a socket (it keeps the oldest one until it's read).
- `kprobe` on `tcp_recvmsg()` computes the wait. It also checks how full the receive buffer is (`sk_rmem_alloc / sk_rcvbuf`). It only reports when the wait is over **1 ms** *and* the buffer is more than **80%** full. That combo usually means the app is the bottleneck.

TX:
- `kprobe` on `__tcp_transmit_skb()` saves a timestamp per skb.
- `kprobe` on `__dev_queue_xmit()` matches it and reports if it took more than **1 ms**.

## Running

```bash
cd tcp_latency
sudo ./tcp_latency.py
```

Run from this folder. `Ctrl+C` to stop.

## Output

```
RX/TX    PID      COMM             DELAY (us)   BUFFER FULL %
```

`BUFFER FULL %` is only filled for RX, TX shows `N/A`.

## Things to keep in mind

- The thresholds (1 ms, 80%) are hardcoded in `tcp_latency.c`.
- RX measures until the app *calls* `recvmsg()`, not until it finishes reading.
- TX matching is by skb pointer. TCP usually clones the skb before handing it down, so the pointer at `__dev_queue_xmit` often differs and many packets simply won't match. Treat TX lines as a hint, not full coverage.
- On TX the PID is often whatever was on the CPU at the time (softirq), not the real sender.
