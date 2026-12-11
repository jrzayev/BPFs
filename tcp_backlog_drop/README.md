# tcp_backlog_drop

Catches the moment a listening socket's accept queue is full and the kernel starts dropping new connections.

Classic symptom: clients see random connect timeouts or slow connects, the server looks fine, CPU is fine. The app just isn't calling `accept()` fast enough (or the backlog is tiny), and the kernel quietly drops the handshake.

## How it works

`kprobe` on `tcp_v4_syn_recv_sock()`. That's where the kernel turns a completed handshake into a real socket. If the listener's `sk_ack_backlog` is already above `sk_max_ack_backlog`, the probe sends an event with the port and both numbers.

## Running

```bash
cd tcp_backlog_drop
sudo ./tcp_backlog_drop.py
```

Run from this folder. `Ctrl+C` to stop.

## Output

```
LPORT      CUR_QLEN        MAX_QLEN
```

- **LPORT**: the listening port with the problem
- **CUR_QLEN**: connections sitting in the queue waiting for `accept()`
- **MAX_QLEN**: the queue limit, `min(listen() backlog, net.core.somaxconn)`

## Things to keep in mind

- Silence is good. You only get output when there is overflow.
- To double check, the kernel counter is `nstat -az TcpExtListenOverflows`, and `ss -lnt` shows Recv-Q / Send-Q for listeners.
- Usual fixes: raise the backlog in the app's `listen()`, raise `net.core.somaxconn`, or make the app accept faster (more workers, not blocking the accept loop).
- IPv4 only, the IPv6 path (`tcp_v6_syn_recv_sock`) isn't hooked.
