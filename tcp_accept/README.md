# tcp_accept

Prints a line every time a server process accepts a new TCP connection: who accepted it, which local port, and where the client came from.

Basically a live `who's connecting to me` feed, without needing tcpdump.

## How it works

`kretprobe` on `inet_csk_accept()`. When it returns a socket, the probe reads the remote address/port and local port from `sk->__sk_common` and sends them to userspace along with the PID and command of the process that called `accept()`.

## Running

```bash
cd tcp_accept
sudo ./tcp_accept.py
```

Run from this folder. `Ctrl+C` to stop.

Quick test: start `python3 -m http.server 8000` somewhere and `curl localhost:8000`.

## Output

```
PID      COMM             CADDR            CPORT       LPORT
```

- **CADDR / CPORT**: client IP and port
- **LPORT**: the local port that was listening

## Things to keep in mind

- IPv4 only. IPv6 clients are still caught, but the address column won't make sense (it reads the IPv4 field).
- You only see connections that were actually `accept()`ed. If the accept queue overflows, those never show up here. See [tcp_backlog_drop](../tcp_backlog_drop) for that.
