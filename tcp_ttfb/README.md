# tcp_ttfb

For every outgoing TCP connection, shows two numbers:

- **HANDSHAKE**: how long the 3-way handshake took (`connect()` until ESTABLISHED)
- **TTFB**: time to first byte, from ESTABLISHED until the first packet comes back from the server

Split like that, it's easy to tell if a slow request is the network (big handshake) or the server thinking (small handshake, big TTFB).

## How it works

- `kprobe` on `tcp_v4_connect()`: start timestamp, PID, command.
- `kprobe` on `tcp_set_state()`: when the socket goes to ESTABLISHED (1), computes handshake time and resets the clock.
- `kprobe` on `tcp_rcv_established()`: first incoming segment after that, computes TTFB and sends the event.

Server-side (incoming) connections are ignored because they never go through `tcp_v4_connect`.

## Running

```bash
cd tcp_ttfb
sudo ./tcp_ttfb.py
```

Run from this folder. `Ctrl+C` to stop. In another terminal try `curl -s https://example.com > /dev/null`.

## Output

```
PID      COMM             DEST_IP          DEST_PORT   HANDSHAKE (us)  TTFB (us)
```

Both times in microseconds.

## Things to keep in mind

- TTFB is measured to the first segment received, which may be a bare ACK and not real data. For HTTP it's usually the response, but don't take it as gospel.
- For protocols where the server talks first (SSH, SMTP), TTFB is just the banner time.
- For HTTPS, TTFB includes the TLS handshake.
- IPv4 only. Connections that never get anything back stay in the map and are never printed.
