# ebpf-rate-limiter

Per source IP packet rate limiting in XDP. Each IPv4 source gets a budget of packets per second, everything over that is dropped right in the driver.

Default budget is **100 packets per second** per source IP. You can give specific IPs their own limit in the config.

## How it works

- For every incoming IPv4 packet, `xdp_rate_limit` looks up the source IP:
  - its limit in `rate_limit` (from config), or `DEFAULT_RATE_LIMIT` (100) if it's not there
  - its current window in `metadata` (an LRU hash, 1024 sources)
- Windows are fixed, 1 second long. When a window is over, the counter resets.
- Once a source hits its limit inside the window, the rest of its packets get `XDP_DROP` until the next window.
- Non-IPv4 traffic is always passed.

## Config

`config.yaml` (read from the current directory):

```yaml
interfaceName: "lo"
rateLimits:
  - ip: 127.0.0.1
    limit: 5
  - ip: 127.0.0.2
    limit: 10
```

- `interfaceName`: where to attach
- `rateLimits`: per-IP override, in packets per second

## Quickstart

```shell
cd ebpf-rate-limiter
go mod tidy
go generate ./...
GOOS=linux GOARCH=amd64 go build -o ebpf-rate-limiter
sudo ./ebpf-rate-limiter
```

`Ctrl+C` to detach.

To see it in action with the sample config: `sudo ping -f -c 100 127.0.0.1` and look at the packet loss. Only a handful of packets per second get through (on `lo` both the request and the reply count, since both come from 127.0.0.1).

## Things to keep in mind

- **The limit is in packets, not requests or connections.** One HTTP request is several packets (handshake, data, ACKs), so set limits accordingly. The startup log says "requests per second", but it really means packets.
- **Every IP not in the config gets the default 100 pps.** On a real NIC that applies to *all* your traffic sources. Busy clients will get throttled. Change `DEFAULT_RATE_LIMIT` in `rate_limiter.c` if 100 isn't right for you.
- Only incoming traffic, only IPv4.
- Fixed windows are simple but bursty: a client can send its whole budget at the end of one window and again at the start of the next.
- If loading fails on older kernels (before 5.11) because of memlock, run `ulimit -l unlimited` first.
- Uses includes from the [`common`](../common) directory in the repo root.
