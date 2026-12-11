# ebpf-load-balancer-l4

A simple IPv4 layer 4 load balancer in XDP. Packets for a virtual IP (VIP) and port get spread over a list of backend servers, and replies get translated back, all without the packet ever reaching the normal network stack.

It's a learning project, not something to put in front of production traffic. But it shows the core tricks: parsing headers, rewriting IPs, fixing checksums incrementally, connection tracking in an LRU map, and bouncing the packet back out with `XDP_TX`.

## How it works

For each incoming IPv4 TCP or UDP packet:

**Client → VIP** (destination IP and port match a configured VIP):
1. Pick a backend: `hash = src_ip ^ src_port`, `backend = backends[base + hash % count]`. Same client IP + port always lands on the same backend.
2. Save a conntrack entry so the reply can be mapped back to the client.
3. Rewrite: source IP becomes the VIP, destination IP becomes the backend.

**Backend → VIP** (matches a conntrack entry):
1. Rewrite: source IP becomes the VIP, destination IP becomes the original client.

In both cases the IP and TCP/UDP checksums are patched, the source and destination MAC addresses are swapped, and the packet is sent back out the same interface with `XDP_TX`. Everything else just gets `XDP_PASS`.

## Config

`config.yaml` (read from the current directory):

```yaml
interfaceName: "lo"
loadBalancers:
  - vip: 10.0.0.10
    port: 80
    backends:
      - 10.0.0.20
      - 10.0.0.30
  - vip: 10.0.1.10
    port: 443
    backends:
      - 10.0.1.20
      - 10.0.1.30
      - 10.0.1.40
```

- `interfaceName`: where to attach
- `loadBalancers`: one entry per VIP, with its port and a list of backends (IPv4 only, 1024 backends total across all VIPs)

The addresses in the sample are just placeholders, change them to match your setup.

## Quickstart

```shell
cd ebpf-load-balancer-l4
go mod tidy
go generate ./...
GOOS=linux GOARCH=amd64 go build -o ebpf-load-balancer-l4
sudo ./ebpf-load-balancer-l4
```

On start it logs each `vip:port -> [backends]` mapping. `Ctrl+C` detaches.

## Things to keep in mind

- Backends see the **VIP as the source**, not the real client IP. So they must reply to the VIP, and that reply must come back through this box.
- The port isn't rewritten. Backends need to listen on the same port as the VIP.
- Swapping MACs and doing `XDP_TX` sends the packet back to whoever handed it to us (usually the gateway). That works in a "one-arm" setup where the router can reach the backends. On a flat L2 network or on `lo` you'll need to adapt it.
- No health checks. A dead backend still gets its share.
- Conntrack is keyed by `(backend, VIP, port, client port)`. Two clients using the same source port and landing on the same backend can overwrite each other's entry.
- Uses includes from the [`common`](../common) directory in the repo root.
