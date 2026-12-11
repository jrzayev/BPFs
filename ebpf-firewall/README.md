# ebpf-firewall

A simple XDP firewall: drop every incoming packet whose **source IP** is on a blocklist. IPv4 and IPv6, configured with a small YAML file.

XDP runs right in the network driver, before the kernel even allocates a socket buffer, so dropping there is about as cheap as it gets. That's the whole point of doing it this way instead of with iptables.

## How it works

- `xdp_firewall` looks at the Ethernet header, then:
  - IPv4: looks up `saddr` in `ipv4_black_list`
  - IPv6: looks up `saddr` in `ipv6_black_list`
- Found means `XDP_DROP`, otherwise `XDP_PASS`. Anything that's not IPv4/IPv6 (ARP etc.) is passed.
- `main.go` reads `config.yaml`, attaches the program to the interface and fills both maps (up to 1024 entries each).

## Config

`config.yaml` (read from the current directory):

```yaml
interfaceName: "lo"
ipv4BlackList:
  - 127.0.0.1
ipv6BlackList: []
```

- `interfaceName`: where to attach (`eth0`, `ens5`, ...)
- `ipv4BlackList` / `ipv6BlackList`: source addresses to drop

## Quickstart

```shell
cd ebpf-firewall
go mod tidy
go generate ./...
GOOS=linux GOARCH=amd64 go build -o ebpf-firewall
sudo ./ebpf-firewall
```

`Ctrl+C` detaches the program and everything goes back to normal.

To see it work with the default config: `ping 127.0.0.1` in another terminal. It should stop getting replies as soon as the firewall is up, and start again after you stop it.

## Things to keep in mind

- **The default config blocks `127.0.0.1` on `lo`.** That breaks pretty much every local service that talks over localhost while it runs. Great for a demo, not so great on a box you care about.
- Only incoming traffic is filtered. XDP doesn't see what you send.
- Only exact source IPs, no CIDR ranges, ports or protocols.
- The blocklist is read once at startup. Edit the file and restart to change it.
- The program doesn't raise the memlock limit itself. On older kernels (before 5.11) loading can fail because of that, `ulimit -l unlimited` before running fixes it.
- Uses includes from the [`common`](../common) directory in the repo root. Point it somewhere else or swap the headers if you move the tool out.
