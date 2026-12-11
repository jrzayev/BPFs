# local-port-forward

Forwards local TCP ports to other local ports without a proxy and without NAT. A connection to `srcPort` is handed straight to the socket that's already listening on `dstPort`.

So with `6000 -> 5000`, `curl localhost:6000` ends up talking to the service on port 5000, even though nothing listens on 6000. No iptables rules, no extra process copying bytes around.

## How it works

This uses an `sk_lookup` program, which runs when the kernel looks for the socket that should receive a new connection, and can pick a different one.

At startup, `main.go`:

1. Reads `config.yaml`.
2. For each mapping, finds the listening socket on `dstPort` in `/proc/net/tcp`, then finds which process owns it by scanning `/proc/*/fd`.
3. Duplicates that socket into its own process with `pidfd_getfd()` (borrows it from the service, the service keeps working as usual).
4. Puts the socket into a `SOCKHASH` map keyed by `srcPort`.
5. Attaches the `sk_lookup` program to the current network namespace.

The BPF program then, for every new TCP connection, checks if the destination port is in the map and if so assigns the connection to that socket with `bpf_sk_assign()`.

## Config

`config.yaml` (read from the current directory):

```yaml
portMaps:
  - srcPort: 6000
    dstPort: 5000
  - srcPort: 8080
    dstPort: 8880
```

## Quickstart

```shell
cd local-port-forward
go mod tidy
go generate ./...
CGO_ENABLED=1 GOOS=linux GOARCH=amd64 go build -o local-port-forward
sudo ./local-port-forward
```

Quick test with the sample config:

```shell
python3 -m http.server 8880 &      # the real service
sudo ./local-port-forward          # in another terminal
curl localhost:8080                # served by the python server
```

## Things to keep in mind

- **The destination service has to be running before you start the tool.** It grabs the socket once at startup. If the service restarts later, restart this too.
- If a mapping can't be set up (nothing listening, owner not found), it's logged and skipped. The rest still work.
- TCP only. And only IPv4 listeners are found, since it reads `/proc/net/tcp`, not `tcp6`. A service listening on `[::]` won't be picked up.
- Forwarding stops as soon as the tool exits.
- Needs `sk_lookup` (kernel 5.9+) and `pidfd_getfd` (5.6+).
- Uses includes from the [`common`](../common) directory in the repo root.
