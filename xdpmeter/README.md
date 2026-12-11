# xdpmeter

A live, auto-refreshing counter of incoming packets and bytes split by protocol: TCP, UDP, ICMP and everything else.

It's a small XDP starter: parse Ethernet, parse IPv4, count, `XDP_PASS`. It never touches the traffic.

## How it works

- An XDP program runs on every incoming packet on the interface.
- Non-IPv4 packets go to OTHER. IPv4 packets are sorted by the IP protocol field into TCP, UDP, ICMP or OTHER.
- Packets and bytes are added to a 4-slot array map.
- Go reads the map every second, clears the terminal and prints the table.

## Building

Standard bpf2go flow, see the [main README](../README.md#gobpf2go-tools).

```bash
cd xdpmeter
go mod tidy
go generate ./...
GOOS=linux GOARCH=amd64 go build -o xdpmeter
```

## Running

```bash
sudo ./xdpmeter
```

No flags. Like [tcledger](../tcledger), **the interface is hardcoded to `lo`** in `main.go`, and the program is attached in **generic** (SKB) mode, which works everywhere but is slower than native XDP. Change the interface name to watch a real NIC.

`Ctrl+C` to stop.

## Output

```
PROTO   PACKETS   BYTES
TCP     ...       ...
UDP     ...       ...
ICMP    ...       ...
OTHER   ...       ...
```

Totals since start. The screen is redrawn every second.

## Things to keep in mind

- XDP only sees **incoming** packets. Outgoing traffic isn't counted (on `lo` everything you send is also received, so it looks complete there).
- IPv6 traffic, including ICMPv6, ends up in OTHER.
- Bytes are counted from the start of the Ethernet header.
