# tcledger

Keeps a small "ledger" of traffic per remote IP: packets and bytes received from it and sent to it. Prints the top 10 talkers every 3 seconds.

Kind of a mini `iftop`, but done with TC BPF programs, so it sees traffic right at the interface.

## How it works

Two TC programs attached with **TCX** (the newer TC attach API):

- **ingress**: for IPv4 packets, use the *source* IP as the key, add to `rx_packets` / `rx_bytes`
- **egress**: for IPv4 packets, use the *destination* IP as the key, add to `tx_packets` / `tx_bytes`

Both write into the same hash map keyed by remote IP, so each IP ends up with RX and TX in one row. Programs always return `TC_ACT_OK`, they never drop or change anything.

Go walks the map every 3 seconds, sorts by total bytes and prints the top 10.

## Building

Standard bpf2go flow, see the [main README](../README.md#gobpf2go-tools).

```bash
cd tcledger
go mod tidy
go generate ./...
GOOS=linux GOARCH=amd64 go build -o tcledger
```

## Running

```bash
sudo ./tcledger
```

No flags. **The interface is hardcoded to `lo`** in `main.go`:

```go
iface, err := net.InterfaceByName("lo")
```

That's fine for playing around (`curl localhost`, `ping 127.0.0.1`), but for real traffic change it to `eth0`, `ens5` or whatever your NIC is, and rebuild.

## Output

```
[14:02:11]
  REMOTE IP        RX PKTS  RX BYTES   TX PKTS  TX BYTES
```

Totals are cumulative since start.

## Things to keep in mind

- **TCX needs kernel 6.6+.**
- IPv4 only, other traffic is ignored.
- On `lo` both sides are usually `127.0.0.1`, so you'll mostly see one row.
- The map holds 1024 IPs. When it's full, new IPs simply aren't counted.
- Assumes an Ethernet header, so it won't parse correctly on L3 devices like `wg0` or `tun0`.
