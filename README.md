# LANtern

A live dashboard of your network: bandwidth per interface, devices on the local
network, and latency and packet loss to chosen hosts.

## Run

Needs Go 1.26 or newer.

```bash
go run .
```

Open <http://127.0.0.1:8080>.

| Flag | Default | Meaning |
|---|---|---|
| `-addr` | `127.0.0.1:8080` | Listen address |
| `-discover` | `true` | Find devices by pinging the local network |
| `-targets` | `8.8.8.8,1.1.1.1` | Hosts to monitor, besides the gateway |
| `-dns` | off | Run a logging DNS forwarder on this address |
| `-dns-upstream` | `1.1.1.1:53,8.8.8.8:53` | Resolvers it forwards to |
| `-dns-records` | none | Hosts-style file of names to answer itself |
| `-capture` | off | Summarise packet headers on an interface |
| `-capture-filter` | none | BPF filter, for example `tcp port 443` |

## DNS forwarder

```bash
go run . -dns 127.0.0.1:5353 -dns-records home.hosts
dig @127.0.0.1 -p 5353 example.com
```

It answers names from your file, caches other answers and shows every lookup on
the dashboard. It refuses clients outside this machine and private networks. To
use it for all lookups, listen on port 53 (needs `sudo`) and point your system's
DNS setting at it.

## Packet capture

```bash
go build -tags pcap && sudo ./lantern -capture en0
```

Needs libpcap (included with macOS; `libpcap-dev` on Debian and Ubuntu). Only
headers are summarised: addresses, ports, flags and sizes, never contents.

## Security

There is no login. `-dns` and `-capture` work only with a loopback `-addr`, since
they reveal what people do. By default only this computer can open the dashboard. With
`-addr :8080`, **anyone on the network can see every device and export the data**.

Device discovery pings up to 254 addresses every 30 seconds. Only run it on a
network you are allowed to scan, or use `-discover=false`.

## Notes

- Only private IPv4 networks are scanned; larger ones are narrowed to the /24
  around your address.
- On macOS, MAC addresses need Local Network permission for your terminal
  (System Settings > Privacy & Security > Local Network).
- ICMP may need privileges; latency falls back to timing a TCP connection.
- Data is kept in memory only.

## API

`GET /api/traffic`, `/api/traffic/{interface}`, `/api/devices`,
`/api/devices/active`, `/api/ping`, `/api/ping/{host}`,
`/api/dns`, `/api/packets`,
`/api/export/csv?type=traffic|devices|ping`, and a WebSocket at `/ws`.

## Development

```bash
go vet ./...
go test -race ./...
```

`web/chart.min.js` is [Chart.js](https://www.chartjs.org) 3.9.1 (MIT).
