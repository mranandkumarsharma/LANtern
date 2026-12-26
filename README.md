# LANtern

A live dashboard of your network, in one program with no setup: speed per interface,
devices on the local network, and latency and packet loss to the hosts you choose.
It can also log DNS lookups and packet headers. Everything stays on your computer.

![The dashboard: speeds, latency chart, monitored hosts and devices](docs/dashboard.png)

*Sample data.*

## Run it in one minute

You need [Go](https://go.dev/dl/) 1.26 or newer, on macOS, Linux or Windows.

```bash
git clone https://github.com/mranandkumarsharma/LANtern.git
cd LANtern
go run .
```

Open <http://127.0.0.1:8080>. Speeds and latency appear within seconds, devices after
the first scan. The scan pings every address of your network, so on a network that is
not yours use `go run . -discover=false`. Stop it with Ctrl+C.

## Limits

- **Memory only.** The last 100 samples of each interface (about 3 minutes) and host
  (about 8 minutes) are kept, and nothing after it stops.
- **It sees this computer's traffic, not the whole network's.** Totals add up all
  interfaces, so traffic through a VPN or a virtual machine counts twice.
- **IPv4 only** for finding devices, and at most the 254 addresses around yours.
- **Devices can be missed or linger.** One that answers neither ping nor ARP is not
  found. One that has left can stay "online" for 5 minutes, and on macOS for up to 25,
  because the system remembers its address.
- **Restart it after changing networks**: the gateway to ping is looked up at the start.
- **No login** and no alerts.
- Live packet capture has only been tested with recorded packets.

## Options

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
the dashboard. If a resolver fails or refuses, it asks the next one. It refuses clients outside this machine and private networks. To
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
`-addr :8080`, **anyone on the network can see every device and export the data**. Open it
by IP address or a local name (`nas.local`) then: public names are refused, so that a web
site cannot reach it through your browser.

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
go test -tags pcap ./internal/capture   # needs libpcap
```

`web/chart.min.js` is [Chart.js](https://www.chartjs.org) 3.9.1 (MIT).
