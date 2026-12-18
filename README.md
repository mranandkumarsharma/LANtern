# Network Monitor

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

## Security

There is no login. By default only this computer can open the dashboard. With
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
`/api/export/csv?type=traffic|devices|ping`, and a WebSocket at `/ws`.

## Development

```bash
go vet ./...
go test -race ./...
```

`web/chart.min.js` is [Chart.js](https://www.chartjs.org) 3.9.1 (MIT).
