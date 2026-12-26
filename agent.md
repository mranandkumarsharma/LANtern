# Agent guide — LANtern

Go HTTP server with an embedded dashboard; all data is in memory.

## Commands

```bash
gofmt -l . && go vet ./... && go test -race ./...
go test -tags pcap ./internal/capture   # needs libpcap (part of macOS)
go run . -discover=false      # run without scanning the network
```

## Layout

| Path | Responsibility |
|---|---|
| `main.go` | Flags, wiring, shutdown |
| `internal/collector` | Interface counters, ping, ARP, gateway, discovery |
| `internal/storage` | Thread-safe store; getters return copies |
| `internal/dnsproxy` | DNS forwarder, records, cache |
| `internal/capture` | Packet header summaries; live capture behind `-tags pcap` |
| `internal/api` | JSON, CSV, WebSocket, security headers |
| `web/` | Dashboard, compiled in with `go:embed` |
| `scripts/ci-retry.sh` | Starts CI again when GitHub had no Mac, with a test |

## Rules

- Listen on loopback by default. Do not add CORS headers or accept foreign
  WebSocket origins.
- Hostnames come from other machines: set them with `textContent`, never
  `innerHTML`, and keep CSV cells formula-safe.
- Never hand out pointers into the store.
- Sweep private networks only, at most a /24.
- Never store packet contents. DNS and capture require a loopback `-addr`.
- The default build must not need cgo libraries.
- With a non-loopback `-addr`, refuse `Host` names that could be public (DNS rebinding).
- DNS: EDNS options are per hop. Build a new message for the resolver, check that its
  reply is for the same question, and count down the lifetime of cached answers.
- `docs/dashboard.png` shows sample data. Never publish a picture of a real network.
- Parsers for system command output need a fixture test per platform.
- New files under `web/` must be listed in `web/embed.go`.

## Handoff

Read `handoff.md` (local only, never commit it) before starting, and update it
before you finish any task.
