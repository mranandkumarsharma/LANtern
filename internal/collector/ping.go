package collector

import (
	"context"
	"fmt"
	"log"
	"math/rand/v2"
	"net"
	"sync"
	"time"

	"network-monitor/internal/storage"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

const probeTimeout = 2 * time.Second

// PingCollector measures latency to a set of targets.
type PingCollector struct {
	store   *storage.Store
	targets []string
	up      map[string]bool
}

// NewPingCollector monitors targets and, if found, the default gateway.
func NewPingCollector(store *storage.Store, targets []string) *PingCollector {
	if gateway := defaultGateway(); gateway != "" {
		targets = append([]string{gateway}, targets...)
	}
	log.Printf("ping targets: %v", targets)
	return &PingCollector{store: store, targets: targets, up: map[string]bool{}}
}

// Start probes immediately and then every interval until ctx is cancelled.
func (pc *PingCollector) Start(ctx context.Context, interval time.Duration) {
	every(ctx, interval, func() { pc.collect() })
}

// collect probes all targets in parallel, so one dead host delays no other.
func (pc *PingCollector) collect() {
	type result struct {
		rtt    time.Duration
		method string
		err    error
	}
	results := make([]result, len(pc.targets))
	var wg sync.WaitGroup
	for i, target := range pc.targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := &results[i]
			r.rtt, r.method, r.err = probe(target)
		}()
	}
	wg.Wait()

	for i, target := range pc.targets {
		r := results[i]
		ok := r.err == nil
		pc.store.StorePing(target, r.rtt, ok, r.method)
		// Log changes of state only.
		if was, seen := pc.up[target]; !seen || was != ok {
			if ok {
				log.Printf("%s is reachable (%s)", target, r.method)
			} else {
				log.Printf("%s is unreachable: %v", target, r.err)
			}
			pc.up[target] = ok
		}
	}
}

// probe tries ICMP, then falls back to opening a TCP connection.
func probe(host string) (time.Duration, string, error) {
	rtt, icmpErr := pingICMP(host, probeTimeout)
	if icmpErr == nil {
		return rtt, "ICMP", nil
	}
	for _, port := range []string{"443", "80", "53"} {
		start := time.Now()
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), probeTimeout)
		if err == nil {
			rtt := time.Since(start)
			conn.Close()
			return rtt, "TCP:" + port, nil
		}
	}
	return 0, "FAILED", fmt.Errorf("no TCP port answered; ICMP: %w", icmpErr)
}

// pingICMP uses a raw socket when permitted, otherwise the unprivileged
// datagram socket available on macOS and Linux.
func pingICMP(host string, timeout time.Duration) (time.Duration, error) {
	ip, err := net.ResolveIPAddr("ip4", host)
	if err != nil {
		return 0, err
	}

	var dst net.Addr = ip
	conn, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	datagram := err != nil
	if datagram {
		conn, err = icmp.ListenPacket("udp4", "0.0.0.0")
		dst = &net.UDPAddr{IP: ip.IP}
	}
	if err != nil {
		return 0, err
	}
	defer conn.Close()

	id, seq := rand.IntN(1<<16), rand.IntN(1<<16)
	token := fmt.Sprintf("netmon-%d-%d", id, seq)
	msg, err := (&icmp.Message{
		Type: ipv4.ICMPTypeEcho,
		Body: &icmp.Echo{ID: id, Seq: seq, Data: []byte(token)},
	}).Marshal(nil)
	if err != nil {
		return 0, err
	}

	start := time.Now()
	if err := conn.SetDeadline(start.Add(timeout)); err != nil {
		return 0, err
	}
	if _, err := conn.WriteTo(msg, dst); err != nil {
		return 0, err
	}

	// A raw socket sees all ICMP traffic, so read until our own reply arrives.
	// The kernel may rewrite the ID on datagram sockets, so match the payload.
	buf := make([]byte, 1500)
	for {
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			return 0, err
		}
		if isReply(buf[:n], seq, token) {
			return time.Since(start), nil
		}
	}
}

func isReply(packet []byte, seq int, token string) bool {
	const protocolICMP = 1
	msg, err := icmp.ParseMessage(protocolICMP, packet)
	if err != nil || msg.Type != ipv4.ICMPTypeEchoReply {
		return false
	}
	echo, ok := msg.Body.(*icmp.Echo)
	return ok && echo.Seq == seq && string(echo.Data) == token
}

// every runs fn now and then on each tick until ctx is cancelled.
func every(ctx context.Context, interval time.Duration, fn func()) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		fn()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
