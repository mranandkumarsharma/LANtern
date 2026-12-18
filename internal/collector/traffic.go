package collector

import (
	"context"
	"log"
	stdnet "net"
	"time"

	"network-monitor/internal/storage"

	"github.com/shirou/gopsutil/v3/net"
)

// TrafficCollector samples the byte counters of each network interface.
type TrafficCollector struct {
	store *storage.Store
}

// NewTrafficCollector returns a collector that records samples in store.
func NewTrafficCollector(store *storage.Store) *TrafficCollector {
	return &TrafficCollector{store: store}
}

// Start samples immediately and then every interval until ctx is cancelled.
func (tc *TrafficCollector) Start(ctx context.Context, interval time.Duration) {
	every(ctx, interval, tc.collect)
}

func (tc *TrafficCollector) collect() {
	counters, err := net.IOCounters(true)
	if err != nil {
		log.Printf("collecting network counters: %v", err)
		return
	}

	// Loopback has different names on each system, so go by its flag.
	loopback := map[string]bool{}
	if interfaces, err := stdnet.Interfaces(); err == nil {
		for _, i := range interfaces {
			loopback[i.Name] = i.Flags&stdnet.FlagLoopback != 0
		}
	}

	present := map[string]bool{}
	for _, c := range counters {
		if loopback[c.Name] {
			continue
		}
		present[c.Name] = true
		tc.store.UpdateInterface(c.Name, c.BytesRecv, c.BytesSent, c.PacketsRecv, c.PacketsSent)
	}
	tc.store.RetainInterfaces(present)
}
