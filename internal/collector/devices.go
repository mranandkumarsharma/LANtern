package collector

import (
	"bytes"
	"context"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"network-monitor/internal/storage"
)

const (
	sweepWorkers = 64
	// Larger networks are scanned only around our own address.
	maxSweepBits = 24
)

// DeviceCollector finds hosts on the local network with a ping sweep and the
// system ARP table.
type DeviceCollector struct {
	store  *storage.Store
	warned bool
}

// NewDeviceCollector returns a collector that records devices in store.
func NewDeviceCollector(store *storage.Store) *DeviceCollector {
	return &DeviceCollector{store: store}
}

// Start scans immediately and then every interval until ctx is cancelled.
func (dc *DeviceCollector) Start(ctx context.Context, interval time.Duration) {
	every(ctx, interval, func() { dc.discover(ctx) })
}

func (dc *DeviceCollector) discover(ctx context.Context) {
	var alive []string
	if prefix, ok := localPrefix(); ok {
		alive = sweep(ctx, hosts(prefix), ping)
	}

	// Read the ARP table after the sweep, which fills it.
	out, err := readARP(ctx)
	if err != nil && ctx.Err() == nil {
		log.Printf("reading ARP table: %v", err)
	}
	devices := parseARP(bytes.NewReader(out))
	if runtime.GOOS == "darwin" && len(out) == 0 && len(alive) > 0 && !dc.warned {
		dc.warned = true
		log.Print("macOS returned an empty ARP table, so MAC addresses are missing. " +
			"Allow your terminal under System Settings > Privacy & Security > Local Network.")
	}
	for _, ip := range alive {
		if _, ok := devices[ip]; !ok {
			devices[ip] = ""
		}
	}

	for ip, mac := range devices {
		if ctx.Err() != nil {
			return
		}
		dc.store.UpdateDevice(ip, mac, lookupName(ctx, ip))
	}
}

// readARP returns the system's ARP table. Linux exposes it as a file, so the
// often missing arp command is not needed there.
func readARP(ctx context.Context) ([]byte, error) {
	switch runtime.GOOS {
	case "linux":
		return os.ReadFile("/proc/net/arp")
	case "windows":
		return exec.CommandContext(ctx, "arp", "-a").Output()
	}
	return exec.CommandContext(ctx, "arp", "-a", "-n").Output()
}

// localPrefix returns the private IPv4 network of the first active interface,
// narrowed to at most 254 hosts.
func localPrefix() (netip.Prefix, bool) {
	interfaces, err := net.Interfaces()
	if err != nil {
		log.Printf("listing interfaces: %v", err)
		return netip.Prefix{}, false
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok {
				if prefix, ok := sweepPrefix(ipnet.String()); ok {
					return prefix, true
				}
			}
		}
	}
	return netip.Prefix{}, false
}

func sweepPrefix(cidr string) (netip.Prefix, bool) {
	p, err := netip.ParsePrefix(cidr)
	if err != nil || !p.Addr().Is4() || !p.Addr().IsPrivate() {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(p.Addr(), max(p.Bits(), maxSweepBits)).Masked(), true
}

// hosts lists the usable addresses, excluding network and broadcast.
func hosts(p netip.Prefix) []string {
	var all []string
	for a := p.Addr(); p.Contains(a); a = a.Next() {
		all = append(all, a.String())
	}
	if len(all) <= 2 {
		return all
	}
	return all[1 : len(all)-1]
}

// sweep probes addresses in parallel and returns those that answered.
func sweep(ctx context.Context, ips []string, probe func(context.Context, string) bool) []string {
	var (
		mu    sync.Mutex
		alive []string
		wg    sync.WaitGroup
	)
	slots := make(chan struct{}, sweepWorkers)
	for _, ip := range ips {
		if ctx.Err() != nil {
			break
		}
		slots <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-slots; wg.Done() }()
			if probe(ctx, ip) {
				mu.Lock()
				alive = append(alive, ip)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return alive
}

// ping sends one echo request with a one second timeout using the system tool,
// which needs no special privileges. The -W unit differs between systems.
func ping(ctx context.Context, ip string) bool {
	args := []string{"-c", "1", "-W", "1", ip}
	switch runtime.GOOS {
	case "windows":
		args = []string{"-n", "1", "-w", "1000", ip}
	case "darwin":
		args = []string{"-c", "1", "-W", "1000", ip}
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "ping", args...).Run() == nil
}

func lookupName(ctx context.Context, ip string) string {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(ctx, ip)
	if err != nil || len(names) == 0 {
		return ""
	}
	return strings.TrimSuffix(names[0], ".")
}
