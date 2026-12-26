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

	"lantern/internal/storage"
)

const (
	sweepWorkers = 64
	nameWorkers  = 16
	// Larger networks are scanned only around our own address.
	maxSweepBits = 24
)

// DeviceCollector finds hosts on the local network with a ping sweep and the
// system ARP table.
type DeviceCollector struct {
	store  *storage.Store
	lookup func(ctx context.Context, ip string) string
	warned bool
}

// NewDeviceCollector returns a collector that records devices in store.
func NewDeviceCollector(store *storage.Store) *DeviceCollector {
	return &DeviceCollector{store: store, lookup: lookupName}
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

	dc.record(ctx, devices)
}

// record stores the devices at once and adds their names as they are found:
// a resolver that does not answer costs a second for each.
func (dc *DeviceCollector) record(ctx context.Context, devices map[string]string) {
	for ip, mac := range devices {
		dc.store.UpdateDevice(ip, mac, "")
	}
	var wg sync.WaitGroup
	slots := make(chan struct{}, nameWorkers)
	for ip, mac := range devices {
		if ctx.Err() != nil {
			break
		}
		slots <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-slots; wg.Done() }()
			if name := dc.lookup(ctx, ip); name != "" {
				dc.store.UpdateDevice(ip, mac, name)
			}
		}()
	}
	wg.Wait()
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

// localPrefix returns the private IPv4 network to scan, narrowed to at most 254
// hosts.
func localPrefix() (netip.Prefix, bool) {
	var networks []string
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
				networks = append(networks, ipnet.String())
			}
		}
	}
	return choosePrefix(networks, defaultGateway())
}

// choosePrefix prefers the network of the default gateway: the first one may belong
// to a virtual machine.
func choosePrefix(networks []string, gateway string) (netip.Prefix, bool) {
	var first netip.Prefix
	router, _ := netip.ParseAddr(gateway)
	for _, network := range networks {
		prefix, ok := sweepPrefix(network)
		if !ok {
			continue
		}
		if whole, err := netip.ParsePrefix(network); err == nil && whole.Contains(router) {
			return prefix, true
		}
		if !first.IsValid() {
			first = prefix
		}
	}
	return first, first.IsValid()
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
	out, err := exec.CommandContext(ctx, "ping", args...).Output()
	return answered(runtime.GOOS, string(out), err)
}

// answered judges the result of the ping command. On Windows it also succeeds when
// this machine reports that the address is unreachable; only a real reply has a TTL.
func answered(goos, output string, err error) bool {
	return err == nil && (goos != "windows" || strings.Contains(output, "TTL="))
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
