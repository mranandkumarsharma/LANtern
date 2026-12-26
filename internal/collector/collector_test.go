package collector

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"lantern/internal/storage"
)

func TestParseARP(t *testing.T) {
	for name, tc := range map[string]struct {
		output string
		want   map[string]string
	}{
		"macOS": {`router.lan (192.168.1.1) at 0:1a:2b:3:4d:5e on en0 ifscope [ethernet]
? (192.168.1.9) at (incomplete) on en0 ifscope [ethernet]
? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]`,
			map[string]string{"192.168.1.1": "00:1a:2b:03:4d:5e"}},
		"Linux": {`? (10.0.0.2) at AA:BB:CC:DD:EE:01 [ether] on eth0`,
			map[string]string{"10.0.0.2": "aa:bb:cc:dd:ee:01"}},
		"Linux /proc/net/arp": {`IP address       HW type     Flags       HW address            Mask     Device
10.0.0.1         0x1         0x2         aa:bb:cc:dd:ee:02     *        eth0
10.0.0.9         0x1         0x0         00:00:00:00:00:00     *        eth0
10.0.0.8         0x1         0x0         aa:bb:cc:dd:ee:08     *        eth0
10.0.0.7         0x1         0x6         aa:bb:cc:dd:ee:07     *        eth0`,
			// Flag 2 means resolved; without it the device no longer answers.
			map[string]string{"10.0.0.1": "aa:bb:cc:dd:ee:02", "10.0.0.7": "aa:bb:cc:dd:ee:07"}},
		"Windows": {`
Interface: 192.168.1.20 --- 0x5
  Internet Address      Physical Address      Type
  192.168.1.1           00-1a-2b-3c-4d-5e     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static`,
			map[string]string{"192.168.1.1": "00:1a:2b:3c:4d:5e"}},
	} {
		if got := parseARP(strings.NewReader(tc.output)); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: got %v, want %v", name, got, tc.want)
		}
	}
}

func TestSweepPrefix(t *testing.T) {
	for cidr, want := range map[string]string{
		"192.168.1.20/24": "192.168.1.0/24",
		"10.1.2.3/8":      "10.1.2.0/24", // large networks are narrowed
		"192.168.1.5/30":  "192.168.1.4/30",
	} {
		if got, ok := sweepPrefix(cidr); !ok || got.String() != want {
			t.Errorf("%s: got %v %v, want %s", cidr, got, ok, want)
		}
	}
	for _, cidr := range []string{"127.0.0.1/8", "169.254.3.4/16", "8.8.8.8/24", "fe80::1/64", "junk"} {
		if p, ok := sweepPrefix(cidr); ok {
			t.Errorf("%s must not be swept, got %v", cidr, p)
		}
	}
}

func TestHostsExcludesNetworkAndBroadcast(t *testing.T) {
	got := hosts(netip.MustParsePrefix("192.168.1.0/24"))
	if len(got) != 254 || got[0] != "192.168.1.1" || got[253] != "192.168.1.254" {
		t.Fatalf("got %d hosts: %v...", len(got), got[:2])
	}
}

func TestSweepRunsInParallel(t *testing.T) {
	ips := hosts(netip.MustParsePrefix("192.168.1.0/24"))
	start := time.Now()
	got := sweep(context.Background(), ips, func(_ context.Context, ip string) bool {
		time.Sleep(20 * time.Millisecond)
		return ip == "192.168.1.7"
	})
	if !slices.Equal(got, []string{"192.168.1.7"}) {
		t.Fatalf("got %v", got)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("sweep took %v; probes are not concurrent", took)
	}
}

func TestParseRoutes(t *testing.T) {
	linux := "Iface\tDestination\tGateway\neth0\t00000000\t0101A8C0\t0003\n"
	bsd := "   route to: default\n    gateway: 192.168.1.1\n  interface: en0\n"
	windows := "Network Destination  Netmask  Gateway  Interface\n  0.0.0.0  0.0.0.0  192.168.1.1  192.168.1.20  25\n"
	for name, got := range map[string]string{
		"linux":   parseProcRoute(strings.NewReader(linux)),
		"bsd":     parseBSDRoute(strings.NewReader(bsd)),
		"windows": parseWindowsRoute(strings.NewReader(windows)),
	} {
		if got != "192.168.1.1" {
			t.Errorf("%s: got %q", name, got)
		}
	}
	if got := parseBSDRoute(strings.NewReader("gateway: link#12\n")); got != "" {
		t.Errorf("non-address gateway: got %q", got)
	}
}

func TestProbeLoopback(t *testing.T) {
	if !ping(context.Background(), "127.0.0.1") {
		t.Skip("system ping unavailable here")
	}
	if rtt, err := pingICMP("127.0.0.1", time.Second); err != nil {
		t.Logf("ICMP sockets not permitted here: %v", err)
	} else if rtt < 0 { // Windows clocks can read 0 over loopback
		t.Errorf("rtt = %v", rtt)
	}
}

// Windows' ping succeeds when a router or this machine itself answers that the
// address cannot be reached.
func TestAnswered(t *testing.T) {
	const (
		reply       = "Reply from 192.168.1.7: bytes=32 time=3ms TTL=64\r\n"
		unreachable = "Reply from 192.168.1.20: Destination host unreachable.\r\n"
	)
	for _, tc := range []struct {
		goos, output string
		err          error
		want         bool
	}{
		{"windows", reply, nil, true},
		{"windows", unreachable, nil, false},
		{"windows", "Request timed out.", errors.New("exit status 1"), false},
		{"linux", "1 packets transmitted, 1 received", nil, true},
		{"darwin", "", errors.New("exit status 2"), false},
	} {
		if got := answered(tc.goos, tc.output, tc.err); got != tc.want {
			t.Errorf("%s %q: got %v", tc.goos, tc.output, got)
		}
	}
}

// The network to scan is the one that leads to the internet, not that of a
// virtual machine which happens to come first.
func TestChoosePrefix(t *testing.T) {
	networks := []string{"fe80::1/64", "172.28.0.1/20", "192.168.1.20/24"}
	for gateway, want := range map[string]string{
		"192.168.1.1": "192.168.1.0/24",
		"":            "172.28.0.0/24",
		"203.0.113.1": "172.28.0.0/24",
		"172.28.9.9":  "172.28.0.0/24", // outside the part that is scanned, but the same network
	} {
		if got, ok := choosePrefix(networks, gateway); !ok || got.String() != want {
			t.Errorf("gateway %q: got %v, want %s", gateway, got, want)
		}
	}
	if got, ok := choosePrefix([]string{"8.8.8.8/24"}, "8.8.8.1"); ok {
		t.Errorf("public network must not be scanned: %v", got)
	}
}

// Name lookups can be slow or unanswered; devices must not wait for them.
func TestSlowNamesDoNotHideDevices(t *testing.T) {
	store := storage.NewStore()
	dc := NewDeviceCollector(store)
	release := make(chan struct{})
	dc.lookup = func(context.Context, string) string { <-release; return "nas" }
	devices := map[string]string{}
	for _, ip := range hosts(netip.MustParsePrefix("192.168.1.0/27")) {
		devices[ip] = "aa:bb:cc:dd:ee:01"
	}
	done := make(chan struct{})
	go func() { dc.record(context.Background(), devices); close(done) }()
	defer func() { <-done }()
	defer close(release)
	for start := time.Now(); len(store.Devices()) != len(devices); time.Sleep(time.Millisecond) {
		if time.Since(start) > 2*time.Second {
			t.Fatalf("%d of %d devices known while names are looked up", len(store.Devices()), len(devices))
		}
	}
}

func TestNamesAreLookedUpInParallel(t *testing.T) {
	store := storage.NewStore()
	dc := NewDeviceCollector(store)
	dc.lookup = func(context.Context, string) string { time.Sleep(50 * time.Millisecond); return "nas" }
	devices := map[string]string{}
	for _, ip := range hosts(netip.MustParsePrefix("192.168.1.0/26")) {
		devices[ip] = ""
	}
	start := time.Now()
	dc.record(context.Background(), devices)
	if took := time.Since(start); took > time.Second {
		t.Errorf("%d lookups took %v", len(devices), took)
	}
	for ip, d := range store.Devices() {
		if d.Hostname != "nas" {
			t.Errorf("%s has no name", ip)
		}
	}
}

// A machine that refuses a connection is there.
func TestRefusedConnectionMeansReachable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows retries refused connections, so their time says nothing")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	if _, method, ok := probeTCP("127.0.0.1", port); !ok || method != "TCP:"+port {
		t.Errorf("open port: %v %q", ok, method)
	}
	listener.Close()
	if _, method, ok := probeTCP("127.0.0.1", port); !ok || method != "TCP:"+port {
		t.Errorf("closed port: %v %q", ok, method)
	}
}

func TestTargetsAreUnique(t *testing.T) {
	got := unique([]string{"192.168.1.1", "8.8.8.8", "192.168.1.1", "8.8.8.8", "nas"})
	if want := []string{"192.168.1.1", "8.8.8.8", "nas"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
