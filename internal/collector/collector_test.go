package collector

import (
	"context"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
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
10.0.0.9         0x1         0x0         00:00:00:00:00:00     *        eth0`,
			map[string]string{"10.0.0.1": "aa:bb:cc:dd:ee:02"}},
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
