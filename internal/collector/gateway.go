package collector

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// defaultGateway reads the routing table; "" if there is no default route.
func defaultGateway() string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	switch runtime.GOOS {
	case "linux":
		f, err := os.Open("/proc/net/route")
		if err != nil {
			return ""
		}
		defer f.Close()
		return parseProcRoute(f)
	case "windows":
		out, err := exec.CommandContext(ctx, "route", "print", "-4", "0.0.0.0").Output()
		if err != nil {
			return ""
		}
		return parseWindowsRoute(strings.NewReader(string(out)))
	default:
		out, err := exec.CommandContext(ctx, "route", "-n", "get", "default").Output()
		if err != nil {
			return ""
		}
		return parseBSDRoute(strings.NewReader(string(out)))
	}
}

func ipv4Only(s string) string {
	if a, err := netip.ParseAddr(s); err == nil && a.Is4() && !a.IsUnspecified() {
		return a.String()
	}
	return ""
}

// parseProcRoute reads Linux's table, where addresses are little-endian hex.
func parseProcRoute(r io.Reader) string {
	s := bufio.NewScanner(r)
	for s.Scan() {
		f := strings.Fields(s.Text())
		if len(f) < 3 || f[1] != "00000000" {
			continue
		}
		raw, err := hex.DecodeString(f[2])
		if err != nil || len(raw) != 4 {
			continue
		}
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], binary.LittleEndian.Uint32(raw))
		return ipv4Only(netip.AddrFrom4(b).String())
	}
	return ""
}

func parseBSDRoute(r io.Reader) string {
	s := bufio.NewScanner(r)
	for s.Scan() {
		if value, ok := strings.CutPrefix(strings.TrimSpace(s.Text()), "gateway:"); ok {
			return ipv4Only(strings.TrimSpace(value))
		}
	}
	return ""
}

func parseWindowsRoute(r io.Reader) string {
	s := bufio.NewScanner(r)
	for s.Scan() {
		f := strings.Fields(s.Text())
		if len(f) >= 3 && f[0] == "0.0.0.0" && f[1] == "0.0.0.0" {
			if gateway := ipv4Only(f[2]); gateway != "" {
				return gateway
			}
		}
	}
	return ""
}
