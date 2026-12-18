package collector

import (
	"bufio"
	"io"
	"net/netip"
	"strings"
)

// parseARP reads the output of `arp -a` on macOS, Linux and Windows and returns
// a map of IPv4 address to MAC address.
func parseARP(r io.Reader) map[string]string {
	entries := map[string]string{}
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		var ip, mac string
		for _, field := range strings.Fields(scanner.Text()) {
			if addr, err := netip.ParseAddr(strings.Trim(field, "()")); err == nil {
				// Windows prints an "Interface: <own address>" header line.
				if ip == "" && addr.Is4() && !strings.HasPrefix(strings.TrimSpace(scanner.Text()), "Interface:") {
					ip = addr.String()
				}
			} else if m := normalizeMAC(field); m != "" && mac == "" {
				mac = m
			}
		}
		if ip != "" && mac != "" && isHost(ip, mac) {
			entries[ip] = mac
		}
	}
	return entries
}

// normalizeMAC accepts ':' or '-' separators and the unpadded octets that macOS
// prints (0:1a:2b:...). It returns "" if s is not a MAC address.
func normalizeMAC(s string) string {
	parts := strings.Split(strings.ReplaceAll(strings.ToLower(s), "-", ":"), ":")
	if len(parts) != 6 {
		return ""
	}
	for i, p := range parts {
		if len(p) == 1 {
			p = "0" + p
		}
		if len(p) != 2 || strings.Trim(p, "0123456789abcdef") != "" {
			return ""
		}
		parts[i] = p
	}
	return strings.Join(parts, ":")
}

// isHost rejects broadcast and multicast entries.
func isHost(ip, mac string) bool {
	addr, err := netip.ParseAddr(ip)
	return err == nil && !addr.IsMulticast() && mac != "ff:ff:ff:ff:ff:ff" && mac != "00:00:00:00:00:00"
}
