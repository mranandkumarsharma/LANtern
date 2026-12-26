package collector

import (
	"bufio"
	"io"
	"net/netip"
	"strconv"
	"strings"
)

// parseARP reads the output of `arp -a` on macOS, Linux and Windows and returns
// a map of IPv4 address to MAC address.
func parseARP(r io.Reader) map[string]string {
	entries := map[string]string{}
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		var ip, mac string
		fields := strings.Fields(scanner.Text())
		if len(fields) == 6 && staleProcEntry(fields[2]) {
			continue
		}
		for _, field := range fields {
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

// staleProcEntry reads the flags column of Linux's /proc/net/arp. Linux keeps the
// line and even the MAC address of a device that stopped answering, but clears
// flag 2 ("complete").
func staleProcEntry(flags string) bool {
	n, err := strconv.ParseUint(flags, 0, 32)
	return err == nil && strings.HasPrefix(flags, "0x") && n&2 == 0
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
