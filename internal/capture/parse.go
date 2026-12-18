// Package capture summarises network packets. Live capture needs libpcap and is
// built only with -tags pcap; parsing is plain Go and always available.
package capture

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"lantern/internal/storage"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// Summarise describes a packet from its headers alone.
func Summarise(packet gopacket.Packet) storage.Packet {
	meta := packet.Metadata()
	p := storage.Packet{Time: meta.Timestamp, Length: max(meta.Length, len(packet.Data())), Protocol: "OTHER"}

	if eth, ok := packet.Layer(layers.LayerTypeEthernet).(*layers.Ethernet); ok {
		p.Source, p.Destination = eth.SrcMAC.String(), eth.DstMAC.String()
		p.Protocol = strings.ToUpper(eth.EthernetType.String())
	}
	if arp, ok := packet.Layer(layers.LayerTypeARP).(*layers.ARP); ok {
		p.Protocol = "ARP"
		p.Source, p.Destination = net.IP(arp.SourceProtAddress).String(), net.IP(arp.DstProtAddress).String()
		p.Info = "request"
		if arp.Operation == layers.ARPReply {
			p.Info = "reply"
		}
		return p
	}
	if ip, ok := packet.NetworkLayer().(*layers.IPv4); ok {
		p.Source, p.Destination, p.Protocol = ip.SrcIP.String(), ip.DstIP.String(), strings.ToUpper(ip.Protocol.String())
	} else if ip, ok := packet.NetworkLayer().(*layers.IPv6); ok {
		p.Source, p.Destination, p.Protocol = ip.SrcIP.String(), ip.DstIP.String(), strings.ToUpper(ip.NextHeader.String())
	}

	withPort := func(host string, port int) string { return net.JoinHostPort(host, strconv.Itoa(port)) }
	switch t := packet.TransportLayer().(type) {
	case *layers.TCP:
		p.Protocol = "TCP"
		p.Source, p.Destination = withPort(p.Source, int(t.SrcPort)), withPort(p.Destination, int(t.DstPort))
		var flags []string
		for _, f := range []struct {
			set  bool
			name string
		}{{t.SYN, "SYN"}, {t.ACK, "ACK"}, {t.PSH, "PSH"}, {t.FIN, "FIN"}, {t.RST, "RST"}} {
			if f.set {
				flags = append(flags, f.name)
			}
		}
		p.Info = strings.Join(flags, " ")
	case *layers.UDP:
		p.Protocol = "UDP"
		p.Source, p.Destination = withPort(p.Source, int(t.SrcPort)), withPort(p.Destination, int(t.DstPort))
	}
	if icmp, ok := packet.Layer(layers.LayerTypeICMPv4).(*layers.ICMPv4); ok {
		p.Protocol = "ICMP"
		p.Info = fmt.Sprint(icmp.TypeCode)
	}
	return p
}
