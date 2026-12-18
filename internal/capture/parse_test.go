package capture

import (
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func build(t *testing.T, parts ...gopacket.SerializableLayer) gopacket.Packet {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true}, parts...); err != nil {
		t.Fatal(err)
	}
	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
}

func TestSummarise(t *testing.T) {
	mac := net.HardwareAddr{0, 1, 2, 3, 4, 5}
	eth := &layers.Ethernet{SrcMAC: mac, DstMAC: mac, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP,
		SrcIP: net.IPv4(10, 0, 0, 1), DstIP: net.IPv4(10, 0, 0, 2)}
	tcp := &layers.TCP{SrcPort: 50000, DstPort: 443, SYN: true, DataOffset: 5}

	p := Summarise(build(t, eth, ip, tcp, gopacket.Payload("secret contents")))
	if p.Protocol != "TCP" || p.Source != "10.0.0.1:50000" || p.Destination != "10.0.0.2:443" || p.Info != "SYN" || p.Length == 0 {
		t.Errorf("tcp: %+v", p)
	}

	ip.Protocol = layers.IPProtocolUDP
	p = Summarise(build(t, eth, ip, &layers.UDP{SrcPort: 1000, DstPort: 53}))
	if p.Protocol != "UDP" || p.Destination != "10.0.0.2:53" {
		t.Errorf("udp: %+v", p)
	}

	arp := &layers.ARP{AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4,
		HwAddressSize: 6, ProtAddressSize: 4, Operation: layers.ARPReply,
		SourceHwAddress: mac, SourceProtAddress: []byte{10, 0, 0, 1},
		DstHwAddress: mac, DstProtAddress: []byte{10, 0, 0, 2}}
	p = Summarise(build(t, &layers.Ethernet{SrcMAC: mac, DstMAC: mac, EthernetType: layers.EthernetTypeARP}, arp))
	if p.Protocol != "ARP" || p.Info != "reply" || p.Source != "10.0.0.1" {
		t.Errorf("arp: %+v", p)
	}
}
