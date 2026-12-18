package dnsproxy

import (
	"context"
	"net"
	"strings"
	"sync/atomic"
	"testing"

	"lantern/internal/storage"

	"github.com/miekg/dns"
)

func ask(t *testing.T, addr, network, name string, qtype uint16) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	// Longer than the server's upstream timeout: Windows can take all of it to
	// give up on a dead upstream before the next one is tried.
	client := &dns.Client{Net: network, Timeout: 2 * upstreamTimeout}
	response, _, err := client.Exchange(m, addr)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func TestParseRecords(t *testing.T) {
	records, err := ParseRecords(strings.NewReader("# home\n10.0.0.5 NAS.home nas # box\nfd00::5 nas.home\n"))
	if err != nil || len(records["nas.home."]) != 2 || len(records["nas."]) != 1 {
		t.Fatalf("%v %v", records, err)
	}
	for _, bad := range []string{"nas.home", "10.0.0.5", "x.y.z nas"} {
		if _, err := ParseRecords(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestLocalCacheAndForwarding(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// A stand-in upstream, so the test needs no internet.
	var upstreamCalls atomic.Int32
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upstream := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		upstreamCalls.Add(1)
		m := new(dns.Msg)
		m.SetReply(r)
		rr, _ := dns.NewRR(r.Question[0].Name + " 300 IN A 192.0.2.7")
		m.Answer = []dns.RR{rr}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = upstream.ActivateAndServe() }()
	defer upstream.Shutdown()

	store := storage.NewStore()
	records, _ := ParseRecords(strings.NewReader("10.0.0.5 nas.home"))
	addr, err := New(store, records, []string{"127.0.0.1:1", pc.LocalAddr().String()}).Serve(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	if r := ask(t, addr, "udp", "NAS.home", dns.TypeA); len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != "10.0.0.5" {
		t.Fatalf("local: %v", r)
	}
	if r := ask(t, addr, "tcp", "nas.home", dns.TypeAAAA); r.Rcode != dns.RcodeSuccess || len(r.Answer) != 0 {
		t.Fatalf("local without that type: %v", r)
	}
	for range 2 {
		if r := ask(t, addr, "udp", "example.test", dns.TypeA); len(r.Answer) != 1 {
			t.Fatalf("forwarded: %v", r)
		}
	}
	log := store.Queries(10)
	if upstreamCalls.Load() != 1 || log.Total != 4 || log.Counts["local"] != 2 || log.Counts["cache"] != 1 || log.Entries[0].Source != "cache" {
		t.Fatalf("calls=%d log=%+v", upstreamCalls.Load(), log)
	}
}
