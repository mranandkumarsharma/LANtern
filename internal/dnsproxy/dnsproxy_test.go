package dnsproxy

import (
	"context"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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

	if r := ask(t, addr, "udp", "NAS.home", dns.TypeA); len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != "10.0.0.5" || !r.RecursionAvailable {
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

// upstream starts a stand-in resolver and returns its address.
func upstream(t *testing.T, answer func(request, response *dns.Msg)) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		answer(r, m)
		_ = w.WriteMsg(m)
	})}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	return pc.LocalAddr().String()
}

func serve(t *testing.T, upstreams ...string) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	addr, err := New(storage.NewStore(), nil, upstreams).Serve(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return addr
}

func record(t *testing.T, text string) dns.RR {
	t.Helper()
	rr, err := dns.NewRR(text)
	if err != nil {
		t.Fatal(err)
	}
	return rr
}

// Otherwise a client keeps an answer for up to twice its lifetime.
func TestCachedAnswersGrowOlder(t *testing.T) {
	addr := serve(t, upstream(t, func(r, m *dns.Msg) {
		m.Answer = []dns.RR{record(t, r.Question[0].Name+" 300 IN A 192.0.2.7")}
	}))
	ask(t, addr, "udp", "example.test", dns.TypeA)
	time.Sleep(1100 * time.Millisecond)
	if ttl := ask(t, addr, "udp", "example.test", dns.TypeA).Answer[0].Header().Ttl; ttl >= 300 || ttl < 290 {
		t.Errorf("lifetime of a cached answer after a second: %d, want 298 or 299", ttl)
	}
}

// EDNS options are between two neighbours: they must not reach another client
// through the cache, nor be sent to one that does not use EDNS.
func TestClientsGetTheirOwnEDNS(t *testing.T) {
	addr := serve(t, upstream(t, func(r, m *dns.Msg) {
		m.Answer = []dns.RR{record(t, r.Question[0].Name+" 300 IN A 192.0.2.7")}
		if opt := r.IsEdns0(); opt != nil {
			m.SetEdns0(4096, opt.Do())
			m.IsEdns0().Option = opt.Option
			if opt.Do() {
				m.Answer = append(m.Answer, record(t, r.Question[0].Name+" 300 IN RRSIG A 8 2 300 20300101000000 20200101000000 1 test. AAAA"))
			}
		}
	}))
	query := func(edns, dnssec bool, cookie string) *dns.Msg {
		m := new(dns.Msg)
		m.SetQuestion("example.test.", dns.TypeA)
		if edns {
			m.SetEdns0(1232, dnssec)
			if cookie != "" {
				m.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: cookie}}
			}
		}
		response, _, err := new(dns.Client).Exchange(m, addr)
		if err != nil {
			t.Fatal(err)
		}
		return response
	}
	query(true, false, "0102030405060708")
	if r := query(false, false, ""); r.IsEdns0() != nil {
		t.Errorf("a client without EDNS got %v", r.IsEdns0())
	}
	if r := query(true, false, "1112131415161718"); r.IsEdns0() == nil {
		t.Error("a client with EDNS got none")
	} else if len(r.IsEdns0().Option) != 0 {
		t.Errorf("got the options of another client: %v", r.IsEdns0())
	}
	if r := query(true, true, ""); len(r.Answer) != 2 || !r.IsEdns0().Do() {
		t.Errorf("asked for signatures, got %v", r)
	}
	if r := query(false, false, ""); len(r.Answer) != 1 {
		t.Errorf("did not ask for signatures, got %v", r)
	}
}

func TestNextUpstreamAfterAFailure(t *testing.T) {
	var calls atomic.Int32
	code := func(rcode int) string {
		return upstream(t, func(_, m *dns.Msg) { m.Rcode = rcode })
	}
	good := upstream(t, func(r, m *dns.Msg) {
		calls.Add(1)
		m.Answer = []dns.RR{record(t, r.Question[0].Name+" 300 IN A 192.0.2.7")}
	})
	for _, rcode := range []int{dns.RcodeServerFailure, dns.RcodeRefused, dns.RcodeNotImplemented} {
		if r := ask(t, serve(t, code(rcode), good), "udp", "example.test", dns.TypeA); len(r.Answer) != 1 {
			t.Errorf("first upstream says %s: got %s", dns.RcodeToString[rcode], dns.RcodeToString[r.Rcode])
		}
	}
	calls.Store(0)
	if r := ask(t, serve(t, code(dns.RcodeNameError), good), "udp", "example.test", dns.TypeA); r.Rcode != dns.RcodeNameError || calls.Load() != 0 {
		t.Errorf("a missing name is an answer: got %s, %d more calls", dns.RcodeToString[r.Rcode], calls.Load())
	}
	if r := ask(t, serve(t, code(dns.RcodeRefused)), "udp", "example.test", dns.TypeA); r.Rcode != dns.RcodeRefused {
		t.Errorf("only upstream refuses: got %s", dns.RcodeToString[r.Rcode])
	}
}

// A forged reply must match a number that no client chose, and the question.
func TestForgedRepliesAreHarder(t *testing.T) {
	seen := make(chan uint16, 3)
	addr := serve(t, upstream(t, func(r, m *dns.Msg) {
		seen <- r.Id
		m.Answer = []dns.RR{record(t, r.Question[0].Name+" 300 IN A 192.0.2.7")}
		if r.Question[0].Name == "wrong.test." {
			m.Question[0].Name = "other.test."
		}
	}))
	same := 0
	for _, name := range []string{"a.test.", "b.test.", "c.test."} {
		m := new(dns.Msg)
		m.SetQuestion(name, dns.TypeA)
		response, _, err := new(dns.Client).Exchange(m, addr)
		if err != nil || response.Id != m.Id {
			t.Fatalf("%v %v", err, response)
		}
		if <-seen == m.Id {
			same++
		}
	}
	if same == 3 {
		t.Error("the client's number was used for the upstream question")
	}
	if r := ask(t, addr, "udp", "wrong.test", dns.TypeA); r.Rcode != dns.RcodeServerFailure || len(r.Answer) != 0 {
		t.Errorf("accepted the answer to another question: %v", r)
	}
}

func TestParseUpstreams(t *testing.T) {
	got, err := ParseUpstreams([]string{"1.1.1.1", "9.9.9.9:5353", "2606:4700::1111", "[::1]:5353", "dns.example"})
	want := []string{"1.1.1.1:53", "9.9.9.9:5353", "[2606:4700::1111]:53", "[::1]:5353", "dns.example:53"}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("got %v %v, want %v", got, err, want)
	}
	for _, bad := range [][]string{nil, {"1.1.1.1:"}, {":53"}, {"1.1.1.1:dns:53"}, {"https://dns.example"}} {
		if got, err := ParseUpstreams(bad); err == nil {
			t.Errorf("accepted %q as %q", bad, got)
		}
	}
}
