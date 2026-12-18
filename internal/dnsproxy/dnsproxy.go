// Package dnsproxy is a small DNS forwarder: it answers names from a local
// records file, caches upstream answers and logs every lookup.
package dnsproxy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"lantern/internal/storage"

	"github.com/miekg/dns"
)

const (
	upstreamTimeout = 3 * time.Second
	maxCached       = 1000
	maxTTL          = 10 * time.Minute
	localTTL        = 60
)

// Records maps a lower-case fully qualified name to its addresses.
type Records map[string][]netip.Addr

// ParseRecords reads hosts-file lines: an address followed by one or more names.
func ParseRecords(r io.Reader) (Records, error) {
	records := Records{}
	scanner := bufio.NewScanner(r)
	for line := 1; scanner.Scan(); line++ {
		text, _, _ := strings.Cut(scanner.Text(), "#")
		fields := strings.Fields(text)
		if len(fields) == 0 {
			continue
		}
		addr, err := netip.ParseAddr(fields[0])
		if err != nil || len(fields) < 2 {
			return nil, fmt.Errorf("records line %d: want an address and a name", line)
		}
		for _, name := range fields[1:] {
			if _, ok := dns.IsDomainName(name); !ok {
				return nil, fmt.Errorf("records line %d: bad name %q", line, name)
			}
			key := strings.ToLower(dns.Fqdn(name))
			records[key] = append(records[key], addr)
		}
	}
	return records, scanner.Err()
}

type cached struct {
	msg     *dns.Msg
	expires time.Time
}

// Server answers DNS requests.
type Server struct {
	store     *storage.Store
	records   Records
	upstreams []string

	mu    sync.Mutex
	cache map[dns.Question]cached
}

// New returns a server that forwards to upstreams, tried in order.
func New(store *storage.Store, records Records, upstreams []string) *Server {
	return &Server{store: store, records: records, upstreams: upstreams, cache: map[dns.Question]cached{}}
}

// Serve listens on addr over UDP and TCP until ctx is cancelled. It returns once
// both listeners are open, with the address actually in use.
func (s *Server) Serve(ctx context.Context, addr string) (string, error) {
	packet, listener, err := listen(addr)
	if err != nil {
		return "", err
	}
	servers := []*dns.Server{{PacketConn: packet, Handler: s}, {Listener: listener, Handler: s}}
	for _, server := range servers {
		started := make(chan struct{})
		server.NotifyStartedFunc = func() { close(started) }
		go func() { _ = server.ActivateAndServe() }()
		<-started
	}
	go func() {
		<-ctx.Done()
		for _, server := range servers {
			_ = server.Shutdown()
		}
	}()
	return packet.LocalAddr().String(), nil
}

// listen opens UDP and TCP on the same port. With port 0 the free UDP port it is
// given may be unavailable for TCP (Windows reserves ranges), so it tries again.
func listen(addr string) (packet net.PacketConn, listener net.Listener, err error) {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, nil, err
	}
	for attempt := 1; ; attempt++ {
		if packet, err = net.ListenPacket("udp", addr); err != nil {
			return nil, nil, err
		}
		if listener, err = net.Listen("tcp", packet.LocalAddr().String()); err == nil {
			return packet, listener, nil
		}
		packet.Close()
		if port != "0" || attempt == 20 {
			return nil, nil, err
		}
	}
}

// ServeDNS implements dns.Handler.
func (s *Server) ServeDNS(w dns.ResponseWriter, request *dns.Msg) {
	start := time.Now()
	host, _, _ := net.SplitHostPort(w.RemoteAddr().String())
	client, err := netip.ParseAddr(host)
	// Never an open resolver: only this machine and private networks.
	if err != nil || !(client.IsLoopback() || client.IsPrivate() || client.IsLinkLocalUnicast()) {
		refused := new(dns.Msg)
		_ = w.WriteMsg(refused.SetRcode(request, dns.RcodeRefused))
		return
	}
	if len(request.Question) != 1 {
		bad := new(dns.Msg)
		_ = w.WriteMsg(bad.SetRcode(request, dns.RcodeFormatError))
		return
	}

	response, source := s.answer(request)
	if _, udp := w.RemoteAddr().(*net.UDPAddr); udp {
		size := dns.MinMsgSize
		if opt := request.IsEdns0(); opt != nil {
			size = int(opt.UDPSize())
		}
		response.Truncate(size)
	}
	_ = w.WriteMsg(response)

	q := request.Question[0]
	s.store.AddQuery(storage.DNSQuery{
		Time: start, Client: client.String(), Name: strings.TrimSuffix(q.Name, "."),
		Type: dns.TypeToString[q.Qtype], Result: dns.RcodeToString[response.Rcode],
		Source: source, Took: time.Since(start),
	})
}

func (s *Server) answer(request *dns.Msg) (*dns.Msg, string) {
	q := request.Question[0]
	if addrs, ok := s.records[strings.ToLower(q.Name)]; ok {
		return local(request, addrs), "local"
	}

	key := dns.Question{Name: strings.ToLower(q.Name), Qtype: q.Qtype, Qclass: q.Qclass}
	s.mu.Lock()
	hit, ok := s.cache[key]
	s.mu.Unlock()
	if ok && time.Now().Before(hit.expires) {
		response := hit.msg.Copy()
		response.Id = request.Id
		response.Question = request.Question
		return response, "cache"
	}

	for _, upstream := range s.upstreams {
		client := &dns.Client{Timeout: upstreamTimeout}
		response, _, err := client.Exchange(request, upstream)
		if err == nil && response.Truncated {
			client.Net = "tcp"
			response, _, err = client.Exchange(request, upstream)
		}
		if err != nil {
			continue
		}
		s.remember(key, response)
		return response, "upstream"
	}
	failed := new(dns.Msg)
	return failed.SetRcode(request, dns.RcodeServerFailure), "upstream"
}

// local answers from the records file. A known name with no address of the
// requested kind gets an empty answer, not a failure.
func local(request *dns.Msg, addrs []netip.Addr) *dns.Msg {
	q := request.Question[0]
	response := new(dns.Msg)
	response.SetReply(request)
	response.Authoritative = true
	for _, a := range addrs {
		header := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET, Ttl: localTTL}
		switch {
		case q.Qtype == dns.TypeA && a.Is4():
			response.Answer = append(response.Answer, &dns.A{Hdr: header, A: a.AsSlice()})
		case q.Qtype == dns.TypeAAAA && a.Is6():
			response.Answer = append(response.Answer, &dns.AAAA{Hdr: header, AAAA: a.AsSlice()})
		}
	}
	return response
}

// remember caches a successful answer for its shortest lifetime.
func (s *Server) remember(key dns.Question, response *dns.Msg) {
	if response.Rcode != dns.RcodeSuccess || len(response.Answer) == 0 {
		return
	}
	ttl := maxTTL
	for _, rr := range response.Answer {
		ttl = min(ttl, time.Duration(rr.Header().Ttl)*time.Second)
	}
	if ttl <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.cache) >= maxCached {
		clear(s.cache) // simple and bounded; it refills quickly
	}
	s.cache[key] = cached{response.Copy(), time.Now().Add(ttl)}
}
