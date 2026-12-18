package storage

import (
	"maps"
	"slices"
	"time"
)

// MaxLogEntries bounds each of the DNS and packet logs.
const MaxLogEntries = 500

// DNSQuery is one lookup answered by the DNS forwarder.
type DNSQuery struct {
	Time   time.Time     `json:"time"`
	Client string        `json:"client"`
	Name   string        `json:"name"`
	Type   string        `json:"type"`
	Result string        `json:"result"` // response code, e.g. NOERROR
	Source string        `json:"source"` // local, cache or upstream
	Took   time.Duration `json:"took"`
}

// Packet summarises the headers of one captured packet. Contents are never kept.
type Packet struct {
	Time        time.Time `json:"time"`
	Protocol    string    `json:"protocol"`
	Source      string    `json:"source"`
	Destination string    `json:"destination"`
	Length      int       `json:"length"`
	Info        string    `json:"info,omitempty"`
}

// Log is a copy of the recent entries, newest first, with running totals.
type Log[T any] struct {
	Enabled bool           `json:"enabled"`
	Total   int            `json:"total"`
	Counts  map[string]int `json:"counts"`
	Entries []T            `json:"entries"`
}

type ring[T any] struct {
	enabled bool
	total   int
	counts  map[string]int
	entries []T
}

func (r *ring[T]) add(entry T, key string) {
	if r.counts == nil {
		r.counts = map[string]int{}
	}
	r.total++
	r.counts[key]++
	r.entries = append(r.entries, entry)
	if extra := len(r.entries) - MaxLogEntries; extra > 0 {
		r.entries = r.entries[extra:]
	}
}

func (r *ring[T]) snapshot(limit int) Log[T] {
	recent := slices.Clone(r.entries[max(0, len(r.entries)-limit):])
	slices.Reverse(recent)
	return Log[T]{Enabled: r.enabled, Total: r.total, Counts: maps.Clone(r.counts), Entries: recent}
}

// EnableDNS and EnableCapture record that a feature is switched on, so that the
// dashboard can show it before anything has arrived.
func (s *Store) EnableDNS() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dns.enabled = true
}

func (s *Store) EnableCapture() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.packets.enabled = true
}

// AddQuery records a DNS lookup, counted by where its answer came from.
func (s *Store) AddQuery(q DNSQuery) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dns.add(q, q.Source)
}

// AddPacket records a packet, counted by protocol.
func (s *Store) AddPacket(p Packet) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.packets.add(p, p.Protocol)
}

func (s *Store) Queries(limit int) Log[DNSQuery] {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.dns.snapshot(limit)
}

func (s *Store) Packets(limit int) Log[Packet] {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.packets.snapshot(limit)
}
