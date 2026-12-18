// Package storage keeps recent network measurements in memory.
package storage

import (
	"slices"
	"sync"
	"time"
)

const (
	MaxHistoryPoints = 100
	MaxDevices       = 256
	inactiveAfter    = 5 * time.Minute
)

// Store is safe for concurrent use. Getters return copies.
type Store struct {
	mu         sync.RWMutex
	interfaces map[string]*InterfaceStats
	devices    map[string]*Device
	pings      map[string]*PingStats
	dns        ring[DNSQuery]
	packets    ring[Packet]
	now        func() time.Time
}

type InterfaceStats struct {
	Name      string      `json:"name"`
	BytesRx   uint64      `json:"bytes_rx"`
	BytesTx   uint64      `json:"bytes_tx"`
	PacketsRx uint64      `json:"packets_rx"`
	PacketsTx uint64      `json:"packets_tx"`
	SpeedRx   float64     `json:"speed_rx"` // bytes per second
	SpeedTx   float64     `json:"speed_tx"`
	History   []DataPoint `json:"history,omitempty"`
	LastCheck time.Time   `json:"last_check"`
}

type DataPoint struct {
	Timestamp time.Time `json:"timestamp"`
	BytesRx   uint64    `json:"bytes_rx"`
	BytesTx   uint64    `json:"bytes_tx"`
	SpeedRx   float64   `json:"speed_rx"`
	SpeedTx   float64   `json:"speed_tx"`
}

type Device struct {
	IP       string    `json:"ip"`
	MAC      string    `json:"mac"`
	Hostname string    `json:"hostname"`
	LastSeen time.Time `json:"last_seen"`
	IsActive bool      `json:"is_active"`
}

// PingStats summarises the most recent MaxHistoryPoints probes of one host.
type PingStats struct {
	Host        string        `json:"host"`
	Method      string        `json:"method"`
	LastLatency time.Duration `json:"last_latency"`
	AvgLatency  time.Duration `json:"avg_latency"`
	PacketLoss  float64       `json:"packet_loss"`
	TotalPings  int           `json:"total_pings"`
	FailedPings int           `json:"failed_pings"`
	History     []PingPoint   `json:"history"`
	LastUpdated time.Time     `json:"last_updated"`
}

type PingPoint struct {
	Timestamp time.Time     `json:"timestamp"`
	Latency   time.Duration `json:"latency"`
	Success   bool          `json:"success"`
}

// NewStore returns an empty store.
func NewStore() *Store {
	return &Store{
		interfaces: map[string]*InterfaceStats{},
		devices:    map[string]*Device{},
		pings:      map[string]*PingStats{},
		now:        time.Now,
	}
}

// rate is zero when a counter went backwards (interface reset or wrap).
func rate(current, previous uint64, seconds float64) float64 {
	if current < previous || seconds <= 0 {
		return 0
	}
	return float64(current-previous) / seconds
}

func trim[T any](history []T) []T {
	if extra := len(history) - MaxHistoryPoints; extra > 0 {
		return history[extra:]
	}
	return history
}

func (s *Store) UpdateInterface(name string, bytesRx, bytesTx, packetsRx, packetsTx uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()

	i, seen := s.interfaces[name]
	if !seen {
		i = &InterfaceStats{Name: name}
		s.interfaces[name] = i
	} else {
		seconds := now.Sub(i.LastCheck).Seconds()
		i.SpeedRx = rate(bytesRx, i.BytesRx, seconds)
		i.SpeedTx = rate(bytesTx, i.BytesTx, seconds)
		i.History = trim(append(i.History, DataPoint{now, bytesRx, bytesTx, i.SpeedRx, i.SpeedTx}))
	}
	i.BytesRx, i.BytesTx, i.PacketsRx, i.PacketsTx, i.LastCheck = bytesRx, bytesTx, packetsRx, packetsTx, now
}

// RetainInterfaces forgets interfaces that have disappeared.
func (s *Store) RetainInterfaces(present map[string]bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for name := range s.interfaces {
		if !present[name] {
			delete(s.interfaces, name)
		}
	}
}

// UpdateDevice records a sighting. Empty mac or hostname keeps the known value.
func (s *Store) UpdateDevice(ip, mac, hostname string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	d, seen := s.devices[ip]
	if !seen {
		if len(s.devices) >= MaxDevices {
			s.evictOldest()
		}
		d = &Device{IP: ip}
		s.devices[ip] = d
	}
	if mac != "" {
		if d.MAC != "" && d.MAC != mac {
			d.Hostname = "" // the address now belongs to another machine
		}
		d.MAC = mac
	}
	if hostname != "" {
		d.Hostname = hostname
	}
	d.LastSeen = s.now()
}

func (s *Store) evictOldest() {
	var oldest *Device
	for _, d := range s.devices {
		if oldest == nil || d.LastSeen.Before(oldest.LastSeen) {
			oldest = d
		}
	}
	delete(s.devices, oldest.IP)
}

// StorePing records one probe.
func (s *Store) StorePing(host string, rtt time.Duration, success bool, method string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()

	p, seen := s.pings[host]
	if !seen {
		p = &PingStats{Host: host}
		s.pings[host] = p
	}
	if !success {
		rtt = 0
	}
	p.Method, p.LastLatency, p.LastUpdated = method, rtt, now
	p.History = trim(append(p.History, PingPoint{now, rtt, success}))

	var total time.Duration
	p.FailedPings = 0
	for _, point := range p.History {
		if point.Success {
			total += point.Latency
		} else {
			p.FailedPings++
		}
	}
	p.TotalPings = len(p.History)
	p.PacketLoss = float64(p.FailedPings) / float64(p.TotalPings) * 100
	p.AvgLatency = 0
	if ok := p.TotalPings - p.FailedPings; ok > 0 {
		p.AvgLatency = total / time.Duration(ok)
	}
}

func (s *Store) Interfaces() map[string]InterfaceStats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make(map[string]InterfaceStats, len(s.interfaces))
	for name, i := range s.interfaces {
		c := *i
		c.History = slices.Clone(i.History)
		result[name] = c
	}
	return result
}

func (s *Store) Devices() map[string]Device {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cutoff := s.now().Add(-inactiveAfter)
	result := make(map[string]Device, len(s.devices))
	for ip, d := range s.devices {
		c := *d
		c.IsActive = !c.LastSeen.Before(cutoff)
		result[ip] = c
	}
	return result
}

func (s *Store) Pings() map[string]PingStats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make(map[string]PingStats, len(s.pings))
	for host, p := range s.pings {
		c := *p
		c.History = slices.Clone(p.History)
		result[host] = c
	}
	return result
}
