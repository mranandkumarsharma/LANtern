package storage

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

func testStore() (*Store, *time.Time) {
	s := NewStore()
	now := time.Unix(1000, 0)
	s.now = func() time.Time { return now }
	return s, &now
}

func TestSpeedSurvivesCounterReset(t *testing.T) {
	s, now := testStore()
	s.UpdateInterface("en0", 1000, 500, 1, 1)
	*now = now.Add(2 * time.Second)
	s.UpdateInterface("en0", 3000, 100, 2, 2)
	i := s.Interfaces()["en0"]
	if i.SpeedRx != 1000 || i.SpeedTx != 0 {
		t.Fatalf("speeds = %v / %v", i.SpeedRx, i.SpeedTx)
	}
	s.RetainInterfaces(map[string]bool{})
	if len(s.Interfaces()) != 0 {
		t.Fatal("vanished interface was kept")
	}
}

func TestPingStatsCoverRecentHistory(t *testing.T) {
	s, _ := testStore()
	s.StorePing("h", 0, false, "FAILED")
	s.StorePing("h", 10*time.Millisecond, true, "ICMP")
	s.StorePing("h", 30*time.Millisecond, true, "ICMP")
	p := s.Pings()["h"]
	if p.AvgLatency != 20*time.Millisecond || p.FailedPings != 1 || p.TotalPings != 3 {
		t.Fatalf("%+v", p)
	}
	for range MaxHistoryPoints {
		s.StorePing("h", time.Millisecond, true, "ICMP")
	}
	if p = s.Pings()["h"]; p.TotalPings != MaxHistoryPoints || p.PacketLoss != 0 {
		t.Fatalf("old failure still counted: %+v", p)
	}
}

func TestDevices(t *testing.T) {
	s, now := testStore()
	s.UpdateDevice("10.0.0.2", "aa", "laptop")
	s.UpdateDevice("10.0.0.2", "", "")
	if d := s.Devices()["10.0.0.2"]; d.MAC != "aa" || d.Hostname != "laptop" || !d.IsActive {
		t.Fatalf("%+v", d)
	}
	s.UpdateDevice("10.0.0.2", "bb", "")
	if d := s.Devices()["10.0.0.2"]; d.MAC != "bb" || d.Hostname != "" {
		t.Fatalf("reassigned address: %+v", d)
	}
	*now = now.Add(inactiveAfter + time.Second)
	if s.Devices()["10.0.0.2"].IsActive {
		t.Fatal("stale device still active")
	}
	for i := range MaxDevices + 10 {
		s.UpdateDevice(fmt.Sprintf("10.1.%d.%d", i/256, i%256), "", "")
	}
	if n := len(s.Devices()); n != MaxDevices {
		t.Fatalf("%d devices", n)
	}
}

// Run with -race: readers must not see data that writers are changing.
func TestConcurrentUse(t *testing.T) {
	s := NewStore()
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for i := range 200 {
				s.StorePing("h", time.Millisecond, true, "ICMP")
				s.UpdateInterface("en0", uint64(i), uint64(i), 1, 1)
				s.UpdateDevice("10.0.0.1", "aa", "h")
			}
		}()
		go func() {
			defer wg.Done()
			for range 200 {
				for _, p := range s.Pings() {
					_ = len(p.History)
				}
				for _, i := range s.Interfaces() {
					_ = i.BytesRx
				}
				_ = s.Devices()
			}
		}()
	}
	wg.Wait()
}
