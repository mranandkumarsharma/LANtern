//go:build pcap

package capture

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"lantern/internal/storage"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"
)

// A capture that ends by itself must say so; the dashboard would only show silence.
func TestReadReportsTheEnd(t *testing.T) {
	path := filepath.Join(t.TempDir(), "one.pcap")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	writer := pcapgo.NewWriter(file)
	frame := make([]byte, 60)
	if err := errors.Join(
		writer.WriteFileHeader(headerBytes, layers.LinkTypeEthernet),
		writer.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(1, 0), CaptureLength: 60, Length: 1500}, frame),
		file.Close(),
	); err != nil {
		t.Fatal(err)
	}
	handle, err := pcap.OpenOffline(path)
	if err != nil {
		t.Fatal(err)
	}
	defer handle.Close()
	store := storage.NewStore()
	if err := read(context.Background(), store, handle); !errors.Is(err, io.EOF) {
		t.Errorf("got %v", err)
	}
	if got := store.Packets(5); got.Total != 1 || got.Entries[0].Length != 1500 {
		t.Errorf("%+v", got)
	}
}
