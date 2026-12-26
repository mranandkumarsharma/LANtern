//go:build pcap

package capture

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"lantern/internal/storage"

	"github.com/google/gopacket"
	"github.com/google/gopacket/pcap"
)

// snapshot length: enough for headers, so that contents are not even read.
const headerBytes = 128

// Start captures on device until ctx is cancelled. filter is a BPF expression.
func Start(ctx context.Context, store *storage.Store, device, filter string) error {
	handle, err := pcap.OpenLive(device, headerBytes, false, time.Second)
	if err != nil {
		return fmt.Errorf("open %s (capture usually needs sudo): %w", device, err)
	}
	if filter != "" {
		if err := handle.SetBPFFilter(filter); err != nil {
			handle.Close()
			return fmt.Errorf("capture filter: %w", err)
		}
	}
	go func() {
		defer handle.Close()
		if err := read(ctx, store, handle); err != nil {
			log.Printf("packet capture on %s stopped: %v", device, err)
		}
	}()
	return nil
}

// read stores packets until ctx is cancelled. It returns an error if no more can be
// read, for example because the interface has gone.
func read(ctx context.Context, store *storage.Store, handle *pcap.Handle) error {
	link := handle.LinkType()
	for ctx.Err() == nil {
		data, info, err := handle.ReadPacketData()
		if errors.Is(err, pcap.NextErrorTimeoutExpired) {
			continue
		}
		if err != nil {
			return err
		}
		packet := gopacket.NewPacket(data, link, gopacket.Default)
		packet.Metadata().CaptureInfo = info
		store.AddPacket(Summarise(packet))
	}
	return nil
}
