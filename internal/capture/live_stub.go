//go:build !pcap

package capture

import (
	"context"
	"errors"

	"lantern/internal/storage"
)

// Start reports that this binary was built without packet capture.
func Start(context.Context, *storage.Store, string, string) error {
	return errors.New("built without packet capture; rebuild with: go run -tags pcap .")
}
