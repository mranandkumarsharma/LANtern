// Command lantern serves a live dashboard of the local network.
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"lantern/internal/api"
	"lantern/internal/capture"
	"lantern/internal/collector"
	"lantern/internal/dnsproxy"
	"lantern/internal/storage"
	"lantern/web"
)

// fields splits a comma-separated flag.
func fields(list string) []string {
	return strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ' ' })
}

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "listen address; use :8080 to allow other devices (there is no login)")
	discover := flag.Bool("discover", true, "find devices by pinging the local network")
	targets := flag.String("targets", "8.8.8.8,1.1.1.1", "comma-separated hosts to monitor, besides the gateway")
	dnsAddr := flag.String("dns", "", "run a logging DNS forwarder here, e.g. 127.0.0.1:5353")
	upstreams := flag.String("dns-upstream", "1.1.1.1:53,8.8.8.8:53", "resolvers to forward to")
	recordsFile := flag.String("dns-records", "", "hosts-style file of names to answer locally")
	device := flag.String("capture", "", "summarise packet headers on this interface, e.g. en0 (needs -tags pcap)")
	filter := flag.String("capture-filter", "", "BPF filter for -capture, e.g. 'tcp port 443'")
	flag.Parse()

	host, _, err := net.SplitHostPort(*addr)
	if err != nil {
		log.Fatalf("invalid -addr: %v", err)
	}
	ip := net.ParseIP(host)
	localOnly := host == "localhost" || ip != nil && ip.IsLoopback()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Lookups and packets reveal what people do, so they never leave this machine.
	if !localOnly && (*dnsAddr != "" || *device != "") {
		log.Fatal("-dns and -capture need a loopback -addr: the dashboard has no login")
	}

	store := storage.NewStore()
	if *dnsAddr != "" {
		records := dnsproxy.Records{}
		if *recordsFile != "" {
			file, err := os.Open(*recordsFile)
			if err != nil {
				log.Fatal(err)
			}
			records, err = dnsproxy.ParseRecords(file)
			file.Close()
			if err != nil {
				log.Fatal(err)
			}
		}
		resolvers, err := dnsproxy.ParseUpstreams(fields(*upstreams))
		if err != nil {
			log.Fatalf("-dns-upstream: %v", err)
		}
		listening, err := dnsproxy.New(store, records, resolvers).Serve(ctx, *dnsAddr)
		if err != nil {
			log.Fatalf("DNS server: %v", err)
		}
		store.EnableDNS()
		log.Printf("DNS forwarder on %s", listening)
	}
	if *device != "" {
		if err := capture.Start(ctx, store, *device, *filter); err != nil {
			log.Fatal(err)
		}
		store.EnableCapture()
		log.Printf("capturing packet headers on %s", *device)
	}
	go collector.NewTrafficCollector(store).Start(ctx, 2*time.Second)
	if *discover {
		go collector.NewDeviceCollector(store).Start(ctx, 30*time.Second)
	}
	pings := collector.NewPingCollector(store, fields(*targets))
	go pings.Start(ctx, 5*time.Second)

	server := &http.Server{
		Addr:              *addr,
		Handler:           api.New(store, web.Files, localOnly),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       time.Minute,
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()

	listener, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("dashboard: http://%s", listener.Addr())
	if !localOnly {
		log.Print("warning: anyone who can reach this address can see your network data")
	}
	if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
