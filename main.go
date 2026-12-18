// Command network-monitor serves a live dashboard of the local network.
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

	"network-monitor/internal/api"
	"network-monitor/internal/collector"
	"network-monitor/internal/storage"
	"network-monitor/web"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "listen address; use :8080 to allow other devices (there is no login)")
	discover := flag.Bool("discover", true, "find devices by pinging the local network")
	targets := flag.String("targets", "8.8.8.8,1.1.1.1", "comma-separated hosts to monitor, besides the gateway")
	flag.Parse()

	host, _, err := net.SplitHostPort(*addr)
	if err != nil {
		log.Fatalf("invalid -addr: %v", err)
	}
	ip := net.ParseIP(host)
	localOnly := host == "localhost" || ip != nil && ip.IsLoopback()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	store := storage.NewStore()
	go collector.NewTrafficCollector(store).Start(ctx, 2*time.Second)
	if *discover {
		go collector.NewDeviceCollector(store).Start(ctx, 30*time.Second)
	}
	pings := collector.NewPingCollector(store, strings.FieldsFunc(*targets, func(r rune) bool { return r == ',' || r == ' ' }))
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
