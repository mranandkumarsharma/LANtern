// Package api serves the dashboard, its JSON API and the live WebSocket feed.
package api

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"lantern/internal/storage"

	"github.com/gorilla/mux"
	"github.com/gorilla/websocket"
)

const (
	liveInterval = 2 * time.Second
	writeTimeout = 10 * time.Second
	// The live feed carries only the newest log entries.
	liveLogEntries = 40
)

type handler struct {
	store *storage.Store
	// The default origin check admits only pages served by this server.
	upgrader websocket.Upgrader
}

type response struct {
	Status    string    `json:"status"`
	Data      any       `json:"data,omitempty"`
	Error     string    `json:"error,omitempty"`
	Timestamp time.Time `json:"timestamp"`
}

// New builds the HTTP handler. When localOnly is set, requests must address the
// server by a loopback name, otherwise by an address or a local name. That blocks DNS
// rebinding, where a web site points its own name at this machine.
func New(store *storage.Store, web fs.FS, localOnly bool) http.Handler {
	h := &handler{store: store}
	r := mux.NewRouter()

	a := r.PathPrefix("/api").Subrouter()
	a.HandleFunc("/traffic", h.traffic).Methods(http.MethodGet)
	a.HandleFunc("/traffic/{interface}", h.interfaceTraffic).Methods(http.MethodGet)
	a.HandleFunc("/devices", h.devices(false)).Methods(http.MethodGet)
	a.HandleFunc("/devices/active", h.devices(true)).Methods(http.MethodGet)
	a.HandleFunc("/ping", h.pings).Methods(http.MethodGet)
	a.HandleFunc("/ping/{host}", h.ping).Methods(http.MethodGet)
	a.HandleFunc("/export/csv", h.exportCSV).Methods(http.MethodGet)
	a.HandleFunc("/dns", h.dnsLog).Methods(http.MethodGet)
	a.HandleFunc("/packets", h.packetLog).Methods(http.MethodGet)

	r.HandleFunc("/ws", h.live)
	r.PathPrefix("/").Handler(http.FileServerFS(web))
	return secure(r, localOnly)
}

func secure(next http.Handler, localOnly bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isLoopbackHost(r.Host) && (localOnly || !isLocalName(r.Host)) {
			http.Error(w, "forbidden host: open the dashboard by its IP address", http.StatusForbidden)
			return
		}
		header := w.Header()
		header.Set("Content-Security-Policy", "default-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
		header.Set("X-Content-Type-Options", "nosniff")
		header.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

func hostOnly(hostport string) string {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return strings.Trim(hostport, "[]")
	}
	return host
}

func isLoopbackHost(hostport string) bool {
	host := hostOnly(hostport)
	ip := net.ParseIP(host)
	return strings.EqualFold(host, "localhost") || ip != nil && ip.IsLoopback()
}

// isLocalName accepts addresses, this machine's name and names that cannot be
// registered on the internet.
func isLocalName(hostport string) bool {
	host := strings.ToLower(strings.TrimSuffix(hostOnly(hostport), "."))
	if _, err := netip.ParseAddr(host); err == nil || !strings.Contains(host, ".") {
		return true
	}
	for _, suffix := range []string{".local", ".lan", ".home", ".home.arpa", ".internal"} {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}
	own, err := os.Hostname()
	return err == nil && strings.EqualFold(host, own)
}

func reply(w http.ResponseWriter, code int, data any, problem string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	status := "success"
	if problem != "" {
		status = "error"
	}
	if err := json.NewEncoder(w).Encode(response{status, data, problem, time.Now()}); err != nil {
		log.Printf("writing response: %v", err)
	}
}

func (h *handler) traffic(w http.ResponseWriter, _ *http.Request) {
	reply(w, http.StatusOK, map[string]any{"interfaces": h.store.Interfaces()}, "")
}

func (h *handler) interfaceTraffic(w http.ResponseWriter, r *http.Request) {
	if i, ok := h.store.Interfaces()[mux.Vars(r)["interface"]]; ok {
		reply(w, http.StatusOK, i, "")
		return
	}
	reply(w, http.StatusNotFound, nil, "Interface not found")
}

func (h *handler) devices(activeOnly bool) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		list := h.deviceList()
		if activeOnly {
			list = slices.DeleteFunc(list, func(d storage.Device) bool { return !d.IsActive })
		}
		reply(w, http.StatusOK, map[string]any{"devices": list, "total": len(list)}, "")
	}
}

func (h *handler) deviceList() []storage.Device {
	devices := h.store.Devices()
	list := make([]storage.Device, 0, len(devices))
	for _, ip := range slices.Sorted(maps.Keys(devices)) {
		list = append(list, devices[ip])
	}
	return list
}

func (h *handler) pings(w http.ResponseWriter, _ *http.Request) {
	reply(w, http.StatusOK, map[string]any{"pings": h.store.Pings()}, "")
}

func (h *handler) ping(w http.ResponseWriter, r *http.Request) {
	if p, ok := h.store.Pings()[mux.Vars(r)["host"]]; ok {
		reply(w, http.StatusOK, p, "")
		return
	}
	reply(w, http.StatusNotFound, nil, "Host not found")
}

func (h *handler) dnsLog(w http.ResponseWriter, _ *http.Request) {
	reply(w, http.StatusOK, h.store.Queries(storage.MaxLogEntries), "")
}

func (h *handler) packetLog(w http.ResponseWriter, _ *http.Request) {
	reply(w, http.StatusOK, h.store.Packets(storage.MaxLogEntries), "")
}

func (h *handler) exportCSV(w http.ResponseWriter, r *http.Request) {
	kind := r.URL.Query().Get("type")
	if kind == "" {
		kind = "traffic"
	}
	var rows [][]string
	switch kind {
	case "traffic":
		rows = h.trafficRows()
	case "devices":
		rows = h.deviceRows()
	case "ping":
		rows = h.pingRows()
	default:
		reply(w, http.StatusBadRequest, nil, "Invalid export type")
		return
	}

	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="lantern_%s_%s.csv"`,
		kind, time.Now().Format("2006-01-02_15-04-05")))
	writer := csv.NewWriter(w)
	if err := writer.WriteAll(rows); err != nil {
		log.Printf("writing CSV: %v", err)
	}
}

func (h *handler) trafficRows() [][]string {
	rows := [][]string{{"Timestamp", "Interface", "Bytes_RX", "Bytes_TX", "Speed_RX", "Speed_TX"}}
	interfaces := h.store.Interfaces()
	for _, name := range slices.Sorted(maps.Keys(interfaces)) {
		for _, p := range interfaces[name].History {
			rows = append(rows, []string{
				p.Timestamp.Format(time.RFC3339), cell(name),
				strconv.FormatUint(p.BytesRx, 10), strconv.FormatUint(p.BytesTx, 10),
				fmt.Sprintf("%.2f", p.SpeedRx), fmt.Sprintf("%.2f", p.SpeedTx),
			})
		}
	}
	return rows
}

func (h *handler) deviceRows() [][]string {
	rows := [][]string{{"IP", "MAC", "Hostname", "Last_Seen", "Active"}}
	for _, d := range h.deviceList() {
		rows = append(rows, []string{d.IP, d.MAC, cell(d.Hostname),
			d.LastSeen.Format(time.RFC3339), strconv.FormatBool(d.IsActive)})
	}
	return rows
}

func (h *handler) pingRows() [][]string {
	rows := [][]string{{"Timestamp", "Host", "Latency_MS", "Success"}}
	pings := h.store.Pings()
	for _, host := range slices.Sorted(maps.Keys(pings)) {
		for _, p := range pings[host].History {
			rows = append(rows, []string{p.Timestamp.Format(time.RFC3339), cell(host),
				fmt.Sprintf("%.2f", float64(p.Latency)/float64(time.Millisecond)),
				strconv.FormatBool(p.Success)})
		}
	}
	return rows
}

// cell stops spreadsheets treating network-supplied text as a formula.
func cell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func (h *handler) live(w http.ResponseWriter, r *http.Request) {
	conn, err := h.upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("WebSocket upgrade: %v", err)
		return
	}
	defer conn.Close()

	// Reading processes close frames, so a departed client is noticed.
	closed := make(chan struct{})
	conn.SetReadLimit(512)
	go func() {
		defer close(closed)
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	}()

	ticker := time.NewTicker(liveInterval)
	defer ticker.Stop()
	for {
		if err := conn.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
			return
		}
		if err := conn.WriteJSON(h.snapshot()); err != nil {
			return
		}
		select {
		case <-closed:
			return
		case <-ticker.C:
		}
	}
}

func (h *handler) snapshot() map[string]any {
	interfaces := h.store.Interfaces()
	var rx, tx float64
	for name, i := range interfaces {
		rx, tx = rx+i.SpeedRx, tx+i.SpeedTx
		i.History = nil // not used by the dashboard, and large
		interfaces[name] = i
	}
	devices := h.store.Devices()
	active := 0
	for _, d := range devices {
		if d.IsActive {
			active++
		}
	}
	return map[string]any{
		"timestamp":      time.Now(),
		"interfaces":     interfaces,
		"devices":        devices,
		"pings":          h.store.Pings(),
		"active_devices": active,
		"total_devices":  len(devices),
		"total_rx":       rx,
		"total_tx":       tx,
		"dns":            h.store.Queries(liveLogEntries),
		"capture":        h.store.Packets(liveLogEntries),
	}
}
