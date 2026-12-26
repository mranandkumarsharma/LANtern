package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"lantern/internal/storage"
	"lantern/web"

	"github.com/gorilla/websocket"
)

func server(t *testing.T) (*httptest.Server, *storage.Store) {
	t.Helper()
	store := storage.NewStore()
	s := httptest.NewServer(New(store, web.Files, true))
	t.Cleanup(s.Close)
	return s, store
}

func get(t *testing.T, url, host string) (int, string, http.Header) {
	t.Helper()
	r, _ := http.NewRequest(http.MethodGet, url, nil)
	if host != "" {
		r.Host = host
	}
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(body), res.Header
}

func TestDashboardAndAPI(t *testing.T) {
	s, store := server(t)
	store.UpdateDevice("10.0.0.9", "aa", `=HYPERLINK("x")`)
	store.UpdateDevice("10.0.0.2", "bb", "nas")
	for _, path := range []string{"/", "/app.js", "/styles.css", "/chart.min.js",
		"/api/traffic", "/api/devices", "/api/devices/active", "/api/ping", "/api/export/csv?type=ping"} {
		if code, _, header := get(t, s.URL+path, ""); code != 200 {
			t.Errorf("%s: %d", path, code)
		} else if header.Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("%s: must not allow other origins", path)
		}
	}
	_, csv, _ := get(t, s.URL+"/api/export/csv?type=devices", "")
	if !strings.Contains(csv, `'=HYPERLINK`) || strings.Index(csv, "10.0.0.2") > strings.Index(csv, "10.0.0.9") {
		t.Errorf("unsafe or unordered CSV:\n%s", csv)
	}
	if code, _, header := get(t, s.URL+"/api/export/csv?type=nope", ""); code != 400 || header.Get("Content-Disposition") != "" {
		t.Errorf("bad export type: %d", code)
	}
	for _, path := range []string{"/api/ping/nope", "/api/traffic/nope", "/../main.go"} {
		if code, _, _ := get(t, s.URL+path, ""); code != 404 {
			t.Errorf("%s: %d", path, code)
		}
	}
}

func TestRejectsForeignHostAndOrigin(t *testing.T) {
	s, _ := server(t)
	if code, _, _ := get(t, s.URL+"/api/devices", "attacker.example"); code != 403 {
		t.Errorf("DNS rebinding: got %d", code)
	}
	ws := "ws" + strings.TrimPrefix(s.URL, "http") + "/ws"
	if _, _, err := websocket.DefaultDialer.Dial(ws, http.Header{"Origin": {"https://attacker.example"}}); err == nil {
		t.Error("cross-origin WebSocket was accepted")
	}
	conn, _, err := websocket.DefaultDialer.Dial(ws, http.Header{"Origin": {s.URL}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var message map[string]any
	if err := conn.ReadJSON(&message); err != nil || message["total_devices"] == nil {
		t.Fatalf("no live data: %v %v", err, message)
	}
}

// With -addr :8080 other computers may connect, but a web site must still not get
// in by pointing its own name at this machine (DNS rebinding).
func TestLANModeRefusesPublicNames(t *testing.T) {
	s := httptest.NewServer(New(storage.NewStore(), web.Files, false))
	defer s.Close()
	for host, want := range map[string]int{
		"":                      200,
		"192.168.1.5:8080":      200,
		"[fe80::1]:8080":        200,
		"localhost:8080":        200,
		"office-mac:8080":       200,
		"Office-Mac.local:8080": 200,
		"nas.home.arpa":         200,
		"nas.lan.":              200,
		"attacker.example:8080": 403,
		"local.attacker.com":    403,
		"192.168.1.5.nip.io":    403,
	} {
		if code, _, _ := get(t, s.URL+"/api/devices", host); code != want {
			t.Errorf("Host %q: got %d, want %d", host, code, want)
		}
	}
}
