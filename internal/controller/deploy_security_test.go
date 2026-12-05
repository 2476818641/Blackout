package controller

import (
	"encoding/json"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestWebSocketAdminSameOrigin(t *testing.T) {
	c := &Ctrl{adminToken: "admin", workerToken: "worker", nodes: map[string]*NodeInfo{}, wsClients: map[*WSClient]bool{}}
	srv := httptest.NewServer(c.routes())
	defer srv.Close()
	url := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws"
	for _, tc := range []struct {
		name, query, token, origin string
		status                     int
	}{
		{"legacy query", "?token=admin", "", srv.URL, 400},
		{"cross origin", "", "admin", "https://elsewhere.example", 403},
		{"worker", "", "worker", srv.URL, 0},
		{"admin", "", "admin", srv.URL, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			headers := map[string][]string{"Origin": {tc.origin}}
			conn, resp, err := websocket.DefaultDialer.Dial(url+tc.query, headers)
			if tc.status != 0 {
				if conn != nil {
					conn.Close()
				}
				if err == nil || resp == nil || resp.StatusCode != tc.status {
					t.Fatalf("expected HTTP %d, got response %v and error %v", tc.status, resp, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if err := conn.WriteMessage(websocket.TextMessage, []byte(tc.token)); err != nil {
				t.Fatal(err)
			}
			var msg struct{ Type string }
			err = conn.ReadJSON(&msg)
			if tc.name == "worker" {
				if !websocket.IsCloseError(err, websocket.ClosePolicyViolation) {
					t.Fatalf("worker received data or unexpected error: %v", err)
				}
				return
			}
			if err != nil || msg.Type != "nodes" {
				t.Fatalf("admin did not receive initial state: %v, %v", msg, err)
			}
		})
	}
}

func TestDeployDomainValidation(t *testing.T) {
	for _, tc := range []struct {
		domain string
		valid  bool
	}{
		{"node.example.com", true}, {"a-b.example.com", true},
		{"http://example.com", false}, {"example.com:9090", false},
		{"-bad.example.com", false}, {"127.0.0.1", false},
	} {
		if got := validDeployDomain(tc.domain) && net.ParseIP(tc.domain) == nil; got != tc.valid {
			t.Errorf("domain %q: valid=%v", tc.domain, got)
		}
	}
	pub := net.ParseIP("198.51.100.10")
	if err := matchDeployIPs([]net.IPAddr{{IP: pub}}, pub); err != nil {
		t.Fatal(err)
	}
	if err := matchDeployIPs([]net.IPAddr{{IP: pub}, {IP: net.ParseIP("198.51.100.11")}}, pub); err == nil {
		t.Fatal("mixed DNS records must not pass")
	}
}

func TestDeployCommandRejectsStaleDomain(t *testing.T) {
	c := &Ctrl{deployStorageURL: "https://example.com/worker", deployDomain: "127.0.0.1", adminToken: "admin"}
	req := httptest.NewRequest("GET", "/api/deploy/command", nil)
	resp := httptest.NewRecorder()
	c.handleDeployCommand(resp, req)
	var result map[string]string
	if err := json.Unmarshal(resp.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result["command"] != "" || result["error"] == "" {
		t.Fatalf("invalid domain generated command: %v", result)
	}
}
