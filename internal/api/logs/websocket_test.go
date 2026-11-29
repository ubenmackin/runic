package logs

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"runic/internal/auth"
	"runic/internal/models"
	"runic/internal/store"
	"runic/internal/testutil"
)

// TestWebSocketCheckOriginRejectsCrossSchemeAndPort proves the log-stream
// handshake accepts only the exact scheme+host+port origin, or no Origin at all
// from non-browser clients. A same-site page on another scheme, port, or
// sibling subdomain must not be able to read live firewall logs through the
// victim's session cookie.
func TestWebSocketCheckOriginRejectsCrossSchemeAndPort(t *testing.T) {
	tests := []struct {
		name   string
		host   string
		origin string
		https  bool
		want   bool
	}{
		{name: "missing origin allowed for non-browser clients", host: "runic.home.lan:60443", https: true, want: true},
		{name: "same origin allowed", host: "runic.home.lan:60443", origin: "https://runic.home.lan:60443", https: true, want: true},
		{name: "cross-scheme origin rejected", host: "runic.home.lan:60443", origin: "http://runic.home.lan:60443", https: true, want: false},
		{name: "cross-port origin rejected", host: "runic.home.lan:60443", origin: "https://runic.home.lan:3000", https: true, want: false},
		{name: "sibling subdomain origin rejected", host: "runic.home.lan:60443", origin: "https://evil.home.lan:60443", https: true, want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/logs/stream", nil)
			if tt.https {
				req.TLS = &tls.ConnectionState{}
			}
			req.Host = tt.host
			if tt.origin != "" {
				req.Header.Set("Origin", tt.origin)
			}
			if got := upgrader.CheckOrigin(req); got != tt.want {
				t.Errorf("CheckOrigin() = %v, want %v", got, tt.want)
			}
		})
	}
}

// =============================================================================
// Hub Tests
// =============================================================================

func TestNewHub(t *testing.T) {
	hub := NewHub()

	if hub == nil {
		t.Fatal("expected hub to not be nil")
	}

	if hub.clients == nil {
		t.Error("expected clients map to be initialized")
	}

	if hub.broadcast == nil {
		t.Error("expected broadcast channel to be initialized")
	}

	if hub.register == nil {
		t.Error("expected register channel to be initialized")
	}

	if hub.unregister == nil {
		t.Error("expected unregister channel to be initialized")
	}
}

func TestHub_Broadcast(t *testing.T) {
	hub := NewHub()
	client := &Client{
		hub:          hub,
		send:         make(chan []byte, 256),
		filter:       LogFilter{}, // Empty filter accepts all
		filterPeerID: -1,
	}

	// Manually register client (bypass channel)
	hub.mu.Lock()
	hub.clients[client] = true
	hub.mu.Unlock()

	event := &models.LogEvent{
		ID:           1,
		PeerID:       1,
		PeerHostname: "test-peer",
		Action:       "ACCEPT",
		SrcIP:        "192.168.1.100",
		DstIP:        "10.0.0.1",
		DstPort:      22,
		Protocol:     "tcp",
		Timestamp:    time.Now(),
	}

	hub.Broadcast(event)

	// Wait for message to be sent
	select {
	case msg := <-client.send:
		var received models.LogEvent
		if err := json.Unmarshal(msg, &received); err != nil {
			t.Fatalf("failed to unmarshal message: %v", err)
		}
		if received.ID != event.ID {
			t.Errorf("expected ID=%d, got %d", event.ID, received.ID)
		}
	case <-time.After(500 * time.Millisecond):
		t.Error("timeout waiting for broadcast message")
	}
}

func TestHub_Broadcast_WithFilter(t *testing.T) {
	hub := NewHub()
	client := &Client{
		hub:  hub,
		send: make(chan []byte, 256),
		filter: LogFilter{
			PeerID: "1", // Only receive logs for peer 1
		},
		filterPeerID: 1,
	}

	// Manually register client
	hub.mu.Lock()
	hub.clients[client] = true
	hub.mu.Unlock()

	// Broadcast event for different peer - should not be received
	event := &models.LogEvent{
		ID:        1,
		PeerID:    2, // Different peer
		Action:    "ACCEPT",
		Timestamp: time.Now(),
	}

	hub.Broadcast(event)

	// Should not receive any message
	select {
	case <-client.send:
		t.Error("expected no message for filtered peer")
	case <-time.After(100 * time.Millisecond):
		// This is expected - no message should be sent
	}
}

func TestHub_Broadcast_MultipleClients(t *testing.T) {
	hub := NewHub()

	client1 := &Client{
		hub:  hub,
		send: make(chan []byte, 256),
		filter: LogFilter{
			PeerID: "10",
		},
		filterPeerID: 10,
	}
	client2 := &Client{
		hub:  hub,
		send: make(chan []byte, 256),
		filter: LogFilter{
			PeerID: "20",
		},
		filterPeerID: 20,
	}

	// Register both clients
	hub.mu.Lock()
	hub.clients[client1] = true
	hub.clients[client2] = true
	hub.mu.Unlock()

	// Broadcast to peer 10 - only client1 should receive
	event := &models.LogEvent{
		ID:        1,
		PeerID:    10,
		Action:    "ACCEPT",
		Timestamp: time.Now(),
	}

	hub.Broadcast(event)

	// client1 should receive
	select {
	case <-client1.send:
	case <-time.After(100 * time.Millisecond):
		t.Error("expected client1 to receive message")
	}

	// client2 should not receive
	select {
	case <-client2.send:
		t.Error("expected client2 to NOT receive message")
	case <-time.After(100 * time.Millisecond):
		// Expected
	}
}

func TestHub_Broadcast_EmptyClients(t *testing.T) {
	hub := NewHub()

	// Broadcast with no clients - should not panic
	event := &models.LogEvent{
		ID:        1,
		PeerID:    1,
		Action:    "ACCEPT",
		Timestamp: time.Now(),
	}

	// Should not panic
	hub.Broadcast(event)
}

func TestHub_Run(t *testing.T) {
	hub := NewHub()
	ctx, cancel := context.WithCancel(context.Background())

	var wg sync.WaitGroup
	wg.Add(1)

	go func() {
		defer wg.Done()
		hub.Run(ctx)
	}()

	// Register a client
	client := &Client{
		hub:          hub,
		send:         make(chan []byte, 256),
		filterPeerID: -1,
	}
	hub.register <- client

	// Wait for registration
	time.Sleep(10 * time.Millisecond)

	hub.mu.RLock()
	_, ok := hub.clients[client]
	hub.mu.RUnlock()
	if !ok {
		t.Error("expected client to be registered")
	}

	// Unregister the client
	hub.unregister <- client
	time.Sleep(10 * time.Millisecond)

	hub.mu.RLock()
	_, ok = hub.clients[client]
	hub.mu.RUnlock()
	if ok {
		t.Error("expected client to be unregistered")
	}

	// Cancel context to stop hub
	cancel()
	time.Sleep(10 * time.Millisecond)
	wg.Wait()
}

func TestHub_Run_Broadcast(t *testing.T) {
	hub := NewHub()
	ctx, cancel := context.WithCancel(context.Background())

	var wg sync.WaitGroup
	wg.Add(1)

	go func() {
		defer wg.Done()
		hub.Run(ctx)
	}()

	// Register a client with empty filter
	client := &Client{
		hub:          hub,
		send:         make(chan []byte, 256),
		filter:       LogFilter{},
		filterPeerID: -1,
	}
	hub.register <- client

	// Wait for registration
	time.Sleep(10 * time.Millisecond)

	// Broadcast via channel
	msg := []byte(`{"test": "message"}`)
	hub.broadcast <- msg

	// Wait for message
	select {
	case received := <-client.send:
		if string(received) != string(msg) {
			t.Errorf("expected %s, got %s", msg, received)
		}
	case <-time.After(500 * time.Millisecond):
		t.Error("timeout waiting for broadcast message")
	}

	// Cleanup
	cancel()
	time.Sleep(10 * time.Millisecond)
	wg.Wait()
}

func TestHub_Run_ContextCancellation(t *testing.T) {
	hub := NewHub()
	ctx, cancel := context.WithCancel(context.Background())

	var wg sync.WaitGroup
	wg.Add(1)

	go func() {
		defer wg.Done()
		hub.Run(ctx)
	}()

	// Cancel immediately to stop
	cancel()
	wg.Wait()
}

// TestHub_Broadcast_RevokedClientNoDelivery proves a stream whose credential
// revalidation fails stops receiving events and is evicted from the hub.
func TestHub_Broadcast_RevokedClientNoDelivery(t *testing.T) {
	hub := NewHub()
	var allowed atomic.Bool
	allowed.Store(true)
	client := &Client{
		hub:          hub,
		send:         make(chan []byte, 8),
		filterPeerID: -1,
		revalidate:   func(context.Context) bool { return allowed.Load() },
	}
	hub.mu.Lock()
	hub.clients[client] = true
	hub.mu.Unlock()

	hub.Broadcast(&models.LogEvent{ID: 1, PeerID: 1, Action: "ACCEPT", Timestamp: time.Now()})
	select {
	case msg := <-client.send:
		var received models.LogEvent
		if err := json.Unmarshal(msg, &received); err != nil || received.ID != 1 {
			t.Fatalf("expected the authorized event, got %s", msg)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("authorized client did not receive the event")
	}

	allowed.Store(false)
	// Force the cached revalidation result to be discarded so the revoked
	// credential is checked immediately.
	client.authMu.Lock()
	client.authCheckedAt = time.Time{}
	client.authMu.Unlock()

	hub.Broadcast(&models.LogEvent{ID: 2, PeerID: 1, Action: "ACCEPT", Timestamp: time.Now()})

	select {
	case msg, ok := <-client.send:
		if ok {
			var received models.LogEvent
			if err := json.Unmarshal(msg, &received); err == nil && received.ID == 2 {
				t.Fatal("revoked client received an event after revalidation failed")
			}
		}
	case <-time.After(200 * time.Millisecond):
		// No event is expected; eviction may already have closed the channel.
	}

	hub.mu.RLock()
	_, registered := hub.clients[client]
	hub.mu.RUnlock()
	if registered {
		t.Fatal("expected the revoked client to be evicted from the hub")
	}
}

// TestLogsStreamClosesAfterRevocation is the connect -> revoke -> no-delivery
// integration test: a real WebSocket client receives an event, the access
// token's jti is revoked, and a subsequent broadcast must not reach it.
func TestLogsStreamClosesAfterRevocation(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	useTestSigningKey(t)
	tokenStore := store.NewTokenStore(db)
	auth.SetTokenStore(tokenStore)
	t.Cleanup(func() { auth.SetTokenStore(nil) })

	token, err := auth.GenerateToken("stream-user", "viewer", auth.TokenTypeAccess, time.Hour)
	if err != nil {
		t.Fatalf("generate access token: %v", err)
	}
	claims, err := auth.ValidateToken(token)
	if err != nil || claims == nil {
		t.Fatalf("validate access token: %v", err)
	}

	hub := NewHub()
	hubCtx, hubCancel := context.WithCancel(context.Background())
	defer hubCancel()
	go hub.Run(hubCtx)

	server := httptest.NewServer(MakeLogsStreamHandler(hub, tokenStore))
	defer server.Close()

	header := http.Header{}
	header.Set("Cookie", "runic_access_token="+token)
	wsURL := "ws" + strings.TrimPrefix(server.URL, "http")
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, header)
	if err != nil {
		t.Fatalf("dial logs stream: %v", err)
	}
	defer func() { _ = conn.Close() }()

	// Wait for the hub to register the upgraded client.
	deadline := time.Now().Add(2 * time.Second)
	for {
		hub.mu.RLock()
		registered := len(hub.clients)
		hub.mu.RUnlock()
		if registered > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("log stream was not registered")
		}
		time.Sleep(5 * time.Millisecond)
	}

	hub.Broadcast(&models.LogEvent{ID: 1, PeerID: 1, Action: "ACCEPT", Timestamp: time.Now()})
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	_, payload, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("read authorized event: %v", err)
	}
	var received models.LogEvent
	if err := json.Unmarshal(payload, &received); err != nil || received.ID != 1 {
		t.Fatalf("unexpected first event: %s", payload)
	}

	if err := tokenStore.RevokeToken(context.Background(), claims.UniqueID, claims.ExpiresAt.Time, "access"); err != nil {
		t.Fatalf("revoke access token: %v", err)
	}

	// Discard the cached revalidation result on the connected client so the
	// next broadcast performs the revocation check immediately.
	hub.mu.RLock()
	for client := range hub.clients {
		client.authMu.Lock()
		client.authCheckedAt = time.Time{}
		client.authMu.Unlock()
	}
	hub.mu.RUnlock()

	hub.Broadcast(&models.LogEvent{ID: 2, PeerID: 1, Action: "ACCEPT", Timestamp: time.Now()})
	if err := conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	_, payload, err = conn.ReadMessage()
	if err == nil {
		var leaked models.LogEvent
		if decodeErr := json.Unmarshal(payload, &leaked); decodeErr == nil && leaked.ID == 2 {
			t.Fatal("revoked stream received an event after token revocation")
		}
	}
}

// =============================================================================
// Client matchesFilter Tests
// =============================================================================

func TestClient_MatchesFilter(t *testing.T) {
	tests := []struct {
		name     string
		filter   LogFilter
		event    *models.LogEvent
		expected bool
	}{
		{
			name:   "empty filter matches all",
			filter: LogFilter{},
			event: &models.LogEvent{
				PeerID:  10,
				Action:  "ACCEPT",
				SrcIP:   "192.168.1.1",
				DstPort: 22,
			},
			expected: true,
		},
		{
			name: "peer_id filter matches",
			filter: LogFilter{
				PeerID: "10",
			},
			event: &models.LogEvent{
				PeerID: 10,
			},
			expected: true,
		},
		{
			name: "peer_id filter does not match",
			filter: LogFilter{
				PeerID: "10",
			},
			event: &models.LogEvent{
				PeerID: 20,
			},
			expected: false,
		},
		{
			name: "action filter matches",
			filter: LogFilter{
				Action: "ACCEPT",
			},
			event: &models.LogEvent{
				Action: "ACCEPT",
			},
			expected: true,
		},
		{
			name: "action filter does not match",
			filter: LogFilter{
				Action: "ACCEPT",
			},
			event: &models.LogEvent{
				Action: "DROP",
			},
			expected: false,
		},
		{
			name: "src_ip filter matches",
			filter: LogFilter{
				SrcIP: "192.168.1.1",
			},
			event: &models.LogEvent{
				SrcIP: "192.168.1.1",
			},
			expected: true,
		},
		{
			name: "src_ip filter does not match",
			filter: LogFilter{
				SrcIP: "192.168.1.1",
			},
			event: &models.LogEvent{
				SrcIP: "192.168.1.2",
			},
			expected: false,
		},
		{
			name: "dst_port filter matches",
			filter: LogFilter{
				DstPort: 22,
			},
			event: &models.LogEvent{
				DstPort: 22,
			},
			expected: true,
		},
		{
			name: "dst_port filter does not match",
			filter: LogFilter{
				DstPort: 22,
			},
			event: &models.LogEvent{
				DstPort: 80,
			},
			expected: false,
		},
		{
			name: "dst_port 0 matches any",
			filter: LogFilter{
				DstPort: 0, // Default - matches any
			},
			event: &models.LogEvent{
				DstPort: 22,
			},
			expected: true,
		},
		{
			name: "multiple filters all match",
			filter: LogFilter{
				PeerID:  "10",
				Action:  "ACCEPT",
				SrcIP:   "192.168.1.1",
				DstPort: 22,
			},
			event: &models.LogEvent{
				PeerID:  10,
				Action:  "ACCEPT",
				SrcIP:   "192.168.1.1",
				DstPort: 22,
			},
			expected: true,
		},
		{
			name: "multiple filters one fails",
			filter: LogFilter{
				PeerID: "10",
				Action: "ACCEPT",
			},
			event: &models.LogEvent{
				PeerID: 10,
				Action: "DROP",
			},
			expected: false,
		},
		{
			name: "peer_id empty matches any",
			filter: LogFilter{
				PeerID: "",
			},
			event: &models.LogEvent{
				PeerID: 99,
			},
			expected: true,
		},
		{
			name: "action empty matches any",
			filter: LogFilter{
				Action: "",
			},
			event: &models.LogEvent{
				Action: "any-action",
			},
			expected: true,
		},
		{
			name: "src_ip empty matches any",
			filter: LogFilter{
				SrcIP: "",
			},
			event: &models.LogEvent{
				SrcIP: "any-ip",
			},
			expected: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := &Client{
				filter:       tt.filter,
				filterPeerID: -1,
			}
			// If filter has a PeerID string, try to parse it as int for filterPeerID
			if tt.filter.PeerID != "" {
				// Parse PeerID string to int for the filterPeerID optimization
				var pid int
				if _, err := fmt.Sscanf(tt.filter.PeerID, "%d", &pid); err == nil {
					client.filterPeerID = pid
				}
			}
			result := client.matchesFilter(tt.event)
			if result != tt.expected {
				t.Errorf("expected %v, got %v", tt.expected, result)
			}
		})
	}
}

// =============================================================================
// LogFilter Tests
// =============================================================================

func TestLogFilter_Struct(t *testing.T) {
	filter := LogFilter{
		PeerID:  "10",
		Action:  "ACCEPT",
		SrcIP:   "192.168.1.1",
		DstPort: 22,
	}

	if filter.PeerID != "10" {
		t.Errorf("expected PeerID='10', got '%s'", filter.PeerID)
	}
	if filter.Action != "ACCEPT" {
		t.Errorf("expected Action='ACCEPT', got '%s'", filter.Action)
	}
	if filter.SrcIP != "192.168.1.1" {
		t.Errorf("expected SrcIP='192.168.1.1', got '%s'", filter.SrcIP)
	}
	if filter.DstPort != 22 {
		t.Errorf("expected DstPort=22, got %d", filter.DstPort)
	}
}

func TestLogFilter_ZeroValue(t *testing.T) {
	var filter LogFilter

	// Zero value filter should match everything
	event := &models.LogEvent{
		PeerID:  42,
		Action:  "any",
		SrcIP:   "any",
		DstPort: 0,
	}

	client := &Client{
		filter:       filter,
		filterPeerID: -1,
	}

	if !client.matchesFilter(event) {
		t.Error("expected zero-value filter to match any event")
	}
}
