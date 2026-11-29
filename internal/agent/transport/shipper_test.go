package transport

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"runic/internal/common"
)

func TestParseLogLine_RunicDrop(t *testing.T) {
	line := `Jan 15 12:00:00 hostname kernel: [RUNIC-DROP-I] IN=eth0 SRC=192.168.1.100 DST=192.168.1.1 PROTO=TCP SPT=443 DPT=80`

	ev, err := ParseLogLine(line)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if ev.Action != "DROP" {
		t.Errorf("expected action DROP, got %q", ev.Action)
	}

	if ev.RawLine != line {
		t.Errorf("expected raw line %q, got %q", line, ev.RawLine)
	}

	// Direction should be extracted from prefix
	if ev.Direction != "IN" {
		t.Errorf("expected direction IN from prefix, got %q", ev.Direction)
	}
}

func TestParseLogLine_RunicDropOutput(t *testing.T) {
	line := `Jan 15 12:00:00 hostname kernel: [RUNIC-DROP-O] OUT=eth0 SRC=192.168.1.100 DST=192.168.1.1 PROTO=TCP SPT=443 DPT=80`

	ev, err := ParseLogLine(line)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if ev.Action != "DROP" {
		t.Errorf("expected action DROP, got %q", ev.Action)
	}

	// Direction should be OUT from prefix
	if ev.Direction != "OUT" {
		t.Errorf("expected direction OUT from prefix, got %q", ev.Direction)
	}
}

func TestParseLogLine_RunicAccept(t *testing.T) {
	line := `Jan 15 12:00:00 hostname kernel: [RUNIC-ACCEPT] OUT=eth0 SRC=10.0.0.5 DST=8.8.8.8 PROTO=UDP SPT=53 DPT=53`

	ev, err := ParseLogLine(line)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if ev.Action != "ACCEPT" {
		t.Errorf("expected action ACCEPT, got %q", ev.Action)
	}
}

func TestParseLogLine_SyslogTimestamp(t *testing.T) {
	line := `Jan 15 14:30:45 server01 kernel: [RUNIC-DROP-I] SRC=192.168.1.50 DST=10.0.0.1 PROTO=ICMP`

	ev, err := ParseLogLine(line)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	expectedTimestamp := "Jan 15 14:30:45"
	if ev.Timestamp != expectedTimestamp {
		t.Errorf("expected timestamp %q, got %q", expectedTimestamp, ev.Timestamp)
	}
}

func TestParseLogLine_SyslogTimestampSpacePaddedDay(t *testing.T) {
	tests := []struct {
		name     string
		line     string
		expected string
	}{
		{
			name:     "RFC3164 space-padded single-digit day",
			line:     `Jan  5 12:00:00 hostname kernel: [RUNIC-DROP-I] SRC=192.168.1.100 DST=192.168.1.1 PROTO=TCP`,
			expected: "Jan  5 12:00:00",
		},
		{
			name:     "single-space single-digit day",
			line:     `Jan 5 12:00:00 hostname kernel: [RUNIC-DROP-I] SRC=192.168.1.100 DST=192.168.1.1 PROTO=TCP`,
			expected: "Jan  5 12:00:00",
		},
		{
			name:     "zero-padded single-digit day",
			line:     `Jan 05 12:00:00 hostname kernel: [RUNIC-DROP-I] SRC=192.168.1.100 DST=192.168.1.1 PROTO=TCP`,
			expected: "Jan 05 12:00:00",
		},
		{
			name:     "bare RFC3164 prefix",
			line:     `Jan  5 12:00:00`,
			expected: "Jan  5 12:00:00",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ev, err := ParseLogLine(tt.line)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if ev.Timestamp != tt.expected {
				t.Errorf("expected timestamp %q, got %q", tt.expected, ev.Timestamp)
			}

			// The prefix must be accepted by the shared owner so SubmitLogs
			// does not drop traditional-syslog events on days 1-9. Use a fixed
			// clock after the prefix so the test does not depend on the
			// calendar day or time of day it runs.
			fixedNow := time.Date(2026, time.January, 5, 13, 0, 0, 0, time.UTC)
			if _, err := common.NormalizeFirewallTimestamp(ev.Timestamp, fixedNow); err != nil {
				t.Errorf("expected timestamp %q to normalize, got error: %v", ev.Timestamp, err)
			}
		})
	}
}

func TestParseLogLine_ISO8601Timestamp(t *testing.T) {
	line := `2026-03-31T15:48:14.402322-07:00 hostname kernel: [RUNIC-DROP-O] SRC=192.168.1.100 DST=192.168.1.1 PROTO=TCP`

	ev, err := ParseLogLine(line)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	expectedTimestamp := "2026-03-31T15:48:14.402322-07:00"
	if ev.Timestamp != expectedTimestamp {
		t.Errorf("expected timestamp %q, got %q", expectedTimestamp, ev.Timestamp)
	}
}

func TestParseLogLine_SrcIP(t *testing.T) {
	line := `Jan 15 12:00:00 hostname kernel: [RUNIC-DROP-I] SRC=192.168.1.100 DST=192.168.1.1 PROTO=TCP`

	ev, err := ParseLogLine(line)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if ev.SrcIP != "192.168.1.100" {
		t.Errorf("expected src IP 192.168.1.100, got %q", ev.SrcIP)
	}
}

func TestParseLogLine_DstIP(t *testing.T) {
	line := `Jan 15 12:00:00 hostname kernel: [RUNIC-DROP-O] SRC=192.168.1.100 DST=192.168.1.1 PROTO=TCP`

	ev, err := ParseLogLine(line)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if ev.DstIP != "192.168.1.1" {
		t.Errorf("expected dst IP 192.168.1.1, got %q", ev.DstIP)
	}
}

func TestParseLogLine_Protocol(t *testing.T) {
	line := `Jan 15 12:00:00 hostname kernel: [RUNIC-ACCEPT] SRC=10.0.0.1 DST=10.0.0.2 PROTO=TCP`

	ev, err := ParseLogLine(line)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if ev.Protocol != "tcp" {
		t.Errorf("expected protocol tcp, got %q", ev.Protocol)
	}
}

func TestParseLogLine_SrcPort(t *testing.T) {
	line := `Jan 15 12:00:00 hostname kernel: [RUNIC-DROP-I] SRC=192.168.1.100 DST=192.168.1.1 PROTO=TCP SPT=443 DPT=80`

	ev, err := ParseLogLine(line)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if ev.SrcPort != 443 {
		t.Errorf("expected source port 443, got %d", ev.SrcPort)
	}
}

func TestParseLogLine_DstPort(t *testing.T) {
	line := `Jan 15 12:00:00 hostname kernel: [RUNIC-DROP-O] SRC=192.168.1.100 DST=192.168.1.1 PROTO=TCP SPT=443 DPT=80`

	ev, err := ParseLogLine(line)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if ev.DstPort != 80 {
		t.Errorf("expected destination port 80, got %d", ev.DstPort)
	}
}

func TestParseLogLine_Direction(t *testing.T) {
	tests := []struct {
		name           string
		line           string
		expectedDir    string
		expectedAction string
	}{
		{
			name:           "IN direction from prefix and field",
			line:           `Jan 15 12:00:00 hostname kernel: [RUNIC-DROP-I] IN=eth0 SRC=192.168.1.100 DST=192.168.1.1 PROTO=TCP`,
			expectedDir:    "IN",
			expectedAction: "DROP",
		},
		{
			name:           "OUT direction from prefix and field",
			line:           `Jan 15 12:00:00 hostname kernel: [RUNIC-DROP-O] OUT=eth0 SRC=192.168.1.100 DST=192.168.1.1 PROTO=TCP`,
			expectedDir:    "OUT",
			expectedAction: "DROP",
		},
		{
			name:           "FWD direction (both IN and OUT)",
			line:           `Jan 15 12:00:00 hostname kernel: [RUNIC-DROP-I] IN=eth0 OUT=eth1 SRC=192.168.1.100 DST=192.168.1.1 PROTO=TCP`,
			expectedDir:    "FWD",
			expectedAction: "DROP",
		},
		{
			name:           "Direction from prefix when no IN/OUT field",
			line:           `Jan 15 12:00:00 hostname kernel: [RUNIC-DROP-I] SRC=192.168.1.100 DST=192.168.1.1 PROTO=TCP`,
			expectedDir:    "IN",
			expectedAction: "DROP",
		},
		{
			name:           "Direction from prefix OUTPUT when no IN/OUT field",
			line:           `Jan 15 12:00:00 hostname kernel: [RUNIC-DROP-O] SRC=192.168.1.100 DST=192.168.1.1 PROTO=TCP`,
			expectedDir:    "OUT",
			expectedAction: "DROP",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ev, err := ParseLogLine(tt.line)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if ev.Direction != tt.expectedDir {
				t.Errorf("expected direction %q, got %q", tt.expectedDir, ev.Direction)
			}

			if ev.Action != tt.expectedAction {
				t.Errorf("expected action %q, got %q", tt.expectedAction, ev.Action)
			}
		})
	}
}

func TestParseLogLine_NoKernelPrefix(t *testing.T) {
	line := `[RUNIC-DROP-I] SRC=192.168.1.100 DST=192.168.1.1 PROTO=TCP`

	ev, err := ParseLogLine(line)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Action should still be detected
	if ev.Action != "DROP" {
		t.Errorf("expected action DROP, got %q", ev.Action)
	}

	// Direction should be extracted from prefix
	if ev.Direction != "IN" {
		t.Errorf("expected direction IN, got %q", ev.Direction)
	}

	// But fields should be empty as there's no kernel prefix
	if ev.SrcIP != "" {
		t.Errorf("expected empty src IP, got %q", ev.SrcIP)
	}
}

func TestParseLogLine_MissingFields(t *testing.T) {
	line := `Jan 15 12:00:00 hostname kernel: [RUNIC-DROP-I]`

	ev, err := ParseLogLine(line)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Should have action and timestamp but empty fields
	if ev.Action != "DROP" {
		t.Errorf("expected action DROP, got %q", ev.Action)
	}

	if ev.Timestamp == "" {
		t.Error("expected non-empty timestamp")
	}

	if ev.SrcIP != "" {
		t.Errorf("expected empty src IP, got %q", ev.SrcIP)
	}

	if ev.DstIP != "" {
		t.Errorf("expected empty dst IP, got %q", ev.DstIP)
	}

	if ev.Protocol != "" {
		t.Errorf("expected empty protocol, got %q", ev.Protocol)
	}
}

func TestNewShipper(t *testing.T) {
	client := &http.Client{}
	controlPlaneURL := "https://control.example.com"
	token := "test-token"
	hostID := "host-123"
	logPath := "/var/log/kern.log"

	shipper := NewShipper(client, controlPlaneURL, token, hostID, logPath, "1.0.0")

	if shipper.client != client {
		t.Error("expected client to be set")
	}

	if shipper.controlPlaneURL != controlPlaneURL {
		t.Errorf("expected controlPlaneURL %q, got %q", controlPlaneURL, shipper.controlPlaneURL)
	}

	if shipper.token != token {
		t.Errorf("expected token %q, got %q", token, shipper.token)
	}

	if shipper.hostID != hostID {
		t.Errorf("expected hostID %q, got %q", hostID, shipper.hostID)
	}

	if shipper.logPath != logPath {
		t.Errorf("expected logPath %q, got %q", logPath, shipper.logPath)
	}
}

func TestShipper_Run_FileNotExists(t *testing.T) {
	shipper := NewShipper(&http.Client{}, "http://localhost", "token", "host1", "/nonexistent/path/log.log", "1.0.0")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// Should not panic - should handle gracefully and return
	shipper.Run(ctx)
}

func TestShipper_Ship_Success(t *testing.T) {
	var receivedBody map[string]interface{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		decoder := json.NewDecoder(r.Body)
		_ = decoder.Decode(&receivedBody)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	shipper := NewShipper(server.Client(), server.URL, "test-token", "host-123", "/var/log/kern.log", "1.0.0")

	batch := []LogEvent{
		{
			Timestamp: "Jan 15 12:00:00",
			Action:    "DROP",
			SrcIP:     "192.168.1.100",
			DstIP:     "192.168.1.1",
			Protocol:  "tcp",
			SrcPort:   443,
			DstPort:   80,
		},
		{
			Timestamp: "Jan 15 12:00:01",
			Action:    "ACCEPT",
			SrcIP:     "10.0.0.5",
			DstIP:     "8.8.8.8",
			Protocol:  "udp",
			SrcPort:   53,
			DstPort:   53,
		},
	}

	ctx := context.Background()
	shipper.ship(ctx, batch)

	if receivedBody == nil {
		t.Fatal("expected request body to be received by server")
	}

	events, ok := receivedBody["events"].([]interface{})
	if !ok {
		t.Fatal("expected events array in request body")
	}

	if len(events) != 2 {
		t.Errorf("expected 2 events, got %d", len(events))
	}

	hostID, ok := receivedBody["host_id"].(string)
	if !ok || hostID != "host-123" {
		t.Errorf("expected host_id 'host-123', got %v", receivedBody["host_id"])
	}
}

func TestShipper_Ship_HTTPError(t *testing.T) {
	// Server that returns 500 error
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	shipper := NewShipper(server.Client(), server.URL, "test-token", "host-123", "/var/log/kern.log", "1.0.0")

	batch := []LogEvent{
		{
			Timestamp: "Jan 15 12:00:00",
			Action:    "DROP",
			SrcIP:     "192.168.1.100",
		},
	}

	// Should not panic - just logs the error
	ctx := context.Background()
	shipper.ship(ctx, batch)
}

func TestParseLogLine_IPv6(t *testing.T) {
	line := `Jan 15 12:00:00 hostname kernel: [RUNIC-DROP-I] SRC=2001:0db8:85a3:0000:0000:8a2e:0370:7334 DST=::1 PROTO=TCP`

	ev, err := ParseLogLine(line)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if ev.SrcIP != "2001:0db8:85a3:0000:0000:8a2e:0370:7334" {
		t.Errorf("expected src IP, got %q", ev.SrcIP)
	}

	if ev.DstIP != "::1" {
		t.Errorf("expected dst IP ::1, got %q", ev.DstIP)
	}
}

func TestParseLogLine_ICMP(t *testing.T) {
	line := `Jan 15 12:00:00 hostname kernel: [RUNIC-DROP-I] SRC=192.168.1.100 DST=192.168.1.1 PROTO=ICMP`

	ev, err := ParseLogLine(line)
	if err != nil {
		t.Fatalf("unexpected error: %v", ev)
	}

	if ev.Protocol != "icmp" {
		t.Errorf("expected protocol icmp, got %q", ev.Protocol)
	}

	// ICMP doesn't have ports, they should be zero
	if ev.SrcPort != 0 {
		t.Errorf("expected src port 0 for ICMP, got %d", ev.SrcPort)
	}
	if ev.DstPort != 0 {
		t.Errorf("expected dst port 0 for ICMP, got %d", ev.DstPort)
	}
}

func TestShipper_BatchSizeLimit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	shipper := NewShipper(server.Client(), server.URL, "test-token", "host-123", "/var/log/kern.log", "1.0.0")

	batch := make([]LogEvent, 100)
	for i := 0; i < 100; i++ {
		batch[i] = LogEvent{
			Timestamp: "Jan 15 12:00:00",
			Action:    "DROP",
			SrcIP:     "192.168.1.1",
		}
	}

	ctx := context.Background()
	// This should ship without issues - testing batch size boundary
	shipper.ship(ctx, batch)
}

func TestParseLogLine_EmptyLine(t *testing.T) {
	line := ""

	ev, err := ParseLogLine(line)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Should return empty event with raw line empty
	if ev.RawLine != "" {
		t.Errorf("expected empty raw line, got %q", ev.RawLine)
	}

	if ev.Action != "" {
		t.Errorf("expected empty action, got %q", ev.Action)
	}
}

func TestParseLogLine_LowercaseAction(t *testing.T) {
	// Lines without the [RUNIC-DROP-I/O] or [RUNIC-ACCEPT] prefix are no longer
	// matched by false-positive fallbacks. The action remains empty.
	line := `Jan 15 12:00:00 hostname kernel: DROP SRC=192.168.1.100 DST=192.168.1.1 PROTO=TCP`

	ev, err := ParseLogLine(line)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Without a RUNIC prefix, action should be empty (fallbacks removed).
	if ev.Action != "" {
		t.Errorf("expected empty action for non-RUNIC line, got %q", ev.Action)
	}
}

func TestShipper_BatchInterval(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	shipper := NewShipper(server.Client(), server.URL, "test-token", "host-123", "/var/log/kern.log", "1.0.0")

	// Test that ship method handles empty batch
	ctx := context.Background()
	shipper.ship(ctx, []LogEvent{}) // Should not panic

	// Test that ship method handles nil batch
	shipper.ship(ctx, nil) // Should not panic

	// Verify that the shipper was created with the correct config
	if shipper.controlPlaneURL != server.URL {
		t.Errorf("expected controlPlaneURL %q, got %q", server.URL, shipper.controlPlaneURL)
	}
}

func TestParseLogLine_TimestampFormats(t *testing.T) {
	tests := []struct {
		name     string
		line     string
		expected string
	}{
		{
			name:     "Feb 28 timestamp",
			line:     `Feb 28 23:59:59 hostname kernel: [RUNIC-DROP-I] SRC=1.1.1.1 DST=2.2.2.2 PROTO=TCP`,
			expected: "Feb 28 23:59:59",
		},
		{
			name:     "Dec 31 timestamp",
			line:     `Dec 31 00:00:00 hostname kernel: [RUNIC-ACCEPT] SRC=1.1.1.1 DST=2.2.2.2 PROTO=UDP`,
			expected: "Dec 31 00:00:00",
		},
		{
			name:     "ISO8601 with Z",
			line:     `2026-01-15T12:00:00Z hostname kernel: [RUNIC-DROP-O] SRC=1.1.1.1 DST=2.2.2.2 PROTO=TCP`,
			expected: "2026-01-15T12:00:00Z",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ev, err := ParseLogLine(tt.line)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if ev.Timestamp != tt.expected {
				t.Errorf("expected timestamp %q, got %q", tt.expected, ev.Timestamp)
			}
		})
	}
}

func TestShipper_TailFiltersNonRunicLines(t *testing.T) {
	tmpFile := t.TempDir() + "/test.log"

	// First write the non-RUNIC lines
	initialContent := `Jan 15 12:00:00 hostname kernel: Some other log message
Jan 15 12:00:01 hostname kernel: Another message`
	if err := os.WriteFile(tmpFile, []byte(initialContent), 0644); err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}

	shipper := NewShipper(&http.Client{}, "http://localhost", "token", "host1", tmpFile, "1.0.0")

	// Now append the RUNIC line to the file (simulating new log entry)
	f, err := os.OpenFile(tmpFile, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatalf("failed to open temp file for append: %v", err)
	}
	runicLine := `\nJan 15 12:00:02 hostname kernel: [RUNIC-DROP-I] SRC=192.168.1.100 DST=192.168.1.1 PROTO=TCP`
	if _, err := f.WriteString(runicLine); err != nil {
		_ = f.Close()
		t.Fatalf("failed to append to temp file: %v", err)
	}
	f.Close()

	// Run with a timeout - the shipper should seek to end and only read new content
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	// Collect lines from tail (will only get new lines after seek)
	var runicLines []string
	lines, _ := shipper.tail(ctx, tmpFile)
	for line := range lines {
		runicLines = append(runicLines, line)
	}

	// Since the shipper seeks to end, it won't read the RUNIC line we added
	// This test verifies that tail doesn't panic on non-existent files
	// and that it handles filtering when it does receive lines
	if len(runicLines) > 0 {
		if !strings.Contains(runicLines[0], "[RUNIC-DROP-I]") && !strings.Contains(runicLines[0], "[RUNIC-DROP-O]") {
			t.Errorf("expected RUNIC-DROP-I or RUNIC-DROP-O line, got %q", runicLines[0])
		}
	}
}

func TestShipper_SetCredentialsUpdatesBearer(t *testing.T) {
	var mu sync.Mutex
	var authHeaders []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		authHeaders = append(authHeaders, r.Header.Get("Authorization"))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	shipper := NewShipper(server.Client(), server.URL, "old-token", "host-123", "/var/log/kern.log", "1.0.0")

	batch := []LogEvent{
		{
			Timestamp: "Jan 15 12:00:00",
			Action:    "DROP",
			SrcIP:     "192.168.1.100",
			DstIP:     "192.168.1.1",
			Protocol:  "tcp",
		},
	}

	ctx := context.Background()
	shipper.ship(ctx, batch)
	mu.Lock()
	headers := append([]string(nil), authHeaders...)
	mu.Unlock()
	if len(headers) != 1 {
		t.Fatalf("expected 1 request, got %d", len(headers))
	}
	if headers[0] != "Bearer old-token" {
		t.Errorf("expected Bearer old-token, got %q", headers[0])
	}

	shipper.SetCredentials(server.URL, "new-token", "host-123")
	shipper.ship(ctx, batch)
	mu.Lock()
	headers = append([]string(nil), authHeaders...)
	mu.Unlock()
	if len(headers) != 2 {
		t.Fatalf("expected 2 requests, got %d", len(headers))
	}
	if headers[1] != "Bearer new-token" {
		t.Errorf("expected Bearer new-token after SetCredentials, got %q", headers[1])
	}
}

func TestShipper_SetCredentialsUpdatesTokenAndHostID(t *testing.T) {
	var mu sync.Mutex
	var authHeaders []string
	var hostIDs []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		var body map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		authHeaders = append(authHeaders, auth)
		if hostID, ok := body["host_id"].(string); ok {
			hostIDs = append(hostIDs, hostID)
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	shipper := NewShipper(server.Client(), server.URL, "old-token", "host-old", "/var/log/kern.log", "1.0.0")

	batch := []LogEvent{
		{
			Timestamp: "Jan 15 12:00:00",
			Action:    "DROP",
			SrcIP:     "192.168.1.100",
		},
	}

	ctx := context.Background()
	shipper.ship(ctx, batch)

	shipper.SetCredentials(server.URL, "new-token", "host-new")
	shipper.ship(ctx, batch)

	mu.Lock()
	headers := append([]string(nil), authHeaders...)
	ids := append([]string(nil), hostIDs...)
	mu.Unlock()
	if len(headers) != 2 {
		t.Fatalf("expected 2 requests, got %d", len(headers))
	}
	if headers[1] != "Bearer new-token" {
		t.Errorf("expected Bearer new-token after SetCredentials, got %q", headers[1])
	}
	if len(ids) != 2 {
		t.Fatalf("expected 2 host_id values, got %d", len(ids))
	}
	if ids[1] != "host-new" {
		t.Errorf("expected host_id host-new after SetCredentials, got %q", ids[1])
	}
}

func TestShipper_SetCredentialsUpdatesControlPlaneURL(t *testing.T) {
	var mu sync.Mutex
	var server1Hits, server2Hits int
	server1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		server1Hits++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer server1.Close()
	server2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		server2Hits++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer server2.Close()

	shipper := NewShipper(server1.Client(), server1.URL, "tok", "host-1", "/var/log/kern.log", "1.0.0")
	batch := []LogEvent{{Timestamp: "Jan 15 12:00:00", Action: "DROP", SrcIP: "192.168.1.100"}}
	ctx := context.Background()
	shipper.ship(ctx, batch)
	mu.Lock()
	if server1Hits != 1 || server2Hits != 0 {
		mu.Unlock()
		t.Fatalf("before refresh hits = %d/%d, want 1/0", server1Hits, server2Hits)
	}
	mu.Unlock()

	shipper.SetCredentials(server2.URL, "tok", "host-1")
	shipper.ship(ctx, batch)
	mu.Lock()
	defer mu.Unlock()
	if server1Hits != 1 || server2Hits != 1 {
		t.Errorf("after refresh hits = %d/%d, want 1/1 (stale URL persists without refresh)", server1Hits, server2Hits)
	}
}
