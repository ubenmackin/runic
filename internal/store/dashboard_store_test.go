// Package store provides data access layer for groups, policies, and transactions.
package store

import (
	"context"
	"strings"
	"testing"
	"time"

	ic "runic/internal/common"
	"runic/internal/testutil"

	_ "github.com/mattn/go-sqlite3"
)

// TestInsertFirewallLogRejectsFarFutureTimestamp proves the persistence
// boundary rejects timestamps beyond the ingestion skew bound instead of
// storing rows that retention can never age out.
func TestInsertFirewallLogRejectsFarFutureTimestamp(t *testing.T) {
	logsDB, cleanup := testutil.SetupTestLogsDB(t)
	defer cleanup()

	dashboard := NewDashboardStore(nil, logsDB)

	err := dashboard.InsertFirewallLog(context.Background(), &FirewallLogEntry{
		PeerID:    "1",
		Timestamp: "9999-12-31T23:59:59Z",
	})
	if err == nil {
		t.Fatal("expected far-future timestamp to be rejected")
	}
	if !strings.Contains(err.Error(), "future") {
		t.Errorf("error = %q, want it to mention the future bound", err)
	}

	var count int
	if err := logsDB.QueryRow(`SELECT COUNT(*) FROM firewall_logs`).Scan(&count); err != nil {
		t.Fatalf("query row count: %v", err)
	}
	if count != 0 {
		t.Errorf("expected no rows after far-future rejection, got %d", count)
	}
}

// TestInsertFirewallLogStoresRecentTimestamp proves a plausible timestamp is
// still canonicalized and written unchanged apart from the storage layout.
func TestInsertFirewallLogStoresRecentTimestamp(t *testing.T) {
	logsDB, cleanup := testutil.SetupTestLogsDB(t)
	defer cleanup()

	dashboard := NewDashboardStore(nil, logsDB)
	raw := time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)

	if err := dashboard.InsertFirewallLog(context.Background(), &FirewallLogEntry{
		PeerID:    "1",
		Timestamp: raw,
		EventType: "IN",
		Action:    "DROP",
	}); err != nil {
		t.Fatalf("InsertFirewallLog() error = %v", err)
	}

	var stored string
	if err := logsDB.QueryRow(`SELECT CAST(timestamp AS TEXT) FROM firewall_logs`).Scan(&stored); err != nil {
		t.Fatalf("query stored timestamp: %v", err)
	}

	parsed, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		t.Fatalf("parse raw timestamp: %v", err)
	}
	want := ic.FirewallTimestampCutoff(parsed)
	if stored != want {
		t.Errorf("stored timestamp = %q, want %q", stored, want)
	}
}
