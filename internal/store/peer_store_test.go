package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"runic/internal/db"

	_ "github.com/mattn/go-sqlite3"
)

func setupTestDB(t *testing.T) (*PeerStore, func()) {
	t.Helper()
	f, err := os.CreateTemp("", "runic-store-test-*.db")
	if err != nil {
		t.Fatal(err)
	}
	dbPath := f.Name()
	if cErr := f.Close(); cErr != nil {
		t.Logf("Failed to close temp file: %v", cErr)
	}

	database, err := sql.Open("sqlite3", dbPath)
	if err != nil {
		os.Remove(dbPath)
		t.Fatal(err)
	}

	if _, err := database.Exec("PRAGMA foreign_keys=ON"); err != nil {
		database.Close()
		os.Remove(dbPath)
		t.Fatal(err)
	}

	if _, err := database.Exec(db.Schema()); err != nil {
		database.Close()
		os.Remove(dbPath)
		t.Fatal(err)
	}

	store := NewPeerStore(db.New(database))
	cleanup := func() {
		database.Close()
		os.Remove(dbPath)
	}
	return store, cleanup
}

func findPeerByID(t *testing.T, s *PeerStore, ctx context.Context, peerID int) PeerView {
	t.Helper()
	peers, err := s.ListPeers(ctx)
	if err != nil {
		t.Fatalf("ListPeers failed: %v", err)
	}
	for _, p := range peers {
		if p.ID == peerID {
			return p
		}
	}
	t.Fatalf("peer %d not found in ListPeers results", peerID)
	return PeerView{}
}

func getSyncStatus(t *testing.T, s *PeerStore, ctx context.Context, peerID int) string {
	t.Helper()
	return findPeerByID(t, s, ctx, peerID).SyncStatus
}

func TestListPeersSyncStatus(t *testing.T) {
	store, cleanup := setupTestDB(t)
	defer cleanup()

	ctx := context.Background()
	d := store.db

	// Step 1: Create a peer with no bundles → synced
	var peerID int
	t.Run("no bundles is synced", func(t *testing.T) {
		result, err := d.ExecContext(ctx,
			`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, is_manual) VALUES (?, ?, ?, ?, 0)`,
			"testhost", "10.0.0.1", "agent-key-1", "hmac-key-1")
		if err != nil {
			t.Fatalf("insert peer: %v", err)
		}
		id, err := result.LastInsertId()
		if err != nil {
			t.Fatalf("last insert id: %v", err)
		}
		peerID = int(id)

		status := getSyncStatus(t, store, ctx, peerID)
		if status != "synced" {
			t.Errorf("expected sync_status='synced', got '%s'", status)
		}
	})

	// Step 2: Insert pending_changes → pending
	t.Run("pending changes is pending", func(t *testing.T) {
		_, err := d.ExecContext(ctx,
			`INSERT INTO pending_changes (peer_id, change_type, change_id, change_action, change_summary) VALUES (?, ?, ?, ?, ?)`,
			peerID, "policy", 1, "create", "test change")
		if err != nil {
			t.Fatalf("insert pending change: %v", err)
		}

		status := getSyncStatus(t, store, ctx, peerID)
		if status != "pending" {
			t.Errorf("expected sync_status='pending', got '%s'", status)
		}
	})

	// Step 3: Clear pending_changes, compile a bundle (insert rule_bundle, do NOT set bundle_version) → pending_sync (applied_at is NULL)
	t.Run("bundle without applied_at is pending_sync", func(t *testing.T) {
		_, err := d.ExecContext(ctx, "DELETE FROM pending_changes WHERE peer_id = ?", peerID)
		if err != nil {
			t.Fatalf("clear pending changes: %v", err)
		}

		_, err = d.ExecContext(ctx,
			`INSERT INTO rule_bundles (peer_id, version, version_number, rules_content, hmac, created_at) VALUES (?, ?, ?, ?, ?, '2026-01-01 00:00:00')`,
			peerID, "v1-hash", 1, "rules-content-v1", "hmac-v1")
		if err != nil {
			t.Fatalf("insert rule bundle: %v", err)
		}

		status := getSyncStatus(t, store, ctx, peerID)
		if status != "pending_sync" {
			t.Errorf("expected sync_status='pending_sync', got '%s'", status)
		}
	})

	// Step 4: Simulate heartbeat (set peers.bundle_version to the old version) → still pending_sync (version mismatch)
	t.Run("heartbeat with old bundle_version is pending_sync", func(t *testing.T) {
		_, err := d.ExecContext(ctx,
			`UPDATE peers SET bundle_version = 'v0-old', last_heartbeat = CURRENT_TIMESTAMP, status = 'online' WHERE id = ?`,
			peerID)
		if err != nil {
			t.Fatalf("update peer heartbeat: %v", err)
		}

		status := getSyncStatus(t, store, ctx, peerID)
		if status != "pending_sync" {
			t.Errorf("expected sync_status='pending_sync', got '%s'", status)
		}
	})

	// Step 5: Simulate confirmation (set applied_at AND set peers.bundle_version to the new version) → synced
	t.Run("applied bundle with matching version is synced", func(t *testing.T) {
		_, err := d.ExecContext(ctx,
			`UPDATE rule_bundles SET applied_at = CURRENT_TIMESTAMP, first_applied_at = CURRENT_TIMESTAMP WHERE peer_id = ? AND version = ?`,
			peerID, "v1-hash")
		if err != nil {
			t.Fatalf("set applied_at on bundle: %v", err)
		}

		_, err = d.ExecContext(ctx,
			`UPDATE peers SET bundle_version = ? WHERE id = ?`,
			"v1-hash", peerID)
		if err != nil {
			t.Fatalf("update peer bundle_version: %v", err)
		}

		status := getSyncStatus(t, store, ctx, peerID)
		if status != "synced" {
			t.Errorf("expected sync_status='synced', got '%s'", status)
		}
	})

	// Step 6: Compile a new bundle (insert new rule_bundle) → back to pending_sync
	t.Run("new bundle makes it pending_sync again", func(t *testing.T) {
		// Use a later created_at to ensure deterministic ORDER BY created_at DESC ordering
		_, err := d.ExecContext(ctx,
			`INSERT INTO rule_bundles (peer_id, version, version_number, rules_content, hmac, created_at) VALUES (?, ?, ?, ?, ?, '2026-01-02 00:00:00')`,
			peerID, "v2-hash", 2, "rules-content-v2", "hmac-v2")
		if err != nil {
			t.Fatalf("insert new rule bundle: %v", err)
		}

		status := getSyncStatus(t, store, ctx, peerID)
		if status != "pending_sync" {
			t.Errorf("expected sync_status='pending_sync', got '%s'", status)
		}
	})

	// Step 7: Simulate agent that heartbeats but never confirms (set bundle_version to old version, applied_at remains NULL for new bundle) → pending_sync
	t.Run("agent heartbeats with old version never confirms is pending_sync", func(t *testing.T) {
		_, err := d.ExecContext(ctx,
			`UPDATE peers SET bundle_version = 'v1-hash', last_heartbeat = CURRENT_TIMESTAMP WHERE id = ?`,
			peerID)
		if err != nil {
			t.Fatalf("update peer bundle_version to old: %v", err)
		}

		status := getSyncStatus(t, store, ctx, peerID)
		if status != "pending_sync" {
			t.Errorf("expected sync_status='pending_sync' (agent heartbeats but never confirms new bundle), got '%s'", status)
		}
	})
}

// TestListPeers_ManualPeerPendingVisibility documents the decision that manual
// peers show pending changes. Pending rows are queued for every affected peer
// (including manual peers), so ListPeers must surface pending_changes_count
// and sync_status=pending for manual servers. Push delivery stays agent-only
// (see ListAgentBasedPeers), but visibility must not filter manual peers.
func TestListPeers_ManualPeerPendingVisibility(t *testing.T) {
	store, cleanup := setupTestDB(t)
	defer cleanup()

	ctx := context.Background()
	d := store.db

	insertPeer := func(hostname, ip string, isManual int) int {
		t.Helper()
		result, err := d.ExecContext(ctx,
			`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, is_manual) VALUES (?, ?, ?, ?, ?)`,
			hostname, ip, "agent-key-"+hostname, "hmac-key-"+hostname, isManual)
		if err != nil {
			t.Fatalf("insert peer %s: %v", hostname, err)
		}
		id, err := result.LastInsertId()
		if err != nil {
			t.Fatalf("last insert id %s: %v", hostname, err)
		}
		return int(id)
	}

	agentID := insertPeer("agent-peer", "10.0.0.1", 0)
	manualID := insertPeer("manual-peer", "10.0.0.2", 1)
	cleanID := insertPeer("clean-peer", "10.0.0.3", 0)

	for _, peerID := range []int{agentID, manualID} {
		if _, err := d.ExecContext(ctx,
			`INSERT INTO pending_changes (peer_id, change_type, change_id, change_action, change_summary) VALUES (?, ?, ?, ?, ?)`,
			peerID, "policy", 1, "create", "test change"); err != nil {
			t.Fatalf("insert pending change for peer %d: %v", peerID, err)
		}
	}

	agent := findPeerByID(t, store, ctx, agentID)
	if agent.PendingChangesCount != 1 {
		t.Errorf("agent pending_changes_count = %d, want 1", agent.PendingChangesCount)
	}
	if agent.SyncStatus != "pending" {
		t.Errorf("agent sync_status = %q, want pending", agent.SyncStatus)
	}
	if !agent.HasPendingChanges {
		t.Error("agent HasPendingChanges = false, want true")
	}

	manual := findPeerByID(t, store, ctx, manualID)
	if manual.PendingChangesCount != 1 {
		t.Errorf("manual pending_changes_count = %d, want 1", manual.PendingChangesCount)
	}
	if manual.SyncStatus != "pending" {
		t.Errorf("manual sync_status = %q, want pending", manual.SyncStatus)
	}
	if !manual.HasPendingChanges {
		t.Error("manual HasPendingChanges = false, want true")
	}
	if !manual.IsManual {
		t.Error("manual IsManual = false, want true")
	}

	clean := findPeerByID(t, store, ctx, cleanID)
	if clean.PendingChangesCount != 0 {
		t.Errorf("clean pending_changes_count = %d, want 0", clean.PendingChangesCount)
	}
	if clean.SyncStatus != "synced" {
		t.Errorf("clean sync_status = %q, want synced", clean.SyncStatus)
	}
	if clean.HasPendingChanges {
		t.Error("clean HasPendingChanges = true, want false")
	}
}

func TestUpdatePeerHeartbeatPreservesVersionOnEmpty(t *testing.T) {
	store, cleanup := setupTestDB(t)
	defer cleanup()

	ctx := context.Background()
	d := store.db

	result, err := d.ExecContext(ctx,
		`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, agent_version, bundle_version, is_manual) VALUES (?, ?, ?, ?, ?, ?, 0)`,
		"heartbeat-peer", "10.0.0.9", "agent-key-hb", "hmac-key-hb", "v1.0.0", "b1")
	if err != nil {
		t.Fatalf("insert peer: %v", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		t.Fatalf("last insert id: %v", err)
	}
	peerID := int(id)

	hostname, prev, known, err := store.UpdatePeerHeartbeatWithPrev(ctx, peerID, "", "", nil)
	if err != nil {
		t.Fatalf("heartbeat with empty versions: %v", err)
	}
	if !known {
		t.Error("expected known=true")
	}
	if hostname != "heartbeat-peer" {
		t.Errorf("hostname = %q, want heartbeat-peer", hostname)
	}
	if !prev.Valid || prev.String != "v1.0.0" {
		t.Errorf("prev version = %+v, want v1.0.0", prev)
	}
	peer, err := store.GetPeerByID(ctx, peerID)
	if err != nil {
		t.Fatalf("get peer: %v", err)
	}
	if !peer.AgentVersion.Valid || peer.AgentVersion.String != "v1.0.0" {
		t.Errorf("stored agent_version = %+v, want v1.0.0 preserved on empty heartbeat", peer.AgentVersion)
	}

	hostname, prev, known, err = store.UpdatePeerHeartbeatWithPrev(ctx, peerID, "v1.0.1", "b1", nil)
	if err != nil {
		t.Fatalf("heartbeat with new version: %v", err)
	}
	if !known || !prev.Valid || prev.String != "v1.0.0" {
		t.Errorf("prev = %+v known=%v, want v1.0.0 for version-change confirmation", prev, known)
	}
	if hostname != "heartbeat-peer" {
		t.Errorf("hostname = %q, want heartbeat-peer", hostname)
	}
	peer, err = store.GetPeerByID(ctx, peerID)
	if err != nil {
		t.Fatalf("get peer: %v", err)
	}
	if !peer.AgentVersion.Valid || peer.AgentVersion.String != "v1.0.1" {
		t.Errorf("stored agent_version = %+v, want v1.0.1", peer.AgentVersion)
	}
}

// TestUpdatePeerHeartbeatPreservesHasIPSetOnNil is a regression test for the
// smoke-heartbeat NULLing bug: UpdatePeerHeartbeatWithPrev with nil has_ipset
// (smoke POST "{}" and tolerated-EOF empty heartbeats) must preserve the
// stored has_ipset via COALESCE(?, has_ipset) instead of overwriting it with
// NULL, while explicit true/false reports still update the column.
func TestUpdatePeerHeartbeatPreservesHasIPSetOnNil(t *testing.T) {
	store, cleanup := setupTestDB(t)
	defer cleanup()

	ctx := context.Background()
	d := store.db

	result, err := d.ExecContext(ctx,
		`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, agent_version, bundle_version, has_ipset, is_manual) VALUES (?, ?, ?, ?, ?, ?, ?, 0)`,
		"ipset-peer", "10.0.0.10", "agent-key-ipset", "hmac-key-ipset", "v1.0.0", "b1", true)
	if err != nil {
		t.Fatalf("insert peer: %v", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		t.Fatalf("last insert id: %v", err)
	}
	peerID := int(id)

	readHasIPSet := func() int {
		t.Helper()
		var v int
		if err := d.QueryRowContext(ctx, `SELECT COALESCE(has_ipset, -1) FROM peers WHERE id = ?`, peerID).Scan(&v); err != nil {
			t.Fatalf("query has_ipset: %v", err)
		}
		return v
	}

	if got := readHasIPSet(); got != 1 {
		t.Fatalf("initial has_ipset = %d, want 1", got)
	}

	if _, _, _, err := store.UpdatePeerHeartbeatWithPrev(ctx, peerID, "", "", nil); err != nil {
		t.Fatalf("heartbeat with nil has_ipset: %v", err)
	}
	if got := readHasIPSet(); got != 1 {
		t.Errorf("has_ipset after nil heartbeat = %d, want 1 preserved", got)
	}

	if err := store.UpdatePeerHeartbeat(ctx, peerID, "", "", nil); err != nil {
		t.Fatalf("UpdatePeerHeartbeat with nil has_ipset: %v", err)
	}
	if got := readHasIPSet(); got != 1 {
		t.Errorf("has_ipset after nil UpdatePeerHeartbeat = %d, want 1 preserved", got)
	}

	hasFalse := false
	if _, _, _, err := store.UpdatePeerHeartbeatWithPrev(ctx, peerID, "", "", &hasFalse); err != nil {
		t.Fatalf("heartbeat with explicit false: %v", err)
	}
	if got := readHasIPSet(); got != 0 {
		t.Errorf("has_ipset after explicit false = %d, want 0", got)
	}

	if _, _, _, err := store.UpdatePeerHeartbeatWithPrev(ctx, peerID, "", "", nil); err != nil {
		t.Fatalf("heartbeat with nil after false: %v", err)
	}
	if got := readHasIPSet(); got != 0 {
		t.Errorf("has_ipset after nil following false = %d, want 0 preserved", got)
	}

	hasTrue := true
	if _, _, _, err := store.UpdatePeerHeartbeatWithPrev(ctx, peerID, "", "", &hasTrue); err != nil {
		t.Fatalf("heartbeat with explicit true: %v", err)
	}
	if got := readHasIPSet(); got != 1 {
		t.Errorf("has_ipset after explicit true = %d, want 1", got)
	}
}

// TestGetPeerAuthStatusByHostname verifies the agent-auth lookup exposes the
// is_manual flag used to reject manual peers at agent endpoints, and still
// distinguishes a missing peer via sql.ErrNoRows.
func TestGetPeerAuthStatusByHostname(t *testing.T) {
	store, cleanup := setupTestDB(t)
	defer cleanup()

	ctx := context.Background()
	d := store.db

	agentRes, err := d.ExecContext(ctx,
		`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, is_manual) VALUES (?, ?, ?, ?, 0)`,
		"agent-peer", "10.0.0.1", "agent-key-1", "hmac-key-1")
	if err != nil {
		t.Fatalf("insert agent peer: %v", err)
	}
	agentID, err := agentRes.LastInsertId()
	if err != nil {
		t.Fatalf("agent peer id: %v", err)
	}

	manualRes, err := d.ExecContext(ctx,
		`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, is_manual) VALUES (?, ?, ?, ?, 1)`,
		"manual-peer", "10.0.0.2", "manual-key-1", "manual-hmac-1")
	if err != nil {
		t.Fatalf("insert manual peer: %v", err)
	}
	manualID, err := manualRes.LastInsertId()
	if err != nil {
		t.Fatalf("manual peer id: %v", err)
	}

	gotID, isManual, err := store.GetPeerAuthStatusByHostname(ctx, "agent-peer")
	if err != nil {
		t.Fatalf("agent lookup: %v", err)
	}
	if gotID != int(agentID) || isManual {
		t.Errorf("agent lookup = (%d, %v), want (%d, false)", gotID, isManual, agentID)
	}

	gotID, isManual, err = store.GetPeerAuthStatusByHostname(ctx, "manual-peer")
	if err != nil {
		t.Fatalf("manual lookup: %v", err)
	}
	if gotID != int(manualID) || !isManual {
		t.Errorf("manual lookup = (%d, %v), want (%d, true)", gotID, isManual, manualID)
	}

	if _, _, err := store.GetPeerAuthStatusByHostname(ctx, "missing-peer"); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("missing lookup error = %v, want sql.ErrNoRows", err)
	}
}

// TestGetPeerHMACKeyRejectsManualPeer verifies manual peers never expose HMAC
// key material through the agent-credential accessor.
func TestGetPeerHMACKeyRejectsManualPeer(t *testing.T) {
	store, cleanup := setupTestDB(t)
	defer cleanup()

	ctx := context.Background()
	d := store.db

	res, err := d.ExecContext(ctx,
		`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, is_manual) VALUES (?, ?, ?, ?, 1)`,
		"manual-peer", "10.0.0.2", "manual-key-1", "manual-hmac-1")
	if err != nil {
		t.Fatalf("insert manual peer: %v", err)
	}
	manualID, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("manual peer id: %v", err)
	}

	if _, err := store.GetPeerHMACKey(ctx, int(manualID)); !errors.Is(err, ErrPeerIsManual) {
		t.Errorf("manual GetPeerHMACKey error = %v, want ErrPeerIsManual", err)
	}

	res, err = d.ExecContext(ctx,
		`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, is_manual) VALUES (?, ?, ?, ?, 0)`,
		"agent-peer", "10.0.0.3", "agent-key-1", "agent-hmac-1")
	if err != nil {
		t.Fatalf("insert agent peer: %v", err)
	}
	agentID, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("agent peer id: %v", err)
	}

	key, err := store.GetPeerHMACKey(ctx, int(agentID))
	if err != nil {
		t.Fatalf("agent GetPeerHMACKey: %v", err)
	}
	if key != "agent-hmac-1" {
		t.Errorf("agent HMAC key = %q, want agent-hmac-1", key)
	}
}

// TestUpdatePeerReRegistrationRejectsManualPeer verifies the store refuses to
// rotate agent credentials for a manual peer even if a caller bypasses the
// handler-level guard.
func TestUpdatePeerReRegistrationRejectsManualPeer(t *testing.T) {
	store, cleanup := setupTestDB(t)
	defer cleanup()

	ctx := context.Background()
	d := store.db

	res, err := d.ExecContext(ctx,
		`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, agent_token, is_manual, status) VALUES (?, ?, ?, ?, ?, 1, 'offline')`,
		"manual-peer", "10.0.0.2", "manual-key-1", "manual-hmac-1", "old-token")
	if err != nil {
		t.Fatalf("insert manual peer: %v", err)
	}
	manualID, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("manual peer id: %v", err)
	}

	if err := store.UpdatePeerReRegistration(ctx, int(manualID), "new-token", "", false, nil); !errors.Is(err, ErrPeerIsManual) {
		t.Errorf("manual re-registration error = %v, want ErrPeerIsManual", err)
	}

	var storedToken string
	if err := d.QueryRowContext(ctx, `SELECT agent_token FROM peers WHERE id = ?`, manualID).Scan(&storedToken); err != nil {
		t.Fatalf("query agent_token: %v", err)
	}
	if storedToken != "old-token" {
		t.Errorf("manual peer agent_token = %q, want unchanged old-token", storedToken)
	}
}

// TestDeletePeer_RevokesAgentTokenJTI verifies DeletePeer revokes the stored
// agent JWT's jti in the same transaction so a deleted peer's token cannot
// authenticate or re-register against a peer later created with the same
// hostname.
func TestDeletePeer_RevokesAgentTokenJTI(t *testing.T) {
	store, cleanup := setupTestDB(t)
	defer cleanup()

	ctx := context.Background()
	now := time.Now().UTC()

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"sub":  "host-deleted-peer",
		"type": "agent",
		"jti":  "deleted-peer-jti",
		"iat":  now.Unix(),
		"exp":  now.Add(72 * time.Hour).Unix(),
	})
	signed, err := token.SignedString([]byte("test-agent-secret"))
	if err != nil {
		t.Fatalf("sign agent token: %v", err)
	}

	res, err := store.db.ExecContext(ctx,
		`INSERT INTO peers (hostname, ip_address, agent_key, agent_token, hmac_key, status) VALUES (?, ?, ?, ?, ?, 'offline')`,
		"deleted-peer", "10.0.0.1", "agent-key-1", signed, "hmac-key-1")
	if err != nil {
		t.Fatalf("insert peer: %v", err)
	}
	peerID, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("peer id: %v", err)
	}

	if err := store.DeletePeer(ctx, int(peerID)); err != nil {
		t.Fatalf("DeletePeer: %v", err)
	}

	var count int
	if err := store.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM revoked_tokens WHERE unique_id = ?`, "deleted-peer-jti").Scan(&count); err != nil {
		t.Fatalf("query revoked_tokens: %v", err)
	}
	if count != 1 {
		t.Fatalf("revoked_tokens rows for deleted peer jti = %d, want 1", count)
	}

	var tokenType, expiresAt string
	row := store.db.QueryRowContext(ctx,
		`SELECT token_type, expires_at FROM revoked_tokens WHERE unique_id = ?`, "deleted-peer-jti")
	if err := row.Scan(&tokenType, &expiresAt); err != nil {
		t.Fatalf("query revocation entry: %v", err)
	}
	if tokenType != "agent" {
		t.Errorf("revoked token_type = %q, want agent", tokenType)
	}
	exp, err := time.Parse(time.RFC3339, expiresAt)
	if err != nil {
		t.Fatalf("parse revocation expires_at %q: %v", expiresAt, err)
	}
	if !exp.After(time.Now()) {
		t.Errorf("revocation expires_at = %s, want in the future", expiresAt)
	}

	if err := store.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM peers WHERE id = ?`, peerID).Scan(&count); err != nil {
		t.Fatalf("query peers: %v", err)
	}
	if count != 0 {
		t.Error("peer row still exists after delete")
	}
}
