package api

// TODO: Pending implementation of test infrastructure for mocking database connections.
// Tests that require mock DB: TestDatabaseConnectionFailures

import (
	"bytes"
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	_ "github.com/mattn/go-sqlite3"

	authhandlers "runic/internal/api/auth"
	"runic/internal/api/common"
	"runic/internal/auth"
	"runic/internal/engine"
	"runic/internal/store"
	"runic/internal/testutil"
)

func setupTestAPI(t *testing.T) (*API, *sql.DB, func()) {
	t.Helper()

	// Use testutil for database setup
	database, cleanup := testutil.SetupTestDB(t)

	compiler := engine.NewTestCompiler(database)

	logsDB, logsCleanup := testutil.SetupTestLogsDB(t)

	api := NewAPI(database, compiler, logsDB, ":memory:", nil, nil)

	combinedCleanup := func() {
		logsCleanup()
		cleanup()
	}

	return api, database, combinedCleanup
}

func TestGetPeers(t *testing.T) {
	api, database, cleanup := setupTestAPI(t)
	defer cleanup()

	if _, err := database.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, has_docker) VALUES (?, ?, ?, ?, ?)`,
		"peer1", "10.0.0.1", "key1", "test-hmac-1", true); err != nil {
		t.Fatalf("failed to insert test peer: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, has_docker) VALUES (?, ?, ?, ?, ?)`,
		"peer2", "10.0.0.2", "key2", "test-hmac-2", false); err != nil {
		t.Fatalf("failed to insert test peer: %v", err)
	}

	req := httptest.NewRequest("GET", "/api/v1/peers", nil)
	w := httptest.NewRecorder()

	api.Peers.GetPeers(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected status %d, got %d", http.StatusOK, w.Code)
	}

	var prs []store.PeerView
	if err := json.NewDecoder(w.Body).Decode(&prs); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if len(prs) != 2 {
		t.Errorf("expected 2 peers, got %d", len(prs))
	}

	if prs[0].Hostname != "peer1" {
		t.Errorf("expected peer1, got %v", prs[0].Hostname)
	}

	if prs[1].Hostname != "peer2" {
		t.Error("expected HasDocker to be true")
	}
}

func TestCreatePeer(t *testing.T) {
	tests := []struct {
		name           string
		body           string
		wantCode       int
		wantErr        string
		validateResult func(*testing.T, map[string]int64)
	}{
		{
			name:     "valid peer",
			body:     `{"hostname": "test-peer", "ip_address": "10.0.1.1", "agent_key": "test-key", "has_docker": true}`,
			wantCode: http.StatusCreated,
			validateResult: func(t *testing.T, r map[string]int64) {
				if r["id"] == 0 {
					t.Error("expected non-zero peer ID")
				}
			},
		},
		{
			name:     "valid peer without docker",
			body:     `{"hostname": "test-peer2", "ip_address": "10.0.1.2", "agent_key": "test-key", "has_docker": false}`,
			wantCode: http.StatusCreated,
		},
		{
			name:     "missing hostname",
			body:     `{"ip_address": "10.0.1.1", "agent_key": "test-key"}`,
			wantCode: http.StatusBadRequest,
			wantErr:  "hostname",
		},
		{
			name:     "missing ip_address",
			body:     `{"hostname": "test-peer", "agent_key": "test-key"}`,
			wantCode: http.StatusBadRequest,
			wantErr:  "invalid IP address",
		},
		{
			name:     "missing agent_key",
			body:     `{"hostname": "test-peer", "ip_address": "10.0.1.1"}`,
			wantCode: http.StatusBadRequest,
			wantErr:  "agent_key",
		},
		{
			name:     "invalid JSON",
			body:     `{"invalid json}`,
			wantCode: http.StatusBadRequest,
			wantErr:  "invalid JSON",
		},
		{
			name:     "empty body",
			body:     ``,
			wantCode: http.StatusBadRequest,
			wantErr:  "invalid JSON",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api, _, cleanup := setupTestAPI(t)
			defer cleanup()

			req := httptest.NewRequest("POST", "/api/v1/peers", strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()

			handler := http.HandlerFunc(api.Peers.CreatePeer)
			handler(w, req)

			if w.Code != tt.wantCode {
				t.Errorf("expected status %d, got %d: %s", tt.wantCode, w.Code, w.Body.String())
			}

			if tt.wantErr != "" {
				var resp map[string]string
				if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
					t.Fatalf("failed to decode error response: %v", err)
				}
				if !strings.Contains(resp["error"], tt.wantErr) {
					t.Errorf("expected error containing %q, got %q", tt.wantErr, resp["error"])
				}
			}

			if tt.validateResult != nil && w.Code == http.StatusCreated {
				var result map[string]int64
				if err := json.NewDecoder(w.Body).Decode(&result); err != nil {
					t.Fatalf("failed to decode result: %v", err)
				}
				tt.validateResult(t, result)
			}
		})
	}
}

func TestCompilePeer(t *testing.T) {
	api, database, cleanup := setupTestAPI(t)
	defer cleanup()

	if _, err := database.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, has_docker) VALUES (?, ?, ?, ?, ?)`,
		"test-peer", "10.0.0.1", "test-key", "test-hmac-key", true); err != nil {
		t.Fatalf("failed to insert test data: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO groups (name) VALUES (?)`, "test-group"); err != nil {
		t.Fatalf("failed to insert test data: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, is_manual) VALUES (?, ?, ?, ?, 1)`,
		"manual-peer", "192.168.1.0/24", "manual-key", "manual-hmac"); err != nil {
		t.Fatalf("failed to insert test data: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO group_members (group_id, peer_id) VALUES (?, ?)`, 1, 2); err != nil {
		t.Fatalf("failed to insert test data: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO services (name, ports, protocol) VALUES (?, ?, ?)`,
		"ssh", "22", "tcp"); err != nil {
		t.Fatalf("failed to insert test data: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO policies (name, source_id, source_type, service_id, target_id, target_type, action, priority, enabled) VALUES (?, ?, "group", ?, ?, "peer", ?, ?, ?)`,
		"test-policy", 1, 1, 1, "ACCEPT", 100, 1); err != nil {
		t.Fatalf("failed to insert test data: %v", err)
	}

	tests := []struct {
		name     string
		peerID   string
		wantCode int
		wantErr  string
	}{
		{
			name:     "valid peer",
			peerID:   "1",
			wantCode: http.StatusOK,
		},
		{
			name:     "non-existent peer",
			peerID:   "999",
			wantCode: http.StatusInternalServerError,
			wantErr:  "internal server error",
		},
		{
			name:     "invalid peer ID",
			peerID:   "invalid",
			wantCode: http.StatusBadRequest,
			wantErr:  "invalid peer ID",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", "/api/v1/peers/"+tt.peerID+"/compile", nil)
			w := httptest.NewRecorder()

			// Mock gorilla/mux vars
			req = testutil.MuxVars(req, map[string]string{"id": tt.peerID})

			handler := http.HandlerFunc(api.Peers.CompilePeer)
			handler(w, req)

			if w.Code != tt.wantCode {
				t.Errorf("expected status %d, got %d: %s", tt.wantCode, w.Code, w.Body.String())
			}

			if tt.wantErr != "" {
				var resp map[string]string
				if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
					t.Fatalf("failed to decode error response: %v", err)
				}
				if !strings.Contains(resp["error"], tt.wantErr) {
					t.Errorf("expected error containing %q, got %q", tt.wantErr, resp["error"])
				}
			}

			if tt.wantCode == http.StatusOK {
				var result map[string]interface{}
				if err := json.NewDecoder(w.Body).Decode(&result); err != nil {
					t.Fatalf("failed to decode result: %v", err)
				}
				if _, ok := result["version"]; !ok {
					t.Error("expected version in response")
				}
				if _, ok := result["hmac"]; !ok {
					t.Error("expected hmac in response")
				}
				if _, ok := result["size"]; !ok {
					t.Error("expected size in response")
				}
			}
		})
	}
}

func TestListPolicies(t *testing.T) {
	api, database, cleanup := setupTestAPI(t)
	defer cleanup()

	if _, err := database.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, has_docker) VALUES (?, ?, ?, ?, ?)`,
		"test-peer", "10.0.0.1", "test-key", "test-hmac", false); err != nil {
		t.Fatalf("failed to insert test data: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO groups (name) VALUES (?)`, "test-group"); err != nil {
		t.Fatalf("failed to insert test data: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO services (name, ports, protocol) VALUES (?, ?, ?)`,
		"ssh", "22", "tcp"); err != nil {
		t.Fatalf("failed to insert test data: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO policies (name, description, source_id, source_type, service_id, target_id, target_type, action, priority, enabled) VALUES (?, ?, ?, 'group', ?, ?, 'peer', ?, ?, ?)`,
		"policy1", "test policy 1", 1, 1, 1, "ACCEPT", 100, 1); err != nil {
		t.Fatalf("failed to insert test data: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO policies (name, description, source_id, source_type, service_id, target_id, target_type, action, priority, enabled) VALUES (?, ?, ?, 'group', ?, ?, 'peer', ?, ?, ?)`,
		"policy2", "test policy 2", 1, 1, 1, "DROP", 200, 0); err != nil {
		t.Fatalf("failed to insert test data: %v", err)
	}

	req := httptest.NewRequest("GET", "/api/v1/policies", nil)
	w := httptest.NewRecorder()

	api.Policies.ListPolicies(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected status %d, got %d: %s", http.StatusOK, w.Code, w.Body.String())
	}

	var policies []struct {
		ID          int    `json:"id"`
		Name        string `json:"name"`
		Description string `json:"description"`
		SourceID    int    `json:"source_id"`
		SourceType  string `json:"source_type"`
		ServiceID   int    `json:"service_id"`
		TargetID    int    `json:"target_id"`
		TargetType  string `json:"target_type"`
		Action      string `json:"action"`
		Priority    int    `json:"priority"`
		Enabled     bool   `json:"enabled"`
	}
	if err := json.NewDecoder(w.Body).Decode(&policies); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if len(policies) != 2 {
		t.Errorf("expected 2 policies, got %d", len(policies))
	}

	if policies[0].Priority != 100 {
		t.Errorf("expected first policy priority 100, got %d", policies[0].Priority)
	}
	if policies[1].Priority != 200 {
		t.Errorf("expected second policy priority 200, got %d", policies[1].Priority)
	}

	if !policies[0].Enabled {
		t.Error("expected first policy to be enabled")
	}
	if policies[1].Enabled {
		t.Error("expected second policy to be disabled")
	}
}

func TestCreatePolicy(t *testing.T) {
	tests := []struct {
		name           string
		body           string
		wantCode       int
		wantErr        string
		setup          func(*testing.T, *sql.DB)
		validateResult func(*testing.T, map[string]int64)
	}{
		{
			name: "valid policy",
			setup: func(t *testing.T, db *sql.DB) {
				if _, err := db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, has_docker) VALUES (?, ?, ?, ?, ?)`,
					"test-peer", "10.0.0.1", "test-key", "test-hmac", false); err != nil {
					t.Fatalf("failed to insert seed peer: %v", err)
				}
				if _, err := db.Exec(`INSERT INTO groups (name) VALUES (?)`, "test-group"); err != nil {
					t.Fatalf("failed to insert seed group: %v", err)
				}
				if _, err := db.Exec(`INSERT INTO services (name, ports, protocol) VALUES (?, ?, ?)`,
					"ssh", "22", "tcp"); err != nil {
					t.Fatalf("failed to insert seed service: %v", err)
				}
			},
			body:     `{"name": "new-policy", "description": "test", "source_id": 1, "source_type": "group", "service_id": 1, "target_id": 1, "target_type": "peer", "action": "ACCEPT", "priority": 100, "enabled": true}`,
			wantCode: http.StatusCreated,
			validateResult: func(t *testing.T, r map[string]int64) {
				if r["id"] == 0 {
					t.Error("expected non-zero policy ID")
				}
			},
		},
		{
			name:     "missing required fields",
			body:     `{"name": "test"}`,
			wantCode: http.StatusBadRequest,
			wantErr:  "source_id",
			setup: func(t *testing.T, db *sql.DB) {
				if _, err := db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, has_docker) VALUES (?, ?, ?, ?, ?)`,
					"test-peer", "10.0.0.1", "test-key", "test-hmac", false); err != nil {
					t.Fatalf("failed to insert seed peer: %v", err)
				}
			},
		},
		{
			name: "defaults applied",
			setup: func(t *testing.T, db *sql.DB) {
				if _, err := db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, has_docker) VALUES (?, ?, ?, ?, ?)`,
					"test-peer", "10.0.0.1", "test-key", "test-hmac", false); err != nil {
					t.Fatalf("failed to insert seed peer: %v", err)
				}
				if _, err := db.Exec(`INSERT INTO groups (name) VALUES (?)`, "test-group"); err != nil {
					t.Fatalf("failed to insert seed group: %v", err)
				}
				if _, err := db.Exec(`INSERT INTO services (name, ports, protocol) VALUES (?, ?, ?)`,
					"ssh", "22", "tcp"); err != nil {
					t.Fatalf("failed to insert seed service: %v", err)
				}
			},
			body:     `{"name": "default-policy", "source_id": 1, "source_type": "group", "service_id": 1, "target_id": 1, "target_type": "peer"}`,
			wantCode: http.StatusCreated,
		},
		{
			name:     "invalid JSON",
			body:     `{"invalid json}`,
			wantCode: http.StatusBadRequest,
			wantErr:  "invalid JSON",
			setup:    func(t *testing.T, db *sql.DB) {},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api, database, cleanup := setupTestAPI(t)
			defer cleanup()

			if tt.setup != nil {
				tt.setup(t, database)
			}

			req := httptest.NewRequest("POST", "/api/v1/policies", strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()

			handler := http.HandlerFunc(api.Policies.CreatePolicy)
			handler(w, req)

			if w.Code != tt.wantCode {
				t.Errorf("expected status %d, got %d: %s", tt.wantCode, w.Code, w.Body.String())
			}

			if tt.wantErr != "" {
				var resp map[string]string
				if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
					t.Fatalf("failed to decode error response: %v", err)
				}
				if !strings.Contains(resp["error"], tt.wantErr) {
					t.Errorf("expected error containing %q, got %q", tt.wantErr, resp["error"])
				}
			}

			if tt.validateResult != nil && w.Code == http.StatusCreated {
				var result map[string]int64
				if err := json.NewDecoder(w.Body).Decode(&result); err != nil {
					t.Fatalf("failed to decode result: %v", err)
				}
				tt.validateResult(t, result)
			}
		})
	}
}

func TestGetPolicy(t *testing.T) {
	api, database, cleanup := setupTestAPI(t)
	defer cleanup()

	if _, err := database.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, has_docker) VALUES (?, ?, ?, ?, ?)`,
		"test-peer", "10.0.0.1", "test-key", "test-hmac", false); err != nil {
		t.Fatalf("failed to insert seed peer: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO groups (name) VALUES (?)`, "test-group"); err != nil {
		t.Fatalf("failed to insert seed group: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO services (name, ports, protocol) VALUES (?, ?, ?)`,
		"ssh", "22", "tcp"); err != nil {
		t.Fatalf("failed to insert seed service: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO policies (name, description, source_id, source_type, service_id, target_id, target_type, action, priority, enabled) VALUES (?, ?, ?, 'group', ?, ?, 'peer', ?, ?, ?)`,
		"test-policy", "test description", 1, 1, 1, "ACCEPT", 100, 1); err != nil {
		t.Fatalf("failed to insert seed policy: %v", err)
	}

	tests := []struct {
		name     string
		policyID string
		wantCode int
		wantErr  string
	}{
		{
			name:     "valid policy",
			policyID: "1",
			wantCode: http.StatusOK,
		},
		{
			name:     "non-existent policy",
			policyID: "999",
			wantCode: http.StatusNotFound,
			wantErr:  "policy not found",
		},
		{
			name:     "invalid policy ID",
			policyID: "invalid",
			wantCode: http.StatusBadRequest,
			wantErr:  "invalid policy ID",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/api/v1/policies/"+tt.policyID, nil)
			w := httptest.NewRecorder()

			// Mock gorilla/mux vars
			req = testutil.MuxVars(req, map[string]string{"id": tt.policyID})

			api.Policies.GetPolicy(w, req)

			if w.Code != tt.wantCode {
				t.Errorf("expected status %d, got %d: %s", tt.wantCode, w.Code, w.Body.String())
			}

			if tt.wantErr != "" {
				var resp map[string]string
				if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
					t.Fatalf("failed to decode error response: %v", err)
				}
				if !strings.Contains(resp["error"], tt.wantErr) {
					t.Errorf("expected error containing %q, got %q", tt.wantErr, resp["error"])
				}
			}

			if tt.wantCode == http.StatusOK {
				var policy struct {
					ID          int    `json:"id"`
					Name        string `json:"name"`
					Description string `json:"description"`
					SourceID    int    `json:"source_id"`
					SourceType  string `json:"source_type"`
					ServiceID   int    `json:"service_id"`
					TargetID    int    `json:"target_id"`
					TargetType  string `json:"target_type"`
					Action      string `json:"action"`
					Priority    int    `json:"priority"`
					Enabled     bool   `json:"enabled"`
				}
				if err := json.NewDecoder(w.Body).Decode(&policy); err != nil {
					t.Fatalf("failed to decode policy: %v", err)
				}
				if policy.Name != "test-policy" {
					t.Errorf("expected name %q, got %q", "test-policy", policy.Name)
				}
				if !policy.Enabled {
					t.Error("expected policy to be enabled")
				}
			}
		})
	}
}

func TestUpdatePolicy(t *testing.T) {
	api, database, cleanup := setupTestAPI(t)
	defer cleanup()

	if _, err := database.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, has_docker) VALUES (?, ?, ?, ?, ?)`,
		"test-peer", "10.0.0.1", "test-key", "test-hmac", false); err != nil {
		t.Fatalf("failed to insert seed peer: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO groups (name) VALUES (?)`, "test-group"); err != nil {
		t.Fatalf("failed to insert seed group: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO services (name, ports, protocol) VALUES (?, ?, ?)`,
		"ssh", "22", "tcp"); err != nil {
		t.Fatalf("failed to insert seed service: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO policies (name, source_id, source_type, service_id, target_id, target_type, action, priority, enabled) VALUES (?, ?, 'group', ?, ?, 'peer', ?, ?, ?)`,
		"test-policy", 1, 1, 1, "ACCEPT", 100, 1); err != nil {
		t.Fatalf("failed to insert seed policy: %v", err)
	}

	tests := []struct {
		name     string
		policyID string
		body     string
		wantCode int
		wantErr  string
	}{
		{
			name:     "valid update",
			policyID: "1",
			body:     `{"name": "updated-policy", "action": "DROP", "priority": 200, "enabled": false}`,
			wantCode: http.StatusOK,
		},
		{
			name:     "non-existent policy",
			policyID: "999",
			body:     `{"name": "test"}`,
			wantCode: http.StatusNotFound,
		},
		{
			name:     "invalid JSON",
			policyID: "1",
			body:     `{"invalid json}`,
			wantCode: http.StatusBadRequest,
			wantErr:  "invalid JSON",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("PUT", "/api/v1/policies/"+tt.policyID, strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()

			// Mock gorilla/mux vars
			req = testutil.MuxVars(req, map[string]string{"id": tt.policyID})

			handler := http.HandlerFunc(api.Policies.UpdatePolicy)
			handler(w, req)

			if w.Code != tt.wantCode {
				t.Errorf("expected status %d, got %d: %s", tt.wantCode, w.Code, w.Body.String())
			}
		})
	}
}

func TestDeletePolicy(t *testing.T) {
	api, database, cleanup := setupTestAPI(t)
	defer cleanup()

	if _, err := database.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, has_docker) VALUES (?, ?, ?, ?, ?)`,
		"test-peer", "10.0.0.1", "test-key", "test-hmac", false); err != nil {
		t.Fatalf("failed to insert seed peer: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO groups (name) VALUES (?)`, "test-group"); err != nil {
		t.Fatalf("failed to insert seed group: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO services (name, ports, protocol) VALUES (?, ?, ?)`,
		"ssh", "22", "tcp"); err != nil {
		t.Fatalf("failed to insert seed service: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO policies (name, source_id, source_type, service_id, target_id, target_type, action, priority, enabled) VALUES (?, ?, 'group', ?, ?, 'peer', ?, ?, ?)`,
		"test-policy", 1, 1, 1, "ACCEPT", 100, 1); err != nil {
		t.Fatalf("failed to insert seed policy: %v", err)
	}

	tests := []struct {
		name     string
		policyID string
		wantCode int
		wantErr  string
	}{
		{
			name:     "valid delete",
			policyID: "1",
			wantCode: http.StatusNoContent,
		},
		{
			name:     "non-existent policy",
			policyID: "999",
			wantCode: http.StatusNotFound,
			wantErr:  "policy not found",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("DELETE", "/api/v1/policies/"+tt.policyID, nil)
			w := httptest.NewRecorder()

			// Mock gorilla/mux vars
			req = testutil.MuxVars(req, map[string]string{"id": tt.policyID})

			handler := http.HandlerFunc(api.Policies.DeletePolicy)
			handler(w, req)

			if w.Code != tt.wantCode {
				t.Errorf("expected status %d, got %d: %s", tt.wantCode, w.Code, w.Body.String())
			}

			if tt.wantCode == http.StatusNoContent {
				// Verify policy was soft-deleted (not active)
				var count int
				err := database.QueryRow("SELECT COUNT(*) FROM policies WHERE id = ? AND is_pending_delete = 0", tt.policyID).Scan(&count)
				if err != nil {
					t.Fatalf("failed to check policy deletion: %v", err)
				}
				if count != 0 {
					t.Error("expected policy to be soft-deleted (not found with is_pending_delete = 0)")
				}

				// Verify policy was soft-deleted (is_pending_delete = true)
				var isPendingDelete bool
				err = database.QueryRow("SELECT is_pending_delete FROM policies WHERE id = ?", tt.policyID).Scan(&isPendingDelete)
				if err != nil {
					t.Fatalf("failed to check policy soft-delete flag: %v", err)
				}
				if !isPendingDelete {
					t.Error("expected policy to be soft-deleted (is_pending_delete = true)")
				}
			}
		})
	}
}

func TestListGroups(t *testing.T) {
	api, database, cleanup := setupTestAPI(t)
	defer cleanup()

	if _, err := database.Exec(`INSERT INTO groups (name, description) VALUES (?, ?)`, "group1", "test group 1"); err != nil {
		t.Fatalf("failed to insert seed group: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO groups (name, description) VALUES (?, ?)`, "group2", "test group 2"); err != nil {
		t.Fatalf("failed to insert seed group: %v", err)
	}

	req := httptest.NewRequest("GET", "/api/v1/groups", nil)
	w := httptest.NewRecorder()

	api.Groups.ListGroups(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected status %d, got %d", http.StatusOK, w.Code)
	}

	var groups []struct {
		ID          int    `json:"id"`
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if err := json.NewDecoder(w.Body).Decode(&groups); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if len(groups) != 2 {
		t.Errorf("expected 2 groups, got %d", len(groups))
	}
}

func TestCreateGroup(t *testing.T) {
	tests := []struct {
		name           string
		body           string
		wantCode       int
		wantErr        string
		validateResult func(*testing.T, map[string]int64)
	}{
		{
			name:     "valid group",
			body:     `{"name": "test-group", "description": "test description"}`,
			wantCode: http.StatusCreated,
			validateResult: func(t *testing.T, r map[string]int64) {
				if r["id"] == 0 {
					t.Error("expected non-zero group ID")
				}
			},
		},
		{
			name:     "missing name",
			body:     `{"description": "test"}`,
			wantCode: http.StatusBadRequest,
			wantErr:  "name is required",
		},
		{
			name:     "invalid JSON",
			body:     `{"invalid json}`,
			wantCode: http.StatusBadRequest,
			wantErr:  "invalid JSON",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api, _, cleanup := setupTestAPI(t)
			defer cleanup()

			req := httptest.NewRequest("POST", "/api/v1/groups", strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()

			api.Groups.CreateGroup(w, req)

			if w.Code != tt.wantCode {
				t.Errorf("expected status %d, got %d: %s", tt.wantCode, w.Code, w.Body.String())
			}

			if tt.validateResult != nil && w.Code == http.StatusCreated {
				var result map[string]int64
				if err := json.NewDecoder(w.Body).Decode(&result); err != nil {
					t.Fatalf("failed to decode result: %v", err)
				}
				tt.validateResult(t, result)
			}
		})
	}
}

func TestListServices(t *testing.T) {
	api, database, cleanup := setupTestAPI(t)
	defer cleanup()

	if _, err := database.Exec(`INSERT INTO services (name, ports, protocol, description) VALUES (?, ?, ?, ?)`, "http", "80", "tcp", "HTTP web server"); err != nil {
		t.Fatalf("failed to insert seed service: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO services (name, ports, protocol, description) VALUES (?, ?, ?, ?)`, "ssh", "22", "tcp", "SSH access"); err != nil {
		t.Fatalf("failed to insert seed service: %v", err)
	}

	req := httptest.NewRequest("GET", "/api/v1/services", nil)
	w := httptest.NewRecorder()

	api.Services.ListServices(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected status %d, got %d", http.StatusOK, w.Code)
	}

	var services []struct {
		ID          int    `json:"id"`
		Name        string `json:"name"`
		Ports       string `json:"ports"`
		Protocol    string `json:"protocol"`
		Description string `json:"description"`
	}
	if err := json.NewDecoder(w.Body).Decode(&services); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if len(services) != 2 {
		t.Errorf("expected 2 services, got %d", len(services))
	}
}

func TestCreateService(t *testing.T) {
	tests := []struct {
		name           string
		body           string
		wantCode       int
		wantErr        string
		validateResult func(*testing.T, map[string]int64)
	}{
		{
			name:     "valid service",
			body:     `{"name": "test-service", "ports": "60443", "protocol": "tcp", "description": "test"}`,
			wantCode: http.StatusCreated,
			validateResult: func(t *testing.T, r map[string]int64) {
				if r["id"] == 0 {
					t.Error("expected non-zero service ID")
				}
			},
		},
		{
			name:     "multiport service",
			body:     `{"name": "web", "ports": "80,443", "protocol": "tcp"}`,
			wantCode: http.StatusCreated,
		},
		{
			name:     "port range service",
			body:     `{"name": "highports", "ports": "8000:9000", "protocol": "tcp"}`,
			wantCode: http.StatusCreated,
		},
		{
			name:     "missing name",
			body:     `{"ports": "80", "protocol": "tcp"}`,
			wantCode: http.StatusBadRequest,
			wantErr:  "name is required",
		},
		{
			name:     "invalid JSON",
			body:     `{"invalid json}`,
			wantCode: http.StatusBadRequest,
			wantErr:  "invalid JSON",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api, _, cleanup := setupTestAPI(t)
			defer cleanup()

			req := httptest.NewRequest("POST", "/api/v1/services", strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()

			api.Services.CreateService(w, req)

			if w.Code != tt.wantCode {
				t.Errorf("expected status %d, got %d: %s", tt.wantCode, w.Code, w.Body.String())
			}

			if tt.validateResult != nil && w.Code == http.StatusCreated {
				var result map[string]int64
				if err := json.NewDecoder(w.Body).Decode(&result); err != nil {
					t.Fatalf("failed to decode result: %v", err)
				}
				tt.validateResult(t, result)
			}
		})
	}
}

func TestAddAndListGroupMembers(t *testing.T) {
	api, database, cleanup := setupTestAPI(t)
	defer cleanup()

	if _, err := database.Exec(`INSERT INTO groups (name) VALUES (?)`, "test-group"); err != nil {
		t.Fatalf("failed to insert test data: %v", err)
	}

	// Note: SQLite auto-increment starts at 1, so these will be IDs 1 and 2
	if _, err := database.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, is_manual) VALUES (?, ?, ?, ?, 1)`,
		"peer1", "192.168.1.100", "key1", "hmac1"); err != nil {
		t.Fatalf("failed to insert test data: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, is_manual) VALUES (?, ?, ?, ?, 1)`,
		"peer2", "10.0.0.0/24", "key2", "hmac2"); err != nil {
		t.Fatalf("failed to insert test data: %v", err)
	}

	req1 := httptest.NewRequest("POST", "/api/v1/groups/1/members", strings.NewReader(`{"peer_id": 1}`))
	req1.Header.Set("Content-Type", "application/json")
	w1 := httptest.NewRecorder()
	req1 = testutil.MuxVars(req1, map[string]string{"id": "1"})
	api.Groups.AddGroupMember(w1, req1)
	if w1.Code != http.StatusCreated {
		t.Errorf("expected status %d, got %d: %s", http.StatusCreated, w1.Code, w1.Body.String())
	}

	req2 := httptest.NewRequest("POST", "/api/v1/groups/1/members", strings.NewReader(`{"peer_id": 2}`))
	req2.Header.Set("Content-Type", "application/json")
	w2 := httptest.NewRecorder()
	req2 = testutil.MuxVars(req2, map[string]string{"id": "1"})
	api.Groups.AddGroupMember(w2, req2)
	if w2.Code != http.StatusCreated {
		t.Errorf("expected status %d, got %d: %s", http.StatusCreated, w2.Code, w2.Body.String())
	}

	// Test listing members
	req := httptest.NewRequest("GET", "/api/v1/groups/1/members", nil)
	w := httptest.NewRecorder()
	req = testutil.MuxVars(req, map[string]string{"id": "1"})
	api.Groups.ListGroupMembers(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected status %d, got %d", http.StatusOK, w.Code)
	}

	// New schema returns peer objects, not member objects
	var members []struct {
		ID        int    `json:"id"`
		Hostname  string `json:"hostname"`
		IPAddress string `json:"ip_address"`
		IsManual  bool   `json:"is_manual"`
	}
	if err := json.NewDecoder(w.Body).Decode(&members); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if len(members) != 2 {
		t.Errorf("expected 2 members, got %d", len(members))
	}
}

func TestHelpers(t *testing.T) {
	t.Run("RespondJSON", func(t *testing.T) {
		w := httptest.NewRecorder()
		data := map[string]string{"test": "value"}

		common.RespondJSON(w, http.StatusOK, data)

		if w.Code != http.StatusOK {
			t.Errorf("expected status %d, got %d", http.StatusOK, w.Code)
		}

		if w.Header().Get("Content-Type") != "application/json" {
			t.Errorf("expected Content-Type application/json, got %s", w.Header().Get("Content-Type"))
		}

		var resp map[string]string
		if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
			t.Fatalf("failed to decode response: %v", err)
		}

		if resp["test"] != "value" {
			t.Errorf("expected test value, got %s", resp["test"])
		}
	})

	t.Run("RespondError", func(t *testing.T) {
		w := httptest.NewRecorder()
		msg := "test error"

		common.RespondError(w, http.StatusBadRequest, msg)

		if w.Code != http.StatusBadRequest {
			t.Errorf("expected status %d, got %d", http.StatusBadRequest, w.Code)
		}

		var resp map[string]string
		if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
			t.Fatalf("failed to decode response: %v", err)
		}

		if resp["error"] != msg {
			t.Errorf("expected error %q, got %q", msg, resp["error"])
		}
	})

	t.Run("ParseIDParam", func(t *testing.T) {
		// This would require mocking gorilla/mux, so we'll skip it for now
		// In a real test, you'd use gorilla/mux's NewRoute with vars
	})
}

func TestJSONDecoding(t *testing.T) {
	api, _, _ := setupTestAPI(t)

	tests := []struct {
		name     string
		body     io.Reader
		wantCode int
	}{
		{
			name:     "nil body",
			body:     nil,
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "empty body",
			body:     bytes.NewReader([]byte("")),
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "whitespace body",
			body:     bytes.NewReader([]byte(" ")),
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "malformed JSON",
			body:     bytes.NewReader([]byte("{ broken json")),
			wantCode: http.StatusBadRequest,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", "/api/v1/peers", tt.body)
			if tt.body != nil {
				req.Header.Set("Content-Type", "application/json")
			}
			w := httptest.NewRecorder()

			api.Peers.CreatePeer(w, req)

			if w.Code != tt.wantCode {
				t.Errorf("expected status %d, got %d", tt.wantCode, w.Code)
			}
		})
	}
}

func TestConcurrentRequests(t *testing.T) {
	api, database, cleanup := setupTestAPI(t)
	defer cleanup()

	if _, err := database.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, has_docker) VALUES (?, ?, ?, ?, ?)`,
		"peer1", "10.0.0.1", "key1", "hmac1", true); err != nil {
		t.Fatalf("failed to insert seed peer: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, has_docker) VALUES (?, ?, ?, ?, ?)`,
		"peer2", "10.0.0.2", "key2", "hmac2", false); err != nil {
		t.Fatalf("failed to insert seed peer: %v", err)
	}

	// Make concurrent requests
	done := make(chan bool)
	for i := 0; i < 10; i++ {
		go func() {
			req := httptest.NewRequest("GET", "/api/v1/peers", nil)
			w := httptest.NewRecorder()
			api.Peers.GetPeers(w, req)
			done <- true
		}()
	}

	// Wait for all requests to complete
	for i := 0; i < 10; i++ {
		<-done
	}
}

func TestResponseHeaders(t *testing.T) {
	api, _, cleanup := setupTestAPI(t)
	defer cleanup()

	req := httptest.NewRequest("GET", "/api/v1/peers", nil)
	w := httptest.NewRecorder()

	api.Peers.GetPeers(w, req)

	if w.Header().Get("Content-Type") != "application/json" {
		t.Errorf("expected Content-Type application/json, got %s", w.Header().Get("Content-Type"))
	}
}

// TestPATCreationRateLimiterIgnoresSpoofedXFF proves PAT creation is wired to
// the spoof-proof strict limiter: five requests with a rotating
// X-Forwarded-For share one TCP-peer bucket, so the sixth is rejected.
func TestPATCreationRateLimiterIgnoresSpoofedXFF(t *testing.T) {
	api, database, cleanup := setupTestAPI(t)
	defer cleanup()

	auth.JwtKeyMu.Lock()
	previousKey := auth.JwtKey
	auth.JwtKey = []byte("pat-route-rate-limit-test-signing-key-0123456789")
	auth.JwtKeyMu.Unlock()
	t.Cleanup(func() {
		auth.JwtKeyMu.Lock()
		auth.JwtKey = previousKey
		auth.JwtKeyMu.Unlock()
	})

	tokenStore := store.NewTokenStore(database)
	auth.SetTokenStore(tokenStore)
	t.Cleanup(func() { auth.SetTokenStore(nil) })
	userStore := store.NewUserStore(database)
	auth.SetSessionUserStore(userStore)
	t.Cleanup(func() { auth.SetSessionUserStore(nil) })

	ctx := context.Background()
	userID, err := userStore.CreateUser(ctx, nil, "patroutelimit", "bcrypt-hash", "", "admin")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	user, err := userStore.GetUserByID(ctx, int(userID))
	if err != nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	accessToken, err := auth.GenerateTokenWithIdentity(user.Username, user.Role, auth.TokenTypeAccess, user.ID, user.TokenVersion, time.Hour)
	if err != nil {
		t.Fatalf("GenerateTokenWithIdentity: %v", err)
	}

	router := mux.NewRouter()
	api.RegisterRoutes(router, t.TempDir())
	t.Cleanup(api.TokenRateLimiter.Stop)

	spoofed := []string{
		"198.51.100.101",
		"198.51.100.102",
		"198.51.100.103",
		"198.51.100.104",
		"198.51.100.105",
	}
	for i, xff := range spoofed {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/users/me/tokens", strings.NewReader(`{"name":"token"}`))
		req.RemoteAddr = "203.0.113.70:12345"
		req.Header.Set("Authorization", "Bearer "+accessToken)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Forwarded-For", xff)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != http.StatusCreated {
			t.Fatalf("request %d with spoofed XFF %q: got status %d, want %d: %s", i+1, xff, w.Code, http.StatusCreated, w.Body.String())
		}
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/users/me/tokens", strings.NewReader(`{"name":"token"}`))
	req.RemoteAddr = "203.0.113.70:12345"
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-For", "198.51.100.199")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("6th request with rotated XFF: got status %d, want %d (PAT limiter keyed on spoofable header)", w.Code, http.StatusTooManyRequests)
	}
}

// TestProtectedMutationsRejectCrossOrigin proves the protected subrouter rejects
// a cookie-authenticated state-changing request whose Origin names a same-site
// sibling host, port, or scheme, while non-browser requests without an Origin
// and genuine same-origin requests still reach the handler.
func TestProtectedMutationsRejectCrossOrigin(t *testing.T) {
	api, database, cleanup := setupTestAPI(t)
	defer cleanup()

	auth.JwtKeyMu.Lock()
	previousKey := auth.JwtKey
	auth.JwtKey = []byte("same-origin-mutation-test-signing-key-0123456789")
	auth.JwtKeyMu.Unlock()
	t.Cleanup(func() {
		auth.JwtKeyMu.Lock()
		auth.JwtKey = previousKey
		auth.JwtKeyMu.Unlock()
	})

	auth.SetTokenStore(store.NewTokenStore(database))
	t.Cleanup(func() { auth.SetTokenStore(nil) })

	userStore := store.NewUserStore(database)
	ctx := context.Background()
	userID, err := userStore.CreateUser(ctx, nil, "originuser", "bcrypt-hash", "", "admin")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	user, err := userStore.GetUserByID(ctx, int(userID))
	if err != nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	accessToken, err := auth.GenerateTokenWithIdentity(user.Username, user.Role, auth.TokenTypeAccess, user.ID, user.TokenVersion, time.Hour)
	if err != nil {
		t.Fatalf("GenerateTokenWithIdentity: %v", err)
	}

	router := mux.NewRouter()
	api.RegisterRoutes(router, t.TempDir())
	t.Cleanup(api.TokenRateLimiter.Stop)

	tests := []struct {
		name       string
		origin     string
		wantStatus int
	}{
		{
			name:       "foreign sibling subdomain rejected",
			origin:     "https://evil.home.lan:60443",
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "foreign sibling port rejected",
			origin:     "https://runic.home.lan:3000",
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "cross-scheme origin rejected",
			origin:     "http://runic.home.lan:60443",
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "absent origin allowed for non-browser clients",
			wantStatus: http.StatusCreated,
		},
		{
			name:       "same origin allowed",
			origin:     "https://runic.home.lan:60443",
			wantStatus: http.StatusCreated,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/v1/users/me/tokens", strings.NewReader(`{"name":"origin-test"}`))
			req.Host = "runic.home.lan:60443"
			req.TLS = &tls.ConnectionState{}
			req.RemoteAddr = "203.0.113.55:12345"
			req.Header.Set("Content-Type", "application/json")
			req.AddCookie(&http.Cookie{Name: "runic_access_token", Value: accessToken})
			if tt.origin != "" {
				req.Header.Set("Origin", tt.origin)
			}

			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)

			if w.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d: %s", w.Code, tt.wantStatus, w.Body.String())
			}
		})
	}
}

// TestSetupProxyCannotClaimBootstrap proves a same-host reverse proxy cannot
// use its loopback connection to create the first administrator. The proxy
// wrapper forwards to the real router and adds the forwarding headers a real
// proxy would send; only a request carrying the out-of-band setup secret may
// complete the bootstrap.
func TestSetupProxyCannotClaimBootstrap(t *testing.T) {
	authhandlers.ResetSetupRateLimit()
	t.Cleanup(authhandlers.ResetSetupRateLimit)

	api, database, cleanup := setupTestAPI(t)
	defer cleanup()

	auth.JwtKeyMu.Lock()
	previousKey := auth.JwtKey
	auth.JwtKey = []byte("setup-proxy-test-signing-key-0123456789")
	auth.JwtKeyMu.Unlock()
	t.Cleanup(func() {
		auth.JwtKeyMu.Lock()
		auth.JwtKey = previousKey
		auth.JwtKeyMu.Unlock()
	})

	const setupSecret = "test-setup-secret-0123456789abcdef"
	api.Auth.SetupSecret = setupSecret

	router := mux.NewRouter()
	api.RegisterRoutes(router, t.TempDir())
	t.Cleanup(api.TokenRateLimiter.Stop)

	// Give the handler an independent budget longer than the default handler
	// timeout: bcrypt password hashing under the full race suite can consume
	// the 5-second default and surface as a spurious "begin tx: context
	// deadline exceeded" 500. WithHandlerTimeout keeps a parent deadline that
	// is already at least its default, so the wrapper below extends the
	// server-side budget without changing the assertions under test.
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
		defer cancel()
		router.ServeHTTP(w, r.WithContext(ctx))
	}))
	defer target.Close()

	// The proxy's outbound connection to target arrives from loopback, exactly
	// like a same-host nginx/Caddy/Traefik would appear to the server.
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read request body", http.StatusBadGateway)
			return
		}
		req, err := http.NewRequestWithContext(r.Context(), r.Method, target.URL+r.URL.Path, bytes.NewReader(body))
		if err != nil {
			http.Error(w, "build proxy request", http.StatusBadGateway)
			return
		}
		req.Header = r.Header.Clone()
		req.Header.Set("X-Forwarded-For", "203.0.113.9")
		req.Header.Set("X-Real-IP", "203.0.113.9")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			http.Error(w, "proxy request failed", http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	defer proxy.Close()

	postSetup := func(endpoint, secret string) (int, string) {
		req, err := http.NewRequest(http.MethodPost, endpoint+"/api/v1/setup",
			strings.NewReader(`{"username":"proxyadmin","password":"password123"}`))
		if err != nil {
			t.Fatalf("build setup request: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		if secret != "" {
			req.Header.Set(authhandlers.SetupSecretHeader, secret)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("setup request: %v", err)
		}
		defer resp.Body.Close()
		payload, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read setup response: %v", err)
		}
		return resp.StatusCode, string(payload)
	}

	countUsers := func() int {
		t.Helper()
		var count int
		if err := database.QueryRow("SELECT COUNT(*) FROM users").Scan(&count); err != nil {
			t.Fatalf("count users: %v", err)
		}
		return count
	}

	// A direct loopback call without the secret is rejected too: the secret,
	// not the peer address, is the bootstrap authority.
	if code, body := postSetup(target.URL, ""); code != http.StatusForbidden {
		t.Fatalf("direct loopback setup without secret: status = %d, want %d: %s", code, http.StatusForbidden, body)
	}
	if got := countUsers(); got != 0 {
		t.Fatalf("direct loopback setup without secret created %d users", got)
	}

	if code, body := postSetup(proxy.URL, ""); code != http.StatusForbidden {
		t.Fatalf("proxied setup without secret: status = %d, want %d: %s", code, http.StatusForbidden, body)
	}
	if got := countUsers(); got != 0 {
		t.Fatalf("proxied setup without secret created %d users", got)
	}

	if code, body := postSetup(proxy.URL, setupSecret); code != http.StatusCreated {
		t.Fatalf("proxied setup with secret: status = %d, want %d: %s", code, http.StatusCreated, body)
	}
	var count int
	if err := database.QueryRow("SELECT COUNT(*) FROM users WHERE username = ?", "proxyadmin").Scan(&count); err != nil {
		t.Fatalf("count bootstrapped users: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected the secret-bearing setup to create the bootstrap administrator, got %d", count)
	}
}

// TestMetricsRequiresLoopbackOrAuth proves the unauthenticated metrics route is
// not exposed to network callers while local scrapers still work.
func TestMetricsRequiresLoopbackOrAuth(t *testing.T) {
	api, _, cleanup := setupTestAPI(t)
	defer cleanup()

	router := mux.NewRouter()
	api.RegisterRoutes(router, t.TempDir())
	t.Cleanup(api.TokenRateLimiter.Stop)

	remote := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	remote.RemoteAddr = "203.0.113.10:12345"
	remoteRecorder := httptest.NewRecorder()
	router.ServeHTTP(remoteRecorder, remote)

	if remoteRecorder.Code != http.StatusForbidden {
		t.Fatalf("remote /metrics: status = %d, want %d", remoteRecorder.Code, http.StatusForbidden)
	}
	if strings.Contains(remoteRecorder.Body.String(), "go_goroutines") {
		t.Fatal("remote /metrics response leaked Prometheus telemetry")
	}

	// A same-host proxy also connects from loopback, so forwarding headers
	// must not turn a proxied request into an allowed metrics scrape.
	proxied := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	proxied.RemoteAddr = "127.0.0.1:12345"
	proxied.Header.Set("X-Forwarded-For", "203.0.113.10")
	proxiedRecorder := httptest.NewRecorder()
	router.ServeHTTP(proxiedRecorder, proxied)

	if proxiedRecorder.Code != http.StatusForbidden {
		t.Fatalf("proxied /metrics: status = %d, want %d", proxiedRecorder.Code, http.StatusForbidden)
	}
	if strings.Contains(proxiedRecorder.Body.String(), "go_goroutines") {
		t.Fatal("proxied /metrics response leaked Prometheus telemetry")
	}

	local := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	local.RemoteAddr = "127.0.0.1:12345"
	localRecorder := httptest.NewRecorder()
	router.ServeHTTP(localRecorder, local)

	if localRecorder.Code != http.StatusOK {
		t.Fatalf("loopback /metrics: status = %d, want %d", localRecorder.Code, http.StatusOK)
	}
	if !strings.Contains(localRecorder.Body.String(), "go_goroutines") {
		t.Fatal("loopback /metrics response did not contain Prometheus telemetry")
	}
}
