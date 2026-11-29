package peers

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	agentrotation "runic/internal/agent/rotation"
	"runic/internal/api/agents"
	"runic/internal/auth"
	"runic/internal/store"
	"runic/internal/testutil"
)

// withRole attaches the auth context that the RBAC middleware normally
// populates, so handler-level role checks can be exercised directly.
func withRole(r *http.Request, role string) *http.Request {
	return r.WithContext(auth.SetContextForTest(r.Context(), role, role+"user", role+"-unique-id"))
}

func TestGenerateRotationToken(t *testing.T) {
	token, err := generateRotationToken()
	if err != nil {
		t.Fatalf("generateRotationToken() error = %v", err)
	}

	if len(token) != 64 {
		t.Errorf("generateRotationToken() length = %d, want 64", len(token))
	}

	token2, err := generateRotationToken()
	if err != nil {
		t.Fatalf("generateRotationToken() second call error = %v", err)
	}

	if token == token2 {
		t.Error("generateRotationToken() generated duplicate tokens")
	}
}

func TestGenerateHMACKey(t *testing.T) {
	key, err := generateHMACKey()
	if err != nil {
		t.Fatalf("generateHMACKey() error = %v", err)
	}

	if len(key) != 64 {
		t.Errorf("generateHMACKey() length = %d, want 64", len(key))
	}

	key2, err := generateHMACKey()
	if err != nil {
		t.Fatalf("generateHMACKey() second call error = %v", err)
	}

	if key == key2 {
		t.Error("generateHMACKey() generated duplicate keys")
	}
}

func TestRotatePeerKey_Success(t *testing.T) {
	database, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	_, err := database.Exec(`
		INSERT INTO peers (hostname, ip_address, agent_key, hmac_key)
		VALUES ('test-peer', '10.0.0.1', 'test-key', 'old-hmac-key')
	`)
	if err != nil {
		t.Fatalf("failed to insert test peer: %v", err)
	}

	h := NewHandler(store.NewPeerStore(database), database, nil, nil, &testSettingsStore{db: database})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/peers/1/rotate-key", nil)
	req = muxVars(req, map[string]string{"id": "1"})
	req = withRole(req, "admin")
	rec := httptest.NewRecorder()

	h.RotatePeerKey(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("RotatePeerKey() status = %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}

	var resp map[string]interface{}
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	// Verify response contains expected fields
	if _, ok := resp["new_hmac_key"]; !ok {
		t.Error("response missing new_hmac_key")
	}
	if _, ok := resp["rotation_token"]; !ok {
		t.Error("response missing rotation_token")
	}
	if _, ok := resp["peer_id"]; !ok {
		t.Error("response missing peer_id")
	}
	if _, ok := resp["hostname"]; !ok {
		t.Error("response missing hostname")
	}

	// Verify the key was actually rotated in the database
	var storedKey, storedToken string
	var rotatedAt sql.NullString
	err = database.QueryRow(
		"SELECT hmac_key, hmac_key_rotation_token, hmac_key_last_rotated_at FROM peers WHERE id = 1",
	).Scan(&storedKey, &storedToken, &rotatedAt)
	if err != nil {
		t.Fatalf("failed to query rotated peer: %v", err)
	}

	if storedKey == "old-hmac-key" {
		t.Error("key was not rotated in database")
	}

	if storedToken == "" {
		t.Error("rotation token was not stored")
	}

	if !rotatedAt.Valid {
		t.Error("rotated_at timestamp was not set")
	}
}

func TestRotatePeerKey_NonExistentPeer(t *testing.T) {
	database, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	h := NewHandler(store.NewPeerStore(database), database, nil, nil, &testSettingsStore{db: database})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/peers/999/rotate-key", nil)
	req = muxVars(req, map[string]string{"id": "999"})
	req = withRole(req, "admin")
	rec := httptest.NewRecorder()

	h.RotatePeerKey(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Errorf("RotatePeerKey() status = %d, want %d", rec.Code, http.StatusNotFound)
	}
}

func TestRotatePeerKey_InvalidID(t *testing.T) {
	database, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	h := NewHandler(store.NewPeerStore(database), database, nil, nil, &testSettingsStore{db: database})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/peers/invalid/rotate-key", nil)
	req = muxVars(req, map[string]string{"id": "invalid"})
	req = withRole(req, "admin")
	rec := httptest.NewRecorder()

	h.RotatePeerKey(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("RotatePeerKey() status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
}

func TestRotatePeerKey_RejectsEditor(t *testing.T) {
	database, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	_, err := database.Exec(`
		INSERT INTO peers (hostname, ip_address, agent_key, hmac_key)
		VALUES ('test-peer', '10.0.0.1', 'test-key', 'old-hmac-key')
	`)
	if err != nil {
		t.Fatalf("failed to insert test peer: %v", err)
	}

	h := NewHandler(store.NewPeerStore(database), database, nil, nil, &testSettingsStore{db: database})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/peers/1/rotate-key", nil)
	req = muxVars(req, map[string]string{"id": "1"})
	req = withRole(req, "editor")
	rec := httptest.NewRecorder()

	h.RotatePeerKey(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("RotatePeerKey() status = %d, want %d: %s", rec.Code, http.StatusForbidden, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "new_hmac_key") {
		t.Error("editor response must not disclose new_hmac_key")
	}

	var storedKey string
	var storedToken sql.NullString
	var rotatedAt sql.NullString
	err = database.QueryRow(
		"SELECT hmac_key, hmac_key_rotation_token, hmac_key_last_rotated_at FROM peers WHERE id = 1",
	).Scan(&storedKey, &storedToken, &rotatedAt)
	if err != nil {
		t.Fatalf("failed to query peer after rejected rotation: %v", err)
	}
	if storedKey != "old-hmac-key" {
		t.Errorf("editor rotation changed the stored HMAC key to %q", storedKey)
	}
	if storedToken.Valid || rotatedAt.Valid {
		t.Error("editor rotation must not start a rotation")
	}
}

func TestRotatePeerKey_RejectsManualPeer(t *testing.T) {
	database, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	_, err := database.Exec(`
		INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, is_manual)
		VALUES ('manual-peer', '10.0.0.1', 'test-key', 'old-hmac-key', 1)
	`)
	if err != nil {
		t.Fatalf("failed to insert manual peer: %v", err)
	}

	h := NewHandler(store.NewPeerStore(database), database, nil, nil, &testSettingsStore{db: database})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/peers/1/rotate-key", nil)
	req = muxVars(req, map[string]string{"id": "1"})
	req = withRole(req, "admin")
	rec := httptest.NewRecorder()

	h.RotatePeerKey(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("RotatePeerKey() status = %d, want %d: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "new_hmac_key") {
		t.Error("manual peer response must not disclose new_hmac_key")
	}

	var storedKey string
	var storedToken sql.NullString
	var rotatedAt sql.NullString
	err = database.QueryRow(
		"SELECT hmac_key, hmac_key_rotation_token, hmac_key_last_rotated_at FROM peers WHERE id = 1",
	).Scan(&storedKey, &storedToken, &rotatedAt)
	if err != nil {
		t.Fatalf("failed to query peer after rejected rotation: %v", err)
	}
	if storedKey != "old-hmac-key" {
		t.Errorf("manual peer rotation changed the stored HMAC key to %q", storedKey)
	}
	if storedToken.Valid || rotatedAt.Valid {
		t.Error("manual peer rotation must not start a rotation")
	}
}

func TestAgentRotateKey_Success(t *testing.T) {
	database, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	rotateKeyRateLimiter.Reset()
	defer rotateKeyRateLimiter.Reset()

	rotationTime := time.Now().UTC().Format(time.RFC3339)
	_, err := database.Exec(`
		INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, hmac_key_rotation_token, hmac_key_last_rotated_at)
		VALUES ('test-peer', '10.0.0.1', 'test-key', 'new-hmac-key', 'valid-rotation-token', ?)
	`, rotationTime)
	if err != nil {
		t.Fatalf("failed to insert test peer: %v", err)
	}

	body := map[string]string{
		"host_id":        "host-test-peer",
		"rotation_token": "valid-rotation-token",
	}
	bodyBytes, _ := json.Marshal(body)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/rotate-key", bytes.NewReader(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	h := NewHandler(store.NewPeerStore(database), database, nil, nil, &testSettingsStore{db: database})
	h.AgentRotateKey(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("AgentRotateKey() status = %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}

	var resp map[string]interface{}
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if resp["new_hmac_key"] != "new-hmac-key" {
		t.Errorf("new_hmac_key = %v, want 'new-hmac-key'", resp["new_hmac_key"])
	}

	// The key belongs only in the authenticated response body; a header would
	// leak it into proxy and observability logs.
	if got := rec.Header().Get("X-New-HMAC-Key"); got != "" {
		t.Errorf("rotation response must not set X-New-HMAC-Key, got %q", got)
	}

	// The token must stay live after retrieval so the agent can present the
	// same value when confirming the key it just tested.
	var token sql.NullString
	err = database.QueryRow("SELECT hmac_key_rotation_token FROM peers WHERE hostname = 'test-peer'").Scan(&token)
	if err != nil {
		t.Fatalf("failed to query token: %v", err)
	}

	if !token.Valid || token.String != "valid-rotation-token" {
		t.Error("retrieval must not consume the rotation token before confirmation")
	}
}

func TestAgentRotateKey_InvalidToken(t *testing.T) {
	database, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	rotationTime := time.Now().UTC().Format(time.RFC3339)
	_, err := database.Exec(`
		INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, hmac_key_rotation_token, hmac_key_last_rotated_at)
		VALUES ('test-peer', '10.0.0.1', 'test-key', 'new-hmac-key', 'correct-token', ?)
	`, rotationTime)
	if err != nil {
		t.Fatalf("failed to insert test peer: %v", err)
	}

	body := map[string]string{
		"host_id":        "host-test-peer",
		"rotation_token": "wrong-token",
	}
	bodyBytes, _ := json.Marshal(body)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/rotate-key", bytes.NewReader(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	h := NewHandler(store.NewPeerStore(database), database, nil, nil, &testSettingsStore{db: database})
	h.AgentRotateKey(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("AgentRotateKey() status = %d, want %d: %s", rec.Code, http.StatusUnauthorized, rec.Body.String())
	}
}

// TestAgentRotateKey_ExpiredToken proves lookupRotationToken enforces the
// five-minute rotation token lifetime: an expired token is rejected with 401
// and cleared so it cannot be retried.
func TestAgentRotateKey_ExpiredToken(t *testing.T) {
	database, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	rotateKeyRateLimiter.Reset()
	defer rotateKeyRateLimiter.Reset()

	expiredTime := time.Now().UTC().Add(-10 * time.Minute).Format(time.RFC3339)
	_, err := database.Exec(`
		INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, hmac_key_rotation_token, hmac_key_last_rotated_at)
		VALUES ('test-peer', '10.0.0.1', 'test-key', 'new-hmac-key', 'expired-token', ?)
	`, expiredTime)
	if err != nil {
		t.Fatalf("failed to insert test peer: %v", err)
	}

	body := map[string]string{
		"host_id":        "host-test-peer",
		"rotation_token": "expired-token",
	}
	bodyBytes, _ := json.Marshal(body)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/rotate-key", bytes.NewReader(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	h := NewHandler(store.NewPeerStore(database), database, nil, nil, &testSettingsStore{db: database})
	h.AgentRotateKey(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("AgentRotateKey() status = %d, want %d: %s", rec.Code, http.StatusUnauthorized, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "new-hmac-key") {
		t.Error("expired token response must not disclose HMAC material")
	}

	var storedToken sql.NullString
	if err := database.QueryRow(
		"SELECT hmac_key_rotation_token FROM peers WHERE hostname = 'test-peer'",
	).Scan(&storedToken); err != nil {
		t.Fatalf("failed to query rotation token: %v", err)
	}
	if storedToken.Valid && storedToken.String != "" {
		t.Errorf("expired rotation token was not cleared: %q", storedToken.String)
	}
}

func TestAgentRotateKey_NoToken(t *testing.T) {
	database, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	_, err := database.Exec(`
		INSERT INTO peers (hostname, ip_address, agent_key, hmac_key)
		VALUES ('test-peer', '10.0.0.1', 'test-key', 'new-hmac-key')
	`)
	if err != nil {
		t.Fatalf("failed to insert test peer: %v", err)
	}

	body := map[string]string{
		"host_id":        "host-test-peer",
		"rotation_token": "any-token",
	}
	bodyBytes, _ := json.Marshal(body)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/rotate-key", bytes.NewReader(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	h := NewHandler(store.NewPeerStore(database), database, nil, nil, &testSettingsStore{db: database})
	h.AgentRotateKey(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("AgentRotateKey() status = %d, want %d: %s", rec.Code, http.StatusUnauthorized, rec.Body.String())
	}
}

func TestAgentRotateKey_RejectsManualPeer(t *testing.T) {
	database, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	rotationTime := time.Now().UTC().Format(time.RFC3339)
	_, err := database.Exec(`
		INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, hmac_key_rotation_token, hmac_key_last_rotated_at, is_manual)
		VALUES ('manual-peer', '10.0.0.1', 'test-key', 'secret-hmac-key', 'valid-rotation-token', ?, 1)
	`, rotationTime)
	if err != nil {
		t.Fatalf("failed to insert manual peer: %v", err)
	}

	body := map[string]string{
		"host_id":        "host-manual-peer",
		"rotation_token": "valid-rotation-token",
	}
	bodyBytes, _ := json.Marshal(body)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/rotate-key", bytes.NewReader(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "203.0.113.60:12345"
	rec := httptest.NewRecorder()

	h := NewHandler(store.NewPeerStore(database), database, nil, nil, &testSettingsStore{db: database})
	h.AgentRotateKey(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("AgentRotateKey() status = %d, want %d: %s", rec.Code, http.StatusUnauthorized, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "secret-hmac-key") {
		t.Error("manual peer response must not disclose HMAC material")
	}
	if got := rec.Header().Get("X-New-HMAC-Key"); got != "" {
		t.Errorf("manual peer response must not set X-New-HMAC-Key, got %q", got)
	}

	var storedToken sql.NullString
	if err := database.QueryRow("SELECT hmac_key_rotation_token FROM peers WHERE hostname = 'manual-peer'").Scan(&storedToken); err != nil {
		t.Fatalf("failed to query rotation token: %v", err)
	}
	if !storedToken.Valid || storedToken.String != "valid-rotation-token" {
		t.Error("manual peer rotation token must not be consumed")
	}
}

func TestAgentRotateKey_MissingFields(t *testing.T) {
	tests := []struct {
		name string
		body map[string]string
	}{
		{
			name: "missing host_id",
			body: map[string]string{
				"rotation_token": "some-token",
			},
		},
		{
			name: "missing rotation_token",
			body: map[string]string{
				"host_id": "host-test-peer",
			},
		},
		{
			name: "empty body",
			body: map[string]string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			database, cleanup := testutil.SetupTestDB(t)
			defer cleanup()

			h := NewHandler(store.NewPeerStore(database), database, nil, nil, &testSettingsStore{db: database})

			bodyBytes, _ := json.Marshal(tt.body)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/rotate-key", bytes.NewReader(bodyBytes))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()

			h.AgentRotateKey(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Errorf("AgentRotateKey() status = %d, want %d: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
			}
		})
	}
}

func TestAgentRotateKey_InvalidJSON(t *testing.T) {
	database, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	h := NewHandler(store.NewPeerStore(database), database, nil, nil, &testSettingsStore{db: database})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/rotate-key", strings.NewReader("not-json"))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	h.AgentRotateKey(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("AgentRotateKey() status = %d, want %d: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
	}
}

// TestAgentRotateKey_TokenConsumedOnConfirm proves the rotation token survives
// retrieval (so the agent can retrieve, test, then confirm) and is consumed
// only when the rotation is confirmed.
func TestAgentRotateKey_TokenConsumedOnConfirm(t *testing.T) {
	database, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	rotateKeyRateLimiter.Reset()
	defer rotateKeyRateLimiter.Reset()
	confirmRotationRateLimiter.Reset()
	defer confirmRotationRateLimiter.Reset()

	rotationTime := time.Now().UTC().Format(time.RFC3339)
	_, err := database.Exec(`
		INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, hmac_key_rotation_token, hmac_key_last_rotated_at)
		VALUES ('test-peer', '10.0.0.1', 'test-key', 'new-hmac-key', 'single-use-token', ?)
	`, rotationTime)
	if err != nil {
		t.Fatalf("failed to insert test peer: %v", err)
	}

	h := NewHandler(store.NewPeerStore(database), database, nil, nil, &testSettingsStore{db: database})

	retrieve := func() *httptest.ResponseRecorder {
		body := map[string]string{
			"host_id":        "host-test-peer",
			"rotation_token": "single-use-token",
		}
		bodyBytes, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/rotate-key", bytes.NewReader(bodyBytes))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.AgentRotateKey(rec, req)
		return rec
	}

	// Retrieval is repeatable until confirmation so the agent can retry the
	// key test without losing its only chance to confirm.
	if rec := retrieve(); rec.Code != http.StatusOK {
		t.Fatalf("First rotation failed: %s", rec.Body.String())
	}
	if rec := retrieve(); rec.Code != http.StatusOK {
		t.Fatalf("Second retrieval failed: %s", rec.Body.String())
	}

	confirmBody := map[string]string{
		"host_id":        "host-test-peer",
		"rotation_token": "single-use-token",
	}
	confirmBodyBytes, _ := json.Marshal(confirmBody)
	confirmReq := httptest.NewRequest(http.MethodPost, "/api/v1/agent/confirm-rotation", bytes.NewReader(confirmBodyBytes))
	confirmReq.Header.Set("Content-Type", "application/json")
	confirmRec := httptest.NewRecorder()
	h.AgentConfirmRotation(confirmRec, confirmReq)
	if confirmRec.Code != http.StatusOK {
		t.Fatalf("confirmation failed: %s", confirmRec.Body.String())
	}

	// Once confirmed, the token is consumed and can never retrieve or
	// confirm again.
	if rec := retrieve(); rec.Code != http.StatusUnauthorized {
		t.Errorf("retrieval after confirmation status = %d, want %d: %s", rec.Code, http.StatusUnauthorized, rec.Body.String())
	}
	reconfirmReq := httptest.NewRequest(http.MethodPost, "/api/v1/agent/confirm-rotation", bytes.NewReader(confirmBodyBytes))
	reconfirmReq.Header.Set("Content-Type", "application/json")
	reconfirmRec := httptest.NewRecorder()
	h.AgentConfirmRotation(reconfirmRec, reconfirmReq)
	if reconfirmRec.Code != http.StatusUnauthorized {
		t.Errorf("second confirmation status = %d, want %d: %s", reconfirmRec.Code, http.StatusUnauthorized, reconfirmRec.Body.String())
	}
}

func TestAgentConfirmRotation_Success(t *testing.T) {
	database, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	rotationTime := time.Now().UTC().Add(-1 * time.Minute).Format(time.RFC3339)
	_, err := database.Exec(`
		INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, hmac_key_rotation_token, hmac_key_last_rotated_at)
		VALUES ('test-peer', '10.0.0.1', 'test-key', 'new-hmac-key', 'valid-rotation-token', ?)
	`, rotationTime)
	if err != nil {
		t.Fatalf("failed to insert test peer: %v", err)
	}

	body := map[string]string{
		"host_id":        "host-test-peer",
		"rotation_token": "valid-rotation-token",
	}
	bodyBytes, _ := json.Marshal(body)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/confirm-rotation", bytes.NewReader(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	h := NewHandler(store.NewPeerStore(database), database, nil, nil, &testSettingsStore{db: database})
	h.AgentConfirmRotation(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("AgentConfirmRotation() status = %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}

	var resp map[string]string
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if resp["status"] != "confirmed" {
		t.Errorf("status = %s, want 'confirmed'", resp["status"])
	}
}

// TestAgentConfirmRotation_UnknownPeerReturnsGenericUnauthorized verifies the
// public endpoint does not reveal whether a hostname exists: an unknown peer
// gets the same generic rejection as a manual peer instead of a 404.
func TestAgentConfirmRotation_UnknownPeerReturnsGenericUnauthorized(t *testing.T) {
	database, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	h := NewHandler(store.NewPeerStore(database), database, nil, nil, &testSettingsStore{db: database})

	body := map[string]string{
		"host_id": "host-nonexistent",
	}
	bodyBytes, _ := json.Marshal(body)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/confirm-rotation", bytes.NewReader(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	h.AgentConfirmRotation(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("AgentConfirmRotation() status = %d, want %d: %s", rec.Code, http.StatusUnauthorized, rec.Body.String())
	}
}

// TestConfirmRotation_UnknownAndManualPeersAreIndistinguishable guards the
// manual-peer guard against becoming an existence oracle: an unauthenticated
// caller must receive the identical status and body for a hostname that does
// not exist and for one that belongs to a manual peer.
func TestConfirmRotation_UnknownAndManualPeersAreIndistinguishable(t *testing.T) {
	database, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	rotationTime := time.Now().UTC().Add(-1 * time.Minute).Format(time.RFC3339)
	_, err := database.Exec(`
		INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, hmac_key_rotation_token, hmac_key_last_rotated_at, is_manual)
		VALUES ('manual-peer', '10.0.0.1', 'test-key', 'secret-hmac-key', 'valid-rotation-token', ?, 1)
	`, rotationTime)
	if err != nil {
		t.Fatalf("failed to insert manual peer: %v", err)
	}

	confirmRotationRateLimiter.Reset()
	defer confirmRotationRateLimiter.Reset()

	h := NewHandler(store.NewPeerStore(database), database, nil, nil, &testSettingsStore{db: database})

	call := func(hostID string) *httptest.ResponseRecorder {
		body := map[string]string{
			"host_id":        hostID,
			"rotation_token": "valid-rotation-token",
		}
		bodyBytes, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/confirm-rotation", bytes.NewReader(bodyBytes))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "203.0.113.62:12345"
		rec := httptest.NewRecorder()
		h.AgentConfirmRotation(rec, req)
		return rec
	}

	unknown := call("host-nonexistent-peer")
	manual := call("host-manual-peer")

	if unknown.Code != manual.Code {
		t.Fatalf("status differs for unknown vs manual peer: unknown = %d, manual = %d", unknown.Code, manual.Code)
	}
	if unknown.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d: %s", unknown.Code, http.StatusUnauthorized, unknown.Body.String())
	}
	if unknown.Body.String() != manual.Body.String() {
		t.Errorf("body differs for unknown vs manual peer: unknown = %q, manual = %q", unknown.Body.String(), manual.Body.String())
	}

	var storedToken sql.NullString
	if err := database.QueryRow("SELECT hmac_key_rotation_token FROM peers WHERE hostname = 'manual-peer'").Scan(&storedToken); err != nil {
		t.Fatalf("failed to query rotation token: %v", err)
	}
	if !storedToken.Valid || storedToken.String != "valid-rotation-token" {
		t.Error("manual peer rotation token must not be consumed by the rejected request")
	}
}

// TestConfirmRotation_FailureBranchesAreIndistinguishable guards the public
// confirm-rotation endpoint against becoming a hostname existence oracle. A
// caller that supplies only host_id must get the identical status and body for
// an unknown hostname, a manual peer, an agent peer with no rotation, an agent
// peer whose rotation was recently completed, and agents whose rotation token
// is missing or expired.
func TestConfirmRotation_FailureBranchesAreIndistinguishable(t *testing.T) {
	database, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	now := time.Now().UTC()
	liveRotation := now.Add(-1 * time.Minute).Format(time.RFC3339)
	expiredRotation := now.Add(-15 * time.Minute).Format(time.RFC3339)

	_, err := database.Exec(`
		INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, hmac_key_rotation_token, hmac_key_last_rotated_at, is_manual)
		VALUES
			('manual-peer', '10.0.0.1', 'manual-key', 'manual-hmac-key', 'manual-token', ?, 1),
			('idle-peer', '10.0.0.2', 'idle-key', 'idle-hmac-key', NULL, NULL, 0),
			('rotating-peer', '10.0.0.3', 'rotating-key', 'rotating-hmac-key', 'live-token', ?, 0),
			('completed-peer', '10.0.0.4', 'completed-key', 'completed-hmac-key', NULL, ?, 0),
			('expired-peer', '10.0.0.5', 'expired-key', 'expired-hmac-key', 'expired-token', ?, 0)
	`, liveRotation, liveRotation, liveRotation, expiredRotation)
	if err != nil {
		t.Fatalf("failed to insert test peers: %v", err)
	}

	confirmRotationRateLimiter.Reset()
	defer confirmRotationRateLimiter.Reset()

	h := NewHandler(store.NewPeerStore(database), database, nil, nil, &testSettingsStore{db: database})

	call := func(hostID string) *httptest.ResponseRecorder {
		bodyBytes, _ := json.Marshal(map[string]string{"host_id": hostID})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/confirm-rotation", bytes.NewReader(bodyBytes))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "203.0.113.63:12345"
		rec := httptest.NewRecorder()
		h.AgentConfirmRotation(rec, req)
		return rec
	}

	cases := []struct {
		name   string
		hostID string
	}{
		{"unknown hostname", "host-unknown-peer"},
		{"manual peer", "host-manual-peer"},
		{"no rotation", "host-idle-peer"},
		{"recently completed rotation", "host-completed-peer"},
		{"missing token", "host-rotating-peer"},
		{"expired token", "host-expired-peer"},
	}

	want := call(cases[0].hostID)
	if want.Code != http.StatusUnauthorized {
		t.Fatalf("%s: status = %d, want %d: %s", cases[0].name, want.Code, http.StatusUnauthorized, want.Body.String())
	}
	if !strings.Contains(want.Body.String(), "invalid rotation token") {
		t.Fatalf("%s: body = %q, want the generic invalid rotation token error", cases[0].name, want.Body.String())
	}
	for _, tc := range cases[1:] {
		got := call(tc.hostID)
		if got.Code != want.Code {
			t.Errorf("%s: status = %d, want %d: %s", tc.name, got.Code, want.Code, got.Body.String())
			continue
		}
		if got.Body.String() != want.Body.String() {
			t.Errorf("%s: body = %q, want %q", tc.name, got.Body.String(), want.Body.String())
		}
	}
}

func TestAgentConfirmRotation_MissingHostID(t *testing.T) {
	database, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	h := NewHandler(store.NewPeerStore(database), database, nil, nil, &testSettingsStore{db: database})

	body := map[string]string{}
	bodyBytes, _ := json.Marshal(body)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/confirm-rotation", bytes.NewReader(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	h.AgentConfirmRotation(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("AgentConfirmRotation() status = %d, want %d: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
	}
}

func TestAgentConfirmRotation_RejectsManualPeer(t *testing.T) {
	database, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	rotationTime := time.Now().UTC().Add(-1 * time.Minute).Format(time.RFC3339)
	_, err := database.Exec(`
		INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, hmac_key_rotation_token, hmac_key_last_rotated_at, is_manual)
		VALUES ('manual-peer', '10.0.0.1', 'test-key', 'secret-hmac-key', 'valid-rotation-token', ?, 1)
	`, rotationTime)
	if err != nil {
		t.Fatalf("failed to insert manual peer: %v", err)
	}

	body := map[string]string{
		"host_id":        "host-manual-peer",
		"rotation_token": "valid-rotation-token",
	}
	bodyBytes, _ := json.Marshal(body)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/confirm-rotation", bytes.NewReader(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "203.0.113.61:12345"
	rec := httptest.NewRecorder()

	h := NewHandler(store.NewPeerStore(database), database, nil, nil, &testSettingsStore{db: database})
	h.AgentConfirmRotation(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("AgentConfirmRotation() status = %d, want %d: %s", rec.Code, http.StatusUnauthorized, rec.Body.String())
	}

	var storedToken sql.NullString
	var rotatedAt sql.NullString
	if err := database.QueryRow(
		"SELECT hmac_key_rotation_token, hmac_key_last_rotated_at FROM peers WHERE hostname = 'manual-peer'",
	).Scan(&storedToken, &rotatedAt); err != nil {
		t.Fatalf("failed to query peer after rejected confirmation: %v", err)
	}
	if !storedToken.Valid || storedToken.String != "valid-rotation-token" {
		t.Error("manual peer rotation token must not be consumed")
	}
	if !rotatedAt.Valid || rotatedAt.String != rotationTime {
		t.Errorf("manual peer confirmation changed hmac_key_last_rotated_at to %q", rotatedAt.String)
	}
}

func TestConcurrentRotation(t *testing.T) {
	database, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	rotationTime := time.Now().UTC().Format(time.RFC3339)
	_, err := database.Exec(`
		INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, hmac_key_rotation_token, hmac_key_last_rotated_at)
		VALUES ('test-peer', '10.0.0.1', 'test-key', 'test-hmac', 'concurrent-token', ?)
	`, rotationTime)
	if err != nil {
		t.Fatalf("failed to insert test peer: %v", err)
	}

	// Use a transaction to simulate atomic token consumption (like AgentRotateKey does)
	tx, err := database.Begin()
	if err != nil {
		t.Fatalf("failed to begin transaction: %v", err)
	}

	// First claim the token
	var peerID int
	var hmacKey string
	err = tx.QueryRow(`
		SELECT id, hmac_key FROM peers 
		WHERE hostname = ? AND hmac_key_rotation_token = ? AND hmac_key_last_rotated_at > datetime('now', '-5 minutes')
	`, "test-peer", "concurrent-token").Scan(&peerID, &hmacKey)

	if err != nil {
		tx.Rollback()
		t.Fatalf("first claim failed: %v", err)
	}

	// Consume the token
	_, err = tx.Exec("UPDATE peers SET hmac_key_rotation_token = NULL WHERE id = ?", peerID)
	if err != nil {
		tx.Rollback()
		t.Fatalf("failed to consume token: %v", err)
	}

	if err := tx.Commit(); err != nil {
		t.Fatalf("failed to commit: %v", err)
	}

	// Second attempt should fail (token already consumed)
	tx2, err := database.Begin()
	if err != nil {
		t.Fatalf("failed to begin second transaction: %v", err)
	}

	err = tx2.QueryRow(`
		SELECT id, hmac_key FROM peers 
		WHERE hostname = ? AND hmac_key_rotation_token = ? AND hmac_key_last_rotated_at > datetime('now', '-5 minutes')
	`, "test-peer", "concurrent-token").Scan(&peerID, &hmacKey)

	tx2.Rollback()

	if err == nil {
		t.Error("second claim should have failed but succeeded - race condition not prevented")
	}
}

func TestFullRotationWorkflow(t *testing.T) {
	database, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	rotateKeyRateLimiter.Reset()
	defer rotateKeyRateLimiter.Reset()
	confirmRotationRateLimiter.Reset()
	defer confirmRotationRateLimiter.Reset()

	// Step 1: Insert peer with initial key
	_, err := database.Exec(`
		INSERT INTO peers (hostname, ip_address, agent_key, hmac_key)
		VALUES ('test-peer', '10.0.0.1', 'test-key', 'initial-hmac-key')
	`)
	if err != nil {
		t.Fatalf("failed to insert test peer: %v", err)
	}

	h := NewHandler(store.NewPeerStore(database), database, nil, nil, &testSettingsStore{db: database})

	// Step 2: Admin initiates rotation
	req := httptest.NewRequest(http.MethodPost, "/api/v1/peers/1/rotate-key", nil)
	req = muxVars(req, map[string]string{"id": "1"})
	req = withRole(req, "admin")
	rec := httptest.NewRecorder()
	h.RotatePeerKey(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("RotatePeerKey() failed: %s", rec.Body.String())
	}

	var rotateResp map[string]interface{}
	if err := json.NewDecoder(rec.Body).Decode(&rotateResp); err != nil {
		t.Fatalf("failed to decode rotation response: %v", err)
	}

	rotationToken, ok := rotateResp["rotation_token"].(string)
	if !ok {
		t.Fatal("rotation_token not found in response")
	}

	newHMACKey, ok := rotateResp["new_hmac_key"].(string)
	if !ok {
		t.Fatal("new_hmac_key not found in response")
	}

	// Step 3: Agent retrieves the new key with the rotation token. Retrieval
	// leaves the token live for the confirmation step.
	agentBody := map[string]string{
		"host_id":        "host-test-peer",
		"rotation_token": rotationToken,
	}
	agentBodyBytes, _ := json.Marshal(agentBody)

	agentReq := httptest.NewRequest(http.MethodPost, "/api/v1/agent/rotate-key", bytes.NewReader(agentBodyBytes))
	agentReq.Header.Set("Content-Type", "application/json")
	agentRec := httptest.NewRecorder()
	h.AgentRotateKey(agentRec, agentReq)

	if agentRec.Code != http.StatusOK {
		t.Fatalf("AgentRotateKey() failed: %s", agentRec.Body.String())
	}

	var agentResp map[string]interface{}
	if err := json.NewDecoder(agentRec.Body).Decode(&agentResp); err != nil {
		t.Fatalf("failed to decode agent response: %v", err)
	}

	if agentResp["new_hmac_key"] != newHMACKey {
		t.Errorf("agent received key %v, want %v", agentResp["new_hmac_key"], newHMACKey)
	}

	// Step 4: Agent confirms the rotation with the same rotation token. The
	// confirmation consumes the token.
	confirmBody := map[string]string{
		"host_id":        "host-test-peer",
		"rotation_token": rotationToken,
	}
	confirmBodyBytes, _ := json.Marshal(confirmBody)

	confirmReq := httptest.NewRequest(http.MethodPost, "/api/v1/agent/confirm-rotation", bytes.NewReader(confirmBodyBytes))
	confirmReq.Header.Set("Content-Type", "application/json")
	confirmRec := httptest.NewRecorder()
	h.AgentConfirmRotation(confirmRec, confirmReq)

	if confirmRec.Code != http.StatusOK {
		t.Fatalf("AgentConfirmRotation() failed: %s", confirmRec.Body.String())
	}

	var confirmResp map[string]string
	if err := json.NewDecoder(confirmRec.Body).Decode(&confirmResp); err != nil {
		t.Fatalf("failed to decode confirmation response: %v", err)
	}
	if confirmResp["status"] != "confirmed" {
		t.Errorf("confirmation status = %q, want %q", confirmResp["status"], "confirmed")
	}
}

func TestAgentRotateKey_RateLimitIgnoresSpoofedXFF(t *testing.T) {
	database, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	rotateKeyRateLimiter.Reset()
	defer rotateKeyRateLimiter.Reset()

	h := NewHandler(store.NewPeerStore(database), database, nil, nil, &testSettingsStore{db: database})

	// Same TCP peer rotating X-Forwarded-For/X-Real-IP per request must
	// share one 10/min bucket keyed on RemoteAddrIP: the first 10 pass
	// through to the handler (401 for the bogus token), the 11th with a
	// fresh spoofed header is still 429.
	remoteAddr := "203.0.113.40:12345"
	for i := 0; i < 10; i++ {
		body := map[string]string{
			"host_id":        "host-test-peer",
			"rotation_token": "wrong-token",
		}
		bodyBytes, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/rotate-key", bytes.NewReader(bodyBytes))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = remoteAddr
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", i+1))
		req.Header.Set("X-Real-IP", fmt.Sprintf("192.0.2.%d", i+1))
		rec := httptest.NewRecorder()
		h.AgentRotateKey(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			t.Fatalf("rate limited too early at request %d with rotated XFF", i+1)
		}
	}

	body := map[string]string{
		"host_id":        "host-test-peer",
		"rotation_token": "wrong-token",
	}
	bodyBytes, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/rotate-key", bytes.NewReader(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = remoteAddr
	req.Header.Set("X-Forwarded-For", "198.51.100.99")
	req.Header.Set("X-Real-IP", "192.0.2.99")
	rec := httptest.NewRecorder()
	h.AgentRotateKey(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Errorf("expected 429 on 11th request with rotated XFF, got %d (XFF rotation bypassed rotate-key limiter)", rec.Code)
	}
}

func TestAgentConfirmRotation_RateLimitIgnoresSpoofedXFF(t *testing.T) {
	database, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	confirmRotationRateLimiter.Reset()
	defer confirmRotationRateLimiter.Reset()

	h := NewHandler(store.NewPeerStore(database), database, nil, nil, &testSettingsStore{db: database})

	// Same TCP peer rotating X-Forwarded-For/X-Real-IP per request must
	// share one 20/min bucket keyed on RemoteAddrIP: the first 20 pass
	// through to the handler (401 for the unknown host), the 21st with a
	// fresh spoofed header is still 429.
	remoteAddr := "203.0.113.41:12345"
	for i := 0; i < 20; i++ {
		body := map[string]string{"host_id": "host-nonexistent-peer"}
		bodyBytes, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/confirm-rotation", bytes.NewReader(bodyBytes))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = remoteAddr
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", i+1))
		req.Header.Set("X-Real-IP", fmt.Sprintf("192.0.2.%d", i+1))
		rec := httptest.NewRecorder()
		h.AgentConfirmRotation(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			t.Fatalf("rate limited too early at request %d with rotated XFF", i+1)
		}
	}

	body := map[string]string{"host_id": "host-nonexistent-peer"}
	bodyBytes, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/confirm-rotation", bytes.NewReader(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = remoteAddr
	req.Header.Set("X-Forwarded-For", "198.51.100.99")
	req.Header.Set("X-Real-IP", "192.0.2.99")
	rec := httptest.NewRecorder()
	h.AgentConfirmRotation(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Errorf("expected 429 on 21st request with rotated XFF, got %d (XFF rotation bypassed confirm-rotation limiter)", rec.Code)
	}
}

// TestAgentRotationEndToEnd drives the agent rotation manager against the real
// admin-initiate, check, retrieve, test-key, and confirm handlers. It proves
// the client and server agree on the rotation token protocol: retrieval leaves
// the token live, the agent signs a test message with the new key, and only
// confirmation consumes the token.
func TestAgentRotationEndToEnd(t *testing.T) {
	database, cleanup := testutil.SetupTestDBWithSecret(t)
	defer cleanup()

	rotateKeyRateLimiter.Reset()
	defer rotateKeyRateLimiter.Reset()
	confirmRotationRateLimiter.Reset()
	defer confirmRotationRateLimiter.Reset()

	const (
		hostname   = "e2e-peer"
		hostID     = "host-" + hostname
		oldHMACKey = "old-hmac-key-for-e2e-rotation-000000000000"
	)

	now := time.Now()
	jwtToken := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"sub":  hostID,
		"type": "agent",
		"jti":  "e2e-agent-jti",
		"iat":  now.Unix(),
		"exp":  now.Add(72 * time.Hour).Unix(),
	})
	agentToken, err := jwtToken.SignedString([]byte(testutil.TestAgentJWTSecret))
	if err != nil {
		t.Fatalf("sign agent token: %v", err)
	}

	res, err := database.Exec(`
		INSERT INTO peers (hostname, ip_address, agent_key, agent_token, hmac_key, status)
		VALUES (?, '10.0.0.30', 'agent-key-e2e', ?, ?, 'online')
	`, hostname, agentToken, oldHMACKey)
	if err != nil {
		t.Fatalf("insert peer: %v", err)
	}
	peerID, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("peer id: %v", err)
	}

	peerStore := store.NewPeerStore(database)
	peersHandler := NewHandler(peerStore, database, nil, nil, &testSettingsStore{db: database})
	agentsHandler := agents.NewHandler(
		peerStore,
		store.NewDashboardStore(database, database),
		nil,
		store.NewImportStore(database, peerStore, store.NewGroupStore(database), store.NewServiceStore(database)),
		store.NewTokenStore(database),
		database,
	)

	router := http.NewServeMux()
	router.HandleFunc(fmt.Sprintf("/api/v1/peers/%d/rotate-key", peerID), func(w http.ResponseWriter, r *http.Request) {
		r = muxVars(r, map[string]string{"id": fmt.Sprintf("%d", peerID)})
		peersHandler.RotatePeerKey(w, withRole(r, "admin"))
	})
	router.HandleFunc("/api/v1/agent/check-rotation", agentsHandler.AgentAuthMiddleware(agentsHandler.AgentCheckRotation))
	router.HandleFunc("/api/v1/agent/rotate-key", peersHandler.AgentRotateKey)
	router.HandleFunc("/api/v1/agent/test-key", agentsHandler.AgentAuthMiddleware(agentsHandler.AgentTestKey))
	router.HandleFunc("/api/v1/agent/confirm-rotation", peersHandler.AgentConfirmRotation)

	server := httptest.NewServer(router)
	defer server.Close()

	rotateResp, err := server.Client().Post(
		fmt.Sprintf("%s/api/v1/peers/%d/rotate-key", server.URL, peerID), "application/json", nil)
	if err != nil {
		t.Fatalf("admin rotate-key request: %v", err)
	}
	defer func() { _ = rotateResp.Body.Close() }()
	if rotateResp.StatusCode != http.StatusOK {
		t.Fatalf("admin rotate-key status = %d, want %d", rotateResp.StatusCode, http.StatusOK)
	}
	var rotated struct {
		NewHMACKey string `json:"new_hmac_key"`
	}
	if err := json.NewDecoder(rotateResp.Body).Decode(&rotated); err != nil {
		t.Fatalf("decode admin rotate-key response: %v", err)
	}
	if rotated.NewHMACKey == "" || rotated.NewHMACKey == oldHMACKey {
		t.Fatalf("admin rotate-key returned invalid replacement key %q", rotated.NewHMACKey)
	}

	manager := agentrotation.NewManager(server.Client())
	newKey, err := manager.CheckAndRotate(context.Background(), oldHMACKey, agentToken, server.URL, hostID)
	if err != nil {
		t.Fatalf("CheckAndRotate failed: %v", err)
	}
	if manager.GetState() != agentrotation.StateConfirmed {
		t.Fatalf("rotation state = %s, want %s", manager.GetState(), agentrotation.StateConfirmed)
	}
	if newKey != rotated.NewHMACKey {
		t.Errorf("agent received key %q, want %q", newKey, rotated.NewHMACKey)
	}

	var storedKey string
	var storedToken sql.NullString
	var rotatedAt sql.NullString
	if err := database.QueryRow(
		"SELECT hmac_key, hmac_key_rotation_token, hmac_key_last_rotated_at FROM peers WHERE id = ?", peerID,
	).Scan(&storedKey, &storedToken, &rotatedAt); err != nil {
		t.Fatalf("query rotated peer: %v", err)
	}
	if storedKey != newKey {
		t.Errorf("stored HMAC key = %q, want agent-confirmed key %q", storedKey, newKey)
	}
	if storedToken.Valid && storedToken.String != "" {
		t.Error("rotation token was not consumed by confirmation")
	}
	if !rotatedAt.Valid {
		t.Error("completed rotation did not record hmac_key_last_rotated_at")
	}
}
