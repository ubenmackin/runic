package agents

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	runiccommon "runic/internal/common"
	"runic/internal/models"
	"runic/internal/store"
	"runic/internal/testutil"
)

func generateValidAgentToken(t *testing.T, db *sql.DB, hostname string) string {
	t.Helper()
	ds := store.NewDashboardStore(db, db)
	tokenStr, err := generateAgentToken(context.Background(), ds, hostname)
	if err != nil {
		t.Fatalf("failed to generate token: %v", err)
	}
	return tokenStr
}

var muxVars = testutil.MuxVars

func makeAuthRequest(t *testing.T, db *sql.DB, method, url string, body string, peerHostname string) *http.Request {
	req := httptest.NewRequest(method, url, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if peerHostname != "" {
		token := generateValidAgentToken(t, db, peerHostname)
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return req
}

// =============================================================================
// =============================================================================

func TestAgentAuthMiddleware(t *testing.T) {
	tests := []struct {
		name       string
		setup      func(t *testing.T, db *sql.DB)
		authHeader string
		wantCode   int
	}{
		{
			name:       "missing Authorization header",
			setup:      nil,
			authHeader: "",
			wantCode:   http.StatusUnauthorized,
		},
		{
			name:       "empty Bearer token",
			setup:      nil,
			authHeader: "Bearer ",
			wantCode:   http.StatusUnauthorized,
		},
		{
			name:       "invalid Bearer format - no space",
			setup:      nil,
			authHeader: "BearerToken123",
			wantCode:   http.StatusUnauthorized,
		},
		{
			name: "expired JWT token",
			setup: func(t *testing.T, db *sql.DB) {
				db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key) VALUES (?, ?, ?, ?)`,
					"test-agent", "10.0.0.1", "agent-key-test", "test-hmac-key")
			},
			authHeader: "Bearer expired-token",
			wantCode:   http.StatusUnauthorized,
		},
		{
			name: "invalid JWT - wrong signature",
			setup: func(t *testing.T, db *sql.DB) {
				db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key) VALUES (?, ?, ?, ?)`,
					"test-agent", "10.0.0.1", "agent-key-test", "test-hmac-key")
			},
			authHeader: "Bearer wrong-signature-token",
			wantCode:   http.StatusUnauthorized,
		},
		{
			name: "valid JWT but wrong type claim",
			authHeader: func() string {
				secretStr := testutil.TestAgentJWTSecret
				token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
					"sub":  "host-test-agent",
					"type": "not-agent", // wrong type
					"iat":  time.Now().Unix(),
					"exp":  time.Now().Add(72 * time.Hour).Unix(),
				})
				tokenStr, _ := token.SignedString([]byte(secretStr))
				return "Bearer " + tokenStr
			}(),
			wantCode: http.StatusUnauthorized,
		},
		{
			name: "valid JWT but missing sub claim",
			authHeader: func() string {
				secretStr := testutil.TestAgentJWTSecret
				token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
					"type": "agent",
					"iat":  time.Now().Unix(),
					"exp":  time.Now().Add(72 * time.Hour).Unix(),
				})
				tokenStr, _ := token.SignedString([]byte(secretStr))
				return "Bearer " + tokenStr
			}(),
			wantCode: http.StatusUnauthorized,
		},
		{
			name: "valid JWT - passes through",
			setup: func(t *testing.T, db *sql.DB) {
				db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key) VALUES (?, ?, ?, ?)`,
					"test-agent", "10.0.0.1", "agent-key-test", "test-hmac-key")
			},
			authHeader: "Bearer valid-token",
			wantCode:   http.StatusOK,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db, cleanup := testutil.SetupTestDBWithSecret(t)
			defer cleanup()

			if tt.setup != nil {
				tt.setup(t, db)
			}

			authHeader := tt.authHeader
			// Special handling for valid JWT - generate actual token
			if tt.name == "valid JWT - passes through" {
				authHeader = "Bearer " + generateValidAgentToken(t, db, "test-agent")
			}

			req := httptest.NewRequest("GET", "/test", nil)
			if authHeader != "" {
				req.Header.Set("Authorization", authHeader)
			}
			w := httptest.NewRecorder()

			handler := NewHandler(store.NewPeerStore(db), store.NewDashboardStore(db, db), nil, store.NewImportStore(db, store.NewPeerStore(db), store.NewGroupStore(db), store.NewServiceStore(db)), store.NewTokenStore(db), db)

			// Track if next handler was called
			nextCalled := false
			nextHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				nextCalled = true
				w.WriteHeader(http.StatusOK)
			})

			handler.AgentAuthMiddleware(nextHandler).ServeHTTP(w, req)

			if w.Code != tt.wantCode {
				t.Errorf("expected status %d, got %d: %s", tt.wantCode, w.Code, w.Body.String())
			}

			if tt.wantCode == http.StatusOK && !nextCalled {
				t.Error("expected next handler to be called")
			}
		})
	}
}

// TestAgentAuthMiddlewareRejectsManualPeer verifies a structurally valid agent
// JWT cannot be used for a manual peer: manual peers have no agent and every
// agent endpoint must reject them.
func TestAgentAuthMiddlewareRejectsManualPeer(t *testing.T) {
	db, cleanup := testutil.SetupTestDBWithSecret(t)
	defer cleanup()

	if _, err := db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, is_manual) VALUES (?, ?, ?, ?, 1)`,
		"manual-agent", "10.0.0.5", "manual-key", "manual-hmac"); err != nil {
		t.Fatalf("insert manual peer: %v", err)
	}

	req := makeAuthRequest(t, db, "GET", "/api/v1/agent/heartbeat", "", "manual-agent")
	w := httptest.NewRecorder()

	handler := newAgentTestHandler(db)
	nextCalled := false
	handler.AgentAuthMiddleware(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusOK)
	}).ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 for manual peer, got %d: %s", w.Code, w.Body.String())
	}
	if nextCalled {
		t.Error("manual peer must not reach the agent handler")
	}
}

// TestAgentStreamStillValidClosesOnRevocationAndDeletion proves an agent SSE
// stream's credential is revalidated after the handshake: revoking the token's
// jti or deleting the peer makes an already-connected stream invalid.
func TestAgentStreamStillValidClosesOnRevocationAndDeletion(t *testing.T) {
	db, cleanup := testutil.SetupTestDBWithSecret(t)
	defer cleanup()

	if _, err := db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key) VALUES (?, ?, ?, ?)`,
		"stream-agent", "10.0.0.9", "agent-key-stream", "hmac-key-stream"); err != nil {
		t.Fatalf("insert peer: %v", err)
	}

	handler := newAgentTestHandler(db)
	authenticate := func(token string) context.Context {
		t.Helper()
		var streamCtx context.Context
		req := httptest.NewRequest("GET", "/api/v1/agent/events/host-stream-agent", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		handler.AgentAuthMiddleware(func(w http.ResponseWriter, r *http.Request) {
			streamCtx = r.Context()
			w.WriteHeader(http.StatusOK)
		}).ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("agent auth: expected status %d, got %d: %s", http.StatusOK, w.Code, w.Body.String())
		}
		if streamCtx == nil {
			t.Fatal("agent auth did not populate request context")
		}
		return streamCtx
	}

	token := generateValidAgentToken(t, db, "stream-agent")
	streamCtx := authenticate(token)
	if !handler.agentStreamStillValid(streamCtx) {
		t.Fatal("expected a fresh agent stream credential to be valid")
	}

	parsed, err := jwt.Parse(token, func(t *jwt.Token) (interface{}, error) {
		return []byte(testutil.TestAgentJWTSecret), nil
	})
	if err != nil || !parsed.Valid {
		t.Fatalf("parse agent token: %v", err)
	}
	claims, ok := parsed.Claims.(jwt.MapClaims)
	if !ok {
		t.Fatal("unexpected agent claims type")
	}
	jti, _ := claims["jti"].(string)
	exp, _ := claims["exp"].(float64)
	if jti == "" {
		t.Fatal("agent token missing jti")
	}
	if err := handler.TokenStore.RevokeToken(context.Background(), jti, time.Unix(int64(exp), 0), "agent"); err != nil {
		t.Fatalf("revoke agent token: %v", err)
	}
	if handler.agentStreamStillValid(streamCtx) {
		t.Fatal("expected the stream credential to be invalid after revocation")
	}

	// A fresh token is valid until the peer row disappears.
	freshCtx := authenticate(generateValidAgentToken(t, db, "stream-agent"))
	if !handler.agentStreamStillValid(freshCtx) {
		t.Fatal("expected a fresh agent stream credential to be valid")
	}
	if _, err := db.Exec("DELETE FROM peers WHERE hostname = ?", "stream-agent"); err != nil {
		t.Fatalf("delete peer: %v", err)
	}
	if handler.agentStreamStillValid(freshCtx) {
		t.Fatal("expected the stream credential to be invalid after peer deletion")
	}
}

// TestRegisterAgentRejectsManualPeerReRegistration verifies every
// re-registration proof path is rejected for is_manual=1 peers without
// rotating or disclosing their stored credentials.
func TestRegisterAgentRejectsManualPeerReRegistration(t *testing.T) {
	const (
		hostname = "manual-host"
		agentKey = "manual-agent-key"
		hmacKey  = "manual-hmac-key"
	)

	setupPeer := func(t *testing.T, db *sql.DB) {
		t.Helper()
		if _, err := db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, is_manual, status) VALUES (?, ?, ?, ?, 1, 'offline')`,
			hostname, "10.0.0.1", agentKey, hmacKey); err != nil {
			t.Fatalf("insert manual peer: %v", err)
		}
	}

	checkRejected := func(t *testing.T, db *sql.DB, w *httptest.ResponseRecorder) {
		t.Helper()
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d: %s", w.Code, w.Body.String())
		}
		var resp map[string]interface{}
		if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		for _, field := range []string{"token", "hmac_key", "agent_key"} {
			if _, ok := resp[field]; ok {
				t.Errorf("manual peer rejection must not return %s", field)
			}
		}

		var storedHMAC, storedAgentKey string
		var storedToken sql.NullString
		if err := db.QueryRow(`SELECT hmac_key, agent_key, agent_token FROM peers WHERE hostname = ?`, hostname).
			Scan(&storedHMAC, &storedAgentKey, &storedToken); err != nil {
			t.Fatalf("query peer credentials: %v", err)
		}
		if storedHMAC != hmacKey || storedAgentKey != agentKey {
			t.Error("manual peer credentials must not be rotated by a rejected re-registration")
		}
		if storedToken.Valid {
			t.Errorf("manual peer agent_token must stay NULL, got %q", storedToken.String)
		}
	}

	t.Run("agent_key proof", func(t *testing.T) {
		db, cleanup := testutil.SetupTestDBWithSecret(t)
		defer cleanup()
		setupPeer(t, db)

		w := doRegisterRequest(t, newAgentTestHandler(db),
			fmt.Sprintf(`{"hostname": %q, "agent_key": %q}`, hostname, agentKey), nil)
		checkRejected(t, db, w)
	})

	t.Run("hmac proof", func(t *testing.T) {
		db, cleanup := testutil.SetupTestDBWithSecret(t)
		defer cleanup()
		setupPeer(t, db)

		ts := time.Now().Unix()
		sig := computeReRegistrationHMACProof(t, hmacKey, hostname, ts)
		body := fmt.Sprintf(`{"hostname": %q, "hmac_proof_timestamp": %d, "hmac_proof_signature": %q}`, hostname, ts, sig)
		w := doRegisterRequest(t, newAgentTestHandler(db), body, nil)
		checkRejected(t, db, w)
	})

	t.Run("bearer proof", func(t *testing.T) {
		db, cleanup := testutil.SetupTestDBWithSecret(t)
		defer cleanup()
		setupPeer(t, db)

		token := generateValidAgentToken(t, db, hostname)
		w := doRegisterRequest(t, newAgentTestHandler(db),
			fmt.Sprintf(`{"hostname": %q}`, hostname),
			map[string]string{"Authorization": "Bearer " + token})
		checkRejected(t, db, w)
	})

	t.Run("registration token", func(t *testing.T) {
		db, cleanup := testutil.SetupTestDBWithSecret(t)
		defer cleanup()
		setupPeer(t, db)

		const registrationToken = "manual-peer-fresh-token"
		if _, err := db.Exec(`INSERT INTO registration_tokens (token, description) VALUES (?, ?)`,
			registrationToken, "manual peer re-registration"); err != nil {
			t.Fatalf("insert registration token: %v", err)
		}

		w := doRegisterRequest(t, newAgentTestHandler(db),
			fmt.Sprintf(`{"hostname": %q, "registration_token": %q}`, hostname, registrationToken), nil)
		checkRejected(t, db, w)

		var usedAt sql.NullString
		if err := db.QueryRow(`SELECT used_at FROM registration_tokens WHERE token = ?`, registrationToken).Scan(&usedAt); err != nil {
			t.Fatalf("query registration token: %v", err)
		}
		if usedAt.Valid {
			t.Error("rejected manual re-registration must not consume the registration token")
		}
	})
}

// =============================================================================
// =============================================================================

func TestRegisterAgent(t *testing.T) {
	tests := []struct {
		name      string
		setup     func(t *testing.T, db *sql.DB)
		reqBody   string
		wantCode  int
		checkResp func(t *testing.T, w *httptest.ResponseRecorder)
	}{
		{
			name:     "empty hostname",
			setup:    nil,
			reqBody:  `{"hostname": ""}`,
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "invalid JSON body",
			setup:    nil,
			reqBody:  `{invalid json}`,
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "new server without registration token",
			setup:    nil,
			reqBody:  `{"hostname": "new-agent"}`,
			wantCode: http.StatusUnauthorized,
		},
		{
			name: "invalid registration token",
			setup: func(t *testing.T, db *sql.DB) {
				db.Exec(`INSERT INTO registration_tokens (token, description) VALUES (?, ?)`,
					"valid-token-123", "test token")
			},
			reqBody:  `{"hostname": "new-agent", "registration_token": "wrong-token"}`,
			wantCode: http.StatusUnauthorized,
		},
		{
			name: "valid registration token - new peer",
			setup: func(t *testing.T, db *sql.DB) {
				db.Exec(`INSERT INTO registration_tokens (token, description) VALUES (?, ?)`,
					"valid-registration-token-12345", "test token")
			},
			reqBody:  `{"hostname": "new-agent", "registration_token": "valid-registration-token-12345"}`,
			wantCode: http.StatusCreated,
			checkResp: func(t *testing.T, w *httptest.ResponseRecorder) {
				var resp map[string]interface{}
				if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
					t.Fatalf("failed to decode response: %v", err)
				}
				if resp["host_id"] != "host-new-agent" {
					t.Errorf("expected host_id 'host-new-agent', got %v", resp["host_id"])
				}
				if resp["token"] == nil || resp["token"] == "" {
					t.Error("expected non-empty token")
				}
				if resp["hmac_key"] == nil || resp["hmac_key"] == "" {
					t.Error("expected non-empty hmac_key")
				}
			},
		},
		{
			name: "existing peer re-registration without auth is rejected",
			setup: func(t *testing.T, db *sql.DB) {
				db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, status) VALUES (?, ?, ?, ?, ?)`,
					"existing-agent", "10.0.0.1", "existing-key", "existing-hmac", "offline")
			},
			reqBody:  `{"hostname": "existing-agent"}`,
			wantCode: http.StatusUnauthorized,
			checkResp: func(t *testing.T, w *httptest.ResponseRecorder) {
				var resp map[string]interface{}
				if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
					t.Fatalf("failed to decode response: %v", err)
				}
				if resp["error"] != "registration token required" {
					t.Errorf("expected 'registration token required', got %v", resp["error"])
				}
				if _, ok := resp["hmac_key"]; ok {
					t.Error("unauthenticated response must not disclose hmac_key")
				}
				if _, ok := resp["token"]; ok {
					t.Error("unauthenticated response must not disclose token")
				}
			},
		},
		{
			name: "existing peer re-registration with invalid token is rejected",
			setup: func(t *testing.T, db *sql.DB) {
				db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, status) VALUES (?, ?, ?, ?, ?)`,
					"existing-agent", "10.0.0.1", "existing-key", "existing-hmac", "offline")
				db.Exec(`INSERT INTO registration_tokens (token, description) VALUES (?, ?)`,
					"valid-token-123", "test token")
			},
			reqBody:  `{"hostname": "existing-agent", "registration_token": "wrong-token"}`,
			wantCode: http.StatusUnauthorized,
			checkResp: func(t *testing.T, w *httptest.ResponseRecorder) {
				var resp map[string]interface{}
				if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
					t.Fatalf("failed to decode response: %v", err)
				}
				if resp["error"] != "invalid registration token" {
					t.Errorf("expected 'invalid registration token', got %v", resp["error"])
				}
				if _, ok := resp["hmac_key"]; ok {
					t.Error("unauthenticated response must not disclose hmac_key")
				}
			},
		},
		{
			name: "existing peer re-registration with fresh token succeeds",
			setup: func(t *testing.T, db *sql.DB) {
				db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, status) VALUES (?, ?, ?, ?, ?)`,
					"existing-agent", "10.0.0.1", "existing-key", "existing-hmac", "offline")
				db.Exec(`INSERT INTO registration_tokens (token, description) VALUES (?, ?)`,
					"fresh-token-for-rereg", "test token")
			},
			reqBody:  `{"hostname": "existing-agent", "registration_token": "fresh-token-for-rereg"}`,
			wantCode: http.StatusOK,
			checkResp: func(t *testing.T, w *httptest.ResponseRecorder) {
				var resp map[string]interface{}
				if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
					t.Fatalf("failed to decode response: %v", err)
				}
				if resp["host_id"] != "host-existing-agent" {
					t.Errorf("expected host_id 'host-existing-agent', got %v", resp["host_id"])
				}
				if resp["hmac_key"] != "existing-hmac" {
					t.Errorf("expected hmac_key 'existing-hmac', got %v", resp["hmac_key"])
				}
				if resp["token"] == nil || resp["token"] == "" {
					t.Error("expected non-empty token")
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db, cleanup := testutil.SetupTestDBWithSecret(t)
			defer cleanup()

			if tt.setup != nil {
				tt.setup(t, db)
			}

			req := httptest.NewRequest("POST", "/api/v1/agents/register", strings.NewReader(tt.reqBody))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()

			handler := NewHandler(store.NewPeerStore(db), store.NewDashboardStore(db, db), nil, store.NewImportStore(db, store.NewPeerStore(db), store.NewGroupStore(db), store.NewServiceStore(db)), store.NewTokenStore(db), db)
			handler.RegisterAgent(w, req)

			if w.Code != tt.wantCode {
				t.Errorf("expected %d, got %d: %s", tt.wantCode, w.Code, w.Body.String())
			}

			if tt.checkResp != nil {
				tt.checkResp(t, w)
			}
		})
	}
}

func newAgentTestHandler(db *sql.DB) *Handler {
	return NewHandler(store.NewPeerStore(db), store.NewDashboardStore(db, db), nil, store.NewImportStore(db, store.NewPeerStore(db), store.NewGroupStore(db), store.NewServiceStore(db)), store.NewTokenStore(db), db)
}

func doRegisterRequest(t *testing.T, handler *Handler, body string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("POST", "/api/v1/agent/register", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	handler.RegisterAgent(w, req)
	return w
}

func computeReRegistrationHMACProof(t *testing.T, hmacKey, hostname string, timestamp int64) string {
	t.Helper()
	mac := hmac.New(sha256.New, []byte(hmacKey))
	mac.Write([]byte(models.ReRegistrationHMACProofMessage(hostname, timestamp)))
	return hex.EncodeToString(mac.Sum(nil))
}

// TestReRegistrationBearerProof verifies that a currently-valid agent JWT for
// the same host authorizes re-registration, while wrong-subject and expired
// tokens do not.
func TestReRegistrationBearerProof(t *testing.T) {
	t.Run("valid bearer authorizes without registration token", func(t *testing.T) {
		db, cleanup := testutil.SetupTestDBWithSecret(t)
		defer cleanup()
		handler := newAgentTestHandler(db)

		token := generateValidAgentToken(t, db, "bearer-host")
		if _, err := db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, agent_token, hmac_key, status) VALUES (?, ?, ?, ?, ?, ?)`,
			"bearer-host", "10.0.0.1", "agent-key-1", token, "hmac-secret-1", "offline"); err != nil {
			t.Fatalf("insert peer: %v", err)
		}

		w := doRegisterRequest(t, handler, `{"hostname": "bearer-host"}`,
			map[string]string{"Authorization": "Bearer " + token})
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
		}
		var resp map[string]interface{}
		if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		if resp["hmac_key"] != "hmac-secret-1" {
			t.Errorf("expected existing hmac_key, got %v", resp["hmac_key"])
		}
		if resp["token"] == nil || resp["token"] == "" || resp["token"] == token {
			t.Errorf("expected a fresh rotated token, got %v", resp["token"])
		}
	})

	t.Run("bearer for wrong host is rejected", func(t *testing.T) {
		db, cleanup := testutil.SetupTestDBWithSecret(t)
		defer cleanup()
		handler := newAgentTestHandler(db)

		tokenForOther := generateValidAgentToken(t, db, "other-host")
		if _, err := db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, status) VALUES (?, ?, ?, ?, ?)`,
			"victim-host", "10.0.0.2", "agent-key-2", "hmac-secret-2", "offline"); err != nil {
			t.Fatalf("insert peer: %v", err)
		}

		w := doRegisterRequest(t, handler, `{"hostname": "victim-host"}`,
			map[string]string{"Authorization": "Bearer " + tokenForOther})
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d: %s", w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), "hmac-secret-2") {
			t.Error("rejected response must not disclose hmac_key")
		}
	})

	t.Run("expired bearer is rejected", func(t *testing.T) {
		db, cleanup := testutil.SetupTestDBWithSecret(t)
		defer cleanup()
		handler := newAgentTestHandler(db)

		expiredStr := generateExpiredAgentToken(t, "expired-host")
		if _, err := db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, agent_token, hmac_key, status) VALUES (?, ?, ?, ?, ?, ?)`,
			"expired-host", "10.0.0.3", "agent-key-3", expiredStr, "hmac-secret-3", "offline"); err != nil {
			t.Fatalf("insert peer: %v", err)
		}

		w := doRegisterRequest(t, handler, `{"hostname": "expired-host"}`,
			map[string]string{"Authorization": "Bearer " + expiredStr})
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for expired bearer, got %d: %s", w.Code, w.Body.String())
		}
	})
}

// TestReRegistrationHMACProof verifies HMAC proof-of-possession authorizes
// re-registration without disclosing the key to unauthenticated callers.
func TestReRegistrationHMACProof(t *testing.T) {
	t.Run("valid hmac proof authorizes", func(t *testing.T) {
		db, cleanup := testutil.SetupTestDBWithSecret(t)
		defer cleanup()
		handler := newAgentTestHandler(db)

		hmacKey, err := GenerateHMACKey()
		if err != nil {
			t.Fatalf("generate hmac key: %v", err)
		}
		if _, err := db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, status) VALUES (?, ?, ?, ?, ?)`,
			"hmac-host", "10.0.0.1", "agent-key-1", hmacKey, "offline"); err != nil {
			t.Fatalf("insert peer: %v", err)
		}

		ts := time.Now().Unix()
		sig := computeReRegistrationHMACProof(t, hmacKey, "hmac-host", ts)
		body := fmt.Sprintf(`{"hostname": "hmac-host", "hmac_proof_timestamp": %d, "hmac_proof_signature": %q}`, ts, sig)
		w := doRegisterRequest(t, handler, body, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
		}
		var resp map[string]interface{}
		if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		if resp["hmac_key"] != hmacKey {
			t.Errorf("expected existing hmac_key, got %v", resp["hmac_key"])
		}
	})

	t.Run("stale hmac proof is rejected", func(t *testing.T) {
		db, cleanup := testutil.SetupTestDBWithSecret(t)
		defer cleanup()
		handler := newAgentTestHandler(db)

		hmacKey, err := GenerateHMACKey()
		if err != nil {
			t.Fatalf("generate hmac key: %v", err)
		}
		if _, err := db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, status) VALUES (?, ?, ?, ?, ?)`,
			"hmac-host", "10.0.0.1", "agent-key-1", hmacKey, "offline"); err != nil {
			t.Fatalf("insert peer: %v", err)
		}

		ts := time.Now().Add(-time.Hour).Unix()
		sig := computeReRegistrationHMACProof(t, hmacKey, "hmac-host", ts)
		body := fmt.Sprintf(`{"hostname": "hmac-host", "hmac_proof_timestamp": %d, "hmac_proof_signature": %q}`, ts, sig)
		w := doRegisterRequest(t, handler, body, nil)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for stale proof, got %d: %s", w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), hmacKey) {
			t.Error("rejected response must not disclose hmac_key")
		}
	})

	t.Run("wrong hmac proof is rejected", func(t *testing.T) {
		db, cleanup := testutil.SetupTestDBWithSecret(t)
		defer cleanup()
		handler := newAgentTestHandler(db)

		hmacKey, err := GenerateHMACKey()
		if err != nil {
			t.Fatalf("generate hmac key: %v", err)
		}
		if _, err := db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, status) VALUES (?, ?, ?, ?, ?)`,
			"hmac-host", "10.0.0.1", "agent-key-1", hmacKey, "offline"); err != nil {
			t.Fatalf("insert peer: %v", err)
		}

		ts := time.Now().Unix()
		sig := computeReRegistrationHMACProof(t, "wrong-key", "hmac-host", ts)
		body := fmt.Sprintf(`{"hostname": "hmac-host", "hmac_proof_timestamp": %d, "hmac_proof_signature": %q}`, ts, sig)
		w := doRegisterRequest(t, handler, body, nil)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for wrong proof, got %d: %s", w.Code, w.Body.String())
		}
	})
}

// TestReRegistrationAgentKeyProof verifies stored agent_key authorizes
// re-registration while a wrong key does not.
func TestReRegistrationAgentKeyProof(t *testing.T) {
	t.Run("valid agent_key authorizes", func(t *testing.T) {
		db, cleanup := testutil.SetupTestDBWithSecret(t)
		defer cleanup()
		handler := newAgentTestHandler(db)

		if _, err := db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, status) VALUES (?, ?, ?, ?, ?)`,
			"key-host", "10.0.0.1", "agent-key-correct", "hmac-secret-1", "offline"); err != nil {
			t.Fatalf("insert peer: %v", err)
		}

		w := doRegisterRequest(t, handler, `{"hostname": "key-host", "agent_key": "agent-key-correct"}`, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
		}
	})

	t.Run("wrong agent_key is rejected", func(t *testing.T) {
		db, cleanup := testutil.SetupTestDBWithSecret(t)
		defer cleanup()
		handler := newAgentTestHandler(db)

		if _, err := db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, status) VALUES (?, ?, ?, ?, ?)`,
			"key-host", "10.0.0.1", "agent-key-correct", "hmac-secret-1", "offline"); err != nil {
			t.Fatalf("insert peer: %v", err)
		}

		w := doRegisterRequest(t, handler, `{"hostname": "key-host", "agent_key": "agent-key-correcX"}`, nil)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d: %s", w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), "hmac-secret-1") {
			t.Error("rejected response must not disclose hmac_key")
		}
	})
}

// TestReRegistrationOracleClosure verifies unknown and known hostnames return
// identical status codes and messages for unauthenticated callers.
func TestReRegistrationOracleClosure(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{name: "no token", body: `{"hostname": "%s"}`, want: "registration token required"},
		{name: "invalid token", body: `{"hostname": "%s", "registration_token": "nope"}`, want: "invalid registration token"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db, cleanup := testutil.SetupTestDBWithSecret(t)
			defer cleanup()
			handler := newAgentTestHandler(db)

			if _, err := db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, status) VALUES (?, ?, ?, ?, ?)`,
				"known-host", "10.0.0.1", "k", "hmac-known", "offline"); err != nil {
				t.Fatalf("insert peer: %v", err)
			}

			wKnown := doRegisterRequest(t, handler, fmt.Sprintf(tc.body, "known-host"), nil)
			wUnknown := doRegisterRequest(t, handler, fmt.Sprintf(tc.body, "unknown-host-xyz"), nil)

			if wKnown.Code != http.StatusUnauthorized || wUnknown.Code != http.StatusUnauthorized {
				t.Fatalf("expected 401/401, got %d/%d: %s / %s", wKnown.Code, wUnknown.Code, wKnown.Body.String(), wUnknown.Body.String())
			}
			var knownResp, unknownResp map[string]string
			if err := json.NewDecoder(wKnown.Body).Decode(&knownResp); err != nil {
				t.Fatalf("decode known: %v", err)
			}
			if err := json.NewDecoder(wUnknown.Body).Decode(&unknownResp); err != nil {
				t.Fatalf("decode unknown: %v", err)
			}
			if knownResp["error"] != tc.want || unknownResp["error"] != tc.want {
				t.Errorf("expected identical %q, got known=%q unknown=%q", tc.want, knownResp["error"], unknownResp["error"])
			}
			if knownResp["error"] != unknownResp["error"] {
				t.Errorf("oracle: messages differ: %q vs %q", knownResp["error"], unknownResp["error"])
			}
			for _, body := range []string{wKnown.Body.String(), wUnknown.Body.String()} {
				if strings.Contains(body, "hmac") {
					t.Errorf("401 must not contain hmac material: %s", body)
				}
			}
		})
	}
}

// TestReRegistrationRevokesOldJTI verifies the superseded agent JWT jti is
// revoked so it cannot be reused after rotation.
func TestReRegistrationRevokesOldJTI(t *testing.T) {
	db, cleanup := testutil.SetupTestDBWithSecret(t)
	defer cleanup()
	handler := newAgentTestHandler(db)

	oldToken := generateValidAgentToken(t, db, "rotate-host")
	if _, err := db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, agent_token, hmac_key, status) VALUES (?, ?, ?, ?, ?, ?)`,
		"rotate-host", "10.0.0.1", "agent-key-1", oldToken, "hmac-secret-1", "offline"); err != nil {
		t.Fatalf("insert peer: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO registration_tokens (token, description) VALUES (?, ?)`,
		"rotate-fresh-token", "test token"); err != nil {
		t.Fatalf("insert token: %v", err)
	}

	w := doRegisterRequest(t, handler, `{"hostname": "rotate-host", "registration_token": "rotate-fresh-token"}`, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	newToken, _ := resp["token"].(string)
	if newToken == "" || newToken == oldToken {
		t.Fatalf("expected fresh rotated token, got %v", resp["token"])
	}

	parser := jwt.NewParser(jwt.WithoutClaimsValidation())
	parsed, _, err := parser.ParseUnverified(oldToken, jwt.MapClaims{})
	if err != nil {
		t.Fatalf("parse old token: %v", err)
	}
	oldJTI, _ := parsed.Claims.(jwt.MapClaims)["jti"].(string)
	if oldJTI == "" {
		t.Fatal("old token missing jti")
	}
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM revoked_tokens WHERE unique_id = ?`, oldJTI).Scan(&count); err != nil {
		t.Fatalf("query revoked_tokens: %v", err)
	}
	if count != 1 {
		t.Errorf("expected old jti revoked (count=1), got %d", count)
	}

	parsedNew, _, err := parser.ParseUnverified(newToken, jwt.MapClaims{})
	if err != nil {
		t.Fatalf("parse new token: %v", err)
	}
	newJTI, _ := parsedNew.Claims.(jwt.MapClaims)["jti"].(string)
	if newJTI == "" {
		t.Fatal("new token missing jti")
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM revoked_tokens WHERE unique_id = ?`, newJTI).Scan(&count); err != nil {
		t.Fatalf("query revoked_tokens for new jti: %v", err)
	}
	if count != 0 {
		t.Errorf("new jti must not be revoked, got count=%d", count)
	}
}

// TestDeletedPeerTokenCannotTakeOverRecreatedPeer verifies a deleted peer's
// agent JWT cannot authenticate or re-register after a peer with the same
// hostname is re-created. DeletePeer revokes the jti, and agent auth plus the
// bearer re-registration proof additionally bind the presented token to the
// live peer row so an unrevoked stale token is still rejected.
func TestDeletedPeerTokenCannotTakeOverRecreatedPeer(t *testing.T) {
	db, cleanup := testutil.SetupTestDBWithSecret(t)
	defer cleanup()
	handler := newAgentTestHandler(db)

	const hostname = "recreated-host"

	oldToken := generateValidAgentToken(t, db, hostname)
	res, err := db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, agent_token, hmac_key, status) VALUES (?, ?, ?, ?, ?, ?)`,
		hostname, "10.0.0.20", "agent-key-old", oldToken, "hmac-old", "offline")
	if err != nil {
		t.Fatalf("insert original peer: %v", err)
	}
	peerID, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("original peer id: %v", err)
	}

	if err := handler.PeerStore.DeletePeer(context.Background(), int(peerID)); err != nil {
		t.Fatalf("delete peer: %v", err)
	}

	parser := jwt.NewParser(jwt.WithoutClaimsValidation())
	parsed, _, err := parser.ParseUnverified(oldToken, jwt.MapClaims{})
	if err != nil {
		t.Fatalf("parse deleted peer token: %v", err)
	}
	oldJTI, _ := parsed.Claims.(jwt.MapClaims)["jti"].(string)
	if oldJTI == "" {
		t.Fatal("deleted peer token missing jti")
	}
	var revoked int
	if err := db.QueryRow(`SELECT COUNT(*) FROM revoked_tokens WHERE unique_id = ?`, oldJTI).Scan(&revoked); err != nil {
		t.Fatalf("query revoked_tokens: %v", err)
	}
	if revoked != 1 {
		t.Fatalf("deleted peer jti revocation count = %d, want 1", revoked)
	}

	newToken := generateValidAgentToken(t, db, hostname)
	// Re-create the peer with no stored token first so the deleted token is
	// rejected by the revocation list alone, then install the replacement
	// token to prove the live-row binding rejects it too.
	if _, err := db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, status) VALUES (?, ?, ?, ?, ?)`,
		hostname, "10.0.0.21", "agent-key-new", "hmac-new", "offline"); err != nil {
		t.Fatalf("insert replacement peer: %v", err)
	}

	callAuth := func(token string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/agent/heartbeat", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		handler.AgentAuthMiddleware(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}).ServeHTTP(w, req)
		return w
	}

	if w := callAuth(oldToken); w.Code != http.StatusUnauthorized {
		t.Fatalf("revoked deleted-peer token authenticated against re-created peer: status %d: %s", w.Code, w.Body.String())
	}

	if _, err := db.Exec(`UPDATE peers SET agent_token = ? WHERE hostname = ?`, newToken, hostname); err != nil {
		t.Fatalf("store replacement agent token: %v", err)
	}
	if w := callAuth(newToken); w.Code != http.StatusOK {
		t.Fatalf("replacement peer token rejected: status %d: %s", w.Code, w.Body.String())
	}

	// Drop the revocation entry to prove the live-row binding independently
	// rejects a stale token that was never revoked (for example a token from
	// a database that predates deletion-time revocation).
	if _, err := db.Exec(`DELETE FROM revoked_tokens WHERE unique_id = ?`, oldJTI); err != nil {
		t.Fatalf("clear revocation entry: %v", err)
	}
	if w := callAuth(oldToken); w.Code != http.StatusUnauthorized {
		t.Fatalf("unrevoked stale token authenticated against re-created peer: status %d: %s", w.Code, w.Body.String())
	}

	w := doRegisterRequest(t, handler, fmt.Sprintf(`{"hostname": %q}`, hostname),
		map[string]string{"Authorization": "Bearer " + oldToken})
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("deleted peer token re-registered replacement peer: status %d: %s", w.Code, w.Body.String())
	}

	var storedToken string
	if err := db.QueryRow(`SELECT agent_token FROM peers WHERE hostname = ?`, hostname).Scan(&storedToken); err != nil {
		t.Fatalf("query stored agent token: %v", err)
	}
	if storedToken != newToken {
		t.Error("rejected stale re-registration changed the replacement peer's agent token")
	}
}

// createPeerViaRegisterNewPeer bootstraps a peer through the production
// registerNewPeer path so self-healing tests capture real generated
// hmac_key/agent_key values instead of hand-inserted fixtures.
func createPeerViaRegisterNewPeer(t *testing.T, db *sql.DB, handler *Handler, hostname, ip string) (peerID int, hmacKey, agentKey, initialToken string) {
	t.Helper()
	bootstrapToken := "bootstrap-" + hostname + "-token"
	if _, err := db.Exec(`INSERT INTO registration_tokens (token, description) VALUES (?, ?)`, bootstrapToken, "bootstrap for "+hostname); err != nil {
		t.Fatalf("insert bootstrap token: %v", err)
	}
	input := &models.AgentRegisterRequest{
		Hostname:          hostname,
		IP:                ip,
		RegistrationToken: bootstrapToken,
	}
	w := httptest.NewRecorder()
	id, token, hKey, aKey, err := handler.registerNewPeer(context.Background(), input, w)
	if err != nil {
		t.Fatalf("registerNewPeer: %v", err)
	}
	if hKey == "" || aKey == "" || token == "" {
		t.Fatal("registerNewPeer must return non-empty token/hmac_key/agent_key")
	}
	return id, hKey, aKey, token
}

// generateExpiredAgentToken builds an expired agent JWT by reusing the
// production buildAgentToken signer with an expired exp, so test tokens
// cannot drift from the production claims format. The secret is the shared
// testutil.TestAgentJWTSecret inserted by SetupTestDBWithSecret.
func generateExpiredAgentToken(t *testing.T, hostname string) string {
	t.Helper()
	now := time.Now()
	signed, err := buildAgentToken(testutil.TestAgentJWTSecret, hostname, now.Add(-72*time.Hour), now.Add(-time.Hour))
	if err != nil {
		t.Fatalf("sign expired token: %v", err)
	}
	return signed
}

func tamperHexSignature(t *testing.T, sig string) string {
	t.Helper()
	if sig == "" {
		t.Fatal("cannot tamper empty signature")
	}
	last := sig[len(sig)-1]
	replacement := byte('0')
	if last == '0' {
		replacement = '1'
	}
	return sig[:len(sig)-1] + string(replacement)
}

// TestReRegistrationSelfHealingExpiredBearerHealsViaHMAC proves an expired
// bearer heals without a manual token when only hostname/IP plus a fresh
// HMAC proof is presented. The peer is created via registerNewPeer so the
// captured keys are production-shaped.
func TestReRegistrationSelfHealingExpiredBearerHealsViaHMAC(t *testing.T) {
	db, cleanup := testutil.SetupTestDBWithSecret(t)
	defer cleanup()
	handler := newAgentTestHandler(db)

	hostname := "heal-host"
	ip := "10.0.0.9"
	_, hmacKey, agentKey, _ := createPeerViaRegisterNewPeer(t, db, handler, hostname, ip)

	expired := generateExpiredAgentToken(t, hostname)
	ts := time.Now().Unix()
	sig := computeReRegistrationHMACProof(t, hmacKey, hostname, ts)
	body := fmt.Sprintf(`{"hostname": %q, "ip": %q, "hmac_proof_timestamp": %d, "hmac_proof_signature": %q}`, hostname, ip, ts, sig)
	w := doRegisterRequest(t, handler, body, map[string]string{"Authorization": "Bearer " + expired})
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 healing expired bearer via HMAC, got %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	newToken, _ := resp["token"].(string)
	if newToken == "" || newToken == expired {
		t.Error("expected a fresh rotated token distinct from the expired bearer")
	}
	if resp["hmac_key"] != hmacKey {
		t.Error("expected persisted hmac_key in heal response")
	}
	if _, ok := resp["agent_key"]; ok {
		t.Error("hmac_proof heal response must not disclose agent_key")
	}
	var storedHMAC, storedAgentKey, storedToken string
	if err := db.QueryRow(`SELECT hmac_key, agent_key, agent_token FROM peers WHERE hostname = ?`, hostname).Scan(&storedHMAC, &storedAgentKey, &storedToken); err != nil {
		t.Fatalf("query healed peer: %v", err)
	}
	if storedHMAC != hmacKey {
		t.Error("expected HMACKey persisted after heal")
	}
	if storedAgentKey != agentKey {
		t.Error("expected AgentKey persisted after heal")
	}
	if storedToken != newToken {
		t.Error("expected rotated agent_token persisted after heal")
	}
}

// TestReRegistrationHMACProofDoesNotReturnAgentKey proves the HMAC-proof
// re-registration path authorizes and rotates the agent token without
// disclosing the longer-lived stored agent_key.
func TestReRegistrationHMACProofDoesNotReturnAgentKey(t *testing.T) {
	db, cleanup := testutil.SetupTestDBWithSecret(t)
	defer cleanup()
	handler := newAgentTestHandler(db)

	hostname := "hmac-no-agent-key-host"
	ip := "10.0.0.15"
	_, hmacKey, agentKey, _ := createPeerViaRegisterNewPeer(t, db, handler, hostname, ip)

	ts := time.Now().Unix()
	sig := computeReRegistrationHMACProof(t, hmacKey, hostname, ts)
	body := fmt.Sprintf(`{"hostname": %q, "ip": %q, "hmac_proof_timestamp": %d, "hmac_proof_signature": %q}`, hostname, ip, ts, sig)
	w := doRegisterRequest(t, handler, body, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for hmac proof, got %d: %s", w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if _, ok := resp["agent_key"]; ok {
		t.Error("hmac_proof response must not disclose agent_key")
	}
	if resp["hmac_key"] != hmacKey {
		t.Errorf("expected hmac_key %q, got %v", hmacKey, resp["hmac_key"])
	}
	if token, _ := resp["token"].(string); token == "" {
		t.Error("expected a rotated agent token")
	}

	// Only the response field is suppressed; the stored agent key is preserved
	// for the single-use registration-token bootstrap path.
	var storedAgentKey string
	if err := db.QueryRow(`SELECT agent_key FROM peers WHERE hostname = ?`, hostname).Scan(&storedAgentKey); err != nil {
		t.Fatalf("query stored agent key: %v", err)
	}
	if storedAgentKey != agentKey {
		t.Errorf("stored agent_key changed to %q", storedAgentKey)
	}
}

// TestReRegistrationHMACProofTamperedAndSkewRejected proves a tampered
// signature and a proof outside the skew window cannot heal, even when an
// expired bearer is presented alongside.
func TestReRegistrationHMACProofTamperedAndSkewRejected(t *testing.T) {
	t.Run("tampered signature is rejected", func(t *testing.T) {
		db, cleanup := testutil.SetupTestDBWithSecret(t)
		defer cleanup()
		handler := newAgentTestHandler(db)

		hostname := "tamper-host"
		_, hmacKey, _, _ := createPeerViaRegisterNewPeer(t, db, handler, hostname, "10.0.0.11")
		expired := generateExpiredAgentToken(t, hostname)
		ts := time.Now().Unix()
		sig := computeReRegistrationHMACProof(t, hmacKey, hostname, ts)
		tampered := tamperHexSignature(t, sig)
		body := fmt.Sprintf(`{"hostname": %q, "ip": "10.0.0.11", "hmac_proof_timestamp": %d, "hmac_proof_signature": %q}`, hostname, ts, tampered)
		w := doRegisterRequest(t, handler, body, map[string]string{"Authorization": "Bearer " + expired})
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for tampered sig, got %d: %s", w.Code, w.Body.String())
		}
	})

	t.Run("timestamp outside skew is rejected", func(t *testing.T) {
		db, cleanup := testutil.SetupTestDBWithSecret(t)
		defer cleanup()
		handler := newAgentTestHandler(db)

		hostname := "skew-host"
		_, hmacKey, _, _ := createPeerViaRegisterNewPeer(t, db, handler, hostname, "10.0.0.12")
		expired := generateExpiredAgentToken(t, hostname)
		ts := time.Now().Add(-10 * time.Minute).Unix()
		sig := computeReRegistrationHMACProof(t, hmacKey, hostname, ts)
		body := fmt.Sprintf(`{"hostname": %q, "ip": "10.0.0.12", "hmac_proof_timestamp": %d, "hmac_proof_signature": %q}`, hostname, ts, sig)
		w := doRegisterRequest(t, handler, body, map[string]string{"Authorization": "Bearer " + expired})
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for ts=now-10m, got %d: %s", w.Code, w.Body.String())
		}
	})
}

// TestReRegistrationAgentKeyHealsExpiredBearer proves the stored agent_key
// alone heals an expired bearer without a manual registration token.
func TestReRegistrationAgentKeyHealsExpiredBearer(t *testing.T) {
	db, cleanup := testutil.SetupTestDBWithSecret(t)
	defer cleanup()
	handler := newAgentTestHandler(db)

	hostname := "agentkey-heal-host"
	ip := "10.0.0.13"
	_, hmacKey, agentKey, _ := createPeerViaRegisterNewPeer(t, db, handler, hostname, ip)

	expired := generateExpiredAgentToken(t, hostname)
	body := fmt.Sprintf(`{"hostname": %q, "ip": %q, "agent_key": %q}`, hostname, ip, agentKey)
	w := doRegisterRequest(t, handler, body, map[string]string{"Authorization": "Bearer " + expired})
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 healing via agent_key, got %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	newToken, _ := resp["token"].(string)
	if newToken == "" || newToken == expired {
		t.Error("expected a fresh rotated token distinct from the expired bearer")
	}
	if resp["hmac_key"] != hmacKey {
		t.Error("expected persisted hmac_key in agent_key heal response")
	}
	var storedHMAC, storedAgentKey, storedToken string
	if err := db.QueryRow(`SELECT hmac_key, agent_key, agent_token FROM peers WHERE hostname = ?`, hostname).Scan(&storedHMAC, &storedAgentKey, &storedToken); err != nil {
		t.Fatalf("query healed peer: %v", err)
	}
	if storedHMAC != hmacKey {
		t.Error("expected HMACKey persisted after agent_key heal")
	}
	if storedAgentKey != agentKey {
		t.Error("expected AgentKey persisted after agent_key heal")
	}
	if storedToken != newToken {
		t.Error("expected rotated agent_token persisted after agent_key heal")
	}
}

// TestReRegistrationOracleClosureBadProofMatchesUnknown proves a known host
// presenting a bad proof alongside a bad token returns the identical 401 as
// an unknown host presenting the same bad token, closing the existence
// oracle.
func TestReRegistrationOracleClosureBadProofMatchesUnknown(t *testing.T) {
	db, cleanup := testutil.SetupTestDBWithSecret(t)
	defer cleanup()
	handler := newAgentTestHandler(db)

	_, hmacKey, _, _ := createPeerViaRegisterNewPeer(t, db, handler, "known-host", "10.0.0.14")
	badToken := "bad-token-xyz"
	ts := time.Now().Unix()
	// Use a correct-length (64-char hex) tampered proof so the request
	// exercises the full HMAC DB-lookup path instead of the len!=64 early return.
	validSig := computeReRegistrationHMACProof(t, hmacKey, "known-host", ts)
	badSig := tamperHexSignature(t, validSig)
	knownBody := fmt.Sprintf(`{"hostname": "known-host", "ip": "10.0.0.14", "registration_token": %q, "hmac_proof_timestamp": %d, "hmac_proof_signature": %q}`, badToken, ts, badSig)
	unknownBody := fmt.Sprintf(`{"hostname": "unknown-host-xyz", "ip": "10.0.0.99", "registration_token": %q}`, badToken)

	wKnown := doRegisterRequest(t, handler, knownBody, nil)
	wUnknown := doRegisterRequest(t, handler, unknownBody, nil)

	if wKnown.Code != http.StatusUnauthorized || wUnknown.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401/401, got %d/%d: %s / %s", wKnown.Code, wUnknown.Code, wKnown.Body.String(), wUnknown.Body.String())
	}
	var knownResp, unknownResp map[string]string
	if err := json.NewDecoder(wKnown.Body).Decode(&knownResp); err != nil {
		t.Fatalf("decode known: %v", err)
	}
	if err := json.NewDecoder(wUnknown.Body).Decode(&unknownResp); err != nil {
		t.Fatalf("decode unknown: %v", err)
	}
	if knownResp["error"] != "invalid registration token" || unknownResp["error"] != "invalid registration token" {
		t.Errorf("expected identical invalid-token errors, got known=%q unknown=%q", knownResp["error"], unknownResp["error"])
	}
	if knownResp["error"] != unknownResp["error"] {
		t.Errorf("oracle: messages differ: %q vs %q", knownResp["error"], unknownResp["error"])
	}
}

// =============================================================================
// =============================================================================

func TestRegisterAgent_MaliciousInput(t *testing.T) {
	tests := []struct {
		name     string
		setup    func(t *testing.T, db *sql.DB)
		reqBody  string
		wantCode int
		checkDB  func(t *testing.T, db *sql.DB)
	}{
		{
			name: "XSS payload in hostname - script tag",
			setup: func(t *testing.T, db *sql.DB) {
				db.Exec(`INSERT INTO registration_tokens (token, description) VALUES (?, ?)`, "valid-token-xss-1", "test token")
			},
			reqBody:  `{"hostname": "<script>alert('xss')</script>", "registration_token": "valid-token-xss-1"}`,
			wantCode: http.StatusCreated,
			checkDB: func(t *testing.T, db *sql.DB) {
				// Verify hostname was sanitized (control chars removed, stored as-is for HTML)
				var hostname string
				err := db.QueryRow("SELECT hostname FROM peers WHERE hostname LIKE '%script%'").Scan(&hostname)
				if err == nil {
					// The hostname should be stored but we verify it doesn't contain control chars
					if hostname != "<script>alert('xss')</script>" {
						t.Errorf("unexpected hostname stored: %s", hostname)
					}
				}
			},
		},
		{
			name: "header injection in hostname - CRLF",
			setup: func(t *testing.T, db *sql.DB) {
				db.Exec(`INSERT INTO registration_tokens (token, description) VALUES (?, ?)`, "valid-token-crlf-1", "test token")
			},
			reqBody:  `{"hostname": "server-01\r\nBcc: attacker@evil.com", "registration_token": "valid-token-crlf-1"}`,
			wantCode: http.StatusCreated,
			checkDB: func(t *testing.T, db *sql.DB) {
				// CR/LF should be stripped
				var hostname string
				err := db.QueryRow("SELECT hostname FROM peers WHERE hostname LIKE '%server-01%'").Scan(&hostname)
				if err != nil {
					t.Errorf("expected peer to be created: %v", err)
				}
				// The hostname should not contain CR or LF
				if containsAny(hostname, "\r\n") {
					t.Errorf("hostname contains control characters: %q", hostname)
				}
			},
		},
		{
			name: "SQL injection attempt in hostname",
			setup: func(t *testing.T, db *sql.DB) {
				db.Exec(`INSERT INTO registration_tokens (token, description) VALUES (?, ?)`, "valid-token-sql-1", "test token")
			},
			reqBody:  `{"hostname": "server'; DROP TABLE peers; --", "registration_token": "valid-token-sql-1"}`,
			wantCode: http.StatusCreated,
			checkDB: func(t *testing.T, db *sql.DB) {
				// The SQL injection payload should be stored as a literal string, not executed
				var hostname string
				err := db.QueryRow("SELECT hostname FROM peers WHERE hostname LIKE '%DROP%'").Scan(&hostname)
				if err != nil {
					t.Errorf("expected peer to be created with SQL injection payload as hostname: %v", err)
				}
				// Verify peers table still exists (SQL wasn't executed)
				var count int
				err = db.QueryRow("SELECT COUNT(*) FROM peers").Scan(&count)
				if err != nil {
					t.Errorf("peers table should still exist: %v", err)
				}
			},
		},
		{
			name: "XSS payload in IP address",
			setup: func(t *testing.T, db *sql.DB) {
				db.Exec(`INSERT INTO registration_tokens (token, description) VALUES (?, ?)`, "valid-token-ip-1", "test token")
			},
			reqBody:  `{"hostname": "safe-hostname", "ip": "<img src=x onerror=alert(1)>", "registration_token": "valid-token-ip-1"}`,
			wantCode: http.StatusBadRequest,
			checkDB: func(t *testing.T, db *sql.DB) {
				var count int
				if err := db.QueryRow("SELECT COUNT(*) FROM peers WHERE hostname = 'safe-hostname'").Scan(&count); err != nil {
					t.Fatalf("failed to query peers: %v", err)
				}
				if count != 0 {
					t.Errorf("expected peer to be rejected for invalid IP, but found %d peers", count)
				}
			},
		},
		{
			name: "header injection in IP address",
			setup: func(t *testing.T, db *sql.DB) {
				db.Exec(`INSERT INTO registration_tokens (token, description) VALUES (?, ?)`, "valid-token-ip-crlf", "test token")
			},
			reqBody:  `{"hostname": "test-server", "ip": "10.0.0.1\r\nX-Injected: header", "registration_token": "valid-token-ip-crlf"}`,
			wantCode: http.StatusBadRequest,
			checkDB: func(t *testing.T, db *sql.DB) {
				var count int
				if err := db.QueryRow("SELECT COUNT(*) FROM peers WHERE hostname = 'test-server'").Scan(&count); err != nil {
					t.Fatalf("failed to query peers: %v", err)
				}
				if count != 0 {
					t.Errorf("expected peer to be rejected for invalid IP, but found %d peers", count)
				}
			},
		},
		{
			name: "null byte in hostname",
			setup: func(t *testing.T, db *sql.DB) {
				db.Exec(`INSERT INTO registration_tokens (token, description) VALUES (?, ?)`, "valid-token-null-1", "test token")
			},
			reqBody:  `{"hostname": "server\u0000evil", "registration_token": "valid-token-null-1"}`,
			wantCode: http.StatusCreated,
			checkDB: func(t *testing.T, db *sql.DB) {
				var hostname string
				err := db.QueryRow("SELECT hostname FROM peers WHERE hostname LIKE '%server%'").Scan(&hostname)
				if err != nil {
					t.Errorf("expected peer to be created: %v", err)
				}
				// Null byte should be stripped
				if containsAny(hostname, "\x00") {
					t.Errorf("hostname contains null byte: %q", hostname)
				}
			},
		},
		{
			name: "unicode control characters in hostname",
			setup: func(t *testing.T, db *sql.DB) {
				db.Exec(`INSERT INTO registration_tokens (token, description) VALUES (?, ?)`, "valid-token-unicode-1", "test token")
			},
			reqBody:  `{"hostname": "server\u202e\u202dname", "registration_token": "valid-token-unicode-1"}`,
			wantCode: http.StatusCreated,
			checkDB: func(t *testing.T, db *sql.DB) {
				var hostname string
				err := db.QueryRow("SELECT hostname FROM peers LIMIT 1").Scan(&hostname)
				if err != nil {
					t.Errorf("expected peer to be created: %v", err)
				}
				// Note: SanitizeAlertInput does NOT strip Unicode control characters
				// (only ASCII control chars). The hostname is stored as-is with unicode chars.
				// If stricter sanitization is needed, use SanitizeAlertInputStrict.
			},
		},
		{
			name: "extremely long hostname - should truncate",
			setup: func(t *testing.T, db *sql.DB) {
				db.Exec(`INSERT INTO registration_tokens (token, description) VALUES (?, ?)`, "valid-token-long-1", "test token")
			},
			reqBody:  `{"hostname": "` + strings.Repeat("a", 500) + `", "registration_token": "valid-token-long-1"}`,
			wantCode: http.StatusCreated,
			checkDB: func(t *testing.T, db *sql.DB) {
				var hostname string
				err := db.QueryRow("SELECT hostname FROM peers LIMIT 1").Scan(&hostname)
				if err != nil {
					t.Errorf("expected peer to be created: %v", err)
				}
				// Hostname should be truncated to max length (255)
				if len(hostname) > 255 {
					t.Errorf("hostname too long: %d chars", len(hostname))
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db, cleanup := testutil.SetupTestDBWithSecret(t)
			defer cleanup()

			if tt.setup != nil {
				tt.setup(t, db)
			}

			req := httptest.NewRequest("POST", "/api/v1/agents/register", strings.NewReader(tt.reqBody))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()

			handler := NewHandler(store.NewPeerStore(db), store.NewDashboardStore(db, db), nil, store.NewImportStore(db, store.NewPeerStore(db), store.NewGroupStore(db), store.NewServiceStore(db)), store.NewTokenStore(db), db)
			handler.RegisterAgent(w, req)

			if w.Code != tt.wantCode {
				t.Errorf("expected %d, got %d: %s", tt.wantCode, w.Code, w.Body.String())
			}

			if tt.checkDB != nil {
				tt.checkDB(t, db)
			}
		})
	}
}

func containsAny(s string, chars string) bool {
	for _, c := range chars {
		if strings.ContainsRune(s, c) {
			return true
		}
	}
	return false
}

// =============================================================================
// =============================================================================

func TestGetBundle(t *testing.T) {
	tests := []struct {
		name      string
		setup     func(t *testing.T, db *sql.DB)
		peer      string
		etag      string
		wantCode  int
		wantETag  string
		checkResp func(t *testing.T, w *httptest.ResponseRecorder)
	}{
		{
			name:     "no bundle found",
			setup:    nil,
			peer:     "test-agent",
			wantCode: http.StatusNotFound,
		},
		{
			name: "bundle found with ETag match",
			setup: func(t *testing.T, db *sql.DB) {
				db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key) VALUES (?, ?, ?, ?)`,
					"test-agent", "10.0.0.1", "agent-key-test", "test-hmac")
				db.Exec(`INSERT INTO rule_bundles (peer_id, version, version_number, rules_content, hmac) VALUES (?, ?, ?, ?, ?)`,
					1, "v1.0.0", 1, "rules content", "bundle-hmac")
			},
			peer:     "test-agent",
			etag:     "v1.0.0",
			wantCode: http.StatusNotModified,
		},
		{
			name: "bundle found with different ETag",
			setup: func(t *testing.T, db *sql.DB) {
				db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key) VALUES (?, ?, ?, ?)`,
					"test-agent2", "10.0.0.2", "agent-key-test2", "test-hmac2")
				db.Exec(`INSERT INTO rule_bundles (peer_id, version, version_number, rules_content, hmac) VALUES (?, ?, ?, ?, ?)`,
					1, "v2.0.0", 2, "new rules content", "bundle-hmac2")
			},
			peer:     "test-agent2",
			etag:     "v1.0.0",
			wantCode: http.StatusOK,
			wantETag: "v2.0.0",
			checkResp: func(t *testing.T, w *httptest.ResponseRecorder) {
				var resp map[string]interface{}
				if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
					t.Fatalf("failed to decode response: %v", err)
				}
				if resp["version"] != "v2.0.0" {
					t.Errorf("expected version 'v2.0.0', got %v", resp["version"])
				}
				if resp["rules"] != "new rules content" {
					t.Errorf("expected rules 'new rules content', got %v", resp["rules"])
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db, cleanup := testutil.SetupTestDBWithSecret(t)
			defer cleanup()

			if tt.setup != nil {
				tt.setup(t, db)
			}

			req := httptest.NewRequest("GET", "/api/v1/agents/bundle", nil)
			if tt.etag != "" {
				req.Header.Set("If-None-Match", tt.etag)
			}

			token := generateValidAgentToken(t, db, tt.peer)
			req.Header.Set("Authorization", "Bearer "+token)

			w := httptest.NewRecorder()

			handler := NewHandler(store.NewPeerStore(db), store.NewDashboardStore(db, db), nil, store.NewImportStore(db, store.NewPeerStore(db), store.NewGroupStore(db), store.NewServiceStore(db)), store.NewTokenStore(db), db)

			handler.AgentAuthMiddleware(func(w http.ResponseWriter, r *http.Request) {
				handler.GetBundle(w, r)
			}).ServeHTTP(w, req)

			if w.Code != tt.wantCode {
				t.Errorf("expected %d, got %d: %s", tt.wantCode, w.Code, w.Body.String())
			}

			if tt.wantETag != "" {
				gotETag := w.Header().Get("ETag")
				if gotETag != tt.wantETag {
					t.Errorf("expected ETag %s, got %s", tt.wantETag, gotETag)
				}
			}

			if tt.checkResp != nil {
				tt.checkResp(t, w)
			}
		})
	}
}

// =============================================================================
// =============================================================================

func TestHeartbeat(t *testing.T) {
	tests := []struct {
		name      string
		setup     func(t *testing.T, db *sql.DB)
		reqBody   string
		wantCode  int
		checkResp func(t *testing.T, w *httptest.ResponseRecorder)
	}{
		{
			name: "valid heartbeat",
			setup: func(t *testing.T, db *sql.DB) {
				db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key) VALUES (?, ?, ?, ?)`,
					"test-agent", "10.0.0.1", "agent-key-test", "test-hmac")
			},
			reqBody:  `{"bundle_version_applied": "v1.0.0", "uptime_seconds": 3600, "load_1m": 0.5, "agent_version": "1.0.0"}`,
			wantCode: http.StatusOK,
			checkResp: func(t *testing.T, w *httptest.ResponseRecorder) {
				var resp map[string]string
				if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
					t.Fatalf("failed to decode response: %v", err)
				}
				if resp["status"] != "ok" {
					t.Errorf("expected status 'ok', got %v", resp["status"])
				}
			},
		},
		{
			name: "invalid JSON - returns 400",
			setup: func(t *testing.T, db *sql.DB) {
				db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key) VALUES (?, ?, ?, ?)`,
					"test-agent2", "10.0.0.2", "agent-key-test2", "test-hmac2")
			},
			reqBody:  `{invalid json}`,
			wantCode: http.StatusBadRequest,
			checkResp: func(t *testing.T, w *httptest.ResponseRecorder) {
				var resp map[string]string
				if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
					t.Fatalf("failed to decode response: %v", err)
				}
				if !strings.Contains(resp["error"], "invalid JSON") {
					t.Errorf("expected invalid JSON error, got %v", resp["error"])
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db, logsDB, cleanup := testutil.SetupTestDBWithSecretAndLogs(t)
			defer cleanup()

			if tt.setup != nil {
				tt.setup(t, db)
			}

			peer := "test-agent"
			if strings.Contains(tt.name, "invalid JSON") {
				peer = "test-agent2"
			}

			req := makeAuthRequest(t, db, "POST", "/api/v1/agents/heartbeat", tt.reqBody, peer)
			w := httptest.NewRecorder()

			handler := NewHandler(store.NewPeerStore(db), store.NewDashboardStore(db, logsDB), nil, store.NewImportStore(db, store.NewPeerStore(db), store.NewGroupStore(db), store.NewServiceStore(db)), store.NewTokenStore(db), db)

			handler.AgentAuthMiddleware(func(w http.ResponseWriter, r *http.Request) {
				handler.Heartbeat(w, r)
			}).ServeHTTP(w, req)

			if w.Code != tt.wantCode {
				t.Errorf("expected %d, got %d: %s", tt.wantCode, w.Code, w.Body.String())
			}

			if tt.checkResp != nil {
				tt.checkResp(t, w)
			}
		})
	}
}

func TestHeartbeatWithLastUpdateError(t *testing.T) {
	db, logsDB, cleanup := testutil.SetupTestDBWithSecretAndLogs(t)
	defer cleanup()

	_, err := db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key) VALUES (?, ?, ?, ?)`,
		"test-agent", "10.0.0.1", "agent-key-test", "test-hmac")
	if err != nil {
		t.Fatalf("insert peer: %v", err)
	}

	req := makeAuthRequest(t, db, "POST", "/api/v1/agents/heartbeat",
		`{"bundle_version_applied": "v1.0.0", "agent_version": "1.0.0", "last_update_error": "download returned status 503"}`, "test-agent")
	w := httptest.NewRecorder()

	handler := NewHandler(store.NewPeerStore(db), store.NewDashboardStore(db, logsDB), nil, store.NewImportStore(db, store.NewPeerStore(db), store.NewGroupStore(db), store.NewServiceStore(db)), store.NewTokenStore(db), db)

	handler.AgentAuthMiddleware(func(w http.ResponseWriter, r *http.Request) {
		handler.Heartbeat(w, r)
	}).ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var count int
	if err := logsDB.QueryRow(`SELECT COUNT(*) FROM firewall_logs WHERE event_type = 'agent_update'`).Scan(&count); err != nil {
		t.Fatalf("query firewall logs: %v", err)
	}
	// Logs vs Alerts boundary: Heartbeat reports version changes and
	// last_update_error via structured logs only. firewall_logs stores
	// firewall traffic (IN/OUT), so no agent_update lifecycle rows are expected.
	if count != 0 {
		t.Errorf("expected 0 agent_update rows (log-only heartbeat), got %d", count)
	}

	// last_update_error must be accepted without failing the heartbeat and
	// the reported agent version must still be persisted (version-change
	// detection is log-only and writes no firewall_logs rows).
	var stored string
	if err := db.QueryRow(`SELECT agent_version FROM peers WHERE hostname = ?`, "test-agent").Scan(&stored); err != nil {
		t.Fatalf("query agent version: %v", err)
	}
	if stored != "1.0.0" {
		t.Errorf("stored agent_version = %q, want 1.0.0", stored)
	}
}

func TestHeartbeatRecordsVersionChange(t *testing.T) {
	db, logsDB, cleanup := testutil.SetupTestDBWithSecretAndLogs(t)
	defer cleanup()

	_, err := db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, agent_version) VALUES (?, ?, ?, ?, ?)`,
		"test-agent", "10.0.0.1", "agent-key-test", "test-hmac", "v1.0.0")
	if err != nil {
		t.Fatalf("insert peer: %v", err)
	}

	req := makeAuthRequest(t, db, "POST", "/api/v1/agents/heartbeat",
		`{"bundle_version_applied": "v1.0.0", "agent_version": "v1.0.1"}`, "test-agent")
	w := httptest.NewRecorder()

	handler := NewHandler(store.NewPeerStore(db), store.NewDashboardStore(db, logsDB), nil, store.NewImportStore(db, store.NewPeerStore(db), store.NewGroupStore(db), store.NewServiceStore(db)), store.NewTokenStore(db), db)

	handler.AgentAuthMiddleware(func(w http.ResponseWriter, r *http.Request) {
		handler.Heartbeat(w, r)
	}).ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var stored string
	if err := db.QueryRow(`SELECT agent_version FROM peers WHERE hostname = ?`, "test-agent").Scan(&stored); err != nil {
		t.Fatalf("query agent version: %v", err)
	}
	if stored != "v1.0.1" {
		t.Errorf("stored agent_version = %q, want v1.0.1", stored)
	}

	var count int
	if err := logsDB.QueryRow(`SELECT COUNT(*) FROM firewall_logs WHERE event_type = 'agent_update'`).Scan(&count); err != nil {
		t.Fatalf("query firewall logs: %v", err)
	}
	// Logs vs Alerts boundary: version changes are logged only (Info) and
	// never written to firewall_logs, which stores firewall traffic only.
	if count != 0 {
		t.Errorf("expected 0 agent_update rows (log-only version change), got %d", count)
	}
}

// TestHeartbeatEmptyBody is a regression test for the smoke-test versus
// heartbeat contract: an empty body (agent smoke test with no payload) must
// return 200 with zero-value input, while non-empty bad JSON still returns
// 400 and maxVersionLen/validateAllIPs enforcement still applies.
func TestHeartbeatEmptyBody(t *testing.T) {
	setupPeer := func(t *testing.T, db *sql.DB) {
		t.Helper()
		if _, err := db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key) VALUES (?, ?, ?, ?)`,
			"test-agent", "10.0.0.1", "agent-key-test", "test-hmac"); err != nil {
			t.Fatalf("insert peer: %v", err)
		}
	}

	doHeartbeat := func(t *testing.T, db *sql.DB, logsDB *sql.DB, method, body string, useNilBody bool) *httptest.ResponseRecorder {
		t.Helper()
		var req *http.Request
		if useNilBody {
			req = httptest.NewRequest(method, "/api/v1/agent/heartbeat", nil)
			req.Header.Set("Authorization", "Bearer "+generateValidAgentToken(t, db, "test-agent"))
		} else {
			req = makeAuthRequest(t, db, method, "/api/v1/agent/heartbeat", body, "test-agent")
		}
		w := httptest.NewRecorder()
		handler := NewHandler(store.NewPeerStore(db), store.NewDashboardStore(db, logsDB), nil, store.NewImportStore(db, store.NewPeerStore(db), store.NewGroupStore(db), store.NewServiceStore(db)), store.NewTokenStore(db), db)
		handler.AgentAuthMiddleware(func(w http.ResponseWriter, r *http.Request) {
			handler.Heartbeat(w, r)
		}).ServeHTTP(w, req)
		return w
	}

	checkOK := func(t *testing.T, w *httptest.ResponseRecorder) {
		t.Helper()
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
		}
		var resp map[string]string
		if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		if resp["status"] != "ok" {
			t.Errorf("expected status 'ok', got %v", resp["status"])
		}
	}

	t.Run("empty string body POST returns 200", func(t *testing.T) {
		db, logsDB, cleanup := testutil.SetupTestDBWithSecretAndLogs(t)
		defer cleanup()
		setupPeer(t, db)
		checkOK(t, doHeartbeat(t, db, logsDB, "POST", "", false))
	})

	t.Run("nil body POST returns 200", func(t *testing.T) {
		db, logsDB, cleanup := testutil.SetupTestDBWithSecretAndLogs(t)
		defer cleanup()
		setupPeer(t, db)
		checkOK(t, doHeartbeat(t, db, logsDB, "POST", "", true))
	})

	t.Run("empty body GET returns 200 (compat)", func(t *testing.T) {
		db, logsDB, cleanup := testutil.SetupTestDBWithSecretAndLogs(t)
		defer cleanup()
		setupPeer(t, db)
		checkOK(t, doHeartbeat(t, db, logsDB, "GET", "", false))
	})

	t.Run("empty JSON object returns 200", func(t *testing.T) {
		db, logsDB, cleanup := testutil.SetupTestDBWithSecretAndLogs(t)
		defer cleanup()
		setupPeer(t, db)
		checkOK(t, doHeartbeat(t, db, logsDB, "POST", "{}", false))
	})

	t.Run("non-empty bad JSON still returns 400", func(t *testing.T) {
		db, logsDB, cleanup := testutil.SetupTestDBWithSecretAndLogs(t)
		defer cleanup()
		setupPeer(t, db)
		w := doHeartbeat(t, db, logsDB, "POST", "{invalid json}", false)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
		}
	})

	t.Run("oversized agent_version still returns 400", func(t *testing.T) {
		db, logsDB, cleanup := testutil.SetupTestDBWithSecretAndLogs(t)
		defer cleanup()
		setupPeer(t, db)
		body := fmt.Sprintf(`{"agent_version": %q}`, strings.Repeat("a", maxVersionLen+1))
		w := doHeartbeat(t, db, logsDB, "POST", body, false)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for oversized agent_version, got %d: %s", w.Code, w.Body.String())
		}
	})

	t.Run("invalid all_ips still returns 400", func(t *testing.T) {
		db, logsDB, cleanup := testutil.SetupTestDBWithSecretAndLogs(t)
		defer cleanup()
		setupPeer(t, db)
		w := doHeartbeat(t, db, logsDB, "POST", `{"all_ips": ["not-an-ip"]}`, false)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid all_ips, got %d: %s", w.Code, w.Body.String())
		}
	})
}

// TestHeartbeatPreservesHasIPSetOnEmptyObject is a regression test for the
// smoke-heartbeat NULLing bug: POST "{}" (agent ApplyBundle smoke test) and
// empty-body heartbeats report HasIPSet=nil and must preserve the stored
// has_ipset via COALESCE(?, has_ipset) instead of overwriting it with NULL.
func TestHeartbeatPreservesHasIPSetOnEmptyObject(t *testing.T) {
	db, logsDB, cleanup := testutil.SetupTestDBWithSecretAndLogs(t)
	defer cleanup()

	if _, err := db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, has_ipset) VALUES (?, ?, ?, ?, ?)`,
		"test-agent", "10.0.0.1", "agent-key-test", "test-hmac", true); err != nil {
		t.Fatalf("insert peer: %v", err)
	}

	readHasIPSet := func() int {
		t.Helper()
		var v int
		if err := db.QueryRow(`SELECT COALESCE(has_ipset, -1) FROM peers WHERE hostname = ?`, "test-agent").Scan(&v); err != nil {
			t.Fatalf("query has_ipset: %v", err)
		}
		return v
	}

	if got := readHasIPSet(); got != 1 {
		t.Fatalf("initial has_ipset = %d, want 1", got)
	}

	doHeartbeat := func(method, body string, useNilBody bool) *httptest.ResponseRecorder {
		t.Helper()
		var req *http.Request
		if useNilBody {
			req = httptest.NewRequest(method, "/api/v1/agent/heartbeat", nil)
			req.Header.Set("Authorization", "Bearer "+generateValidAgentToken(t, db, "test-agent"))
		} else {
			req = makeAuthRequest(t, db, method, "/api/v1/agent/heartbeat", body, "test-agent")
		}
		w := httptest.NewRecorder()
		handler := NewHandler(store.NewPeerStore(db), store.NewDashboardStore(db, logsDB), nil, store.NewImportStore(db, store.NewPeerStore(db), store.NewGroupStore(db), store.NewServiceStore(db)), store.NewTokenStore(db), db)
		handler.AgentAuthMiddleware(func(w http.ResponseWriter, r *http.Request) {
			handler.Heartbeat(w, r)
		}).ServeHTTP(w, req)
		return w
	}

	if w := doHeartbeat("POST", "{}", false); w.Code != http.StatusOK {
		t.Fatalf("POST {} heartbeat: expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if got := readHasIPSet(); got != 1 {
		t.Errorf("has_ipset after POST {} = %d, want 1 preserved", got)
	}

	if w := doHeartbeat("POST", "", true); w.Code != http.StatusOK {
		t.Fatalf("nil body heartbeat: expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if got := readHasIPSet(); got != 1 {
		t.Errorf("has_ipset after empty heartbeat = %d, want 1 preserved", got)
	}
}

// =============================================================================
// =============================================================================

func TestSubmitLogs(t *testing.T) {
	tests := []struct {
		name      string
		setup     func(t *testing.T, db *sql.DB)
		reqBody   string
		wantCode  int
		checkResp func(t *testing.T, w *httptest.ResponseRecorder)
	}{
		{
			name: "valid logs",
			setup: func(t *testing.T, db *sql.DB) {
				db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key) VALUES (?, ?, ?, ?)`,
					"test-agent", "10.0.0.1", "agent-key-test", "test-hmac")
			},
			reqBody: `{"events": [
				{"timestamp": "2024-01-01T00:00:00Z", "direction": "IN", "src_ip": "192.168.1.1", "dst_ip": "10.0.0.1", "protocol": "tcp", "action": "ACCEPT", "src_port": 12345, "dst_port": 22}
			]}`,
			wantCode: http.StatusOK,
			checkResp: func(t *testing.T, w *httptest.ResponseRecorder) {
				var resp map[string]interface{}
				if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
					t.Fatalf("failed to decode response: %v", err)
				}
				if int(resp["accepted"].(float64)) != 1 {
					t.Errorf("expected accepted=1, got %v", resp["accepted"])
				}
				if int(resp["skipped"].(float64)) != 0 {
					t.Errorf("expected skipped=0, got %v", resp["skipped"])
				}
			},
		},
		{
			name: "far-future timestamp is skipped",
			setup: func(t *testing.T, db *sql.DB) {
				db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key) VALUES (?, ?, ?, ?)`,
					"test-agent", "10.0.0.1", "agent-key-test", "test-hmac")
			},
			reqBody: `{"events": [
				{"timestamp": "9999-12-31T23:59:59Z", "direction": "IN", "src_ip": "192.168.1.1", "dst_ip": "10.0.0.1", "protocol": "tcp", "action": "ACCEPT", "src_port": 12345, "dst_port": 22}
			]}`,
			wantCode: http.StatusOK,
			checkResp: func(t *testing.T, w *httptest.ResponseRecorder) {
				var resp map[string]interface{}
				if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
					t.Fatalf("failed to decode response: %v", err)
				}
				if int(resp["accepted"].(float64)) != 0 {
					t.Errorf("expected accepted=0, got %v", resp["accepted"])
				}
				if int(resp["skipped"].(float64)) != 1 {
					t.Errorf("expected skipped=1, got %v", resp["skipped"])
				}
			},
		},
		{
			name: "invalid log event - bad src_ip",
			setup: func(t *testing.T, db *sql.DB) {
				db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key) VALUES (?, ?, ?, ?)`,
					"test-agent", "10.0.0.1", "agent-key-test", "test-hmac")
			},
			reqBody: `{"events": [
				{"timestamp": "2024-01-01T00:00:00Z", "direction": "IN", "src_ip": "invalid-ip", "dst_ip": "10.0.0.1", "protocol": "tcp", "action": "ACCEPT", "src_port": 12345, "dst_port": 22}
			]}`,
			wantCode: http.StatusOK,
			checkResp: func(t *testing.T, w *httptest.ResponseRecorder) {
				var resp map[string]interface{}
				if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
					t.Fatalf("failed to decode response: %v", err)
				}
				if int(resp["accepted"].(float64)) != 0 {
					t.Errorf("expected accepted=0, got %v", resp["accepted"])
				}
				if int(resp["skipped"].(float64)) != 1 {
					t.Errorf("expected skipped=1, got %v", resp["skipped"])
				}
			},
		},
		{
			name: "empty events array",
			setup: func(t *testing.T, db *sql.DB) {
				db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key) VALUES (?, ?, ?, ?)`,
					"test-agent", "10.0.0.1", "agent-key-test", "test-hmac")
			},
			reqBody:  `{"events": []}`,
			wantCode: http.StatusOK,
			checkResp: func(t *testing.T, w *httptest.ResponseRecorder) {
				var resp map[string]interface{}
				if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
					t.Fatalf("failed to decode response: %v", err)
				}
				if int(resp["accepted"].(float64)) != 0 {
					t.Errorf("expected accepted=0, got %v", resp["accepted"])
				}
				if int(resp["skipped"].(float64)) != 0 {
					t.Errorf("expected skipped=0, got %v", resp["skipped"])
				}
			},
		},
		{
			name: "invalid JSON",
			setup: func(t *testing.T, db *sql.DB) {
				db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key) VALUES (?, ?, ?, ?)`,
					"test-agent", "10.0.0.1", "agent-key-test", "test-hmac")
			},
			reqBody:  `{invalid json}`,
			wantCode: http.StatusBadRequest,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db, logsDB, cleanup := testutil.SetupTestDBWithSecretAndLogs(t)
			defer cleanup()

			if tt.setup != nil {
				tt.setup(t, db)
			}

			req := makeAuthRequest(t, db, "POST", "/api/v1/agents/logs", tt.reqBody, "test-agent")
			w := httptest.NewRecorder()

			handler := NewHandler(store.NewPeerStore(db), store.NewDashboardStore(db, logsDB), nil, store.NewImportStore(db, store.NewPeerStore(db), store.NewGroupStore(db), store.NewServiceStore(db)), store.NewTokenStore(db), db)

			handler.AgentAuthMiddleware(func(w http.ResponseWriter, r *http.Request) {
				handler.SubmitLogs(w, r)
			}).ServeHTTP(w, req)

			if w.Code != tt.wantCode {
				t.Errorf("expected %d, got %d: %s", tt.wantCode, w.Code, w.Body.String())
			}

			if tt.checkResp != nil {
				tt.checkResp(t, w)
			}
		})
	}
}

// TestSubmitLogsStoresCanonicalTimestamp proves the ingestion path persists the
// canonical UTC "YYYY-MM-DD HH:MM:SS" form: a fractional RFC3339 offset value
// is stored as the equivalent UTC instant with fractional seconds dropped.
func TestSubmitLogsStoresCanonicalTimestamp(t *testing.T) {
	db, logsDB, cleanup := testutil.SetupTestDBWithSecretAndLogs(t)
	defer cleanup()

	if _, err := db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key) VALUES (?, ?, ?, ?)`,
		"test-agent", "10.0.0.1", "agent-key-test", "test-hmac"); err != nil {
		t.Fatalf("insert peer: %v", err)
	}

	req := makeAuthRequest(t, db, "POST", "/api/v1/agents/logs",
		`{"events": [{"timestamp": "2026-11-25T19:40:01.5-07:00", "direction": "IN", "src_ip": "192.168.1.1", "dst_ip": "10.0.0.1", "protocol": "tcp", "action": "ACCEPT"}]}`,
		"test-agent")
	w := httptest.NewRecorder()

	handler := NewHandler(store.NewPeerStore(db), store.NewDashboardStore(db, logsDB), nil, store.NewImportStore(db, store.NewPeerStore(db), store.NewGroupStore(db), store.NewServiceStore(db)), store.NewTokenStore(db), db)

	handler.AgentAuthMiddleware(func(w http.ResponseWriter, r *http.Request) {
		handler.SubmitLogs(w, r)
	}).ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if int(resp["accepted"].(float64)) != 1 {
		t.Errorf("expected accepted=1, got %v", resp["accepted"])
	}

	// The sqlite3 driver parses DATETIME-declared columns into time.Time, which
	// database/sql renders as RFC3339 when scanned into a string. CAST forces
	// the stored TEXT representation so this asserts the on-disk canonical form.
	var stored string
	if err := logsDB.QueryRow(`SELECT CAST(timestamp AS TEXT) FROM firewall_logs`).Scan(&stored); err != nil {
		t.Fatalf("query stored timestamp: %v", err)
	}
	if stored != "2026-11-26 02:40:01" {
		t.Errorf("stored timestamp = %q, want %q", stored, "2026-11-26 02:40:01")
	}
}

// TestSubmitLogsBroadcastsNormalizedTimestamp proves the live WebSocket event
// carries the event's normalized UTC instant and peer hostname rather than the
// zero time, which live clients would render as year 1 and watermark logic
// would discard.
func TestSubmitLogsBroadcastsNormalizedTimestamp(t *testing.T) {
	db, logsDB, cleanup := testutil.SetupTestDBWithSecretAndLogs(t)
	defer cleanup()

	if _, err := db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key) VALUES (?, ?, ?, ?)`,
		"test-agent", "10.0.0.1", "agent-key-test", "test-hmac"); err != nil {
		t.Fatalf("insert peer: %v", err)
	}

	mockHub := &mockLogBroadcaster{}

	req := makeAuthRequest(t, db, "POST", "/api/v1/agents/logs",
		`{"events": [{"timestamp": "2026-11-25T19:40:01.5-07:00", "direction": "IN", "src_ip": "192.168.1.1", "dst_ip": "10.0.0.1", "protocol": "tcp", "action": "ACCEPT"}]}`,
		"test-agent")
	req = req.WithContext(WithHubs(req.Context(), &mockSSEBroadcaster{}, mockHub))
	w := httptest.NewRecorder()

	handler := NewHandler(store.NewPeerStore(db), store.NewDashboardStore(db, logsDB), nil, store.NewImportStore(db, store.NewPeerStore(db), store.NewGroupStore(db), store.NewServiceStore(db)), store.NewTokenStore(db), db)

	handler.AgentAuthMiddleware(func(w http.ResponseWriter, r *http.Request) {
		handler.SubmitLogs(w, r)
	}).ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if len(mockHub.events) != 1 {
		t.Fatalf("expected 1 broadcast event, got %d", len(mockHub.events))
	}

	wantTimestamp := time.Date(2026, time.November, 26, 2, 40, 1, 0, time.UTC)
	event := mockHub.events[0]
	if !event.Timestamp.Equal(wantTimestamp) {
		t.Errorf("broadcast timestamp = %v, want %v", event.Timestamp, wantTimestamp)
	}
	if event.PeerHostname != "test-agent" {
		t.Errorf("broadcast peer hostname = %q, want %q", event.PeerHostname, "test-agent")
	}
}

// TestInsertFirewallLogRejectsInvalidTimestamp proves the store rejects a
// timestamp it cannot canonicalize without inserting a row, while a canonical
// value is stored unchanged.
func TestInsertFirewallLogRejectsInvalidTimestamp(t *testing.T) {
	logsDB, cleanup := testutil.SetupTestLogsDB(t)
	defer cleanup()

	dashboardStore := store.NewDashboardStore(nil, logsDB)

	err := dashboardStore.InsertFirewallLog(context.Background(), &store.FirewallLogEntry{
		PeerID:    "1",
		Timestamp: "not-a-time",
	})
	if err == nil {
		t.Fatal("expected error for invalid timestamp")
	}

	var count int
	if err := logsDB.QueryRow(`SELECT COUNT(*) FROM firewall_logs`).Scan(&count); err != nil {
		t.Fatalf("query row count: %v", err)
	}
	if count != 0 {
		t.Errorf("expected no rows after invalid timestamp, got %d", count)
	}

	canonical := "2026-11-26 02:40:01"
	if err := dashboardStore.InsertFirewallLog(context.Background(), &store.FirewallLogEntry{
		PeerID:    "1",
		Timestamp: canonical,
	}); err != nil {
		t.Fatalf("insert canonical timestamp: %v", err)
	}

	// CAST bypasses the driver's DATETIME-to-time.Time readback, which would
	// otherwise render the stored TEXT value as RFC3339.
	var stored string
	if err := logsDB.QueryRow(`SELECT CAST(timestamp AS TEXT) FROM firewall_logs`).Scan(&stored); err != nil {
		t.Fatalf("query stored timestamp: %v", err)
	}
	if stored != canonical {
		t.Errorf("stored timestamp = %q, want %q", stored, canonical)
	}
}

// =============================================================================
// =============================================================================

func TestConfirmBundleApplied(t *testing.T) {
	tests := []struct {
		name     string
		setup    func(t *testing.T, db *sql.DB)
		reqBody  string
		wantCode int
	}{
		{
			name: "valid confirmation",
			setup: func(t *testing.T, db *sql.DB) {
				db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key) VALUES (?, ?, ?, ?)`,
					"test-agent", "10.0.0.1", "agent-key-test", "test-hmac")
				db.Exec(`INSERT INTO rule_bundles (peer_id, version, version_number, rules_content, hmac) VALUES (?, ?, ?, ?, ?)`,
					1, "v1.0.0", 1, "rules content", "bundle-hmac")
			},
			reqBody:  `{"version": "v1.0.0", "applied_at": "2024-01-01T00:00:00Z"}`,
			wantCode: http.StatusOK,
		},
		{
			name: "invalid JSON",
			setup: func(t *testing.T, db *sql.DB) {
				db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key) VALUES (?, ?, ?, ?)`,
					"test-agent", "10.0.0.1", "agent-key-test", "test-hmac")
			},
			reqBody:  `{invalid json}`,
			wantCode: http.StatusBadRequest,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db, cleanup := testutil.SetupTestDBWithSecret(t)
			defer cleanup()

			if tt.setup != nil {
				tt.setup(t, db)
			}

			req := makeAuthRequest(t, db, "POST", "/api/v1/agents/confirm-bundle", tt.reqBody, "test-agent")
			w := httptest.NewRecorder()

			handler := NewHandler(store.NewPeerStore(db), store.NewDashboardStore(db, db), nil, store.NewImportStore(db, store.NewPeerStore(db), store.NewGroupStore(db), store.NewServiceStore(db)), store.NewTokenStore(db), db)

			handler.AgentAuthMiddleware(func(w http.ResponseWriter, r *http.Request) {
				handler.ConfirmBundleApplied(w, r)
			}).ServeHTTP(w, req)

			if w.Code != tt.wantCode {
				t.Errorf("expected %d, got %d: %s", tt.wantCode, w.Code, w.Body.String())
			}
		})
	}
}

// =============================================================================
// =============================================================================

func TestAgentCheckRotation(t *testing.T) {
	tests := []struct {
		name      string
		setup     func(t *testing.T, db *sql.DB)
		wantCode  int
		checkResp func(t *testing.T, w *httptest.ResponseRecorder)
	}{
		{
			name:     "peer not found",
			setup:    nil,
			wantCode: http.StatusNotFound,
		},
		{
			name: "no rotation pending",
			setup: func(t *testing.T, db *sql.DB) {
				db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key) VALUES (?, ?, ?, ?)`,
					"test-agent", "10.0.0.1", "agent-key-test", "test-hmac")
			},
			wantCode: http.StatusNoContent,
		},
		{
			name: "rotation pending",
			setup: func(t *testing.T, db *sql.DB) {
				db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key, hmac_key_rotation_token) VALUES (?, ?, ?, ?, ?)`,
					"test-agent", "10.0.0.1", "agent-key-test", "test-hmac", "pending-rotation-token")
			},
			wantCode: http.StatusOK,
			checkResp: func(t *testing.T, w *httptest.ResponseRecorder) {
				var resp map[string]string
				if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
					t.Fatalf("failed to decode response: %v", err)
				}
				if resp["rotation_token"] != "pending-rotation-token" {
					t.Errorf("expected rotation_token 'pending-rotation-token', got %v", resp["rotation_token"])
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db, cleanup := testutil.SetupTestDBWithSecret(t)
			defer cleanup()

			if tt.setup != nil {
				tt.setup(t, db)
			}

			peer := "test-agent"
			if tt.name == "peer not found" {
				peer = "nonexistent-peer"
			}

			req := makeAuthRequest(t, db, "GET", "/api/v1/agents/check-rotation", "", peer)
			w := httptest.NewRecorder()

			handler := NewHandler(store.NewPeerStore(db), store.NewDashboardStore(db, db), nil, store.NewImportStore(db, store.NewPeerStore(db), store.NewGroupStore(db), store.NewServiceStore(db)), store.NewTokenStore(db), db)

			handler.AgentAuthMiddleware(func(w http.ResponseWriter, r *http.Request) {
				handler.AgentCheckRotation(w, r)
			}).ServeHTTP(w, req)

			if w.Code != tt.wantCode {
				t.Errorf("expected %d, got %d: %s", tt.wantCode, w.Code, w.Body.String())
			}

			if tt.checkResp != nil {
				tt.checkResp(t, w)
			}
		})
	}
}

// =============================================================================
// =============================================================================

func TestAgentTestKey(t *testing.T) {
	testHMACKey := "test-hmac"
	mac := hmac.New(sha256.New, []byte(testHMACKey))
	mac.Write([]byte("test-message"))
	validSignature := hex.EncodeToString(mac.Sum(nil))

	invalidMAC := hmac.New(sha256.New, []byte("wrong-key"))
	invalidMAC.Write([]byte("test-message"))
	invalidSignature := hex.EncodeToString(invalidMAC.Sum(nil))

	tests := []struct {
		name     string
		setup    func(t *testing.T, db *sql.DB)
		reqBody  string
		wantCode int
	}{
		{
			name: "invalid JSON",
			setup: func(t *testing.T, db *sql.DB) {
				db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key) VALUES (?, ?, ?, ?)`,
					"test-agent", "10.0.0.1", "agent-key-test", testHMACKey)
			},
			reqBody:  `{invalid json}`,
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "peer not found",
			setup:    nil,
			reqBody:  `{"message": "test-message", "signature": "` + validSignature + `"}`,
			wantCode: http.StatusNotFound,
		},
		{
			name: "invalid signature",
			setup: func(t *testing.T, db *sql.DB) {
				db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key) VALUES (?, ?, ?, ?)`,
					"test-agent", "10.0.0.1", "agent-key-test", testHMACKey)
			},
			reqBody:  `{"message": "test-message", "signature": "` + invalidSignature + `"}`,
			wantCode: http.StatusUnauthorized,
		},
		{
			name: "valid signature",
			setup: func(t *testing.T, db *sql.DB) {
				db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key) VALUES (?, ?, ?, ?)`,
					"test-agent", "10.0.0.1", "agent-key-test", testHMACKey)
			},
			reqBody:  `{"message": "test-message", "signature": "` + validSignature + `"}`,
			wantCode: http.StatusOK,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db, cleanup := testutil.SetupTestDBWithSecret(t)
			defer cleanup()

			if tt.setup != nil {
				tt.setup(t, db)
			}

			peer := "test-agent"
			if tt.name == "peer not found" {
				peer = "nonexistent-peer"
			}

			req := makeAuthRequest(t, db, "POST", "/api/v1/agents/test-key", tt.reqBody, peer)
			w := httptest.NewRecorder()

			handler := NewHandler(store.NewPeerStore(db), store.NewDashboardStore(db, db), nil, store.NewImportStore(db, store.NewPeerStore(db), store.NewGroupStore(db), store.NewServiceStore(db)), store.NewTokenStore(db), db)

			handler.AgentAuthMiddleware(func(w http.ResponseWriter, r *http.Request) {
				handler.AgentTestKey(w, r)
			}).ServeHTTP(w, req)

			if w.Code != tt.wantCode {
				t.Errorf("expected %d, got %d: %s", tt.wantCode, w.Code, w.Body.String())
			}
		})
	}
}

// =============================================================================
// =============================================================================

func TestGenerateRegistrationToken(t *testing.T) {
	tests := []struct {
		name      string
		reqBody   string
		wantCode  int
		checkResp func(t *testing.T, w *httptest.ResponseRecorder)
	}{
		{
			name:     "valid request with description",
			reqBody:  `{"description": "test token"}`,
			wantCode: http.StatusCreated,
			checkResp: func(t *testing.T, w *httptest.ResponseRecorder) {
				var resp map[string]interface{}
				if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
					t.Fatalf("failed to decode response: %v", err)
				}
				if resp["full_token"] == nil || resp["full_token"] == "" {
					t.Error("expected non-empty full_token")
				}
				if resp["description"] != "test token" {
					t.Errorf("expected description 'test token', got %v", resp["description"])
				}
				// Token should be 64 hex chars (32 bytes)
				token := resp["full_token"].(string)
				if len(token) != 64 {
					t.Errorf("expected token length 64, got %d", len(token))
				}
			},
		},
		{
			name:     "empty body - description optional",
			reqBody:  `{}`,
			wantCode: http.StatusCreated,
			checkResp: func(t *testing.T, w *httptest.ResponseRecorder) {
				var resp map[string]interface{}
				if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
					t.Fatalf("failed to decode response: %v", err)
				}
				if resp["full_token"] == nil || resp["full_token"] == "" {
					t.Error("expected non-empty full_token")
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db, cleanup := testutil.SetupTestDBWithSecret(t)
			defer cleanup()

			req := httptest.NewRequest("POST", "/api/v1/registration-tokens", strings.NewReader(tt.reqBody))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()

			handler := NewHandler(store.NewPeerStore(db), store.NewDashboardStore(db, db), nil, store.NewImportStore(db, store.NewPeerStore(db), store.NewGroupStore(db), store.NewServiceStore(db)), store.NewTokenStore(db), db)
			handler.GenerateRegistrationToken(w, req)

			if w.Code != tt.wantCode {
				t.Errorf("expected %d, got %d: %s", tt.wantCode, w.Code, w.Body.String())
			}

			if tt.checkResp != nil {
				tt.checkResp(t, w)
			}
		})
	}
}

// =============================================================================
// =============================================================================

func TestListRegistrationTokens(t *testing.T) {
	tests := []struct {
		name      string
		setup     func(t *testing.T, db *sql.DB)
		wantCode  int
		checkResp func(t *testing.T, w *httptest.ResponseRecorder)
	}{
		{
			name:     "empty list",
			setup:    nil,
			wantCode: http.StatusOK,
			checkResp: func(t *testing.T, w *httptest.ResponseRecorder) {
				var resp []map[string]interface{}
				if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
					t.Fatalf("failed to decode response: %v", err)
				}
				if len(resp) != 0 {
					t.Errorf("expected 0 tokens, got %d", len(resp))
				}
			},
		},
		{
			name: "multiple tokens",
			setup: func(t *testing.T, db *sql.DB) {
				db.Exec(`INSERT INTO registration_tokens (token, description) VALUES (?, ?)`,
					"token1-11111111111111111111111111111111", "token 1")
				db.Exec(`INSERT INTO registration_tokens (token, description) VALUES (?, ?)`,
					"token2-22222222222222222222222222222222", "token 2")
			},
			wantCode: http.StatusOK,
			checkResp: func(t *testing.T, w *httptest.ResponseRecorder) {
				var resp []map[string]interface{}
				if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
					t.Fatalf("failed to decode response: %v", err)
				}
				if len(resp) != 2 {
					t.Errorf("expected 2 tokens, got %d", len(resp))
				}
				for _, token := range resp {
					tokenStr := token["token"].(string)
					if !strings.Contains(tokenStr, "...") {
						t.Errorf("expected masked token, got %s", tokenStr)
					}
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db, cleanup := testutil.SetupTestDBWithSecret(t)
			defer cleanup()

			if tt.setup != nil {
				tt.setup(t, db)
			}

			req := httptest.NewRequest("GET", "/api/v1/registration-tokens", nil)
			w := httptest.NewRecorder()

			handler := NewHandler(store.NewPeerStore(db), store.NewDashboardStore(db, db), nil, store.NewImportStore(db, store.NewPeerStore(db), store.NewGroupStore(db), store.NewServiceStore(db)), store.NewTokenStore(db), db)
			handler.ListRegistrationTokens(w, req)

			if w.Code != tt.wantCode {
				t.Errorf("expected %d, got %d: %s", tt.wantCode, w.Code, w.Body.String())
			}

			if tt.checkResp != nil {
				tt.checkResp(t, w)
			}
		})
	}
}

// =============================================================================
// =============================================================================

func TestRevokeRegistrationToken(t *testing.T) {
	tests := []struct {
		name     string
		setup    func(t *testing.T, db *sql.DB)
		tokenID  string
		wantCode int
	}{
		{
			name:     "token not found",
			setup:    nil,
			tokenID:  "999",
			wantCode: http.StatusNotFound,
		},
		{
			name: "token already used",
			setup: func(t *testing.T, db *sql.DB) {
				db.Exec(`INSERT INTO registration_tokens (token, description, used_at) VALUES (?, ?, CURRENT_TIMESTAMP)`,
					"used-token-1111111111111111111111111111", "used token")
			},
			tokenID:  "1",
			wantCode: http.StatusNotFound,
		},
		{
			name: "valid revocation",
			setup: func(t *testing.T, db *sql.DB) {
				db.Exec(`INSERT INTO registration_tokens (token, description) VALUES (?, ?)`,
					"valid-token-2222222222222222222222222222", "valid token")
			},
			tokenID:  "1",
			wantCode: http.StatusNoContent,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db, cleanup := testutil.SetupTestDBWithSecret(t)
			defer cleanup()

			if tt.setup != nil {
				tt.setup(t, db)
			}

			req := httptest.NewRequest("DELETE", "/api/v1/registration-tokens/"+tt.tokenID, nil)
			w := httptest.NewRecorder()
			req = muxVars(req, map[string]string{"id": tt.tokenID})

			handler := NewHandler(store.NewPeerStore(db), store.NewDashboardStore(db, db), nil, store.NewImportStore(db, store.NewPeerStore(db), store.NewGroupStore(db), store.NewServiceStore(db)), store.NewTokenStore(db), db)
			handler.RevokeRegistrationToken(w, req)

			if w.Code != tt.wantCode {
				t.Errorf("expected %d, got %d: %s", tt.wantCode, w.Code, w.Body.String())
			}
		})
	}
}

// =============================================================================
// =============================================================================

func TestLogEventValidate(t *testing.T) {
	tests := []struct {
		name   string
		event  LogEvent
		wantOk bool
	}{
		{
			name: "valid event",
			event: LogEvent{
				Timestamp: "2024-01-01T00:00:00Z",
				Direction: "IN",
				SrcIP:     "192.168.1.1",
				DstIP:     "10.0.0.1",
				Protocol:  "tcp",
				Action:    "ACCEPT",
				SrcPort:   12345,
				DstPort:   22,
			},
			wantOk: true,
		},
		{
			name: "valid RFC3339 timestamp with offset",
			event: LogEvent{
				Timestamp: "2026-11-25T19:40:01-07:00",
			},
			wantOk: true,
		},
		{
			name: "valid SQLite datetime timestamp",
			event: LogEvent{
				Timestamp: "2026-11-25 19:40:01",
			},
			wantOk: true,
		},
		{
			name: "valid traditional syslog timestamp",
			event: LogEvent{
				Timestamp: "Nov 25 19:40:01",
			},
			wantOk: true,
		},
		{
			name: "invalid timestamp",
			event: LogEvent{
				Timestamp: "not-a-time",
			},
			wantOk: false,
		},
		{
			name: "empty timestamp remains valid",
			event: LogEvent{
				Direction: "IN",
				Action:    "DROP",
			},
			wantOk: true,
		},
		{
			name: "invalid src_ip",
			event: LogEvent{
				SrcIP: "invalid-ip",
			},
			wantOk: false,
		},
		{
			name: "invalid dst_ip",
			event: LogEvent{
				DstIP: "invalid-ip",
			},
			wantOk: false,
		},
		{
			name: "src_port out of range - negative",
			event: LogEvent{
				SrcPort: -1,
			},
			wantOk: false,
		},
		{
			name: "src_port out of range - too high",
			event: LogEvent{
				SrcPort: 65536,
			},
			wantOk: false,
		},
		{
			name: "dst_port out of range - negative",
			event: LogEvent{
				DstPort: -1,
			},
			wantOk: false,
		},
		{
			name: "dst_port out of range - too high",
			event: LogEvent{
				DstPort: 65536,
			},
			wantOk: false,
		},
		{
			name: "invalid action",
			event: LogEvent{
				Action: "INVALID",
			},
			wantOk: false,
		},
		{
			name: "invalid direction",
			event: LogEvent{
				Direction: "INVALID",
			},
			wantOk: false,
		},
		{
			name: "valid action - DROP",
			event: LogEvent{
				Action: "DROP",
			},
			wantOk: true,
		},
		{
			name: "valid action - REJECT",
			event: LogEvent{
				Action: "REJECT",
			},
			wantOk: true,
		},
		{
			name: "valid action - LOG_DROP",
			event: LogEvent{
				Action: "LOG_DROP",
			},
			wantOk: true,
		},
		{
			name: "valid direction - OUT",
			event: LogEvent{
				Direction: "OUT",
			},
			wantOk: true,
		},
		{
			name: "valid direction - FWD",
			event: LogEvent{
				Direction: "FWD",
			},
			wantOk: true,
		},
		{
			name: "valid protocol - vrrp",
			event: LogEvent{
				Protocol: "vrrp",
			},
			wantOk: true,
		},
		{
			name: "valid protocol - vrrp uppercase",
			event: LogEvent{
				Protocol: "VRRP",
			},
			wantOk: true,
		},
		{
			name: "valid forwarded VRRP LOG_DROP event",
			event: LogEvent{
				Timestamp: "2024-01-01T00:00:00Z",
				Direction: "FWD",
				SrcIP:     "192.168.1.1",
				DstIP:     "224.0.0.18",
				Protocol:  "vrrp",
				Action:    "LOG_DROP",
			},
			wantOk: true,
		},
		{
			name:   "empty optional fields - valid",
			event:  LogEvent{},
			wantOk: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ok, _ := tt.event.Validate()
			if ok != tt.wantOk {
				t.Errorf("expected ok=%v, got %v", tt.wantOk, ok)
			}
		})
	}
}

func TestTruncateForLogRuneSafe(t *testing.T) {
	if got := runiccommon.TruncateString("a\xC3\xA9", 2); got != "a" {
		t.Errorf("TruncateString(aé, 2) = %q, want %q", got, "a")
	}
	if got := runiccommon.TruncateString("hello", 10); got != "hello" {
		t.Errorf("TruncateString(hello, 10) = %q, want %q", got, "hello")
	}
	if got := runiccommon.TruncateString("hello world", 5); got != "hello" {
		t.Errorf("TruncateString(hello world, 5) = %q, want %q", got, "hello")
	}
}

// =============================================================================
// =============================================================================

func TestGenerateHMACKey(t *testing.T) {
	key, err := GenerateHMACKey()
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	// Should be 64 hex chars (32 bytes)
	if len(key) != 64 {
		t.Errorf("expected key length 64, got %d", len(key))
	}

	// Should be valid hex
	_, err = hex.DecodeString(key)
	if err != nil {
		t.Errorf("expected valid hex string, got error: %v", err)
	}
}

// =============================================================================
// =============================================================================

func TestGenerateAgentKey(t *testing.T) {
	key, err := generateAgentKey()
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	// Should have "agent-key-" prefix
	if !strings.HasPrefix(key, "agent-key-") {
		t.Errorf("expected key to start with 'agent-key-', got %s", key)
	}

	// Should be 32 hex chars after prefix (16 bytes)
	hexPart := strings.TrimPrefix(key, "agent-key-")
	if len(hexPart) != 32 {
		t.Errorf("expected hex part length 32, got %d", len(hexPart))
	}

	// Should be valid hex
	_, err = hex.DecodeString(hexPart)
	if err != nil {
		t.Errorf("expected valid hex string, got error: %v", err)
	}
}

// =============================================================================
// =============================================================================

func TestMaskToken(t *testing.T) {
	tests := []struct {
		name  string
		token string
		want  string
	}{
		{
			name:  "normal token",
			token: "1234567890123456789012345678901234567890123456789012345678901234",
			want:  "12345678...1234",
		},
		{
			name:  "short token",
			token: "123456789012",
			want:  "****",
		},
		{
			name:  "exactly 12 chars",
			token: "123456789012",
			want:  "****",
		},
		{
			name:  "13 chars",
			token: "1234567890123",
			want:  "12345678...0123",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := maskToken(tt.token)
			if got != tt.want {
				t.Errorf("expected %s, got %s", tt.want, got)
			}
		})
	}
}

// =============================================================================
// =============================================================================

func TestConsumeRegistrationToken(t *testing.T) {
	tests := []struct {
		name         string
		setup        func(t *testing.T, db *sql.DB)
		token        string
		hostname     string
		wantConsumed bool
	}{
		{
			name:         "token not found",
			setup:        nil,
			token:        "nonexistent-token",
			hostname:     "test-host",
			wantConsumed: false,
		},
		{
			name: "already used",
			setup: func(t *testing.T, db *sql.DB) {
				db.Exec(`INSERT INTO registration_tokens (token, description, used_at) VALUES (?, ?, CURRENT_TIMESTAMP)`,
					"used-token", "used token")
			},
			token:        "used-token",
			hostname:     "test-host",
			wantConsumed: false,
		},
		{
			name: "successfully consumed",
			setup: func(t *testing.T, db *sql.DB) {
				db.Exec(`INSERT INTO registration_tokens (token, description) VALUES (?, ?)`,
					"valid-token", "valid token")
			},
			token:        "valid-token",
			hostname:     "test-host",
			wantConsumed: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db, cleanup := testutil.SetupTestDBWithSecret(t)
			defer cleanup()

			if tt.setup != nil {
				tt.setup(t, db)
			}

			handler := NewHandler(store.NewPeerStore(db), store.NewDashboardStore(db, db), nil, store.NewImportStore(db, store.NewPeerStore(db), store.NewGroupStore(db), store.NewServiceStore(db)), store.NewTokenStore(db), db)
			consumed, err := handler.ConsumeRegistrationToken(context.Background(), tt.token, tt.hostname)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if consumed != tt.wantConsumed {
				t.Errorf("expected consumed=%v, got %v", tt.wantConsumed, consumed)
			}
		})
	}
}

// =============================================================================
// =============================================================================

func TestSSEHubFromContext(t *testing.T) {
	// Test with nil context
	ctx := context.Background()
	hub := SSEHubFromContext(ctx)
	if hub != nil {
		t.Error("expected nil hub for empty context")
	}

	// Test with mock hub
	mockHub := &mockSSEBroadcaster{}
	ctx = context.WithValue(ctx, sseHubKey, mockHub)
	hub = SSEHubFromContext(ctx)
	if hub == nil {
		t.Error("expected non-nil hub")
	}
}

func TestLogHubFromContext(t *testing.T) {
	// Test with nil context
	ctx := context.Background()
	hub := LogHubFromContext(ctx)
	if hub != nil {
		t.Error("expected nil hub for empty context")
	}
}

func TestWithHubs(t *testing.T) {
	ctx := context.Background()
	mockSSE := &mockSSEBroadcaster{}
	mockLog := &mockLogBroadcaster{}

	ctx = WithHubs(ctx, mockSSE, mockLog)

	sseHub := SSEHubFromContext(ctx)
	if sseHub == nil {
		t.Error("expected SSE hub")
	}

	logHub := LogHubFromContext(ctx)
	if logHub == nil {
		t.Error("expected log hub")
	}
}

// =============================================================================
// =============================================================================

func TestUpsertPeerIPs(t *testing.T) {
	tests := []struct {
		name      string
		setup     func(t *testing.T, db *sql.DB) int // returns peerID
		allIPs    []string
		primaryIP string
		wantErr   bool
		checkDB   func(t *testing.T, db *sql.DB, peerID int)
	}{
		{
			name: "initial upsert of IPs",
			setup: func(t *testing.T, db *sql.DB) int {
				res, err := db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key) VALUES (?, ?, ?, ?)`, "test-peer", "10.0.0.1", "key1", "hmac1")
				if err != nil {
					t.Fatalf("setup: %v", err)
				}
				id, _ := res.LastInsertId()
				return int(id)
			},
			allIPs:    []string{"10.0.0.1", "192.168.1.1", "172.16.0.1"},
			primaryIP: "10.0.0.1",
			wantErr:   false,
			checkDB: func(t *testing.T, db *sql.DB, peerID int) {
				rows, err := db.Query("SELECT ip_address, is_primary FROM peer_ips WHERE peer_id = ? ORDER BY ip_address", peerID)
				if err != nil {
					t.Fatalf("query peer_ips: %v", err)
				}
				defer rows.Close()

				// ipEntry represents a peer_ip row for test verification.
				// This is distinct from internal/store.ipEntry which tracks {ID, IP}.
				type ipEntry struct {
					ip        string
					isPrimary int
				}
				var entries []ipEntry
				for rows.Next() {
					var e ipEntry
					if err := rows.Scan(&e.ip, &e.isPrimary); err != nil {
						t.Fatalf("scan: %v", err)
					}
					entries = append(entries, e)
				}

				if len(entries) != 3 {
					t.Fatalf("expected 3 peer_ips, got %d", len(entries))
				}
				for _, e := range entries {
					if e.ip == "10.0.0.1" && e.isPrimary != 1 {
						t.Errorf("expected 10.0.0.1 to be primary, got is_primary=%d", e.isPrimary)
					}
					if e.ip != "10.0.0.1" && e.isPrimary != 0 {
						t.Errorf("expected %s to be non-primary, got is_primary=%d", e.ip, e.isPrimary)
					}
				}
			},
		},
		{
			name: "primary flag update on re-upsert",
			setup: func(t *testing.T, db *sql.DB) int {
				res, err := db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key) VALUES (?, ?, ?, ?)`, "test-peer2", "10.0.0.2", "key2", "hmac2")
				if err != nil {
					t.Fatalf("setup: %v", err)
				}
				id, _ := res.LastInsertId()

				db.Exec("INSERT INTO peer_ips (peer_id, ip_address, is_primary) VALUES (?, ?, 1)", id, "10.0.0.2")
				db.Exec("INSERT INTO peer_ips (peer_id, ip_address, is_primary) VALUES (?, ?, 0)", id, "192.168.1.2")

				return int(id)
			},
			allIPs:    []string{"10.0.0.2", "192.168.1.2"},
			primaryIP: "192.168.1.2", // changed primary
			wantErr:   false,
			checkDB: func(t *testing.T, db *sql.DB, peerID int) {
				// upsertPeerIPs sets is_primary=1 for the primary IP via UPDATE,
				// but does NOT reset other is_primary flags to 0 (that's syncPeerIPs' job).
				// So 192.168.1.2 should now be primary=1, and 10.0.0.2 remains primary=1.
				var count int
				err := db.QueryRow("SELECT COUNT(*) FROM peer_ips WHERE peer_id = ? AND is_primary = 1", peerID).Scan(&count)
				if err != nil {
					t.Fatalf("count primary: %v", err)
				}
				// Both have is_primary=1 because upsertPeerIPs only sets primary, doesn't clear old ones
				if count != 2 {
					t.Errorf("expected 2 primary IPs (upsert only sets, doesn't clear), got %d", count)
				}
			},
		},
		{
			name: "duplicate IP handling is idempotent",
			setup: func(t *testing.T, db *sql.DB) int {
				res, err := db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key) VALUES (?, ?, ?, ?)`, "test-peer3", "10.0.0.3", "key3", "hmac3")
				if err != nil {
					t.Fatalf("setup: %v", err)
				}
				id, _ := res.LastInsertId()
				return int(id)
			},
			allIPs:    []string{"10.0.0.3", "10.0.0.3"}, // duplicate in input
			primaryIP: "10.0.0.3",
			wantErr:   false,
			checkDB: func(t *testing.T, db *sql.DB, peerID int) {
				var count int
				err := db.QueryRow("SELECT COUNT(*) FROM peer_ips WHERE peer_id = ?", peerID).Scan(&count)
				if err != nil {
					t.Fatalf("count: %v", err)
				}
				if count != 1 {
					t.Errorf("expected 1 peer_ip (deduped by INSERT OR IGNORE), got %d", count)
				}
			},
		},
		{
			name: "empty AllIPs does nothing",
			setup: func(t *testing.T, db *sql.DB) int {
				res, err := db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key) VALUES (?, ?, ?, ?)`, "test-peer4", "10.0.0.4", "key4", "hmac4")
				if err != nil {
					t.Fatalf("setup: %v", err)
				}
				id, _ := res.LastInsertId()
				return int(id)
			},
			allIPs:    []string{},
			primaryIP: "10.0.0.4",
			wantErr:   false,
			checkDB: func(t *testing.T, db *sql.DB, peerID int) {
				var count int
				err := db.QueryRow("SELECT COUNT(*) FROM peer_ips WHERE peer_id = ?", peerID).Scan(&count)
				if err != nil {
					t.Fatalf("count: %v", err)
				}
				if count != 0 {
					t.Errorf("expected 0 peer_ips for empty input, got %d", count)
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db, cleanup := testutil.SetupTestDBWithSecret(t)
			defer cleanup()

			peerID := tt.setup(t, db)

			handler := NewHandler(store.NewPeerStore(db), store.NewDashboardStore(db, db), nil, store.NewImportStore(db, store.NewPeerStore(db), store.NewGroupStore(db), store.NewServiceStore(db)), store.NewTokenStore(db), db)
			err := handler.PeerStore.UpsertPeerIPs(context.Background(), peerID, tt.allIPs, tt.primaryIP)

			if (err != nil) != tt.wantErr {
				t.Errorf("upsertPeerIPs() error = %v, wantErr %v", err, tt.wantErr)
			}

			if tt.checkDB != nil {
				tt.checkDB(t, db, peerID)
			}
		})
	}
}

// =============================================================================
// =============================================================================

func TestSyncPeerIPs(t *testing.T) {
	tests := []struct {
		name      string
		setup     func(t *testing.T, db *sql.DB) int // returns peerID
		allIPs    []string
		primaryIP string
		wantErr   bool
		checkDB   func(t *testing.T, db *sql.DB, peerID int)
	}{
		{
			name: "add new IPs and remove stale ones",
			setup: func(t *testing.T, db *sql.DB) int {
				res, err := db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key) VALUES (?, ?, ?, ?)`, "sync-peer1", "10.0.0.1", "key1", "hmac1")
				if err != nil {
					t.Fatalf("setup: %v", err)
				}
				id, _ := res.LastInsertId()
				// Pre-populate with old IPs
				db.Exec("INSERT INTO peer_ips (peer_id, ip_address, is_primary) VALUES (?, ?, 1)", id, "10.0.0.1")
				db.Exec("INSERT INTO peer_ips (peer_id, ip_address, is_primary) VALUES (?, ?, 0)", id, "192.168.1.100") // stale
				db.Exec("INSERT INTO peer_ips (peer_id, ip_address, is_primary) VALUES (?, ?, 0)", id, "172.16.0.100")  // stale
				return int(id)
			},
			allIPs:    []string{"10.0.0.1", "10.0.1.1"}, // new IP, old stale ones removed
			primaryIP: "10.0.0.1",
			wantErr:   false,
			checkDB: func(t *testing.T, db *sql.DB, peerID int) {
				rows, err := db.Query("SELECT ip_address, is_primary FROM peer_ips WHERE peer_id = ? ORDER BY ip_address", peerID)
				if err != nil {
					t.Fatalf("query: %v", err)
				}
				defer rows.Close()

				type entry struct {
					ip        string
					isPrimary int
				}
				var entries []entry
				for rows.Next() {
					var e entry
					if err := rows.Scan(&e.ip, &e.isPrimary); err != nil {
						t.Fatalf("scan: %v", err)
					}
					entries = append(entries, e)
				}

				// Should only have 2 IPs (stale ones deleted)
				if len(entries) != 2 {
					t.Fatalf("expected 2 peer_ips, got %d", len(entries))
				}

				// Verify the IPs
				foundIPs := map[string]int{}
				for _, e := range entries {
					foundIPs[e.ip] = e.isPrimary
				}
				if _, ok := foundIPs["10.0.0.1"]; !ok {
					t.Error("expected 10.0.0.1 to exist")
				}
				if _, ok := foundIPs["10.0.1.1"]; !ok {
					t.Error("expected 10.0.1.1 to exist")
				}
				if _, ok := foundIPs["192.168.1.100"]; ok {
					t.Error("expected stale 192.168.1.100 to be deleted")
				}
				if _, ok := foundIPs["172.16.0.100"]; ok {
					t.Error("expected stale 172.16.0.100 to be deleted")
				}

				// Verify primary flag
				if foundIPs["10.0.0.1"] != 1 {
					t.Errorf("expected 10.0.0.1 is_primary=1, got %d", foundIPs["10.0.0.1"])
				}
				if foundIPs["10.0.1.1"] != 0 {
					t.Errorf("expected 10.0.1.1 is_primary=0, got %d", foundIPs["10.0.1.1"])
				}
			},
		},
		{
			name: "primary flag reset correctly",
			setup: func(t *testing.T, db *sql.DB) int {
				res, err := db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key) VALUES (?, ?, ?, ?)`, "sync-peer2", "10.0.0.2", "key2", "hmac2")
				if err != nil {
					t.Fatalf("setup: %v", err)
				}
				id, _ := res.LastInsertId()
				// Both marked as primary (corrupted state)
				db.Exec("INSERT INTO peer_ips (peer_id, ip_address, is_primary) VALUES (?, ?, 1)", id, "10.0.0.2")
				db.Exec("INSERT INTO peer_ips (peer_id, ip_address, is_primary) VALUES (?, ?, 1)", id, "192.168.1.2")
				return int(id)
			},
			allIPs:    []string{"10.0.0.2", "192.168.1.2"},
			primaryIP: "192.168.1.2",
			wantErr:   false,
			checkDB: func(t *testing.T, db *sql.DB, peerID int) {
				var primaryCount int
				err := db.QueryRow("SELECT COUNT(*) FROM peer_ips WHERE peer_id = ? AND is_primary = 1", peerID).Scan(&primaryCount)
				if err != nil {
					t.Fatalf("count primary: %v", err)
				}
				if primaryCount != 1 {
					t.Errorf("expected exactly 1 primary IP, got %d", primaryCount)
				}

				var primaryIP string
				err = db.QueryRow("SELECT ip_address FROM peer_ips WHERE peer_id = ? AND is_primary = 1", peerID).Scan(&primaryIP)
				if err != nil {
					t.Fatalf("query primary: %v", err)
				}
				if primaryIP != "192.168.1.2" {
					t.Errorf("expected primary IP 192.168.1.2, got %s", primaryIP)
				}
			},
		},
		{
			name: "stale IP referenced by source policy is preserved",
			setup: func(t *testing.T, db *sql.DB) int {
				res, err := db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key) VALUES (?, ?, ?, ?)`, "sync-peer3", "10.0.0.3", "key3", "hmac3")
				if err != nil {
					t.Fatalf("setup: %v", err)
				}
				id, _ := res.LastInsertId()

				db.Exec("INSERT INTO peer_ips (peer_id, ip_address, is_primary) VALUES (?, ?, 1)", id, "10.0.0.3")
				db.Exec("INSERT INTO peer_ips (peer_id, ip_address, is_primary) VALUES (?, ?, 0)", id, "192.168.1.3") // will become stale

				db.Exec("INSERT INTO groups (name) VALUES ('test-group')")
				db.Exec("INSERT INTO services (name, ports, protocol) VALUES ('ssh', '22', 'tcp')")

				db.Exec(`INSERT INTO policies (name, source_id, source_type, service_id, target_id, target_type, source_ip, target_ip, action)
					VALUES ('test-policy', ?, 'group', 1, ?, 'group', '192.168.1.3', '10.0.0.3', 'ACCEPT')`, id, id)

				return int(id)
			},
			allIPs:    []string{"10.0.0.3"}, // 192.168.1.3 is stale
			primaryIP: "10.0.0.3",
			wantErr:   false,
			checkDB: func(t *testing.T, db *sql.DB, peerID int) {
				// Stale IP should still exist because it's referenced by a policy
				var count int
				err := db.QueryRow("SELECT COUNT(*) FROM peer_ips WHERE peer_id = ?", peerID).Scan(&count)
				if err != nil {
					t.Fatalf("count: %v", err)
				}
				if count != 2 {
					t.Errorf("expected 2 peer_ips (stale IP preserved due to policy reference), got %d", count)
				}

				// Verify the stale IP still exists
				var exists int
				err = db.QueryRow("SELECT COUNT(*) FROM peer_ips WHERE peer_id = ? AND ip_address = '192.168.1.3'", peerID).Scan(&exists)
				if err != nil {
					t.Fatalf("check stale IP: %v", err)
				}
				if exists != 1 {
					t.Error("expected stale IP 192.168.1.3 to be preserved (referenced by policy)")
				}
			},
		},
		{
			name: "stale IP referenced by target policy is preserved",
			setup: func(t *testing.T, db *sql.DB) int {
				res, err := db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key) VALUES (?, ?, ?, ?)`, "sync-peer4", "10.0.0.4", "key4", "hmac4")
				if err != nil {
					t.Fatalf("setup: %v", err)
				}
				id, _ := res.LastInsertId()

				db.Exec("INSERT INTO peer_ips (peer_id, ip_address, is_primary) VALUES (?, ?, 1)", id, "10.0.0.4")
				db.Exec("INSERT INTO peer_ips (peer_id, ip_address, is_primary) VALUES (?, ?, 0)", id, "172.16.0.4") // will become stale

				db.Exec("INSERT INTO groups (name) VALUES ('test-group4')")
				db.Exec("INSERT INTO services (name, ports, protocol) VALUES ('http', '80', 'tcp')")

				db.Exec(`INSERT INTO policies (name, source_id, source_type, service_id, target_id, target_type, source_ip, target_ip, action)
					VALUES ('target-policy', ?, 'group', 1, ?, 'group', '10.0.0.4', '172.16.0.4', 'ACCEPT')`, id, id)

				return int(id)
			},
			allIPs:    []string{"10.0.0.4"}, // 172.16.0.4 is stale
			primaryIP: "10.0.0.4",
			wantErr:   false,
			checkDB: func(t *testing.T, db *sql.DB, peerID int) {
				var exists int
				err := db.QueryRow("SELECT COUNT(*) FROM peer_ips WHERE peer_id = ? AND ip_address = '172.16.0.4'", peerID).Scan(&exists)
				if err != nil {
					t.Fatalf("check stale IP: %v", err)
				}
				if exists != 1 {
					t.Error("expected stale IP 172.16.0.4 to be preserved (referenced as target_ip in policy)")
				}
			},
		},
		{
			name: "stale IP not referenced by policy is deleted",
			setup: func(t *testing.T, db *sql.DB) int {
				res, err := db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key) VALUES (?, ?, ?, ?)`, "sync-peer5", "10.0.0.5", "key5", "hmac5")
				if err != nil {
					t.Fatalf("setup: %v", err)
				}
				id, _ := res.LastInsertId()

				db.Exec("INSERT INTO peer_ips (peer_id, ip_address, is_primary) VALUES (?, ?, 1)", id, "10.0.0.5")
				db.Exec("INSERT INTO peer_ips (peer_id, ip_address, is_primary) VALUES (?, ?, 0)", id, "192.168.1.5") // stale, no policy ref

				return int(id)
			},
			allIPs:    []string{"10.0.0.5"}, // 192.168.1.5 is stale and not referenced
			primaryIP: "10.0.0.5",
			wantErr:   false,
			checkDB: func(t *testing.T, db *sql.DB, peerID int) {
				var count int
				err := db.QueryRow("SELECT COUNT(*) FROM peer_ips WHERE peer_id = ?", peerID).Scan(&count)
				if err != nil {
					t.Fatalf("count: %v", err)
				}
				if count != 1 {
					t.Errorf("expected 1 peer_ip (unreferenced stale IP deleted), got %d", count)
				}
			},
		},
		{
			name: "empty AllIPs removes all unreferenced stale IPs",
			setup: func(t *testing.T, db *sql.DB) int {
				res, err := db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key) VALUES (?, ?, ?, ?)`, "sync-peer6", "10.0.0.6", "key6", "hmac6")
				if err != nil {
					t.Fatalf("setup: %v", err)
				}
				id, _ := res.LastInsertId()

				db.Exec("INSERT INTO peer_ips (peer_id, ip_address, is_primary) VALUES (?, ?, 1)", id, "10.0.0.6")
				db.Exec("INSERT INTO peer_ips (peer_id, ip_address, is_primary) VALUES (?, ?, 0)", id, "192.168.1.6")

				return int(id)
			},
			allIPs:    []string{}, // agent reports no IPs
			primaryIP: "10.0.0.6",
			wantErr:   false,
			checkDB: func(t *testing.T, db *sql.DB, peerID int) {
				var count int
				err := db.QueryRow("SELECT COUNT(*) FROM peer_ips WHERE peer_id = ?", peerID).Scan(&count)
				if err != nil {
					t.Fatalf("count: %v", err)
				}
				// Both IPs are stale since allIPs is empty; no policy references them
				if count != 0 {
					t.Errorf("expected 0 peer_ips (all stale and unreferenced), got %d", count)
				}
			},
		},
		{
			name: "upsert and stale cleanup interaction",
			setup: func(t *testing.T, db *sql.DB) int {
				res, err := db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key) VALUES (?, ?, ?, ?)`, "sync-peer7", "10.0.0.7", "key7", "hmac7")
				if err != nil {
					t.Fatalf("setup: %v", err)
				}
				id, _ := res.LastInsertId()

				// Start with some IPs
				db.Exec("INSERT INTO peer_ips (peer_id, ip_address, is_primary) VALUES (?, ?, 1)", id, "10.0.0.7")
				db.Exec("INSERT INTO peer_ips (peer_id, ip_address, is_primary) VALUES (?, ?, 0)", id, "192.168.1.7")
				db.Exec("INSERT INTO peer_ips (peer_id, ip_address, is_primary) VALUES (?, ?, 0)", id, "172.16.0.7")

				return int(id)
			},
			allIPs:    []string{"10.0.0.7", "10.0.1.7", "10.0.2.7"}, // 2 new, 2 stale removed
			primaryIP: "10.0.0.7",
			wantErr:   false,
			checkDB: func(t *testing.T, db *sql.DB, peerID int) {
				rows, err := db.Query("SELECT ip_address FROM peer_ips WHERE peer_id = ? ORDER BY ip_address", peerID)
				if err != nil {
					t.Fatalf("query: %v", err)
				}
				defer rows.Close()

				var ips []string
				for rows.Next() {
					var ip string
					if err := rows.Scan(&ip); err != nil {
						t.Fatalf("scan: %v", err)
					}
					ips = append(ips, ip)
				}

				expected := []string{"10.0.0.7", "10.0.1.7", "10.0.2.7"}
				if len(ips) != len(expected) {
					t.Fatalf("expected %d IPs, got %d: %v", len(expected), len(ips), ips)
				}

				for i, ip := range ips {
					if ip != expected[i] {
						t.Errorf("index %d: expected %s, got %s", i, expected[i], ip)
					}
				}
			},
		},
		{
			name: "policy reference from different peer does not prevent deletion",
			setup: func(t *testing.T, db *sql.DB) int {
				res, err := db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key) VALUES (?, ?, ?, ?)`, "sync-peer8", "10.0.0.8", "key8", "hmac8")
				if err != nil {
					t.Fatalf("setup: %v", err)
				}
				id, _ := res.LastInsertId()

				res2, err := db.Exec(`INSERT INTO peers (hostname, ip_address, agent_key, hmac_key) VALUES (?, ?, ?, ?)`, "other-peer8", "10.0.0.88", "key88", "hmac88")
				if err != nil {
					t.Fatalf("setup other peer: %v", err)
				}
				otherID, _ := res2.LastInsertId()

				db.Exec("INSERT INTO peer_ips (peer_id, ip_address, is_primary) VALUES (?, ?, 1)", id, "10.0.0.8")
				db.Exec("INSERT INTO peer_ips (peer_id, ip_address, is_primary) VALUES (?, ?, 0)", id, "192.168.1.8") // will be stale

				db.Exec("INSERT INTO groups (name) VALUES ('test-group8')")
				db.Exec("INSERT INTO services (name, ports, protocol) VALUES ('mysql', '3306', 'tcp')")

				// This should NOT prevent deletion since source_id != our peerID
				db.Exec(`INSERT INTO policies (name, source_id, source_type, service_id, target_id, target_type, source_ip, target_ip, action)
					VALUES ('cross-peer-policy', ?, 'group', 1, ?, 'group', '192.168.1.8', '10.0.0.8', 'ACCEPT')`, otherID, id)

				return int(id)
			},
			allIPs:    []string{"10.0.0.8"}, // 192.168.1.8 is stale for our peer
			primaryIP: "10.0.0.8",
			wantErr:   false,
			checkDB: func(t *testing.T, db *sql.DB, peerID int) {
				// The stale IP should be deleted because the policy reference
				// is from a DIFFERENT peer (source_id != peerID)
				var count int
				err := db.QueryRow("SELECT COUNT(*) FROM peer_ips WHERE peer_id = ?", peerID).Scan(&count)
				if err != nil {
					t.Fatalf("count: %v", err)
				}
				if count != 1 {
					t.Errorf("expected 1 peer_ip (stale IP deleted because policy ref is from different peer), got %d", count)
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db, cleanup := testutil.SetupTestDBWithSecret(t)
			defer cleanup()

			peerID := tt.setup(t, db)

			handler := NewHandler(store.NewPeerStore(db), store.NewDashboardStore(db, db), nil, store.NewImportStore(db, store.NewPeerStore(db), store.NewGroupStore(db), store.NewServiceStore(db)), store.NewTokenStore(db), db)
			_, err := handler.PeerStore.SyncPeerIPs(context.Background(), peerID, tt.allIPs, tt.primaryIP)

			if (err != nil) != tt.wantErr {
				t.Errorf("SyncPeerIPs() error = %v, wantErr %v", err, tt.wantErr)
			}

			if tt.checkDB != nil {
				tt.checkDB(t, db, peerID)
			}
		})
	}
}

// Mock implementations for interfaces
type mockSSEBroadcaster struct{}

func (m *mockSSEBroadcaster) Register(hostID string) chan string {
	return make(chan string)
}

func (m *mockSSEBroadcaster) Unregister(hostID string) {}

// mockLogBroadcaster records broadcast events so tests can assert on the
// payload delivered to live WebSocket clients.
type mockLogBroadcaster struct {
	events []*models.LogEvent
}

func (m *mockLogBroadcaster) Broadcast(event *models.LogEvent) {
	m.events = append(m.events, event)
}
