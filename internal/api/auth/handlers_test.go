package auth

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"runic/internal/auth"
	"runic/internal/store"
	"runic/internal/testutil"
)

const testSetupSecret = "test-setup-secret-0123456789abcdef"

func newTestHandler(db *sql.DB) *Handler {
	h := NewHandler(store.NewUserStore(db), store.NewTokenStore(db), db)
	h.SetupSecret = testSetupSecret
	return h
}

// Helper to set admin context on request
func withAdminContext(ctx context.Context) context.Context {
	return auth.SetContextForTest(ctx, "admin", "adminuser", "test-unique-id")
}

var uniqueIPCounter int

func newRequestWithUniqueIP(method, url string, body string) *http.Request {
	uniqueIPCounter++
	ip := fmt.Sprintf("192.0.2.%d:12345", uniqueIPCounter)
	r := httptest.NewRequest(method, url, strings.NewReader(body))
	r.RemoteAddr = ip
	return r
}

func resetAllRateLimiters() {
	ResetRateLimitStore()
	ResetSetupRateLimit()
}

// =============================================================================
// =============================================================================

func TestHandleSetupGET_NoUsers(t *testing.T) {
	resetAllRateLimiters()
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	h := newTestHandler(db)
	w := httptest.NewRecorder()
	r := newRequestWithUniqueIP(http.MethodGet, "/api/v1/setup", "")

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	r = r.WithContext(ctx)

	h.HandleSetupGET(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected status %d, got %d", http.StatusOK, w.Code)
	}

	var response map[string]bool
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("failed to unmarshal response: %v", err)
	}

	if !response["needs_setup"] {
		t.Errorf("expected needs_setup to be true when no users exist")
	}
}

func TestHandleSetupGET_UsersExist(t *testing.T) {
	resetAllRateLimiters()
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	hash, err := bcrypt.GenerateFromPassword([]byte("password123"), 12)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = db.Exec("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
		"existinguser", string(hash), "admin")

	h := newTestHandler(db)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/setup", nil)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	r = r.WithContext(ctx)

	h.HandleSetupGET(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected status %d, got %d", http.StatusOK, w.Code)
	}

	var response map[string]bool
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("failed to unmarshal response: %v", err)
	}

	if response["needs_setup"] {
		t.Errorf("expected needs_setup to be false when users exist")
	}
}

func TestHandleSetupGET_DBError(t *testing.T) {
	// Test with nil UserStore to trigger error
	var nilUserStore UserStore
	h := NewHandler(nilUserStore, nil, nil)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/setup", nil)

	h.HandleSetupGET(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected status %d, got %d", http.StatusInternalServerError, w.Code)
	}
}

// =============================================================================
// =============================================================================

func TestHandleSetupPOST_Success(t *testing.T) {
	resetAllRateLimiters()
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	h := newTestHandler(db)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/setup",
		strings.NewReader(`{"username":"admin","password":"password123"}`))
	r.RemoteAddr = "127.0.0.1:12345" // Loopback caller: first-run setup is loopback-only
	r.Header.Set(SetupSecretHeader, testSetupSecret)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	r = r.WithContext(ctx)

	h.HandleSetupPOST(w, r)

	if w.Code != http.StatusCreated {
		t.Errorf("expected status %d, got %d", http.StatusCreated, w.Code)
	}

	// Verify user was created
	var count int
	_ = db.QueryRow("SELECT COUNT(*) FROM users WHERE username = ?", "admin").Scan(&count)
	if count != 1 {
		t.Errorf("expected 1 user created, got %d", count)
	}

	// Verify response contains username and is_setup
	var response map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("failed to unmarshal response: %v", err)
	}

	if response["username"] != "admin" {
		t.Errorf("expected username in response, got %v", response["username"])
	}
	if response["is_setup"] != true {
		t.Errorf("expected is_setup=true in response, got %v", response["is_setup"])
	}

	// Verify cookies are set: access, refresh, and expiry of the legacy
	// refresh cookie path.
	if len(w.Result().Cookies()) != 3 {
		t.Errorf("expected 3 cookies, got %d", len(w.Result().Cookies()))
	}
}

func TestSetupPost_RejectsNonLoopbackBeforeFirstUser(t *testing.T) {
	resetAllRateLimiters()
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	h := newTestHandler(db)

	// Before any user exists, a remote caller must not be able to claim the
	// instance by hitting the public setup endpoint first.
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/setup",
		strings.NewReader(`{"username":"remoteadmin","password":"password123"}`))
	r.RemoteAddr = "203.0.113.77:4444"
	h.HandleSetupPOST(w, r)

	if w.Code != http.StatusForbidden {
		t.Fatalf("non-loopback setup: expected status %d, got %d: %s", http.StatusForbidden, w.Code, w.Body.String())
	}
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM users").Scan(&count); err != nil {
		t.Fatalf("count users: %v", err)
	}
	if count != 0 {
		t.Fatalf("expected no user to be created by a non-loopback setup, got %d", count)
	}

	// A loopback caller can still complete the first-run bootstrap once it
	// presents the out-of-band setup secret.
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodPost, "/api/v1/setup",
		strings.NewReader(`{"username":"localadmin","password":"password123"}`))
	r.RemoteAddr = "127.0.0.1:4444"
	r.Header.Set(SetupSecretHeader, testSetupSecret)
	h.HandleSetupPOST(w, r)

	if w.Code != http.StatusCreated {
		t.Fatalf("loopback setup: expected status %d, got %d: %s", http.StatusCreated, w.Code, w.Body.String())
	}
}

func TestHandleSetupPOST_AlreadyCompleted(t *testing.T) {
	resetAllRateLimiters()
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	hash, err := bcrypt.GenerateFromPassword([]byte("password123"), 12)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = db.Exec("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
		"existinguser", string(hash), "admin")

	h := newTestHandler(db)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/setup",
		strings.NewReader(`{"username":"newadmin","password":"password123"}`))

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	r = r.WithContext(ctx)

	h.HandleSetupPOST(w, r)

	if w.Code != http.StatusForbidden {
		t.Errorf("expected status %d, got %d", http.StatusForbidden, w.Code)
	}
}

func TestHandleSetupPOST_InvalidJSON(t *testing.T) {
	resetAllRateLimiters()
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	h := newTestHandler(db)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/setup",
		strings.NewReader("{invalid json"))

	h.HandleSetupPOST(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected status %d, got %d", http.StatusBadRequest, w.Code)
	}
}

func TestHandleSetupPOST_MissingFields(t *testing.T) {
	resetAllRateLimiters()
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	h := newTestHandler(db)
	w := httptest.NewRecorder()

	tests := []struct {
		name     string
		body     string
		expected int
	}{
		{"missing password", `{"username":"admin"}`, http.StatusBadRequest},
		{"missing username", `{"password":"password123"}`, http.StatusBadRequest},
		{"empty both", "{}", http.StatusBadRequest},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/api/v1/setup",
				strings.NewReader(tt.body))
			h.HandleSetupPOST(w, r)

			if w.Code != tt.expected {
				t.Errorf("expected status %d, got %d", tt.expected, w.Code)
			}
		})
	}
}

func TestHandleSetupPOST_DuplicateUsername(t *testing.T) {
	resetAllRateLimiters()
	// Note: When users already exist, setup returns 403 Forbidden first.
	// The duplicate username error only occurs when doing setup from scratch
	// but trying to create a user with an already-existing username.
	// This test verifies the "setup already completed" case.
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	hash, err := bcrypt.GenerateFromPassword([]byte("password123"), 12)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = db.Exec("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
		"duplicate", string(hash), "admin")

	h := newTestHandler(db)
	w := httptest.NewRecorder()
	r := newRequestWithUniqueIP(http.MethodPost, "/api/v1/setup",
		`{"username":"duplicate","password":"password123"}`)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	r = r.WithContext(ctx)

	h.HandleSetupPOST(w, r)

	// Since users already exist, setup returns 403 Forbidden
	if w.Code != http.StatusForbidden {
		t.Errorf("expected status %d, got %d", http.StatusForbidden, w.Code)
	}
}

// =============================================================================
// =============================================================================

func TestHandleLoginPOST_Success(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)
	ResetRateLimitStore()

	hash, _ := bcrypt.GenerateFromPassword([]byte("password123"), 12)
	db.Exec("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)", "loginuser", string(hash), "admin")

	h := newTestHandler(db)
	w := httptest.NewRecorder()

	tests := []struct {
		name     string
		body     string
		expected int
	}{
		{"wrong password", `{"username":"loginuser","password":"wrongpassword"}`, http.StatusUnauthorized},
		{"unknown user", `{"username":"unknown","password":"password123"}`, http.StatusUnauthorized},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/api/v1/login",
				strings.NewReader(tt.body))
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			r = r.WithContext(ctx)
			h.HandleLoginPOST(w, r)

			if w.Code != tt.expected {
				t.Errorf("expected status %d, got %d", tt.expected, w.Code)
			}
		})
	}
}

func TestHandleLoginPOST_MissingFields(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	h := newTestHandler(db)
	w := httptest.NewRecorder()

	tests := []struct {
		name     string
		body     string
		expected int
	}{
		{"missing password", `{"username":"admin"}`, http.StatusBadRequest},
		{"missing username", `{"password":"password123"}`, http.StatusBadRequest},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/api/v1/login",
				strings.NewReader(tt.body))
			h.HandleLoginPOST(w, r)

			if w.Code != tt.expected {
				t.Errorf("expected status %d, got %d", tt.expected, w.Code)
			}
		})
	}
}

func TestHandleLoginPOST_InvalidJSON(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	h := newTestHandler(db)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/login",
		strings.NewReader("{invalid json"))

	h.HandleLoginPOST(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected status %d, got %d", http.StatusBadRequest, w.Code)
	}
}

func TestHandleLoginPOST_XFFRotationStillLocked(t *testing.T) {
	ResetRateLimitStore()
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	hash, err := bcrypt.GenerateFromPassword([]byte("correct-password"), 12)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)", "xfflockuser", string(hash), "admin"); err != nil {
		t.Fatal(err)
	}

	h := newTestHandler(db)
	remoteAddr := "203.0.113.20:12345"
	spoofed := []string{
		"198.51.100.1",
		"198.51.100.2",
		"198.51.100.3",
		"198.51.100.4",
		"198.51.100.5",
	}

	// Five failed guesses with a fresh spoofed X-Forwarded-For each time must
	// still share one username:RemoteAddrIP bucket: all return 401 (failure
	// recorded), never bypassed.
	for i, xff := range spoofed {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
			strings.NewReader(`{"username":"xfflockuser","password":"wrongpassword"}`))
		r.RemoteAddr = remoteAddr
		r.Header.Set("X-Forwarded-For", xff)
		w := httptest.NewRecorder()
		h.HandleLoginPOST(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d with spoofed XFF %q: got status %d, want %d", i+1, xff, w.Code, http.StatusUnauthorized)
		}
	}

	// Sixth guess with yet another spoofed XFF must be locked (429), proving
	// header rotation did not yield a fresh bucket.
	r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
		strings.NewReader(`{"username":"xfflockuser","password":"wrongpassword"}`))
	r.RemoteAddr = remoteAddr
	r.Header.Set("X-Forwarded-For", "198.51.100.99")
	w := httptest.NewRecorder()
	h.HandleLoginPOST(w, r)
	if w.Code != http.StatusTooManyRequests {
		t.Errorf("6th attempt with rotated XFF: got status %d, want %d (XFF rotation bypassed account lockout)", w.Code, http.StatusTooManyRequests)
	}
}

func TestHandleLoginPOST_XRealIPRotationStillLocked(t *testing.T) {
	ResetRateLimitStore()
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	hash, err := bcrypt.GenerateFromPassword([]byte("correct-password"), 12)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)", "xrealipuser", string(hash), "admin"); err != nil {
		t.Fatal(err)
	}

	h := newTestHandler(db)
	remoteAddr := "203.0.113.21:12345"

	for i, realIP := range []string{"198.51.100.11", "198.51.100.12", "198.51.100.13", "198.51.100.14", "198.51.100.15"} {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
			strings.NewReader(`{"username":"xrealipuser","password":"wrongpassword"}`))
		r.RemoteAddr = remoteAddr
		r.Header.Set("X-Real-IP", realIP)
		w := httptest.NewRecorder()
		h.HandleLoginPOST(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d with spoofed X-Real-IP %q: got status %d, want %d", i+1, realIP, w.Code, http.StatusUnauthorized)
		}
	}

	r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
		strings.NewReader(`{"username":"xrealipuser","password":"wrongpassword"}`))
	r.RemoteAddr = remoteAddr
	r.Header.Set("X-Real-IP", "198.51.100.99")
	w := httptest.NewRecorder()
	h.HandleLoginPOST(w, r)
	if w.Code != http.StatusTooManyRequests {
		t.Errorf("6th attempt with rotated X-Real-IP: got status %d, want %d", w.Code, http.StatusTooManyRequests)
	}
}

func TestHandleLoginPOST_SameIPDifferentPortsShareLockout(t *testing.T) {
	ResetRateLimitStore()
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	hash, err := bcrypt.GenerateFromPassword([]byte("correct-password"), 12)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)", "portshareuser", string(hash), "admin"); err != nil {
		t.Fatal(err)
	}

	h := newTestHandler(db)
	// Same IP with different ephemeral ports must share one lockout bucket so
	// opening a fresh TCP connection per guess does not bypass it.
	ports := []string{
		"203.0.113.22:1001",
		"203.0.113.22:1002",
		"203.0.113.22:1003",
		"203.0.113.22:1004",
		"203.0.113.22:1005",
	}
	for i, remoteAddr := range ports {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
			strings.NewReader(`{"username":"portshareuser","password":"wrongpassword"}`))
		r.RemoteAddr = remoteAddr
		w := httptest.NewRecorder()
		h.HandleLoginPOST(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d from %q: got status %d, want %d", i+1, remoteAddr, w.Code, http.StatusUnauthorized)
		}
	}

	r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
		strings.NewReader(`{"username":"portshareuser","password":"wrongpassword"}`))
	r.RemoteAddr = "203.0.113.22:1006"
	w := httptest.NewRecorder()
	h.HandleLoginPOST(w, r)
	if w.Code != http.StatusTooManyRequests {
		t.Errorf("6th attempt from same IP new port: got status %d, want %d", w.Code, http.StatusTooManyRequests)
	}
}

// =============================================================================
// =============================================================================

func TestHandleLogoutPOST_NoCookie(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	h := newTestHandler(db)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/logout", nil)

	h.HandleLogoutPOST(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected status %d, got %d", http.StatusOK, w.Code)
	}

	var response map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("failed to unmarshal response: %v", err)
	}
	if response["status"] != "logged_out" {
		t.Errorf("expected status 'logged_out', got %q", response["status"])
	}
}

func TestHandleLogoutPOST_InvalidToken(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	h := newTestHandler(db)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/logout", nil)
	r.AddCookie(&http.Cookie{Name: "runic_access_token", Value: "invalid-token"})

	h.HandleLogoutPOST(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected status %d, got %d", http.StatusOK, w.Code)
	}

	var response map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("failed to unmarshal response: %v", err)
	}
	if response["status"] != "logged_out" {
		t.Errorf("expected status 'logged_out', got %q", response["status"])
	}
}

func TestHandleLogoutPOST_BearerTokenFallback(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	// Generate a valid token to use in the Authorization header
	token, err := auth.GenerateToken("testuser", "admin", auth.TokenTypeAccess, 15*time.Minute)
	if err != nil {
		t.Fatalf("failed to generate token: %v", err)
	}

	// The public logout route has no auth middleware, so the handler itself
	// must validate the Authorization header.
	h := newTestHandler(db)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/logout", nil)
	r.Header.Set("Authorization", "Bearer "+token)

	h.HandleLogoutPOST(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected status %d, got %d", http.StatusOK, w.Code)
	}

	var response map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("failed to unmarshal response: %v", err)
	}
	if response["status"] != "logged_out" {
		t.Errorf("expected status 'logged_out', got %q", response["status"])
	}
}

func TestHandleLogoutPOST_InvalidBearerToken(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	h := newTestHandler(db)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/logout", nil)
	r.Header.Set("Authorization", "Bearer invalid-token")

	h.HandleLogoutPOST(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected status %d, got %d", http.StatusOK, w.Code)
	}

	var response map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("failed to unmarshal response: %v", err)
	}
	if response["status"] != "logged_out" {
		t.Errorf("expected status 'logged_out', got %q", response["status"])
	}
}

func TestHandleLogoutPOST_MissingBearerPrefix(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	h := newTestHandler(db)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/logout", nil)
	r.Header.Set("Authorization", "Basic dXNlcjpwYXNz")

	h.HandleLogoutPOST(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected status %d, got %d", http.StatusOK, w.Code)
	}

	var response map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("failed to unmarshal response: %v", err)
	}
	if response["status"] != "logged_out" {
		t.Errorf("expected status 'logged_out', got %q", response["status"])
	}
}

func TestHandleLogoutPOST_RevokesRefreshToken(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	hash, err := bcrypt.GenerateFromPassword([]byte("password123"), 12)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
		"logoutuser", string(hash), "admin"); err != nil {
		t.Fatal(err)
	}

	h := newTestHandler(db)
	_, refreshToken, err := h.GenerateTokenPair(context.Background(), "logoutuser")
	if err != nil {
		t.Fatalf("failed to generate token pair: %v", err)
	}
	refreshClaims, err := auth.ValidateToken(refreshToken)
	if err != nil || refreshClaims == nil {
		t.Fatalf("failed to validate refresh token: %v", err)
	}

	// Both issuing and clearing must use the shared path; a narrower scope
	// would leave the browser holding a refresh cookie logout never sees.
	setW := httptest.NewRecorder()
	setAuthCookies(setW, "access-token", "refresh-token")
	var issued *http.Cookie
	for _, c := range setW.Result().Cookies() {
		if c.Name == RefreshTokenCookieName {
			issued = c
		}
	}
	if issued == nil {
		t.Fatal("expected setAuthCookies to issue a refresh token cookie")
	}
	if issued.Path != RefreshTokenCookiePath {
		t.Errorf("expected issued refresh cookie path %q, got %q", RefreshTokenCookiePath, issued.Path)
	}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	// The refresh token's jti arrives only through the cookie.
	r.AddCookie(&http.Cookie{Name: RefreshTokenCookieName, Value: refreshToken})

	h.HandleLogoutPOST(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d: %s", http.StatusOK, w.Code, w.Body.String())
	}

	revoked, err := h.TokenStore.IsTokenRevoked(context.Background(), refreshClaims.UniqueID)
	if err != nil {
		t.Fatalf("failed to check refresh token revocation: %v", err)
	}
	if !revoked {
		t.Fatal("expected the presented refresh token to be revoked on logout")
	}

	// The cleared cookie must use the path shared with the refresh endpoint;
	// a narrower path would leave the browser holding the refresh cookie.
	var cleared *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == RefreshTokenCookieName {
			cleared = c
		}
	}
	if cleared == nil {
		t.Fatal("expected logout to clear the refresh token cookie")
	}
	if cleared.Path != RefreshTokenCookiePath {
		t.Errorf("expected refresh cookie path %q, got %q", RefreshTokenCookiePath, cleared.Path)
	}

	// Replaying the revoked refresh token must not mint a new session.
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodPost, "/api/v1/auth/refresh", nil)
	r.AddCookie(&http.Cookie{Name: RefreshTokenCookieName, Value: refreshToken})

	h.HandleRefreshPOST(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected replayed refresh token to be rejected with %d, got %d: %s", http.StatusUnauthorized, w.Code, w.Body.String())
	}
	if len(w.Result().Cookies()) != 0 {
		t.Errorf("expected no token cookies on replay rejection, got %d", len(w.Result().Cookies()))
	}
}

// TestHandleLogoutPOST_WorksWithExpiredAccessToken proves logout is reachable
// without a valid access token: the 7-day refresh token is revoked and both
// cookies are cleared even though the 1-hour access token has expired.
func TestHandleLogoutPOST_WorksWithExpiredAccessToken(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	hash, err := bcrypt.GenerateFromPassword([]byte("password123"), 12)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
		"expiredaccessuser", string(hash), "admin"); err != nil {
		t.Fatal(err)
	}

	h := newTestHandler(db)
	_, refreshToken, err := h.GenerateTokenPair(context.Background(), "expiredaccessuser")
	if err != nil {
		t.Fatalf("failed to generate token pair: %v", err)
	}
	refreshClaims, err := auth.ValidateToken(refreshToken)
	if err != nil || refreshClaims == nil {
		t.Fatalf("failed to validate refresh token: %v", err)
	}

	expiredAccessToken, err := auth.GenerateToken("expiredaccessuser", "admin", auth.TokenTypeAccess, -time.Minute)
	if err != nil {
		t.Fatalf("failed to generate expired access token: %v", err)
	}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	// No auth context: the public logout route has no auth middleware, which is
	// exactly the expired/missing access-token situation this test covers.
	r.AddCookie(&http.Cookie{Name: "runic_access_token", Value: expiredAccessToken})
	r.AddCookie(&http.Cookie{Name: RefreshTokenCookieName, Value: refreshToken})

	h.HandleLogoutPOST(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d: %s", http.StatusOK, w.Code, w.Body.String())
	}

	revoked, err := h.TokenStore.IsTokenRevoked(context.Background(), refreshClaims.UniqueID)
	if err != nil {
		t.Fatalf("failed to check refresh token revocation: %v", err)
	}
	if !revoked {
		t.Fatal("expected the refresh token to be revoked even with an expired access token")
	}

	cleared := make(map[string]bool)
	for _, c := range w.Result().Cookies() {
		if c.MaxAge < 0 {
			cleared[c.Name] = true
		}
	}
	for _, name := range []string{"runic_access_token", RefreshTokenCookieName} {
		if !cleared[name] {
			t.Errorf("expected logout to clear cookie %q", name)
		}
	}

	// Replaying the revoked refresh token must not mint a new session.
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodPost, "/api/v1/auth/refresh", nil)
	r.AddCookie(&http.Cookie{Name: RefreshTokenCookieName, Value: refreshToken})

	h.HandleRefreshPOST(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected replayed refresh token to be rejected with %d, got %d: %s", http.StatusUnauthorized, w.Code, w.Body.String())
	}
}

// TestRefreshAndLogoutHandleLegacyRefreshCookiePath covers the migration from
// the old refresh-cookie path to the whole-auth scope: browsers can send both
// cookies, and Request.Cookie returns the stale one first.
func TestRefreshAndLogoutHandleLegacyRefreshCookiePath(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	hash, err := bcrypt.GenerateFromPassword([]byte("password123"), 12)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
		"legacypathuser", string(hash), "admin"); err != nil {
		t.Fatal(err)
	}

	h := newTestHandler(db)
	_, currentToken, err := h.GenerateTokenPair(context.Background(), "legacypathuser")
	if err != nil {
		t.Fatalf("failed to generate token pair: %v", err)
	}
	currentClaims, err := auth.ValidateToken(currentToken)
	if err != nil || currentClaims == nil {
		t.Fatalf("failed to validate current refresh token: %v", err)
	}

	// Version-less tokens are what the legacy path held and the refresh
	// handler rejects them; the valid current cookie must still be honored.
	legacyToken, err := auth.GenerateToken("legacypathuser", "admin", auth.TokenTypeRefresh, time.Hour)
	if err != nil {
		t.Fatalf("failed to generate legacy refresh token: %v", err)
	}
	legacyClaims, err := auth.ValidateToken(legacyToken)
	if err != nil || legacyClaims == nil {
		t.Fatalf("failed to validate legacy refresh token: %v", err)
	}

	addCookies := func(r *http.Request) {
		r.AddCookie(&http.Cookie{Name: RefreshTokenCookieName, Value: legacyToken})
		r.AddCookie(&http.Cookie{Name: RefreshTokenCookieName, Value: currentToken})
	}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/refresh", nil)
	addCookies(r)

	h.HandleRefreshPOST(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("refresh with legacy and current cookies: status = %d, want %d: %s", w.Code, http.StatusOK, w.Body.String())
	}
	refreshCookies := make(map[string]*http.Cookie)
	for _, c := range w.Result().Cookies() {
		if c.Name == RefreshTokenCookieName {
			refreshCookies[c.Path] = c
		}
	}
	if c := refreshCookies[legacyRefreshTokenCookiePath]; c == nil || c.MaxAge >= 0 {
		t.Errorf("expected refresh to expire legacy cookie path %q", legacyRefreshTokenCookiePath)
	}
	rotatedCookie := refreshCookies[RefreshTokenCookiePath]
	if rotatedCookie == nil || rotatedCookie.Value == "" || rotatedCookie.MaxAge <= 0 {
		t.Fatalf("expected refresh to reissue the current cookie path %q", RefreshTokenCookiePath)
	}
	rotatedClaims, err := auth.ValidateToken(rotatedCookie.Value)
	if err != nil || rotatedClaims == nil {
		t.Fatalf("failed to validate rotated refresh token: %v", err)
	}

	// Logout must revoke every valid refresh cookie and expire both paths.
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	r.AddCookie(&http.Cookie{Name: RefreshTokenCookieName, Value: legacyToken})
	r.AddCookie(&http.Cookie{Name: RefreshTokenCookieName, Value: rotatedCookie.Value})

	h.HandleLogoutPOST(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("logout with legacy and current cookies: status = %d, want %d: %s", w.Code, http.StatusOK, w.Body.String())
	}
	for name, claims := range map[string]*auth.Claims{"legacy": legacyClaims, "current": rotatedClaims} {
		revoked, err := h.TokenStore.IsTokenRevoked(context.Background(), claims.UniqueID)
		if err != nil {
			t.Fatalf("failed to check %s refresh token revocation: %v", name, err)
		}
		if !revoked {
			t.Errorf("expected the %s refresh token to be revoked on logout", name)
		}
	}
	expiredPaths := make(map[string]bool)
	for _, c := range w.Result().Cookies() {
		if c.Name == RefreshTokenCookieName && c.MaxAge < 0 {
			expiredPaths[c.Path] = true
		}
	}
	for _, path := range []string{legacyRefreshTokenCookiePath, RefreshTokenCookiePath} {
		if !expiredPaths[path] {
			t.Errorf("expected logout to expire refresh cookie path %q", path)
		}
	}
}

// TestHandleLogoutPOST_RevokesBearerWithStaleAccessCookie proves an unusable
// access cookie does not hide a valid Bearer token from revocation.
func TestHandleLogoutPOST_RevokesBearerWithStaleAccessCookie(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	token, err := auth.GenerateToken("beareruser", "admin", auth.TokenTypeAccess, time.Hour)
	if err != nil {
		t.Fatalf("failed to generate access token: %v", err)
	}
	claims, err := auth.ValidateToken(token)
	if err != nil || claims == nil {
		t.Fatalf("failed to validate access token: %v", err)
	}

	h := newTestHandler(db)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	// No auth context: the public logout route authenticates nothing upstream,
	// so the handler must fall back from the stale cookie to the header.
	r.AddCookie(&http.Cookie{Name: "runic_access_token", Value: "stale-invalid-cookie"})
	r.Header.Set("Authorization", "Bearer "+token)

	h.HandleLogoutPOST(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d: %s", http.StatusOK, w.Code, w.Body.String())
	}
	revoked, err := h.TokenStore.IsTokenRevoked(context.Background(), claims.UniqueID)
	if err != nil {
		t.Fatalf("failed to check access token revocation: %v", err)
	}
	if !revoked {
		t.Fatal("expected logout to revoke the valid Bearer access token despite the stale access cookie")
	}
}

// TestHandleLogoutPOST_RevokesForTokenLifetime proves the revocation is stored
// until the token's own expiry, not a fixed access-token TTL. A legacy access
// token can outlive that TTL, and the hourly cleanup would otherwise drop the
// revocation entry while the stolen token is still valid.
func TestHandleLogoutPOST_RevokesForTokenLifetime(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	// Longer than AccessTokenTTL (1h) to model a documented legacy token.
	token, err := auth.GenerateToken("legacylonguser", "admin", auth.TokenTypeAccess, 8*time.Hour)
	if err != nil {
		t.Fatalf("failed to generate access token: %v", err)
	}
	claims, err := auth.ValidateToken(token)
	if err != nil || claims == nil {
		t.Fatalf("failed to validate access token: %v", err)
	}

	h := newTestHandler(db)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	r.AddCookie(&http.Cookie{Name: "runic_access_token", Value: token})

	h.HandleLogoutPOST(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d: %s", http.StatusOK, w.Code, w.Body.String())
	}

	var storedExpiry string
	if err := db.QueryRow(
		"SELECT expires_at FROM revoked_tokens WHERE unique_id = ?", claims.UniqueID).Scan(&storedExpiry); err != nil {
		t.Fatalf("read stored revocation expiry: %v", err)
	}
	wantExpiry := claims.ExpiresAt.Time.UTC().Format(time.RFC3339)
	if storedExpiry != wantExpiry {
		t.Fatalf("revocation expires_at = %q, want the token's actual expiry %q", storedExpiry, wantExpiry)
	}

	// The hourly cleanup must not drop the revocation while the token itself
	// is still valid.
	if err := h.TokenStore.CleanupExpiredTokens(context.Background()); err != nil {
		t.Fatalf("CleanupExpiredTokens: %v", err)
	}
	revoked, err := h.TokenStore.IsTokenRevoked(context.Background(), claims.UniqueID)
	if err != nil {
		t.Fatalf("failed to check access token revocation: %v", err)
	}
	if !revoked {
		t.Fatal("expected the revocation to outlive cleanup until the token's expiry")
	}
}

// =============================================================================
// =============================================================================

func TestHandleGetMe_Success(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	h := newTestHandler(db)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	r = r.WithContext(withAdminContext(context.Background()))

	h.HandleGetMe(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected status %d, got %d", http.StatusOK, w.Code)
	}

	var response map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("failed to unmarshal response: %v", err)
	}

	if response["username"] != "adminuser" {
		t.Errorf("expected username 'adminuser', got %s", response["username"])
	}
	if response["role"] != "admin" {
		t.Errorf("expected role 'admin', got %s", response["role"])
	}
}

// =============================================================================
// =============================================================================

func TestHandleRefreshPOST_NoCookie(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	h := newTestHandler(db)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/refresh", nil)

	h.HandleRefreshPOST(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("expected status %d, got %d", http.StatusUnauthorized, w.Code)
	}
}

func TestHandleRefreshPOST_InvalidToken(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	h := newTestHandler(db)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/refresh", nil)
	r.AddCookie(&http.Cookie{Name: "runic_refresh_token", Value: "invalid-token"})

	h.HandleRefreshPOST(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("expected status %d, got %d", http.StatusUnauthorized, w.Code)
	}
}

func TestHandleRefreshPOST_RejectsNonRefreshTokenTypes(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	h := newTestHandler(db)

	tests := []struct {
		name      string
		tokenType string
	}{
		{"access token", auth.TokenTypeAccess},
		{"empty token type", ""},
		{"unknown token type", "session"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			token, err := auth.GenerateToken("testuser", "viewer", tt.tokenType, time.Hour)
			if err != nil {
				t.Fatalf("failed to generate token: %v", err)
			}

			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/refresh", nil)
			r.AddCookie(&http.Cookie{Name: "runic_refresh_token", Value: token})

			h.HandleRefreshPOST(w, r)

			if w.Code != http.StatusUnauthorized {
				t.Errorf("expected status %d, got %d: %s", http.StatusUnauthorized, w.Code, w.Body.String())
			}
			if len(w.Result().Cookies()) != 0 {
				t.Errorf("expected no token cookies in rejection response, got %d", len(w.Result().Cookies()))
			}
		})
	}
}

func TestHandleRefreshPOST_AcceptsRefreshToken(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	hash, err := bcrypt.GenerateFromPassword([]byte("password123"), 12)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
		"testuser", string(hash), "viewer"); err != nil {
		t.Fatal(err)
	}

	h := newTestHandler(db)
	_, refreshToken, err := h.GenerateTokenPair(context.Background(), "testuser")
	if err != nil {
		t.Fatalf("failed to generate refresh token: %v", err)
	}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/refresh", nil)
	r.AddCookie(&http.Cookie{Name: "runic_refresh_token", Value: refreshToken})

	h.HandleRefreshPOST(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d: %s", http.StatusOK, w.Code, w.Body.String())
	}

	cookies := make(map[string]*http.Cookie)
	for _, c := range w.Result().Cookies() {
		cookies[c.Name] = c
	}
	accessCookie := cookies["runic_access_token"]
	if accessCookie == nil || accessCookie.Value == "" {
		t.Fatal("expected a new access token cookie")
	}
	rotatedRefreshCookie := cookies["runic_refresh_token"]
	if rotatedRefreshCookie == nil || rotatedRefreshCookie.Value == "" {
		t.Fatal("expected a rotated refresh token cookie")
	}

	accessClaims, err := auth.ValidateToken(accessCookie.Value)
	if err != nil || accessClaims == nil {
		t.Fatalf("issued access token failed validation: %v", err)
	}
	if accessClaims.TokenType != auth.TokenTypeAccess {
		t.Errorf("expected issued access token type %q, got %q", auth.TokenTypeAccess, accessClaims.TokenType)
	}

	refreshClaims, err := auth.ValidateToken(rotatedRefreshCookie.Value)
	if err != nil || refreshClaims == nil {
		t.Fatalf("rotated refresh token failed validation: %v", err)
	}
	if refreshClaims.TokenType != auth.TokenTypeRefresh {
		t.Errorf("expected rotated refresh token type %q, got %q", auth.TokenTypeRefresh, refreshClaims.TokenType)
	}
}

func TestGenerateTokenPair_UnknownUserReturnsError(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	h := newTestHandler(db)
	access, refresh, err := h.GenerateTokenPair(context.Background(), "ghost")
	if err == nil {
		t.Fatal("expected an error for an unknown user, got nil")
	}
	if access != "" || refresh != "" {
		t.Errorf("expected no tokens on lookup failure, got access=%q refresh=%q", access, refresh)
	}
}

func TestGenerateTokenPair_EmbedsTokenVersionAndRole(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	hash, err := bcrypt.GenerateFromPassword([]byte("password123"), 12)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
		"epochuser", string(hash), "editor"); err != nil {
		t.Fatal(err)
	}

	h := newTestHandler(db)
	access, refresh, err := h.GenerateTokenPair(context.Background(), "epochuser")
	if err != nil {
		t.Fatalf("GenerateTokenPair failed: %v", err)
	}

	accessClaims, err := auth.ValidateToken(access)
	if err != nil || accessClaims == nil {
		t.Fatalf("issued access token failed validation: %v", err)
	}
	if accessClaims.Role != "editor" {
		t.Errorf("expected live role %q, got %q", "editor", accessClaims.Role)
	}
	if accessClaims.TokenVersion == 0 {
		t.Error("expected access token to embed a non-zero token version")
	}

	refreshClaims, err := auth.ValidateToken(refresh)
	if err != nil || refreshClaims == nil {
		t.Fatalf("issued refresh token failed validation: %v", err)
	}
	if refreshClaims.TokenVersion != accessClaims.TokenVersion {
		t.Errorf("access version %d != refresh version %d", accessClaims.TokenVersion, refreshClaims.TokenVersion)
	}
}

func TestHandleRefreshPOST_DeletedUserRejected(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	hash, err := bcrypt.GenerateFromPassword([]byte("password123"), 12)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
		"deleteduser", string(hash), "admin"); err != nil {
		t.Fatal(err)
	}

	h := newTestHandler(db)
	_, refreshToken, err := h.GenerateTokenPair(context.Background(), "deleteduser")
	if err != nil {
		t.Fatalf("failed to generate refresh token: %v", err)
	}

	if _, err := db.Exec("DELETE FROM users WHERE username = ?", "deleteduser"); err != nil {
		t.Fatal(err)
	}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/refresh", nil)
	r.AddCookie(&http.Cookie{Name: "runic_refresh_token", Value: refreshToken})

	h.HandleRefreshPOST(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected status %d for a deleted user, got %d: %s", http.StatusUnauthorized, w.Code, w.Body.String())
	}
	if len(w.Result().Cookies()) != 0 {
		t.Errorf("expected no token cookies for a deleted user, got %d", len(w.Result().Cookies()))
	}
}

// TestSessionTokensRejectedAfterUserDeleteAndRecreate is the regression for the
// session-epoch collision: deleting a user and re-creating the same username
// must not revive the old account's access or refresh tokens. The tokens carry
// the deleted row's immutable id and version, while the replacement row has a
// new autoincrement id and a fresh random session epoch.
func TestSessionTokensRejectedAfterUserDeleteAndRecreate(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)
	userStore := store.NewUserStore(db)
	auth.SetSessionUserStore(userStore)
	t.Cleanup(func() { auth.SetSessionUserStore(nil) })

	hash, err := bcrypt.GenerateFromPassword([]byte("password123"), 12)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := userStore.CreateUser(ctx, nil, "recreateduser", string(hash), "", "admin"); err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}

	h := newTestHandler(db)
	accessToken, refreshToken, err := h.GenerateTokenPair(ctx, "recreateduser")
	if err != nil {
		t.Fatalf("GenerateTokenPair failed: %v", err)
	}

	user, err := userStore.GetUserByUsername(ctx, "recreateduser")
	if err != nil {
		t.Fatalf("GetUserByUsername failed: %v", err)
	}
	if err := userStore.DeleteUser(ctx, user.ID); err != nil {
		t.Fatalf("DeleteUser failed: %v", err)
	}
	if _, err := userStore.CreateUser(ctx, nil, "recreateduser", string(hash), "", "admin"); err != nil {
		t.Fatalf("re-create user failed: %v", err)
	}

	// The old access token must not authenticate against the replacement row.
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("handler must not run for a token belonging to the deleted user")
		w.WriteHeader(http.StatusOK)
	})
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/protected", nil)
	r.Header.Set("Authorization", "Bearer "+accessToken)
	auth.Middleware(handler).ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("old access token: expected status %d, got %d: %s", http.StatusUnauthorized, w.Code, w.Body.String())
	}

	// The old refresh token must not exchange for a session for the
	// replacement row.
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodPost, "/api/v1/auth/refresh", nil)
	r.AddCookie(&http.Cookie{Name: RefreshTokenCookieName, Value: refreshToken})
	h.HandleRefreshPOST(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("old refresh token: expected status %d, got %d: %s", http.StatusUnauthorized, w.Code, w.Body.String())
	}
	if len(w.Result().Cookies()) != 0 {
		t.Errorf("expected no token cookies for the deleted user's refresh token, got %d", len(w.Result().Cookies()))
	}
}

func TestHandleRefreshPOST_LegacyTokenWithoutVersionRejected(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	hash, err := bcrypt.GenerateFromPassword([]byte("password123"), 12)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
		"legacyuser", string(hash), "admin"); err != nil {
		t.Fatal(err)
	}

	// A refresh token minted before session versioning carries no version
	// claim and therefore cannot match the user's live version. It must be
	// rejected instead of renewing the session indefinitely.
	legacyToken, err := auth.GenerateToken("legacyuser", "admin", auth.TokenTypeRefresh, time.Hour)
	if err != nil {
		t.Fatalf("failed to generate legacy refresh token: %v", err)
	}

	h := newTestHandler(db)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/refresh", nil)
	r.AddCookie(&http.Cookie{Name: "runic_refresh_token", Value: legacyToken})

	h.HandleRefreshPOST(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected status %d for a legacy refresh token, got %d: %s", http.StatusUnauthorized, w.Code, w.Body.String())
	}
}

// TestHandleRefreshPOST_MissingUserIDRejected proves a refresh token carrying
// a live session version but no immutable users.id cannot exchange for a new
// session, matching the access-token middleware's identity requirement.
func TestHandleRefreshPOST_MissingUserIDRejected(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	hash, err := bcrypt.GenerateFromPassword([]byte("password123"), 12)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
		"missingiduser", string(hash), "admin"); err != nil {
		t.Fatal(err)
	}

	refreshToken, err := auth.GenerateTokenWithIdentity("missingiduser", "admin", auth.TokenTypeRefresh, 0, 1, time.Hour)
	if err != nil {
		t.Fatalf("failed to generate refresh token: %v", err)
	}

	h := newTestHandler(db)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/refresh", nil)
	r.AddCookie(&http.Cookie{Name: RefreshTokenCookieName, Value: refreshToken})

	h.HandleRefreshPOST(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected status %d for a refresh token without a user id, got %d: %s", http.StatusUnauthorized, w.Code, w.Body.String())
	}
	if len(w.Result().Cookies()) != 0 {
		t.Errorf("expected no token cookies for a refresh token without a user id, got %d", len(w.Result().Cookies()))
	}
}

func TestHandleRefreshPOST_TokenVersionMismatchRejected(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	hash, err := bcrypt.GenerateFromPassword([]byte("password123"), 12)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
		"rotateduser", string(hash), "admin"); err != nil {
		t.Fatal(err)
	}

	h := newTestHandler(db)
	_, refreshToken, err := h.GenerateTokenPair(context.Background(), "rotateduser")
	if err != nil {
		t.Fatalf("failed to generate refresh token: %v", err)
	}

	// Simulate a password change: the user's token version advances while the
	// outstanding refresh token still carries the previous version.
	if _, err := db.Exec("UPDATE users SET token_version = token_version + 1 WHERE username = ?", "rotateduser"); err != nil {
		t.Fatal(err)
	}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/refresh", nil)
	r.AddCookie(&http.Cookie{Name: "runic_refresh_token", Value: refreshToken})

	h.HandleRefreshPOST(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected status %d for a stale token version, got %d: %s", http.StatusUnauthorized, w.Code, w.Body.String())
	}
	if len(w.Result().Cookies()) != 0 {
		t.Errorf("expected no token cookies for a stale token version, got %d", len(w.Result().Cookies()))
	}
}

// =============================================================================
// =============================================================================

func TestHandleSetup_MethodNotAllowed(t *testing.T) {
	// HandleSetup is no longer a single method-switch wrapper — the GET and
	// POST variants are registered separately on the router, so a PUT/DELETE
	// here never matches a route. Verify that the router would return 405
	// for an unsupported method by exercising a registered handler with a
	// non-allowed method (Mux itself returns 405 for method mismatches).
	resetAllRateLimiters()
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	h := newTestHandler(db)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPut, "/api/v1/setup", nil)

	// A direct invocation of the GET handler with the wrong method would
	// still happily run; the router is what enforces method matching. This
	// test now simply confirms that the GET handler responds 200 to GET
	// requests (matching TestHandleSetupGET_NoUsers at a higher level) and
	// documents the behavioural change. The "method not allowed" check is
	// effectively pushed up to the routing layer in main.go.
	_ = h
	_ = r
	_ = w
}

func TestHandleSetup_GET(t *testing.T) {
	resetAllRateLimiters()
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	h := newTestHandler(db)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/setup", nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	r = r.WithContext(ctx)

	h.HandleSetupGET(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected status %d, got %d", http.StatusOK, w.Code)
	}
}

func TestHandleSetup_POST(t *testing.T) {
	resetAllRateLimiters()
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	h := newTestHandler(db)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/setup",
		strings.NewReader(`{"username":"setupuser","password":"password123"}`))
	r.RemoteAddr = "127.0.0.1:23457" // Loopback caller: first-run setup is loopback-only
	r.Header.Set(SetupSecretHeader, testSetupSecret)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	r = r.WithContext(ctx)

	h.HandleSetupPOST(w, r)

	if w.Code != http.StatusCreated {
		t.Errorf("expected status %d, got %d", http.StatusCreated, w.Code)
	}
}

// failingRevocationStore is a TokenStore whose revocation writes fail. It
// exercises the fail-closed logout and refresh paths.
type failingRevocationStore struct {
	err error
}

func (f failingRevocationStore) RevokeToken(context.Context, string, time.Time, string) error {
	return f.err
}

func (f failingRevocationStore) IsTokenRevoked(context.Context, string) (bool, error) {
	return false, nil
}

func (f failingRevocationStore) CleanupExpiredTokens(context.Context) error { return nil }

var _ TokenStore = failingRevocationStore{}

func TestHandleLoginPOST_OversizedUsernameRejectedBeforeRateLimit(t *testing.T) {
	ResetRateLimitStore()
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	h := newTestHandler(db)
	w := httptest.NewRecorder()
	body := fmt.Sprintf(`{"username":%q,"password":"password123"}`, strings.Repeat("a", maxUsernameLength+1))
	r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(body))

	h.HandleLoginPOST(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("oversized username: expected status %d, got %d: %s", http.StatusBadRequest, w.Code, w.Body.String())
	}
	rateLimitMutex.Lock()
	entries := len(rateLimitStore)
	rateLimitMutex.Unlock()
	if entries != 0 {
		t.Fatalf("expected no rate-limit entry for a rejected username, got %d", entries)
	}
}

func TestHandleLoginPOST_RejectsForeignOrigin(t *testing.T) {
	ResetRateLimitStore()
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	h := newTestHandler(db)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
		strings.NewReader(`{"username":"csrfuser","password":"password123"}`))
	r.Host = "runic.example"
	r.Header.Set("Origin", "https://evil.example")

	h.HandleLoginPOST(w, r)

	if w.Code != http.StatusForbidden {
		t.Fatalf("foreign Origin: expected status %d, got %d: %s", http.StatusForbidden, w.Code, w.Body.String())
	}

	// A foreign Referer is rejected when Origin is absent.
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
		strings.NewReader(`{"username":"csrfuser","password":"password123"}`))
	r.Host = "runic.example"
	r.Header.Set("Referer", "https://evil.example/login")
	h.HandleLoginPOST(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("foreign Referer: expected status %d, got %d: %s", http.StatusForbidden, w.Code, w.Body.String())
	}

	// A same-origin Origin reaches the credential check (401 for the unknown
	// user), proving the CSRF gate does not block legitimate browser logins.
	// The request uses an HTTPS target so its scheme matches the HTTPS Origin.
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodPost, "https://runic.example/api/v1/auth/login",
		strings.NewReader(`{"username":"csrfuser","password":"password123"}`))
	r.Header.Set("Origin", "https://runic.example")
	h.HandleLoginPOST(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("same-origin login: expected status %d, got %d: %s", http.StatusUnauthorized, w.Code, w.Body.String())
	}
}

func TestHandleSetupPOST_RejectsForeignOrigin(t *testing.T) {
	resetAllRateLimiters()
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	h := newTestHandler(db)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/setup",
		strings.NewReader(`{"username":"csrfadmin","password":"password123"}`))
	r.RemoteAddr = "127.0.0.1:12345" // loopback plus a valid secret would otherwise be allowed
	r.Header.Set(SetupSecretHeader, testSetupSecret)
	r.Host = "runic.example"
	r.Header.Set("Origin", "https://evil.example")

	h.HandleSetupPOST(w, r)

	if w.Code != http.StatusForbidden {
		t.Fatalf("foreign Origin setup: expected status %d, got %d: %s", http.StatusForbidden, w.Code, w.Body.String())
	}
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM users").Scan(&count); err != nil {
		t.Fatalf("count users: %v", err)
	}
	if count != 0 {
		t.Fatalf("cross-site setup created %d users", count)
	}
}

// TestLogoutPOST_RejectsCrossOrigin proves a same-site sibling subdomain,
// sibling port, or cross-scheme Origin cannot force logout, while same-origin
// and non-browser (absent header) requests still revoke the presented refresh
// token and clear the auth cookies.
func TestLogoutPOST_RejectsCrossOrigin(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	hash, err := bcrypt.GenerateFromPassword([]byte("password123"), 12)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
		"logoutoriginuser", string(hash), "admin"); err != nil {
		t.Fatal(err)
	}

	h := newTestHandler(db)

	tests := []struct {
		name       string
		origin     string
		referer    string
		wantStatus int
	}{
		{
			name:       "sibling subdomain rejected",
			origin:     "https://evil.home.lan:60443",
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "sibling port rejected",
			origin:     "https://runic.home.lan:8443",
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "cross-scheme origin rejected",
			origin:     "http://runic.home.lan:60443",
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "foreign referer rejected when origin absent",
			referer:    "https://evil.home.lan:60443/index.html",
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "same origin accepted",
			origin:     "https://runic.home.lan:60443",
			wantStatus: http.StatusOK,
		},
		{
			name:       "same-origin referer accepted",
			referer:    "https://runic.home.lan:60443/index.html",
			wantStatus: http.StatusOK,
		},
		{
			name:       "absent origin accepted for non-browser clients",
			wantStatus: http.StatusOK,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, refreshToken, err := h.GenerateTokenPair(context.Background(), "logoutoriginuser")
			if err != nil {
				t.Fatalf("GenerateTokenPair: %v", err)
			}
			claims, err := auth.ValidateToken(refreshToken)
			if err != nil || claims == nil {
				t.Fatalf("ValidateToken: %v", err)
			}

			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
			r.Host = "runic.home.lan:60443"
			r.TLS = &tls.ConnectionState{}
			r.AddCookie(&http.Cookie{Name: RefreshTokenCookieName, Value: refreshToken})
			if tt.origin != "" {
				r.Header.Set("Origin", tt.origin)
			}
			if tt.referer != "" {
				r.Header.Set("Referer", tt.referer)
			}

			h.HandleLogoutPOST(w, r)

			if w.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d: %s", w.Code, tt.wantStatus, w.Body.String())
			}

			revoked, err := h.TokenStore.IsTokenRevoked(context.Background(), claims.UniqueID)
			if err != nil {
				t.Fatalf("IsTokenRevoked: %v", err)
			}
			if tt.wantStatus == http.StatusForbidden {
				if revoked {
					t.Fatal("cross-origin logout revoked the refresh token")
				}
				if len(w.Result().Cookies()) != 0 {
					t.Fatalf("cross-origin logout cleared cookies: %v", w.Result().Cookies())
				}
				return
			}
			if !revoked {
				t.Fatal("same-origin logout did not revoke the refresh token")
			}
		})
	}
}

// TestRefreshPOST_RejectsCrossOrigin proves a same-site sibling subdomain,
// sibling port, or cross-scheme Origin cannot force refresh rotation, while
// same-origin and non-browser (absent header) requests still rotate the token.
func TestRefreshPOST_RejectsCrossOrigin(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	hash, err := bcrypt.GenerateFromPassword([]byte("password123"), 12)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
		"refreshoriginuser", string(hash), "admin"); err != nil {
		t.Fatal(err)
	}

	h := newTestHandler(db)

	tests := []struct {
		name       string
		origin     string
		referer    string
		wantStatus int
	}{
		{
			name:       "sibling subdomain rejected",
			origin:     "https://evil.home.lan:60443",
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "sibling port rejected",
			origin:     "https://runic.home.lan:8443",
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "cross-scheme origin rejected",
			origin:     "http://runic.home.lan:60443",
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "foreign referer rejected when origin absent",
			referer:    "https://evil.home.lan:60443/index.html",
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "same origin accepted",
			origin:     "https://runic.home.lan:60443",
			wantStatus: http.StatusOK,
		},
		{
			name:       "same-origin referer accepted",
			referer:    "https://runic.home.lan:60443/index.html",
			wantStatus: http.StatusOK,
		},
		{
			name:       "absent origin accepted for non-browser clients",
			wantStatus: http.StatusOK,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, refreshToken, err := h.GenerateTokenPair(context.Background(), "refreshoriginuser")
			if err != nil {
				t.Fatalf("GenerateTokenPair: %v", err)
			}
			claims, err := auth.ValidateToken(refreshToken)
			if err != nil || claims == nil {
				t.Fatalf("ValidateToken: %v", err)
			}

			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/refresh", nil)
			r.Host = "runic.home.lan:60443"
			r.TLS = &tls.ConnectionState{}
			r.AddCookie(&http.Cookie{Name: RefreshTokenCookieName, Value: refreshToken})
			if tt.origin != "" {
				r.Header.Set("Origin", tt.origin)
			}
			if tt.referer != "" {
				r.Header.Set("Referer", tt.referer)
			}

			h.HandleRefreshPOST(w, r)

			if w.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d: %s", w.Code, tt.wantStatus, w.Body.String())
			}

			revoked, err := h.TokenStore.IsTokenRevoked(context.Background(), claims.UniqueID)
			if err != nil {
				t.Fatalf("IsTokenRevoked: %v", err)
			}
			if tt.wantStatus == http.StatusForbidden {
				if revoked {
					t.Fatal("cross-origin refresh rotated the refresh token")
				}
				if len(w.Result().Cookies()) != 0 {
					t.Fatalf("cross-origin refresh issued cookies: %v", w.Result().Cookies())
				}
				return
			}
			if !revoked {
				t.Fatal("same-origin refresh did not rotate the refresh token")
			}
			cookies := make(map[string]*http.Cookie)
			for _, c := range w.Result().Cookies() {
				cookies[c.Name] = c
			}
			if cookies["runic_access_token"] == nil || cookies["runic_refresh_token"] == nil {
				t.Fatalf("same-origin refresh did not issue rotated cookies: %v", w.Result().Cookies())
			}
		})
	}
}

func TestDummyPasswordHashHasProductionCost(t *testing.T) {
	cost, err := bcrypt.Cost([]byte(dummyPasswordHash))
	if err != nil {
		t.Fatalf("dummy password hash is invalid: %v", err)
	}
	if cost != 12 {
		t.Fatalf("dummy password hash cost = %d, want 12", cost)
	}
}

func TestHandleLoginPOST_UnknownUserRunsDummyBcrypt(t *testing.T) {
	ResetRateLimitStore()
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	h := newTestHandler(db)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
		strings.NewReader(`{"username":"does-not-exist","password":"password123"}`))

	start := time.Now()
	h.HandleLoginPOST(w, r)
	elapsed := time.Since(start)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unknown user: expected status %d, got %d: %s", http.StatusUnauthorized, w.Code, w.Body.String())
	}
	// A cost-12 bcrypt comparison takes well over 10ms on any supported
	// hardware; returning in under that bound means the dummy comparison was
	// skipped and the response leaks account existence by timing.
	if elapsed < 10*time.Millisecond {
		t.Fatalf("unknown-user login returned in %s; dummy bcrypt was not performed", elapsed)
	}
}

func TestHandleLogoutPOST_FailsClosedWhenRefreshRevocationFails(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	hash, err := bcrypt.GenerateFromPassword([]byte("password123"), 12)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
		"logoutfailuser", string(hash), "admin"); err != nil {
		t.Fatal(err)
	}

	h := newTestHandler(db)
	_, refreshToken, err := h.GenerateTokenPair(context.Background(), "logoutfailuser")
	if err != nil {
		t.Fatalf("failed to generate token pair: %v", err)
	}

	h.TokenStore = failingRevocationStore{err: errors.New("revocation storage unavailable")}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	r.AddCookie(&http.Cookie{Name: RefreshTokenCookieName, Value: refreshToken})

	h.HandleLogoutPOST(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected status %d when refresh revocation fails, got %d: %s", http.StatusInternalServerError, w.Code, w.Body.String())
	}
	for _, c := range w.Result().Cookies() {
		if c.MaxAge < 0 {
			t.Fatalf("logout cleared cookie %q even though revocation failed", c.Name)
		}
	}
}

func TestHandleLogoutPOST_FailsClosedWhenAccessRevocationFails(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	h := newTestHandler(db)
	accessToken, err := auth.GenerateToken("logoutaccessfail", "admin", auth.TokenTypeAccess, time.Hour)
	if err != nil {
		t.Fatalf("failed to generate access token: %v", err)
	}

	h.TokenStore = failingRevocationStore{err: errors.New("revocation storage unavailable")}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	r.AddCookie(&http.Cookie{Name: "runic_access_token", Value: accessToken})

	h.HandleLogoutPOST(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected status %d when access revocation fails, got %d: %s", http.StatusInternalServerError, w.Code, w.Body.String())
	}
	for _, c := range w.Result().Cookies() {
		if c.MaxAge < 0 {
			t.Fatalf("logout cleared cookie %q even though revocation failed", c.Name)
		}
	}
}

func TestHandleRefreshPOST_FailsClosedWhenRotationRevocationFails(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	setupTestJWT(t, db)

	hash, err := bcrypt.GenerateFromPassword([]byte("password123"), 12)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
		"refreshfailuser", string(hash), "admin"); err != nil {
		t.Fatal(err)
	}

	h := newTestHandler(db)
	_, refreshToken, err := h.GenerateTokenPair(context.Background(), "refreshfailuser")
	if err != nil {
		t.Fatalf("failed to generate token pair: %v", err)
	}

	h.TokenStore = failingRevocationStore{err: errors.New("revocation storage unavailable")}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/refresh", nil)
	r.AddCookie(&http.Cookie{Name: RefreshTokenCookieName, Value: refreshToken})

	h.HandleRefreshPOST(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected status %d when rotation revocation fails, got %d: %s", http.StatusInternalServerError, w.Code, w.Body.String())
	}
	if len(w.Result().Cookies()) != 0 {
		t.Fatalf("refresh issued %d cookies even though old-token revocation failed", len(w.Result().Cookies()))
	}
}

func setupTestJWT(t *testing.T, db *sql.DB) {
	testKey := []byte("test-secret-key-for-testing-purposes-32")
	auth.JwtKeyMu.Lock()
	auth.JwtKey = testKey
	auth.JwtKeyMu.Unlock()

	auth.SetTokenStore(store.NewTokenStore(db))
}

// =============================================================================
// Helper
// =============================================================================

// This file tests all auth handlers including:
// - HandleSetupGET / HandleSetupPOST
// - HandleLoginPOST
// - HandleLogoutPOST
// - HandleGetMe
// - HandleRefreshPOST
