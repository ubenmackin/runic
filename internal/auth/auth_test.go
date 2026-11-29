package auth

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"runic/internal/db"
	"runic/internal/store"
	"runic/internal/testutil"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// TestMain seeds a non-empty signing key so tests that exercise token
// generation and validation do not depend on the production startup path.
func TestMain(m *testing.M) {
	JwtKeyMu.Lock()
	JwtKey = []byte("auth-package-test-signing-key-0123456789")
	JwtKeyMu.Unlock()
	os.Exit(m.Run())
}

// failingSettingsQuerier wraps a Querier and injects failures for
// system_config writes so signing-key persistence failures can be exercised
// without a real database fault.
type failingSettingsQuerier struct {
	db.Querier
	setKey  string
	failSet bool
	failDel bool
	setErr  error
	delErr  error
}

func (f *failingSettingsQuerier) ExecContext(ctx context.Context, query string, args ...interface{}) (sql.Result, error) {
	switch {
	case f.failSet && strings.HasPrefix(query, "INSERT OR REPLACE INTO system_config"):
		if f.setKey == "" || (len(args) > 0 && args[0] == f.setKey) {
			if f.setErr == nil {
				return nil, errors.New("injected system_config set failure")
			}
			return nil, f.setErr
		}
	case f.failDel && strings.HasPrefix(query, "DELETE FROM system_config"):
		if f.delErr == nil {
			return nil, errors.New("injected system_config delete failure")
		}
		return nil, f.delErr
	}
	return f.Querier.ExecContext(ctx, query, args...)
}

func TestGenerateToken(t *testing.T) {
	tests := []struct {
		name     string
		username string
		wantErr  bool
	}{
		{
			name:     "valid username",
			username: "testuser",
			wantErr:  false,
		},
		{
			name:     "empty username",
			username: "",
			wantErr:  false, // JWT doesn't validate username emptiness
		},
		{
			name:     "username with special characters",
			username: "user@example.com",
			wantErr:  false,
		},
		{
			name:     "username with spaces",
			username: "user name",
			wantErr:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			token, err := GenerateToken(tt.username, "viewer", TokenTypeAccess, 1*time.Hour)
			if (err != nil) != tt.wantErr {
				t.Errorf("GenerateToken() error = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil {
				return
			}
			if token == "" {
				t.Error("GenerateToken() returned empty token")
			}
			// JWT tokens typically have 3 parts separated by dots
			parts := strings.Split(token, ".")
			if len(parts) != 3 {
				t.Errorf("expected JWT token with 3 parts, got %d", len(parts))
			}
		})
	}
}

func TestValidateToken(t *testing.T) {
	tests := []struct {
		name        string
		username    string
		token       string
		wantErr     bool
		errContains string
	}{
		{
			name:     "valid token",
			username: "testuser",
			wantErr:  false,
		},
		{
			name:        "invalid token format",
			token:       "invalid.token.format",
			wantErr:     true,
			errContains: "",
		},
		{
			name:        "empty token",
			token:       "",
			wantErr:     true,
			errContains: "",
		},
		{
			name:        "malformed token",
			token:       "not.a.jwt",
			wantErr:     true,
			errContains: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var token string
			if tt.token == "" && tt.username != "" {
				var err error
				token, err = GenerateToken(tt.username, "viewer", TokenTypeAccess, 1*time.Hour)
				if err != nil {
					t.Fatalf("failed to generate token: %v", err)
				}
			} else {
				token = tt.token
			}

			claims, err := ValidateToken(token)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateToken() error = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil && tt.errContains != "" {
				if !strings.Contains(err.Error(), tt.errContains) {
					t.Errorf("expected error containing %q, got %v", tt.errContains, err)
				}
			}
			if !tt.wantErr && claims != nil && tt.username != "" {
				if claims.Username != tt.username {
					t.Errorf("expected username %q, got %q", tt.username, claims.Username)
				}
			}
		})
	}
}

func TestTokenExpiration(t *testing.T) {
	username := "testuser"
	before := time.Now()
	token, err := GenerateToken(username, "viewer", TokenTypeAccess, 24*time.Hour)
	after := time.Now()
	if err != nil {
		t.Fatalf("failed to generate token: %v", err)
	}

	claims, err := ValidateToken(token)
	if err != nil {
		t.Fatalf("failed to validate token: %v", err)
	}

	if claims.ExpiresAt == nil {
		t.Error("expected ExpirationTime to be set")
	}

	// Verify expiration is in the future
	if !claims.ExpiresAt.Time.After(time.Now()) {
		t.Error("expected expiration time to be in the future")
	}

	// Verify expiration is approximately 24 hours from the generation time.
	// Use [before, after] as the generation window to avoid flakiness from time drift.
	// Allow ±2s tolerance because JWT numeric dates are Unix timestamps (second precision).
	minExpected := before.Add(24 * time.Hour).Add(-2 * time.Second)
	maxExpected := after.Add(24 * time.Hour).Add(2 * time.Second)
	exp := claims.ExpiresAt.Time
	if exp.Before(minExpected) || exp.After(maxExpected) {
		t.Errorf("expected expiration between %v and %v (24h window), got %v", minExpected, maxExpected, exp)
	}
}

func TestMalformedToken(t *testing.T) {
	tests := []struct {
		name    string
		token   string
		wantErr bool
	}{
		{
			name:    "no segments",
			token:   "invalid",
			wantErr: true,
		},
		{
			name:    "one segment",
			token:   "header",
			wantErr: true,
		},
		{
			name:    "two segments",
			token:   "header.payload",
			wantErr: true,
		},
		{
			name:    "four segments",
			token:   "header.payload.signature.extra",
			wantErr: true,
		},
		{
			name:    "empty segments",
			token:   "..",
			wantErr: true,
		},
		{
			name:    "invalid base64",
			token:   "header.payload!@#$%",
			wantErr: true,
		},
		{
			name:    "wrong signature",
			token:   "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VybmFtZSI6InRlc3R1c2VyIiwiZXhwIjoxNzA0MDY0MDAwfQ.wrongsignature",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			claims, err := ValidateToken(tt.token)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateToken() error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantErr && claims != nil {
				t.Error("expected nil claims for invalid token")
			}
		})
	}
}

func TestMiddleware(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()
	SetTokenStore(store.NewTokenStore(db))

	tests := []struct {
		name           string
		authHeader     string
		wantStatusCode int
		wantErr        string
	}{
		{
			name:           "valid authorization header",
			authHeader:     generateValidAuthHeader(t, "testuser"),
			wantStatusCode: http.StatusOK,
		},
		{
			name:           "missing authorization header",
			authHeader:     "",
			wantStatusCode: http.StatusUnauthorized,
			wantErr:        "Unauthorized",
		},
		{
			name:           "invalid authorization header format",
			authHeader:     "InvalidFormat token",
			wantStatusCode: http.StatusUnauthorized,
			wantErr:        "Unauthorized",
		},
		{
			name:           "malformed token",
			authHeader:     "Bearer invalid.token",
			wantStatusCode: http.StatusUnauthorized,
			wantErr:        "Unauthorized",
		},
		{
			name:           "wrong signature",
			authHeader:     "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VybmFtZSI6InRlc3R1c2VyIiwiZXhwIjoxNzA0MDY0MDAwfQ.wrongsignature",
			wantStatusCode: http.StatusUnauthorized,
			wantErr:        "Unauthorized",
		},
		{
			name:           "empty bearer token",
			authHeader:     "Bearer ",
			wantStatusCode: http.StatusUnauthorized,
			wantErr:        "Unauthorized",
		},
		{
			name:           "only bearer keyword",
			authHeader:     "Bearer",
			wantStatusCode: http.StatusUnauthorized,
			wantErr:        "Unauthorized",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				w.Write([]byte("success"))
			})

			// Wrap the handler with middleware
			wrappedHandler := Middleware(handler)

			req := httptest.NewRequest("GET", "/test", nil)
			if tt.authHeader != "" {
				req.Header.Set("Authorization", tt.authHeader)
			}

			w := httptest.NewRecorder()

			// Serve the request
			wrappedHandler.ServeHTTP(w, req)

			if w.Code != tt.wantStatusCode {
				t.Errorf("expected status %d, got %d: %s", tt.wantStatusCode, w.Code, w.Body.String())
			}

			if tt.wantErr != "" {
				response := w.Body.String()
				if !strings.Contains(response, tt.wantErr) {
					t.Errorf("expected response containing %q, got %q", tt.wantErr, response)
				}
			}

			if tt.wantStatusCode == http.StatusOK {
				response := w.Body.String()
				if response != "success" {
					t.Errorf("expected response %q, got %q", "success", response)
				}
			}
		})
	}
}

func TestTokenConsistency(t *testing.T) {
	username := "testuser"

	token1, err1 := GenerateToken(username, "viewer", TokenTypeAccess, 1*time.Hour)
	token2, err2 := GenerateToken(username, "viewer", TokenTypeAccess, 1*time.Hour)

	if err1 != nil || err2 != nil {
		t.Fatalf("failed to generate tokens: %v, %v", err1, err2)
	}

	// Tokens should be different due to unique ID in each token
	if token1 == token2 {
		t.Error("expected different tokens for different generation times")
	}

	// Both tokens should be valid
	claims1, err1 := ValidateToken(token1)
	claims2, err2 := ValidateToken(token2)

	if err1 != nil || err2 != nil {
		t.Fatalf("failed to validate tokens: %v, %v", err1, err2)
	}

	if claims1.Username != claims2.Username {
		t.Errorf("expected same username, got %q and %q", claims1.Username, claims2.Username)
	}
}

func TestClaimsStructure(t *testing.T) {
	username := "testuser"
	token, err := GenerateToken(username, "viewer", TokenTypeAccess, 1*time.Hour)
	if err != nil {
		t.Fatalf("failed to generate token: %v", err)
	}

	claims, err := ValidateToken(token)
	if err != nil {
		t.Fatalf("failed to validate token: %v", err)
	}

	// Verify claim fields
	if claims.Username != username {
		t.Errorf("expected username %q, got %q", username, claims.Username)
	}

	if claims.ExpiresAt == nil {
		t.Error("expected ExpiresAt to be set")
	}

	if claims.IssuedAt == nil {
		t.Error("expected IssuedAt to be set")
	}

	// Verify IssuedAt is in the past or present
	if !claims.IssuedAt.Time.Before(time.Now().Add(time.Minute)) {
		t.Error("expected IssuedAt to be in the past or present")
	}
}

func TestTokenWithSpecialUsernames(t *testing.T) {
	tests := []struct {
		name     string
		username string
	}{
		{
			name:     "email format",
			username: "user@example.com",
		},
		{
			name:     "with spaces",
			username: "user name with spaces",
		},
		{
			name:     "unicode characters",
			username: "用户名",
		},
		{
			name:     "very long username",
			username: strings.Repeat("a", 1000),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			token, err := GenerateToken(tt.username, "viewer", TokenTypeAccess, 1*time.Hour)
			if err != nil {
				t.Fatalf("failed to generate token for username %q: %v", tt.username, err)
			}

			claims, err := ValidateToken(token)
			if err != nil {
				t.Fatalf("failed to validate token: %v", err)
			}

			if claims.Username != tt.username {
				t.Errorf("expected username %q, got %q", tt.username, claims.Username)
			}
		})
	}
}

func TestGenerateAndValidateIntegration(t *testing.T) {
	tests := []struct {
		name     string
		username string
	}{
		{
			name:     "simple username",
			username: "alice",
		},
		{
			name:     "username with numbers",
			username: "user123",
		},
		{
			name:     "username with special chars",
			username: "user_admin",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			token, err := GenerateToken(tt.username, "viewer", TokenTypeAccess, 1*time.Hour)
			if err != nil {
				t.Fatalf("GenerateToken() error = %v", err)
			}

			claims, err := ValidateToken(token)
			if err != nil {
				t.Fatalf("ValidateToken() error = %v", err)
			}

			// Verify claims
			if claims == nil {
				t.Fatal("expected non-nil claims")
			}

			if claims.Username != tt.username {
				t.Errorf("expected username %q, got %q", tt.username, claims.Username)
			}

			if claims.ExpiresAt == nil {
				t.Error("expected ExpirationTime to be set")
			}
		})
	}
}

func TestMiddlewareHTTP(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()
	SetTokenStore(store.NewTokenStore(db))

	authHeader := generateValidAuthHeader(t, "testuser")

	t.Run("different methods", func(t *testing.T) {
		methods := []string{"GET", "POST", "PUT", "DELETE", "PATCH"}
		for _, method := range methods {
			t.Run(method, func(t *testing.T) {
				handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusOK)
					w.Write([]byte("success"))
				})

				wrappedHandler := Middleware(handler)

				req := httptest.NewRequest(method, "/test", nil)
				req.Header.Set("Authorization", authHeader)
				w := httptest.NewRecorder()

				wrappedHandler.ServeHTTP(w, req)

				if w.Code != http.StatusOK {
					t.Errorf("expected status %d, got %d", http.StatusOK, w.Code)
				}
			})
		}
	})

	t.Run("chained middleware", func(t *testing.T) {
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			w.Write([]byte("passed"))
		})

		// Chain multiple middleware layers
		wrappedHandler := Middleware(handler)

		req := httptest.NewRequest("GET", "/test", nil)
		req.Header.Set("Authorization", authHeader)
		w := httptest.NewRecorder()

		wrappedHandler.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Errorf("expected status %d, got %d", http.StatusOK, w.Code)
		}

		if w.Body.String() != "passed" {
			t.Errorf("expected response %q, got %q", "passed", w.Body.String())
		}
	})
}

func TestConcurrentTokenGeneration(t *testing.T) {
	username := "testuser"
	done := make(chan string, 10)

	for i := 0; i < 10; i++ {
		go func() {
			token, err := GenerateToken(username, "viewer", TokenTypeAccess, 1*time.Hour)
			if err != nil {
				t.Errorf("failed to generate token: %v", err)
				return
			}
			done <- token
		}()
	}

	// Collect all tokens
	tokens := make([]string, 10)
	for i := 0; i < 10; i++ {
		tokens[i] = <-done
	}

	// All tokens should be different (due to different expiration times)
	unique := make(map[string]bool)
	for _, token := range tokens {
		if unique[token] {
			t.Error("expected all tokens to be unique, found duplicate")
		}
		unique[token] = true
	}

	// All tokens should be valid
	for _, token := range tokens {
		claims, err := ValidateToken(token)
		if err != nil {
			t.Errorf("failed to validate token: %v", err)
		}
		if claims == nil {
			t.Error("expected non-nil claims")
		}
	}
}

func TestSignedClaims(t *testing.T) {
	username := "testuser"
	token, err := GenerateToken(username, "viewer", TokenTypeAccess, 1*time.Hour)
	if err != nil {
		t.Fatalf("failed to generate token: %v", err)
	}

	// Split token into parts
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 token parts, got %d", len(parts))
	}

	// Verify each part is non-empty
	header, payload, signature := parts[0], parts[1], parts[2]

	if header == "" {
		t.Error("expected non-empty header")
	}
	if payload == "" {
		t.Error("expected non-empty payload")
	}
	if signature == "" {
		t.Error("expected non-empty signature")
	}

	// Verify signature is not trivial (not just all same characters)
	if strings.Count(signature, "a") == len(signature) {
		t.Error("signature appears trivial")
	}
}

func TestEmptyClaims(t *testing.T) {
	JwtKeyMu.Lock()
	origKey := JwtKey
	origPrevKey := JwtPrevKey
	JwtKey = []byte("test-key-for-empty-claims-12345")
	JwtPrevKey = nil
	JwtKeyMu.Unlock()
	defer func() {
		JwtKeyMu.Lock()
		JwtKey = origKey
		JwtPrevKey = origPrevKey
		JwtKeyMu.Unlock()
	}()

	// Craft a token with no custom claims (all zero values) but with
	// the required registered claims (issuer/audience) that ValidateToken enforces.
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, &Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:   "runic",
			Audience: jwt.ClaimStrings{"runic"},
		},
	})
	tokenStr, err := token.SignedString(JwtKey)
	if err != nil {
		t.Fatalf("failed to sign empty claims token: %v", err)
	}

	// Validate with the same key — should succeed
	claims, err := ValidateToken(tokenStr)
	if err != nil {
		t.Fatalf("ValidateToken() returned unexpected error for empty claims token: %v", err)
	}

	if claims == nil {
		t.Fatal("expected non-nil claims")
	}

	// Custom claim fields should be empty
	if claims.Username != "" {
		t.Errorf("expected empty username, got %q", claims.Username)
	}
	if claims.Role != "" {
		t.Errorf("expected empty role, got %q", claims.Role)
	}
	if claims.TokenType != "" {
		t.Errorf("expected empty token_type, got %q", claims.TokenType)
	}
	if claims.UniqueID != "" {
		t.Errorf("expected empty unique_id, got %q", claims.UniqueID)
	}
}

func TestTokenWithDifferentKeys(t *testing.T) {
	JwtKeyMu.Lock()
	origKey := JwtKey
	origPrevKey := JwtPrevKey
	JwtKey = []byte("signing-key-for-test-one-123456")
	JwtPrevKey = nil
	JwtKeyMu.Unlock()
	defer func() {
		JwtKeyMu.Lock()
		JwtKey = origKey
		JwtPrevKey = origPrevKey
		JwtKeyMu.Unlock()
	}()

	// Generate a token with the first key
	token, err := GenerateToken("testuser", "viewer", TokenTypeAccess, 1*time.Hour)
	if err != nil {
		t.Fatalf("failed to generate token: %v", err)
	}

	// Change to a different key
	JwtKeyMu.Lock()
	JwtKey = []byte("different-key-for-test-two-987654")
	JwtPrevKey = nil
	JwtKeyMu.Unlock()

	// Validation should fail — token was signed with a different key
	_, err = ValidateToken(token)
	if err == nil {
		t.Error("expected validation to fail when token is signed with a different key")
	}
}

// Helper function to generate a valid authorization header
func generateValidAuthHeader(t *testing.T, username string) string {
	token, err := GenerateToken(username, "viewer", TokenTypeAccess, 1*time.Hour)
	if err != nil {
		t.Fatalf("failed to generate token: %v", err)
	}
	return "Bearer " + token
}

func TestMiddlewareWithQueryParams(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()
	SetTokenStore(store.NewTokenStore(db))

	authHeader := generateValidAuthHeader(t, "testuser")

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("param") != "value" {
			t.Error("expected query param to be accessible")
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("success"))
	})

	wrappedHandler := Middleware(handler)

	req := httptest.NewRequest("GET", "/test?param=value", nil)
	req.Header.Set("Authorization", authHeader)
	w := httptest.NewRecorder()

	wrappedHandler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected status %d, got %d", http.StatusOK, w.Code)
	}
}

func TestMiddlewareWithHeaders(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()
	SetTokenStore(store.NewTokenStore(db))

	authHeader := generateValidAuthHeader(t, "testuser")

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Custom-Header") != "custom-value" {
			t.Error("expected custom header to be accessible")
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("success"))
	})

	wrappedHandler := Middleware(handler)

	req := httptest.NewRequest("GET", "/test", nil)
	req.Header.Set("Authorization", authHeader)
	req.Header.Set("X-Custom-Header", "custom-value")
	w := httptest.NewRecorder()

	wrappedHandler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected status %d, got %d", http.StatusOK, w.Code)
	}
}

func TestMiddlewareResponseHeaders(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()
	SetTokenStore(store.NewTokenStore(db))

	authHeader := generateValidAuthHeader(t, "testuser")

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Custom-Response", "response-value")
		w.WriteHeader(http.StatusOK)
	})

	wrappedHandler := Middleware(handler)

	req := httptest.NewRequest("GET", "/test", nil)
	req.Header.Set("Authorization", authHeader)
	w := httptest.NewRecorder()

	wrappedHandler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected status %d, got %d", http.StatusOK, w.Code)
	}

	if w.Header().Get("X-Custom-Response") != "response-value" {
		t.Error("expected custom response header to be preserved")
	}
}
func TestInitJwtKey(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	ctx := context.Background()
	settings := store.NewSettingsStore(db, nil)

	JwtKeyMu.RLock()
	origKey := JwtKey
	origPrevKey := JwtPrevKey
	JwtKeyMu.RUnlock()
	defer func() {
		JwtKeyMu.Lock()
		JwtKey = origKey
		JwtPrevKey = origPrevKey
		JwtKeyMu.Unlock()
	}()

	resetKeys := func() {
		JwtKeyMu.Lock()
		JwtKey = nil
		JwtPrevKey = nil
		JwtKeyMu.Unlock()
	}

	t.Run("missing persisted key fails closed", func(t *testing.T) {
		resetKeys()
		if err := InitJwtKey(ctx, db); err == nil {
			t.Fatal("InitJwtKey() expected error for missing jwt_secret")
		}
		JwtKeyMu.RLock()
		defer JwtKeyMu.RUnlock()
		if JwtKey != nil {
			t.Errorf("expected no signing key after failed init, got %q", JwtKey)
		}
	})

	t.Run("empty persisted key fails closed", func(t *testing.T) {
		if err := settings.SetSystemConfig(ctx, "jwt_secret", ""); err != nil {
			t.Fatal(err)
		}
		resetKeys()
		if err := InitJwtKey(ctx, db); err == nil {
			t.Fatal("InitJwtKey() expected error for empty jwt_secret")
		}
	})

	t.Run("from database", func(t *testing.T) {
		expectedSecret := "dedicated-test-secret-123456789012"
		if err := settings.SetSystemConfig(ctx, "jwt_secret", expectedSecret); err != nil {
			t.Fatal(err)
		}
		resetKeys()
		if err := InitJwtKey(ctx, db); err != nil {
			t.Fatalf("InitJwtKey failed: %v", err)
		}
		JwtKeyMu.RLock()
		defer JwtKeyMu.RUnlock()
		if string(JwtKey) != expectedSecret {
			t.Errorf("expected secret %q, got %q", expectedSecret, string(JwtKey))
		}
	})
}

// TestInitJwtKeyRejectsForgedEmptyKeyToken is the startup regression: after a
// persisted key is loaded, an HS256 token signed with an empty key (the
// forgery enabled by an uninitialized JwtKey) must be rejected.
func TestInitJwtKeyRejectsForgedEmptyKeyToken(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	ctx := context.Background()
	settings := store.NewSettingsStore(db, nil)
	const persistedSecret = "startup-signing-key-for-empty-forgery-test"
	if err := settings.SetSystemConfig(ctx, "jwt_secret", persistedSecret); err != nil {
		t.Fatal(err)
	}

	JwtKeyMu.Lock()
	origKey := JwtKey
	origPrevKey := JwtPrevKey
	JwtKey = nil
	JwtPrevKey = nil
	JwtKeyMu.Unlock()
	defer func() {
		JwtKeyMu.Lock()
		JwtKey = origKey
		JwtPrevKey = origPrevKey
		JwtKeyMu.Unlock()
	}()

	if err := InitJwtKey(ctx, db); err != nil {
		t.Fatalf("InitJwtKey failed: %v", err)
	}

	JwtKeyMu.RLock()
	keyLen := len(JwtKey)
	JwtKeyMu.RUnlock()
	if keyLen == 0 {
		t.Fatal("expected non-empty signing key after startup initialization")
	}

	forged := jwt.NewWithClaims(jwt.SigningMethodHS256, Claims{
		Username:  "admin",
		UniqueID:  "forged-admin",
		Role:      "admin",
		TokenType: TokenTypeAccess,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			Issuer:    "runic",
			Audience:  jwt.ClaimStrings{"runic"},
		},
	})
	forgedToken, err := forged.SignedString([]byte{})
	if err != nil {
		t.Fatalf("sign forged token: %v", err)
	}

	if _, err := ValidateToken(forgedToken); err == nil {
		t.Fatal("ValidateToken accepted an HS256 token signed with an empty key")
	}
}

func TestClearJwtPrevKeyRejectsPreRotationToken(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	ctx := context.Background()
	settings := store.NewSettingsStore(db, nil)
	SetSettingsStore(settings)
	defer SetSettingsStore(nil)

	const originalSecret = "pre-rotation-secret-for-clear-prev-test"
	if err := settings.SetSystemConfig(ctx, "jwt_secret", originalSecret); err != nil {
		t.Fatal(err)
	}
	JwtKeyMu.Lock()
	origKey := JwtKey
	origPrevKey := JwtPrevKey
	JwtKey = nil
	JwtPrevKey = nil
	JwtKeyMu.Unlock()
	defer func() {
		JwtKeyMu.Lock()
		JwtKey = origKey
		JwtPrevKey = origPrevKey
		JwtKeyMu.Unlock()
	}()

	if err := InitJwtKey(ctx, db); err != nil {
		t.Fatalf("InitJwtKey failed: %v", err)
	}
	preRotationToken, err := GenerateToken("alice", "admin", TokenTypeAccess, time.Hour)
	if err != nil {
		t.Fatalf("GenerateToken failed: %v", err)
	}

	if err := RotateJwtKey(ctx, []byte("new-rotation-secret-for-clear-prev-test")); err != nil {
		t.Fatalf("RotateJwtKey failed: %v", err)
	}
	if _, err := ValidateToken(preRotationToken); err != nil {
		t.Fatalf("expected pre-rotation token to validate during rotation window: %v", err)
	}
	if err := ClearJwtPrevKey(ctx); err != nil {
		t.Fatalf("ClearJwtPrevKey failed: %v", err)
	}
	if _, err := ValidateToken(preRotationToken); err == nil {
		t.Fatal("expected pre-rotation token to be rejected after ClearJwtPrevKey")
	}
}

// TestRotateJwtKey_PersistFailureLeavesMemoryUnchanged proves a failed
// settings write does not advance the in-memory key pair: memory must keep
// validating exactly what storage still holds so a restart cannot silently
// change the accepted signing keys.
func TestRotateJwtKey_PersistFailureLeavesMemoryUnchanged(t *testing.T) {
	database, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	const originalSecret = "persist-failure-original-key"
	const newSecret = "persist-failure-new-key"

	JwtKeyMu.Lock()
	previousKey := JwtKey
	previousPrevKey := JwtPrevKey
	JwtKey = []byte(originalSecret)
	JwtPrevKey = nil
	JwtKeyMu.Unlock()
	defer func() {
		JwtKeyMu.Lock()
		JwtKey = previousKey
		JwtPrevKey = previousPrevKey
		JwtKeyMu.Unlock()
	}()

	SetSettingsStore(store.NewSettingsStore(&failingSettingsQuerier{Querier: database, failSet: true}, nil))
	defer SetSettingsStore(nil)

	if err := RotateJwtKey(context.Background(), []byte(newSecret)); err == nil {
		t.Fatal("expected RotateJwtKey to fail when the settings write fails")
	}

	JwtKeyMu.RLock()
	currentKey := string(JwtKey)
	currentPrevKey := string(JwtPrevKey)
	JwtKeyMu.RUnlock()
	if currentKey != originalSecret {
		t.Errorf("in-memory signing key = %q after failed rotation, want unchanged %q", currentKey, originalSecret)
	}
	if currentPrevKey != "" {
		t.Errorf("in-memory previous key = %q after failed rotation, want empty", currentPrevKey)
	}

	var stored string
	err := database.QueryRow("SELECT value FROM system_config WHERE key = ?", "jwt_secret").Scan(&stored)
	if !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("jwt_secret stored after failed rotation = %q (err %v), want no row", stored, err)
	}
}

// TestRotateJwtKey_SecondWriteFailureLeavesMemoryUnchanged covers the
// two-write sequence: the rotation-window key is persisted first and the new
// primary key second. If the primary write fails, memory must not switch to a
// key that is not the persisted primary.
func TestRotateJwtKey_SecondWriteFailureLeavesMemoryUnchanged(t *testing.T) {
	database, cleanup := testutil.SetupTestDB(t)
	defer cleanup()
	ctx := context.Background()

	const originalSecret = "second-write-original-key"
	const newSecret = "second-write-new-key"

	settings := store.NewSettingsStore(database, nil)
	if err := settings.SetSystemConfig(ctx, "jwt_secret", originalSecret); err != nil {
		t.Fatalf("seed jwt_secret: %v", err)
	}

	JwtKeyMu.Lock()
	previousKey := JwtKey
	previousPrevKey := JwtPrevKey
	JwtKey = []byte(originalSecret)
	JwtPrevKey = nil
	JwtKeyMu.Unlock()
	defer func() {
		JwtKeyMu.Lock()
		JwtKey = previousKey
		JwtPrevKey = previousPrevKey
		JwtKeyMu.Unlock()
	}()

	SetSettingsStore(store.NewSettingsStore(&failingSettingsQuerier{
		Querier: database,
		failSet: true,
		setKey:  "jwt_secret",
	}, nil))
	defer SetSettingsStore(nil)

	if err := RotateJwtKey(ctx, []byte(newSecret)); err == nil {
		t.Fatal("expected RotateJwtKey to fail when the primary key write fails")
	}

	JwtKeyMu.RLock()
	currentKey := string(JwtKey)
	currentPrevKey := string(JwtPrevKey)
	JwtKeyMu.RUnlock()
	if currentKey != originalSecret {
		t.Errorf("in-memory signing key = %q after failed rotation, want unchanged %q", currentKey, originalSecret)
	}
	if currentPrevKey != "" {
		t.Errorf("in-memory previous key = %q after failed rotation, want empty", currentPrevKey)
	}

	var stored string
	if err := database.QueryRow("SELECT value FROM system_config WHERE key = ?", "jwt_secret").Scan(&stored); err != nil {
		t.Fatalf("read persisted jwt_secret: %v", err)
	}
	if stored != originalSecret {
		t.Errorf("persisted jwt_secret = %q after failed rotation, want unchanged %q", stored, originalSecret)
	}
}

// TestClearJwtPrevKey_DeleteFailureLeavesMemoryUnchanged pins the failure
// ordering: a failed delete must not clear the in-memory previous key, because
// a restart reloads the still-persisted key and would otherwise revive tokens
// the running process already rejected.
func TestClearJwtPrevKey_DeleteFailureLeavesMemoryUnchanged(t *testing.T) {
	database, cleanup := testutil.SetupTestDB(t)
	defer cleanup()
	ctx := context.Background()

	const currentSecret = "clear-failure-current-key"
	const previousSecret = "clear-failure-previous-key"

	settings := store.NewSettingsStore(database, nil)
	if err := settings.SetSystemConfig(ctx, "jwt_secret", currentSecret); err != nil {
		t.Fatalf("seed jwt_secret: %v", err)
	}
	if err := settings.SetSystemConfig(ctx, "jwt_prev_secret", previousSecret); err != nil {
		t.Fatalf("seed jwt_prev_secret: %v", err)
	}

	JwtKeyMu.Lock()
	previousKey := JwtKey
	previousPrevKey := JwtPrevKey
	JwtKey = []byte(currentSecret)
	JwtPrevKey = []byte(previousSecret)
	JwtKeyMu.Unlock()
	defer func() {
		JwtKeyMu.Lock()
		JwtKey = previousKey
		JwtPrevKey = previousPrevKey
		JwtKeyMu.Unlock()
	}()

	SetSettingsStore(store.NewSettingsStore(&failingSettingsQuerier{Querier: database, failDel: true}, nil))
	defer SetSettingsStore(nil)

	if err := ClearJwtPrevKey(ctx); err == nil {
		t.Fatal("expected ClearJwtPrevKey to fail when the settings delete fails")
	}

	JwtKeyMu.RLock()
	currentPrevKey := string(JwtPrevKey)
	JwtKeyMu.RUnlock()
	if currentPrevKey != previousSecret {
		t.Errorf("in-memory previous key = %q after failed delete, want unchanged %q", currentPrevKey, previousSecret)
	}

	var stored string
	if err := database.QueryRow("SELECT value FROM system_config WHERE key = ?", "jwt_prev_secret").Scan(&stored); err != nil {
		t.Fatalf("read persisted jwt_prev_secret: %v", err)
	}
	if stored != previousSecret {
		t.Errorf("persisted jwt_prev_secret = %q after failed delete, want unchanged %q", stored, previousSecret)
	}
}

func TestTokenRevocation(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()
	SetTokenStore(store.NewTokenStore(db))
	ctx := context.Background()

	uniqueID := "test-revocation-id"
	expiry := time.Now().Add(1 * time.Hour)

	if IsRevoked(ctx, uniqueID) {
		t.Error("expected token not to be revoked yet")
	}

	err := RevokeToken(ctx, uniqueID, expiry, "access")
	if err != nil {
		t.Fatalf("RevokeToken failed: %v", err)
	}

	if !IsRevoked(ctx, uniqueID) {
		t.Error("expected token to be revoked")
	}

	t.Run("cleanup", func(t *testing.T) {
		past := time.Now().Add(-1 * time.Hour)
		err := RevokeToken(ctx, "old-id", past, "access")
		if err != nil {
			t.Fatal(err)
		}

		err = CleanupExpiredTokens(ctx)
		if err != nil {
			t.Fatalf("CleanupExpiredTokens failed: %v", err)
		}

		if IsRevoked(ctx, "old-id") {
			t.Error("expected old-id to be cleaned up")
		}
		if !IsRevoked(ctx, uniqueID) {
			t.Error("expected uniqueID still to be revoked (not expired)")
		}
	})
}

func TestMiddlewareCookie(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()
	SetTokenStore(store.NewTokenStore(db))

	// Reset JWT key for consistent testing
	JwtKeyMu.Lock()
	JwtKey = []byte("test-key-123")
	JwtKeyMu.Unlock()

	username := "cookieuser"
	token, err := GenerateToken(username, "admin", TokenTypeAccess, 1*time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := UsernameFromContext(r.Context())
		role := RoleFromContext(r.Context())
		if u != username {
			t.Errorf("expected username %q, got %q", username, u)
		}
		if role != "admin" {
			t.Errorf("expected role admin, got %q", role)
		}
		w.WriteHeader(http.StatusOK)
	})

	mw := Middleware(handler)

	t.Run("valid cookie", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/", nil)
		req.AddCookie(&http.Cookie{Name: "runic_access_token", Value: token})
		w := httptest.NewRecorder()
		mw.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Errorf("expected 200, got %d", w.Code)
		}
	})

	t.Run("revoked token via cookie", func(t *testing.T) {
		claims, _ := ValidateToken(token)
		RevokeToken(context.Background(), claims.UniqueID, time.Now().Add(time.Hour), "access")

		req := httptest.NewRequest("GET", "/", nil)
		req.AddCookie(&http.Cookie{Name: "runic_access_token", Value: token})
		w := httptest.NewRecorder()
		mw.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Errorf("expected 401 for revoked token, got %d", w.Code)
		}
	})
}

// TestMiddlewareUsesLiveRoleAfterDemotion proves a JWT-embedded admin role
// cannot outlive a role demotion: the middleware must authorize with the live
// user row, so an admin-only check rejects the same token once the user is a
// viewer.
func TestMiddlewareUsesLiveRoleAfterDemotion(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()
	SetTokenStore(store.NewTokenStore(db))
	SetSessionUserStore(store.NewUserStore(db))
	t.Cleanup(func() { SetSessionUserStore(nil) })

	const username = "demoteduser"
	result, err := db.Exec(
		"INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
		username, "bcrypt_hash", "admin")
	if err != nil {
		t.Fatalf("insert user: %v", err)
	}
	userID, err := result.LastInsertId()
	if err != nil {
		t.Fatalf("read user id: %v", err)
	}

	token, err := GenerateTokenWithIdentity(username, "admin", TokenTypeAccess, int(userID), 1, time.Hour)
	if err != nil {
		t.Fatalf("GenerateTokenWithIdentity failed: %v", err)
	}

	var authorizedRole string
	adminOnly := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authorizedRole = RoleFromContext(r.Context())
		if authorizedRole != "admin" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	handler := Middleware(adminOnly)

	if w := serveBearerToken(handler, token); w.Code != http.StatusOK {
		t.Fatalf("pre-demotion admin request: expected status %d, got %d: %s", http.StatusOK, w.Code, w.Body.String())
	}

	if _, err := db.Exec("UPDATE users SET role = 'viewer' WHERE username = ?", username); err != nil {
		t.Fatalf("demote user: %v", err)
	}

	w := serveBearerToken(handler, token)
	if w.Code != http.StatusForbidden {
		t.Errorf("post-demotion admin-only request: expected status %d, got %d: %s", http.StatusForbidden, w.Code, w.Body.String())
	}
	if authorizedRole != "viewer" {
		t.Errorf("expected request role %q after demotion, got %q", "viewer", authorizedRole)
	}
}

func TestMiddlewareRejectsNonAccessTokenTypes(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()
	SetTokenStore(store.NewTokenStore(db))

	tests := []struct {
		name      string
		tokenType string
	}{
		{"refresh token", TokenTypeRefresh},
		{"empty token type", ""},
		{"unknown token type", "session"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			token, err := GenerateToken("testuser", "viewer", tt.tokenType, 1*time.Hour)
			if err != nil {
				t.Fatalf("failed to generate token: %v", err)
			}

			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				t.Errorf("handler must not run for a %s", tt.name)
				w.WriteHeader(http.StatusOK)
			})
			mw := Middleware(handler)

			t.Run("bearer header", func(t *testing.T) {
				req := httptest.NewRequest("GET", "/test", nil)
				req.Header.Set("Authorization", "Bearer "+token)
				w := httptest.NewRecorder()

				mw.ServeHTTP(w, req)

				if w.Code != http.StatusUnauthorized {
					t.Errorf("expected status %d, got %d: %s", http.StatusUnauthorized, w.Code, w.Body.String())
				}
			})

			t.Run("access cookie", func(t *testing.T) {
				req := httptest.NewRequest("GET", "/test", nil)
				req.AddCookie(&http.Cookie{Name: "runic_access_token", Value: token})
				w := httptest.NewRecorder()

				mw.ServeHTTP(w, req)

				if w.Code != http.StatusUnauthorized {
					t.Errorf("expected status %d, got %d: %s", http.StatusUnauthorized, w.Code, w.Body.String())
				}
			})
		})
	}
}

// TestGenerateTokenWithIdentityEmbedsUserID proves identity-bound tokens carry
// the immutable users.id claim that the middleware and refresh handler require.
func TestGenerateTokenWithIdentityEmbedsUserID(t *testing.T) {
	token, err := GenerateTokenWithIdentity("identity", "editor", TokenTypeAccess, 42, 7, time.Hour)
	if err != nil {
		t.Fatalf("GenerateTokenWithIdentity failed: %v", err)
	}

	claims, err := ValidateToken(token)
	if err != nil || claims == nil {
		t.Fatalf("ValidateToken failed: %v", err)
	}
	if claims.UserID != 42 {
		t.Errorf("expected user id 42, got %d", claims.UserID)
	}
	if claims.TokenVersion != 7 {
		t.Errorf("expected token version 7, got %d", claims.TokenVersion)
	}
}

// TestMiddlewareRejectsTokenBoundToDifferentUserID proves a JWT minted for one
// users.id cannot authenticate as another live row with the same username,
// which is what prevents a re-created username from reviving old sessions.
func TestMiddlewareRejectsTokenBoundToDifferentUserID(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()
	SetTokenStore(store.NewTokenStore(db))
	SetSessionUserStore(store.NewUserStore(db))
	t.Cleanup(func() { SetSessionUserStore(nil) })

	const username = "identityuser"
	result, err := db.Exec(
		"INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
		username, "bcrypt_hash", "viewer")
	if err != nil {
		t.Fatalf("insert user: %v", err)
	}
	liveID, err := result.LastInsertId()
	if err != nil {
		t.Fatalf("read live user id: %v", err)
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	boundToken, err := GenerateTokenWithIdentity(username, "viewer", TokenTypeAccess, int(liveID), 1, time.Hour)
	if err != nil {
		t.Fatalf("GenerateTokenWithIdentity failed: %v", err)
	}
	if w := serveBearerToken(Middleware(handler), boundToken); w.Code != http.StatusOK {
		t.Fatalf("expected status %d for the matching user id, got %d: %s", http.StatusOK, w.Code, w.Body.String())
	}

	mismatchedToken, err := GenerateTokenWithIdentity(username, "viewer", TokenTypeAccess, int(liveID)+1, 1, time.Hour)
	if err != nil {
		t.Fatalf("GenerateTokenWithIdentity failed: %v", err)
	}

	rejectHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("handler must not run for a token bound to a different user id")
		w.WriteHeader(http.StatusOK)
	})
	w := serveBearerToken(Middleware(rejectHandler), mismatchedToken)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("expected status %d for a mismatched user id, got %d: %s", http.StatusUnauthorized, w.Code, w.Body.String())
	}
}

// TestMiddlewareRejectsVersionedTokenWithoutUserID proves a token carrying a
// session version but no immutable users.id cannot authenticate, even when the
// username and version match the live row.
func TestMiddlewareRejectsVersionedTokenWithoutUserID(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()
	SetTokenStore(store.NewTokenStore(db))
	SetSessionUserStore(store.NewUserStore(db))
	t.Cleanup(func() { SetSessionUserStore(nil) })

	const username = "missingiduser"
	if _, err := db.Exec(
		"INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
		username, "bcrypt_hash", "viewer"); err != nil {
		t.Fatalf("insert user: %v", err)
	}

	token, err := GenerateTokenWithIdentity(username, "viewer", TokenTypeAccess, 0, 1, time.Hour)
	if err != nil {
		t.Fatalf("GenerateTokenWithIdentity failed: %v", err)
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("handler must not run for a versioned token without a user id")
		w.WriteHeader(http.StatusOK)
	})
	w := serveBearerToken(Middleware(handler), token)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("expected status %d for a missing user id, got %d: %s", http.StatusUnauthorized, w.Code, w.Body.String())
	}
}

func TestContextHelpers(t *testing.T) {
	ctx := context.Background()

	if UsernameFromContext(ctx) != "" {
		t.Error("expected empty username for empty context")
	}
	if UniqueIDFromContext(ctx) != "" {
		t.Error("expected empty uniqueID for empty context")
	}

	ctx = SetContextForTest(ctx, "editor", "alice", "uid-123")
	if UsernameFromContext(ctx) != "alice" {
		t.Errorf("expected alice, got %s", UsernameFromContext(ctx))
	}
	if RoleFromContext(ctx) != "editor" {
		t.Errorf("expected editor, got %s", RoleFromContext(ctx))
	}
	if UniqueIDFromContext(ctx) != "uid-123" {
		t.Errorf("expected uid-123, got %s", UniqueIDFromContext(ctx))
	}
}

func TestRotateJwtKey_PersistsToDatabase(t *testing.T) {
	db, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	ctx := context.Background()
	settings := store.NewSettingsStore(db, nil)
	SetSettingsStore(settings)

	// Initialize with a known key from the database.
	originalSecret := "original-secret-key-for-rotation-test"
	if err := settings.SetSystemConfig(ctx, "jwt_secret", originalSecret); err != nil {
		t.Fatal(err)
	}
	if err := InitJwtKey(ctx, db); err != nil {
		t.Fatalf("InitJwtKey failed: %v", err)
	}

	// Rotate to a new key.
	newKey := []byte("new-rotated-secret-key-for-testing")
	if err := RotateJwtKey(ctx, newKey); err != nil {
		t.Fatalf("RotateJwtKey failed: %v", err)
	}

	// Verify in-memory state.
	JwtKeyMu.RLock()
	currentKey := string(JwtKey)
	prevKey := string(JwtPrevKey)
	JwtKeyMu.RUnlock()

	if currentKey != string(newKey) {
		t.Errorf("expected current key %q, got %q", string(newKey), currentKey)
	}
	if prevKey != originalSecret {
		t.Errorf("expected prev key %q, got %q", originalSecret, prevKey)
	}

	// Simulate a restart: reset in-memory state and re-initialize from the database.
	JwtKeyMu.Lock()
	JwtKey = nil
	JwtPrevKey = nil
	JwtKeyMu.Unlock()

	if err := InitJwtKey(ctx, db); err != nil {
		t.Fatalf("InitJwtKey after rotation failed: %v", err)
	}

	// Verify the rotated keys survived the re-init cycle.
	JwtKeyMu.RLock()
	restoredKey := string(JwtKey)
	restoredPrevKey := string(JwtPrevKey)
	JwtKeyMu.RUnlock()

	if restoredKey != string(newKey) {
		t.Errorf("expected restored key %q, got %q", string(newKey), restoredKey)
	}
	if restoredPrevKey != originalSecret {
		t.Errorf("expected restored prev key %q, got %q", originalSecret, restoredPrevKey)
	}

	// Verify that a token signed with the old key is still valid after rotation.
	JwtKeyMu.Lock()
	JwtKey = []byte(originalSecret)
	JwtKeyMu.Unlock()
	oldToken, err := GenerateToken("testuser", "viewer", TokenTypeAccess, 1*time.Hour)
	if err != nil {
		t.Fatalf("failed to generate token with old key: %v", err)
	}

	// Restore the rotated keys so ValidateToken uses the new key as primary and old as fallback.
	JwtKeyMu.Lock()
	JwtKey = newKey
	JwtPrevKey = []byte(originalSecret)
	JwtKeyMu.Unlock()

	claims, err := ValidateToken(oldToken)
	if err != nil {
		t.Errorf("expected old token to validate with prev key, got error: %v", err)
	}
	if claims == nil || claims.Username != "testuser" {
		t.Errorf("expected claims for testuser, got %+v", claims)
	}
}
