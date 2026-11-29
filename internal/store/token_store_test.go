package store

import (
	"context"
	"testing"
	"time"

	"runic/internal/testutil"
)

func TestStoreTokenRevocation_UsesTokenExpiry(t *testing.T) {
	database, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	tokenStore := NewTokenStore(database)
	ctx := context.Background()

	// Long-lived legacy access tokens outlast the default access-token TTL, so
	// the revocation must be stored until the token's own expiry; clamping it
	// to a shorter TTL would let a stolen token validate again after cleanup.
	tokenExpiry := time.Now().Add(8 * time.Hour).UTC().Truncate(time.Second)
	if err := tokenStore.RevokeToken(ctx, "long-lived-token", tokenExpiry, "access"); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}

	var storedExpiry string
	if err := database.QueryRow(
		"SELECT expires_at FROM revoked_tokens WHERE unique_id = ?", "long-lived-token").Scan(&storedExpiry); err != nil {
		t.Fatalf("read stored expires_at: %v", err)
	}
	if want := tokenExpiry.Format(time.RFC3339); storedExpiry != want {
		t.Errorf("stored expires_at = %q, want token expiry %q", storedExpiry, want)
	}

	if err := tokenStore.CleanupExpiredTokens(ctx); err != nil {
		t.Fatalf("CleanupExpiredTokens: %v", err)
	}
	revoked, err := tokenStore.IsTokenRevoked(ctx, "long-lived-token")
	if err != nil {
		t.Fatalf("IsTokenRevoked: %v", err)
	}
	if !revoked {
		t.Fatal("expected the revocation to survive cleanup until the token's expiry")
	}

	// A revocation whose token has already expired is still pruned.
	expiredAt := time.Now().Add(-time.Minute).UTC().Truncate(time.Second)
	if err := tokenStore.RevokeToken(ctx, "expired-token", expiredAt, "access"); err != nil {
		t.Fatalf("RevokeToken expired: %v", err)
	}
	if err := tokenStore.CleanupExpiredTokens(ctx); err != nil {
		t.Fatalf("CleanupExpiredTokens after expired insert: %v", err)
	}
	revoked, err = tokenStore.IsTokenRevoked(ctx, "expired-token")
	if err != nil {
		t.Fatalf("IsTokenRevoked expired: %v", err)
	}
	if revoked {
		t.Error("expected the expired token's revocation to be cleaned up")
	}
}

// TestRevokeToken_ExtendsShortExpiry proves a re-revocation keeps the later
// expiry. Legacy rows created with a fixed one-hour TTL must be extended when
// logout later presents the token's real, longer expiry; otherwise cleanup can
// delete the revocation while the token is still valid.
func TestRevokeToken_ExtendsShortExpiry(t *testing.T) {
	database, cleanup := testutil.SetupTestDB(t)
	defer cleanup()

	tokenStore := NewTokenStore(database)
	ctx := context.Background()

	const tokenID = "legacy-short-revocation"
	// Simulate a revocation written by the old fixed-TTL code: the stored
	// expiry has already lapsed even though the token itself is still valid.
	shortExpiry := time.Now().Add(-time.Minute).UTC().Truncate(time.Second)
	if err := tokenStore.RevokeToken(ctx, tokenID, shortExpiry, "access"); err != nil {
		t.Fatalf("RevokeToken short expiry: %v", err)
	}

	realExpiry := time.Now().Add(8 * time.Hour).UTC().Truncate(time.Second)
	if err := tokenStore.RevokeToken(ctx, tokenID, realExpiry, "access"); err != nil {
		t.Fatalf("RevokeToken real expiry: %v", err)
	}

	var storedExpiry string
	if err := database.QueryRow(
		"SELECT expires_at FROM revoked_tokens WHERE unique_id = ?", tokenID).Scan(&storedExpiry); err != nil {
		t.Fatalf("read stored expires_at: %v", err)
	}
	if want := realExpiry.Format(time.RFC3339); storedExpiry != want {
		t.Fatalf("stored expires_at = %q, want later token expiry %q", storedExpiry, want)
	}

	// The lapsed row was extended, so cleanup must not drop the revocation
	// while the token is still valid.
	if err := tokenStore.CleanupExpiredTokens(ctx); err != nil {
		t.Fatalf("CleanupExpiredTokens: %v", err)
	}
	revoked, err := tokenStore.IsTokenRevoked(ctx, tokenID)
	if err != nil {
		t.Fatalf("IsTokenRevoked: %v", err)
	}
	if !revoked {
		t.Fatal("expected the extended revocation to survive cleanup")
	}

	// A later revocation with an earlier expiry must not shorten the row.
	if err := tokenStore.RevokeToken(ctx, tokenID, shortExpiry, "access"); err != nil {
		t.Fatalf("RevokeToken earlier expiry: %v", err)
	}
	if err := database.QueryRow(
		"SELECT expires_at FROM revoked_tokens WHERE unique_id = ?", tokenID).Scan(&storedExpiry); err != nil {
		t.Fatalf("read stored expires_at after earlier revoke: %v", err)
	}
	if want := realExpiry.Format(time.RFC3339); storedExpiry != want {
		t.Errorf("stored expires_at = %q after earlier revoke, want unchanged %q", storedExpiry, want)
	}
}
