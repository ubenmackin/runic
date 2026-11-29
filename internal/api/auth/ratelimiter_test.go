package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCheckAndRecordFailure_NoLockout(t *testing.T) {
	ResetRateLimitStore()

	username := "testuser_no_lockout"
	remoteAddr := "127.0.0.1"
	key := getRateLimitKey(username, remoteAddr)

	// Record 4 failures (below maxFailedAttempts=5), should all return nil
	for i := 0; i < 4; i++ {
		err := CheckAndRecordFailure(context.Background(), username, remoteAddr)
		if err != nil {
			t.Fatalf("iteration %d: expected nil error, got %v", i+1, err)
		}
	}

	// Verify entry exists with 4 failed attempts
	rateLimitMutex.Lock()
	entry, exists := rateLimitStore[key]
	rateLimitMutex.Unlock()

	if !exists {
		t.Fatal("expected rate limit entry to exist")
	}
	if entry.failedAttempts != 4 {
		t.Errorf("expected 4 failed attempts, got %d", entry.failedAttempts)
	}
	if !entry.lockedUntil.IsZero() {
		t.Errorf("expected lockedUntil to be zero, got %v", entry.lockedUntil)
	}
}

func TestCheckAndRecordFailure_TriggersLockout(t *testing.T) {
	ResetRateLimitStore()

	username := "testuser_triggers_lockout"
	remoteAddr := "127.0.0.1"
	key := getRateLimitKey(username, remoteAddr)

	// Record 5 failures, 5th should still return nil but set lockout
	for i := 0; i < 5; i++ {
		err := CheckAndRecordFailure(context.Background(), username, remoteAddr)
		if err != nil {
			t.Fatalf("iteration %d: expected nil error, got %v", i+1, err)
		}
	}

	// Verify entry exists with lockout set
	rateLimitMutex.Lock()
	entry, exists := rateLimitStore[key]
	rateLimitMutex.Unlock()

	if !exists {
		t.Fatal("expected rate limit entry to exist")
	}
	if entry.failedAttempts != 5 {
		t.Errorf("expected 5 failed attempts, got %d", entry.failedAttempts)
	}
	if entry.lockedUntil.IsZero() {
		t.Error("expected lockedUntil to be set")
	}
	if !entry.lockedUntil.After(time.Now()) {
		t.Error("expected lockedUntil to be in the future")
	}
}

func TestCheckAndRecordFailure_LockedOut(t *testing.T) {
	ResetRateLimitStore()

	username := "testuser_locked_out"
	remoteAddr := "127.0.0.1"
	key := getRateLimitKey(username, remoteAddr)

	// Record 5 failures to trigger lockout
	for i := 0; i < 5; i++ {
		_ = CheckAndRecordFailure(context.Background(), username, remoteAddr)
	}

	// 6th attempt should return error
	err := CheckAndRecordFailure(context.Background(), username, remoteAddr)
	if err == nil {
		t.Fatal("expected error for locked account, got nil")
	}
	if !errors.Is(err, ErrAccountLocked) {
		t.Errorf("expected ErrAccountLocked, got %v", err)
	}

	// Verify failedAttempts stays at 5 (no increment while locked)
	rateLimitMutex.Lock()
	entry := rateLimitStore[key]
	rateLimitMutex.Unlock()

	if entry.failedAttempts != 5 {
		t.Errorf("expected failedAttempts to stay at 5, got %d", entry.failedAttempts)
	}
}

func TestRecordSuccess_ClearsEntry(t *testing.T) {
	ResetRateLimitStore()

	username := "testuser_record_success"
	remoteAddr := "127.0.0.1"
	key := getRateLimitKey(username, remoteAddr)

	// Record 3 failures (below lockout threshold)
	for i := 0; i < 3; i++ {
		_ = CheckAndRecordFailure(context.Background(), username, remoteAddr)
	}

	// Verify entry exists
	rateLimitMutex.Lock()
	if _, exists := rateLimitStore[key]; !exists {
		t.Fatal("expected rate limit entry to exist")
	}
	rateLimitMutex.Unlock()

	// Record success should clear entry
	RecordSuccess(username)

	// Verify entry is removed
	rateLimitMutex.Lock()
	if _, exists := rateLimitStore[key]; exists {
		t.Error("expected rate limit entry to be removed after RecordSuccess")
	}
	rateLimitMutex.Unlock()

	// Should be able to login again without lockout
	err := CheckAndRecordFailure(context.Background(), username, remoteAddr)
	if err != nil {
		t.Errorf("expected nil error after clearing entry, got %v", err)
	}
}

func TestCleanupStaleEntries(t *testing.T) {
	ResetRateLimitStore()

	rateLimitMutex.Lock()
	rateLimitStore["past_user1"] = &rateLimitEntry{
		failedAttempts: 5,
		lockedUntil:    time.Now().Add(-1 * time.Hour), // expired 1 hour ago
	}
	rateLimitStore["past_user2"] = &rateLimitEntry{
		failedAttempts: 5,
		lockedUntil:    time.Now().Add(-30 * time.Minute), // expired 30 minutes ago
	}
	rateLimitStore["active_user"] = &rateLimitEntry{
		failedAttempts: 3,
		lockedUntil:    time.Time{}, // zero time (no lockout)
	}
	rateLimitMutex.Unlock()

	CleanupStaleEntries()

	// Verify expired entries are removed
	rateLimitMutex.Lock()
	if _, exists := rateLimitStore["past_user1"]; exists {
		t.Error("expected past_user1 to be cleaned up")
	}
	if _, exists := rateLimitStore["past_user2"]; exists {
		t.Error("expected past_user2 to be cleaned up")
	}
	if _, exists := rateLimitStore["active_user"]; !exists {
		t.Error("expected active_user to remain (zero lockedUntil)")
	}
	rateLimitMutex.Unlock()
}

func TestCleanupStaleEntries_KeepsActiveLocks(t *testing.T) {
	ResetRateLimitStore()

	rateLimitMutex.Lock()
	rateLimitStore["future_user1"] = &rateLimitEntry{
		failedAttempts: 5,
		lockedUntil:    time.Now().Add(1 * time.Hour), // locked for 1 hour
	}
	rateLimitStore["future_user2"] = &rateLimitEntry{
		failedAttempts: 5,
		lockedUntil:    time.Now().Add(10 * time.Minute), // locked for 10 minutes
	}
	rateLimitStore["zero_user"] = &rateLimitEntry{
		failedAttempts: 2,
		lockedUntil:    time.Time{}, // zero time (no lockout)
	}
	rateLimitMutex.Unlock()

	CleanupStaleEntries()

	// Verify active locks remain
	rateLimitMutex.Lock()
	if _, exists := rateLimitStore["future_user1"]; !exists {
		t.Error("expected future_user1 to remain (future lockout)")
	}
	if _, exists := rateLimitStore["future_user2"]; !exists {
		t.Error("expected future_user2 to remain (future lockout)")
	}
	if _, exists := rateLimitStore["zero_user"]; !exists {
		t.Error("expected zero_user to remain (zero lockedUntil)")
	}
	rateLimitMutex.Unlock()
}

func TestConcurrentAccess(t *testing.T) {
	ResetRateLimitStore()

	const goroutines = 100
	const username = "concurrent_user"
	remoteAddr := "127.0.0.1"
	key := getRateLimitKey(username, remoteAddr)

	var wg sync.WaitGroup
	wg.Add(goroutines)

	// Concurrently record failures
	for i := 0; i < goroutines; i++ {
		go func(iteration int) {
			defer wg.Done()
			_ = CheckAndRecordFailure(context.Background(), username, remoteAddr)
		}(i)
	}
	wg.Wait()

	// Verify that the entry exists and failedAttempts is reasonable
	// (between 5 and goroutines, but at least 5 due to lockout)
	rateLimitMutex.Lock()
	entry, exists := rateLimitStore[key]
	rateLimitMutex.Unlock()

	if !exists {
		t.Fatal("expected rate limit entry to exist after concurrent access")
	}
	if entry.failedAttempts < 5 {
		t.Errorf("expected at least 5 failed attempts, got %d", entry.failedAttempts)
	}
	if entry.lockedUntil.IsZero() {
		t.Error("expected lockout to be set after concurrent failures")
	}

	// Test concurrent cleanup
	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			CleanupStaleEntries()
		}()
	}
	wg.Wait()

	// Test concurrent RecordSuccess
	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			RecordSuccess(username)
		}()
	}
	wg.Wait()

	// Verify entry is removed (at least one goroutine succeeded)
	rateLimitMutex.Lock()
	if _, exists := rateLimitStore[key]; exists {
		t.Error("expected entry to be removed after concurrent RecordSuccess")
	}
	rateLimitMutex.Unlock()
}

func TestCheckAndRecordFailure_DifferentUsers(t *testing.T) {
	ResetRateLimitStore()

	remoteAddr := "127.0.0.1"
	keyA := getRateLimitKey("userA", remoteAddr)
	keyB := getRateLimitKey("userB", remoteAddr)

	// User A gets 5 failures (lockout)
	for i := 0; i < 5; i++ {
		CheckAndRecordFailure(context.Background(), "userA", remoteAddr)
	}

	// User B should still be able to login (different user)
	err := CheckAndRecordFailure(context.Background(), "userB", remoteAddr)
	if err != nil {
		t.Errorf("expected nil error for different user, got %v", err)
	}

	// Verify userA is locked, userB is not
	rateLimitMutex.Lock()
	userA := rateLimitStore[keyA]
	userB := rateLimitStore[keyB]
	rateLimitMutex.Unlock()

	if userA.lockedUntil.IsZero() {
		t.Error("expected userA to be locked")
	}
	if !userB.lockedUntil.IsZero() {
		t.Error("expected userB to not be locked")
	}
}

func TestCheckAndRecordFailure_LockoutDuration(t *testing.T) {
	ResetRateLimitStore()

	username := "testuser_duration"
	remoteAddr := "127.0.0.1"
	key := getRateLimitKey(username, remoteAddr)

	before := time.Now()
	// Record 5 failures to trigger lockout
	for i := 0; i < 5; i++ {
		CheckAndRecordFailure(context.Background(), username, remoteAddr)
	}
	after := time.Now()

	rateLimitMutex.Lock()
	entry := rateLimitStore[key]
	lockedUntil := entry.lockedUntil
	rateLimitMutex.Unlock()

	// lockedUntil should be approximately lockoutDuration from now
	expectedMin := before.Add(lockoutDuration)
	expectedMax := after.Add(lockoutDuration)

	if lockedUntil.Before(expectedMin) || lockedUntil.After(expectedMax) {
		t.Errorf("lockedUntil %v not within expected range [%v, %v]",
			lockedUntil, expectedMin, expectedMax)
	}
}

func TestRateLimitKeyBounded(t *testing.T) {
	key := getRateLimitKey(strings.Repeat("a", 1<<20), "198.51.100.1")
	if len(key) > maxRateLimitKeyLength {
		t.Fatalf("rate limit key length = %d, want <= %d", len(key), maxRateLimitKeyLength)
	}
}

func TestCheckAndRecordFailure_BoundsOversizedInput(t *testing.T) {
	ResetRateLimitStore()

	oversizedUsername := strings.Repeat("u", 1<<20)
	oversizedAddr := strings.Repeat("1", 1<<20)
	if err := CheckAndRecordFailure(context.Background(), oversizedUsername, oversizedAddr); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	rateLimitMutex.Lock()
	defer rateLimitMutex.Unlock()
	if len(rateLimitStore) == 0 {
		t.Fatal("expected a bounded entry in the failure store")
	}
	for key := range rateLimitStore {
		if len(key) > maxRateLimitKeyLength {
			t.Fatalf("store key length = %d, want <= %d", len(key), maxRateLimitKeyLength)
		}
	}
	for username, keys := range rateLimitByUser {
		if len(username) > maxUsernameLength {
			t.Fatalf("reverse-index username length = %d, want <= %d", len(username), maxUsernameLength)
		}
		for _, key := range keys {
			if len(key) > maxRateLimitKeyLength {
				t.Fatalf("reverse-index key length = %d, want <= %d", len(key), maxRateLimitKeyLength)
			}
		}
	}
}

func TestCleanupEvictsColonUsernameFromReverseIndex(t *testing.T) {
	ResetRateLimitStore()

	username := "user:with:colons"
	remoteAddr := "203.0.113.44"
	for i := 0; i < maxFailedAttempts; i++ {
		if err := CheckAndRecordFailure(context.Background(), username, remoteAddr); err != nil {
			t.Fatalf("failure %d: %v", i+1, err)
		}
	}

	// Force the lockout into the past so the next cleanup is eligible.
	key := getRateLimitKey(username, remoteAddr)
	rateLimitMutex.Lock()
	rateLimitStore[key].lockedUntil = time.Now().Add(-time.Minute)
	rateLimitMutex.Unlock()

	CleanupStaleEntries()

	rateLimitMutex.Lock()
	defer rateLimitMutex.Unlock()
	if _, exists := rateLimitStore[key]; exists {
		t.Fatal("expected the expired entry to be evicted from the primary store")
	}
	if keys, exists := rateLimitByUser[username]; exists {
		t.Fatalf("expected reverse-index entry for %q to be evicted, got %v", username, keys)
	}
}

func TestCheckAndRecordFailure_CapsEntryCount(t *testing.T) {
	ResetRateLimitStore()

	// Fill the store to capacity with already-idle entries.
	rateLimitMutex.Lock()
	for i := 0; i < maxRateLimitEntries; i++ {
		key := fmt.Sprintf("filler%d:127.0.0.1", i)
		rateLimitStore[key] = &rateLimitEntry{
			username: fmt.Sprintf("filler%d", i),
			lastSeen: time.Now().Add(-2 * lockoutDuration),
		}
		rateLimitByUser[fmt.Sprintf("filler%d", i)] = []string{key}
	}
	rateLimitMutex.Unlock()

	if err := CheckAndRecordFailure(context.Background(), "newuser", "127.0.0.2"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	rateLimitMutex.Lock()
	defer rateLimitMutex.Unlock()
	if len(rateLimitStore) > maxRateLimitEntries {
		t.Fatalf("failure store grew to %d entries, want <= %d", len(rateLimitStore), maxRateLimitEntries)
	}
	if _, exists := rateLimitStore[getRateLimitKey("newuser", "127.0.0.2")]; !exists {
		t.Fatal("expected the new entry to be recorded after evicting the oldest")
	}
	// The store cap and reverse index must stay in sync: exactly one filler
	// was evicted to make room for the new username.
	if len(rateLimitByUser) != len(rateLimitStore) {
		t.Fatalf("reverse index has %d usernames, store has %d entries", len(rateLimitByUser), len(rateLimitStore))
	}
}

func TestMain(m *testing.M) {
	// Run tests
	m.Run()
}

// Helper to print test coverage info
func TestCoverageHelper(t *testing.T) {
	fmt.Println("Rate limiter test coverage:")
	fmt.Println("- CheckAndRecordFailure: no lockout, triggers lockout, locked out")
	fmt.Println("- RecordSuccess: clears entry")
	fmt.Println("- CleanupStaleEntries: removes expired, keeps active")
	fmt.Println("- Concurrent access: thread safety")
}
