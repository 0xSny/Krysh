package auth

import (
	"strings"
	"testing"
	"time"
)

func TestHashAndVerifyAuthKey(t *testing.T) {
	authHex := strings.Repeat("ab", 32)
	saltHex, hashHex, err := HashAuthKey(authHex)
	if err != nil {
		t.Fatalf("HashAuthKey: %v", err)
	}
	if len(saltHex) != 32 || len(hashHex) != 64 {
		t.Fatalf("unexpected lengths: salt=%d hash=%d", len(saltHex), len(hashHex))
	}
	if !VerifyAuthKey(authHex, saltHex, hashHex) {
		t.Fatal("VerifyAuthKey should succeed for matching authHex")
	}
	if VerifyAuthKey(strings.Repeat("cd", 32), saltHex, hashHex) {
		t.Fatal("VerifyAuthKey should fail for mismatched authHex")
	}
	if VerifyAuthKey(authHex, "not-hex", hashHex) {
		t.Fatal("VerifyAuthKey should fail for invalid salt hex")
	}
	// Smoke-test constant-cost dummy verification does not panic.
	DummyVerifyAuthKey(authHex)
}

func TestTokenManagerIssueVerifyAndSubkey(t *testing.T) {
	tm := NewTokenManager("unit-test-secret-32-bytes-minimum", time.Minute)
	tok, err := tm.Issue("alice", "win-1", 0)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	claims, err := tm.Verify(tok)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if claims.Username != "alice" || claims.DeviceID != "win-1" {
		t.Fatalf("unexpected claims: %+v", claims)
	}

	if _, err := tm.Verify(tok + "x"); err == nil {
		t.Fatal("tampered token must fail")
	}

	expiredTM := NewTokenManager("unit-test-secret-32-bytes-minimum", -time.Second)
	expTok, _ := expiredTM.Issue("alice", "win-1", 0)
	if _, err := expiredTM.Verify(expTok); err == nil {
		t.Fatal("expired token must fail")
	}

	d1 := tm.DeriveSubkey("krysh:prelogin-fake:v1", "nobody")
	d2 := tm.DeriveSubkey("krysh:prelogin-fake:v1", "nobody")
	d3 := tm.DeriveSubkey("krysh:prelogin-fake:v1", "other")
	if d1 != d2 {
		t.Fatal("DeriveSubkey must be deterministic")
	}
	if d1 == d3 {
		t.Fatal("DeriveSubkey must vary by input")
	}
}
