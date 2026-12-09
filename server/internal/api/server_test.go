package api

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"krysh-server/internal/auth"
	"krysh-server/internal/store"
)

func doJSON(t *testing.T, client *http.Client, method, url, token string, body any) *http.Response {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode body: %v", err)
		}
	}
	req, err := http.NewRequest(method, url, &buf)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("http %s %s: %v", method, url, err)
	}
	return resp
}

func TestEndToEndSyncAndSSE(t *testing.T) {
	st, err := store.OpenFileStore(t.TempDir())
	if err != nil {
		t.Fatalf("OpenFileStore: %v", err)
	}
	tm := auth.NewTokenManager("test-secret-32-bytes-minimum-len", time.Hour)
	srv := NewServer(st, tm, Config{AllowRegister: true})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	client := ts.Client()
	authHash := strings.Repeat("ab", 32)
	vaultID := "0193f1a2-0000-7000-8000-000000000099"

	// 1. Register
	regResp := doJSON(t, client, "POST", ts.URL+"/v1/auth/register", "", map[string]any{
		"username":      "bob",
		"auth_hash_hex": authHash,
		"device_id":     "win-1",
	})
	if regResp.StatusCode != http.StatusCreated {
		t.Fatalf("register status=%d", regResp.StatusCode)
	}
	var regBody map[string]string
	_ = json.NewDecoder(regResp.Body).Decode(&regBody)
	_ = regResp.Body.Close()
	token := regBody["token"]
	if token == "" {
		t.Fatal("empty token")
	}

	// 2. Upload header
	hdrResp := doJSON(t, client, "PUT", ts.URL+"/v1/vault/header", token, map[string]any{
		"vault_id":    vaultID,
		"header_json": json.RawMessage(`{"header_version":1,"vault_id":"` + vaultID + `","salt_b64":"c2FsdA==","kdf":{"algorithm":"argon2id13","opslimit":2,"memlimit":67108864}}`),
	})
	_ = hdrResp.Body.Close()
	if hdrResp.StatusCode != http.StatusOK {
		t.Fatalf("put header status=%d", hdrResp.StatusCode)
	}

	// 3. Connect SSE listener before push
	sseReq, _ := http.NewRequest("GET", ts.URL+"/v1/sync/events?vault_id="+vaultID, nil)
	sseReq.Header.Set("Authorization", "Bearer "+token)
	sseResp, err := client.Do(sseReq)
	if err != nil {
		t.Fatalf("sse connect: %v", err)
	}
	defer func() { _ = sseResp.Body.Close() }()
	reader := bufio.NewReader(sseResp.Body)
	line1, _ := reader.ReadString('\n')
	if !strings.Contains(line1, "ready") {
		t.Fatalf("expected ready event, got %q", line1)
	}
	_, _ = reader.ReadString('\n')
	_, _ = reader.ReadString('\n')

	// 4. Push ciphertext record (triggers SSE sync event)
	pushResp := doJSON(t, client, "POST", ts.URL+"/v1/sync/push", token, map[string]any{
		"vault_id": vaultID,
		"records": []store.SyncRecord{
			{
				ID:            "host-1",
				VaultID:       vaultID,
				EntityType:    "host",
				SchemaVersion: 1,
				Version:       1,
				BaseVersion:   0,
				UpdatedAtMs:   1733730000000,
				KeyVersion:    1,
				NonceB64:      "bm9uY2U=",
				CiphertextB64: "Y2lwaGVy",
			},
		},
	})
	_ = pushResp.Body.Close()
	if pushResp.StatusCode != http.StatusOK {
		t.Fatalf("push status=%d", pushResp.StatusCode)
	}

	evLine, _ := reader.ReadString('\n')
	if !strings.Contains(evLine, "event: sync") {
		t.Fatalf("expected sync SSE event, got %q", evLine)
	}

	// 5. Pull from cursor 0
	pullResp := doJSON(t, client, "POST", ts.URL+"/v1/sync/pull", token, map[string]any{
		"vault_id": vaultID,
		"cursor":   "0",
	})
	var pullOut store.PullOutcome
	_ = json.NewDecoder(pullResp.Body).Decode(&pullOut)
	_ = pullResp.Body.Close()
	if len(pullOut.Records) != 1 || pullOut.NextCursor != "1" {
		t.Fatalf("unexpected pullOut: %+v", pullOut)
	}
}

func TestSecurityPreloginIDORAndRateLimit(t *testing.T) {
	st, err := store.OpenFileStore(t.TempDir())
	if err != nil {
		t.Fatalf("OpenFileStore: %v", err)
	}
	tm := auth.NewTokenManager("test-secret-32-bytes-minimum-len", time.Hour)
	srv := NewServer(st, tm, Config{AllowRegister: true})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	client := ts.Client()

	vaultA := "0193f1a2-0000-7000-8000-0000000000a1"
	hdrJSON := `{
		"header_version":1,
		"vault_id":"` + vaultA + `",
		"key_version":1,
		"salt_b64":"AQIDBAUGBwgJCgsMDQ4PEA==",
		"kdf":{"algorithm":"argon2id13","opslimit":2,"memlimit":67108864},
		"wrapped_vdk_mk":{"nonce_b64":"bm9uY2Ux","ciphertext_b64":"Y2lwaGVyMQ=="},
		"wrapped_vdk_recovery":{"nonce_b64":"bm9uY2Uy","ciphertext_b64":"Y2lwaGVyMg=="}
	}`

	// Register alice with header inline (supports second-device prelogin bootstrap)
	regA := doJSON(t, client, "POST", ts.URL+"/v1/auth/register", "", map[string]any{
		"username":      "alice",
		"auth_hash_hex": strings.Repeat("aa", 32),
		"device_id":     "win-a",
		"vault_id":      vaultA,
		"header_json":   json.RawMessage(hdrJSON),
	})
	var aliceRegBody map[string]string
	_ = json.NewDecoder(regA.Body).Decode(&aliceRegBody)
	_ = regA.Body.Close()
	if regA.StatusCode != http.StatusCreated {
		t.Fatalf("register alice status=%d", regA.StatusCode)
	}

	// Prelogin returns minimal KDF params only (no wrapped_vdk_* blobs)
	preResp := doJSON(t, client, "POST", ts.URL+"/v1/auth/prelogin", "", map[string]any{
		"username": "alice",
	})
	var preObj map[string]any
	_ = json.NewDecoder(preResp.Body).Decode(&preObj)
	_ = preResp.Body.Close()
	if preResp.StatusCode != http.StatusOK || preObj["vault_id"] != vaultA {
		t.Fatalf("prelogin status=%d obj=%v", preResp.StatusCode, preObj)
	}
	if _, leaked := preObj["wrapped_vdk_mk"]; leaked {
		t.Fatal("prelogin must not leak wrapped_vdk_mk")
	}
	if _, leaked := preObj["wrapped_vdk_recovery"]; leaked {
		t.Fatal("prelogin must not leak wrapped_vdk_recovery")
	}

	// Unknown username also returns 200 with deterministic fake KDF params (anti-enumeration)
	preUnknown1 := doJSON(t, client, "POST", ts.URL+"/v1/auth/prelogin", "", map[string]any{
		"username": "nonexistent_user",
	})
	var unknownObj1 map[string]any
	_ = json.NewDecoder(preUnknown1.Body).Decode(&unknownObj1)
	_ = preUnknown1.Body.Close()
	preUnknown2 := doJSON(t, client, "POST", ts.URL+"/v1/auth/prelogin", "", map[string]any{
		"username": "nonexistent_user",
	})
	var unknownObj2 map[string]any
	_ = json.NewDecoder(preUnknown2.Body).Decode(&unknownObj2)
	_ = preUnknown2.Body.Close()
	if preUnknown1.StatusCode != http.StatusOK || unknownObj1["vault_id"] != unknownObj2["vault_id"] ||
		unknownObj1["salt_b64"] != unknownObj2["salt_b64"] {
		t.Fatalf("expected deterministic 200 fake prelogin response, got %v / %v", unknownObj1, unknownObj2)
	}

	// Authenticated GET /v1/vault/header still returns the full header including wrapped_vdk_mk
	hdrReq, _ := http.NewRequest("GET", ts.URL+"/v1/vault/header?vault_id="+vaultA, nil)
	hdrReq.Header.Set("Authorization", "Bearer "+aliceRegBody["token"])
	hdrResp, err := client.Do(hdrReq)
	if err != nil {
		t.Fatalf("get header err: %v", err)
	}
	var fullHdr map[string]any
	_ = json.NewDecoder(hdrResp.Body).Decode(&fullHdr)
	_ = hdrResp.Body.Close()
	if hdrResp.StatusCode != http.StatusOK || fullHdr["wrapped_vdk_mk"] == nil {
		t.Fatalf("expected full header with wrapped_vdk_mk, got status=%d obj=%v", hdrResp.StatusCode, fullHdr)
	}

	// Register eve and verify eve cannot subscribe to alice's SSE vault stream (403 IDOR check)
	regE := doJSON(t, client, "POST", ts.URL+"/v1/auth/register", "", map[string]any{
		"username":      "eve",
		"auth_hash_hex": strings.Repeat("ee", 32),
		"device_id":     "win-e",
	})
	var eveBody map[string]string
	_ = json.NewDecoder(regE.Body).Decode(&eveBody)
	_ = regE.Body.Close()
	eveTok := eveBody["token"]

	sseReq, _ := http.NewRequest("GET", ts.URL+"/v1/sync/events?vault_id="+vaultA, nil)
	sseReq.Header.Set("Authorization", "Bearer "+eveTok)
	sseResp, err := client.Do(sseReq)
	if err != nil {
		t.Fatalf("eve sse request err: %v", err)
	}
	_ = sseResp.Body.Close()
	if sseResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-user SSE subscription, got %d", sseResp.StatusCode)
	}

	// Verify login rate limiting returns 429 after 12 attempts for same username
	got429 := false
	for i := 0; i < 15; i++ {
		r := doJSON(t, client, "POST", ts.URL+"/v1/auth/login", "", map[string]any{
			"username":      "alice",
			"auth_hash_hex": strings.Repeat("00", 32),
			"device_id":     "attacker",
		})
		_ = r.Body.Close()
		if r.StatusCode == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("expected 429 Too Many Requests on repeated login failures")
	}
}

func TestTrustedProxiesSpoofPreventionAndAuthBodyLimit(t *testing.T) {
	// 1. Without TrustedProxies, spoofing X-Real-IP must NOT bypass IP rate limit.
	st1, _ := store.OpenFileStore(t.TempDir())
	tm1 := auth.NewTokenManager("test-secret-32-bytes-minimum-len", time.Hour)
	srv1 := NewServer(st1, tm1, Config{AllowRegister: true})
	ts1 := httptest.NewServer(srv1.Handler())
	defer ts1.Close()

	got429 := false
	for i := 0; i < 25; i++ {
		req, _ := http.NewRequest("POST", ts1.URL+"/v1/auth/prelogin", strings.NewReader(`{"username":"nobody"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Real-IP", "203.0.113."+string(rune('1'+i%9)))
		resp, err := ts1.Client().Do(req)
		if err != nil {
			t.Fatalf("req err: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("spoofed X-Real-IP bypassed IP rate limit when TrustedProxies is empty")
	}

	// Oversized auth request (> 64 KiB) must return 413 Request Entity Too Large
	bigPayload := `{"username":"` + strings.Repeat("a", 70*1024) + `"}`
	bigReq, _ := http.NewRequest("POST", ts1.URL+"/v1/auth/prelogin", strings.NewReader(bigPayload))
	bigReq.Header.Set("Content-Type", "application/json")
	bigResp, err := ts1.Client().Do(bigReq)
	if err != nil {
		t.Fatalf("bigReq err: %v", err)
	}
	_ = bigResp.Body.Close()
	if bigResp.StatusCode != http.StatusRequestEntityTooLarge && bigResp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 413 (or 429 if rate-limited), got %d", bigResp.StatusCode)
	}

	// 2. With TrustedProxies including 127.0.0.1/32, distinct X-Real-IP values get separate buckets.
	st2, _ := store.OpenFileStore(t.TempDir())
	tm2 := auth.NewTokenManager("test-secret-32-bytes-minimum-len", time.Hour)
	srv2 := NewServer(st2, tm2, Config{
		AllowRegister:  true,
		TrustedProxies: []string{"127.0.0.1/32", "::1/128"},
	})
	ts2 := httptest.NewServer(srv2.Handler())
	defer ts2.Close()

	for i := 0; i < 25; i++ {
		req, _ := http.NewRequest("POST", ts2.URL+"/v1/auth/prelogin", strings.NewReader(`{"username":"user_x"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Real-IP", "198.51.100."+string(rune('1'+i%5)))
		resp, err := ts2.Client().Do(req)
		if err != nil {
			t.Fatalf("trusted proxy req err: %v", err)
		}
		_ = resp.Body.Close()
		// 5 distinct IPs * 5 attempts each <= 20/IP, though user limit is 12/min so user limit triggers after 12.
		if i < 12 && resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 under trusted proxy for distinct IP at i=%d, got %d", i, resp.StatusCode)
		}
	}
}

func TestGracefulShutdownClosesSSE(t *testing.T) {
	st, _ := store.OpenFileStore(t.TempDir())
	tm := auth.NewTokenManager("test-secret-32-bytes-minimum-len", time.Hour)
	srv := NewServer(st, tm, Config{AllowRegister: true})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	client := ts.Client()
	reg := doJSON(t, client, "POST", ts.URL+"/v1/auth/register", "", map[string]any{
		"username":      "sseuser",
		"auth_hash_hex": strings.Repeat("cc", 32),
		"device_id":     "dev-1",
	})
	var regBody map[string]string
	_ = json.NewDecoder(reg.Body).Decode(&regBody)
	_ = reg.Body.Close()

	vaultID := "0193f1a2-0000-7000-8000-0000000000b1"
	hdr := doJSON(t, client, "PUT", ts.URL+"/v1/vault/header", regBody["token"], map[string]any{
		"vault_id":    vaultID,
		"header_json": json.RawMessage(`{"header_version":1,"vault_id":"` + vaultID + `","salt_b64":"c2FsdA==","kdf":{"algorithm":"argon2id13","opslimit":2,"memlimit":67108864}}`),
	})
	if hdr.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 saving header, got %d", hdr.StatusCode)
	}
	_ = hdr.Body.Close()

	sseReq, _ := http.NewRequest("GET", ts.URL+"/v1/sync/events?vault_id="+vaultID, nil)
	sseReq.Header.Set("Authorization", "Bearer "+regBody["token"])
	sseResp, err := client.Do(sseReq)
	if err != nil {
		t.Fatalf("sse connect err: %v", err)
	}
	defer func() { _ = sseResp.Body.Close() }()

	reader := bufio.NewReader(sseResp.Body)
	if line, err := reader.ReadString('\n'); err != nil || !strings.Contains(line, "ready") {
		t.Fatalf("expected ready event, got %q err=%v", line, err)
	}

	done := make(chan error, 1)
	go func() {
		for {
			_, err := reader.ReadString('\n')
			if err != nil {
				done <- err
				return
			}
		}
	}()

	srv.Close()
	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("SSE stream did not exit promptly after srv.Close()")
	}
}

func TestFakePreloginUUIDv7PrefixAtomicRegisterAndHeaderValidation(t *testing.T) {
	st, _ := store.OpenFileStore(t.TempDir())
	tm := auth.NewTokenManager("test-secret-32-bytes-minimum-len", time.Hour)
	srv := NewServer(st, tm, Config{AllowRegister: true, DisableRateLimit: true})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	client := ts.Client()

	// 1. Fake prelogin vault_id must start with 0x01 (2024-2026 UUIDv7 ms timestamp)
	preResp := doJSON(t, client, "POST", ts.URL+"/v1/auth/prelogin", "", map[string]any{
		"username": "ghost_user_xyz",
	})
	var preObj map[string]any
	_ = json.NewDecoder(preResp.Body).Decode(&preObj)
	_ = preResp.Body.Close()
	vid, _ := preObj["vault_id"].(string)
	if !strings.HasPrefix(vid, "01") {
		t.Fatalf("expected fake prelogin vault_id UUIDv7 timestamp prefix 01..., got %q", vid)
	}

	// 2. Register owner1 with vault1
	vault1 := "0193f1a2-0000-7000-8000-0000000000c1"
	reg1 := doJSON(t, client, "POST", ts.URL+"/v1/auth/register", "", map[string]any{
		"username":      "owner1",
		"auth_hash_hex": strings.Repeat("11", 32),
		"vault_id":      vault1,
		"header_json":   json.RawMessage(`{"vault_id":"` + vault1 + `","salt_b64":"c2FsdA==","kdf":{"algorithm":"argon2id13"}}`),
	})
	_ = reg1.Body.Close()
	if reg1.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for owner1, got %d", reg1.StatusCode)
	}

	// 3. Atomic register: owner2 attempting to claim vault1 must fail AND NOT leave an orphan user
	reg2 := doJSON(t, client, "POST", ts.URL+"/v1/auth/register", "", map[string]any{
		"username":      "owner2",
		"auth_hash_hex": strings.Repeat("22", 32),
		"vault_id":      vault1,
		"header_json":   json.RawMessage(`{"vault_id":"` + vault1 + `","salt_b64":"c2FsdA==","kdf":{"algorithm":"argon2id13"}}`),
	})
	_ = reg2.Body.Close()
	if reg2.StatusCode == http.StatusCreated {
		t.Fatalf("expected registration with another user's vault_id to fail")
	}
	// owner2 should still be able to register cleanly with its own vault_id
	vault2 := "0193f1a2-0000-7000-8000-0000000000c2"
	reg2Retry := doJSON(t, client, "POST", ts.URL+"/v1/auth/register", "", map[string]any{
		"username":      "owner2",
		"auth_hash_hex": strings.Repeat("22", 32),
		"vault_id":      vault2,
		"header_json":   json.RawMessage(`{"vault_id":"` + vault2 + `","salt_b64":"c2FsdA==","kdf":{"algorithm":"argon2id13"}}`),
	})
	var r2Body map[string]string
	_ = json.NewDecoder(reg2Retry.Body).Decode(&r2Body)
	_ = reg2Retry.Body.Close()
	if reg2Retry.StatusCode != http.StatusCreated {
		t.Fatalf("expected owner2 retry to succeed (no orphan user), got %d", reg2Retry.StatusCode)
	}

	// 4. PUT /v1/vault/header with header_json: null must return 400
	badHdr := doJSON(t, client, "PUT", ts.URL+"/v1/vault/header", r2Body["token"], map[string]any{
		"vault_id":    vault2,
		"header_json": nil,
	})
	_ = badHdr.Body.Close()
	if badHdr.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for header_json: null, got %d", badHdr.StatusCode)
	}
}
