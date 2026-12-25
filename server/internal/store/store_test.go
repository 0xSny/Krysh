package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestFileStorePersistenceAndCAS(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenFileStore(dir)
	if err != nil {
		t.Fatalf("OpenFileStore: %v", err)
	}

	if err := st.CreateUser(User{Username: "alice", PasswordSalt: "aa", PasswordHash: "bb"}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	vaultID := "0193f1a2-0000-7000-8000-000000000001"
	if err := st.PutVaultHeader("alice", vaultID, json.RawMessage(`{"header_version":1}`)); err != nil {
		t.Fatalf("PutVaultHeader: %v", err)
	}

	push1, err := st.PushRecords("alice", vaultID, []SyncRecord{
		{
			ID:            "rec-1",
			VaultID:       vaultID,
			EntityType:    "host",
			SchemaVersion: 1,
			Version:       1,
			BaseVersion:   0,
			UpdatedAtMs:   1000,
			KeyVersion:    1,
			NonceB64:      "bm9uY2U=",
			CiphertextB64: "Y2lwaGVy",
		},
	})
	if err != nil {
		t.Fatalf("PushRecords 1: %v", err)
	}
	if len(push1.AcceptedIDs) != 1 || len(push1.Conflicts) != 0 {
		t.Fatalf("unexpected push1 outcome: %+v", push1)
	}

	// Conflicting base_version=0 when server already at version=1
	pushConflict, err := st.PushRecords("alice", vaultID, []SyncRecord{
		{
			ID:            "rec-1",
			VaultID:       vaultID,
			EntityType:    "host",
			SchemaVersion: 1,
			Version:       2,
			BaseVersion:   0,
			UpdatedAtMs:   1005,
			KeyVersion:    1,
			NonceB64:      "bm9uY2Uy",
			CiphertextB64: "Y2lwaGVyMg==",
		},
	})
	if err != nil {
		t.Fatalf("PushRecords conflict: %v", err)
	}
	if len(pushConflict.Conflicts) != 1 || pushConflict.Conflicts[0].ServerRecord.Version != 1 {
		t.Fatalf("expected conflict with server version 1, got %+v", pushConflict)
	}

	// Re-open store from disk to verify persistence
	st2, err := OpenFileStore(dir)
	if err != nil {
		t.Fatalf("reopen FileStore: %v", err)
	}
	pull, err := st2.PullRecords("alice", vaultID, "0", 0)
	if err != nil {
		t.Fatalf("PullRecords: %v", err)
	}
	if len(pull.Records) != 1 || pull.Records[0].ID != "rec-1" {
		t.Fatalf("unexpected pulled records after restart: %+v", pull)
	}

	// Verify PushRecords rejects invalid batch atomically without mutating prior records
	_, err = st2.PushRecords("alice", vaultID, []SyncRecord{
		{
			ID:            "rec-2",
			VaultID:       vaultID,
			EntityType:    "host",
			SchemaVersion: 1,
			Version:       1,
			BaseVersion:   0,
			UpdatedAtMs:   2000,
			KeyVersion:    1,
			NonceB64:      "bm9uY2U=",
			CiphertextB64: "Y2lwaGVy",
		},
		{
			ID:      "",
			VaultID: vaultID,
		},
	})
	if err == nil {
		t.Fatal("expected error for invalid record in batch")
	}
	pullAfterBad, _ := st2.PullRecords("alice", vaultID, "0", 0)
	if len(pullAfterBad.Records) != 1 {
		t.Fatalf("expected atomic rejection, got %d records", len(pullAfterBad.Records))
	}

	// Verify deterministic GetVaultHeader with empty vaultID
	vaultID2 := "0193f1a2-0000-7000-8000-000000000000"
	_ = st2.PutVaultHeader("alice", vaultID2, json.RawMessage(`{"header_version":1,"v":2}`))
	for i := 0; i < 5; i++ {
		hdr, err := st2.GetVaultHeader("alice", "")
		if err != nil || string(hdr) != `{"header_version":1,"v":2}` {
			t.Fatalf("expected deterministic lexicographically first header, got %s err=%v", string(hdr), err)
		}
	}
}

func mkRec(vaultID, id string, version, base uint64) SyncRecord {
	return SyncRecord{
		ID: id, VaultID: vaultID, EntityType: "host", SchemaVersion: 1,
		Version: version, BaseVersion: base, KeyVersion: 1,
		NonceB64: "bm9uY2U=", CiphertextB64: "Y2lwaGVy",
	}
}

func TestPullPaginationWalksAllRecordsInOrder(t *testing.T) {
	st, err := OpenFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	vaultID := "0193f1a2-0000-7000-8000-000000000010"
	var batch []SyncRecord
	for i := 0; i < 25; i++ {
		batch = append(batch, mkRec(vaultID, fmt.Sprintf("r-%02d", i), 1, 0))
	}
	if _, err := st.PushRecords("alice", vaultID, batch); err != nil {
		t.Fatal(err)
	}
	// Update one record so its sequence moves to the end.
	if _, err := st.PushRecords("alice", vaultID, []SyncRecord{mkRec(vaultID, "r-03", 2, 1)}); err != nil {
		t.Fatal(err)
	}

	cursor, pages := "0", 0
	var got []string
	for {
		page, err := st.PullRecords("alice", vaultID, cursor, 10)
		if err != nil {
			t.Fatal(err)
		}
		pages++
		if len(page.Records) > 10 {
			t.Fatalf("page exceeded limit: %d", len(page.Records))
		}
		for _, r := range page.Records {
			got = append(got, r.ID)
		}
		cursor = page.NextCursor
		if !page.HasMore {
			break
		}
		if pages > 10 {
			t.Fatal("pagination did not terminate")
		}
	}
	if pages != 3 || len(got) != 25 || got[len(got)-1] != "r-03" || cursor != "26" {
		t.Fatalf("pages=%d got=%v cursor=%s", pages, got, cursor)
	}
	seen := map[string]bool{}
	for _, id := range got {
		if seen[id] {
			t.Fatalf("record %s returned twice", id)
		}
		seen[id] = true
	}
}

func TestLegacySnapshotIsMigratedToPerVaultFiles(t *testing.T) {
	dir := t.TempDir()
	vaultID := "0193f1a2-0000-7000-8000-000000000020"
	legacy := map[string]any{
		"users": map[string]any{
			"alice": map[string]any{"username": "alice", "password_salt_hex": "aa", "password_hash_hex": "bb"},
		},
		"vaults": map[string]any{
			vaultID: map[string]any{
				"vault_id": vaultID, "owner": "alice", "last_seq": 1,
				"header_json": map[string]any{"salt_b64": "c2FsdA=="},
				"records": map[string]any{"r1": map[string]any{
					"id": "r1", "vault_id": vaultID, "entity_type": "host", "version": 1,
					"nonce_b64": "bm9uY2U=", "ciphertext_b64": "Y2lwaGVy", "server_seq": 1,
				}},
			},
		},
	}
	raw, _ := json.Marshal(legacy)
	if err := os.WriteFile(filepath.Join(dir, legacyStateFile), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	st, err := OpenFileStore(dir)
	if err != nil {
		t.Fatalf("open with legacy state: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, legacyStateFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("legacy state file should be renamed after migration")
	}
	if _, err := os.Stat(filepath.Join(dir, legacyStateFile+".migrated")); err != nil {
		t.Fatalf("expected migrated backup: %v", err)
	}
	for _, s := range []*FileStore{st, mustOpen(t, dir)} {
		if u, err := s.GetUser("alice"); err != nil || u.PasswordHash != "bb" {
			t.Fatalf("user not migrated: %+v %v", u, err)
		}
		pull, err := s.PullRecords("alice", vaultID, "0", 0)
		if err != nil || len(pull.Records) != 1 || pull.NextCursor != "1" {
			t.Fatalf("records not migrated: %+v %v", pull, err)
		}
		if hdr, err := s.GetVaultHeader("alice", ""); err != nil || headerSalt(hdr) != "c2FsdA==" {
			t.Fatalf("header not migrated: %s %v", hdr, err)
		}
	}
}

func mustOpen(t *testing.T, dir string) *FileStore {
	t.Helper()
	st, err := OpenFileStore(dir)
	if err != nil {
		t.Fatalf("OpenFileStore: %v", err)
	}
	return st
}

func TestPutVaultHeaderRejectsKeyChangeAndSkipsNoop(t *testing.T) {
	dir := t.TempDir()
	st := mustOpen(t, dir)
	vaultID := "0193f1a2-0000-7000-8000-000000000030"
	if err := st.PutVaultHeader("alice", vaultID, json.RawMessage(`{"salt_b64":"QQ==","kdf":{"a":1}}`)); err != nil {
		t.Fatal(err)
	}
	// Same content with different formatting / key order is accepted as a no-op.
	if err := st.PutVaultHeader("alice", vaultID, json.RawMessage(`{ "kdf":{"a":1}, "salt_b64":"QQ==" }`)); err != nil {
		t.Fatalf("equivalent header rejected: %v", err)
	}
	// A different salt means a different master password: must go through ChangeUserAuth.
	if err := st.PutVaultHeader("alice", vaultID, json.RawMessage(`{"salt_b64":"Qg==","kdf":{"a":1}}`)); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict, got %v", err)
	}
	if err := st.PutVaultHeader("bob", vaultID, json.RawMessage(`{"salt_b64":"QQ=="}`)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for foreign vault, got %v", err)
	}
}

func TestChangeUserAuthIsAtomicAndJournaled(t *testing.T) {
	dir := t.TempDir()
	st := mustOpen(t, dir)
	vaultID := "0193f1a2-0000-7000-8000-000000000040"
	if err := st.CreateUserWithHeader(User{Username: "alice", PasswordSalt: "s0", PasswordHash: "h0"},
		vaultID, json.RawMessage(`{"salt_b64":"b2xk"}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ChangeUserAuth("alice", "stale", "s1", "h1", vaultID, json.RawMessage(`{"salt_b64":"bmV3"}`)); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict for stale expected hash, got %v", err)
	}
	epoch, err := st.ChangeUserAuth("alice", "h0", "s1", "h1", vaultID, json.RawMessage(`{"salt_b64":"bmV3"}`))
	if err != nil || epoch != 1 {
		t.Fatalf("ChangeUserAuth: epoch=%d err=%v", epoch, err)
	}
	re := mustOpen(t, dir)
	u, _ := re.GetUser("alice")
	hdr, _ := re.GetVaultHeader("alice", vaultID)
	if u.PasswordHash != "h1" || u.AuthEpoch != 1 || u.PendingVaultID != "" || headerSalt(hdr) != "bmV3" {
		t.Fatalf("change not persisted: user=%+v header=%s", u, hdr)
	}

	// Simulate a crash after the journaled user write but before the vault write.
	journaled := *u
	journaled.PasswordHash, journaled.AuthEpoch = "h2", 2
	journaled.PendingVaultID, journaled.PendingHeader = vaultID, json.RawMessage(`{"salt_b64":"bmV3ZXI="}`)
	if err := writeJSONAtomic(re.userPath("alice"), &journaled); err != nil {
		t.Fatal(err)
	}
	recovered := mustOpen(t, dir)
	u2, _ := recovered.GetUser("alice")
	hdr2, _ := recovered.GetVaultHeader("alice", vaultID)
	if u2.PasswordHash != "h2" || u2.PendingVaultID != "" || headerSalt(hdr2) != "bmV3ZXI=" {
		t.Fatalf("journal not completed on open: user=%+v header=%s", u2, hdr2)
	}
}

func TestConcurrentPushesToDifferentVaults(t *testing.T) {
	st := mustOpen(t, t.TempDir())
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for v := 0; v < 8; v++ {
		wg.Add(1)
		go func(v int) {
			defer wg.Done()
			vaultID := fmt.Sprintf("0193f1a2-0000-7000-8000-0000000001%02d", v)
			owner := fmt.Sprintf("user-%d", v)
			for i := 0; i < 20; i++ {
				if _, err := st.PushRecords(owner, vaultID, []SyncRecord{mkRec(vaultID, fmt.Sprintf("r%d", i), 1, 0)}); err != nil {
					errs <- err
					return
				}
			}
		}(v)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	for v := 0; v < 8; v++ {
		vaultID := fmt.Sprintf("0193f1a2-0000-7000-8000-0000000001%02d", v)
		pull, err := st.PullRecords(fmt.Sprintf("user-%d", v), vaultID, "0", MaxPullLimit)
		if err != nil || len(pull.Records) != 20 || pull.HasMore {
			t.Fatalf("vault %d: %d records err=%v", v, len(pull.Records), err)
		}
	}
}
