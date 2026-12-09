package store

import (
	"encoding/json"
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
	pull, err := st2.PullRecords("alice", vaultID, "0")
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
	pullAfterBad, _ := st2.PullRecords("alice", vaultID, "0")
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
