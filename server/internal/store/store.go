package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"time"
)

var (
	ErrNotFound      = errors.New("not found")
	ErrAlreadyExists = errors.New("already exists")
	ErrInvalidInput  = errors.New("invalid input")
)

type User struct {
	Username     string `json:"username"`
	PasswordSalt string `json:"password_salt_hex"`
	PasswordHash string `json:"password_hash_hex"`
	CreatedAtMs  int64  `json:"created_at_ms"`
}

type SyncRecord struct {
	ID            string  `json:"id"`
	VaultID       string  `json:"vault_id"`
	EntityType    string  `json:"entity_type"`
	SchemaVersion uint32  `json:"schema_version"`
	Version       uint64  `json:"version"`
	BaseVersion   uint64  `json:"base_version"`
	UpdatedAtMs   int64   `json:"updated_at_ms"`
	DeletedAtMs   *int64  `json:"deleted_at_ms"`
	KeyVersion    uint32  `json:"key_version"`
	NonceB64      string  `json:"nonce_b64"`
	CiphertextB64 string  `json:"ciphertext_b64"`
	ServerSeq     uint64  `json:"server_seq,omitempty"`
}

type ConflictItem struct {
	ID           string     `json:"id"`
	ServerRecord SyncRecord `json:"server_record"`
}

type PushOutcome struct {
	AcceptedIDs []string       `json:"accepted_ids"`
	Conflicts   []ConflictItem `json:"conflicts"`
	NewCursor   string         `json:"new_cursor"`
	Mutated     bool           `json:"-"`
}

type PullOutcome struct {
	NextCursor string       `json:"next_cursor"`
	Records    []SyncRecord `json:"records"`
}

type VaultData struct {
	VaultID    string                `json:"vault_id"`
	Owner      string                `json:"owner"`
	HeaderJSON json.RawMessage       `json:"header_json,omitempty"`
	LastSeq    uint64                `json:"last_seq"`
	Records    map[string]SyncRecord `json:"records"`
}

type persistedState struct {
	Users  map[string]*User     `json:"users"`
	Vaults map[string]*VaultData `json:"vaults"`
}

// FileStore provides concurrency-safe in-memory indexing backed by atomic JSON snapshots.
type FileStore struct {
	mu       sync.RWMutex
	filePath string
	state    persistedState
}

func OpenFileStore(dataDir string) (*FileStore, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	fp := filepath.Join(dataDir, "krysh_state.json")
	fs := &FileStore{
		filePath: fp,
		state: persistedState{
			Users:  make(map[string]*User),
			Vaults: make(map[string]*VaultData),
		},
	}

	raw, err := os.ReadFile(fp)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fs, nil
		}
		return nil, err
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &fs.state); err != nil {
			return nil, err
		}
		if fs.state.Users == nil {
			fs.state.Users = make(map[string]*User)
		}
		if fs.state.Vaults == nil {
			fs.state.Vaults = make(map[string]*VaultData)
		}
		for _, v := range fs.state.Vaults {
			if v.Records == nil {
				v.Records = make(map[string]SyncRecord)
			}
		}
	}
	return fs, nil
}

func (s *FileStore) saveLocked() error {
	payload, err := json.Marshal(s.state)
	if err != nil {
		return err
	}
	tmpPath := s.filePath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(payload); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, s.filePath)
}

func (s *FileStore) CreateUser(user User) error {
	return s.CreateUserWithHeader(user, "", nil)
}

func (s *FileStore) CreateUserWithHeader(user User, vaultID string, headerJSON json.RawMessage) error {
	if user.Username == "" || user.PasswordHash == "" {
		return ErrInvalidInput
	}
	if vaultID != "" && len(headerJSON) == 0 {
		return ErrInvalidInput
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.state.Users[user.Username]; exists {
		return ErrAlreadyExists
	}

	var prevHeader json.RawMessage
	createdVault := false
	var targetVault *VaultData
	if vaultID != "" {
		v, ok := s.state.Vaults[vaultID]
		if ok {
			if v.Owner != user.Username {
				return ErrInvalidInput
			}
			targetVault = v
			if len(v.HeaderJSON) > 0 {
				prevHeader = make([]byte, len(v.HeaderJSON))
				copy(prevHeader, v.HeaderJSON)
			}
		} else {
			targetVault = &VaultData{
				VaultID: vaultID,
				Owner:   user.Username,
				Records: make(map[string]SyncRecord),
			}
			s.state.Vaults[vaultID] = targetVault
			createdVault = true
		}
		cp := make([]byte, len(headerJSON))
		copy(cp, headerJSON)
		targetVault.HeaderJSON = cp
	}

	if user.CreatedAtMs == 0 {
		user.CreatedAtMs = time.Now().UnixMilli()
	}
	copyUser := user
	s.state.Users[user.Username] = &copyUser
	if err := s.saveLocked(); err != nil {
		delete(s.state.Users, user.Username)
		if createdVault {
			delete(s.state.Vaults, vaultID)
		} else if targetVault != nil {
			targetVault.HeaderJSON = prevHeader
		}
		return err
	}
	return nil
}

func (s *FileStore) GetUser(username string) (*User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.state.Users[username]
	if !ok {
		return nil, ErrNotFound
	}
	copyUser := *u
	return &copyUser, nil
}

func (s *FileStore) PutVaultHeader(owner, vaultID string, headerJSON json.RawMessage) error {
	if owner == "" || vaultID == "" || len(headerJSON) == 0 {
		return ErrInvalidInput
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.state.Vaults[vaultID]
	var prevHeader json.RawMessage
	createdVault := false
	if !ok {
		v = &VaultData{
			VaultID: vaultID,
			Owner:   owner,
			Records: make(map[string]SyncRecord),
		}
		s.state.Vaults[vaultID] = v
		createdVault = true
	} else if v.Owner != owner {
		return ErrNotFound
	} else if len(v.HeaderJSON) > 0 {
		prevHeader = make([]byte, len(v.HeaderJSON))
		copy(prevHeader, v.HeaderJSON)
	}
	cp := make([]byte, len(headerJSON))
	copy(cp, headerJSON)
	v.HeaderJSON = cp
	if err := s.saveLocked(); err != nil {
		if createdVault {
			delete(s.state.Vaults, vaultID)
		} else {
			v.HeaderJSON = prevHeader
		}
		return err
	}
	return nil
}

func (s *FileStore) VerifyVaultOwner(owner, vaultID string) bool {
	if owner == "" || vaultID == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.state.Vaults[vaultID]
	return ok && v.Owner == owner
}

func (s *FileStore) GetVaultHeader(owner, vaultID string) (json.RawMessage, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var target *VaultData
	if vaultID != "" {
		v, ok := s.state.Vaults[vaultID]
		if ok && v.Owner == owner {
			target = v
		}
	} else {
		var candidateIDs []string
		for id, v := range s.state.Vaults {
			if v.Owner == owner && len(v.HeaderJSON) > 0 {
				candidateIDs = append(candidateIDs, id)
			}
		}
		sort.Strings(candidateIDs)
		if len(candidateIDs) > 0 {
			target = s.state.Vaults[candidateIDs[0]]
		}
	}
	if target == nil || len(target.HeaderJSON) == 0 {
		return nil, ErrNotFound
	}
	cp := make([]byte, len(target.HeaderJSON))
	copy(cp, target.HeaderJSON)
	return cp, nil
}

func (s *FileStore) PullRecords(owner, vaultID, cursor string) (PullOutcome, error) {
	if owner == "" || vaultID == "" {
		return PullOutcome{}, ErrInvalidInput
	}
	var sinceSeq uint64
	if cursor != "" {
		parsed, err := strconv.ParseUint(cursor, 10, 64)
		if err != nil {
			return PullOutcome{}, ErrInvalidInput
		}
		sinceSeq = parsed
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.state.Vaults[vaultID]
	if !ok {
		return PullOutcome{NextCursor: "0", Records: []SyncRecord{}}, nil
	}
	if v.Owner != owner {
		return PullOutcome{}, ErrNotFound
	}

	var matched []SyncRecord
	for _, rec := range v.Records {
		if rec.ServerSeq > sinceSeq {
			matched = append(matched, rec)
		}
	}
	sort.Slice(matched, func(i, j int) bool {
		return matched[i].ServerSeq < matched[j].ServerSeq
	})
	if matched == nil {
		matched = []SyncRecord{}
	}
	return PullOutcome{
		NextCursor: strconv.FormatUint(v.LastSeq, 10),
		Records:    matched,
	}, nil
}

func (s *FileStore) PushRecords(owner, vaultID string, incoming []SyncRecord) (PushOutcome, error) {
	if owner == "" || vaultID == "" {
		return PushOutcome{}, ErrInvalidInput
	}
	// Validate all incoming records before mutating any state.
	for _, rec := range incoming {
		if rec.ID == "" || rec.VaultID != vaultID || rec.Version < 1 || rec.NonceB64 == "" || rec.CiphertextB64 == "" {
			return PushOutcome{}, ErrInvalidInput
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if len(incoming) == 0 {
		v, ok := s.state.Vaults[vaultID]
		if !ok {
			return PushOutcome{NewCursor: "0"}, nil
		}
		if v.Owner != owner {
			return PushOutcome{}, ErrNotFound
		}
		return PushOutcome{NewCursor: strconv.FormatUint(v.LastSeq, 10)}, nil
	}

	v, ok := s.state.Vaults[vaultID]
	createdVault := false
	if !ok {
		v = &VaultData{
			VaultID: vaultID,
			Owner:   owner,
			Records: make(map[string]SyncRecord),
		}
		s.state.Vaults[vaultID] = v
		createdVault = true
	} else if v.Owner != owner {
		return PushOutcome{}, ErrNotFound
	}

	prevLastSeq := v.LastSeq
	type prevRec struct {
		existed bool
		val     SyncRecord
	}
	undo := make(map[string]prevRec)

	accepted := make([]string, 0, len(incoming))
	acceptedSeen := make(map[string]struct{}, len(incoming))
	conflicts := make([]ConflictItem, 0)
	dirty := false

	addAccepted := func(id string) {
		if _, dup := acceptedSeen[id]; !dup {
			acceptedSeen[id] = struct{}{}
			accepted = append(accepted, id)
		}
	}

	for _, rec := range incoming {
		existing, exists := v.Records[rec.ID]
		if !exists {
			if _, recorded := undo[rec.ID]; !recorded {
				undo[rec.ID] = prevRec{existed: false}
			}
			v.LastSeq++
			rec.ServerSeq = v.LastSeq
			v.Records[rec.ID] = rec
			addAccepted(rec.ID)
			dirty = true
			continue
		}

		if rec.BaseVersion == existing.Version && rec.Version > existing.Version {
			if _, recorded := undo[rec.ID]; !recorded {
				undo[rec.ID] = prevRec{existed: true, val: existing}
			}
			v.LastSeq++
			rec.ServerSeq = v.LastSeq
			v.Records[rec.ID] = rec
			addAccepted(rec.ID)
			dirty = true
		} else if rec.Version == existing.Version && rec.CiphertextB64 == existing.CiphertextB64 &&
			rec.NonceB64 == existing.NonceB64 {
			// Idempotent retry of already-accepted version
			addAccepted(rec.ID)
		} else {
			conflicts = append(conflicts, ConflictItem{
				ID:           rec.ID,
				ServerRecord: existing,
			})
		}
	}

	if dirty {
		if err := s.saveLocked(); err != nil {
			if createdVault {
				delete(s.state.Vaults, vaultID)
			} else {
				v.LastSeq = prevLastSeq
				for id, prev := range undo {
					if prev.existed {
						v.Records[id] = prev.val
					} else {
						delete(v.Records, id)
					}
				}
			}
			return PushOutcome{}, err
		}
	}

	return PushOutcome{
		AcceptedIDs: accepted,
		Conflicts:   conflicts,
		NewCursor:   strconv.FormatUint(v.LastSeq, 10),
		Mutated:     dirty,
	}, nil
}
