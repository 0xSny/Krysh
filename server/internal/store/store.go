package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	ErrNotFound      = errors.New("not found")
	ErrAlreadyExists = errors.New("already exists")
	ErrInvalidInput  = errors.New("invalid input")
	// ErrConflict reports that the stored state changed in a way the request did not expect
	// (for example a vault header carrying different key material).
	ErrConflict = errors.New("conflict")
	// ErrAuthFailed reports that a caller-supplied credential check rejected the user.
	ErrAuthFailed = errors.New("authentication failed")
)

const (
	// DefaultPullLimit is the page size used when a pull request does not ask for one.
	DefaultPullLimit = 500
	// MaxPullLimit caps the page size a client may request.
	MaxPullLimit = 1000
	// maxPullPageBytes caps the encoded payload of one pull page; a page always holds at
	// least one record so a single large record can still be fetched.
	maxPullPageBytes = 4 << 20

	usersDirName    = "users"
	vaultsDirName   = "vaults"
	legacyStateFile = "krysh_state.json"
)

type User struct {
	Username     string `json:"username"`
	PasswordSalt string `json:"password_salt_hex"`
	PasswordHash string `json:"password_hash_hex"`
	CreatedAtMs  int64  `json:"created_at_ms"`
	// AuthEpoch increases whenever the login credential changes; tokens carry the epoch
	// they were issued under so a credential change revokes every older session.
	AuthEpoch uint64 `json:"auth_epoch,omitempty"`
	// PendingVaultID/PendingHeader form a one-entry journal for ChangeUserAuth: the new
	// credential and the matching vault header are written here first, so a crash between
	// the user and vault writes is completed on the next start instead of leaving a login
	// credential that does not match the header served by prelogin.
	PendingVaultID string          `json:"pending_vault_id,omitempty"`
	PendingHeader  json.RawMessage `json:"pending_header_json,omitempty"`
}

type SyncRecord struct {
	ID            string `json:"id"`
	VaultID       string `json:"vault_id"`
	EntityType    string `json:"entity_type"`
	SchemaVersion uint32 `json:"schema_version"`
	Version       uint64 `json:"version"`
	BaseVersion   uint64 `json:"base_version"`
	UpdatedAtMs   int64  `json:"updated_at_ms"`
	DeletedAtMs   *int64 `json:"deleted_at_ms"`
	KeyVersion    uint32 `json:"key_version"`
	NonceB64      string `json:"nonce_b64"`
	CiphertextB64 string `json:"ciphertext_b64"`
	ServerSeq     uint64 `json:"server_seq,omitempty"`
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
	// HasMore is true when more records follow NextCursor; clients keep pulling until false.
	HasMore bool `json:"has_more"`
}

// VaultData is the persisted form of one vault (one file per vault).
type VaultData struct {
	VaultID    string                `json:"vault_id"`
	Owner      string                `json:"owner"`
	HeaderJSON json.RawMessage       `json:"header_json,omitempty"`
	LastSeq    uint64                `json:"last_seq"`
	Records    map[string]SyncRecord `json:"records"`
}

type vaultEntry struct {
	owner string // immutable after creation

	mu        sync.RWMutex
	data      VaultData // guarded by mu
	persisted bool      // guarded by mu; false until the vault file was first written
}

// FileStore keeps users and vaults in memory and persists each user and each vault as its own
// atomically replaced JSON file, so a write only costs the size of the vault it touches and
// writes to different vaults do not wait for each other.
//
// Lock order: FileStore.mu before vaultEntry.mu.
type FileStore struct {
	mu        sync.RWMutex // guards users, vaults and byOwner
	dir       string
	users     map[string]*User
	vaults    map[string]*vaultEntry
	byOwner   map[string]map[string]struct{}
	usersDir  string
	vaultsDir string
}

func OpenFileStore(dataDir string) (*FileStore, error) {
	s := &FileStore{
		dir:       dataDir,
		users:     make(map[string]*User),
		vaults:    make(map[string]*vaultEntry),
		byOwner:   make(map[string]map[string]struct{}),
		usersDir:  filepath.Join(dataDir, usersDirName),
		vaultsDir: filepath.Join(dataDir, vaultsDirName),
	}
	for _, d := range []string{dataDir, s.usersDir, s.vaultsDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	if err := s.migrateLegacyState(); err != nil {
		return nil, fmt.Errorf("migrate %s: %w", legacyStateFile, err)
	}
	if err := s.loadUsers(); err != nil {
		return nil, err
	}
	if err := s.loadVaults(); err != nil {
		return nil, err
	}
	if err := s.completePendingAuthChanges(); err != nil {
		return nil, err
	}
	return s, nil
}

func fileKey(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])
}

func (s *FileStore) userPath(username string) string {
	return filepath.Join(s.usersDir, fileKey(username)+".json")
}

func (s *FileStore) vaultPath(vaultID string) string {
	return filepath.Join(s.vaultsDir, fileKey(vaultID)+".json")
}

func writeJSONAtomic(path string, v any) error {
	payload, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmpPath := path + ".tmp"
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
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	syncDir(filepath.Dir(path))
	return nil
}

// syncDir makes a completed rename durable across power loss on POSIX filesystems. It is
// best effort: Windows cannot fsync a directory handle, and the data file itself is already
// synced, so a failure here only affects which version survives a crash.
func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}

func readJSONDir(dir string, visit func(path string, raw []byte) error) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		p := filepath.Join(dir, name)
		if strings.HasSuffix(name, ".tmp") {
			// Leftover from an interrupted write; the previous file is still intact.
			_ = os.Remove(p)
			continue
		}
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if err := visit(p, raw); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
	}
	return nil
}

func (s *FileStore) loadUsers() error {
	return readJSONDir(s.usersDir, func(p string, raw []byte) error {
		var u User
		if err := json.Unmarshal(raw, &u); err != nil {
			return err
		}
		if u.Username == "" || filepath.Base(p) != fileKey(u.Username)+".json" {
			return errors.New("user file does not match its username")
		}
		s.users[u.Username] = &u
		return nil
	})
}

func (s *FileStore) loadVaults() error {
	return readJSONDir(s.vaultsDir, func(p string, raw []byte) error {
		var v VaultData
		if err := json.Unmarshal(raw, &v); err != nil {
			return err
		}
		if v.VaultID == "" || v.Owner == "" || filepath.Base(p) != fileKey(v.VaultID)+".json" {
			return errors.New("vault file does not match its vault id")
		}
		if v.Records == nil {
			v.Records = make(map[string]SyncRecord)
		}
		s.insertVaultLocked(&vaultEntry{owner: v.Owner, data: v, persisted: true})
		return nil
	})
}

// migrateLegacyState converts the former single-file snapshot into per-user and per-vault
// files. The legacy file is renamed only after every new file is durable, so an interrupted
// migration simply runs again on the next start.
func (s *FileStore) migrateLegacyState() error {
	legacyPath := filepath.Join(s.dir, legacyStateFile)
	raw, err := os.ReadFile(legacyPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var legacy struct {
		Users  map[string]*User      `json:"users"`
		Vaults map[string]*VaultData `json:"vaults"`
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &legacy); err != nil {
			return err
		}
	}
	for name, u := range legacy.Users {
		if u == nil {
			continue
		}
		if u.Username == "" {
			u.Username = name
		}
		if err := writeJSONAtomic(s.userPath(u.Username), u); err != nil {
			return err
		}
	}
	for id, v := range legacy.Vaults {
		if v == nil {
			continue
		}
		if v.VaultID == "" {
			v.VaultID = id
		}
		if v.Records == nil {
			v.Records = make(map[string]SyncRecord)
		}
		if err := writeJSONAtomic(s.vaultPath(v.VaultID), v); err != nil {
			return err
		}
	}
	if err := os.Rename(legacyPath, legacyPath+".migrated"); err != nil {
		return err
	}
	syncDir(s.dir)
	return nil
}

func (s *FileStore) completePendingAuthChanges() error {
	for _, u := range s.users {
		if u.PendingVaultID == "" {
			continue
		}
		v := s.vaults[u.PendingVaultID]
		if v == nil {
			v = &vaultEntry{owner: u.Username, data: VaultData{
				VaultID: u.PendingVaultID,
				Owner:   u.Username,
				Records: make(map[string]SyncRecord),
			}}
		} else if v.owner != u.Username {
			return fmt.Errorf("pending header for vault %s not owned by %s", u.PendingVaultID, u.Username)
		}
		v.data.HeaderJSON = cloneRaw(u.PendingHeader)
		if err := writeJSONAtomic(s.vaultPath(v.data.VaultID), &v.data); err != nil {
			return err
		}
		v.persisted = true
		s.insertVaultLocked(v)
		cleared := *u
		cleared.PendingVaultID, cleared.PendingHeader = "", nil
		if err := writeJSONAtomic(s.userPath(u.Username), &cleared); err != nil {
			return err
		}
		*u = cleared
	}
	return nil
}

func (s *FileStore) insertVaultLocked(v *vaultEntry) {
	s.vaults[v.data.VaultID] = v
	ids := s.byOwner[v.owner]
	if ids == nil {
		ids = make(map[string]struct{})
		s.byOwner[v.owner] = ids
	}
	ids[v.data.VaultID] = struct{}{}
}

func (s *FileStore) deleteVaultLocked(id string, v *vaultEntry) {
	delete(s.vaults, id)
	if ids := s.byOwner[v.owner]; ids != nil {
		delete(ids, id)
		if len(ids) == 0 {
			delete(s.byOwner, v.owner)
		}
	}
}

func cloneRaw(raw json.RawMessage) json.RawMessage {
	if raw == nil {
		return nil
	}
	cp := make([]byte, len(raw))
	copy(cp, raw)
	return cp
}

// lookupVault returns the vault if it exists. ErrNotFound means it exists but belongs to
// someone else; (nil, nil) means it does not exist.
func (s *FileStore) lookupVault(owner, vaultID string) (*vaultEntry, error) {
	s.mu.RLock()
	v := s.vaults[vaultID]
	s.mu.RUnlock()
	if v == nil {
		return nil, nil
	}
	if v.owner != owner {
		return nil, ErrNotFound
	}
	return v, nil
}

// vaultForWrite returns the owner's vault, creating an unpersisted entry if it does not exist.
// A caller that fails to persist a created entry must call dropIfUnpersisted.
func (s *FileStore) vaultForWrite(owner, vaultID string) (*vaultEntry, bool, error) {
	if v, err := s.lookupVault(owner, vaultID); err != nil || v != nil {
		return v, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if v := s.vaults[vaultID]; v != nil {
		if v.owner != owner {
			return nil, false, ErrNotFound
		}
		return v, false, nil
	}
	v := &vaultEntry{owner: owner, data: VaultData{
		VaultID: vaultID,
		Owner:   owner,
		Records: make(map[string]SyncRecord),
	}}
	s.insertVaultLocked(v)
	return v, true, nil
}

func (s *FileStore) dropIfUnpersisted(vaultID string, v *vaultEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.persisted && s.vaults[vaultID] == v {
		s.deleteVaultLocked(vaultID, v)
	}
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
	user.PendingVaultID, user.PendingHeader = "", nil
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.users[user.Username]; exists {
		return ErrAlreadyExists
	}

	var v *vaultEntry
	created := false
	if vaultID != "" {
		v = s.vaults[vaultID]
		if v != nil && v.owner != user.Username {
			return ErrInvalidInput
		}
		if v == nil {
			v = &vaultEntry{owner: user.Username, data: VaultData{
				VaultID: vaultID,
				Owner:   user.Username,
				Records: make(map[string]SyncRecord),
			}}
			created = true
		}
	}

	if user.CreatedAtMs == 0 {
		user.CreatedAtMs = time.Now().UnixMilli()
	}
	copyUser := user
	userPath := s.userPath(user.Username)
	if err := writeJSONAtomic(userPath, &copyUser); err != nil {
		return err
	}
	if v != nil {
		v.mu.Lock()
		prevHeader := v.data.HeaderJSON
		v.data.HeaderJSON = cloneRaw(headerJSON)
		if err := writeJSONAtomic(s.vaultPath(vaultID), &v.data); err != nil {
			v.data.HeaderJSON = prevHeader
			v.mu.Unlock()
			_ = os.Remove(userPath)
			return err
		}
		v.persisted = true
		v.mu.Unlock()
		if created {
			s.insertVaultLocked(v)
		}
	}
	s.users[user.Username] = &copyUser
	return nil
}

func (s *FileStore) GetUser(username string) (*User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.users[username]
	if !ok {
		return nil, ErrNotFound
	}
	copyUser := *u
	copyUser.PendingHeader = cloneRaw(u.PendingHeader)
	return &copyUser, nil
}

// headerSalt extracts salt_b64 from a vault header; a different salt means the header wraps
// the vault key under a different master password.
func headerSalt(raw json.RawMessage) string {
	var obj struct {
		Salt string `json:"salt_b64"`
	}
	_ = json.Unmarshal(raw, &obj)
	return obj.Salt
}

func sameJSON(a, b json.RawMessage) bool {
	var va, vb any
	if json.Unmarshal(a, &va) != nil || json.Unmarshal(b, &vb) != nil {
		return false
	}
	return reflect.DeepEqual(va, vb)
}

// PutVaultHeader stores the vault header. Re-uploading an equivalent header is a no-op. A
// header with a different salt is rejected with ErrConflict: master password changes must go
// through ChangeUserAuth, otherwise a device still on the old password would silently revert
// the header and lock every other device out.
func (s *FileStore) PutVaultHeader(owner, vaultID string, headerJSON json.RawMessage) error {
	if owner == "" || vaultID == "" || len(headerJSON) == 0 {
		return ErrInvalidInput
	}
	v, created, err := s.vaultForWrite(owner, vaultID)
	if err != nil {
		return err
	}
	v.mu.Lock()
	if len(v.data.HeaderJSON) > 0 {
		if sameJSON(v.data.HeaderJSON, headerJSON) {
			v.mu.Unlock()
			return nil
		}
		if old := headerSalt(v.data.HeaderJSON); old != "" && old != headerSalt(headerJSON) {
			v.mu.Unlock()
			return ErrConflict
		}
	}
	prevHeader := v.data.HeaderJSON
	v.data.HeaderJSON = cloneRaw(headerJSON)
	if err := writeJSONAtomic(s.vaultPath(vaultID), &v.data); err != nil {
		v.data.HeaderJSON = prevHeader
		v.mu.Unlock()
		if created {
			s.dropIfUnpersisted(vaultID, v)
		}
		return err
	}
	v.persisted = true
	v.mu.Unlock()
	return nil
}

// ChangeUserAuth atomically replaces a user's login credential and the vault header that
// matches it. expectedHash must equal the stored password hash (the caller verified the old
// credential against it), otherwise ErrConflict is returned because the credential changed
// concurrently. The new state is journaled in the user file first so a crash mid-way is
// completed on the next start. It returns the user's new auth epoch.
func (s *FileStore) ChangeUserAuth(username, expectedHash, newSalt, newHash, vaultID string,
	headerJSON json.RawMessage) (uint64, error) {
	if username == "" || expectedHash == "" || newSalt == "" || newHash == "" || vaultID == "" ||
		len(headerJSON) == 0 {
		return 0, ErrInvalidInput
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.users[username]
	if u == nil {
		return 0, ErrNotFound
	}
	if u.PasswordHash != expectedHash {
		return 0, ErrConflict
	}
	v := s.vaults[vaultID]
	created := false
	if v != nil && v.owner != username {
		return 0, ErrNotFound
	}
	if v == nil {
		v = &vaultEntry{owner: username, data: VaultData{
			VaultID: vaultID,
			Owner:   username,
			Records: make(map[string]SyncRecord),
		}}
		created = true
	}

	prevUser := *u
	journaled := *u
	journaled.PasswordSalt = newSalt
	journaled.PasswordHash = newHash
	journaled.AuthEpoch = u.AuthEpoch + 1
	journaled.PendingVaultID = vaultID
	journaled.PendingHeader = cloneRaw(headerJSON)
	userPath := s.userPath(username)
	if err := writeJSONAtomic(userPath, &journaled); err != nil {
		return 0, err
	}

	v.mu.Lock()
	prevHeader := v.data.HeaderJSON
	v.data.HeaderJSON = cloneRaw(headerJSON)
	if err := writeJSONAtomic(s.vaultPath(vaultID), &v.data); err != nil {
		v.data.HeaderJSON = prevHeader
		v.mu.Unlock()
		// Undo the journal so a restart does not apply a change the client was told failed.
		_ = writeJSONAtomic(userPath, &prevUser)
		return 0, err
	}
	v.persisted = true
	v.mu.Unlock()
	if created {
		s.insertVaultLocked(v)
	}

	committed := journaled
	committed.PendingVaultID, committed.PendingHeader = "", nil
	// The change is already durable through the journal; clearing it is only housekeeping
	// and is retried on the next start if it fails.
	_ = writeJSONAtomic(userPath, &committed)
	*u = committed
	return committed.AuthEpoch, nil
}

func (s *FileStore) VerifyVaultOwner(owner, vaultID string) bool {
	if owner == "" || vaultID == "" {
		return false
	}
	v, err := s.lookupVault(owner, vaultID)
	return err == nil && v != nil
}

func (s *FileStore) GetVaultHeader(owner, vaultID string) (json.RawMessage, error) {
	var candidates []*vaultEntry
	s.mu.RLock()
	if vaultID != "" {
		if v := s.vaults[vaultID]; v != nil && v.owner == owner {
			candidates = append(candidates, v)
		}
	} else {
		ids := make([]string, 0, len(s.byOwner[owner]))
		for id := range s.byOwner[owner] {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			candidates = append(candidates, s.vaults[id])
		}
	}
	s.mu.RUnlock()

	for _, v := range candidates {
		v.mu.RLock()
		hdr := cloneRaw(v.data.HeaderJSON)
		v.mu.RUnlock()
		if len(hdr) > 0 {
			return hdr, nil
		}
	}
	return nil, ErrNotFound
}

// PullRecords returns records with server_seq greater than cursor, oldest first, at most limit
// records (and about maxPullPageBytes of payload) per call. When HasMore is set, NextCursor is
// the sequence of the last returned record and the client should pull again from it.
func (s *FileStore) PullRecords(owner, vaultID, cursor string, limit int) (PullOutcome, error) {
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
	if limit <= 0 {
		limit = DefaultPullLimit
	} else if limit > MaxPullLimit {
		limit = MaxPullLimit
	}

	v, err := s.lookupVault(owner, vaultID)
	if err != nil {
		return PullOutcome{}, err
	}
	if v == nil {
		return PullOutcome{NextCursor: "0", Records: []SyncRecord{}}, nil
	}

	v.mu.RLock()
	defer v.mu.RUnlock()
	matched := make([]SyncRecord, 0)
	for _, rec := range v.data.Records {
		if rec.ServerSeq > sinceSeq {
			matched = append(matched, rec)
		}
	}
	sort.Slice(matched, func(i, j int) bool {
		return matched[i].ServerSeq < matched[j].ServerSeq
	})

	page := matched
	pageBytes := 0
	for i, rec := range matched {
		if i >= limit {
			page = matched[:i]
			break
		}
		pageBytes += len(rec.CiphertextB64) + len(rec.NonceB64) + 256
		if i > 0 && pageBytes > maxPullPageBytes {
			page = matched[:i]
			break
		}
	}
	out := PullOutcome{
		NextCursor: strconv.FormatUint(v.data.LastSeq, 10),
		Records:    page,
		HasMore:    len(page) < len(matched),
	}
	if out.HasMore {
		out.NextCursor = strconv.FormatUint(page[len(page)-1].ServerSeq, 10)
	}
	return out, nil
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

	if len(incoming) == 0 {
		v, err := s.lookupVault(owner, vaultID)
		if err != nil {
			return PushOutcome{}, err
		}
		if v == nil {
			return PushOutcome{NewCursor: "0"}, nil
		}
		v.mu.RLock()
		defer v.mu.RUnlock()
		return PushOutcome{NewCursor: strconv.FormatUint(v.data.LastSeq, 10)}, nil
	}

	v, created, err := s.vaultForWrite(owner, vaultID)
	if err != nil {
		return PushOutcome{}, err
	}
	v.mu.Lock()

	prevLastSeq := v.data.LastSeq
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

	records := v.data.Records
	for _, rec := range incoming {
		existing, exists := records[rec.ID]
		if !exists {
			if _, recorded := undo[rec.ID]; !recorded {
				undo[rec.ID] = prevRec{existed: false}
			}
			v.data.LastSeq++
			rec.ServerSeq = v.data.LastSeq
			records[rec.ID] = rec
			addAccepted(rec.ID)
			dirty = true
			continue
		}

		if rec.BaseVersion == existing.Version && rec.Version > existing.Version {
			if _, recorded := undo[rec.ID]; !recorded {
				undo[rec.ID] = prevRec{existed: true, val: existing}
			}
			v.data.LastSeq++
			rec.ServerSeq = v.data.LastSeq
			records[rec.ID] = rec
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
		if err := writeJSONAtomic(s.vaultPath(vaultID), &v.data); err != nil {
			v.data.LastSeq = prevLastSeq
			for id, prev := range undo {
				if prev.existed {
					records[id] = prev.val
				} else {
					delete(records, id)
				}
			}
			v.mu.Unlock()
			if created {
				s.dropIfUnpersisted(vaultID, v)
			}
			return PushOutcome{}, err
		}
		v.persisted = true
	}
	newCursor := strconv.FormatUint(v.data.LastSeq, 10)
	v.mu.Unlock()
	if created && !dirty {
		s.dropIfUnpersisted(vaultID, v)
	}

	return PushOutcome{
		AcceptedIDs: accepted,
		Conflicts:   conflicts,
		NewCursor:   newCursor,
		Mutated:     dirty,
	}, nil
}
