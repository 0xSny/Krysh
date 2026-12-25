package api

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"krysh-server/internal/auth"
	"krysh-server/internal/store"
)

const (
	maxBodyBytes        = 16 << 20 // 16 MiB
	maxAuthBodyBytes    = 64 << 10 // 64 KiB
	maxRateLimitBuckets = 10000
	maxSSESubsPerVault  = 16
)

type Config struct {
	AllowRegister    bool
	DisableRateLimit bool
	TrustedProxies   []string
}

type rateBucket struct {
	hits []time.Time
}

type authRateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*rateBucket
	lastGC  time.Time
}

func newAuthRateLimiter() *authRateLimiter {
	return &authRateLimiter{
		buckets: make(map[string]*rateBucket),
		lastGC:  time.Now(),
	}
}

func (rl *authRateLimiter) pruneAndShrinkLocked(cutoff time.Time) {
	keptMap := make(map[string]*rateBucket, len(rl.buckets)/2)
	for k, b := range rl.buckets {
		kept := b.hits[:0]
		for _, t := range b.hits {
			if t.After(cutoff) {
				kept = append(kept, t)
			}
		}
		if len(kept) > 0 {
			b.hits = kept
			keptMap[k] = b
		}
	}
	rl.buckets = keptMap
}

func (rl *authRateLimiter) allow(key string, limit int, window time.Duration) bool {
	now := time.Now()
	cutoff := now.Add(-window)

	rl.mu.Lock()
	defer rl.mu.Unlock()

	if now.Sub(rl.lastGC) > 5*time.Minute {
		rl.pruneAndShrinkLocked(cutoff)
		rl.lastGC = now
	}

	b, ok := rl.buckets[key]
	if !ok {
		if len(rl.buckets) >= maxRateLimitBuckets {
			rl.pruneAndShrinkLocked(cutoff)
			rl.lastGC = now
			if len(rl.buckets) >= maxRateLimitBuckets {
				// Evict the oldest bucket instead of failing closed globally.
				var oldestKey string
				var oldestTime time.Time
				first := true
				for k, bucket := range rl.buckets {
					lastHit := time.Time{}
					if n := len(bucket.hits); n > 0 {
						lastHit = bucket.hits[n-1]
					}
					if first || lastHit.Before(oldestTime) {
						oldestKey = k
						oldestTime = lastHit
						first = false
					}
				}
				if oldestKey != "" {
					delete(rl.buckets, oldestKey)
				}
			}
		}
		b = &rateBucket{}
		rl.buckets[key] = b
	}
	kept := b.hits[:0]
	for _, t := range b.hits {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	b.hits = kept
	if len(b.hits) >= limit {
		return false
	}
	b.hits = append(b.hits, now)
	return true
}

func parseTrustedProxies(entries []string) []netip.Prefix {
	var prefixes []netip.Prefix
	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			prefixes = append(prefixes, p)
			continue
		}
		if addr, err := netip.ParseAddr(s); err == nil {
			addr = addr.Unmap()
			prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return prefixes
}

func (s *Server) isTrustedProxy(addr netip.Addr) bool {
	for _, p := range s.trustedProxies {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || host == "" {
		host = r.RemoteAddr
	}
	peerAddr, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return host
	}
	peerAddr = peerAddr.Unmap()
	if !s.isTrustedProxy(peerAddr) {
		return peerAddr.String()
	}

	if xr := strings.TrimSpace(r.Header.Get("X-Real-IP")); xr != "" {
		if addr, err := netip.ParseAddr(xr); err == nil {
			return addr.Unmap().String()
		}
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			cand := strings.TrimSpace(parts[i])
			if addr, err := netip.ParseAddr(cand); err == nil {
				addr = addr.Unmap()
				if !s.isTrustedProxy(addr) {
					return addr.String()
				}
			}
		}
	}
	return peerAddr.String()
}

type Server struct {
	store          *store.FileStore
	tokens         *auth.TokenManager
	cfg            Config
	trustedProxies []netip.Prefix
	mux            *http.ServeMux
	rateLimiter    *authRateLimiter
	now            func() time.Time

	sseMu        sync.Mutex
	sseSubs      map[string]map[*sseSub]struct{}
	shutdownCh   chan struct{}
	shutdownOnce sync.Once
}

func NewServer(st *store.FileStore, tm *auth.TokenManager, cfg Config) *Server {
	s := &Server{
		store:          st,
		tokens:         tm,
		cfg:            cfg,
		trustedProxies: parseTrustedProxies(cfg.TrustedProxies),
		mux:            http.NewServeMux(),
		rateLimiter:    newAuthRateLimiter(),
		now:            time.Now,
		sseSubs:        make(map[string]map[*sseSub]struct{}),
		shutdownCh:     make(chan struct{}),
	}
	s.routes()
	return s
}

// Close signals all active SSE streams to terminate immediately so http.Server.Shutdown does not block.
func (s *Server) Close() {
	s.shutdownOnce.Do(func() {
		close(s.shutdownCh)
	})
}

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		s.mux.ServeHTTP(w, r)
	})
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("POST /v1/auth/prelogin", s.handlePrelogin)
	s.mux.HandleFunc("POST /v1/auth/register", s.handleRegister)
	s.mux.HandleFunc("POST /v1/auth/login", s.handleLogin)
	s.mux.HandleFunc("POST /v1/auth/change-password", s.handleChangePassword)
	s.mux.HandleFunc("GET /v1/vault/header", s.withAuth(s.handleGetHeader))
	s.mux.HandleFunc("PUT /v1/vault/header", s.withAuth(s.handlePutHeader))
	s.mux.HandleFunc("POST /v1/sync/pull", s.withAuth(s.handlePull))
	s.mux.HandleFunc("POST /v1/sync/push", s.withAuth(s.handlePush))
	s.mux.HandleFunc("GET /v1/sync/events", s.withAuth(s.handleEvents))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	return decodeJSONLimit(w, r, dst, maxBodyBytes)
}

func decodeJSONLimit(w http.ResponseWriter, r *http.Request, dst any, limit int64) bool {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
		} else if errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "empty request body")
		} else {
			writeError(w, http.StatusBadRequest, "invalid json: "+err.Error())
		}
		return false
	}
	return true
}

func (s *Server) withAuth(next func(http.ResponseWriter, *http.Request, *auth.Claims)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		hdr := r.Header.Get("Authorization")
		if !strings.HasPrefix(hdr, "Bearer ") {
			writeError(w, http.StatusUnauthorized, "missing bearer token")
			return
		}
		token := strings.TrimPrefix(hdr, "Bearer ")
		claims, err := s.tokens.Verify(token)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "invalid or expired token")
			return
		}
		// Tokens issued before the user's last credential change are revoked.
		if u, err := s.store.GetUser(claims.Username); err != nil || u.AuthEpoch != claims.Epoch {
			writeError(w, http.StatusUnauthorized, "invalid or expired token")
			return
		}
		next(w, r, claims)
	}
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

type authRequest struct {
	Username    string          `json:"username"`
	AuthHashHex string          `json:"auth_hash_hex"`
	DeviceID    string          `json:"device_id"`
	VaultID     string          `json:"vault_id,omitempty"`
	HeaderJSON  json.RawMessage `json:"header_json,omitempty"`
}

type preloginRequest struct {
	Username string `json:"username"`
}

type preloginKdf struct {
	Algorithm string `json:"algorithm"`
	Opslimit  uint64 `json:"opslimit"`
	Memlimit  uint64 `json:"memlimit"`
}

type preloginResponse struct {
	VaultID string      `json:"vault_id"`
	SaltB64 string      `json:"salt_b64"`
	Kdf     preloginKdf `json:"kdf"`
}

func (s *Server) checkAuthIPRateLimit(w http.ResponseWriter, r *http.Request, action string) bool {
	if s.cfg.DisableRateLimit {
		return true
	}
	ipKey := "ip:" + action + ":" + s.clientIP(r)
	if !s.rateLimiter.allow(ipKey, 20, time.Minute) {
		writeError(w, http.StatusTooManyRequests, "too many authentication attempts, try again later")
		return false
	}
	return true
}

func (s *Server) checkAuthUserRateLimit(w http.ResponseWriter, r *http.Request, action, username string) bool {
	if s.cfg.DisableRateLimit || username == "" {
		return true
	}
	uKey := "user:" + action + ":" + s.clientIP(r) + ":" + username
	if !s.rateLimiter.allow(uKey, 12, time.Minute) {
		writeError(w, http.StatusTooManyRequests, "too many attempts for this user, try again later")
		return false
	}
	return true
}

func validateHeaderJSON(vaultID string, raw json.RawMessage) error {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return store.ErrInvalidInput
	}
	var hdrVaultID string
	if v, ok := obj["vault_id"]; !ok || json.Unmarshal(v, &hdrVaultID) != nil || hdrVaultID != vaultID {
		return store.ErrInvalidInput
	}
	var salt string
	if v, ok := obj["salt_b64"]; !ok || json.Unmarshal(v, &salt) != nil || salt == "" {
		return store.ErrInvalidInput
	}
	var kdf map[string]any
	if v, ok := obj["kdf"]; !ok || json.Unmarshal(v, &kdf) != nil || len(kdf) == 0 {
		return store.ErrInvalidInput
	}
	return nil
}

const (
	// Fake prelogin identities look like UUIDv7 vaults. "Legacy" fakes sit in
	// [2024-01-01, 2026-01-01); "grown" fakes appear at a deterministic, uniformly random
	// moment within fakeGrowSpanMs after that and only once that moment has passed.
	fakeLegacyMinMs  uint64 = 1704067200000 // 2024-01-01T00:00:00Z
	fakeLegacySpanMs uint64 = 63158400000   // 731 days
	fakeGrowMinMs    uint64 = fakeLegacyMinMs + fakeLegacySpanMs
	fakeGrowSpanMs   uint64 = 2922 * 24 * 3600 * 1000 // 8 years of 365.25 days
)

// fakePreloginResponse returns a deterministic decoy so prelogin does not reveal whether a
// username exists. A single fixed timestamp window would make every vault created after the
// window distinguishable as real with one query, so each username's decoy also "registers"
// at a pseudo-random time in [2026, 2034): before that moment the legacy decoy is served,
// afterwards a fresh vault_id/salt with that timestamp. A decoy therefore never claims a
// future creation time and changes at most once, which looks the same as a real sign-up.
func (s *Server) fakePreloginResponse(username string) preloginResponse {
	digest := s.tokens.DeriveSubkey("krysh:prelogin-fake:v1", username)
	tsMs := fakeLegacyMinMs + (binary.BigEndian.Uint64(digest[0:8])>>16)%fakeLegacySpanMs
	grown := s.tokens.DeriveSubkey("krysh:prelogin-fake:v2", username)
	grownTsMs := fakeGrowMinMs + (binary.BigEndian.Uint64(grown[0:8])>>16)%fakeGrowSpanMs
	if nowMs := s.now().UnixMilli(); nowMs > 0 && grownTsMs <= uint64(nowMs) {
		digest, tsMs = grown, grownTsMs
	}
	var u [16]byte
	copy(u[:], digest[:16])
	var tsBuf [8]byte
	binary.BigEndian.PutUint64(tsBuf[:], tsMs)
	copy(u[0:6], tsBuf[2:8])
	u[6] = (u[6] & 0x0f) | 0x70
	u[8] = (u[8] & 0x3f) | 0x80
	vaultID := fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
	return preloginResponse{
		VaultID: vaultID,
		SaltB64: base64.StdEncoding.EncodeToString(digest[16:32]),
		Kdf: preloginKdf{
			Algorithm: "argon2id13",
			Opslimit:  2,
			Memlimit:  67108864,
		},
	}
}

func (s *Server) handlePrelogin(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuthIPRateLimit(w, r, "prelogin") {
		return
	}
	var req preloginRequest
	if !decodeJSONLimit(w, r, &req, maxAuthBodyBytes) {
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if len(req.Username) < 2 || len(req.Username) > 128 {
		writeError(w, http.StatusBadRequest, "username invalid")
		return
	}
	if !s.checkAuthUserRateLimit(w, r, "prelogin", req.Username) {
		return
	}
	hdr, err := s.store.GetVaultHeader(req.Username, "")
	if err == nil {
		var parsed preloginResponse
		if jsonErr := json.Unmarshal(hdr, &parsed); jsonErr == nil &&
			parsed.VaultID != "" && parsed.SaltB64 != "" &&
			parsed.Kdf.Algorithm != "" && parsed.Kdf.Opslimit > 0 && parsed.Kdf.Memlimit > 0 {
			writeJSON(w, http.StatusOK, parsed)
			return
		}
	}
	writeJSON(w, http.StatusOK, s.fakePreloginResponse(req.Username))
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.AllowRegister {
		writeError(w, http.StatusForbidden, "registration disabled")
		return
	}
	if !s.checkAuthIPRateLimit(w, r, "register") {
		return
	}
	var req authRequest
	if !decodeJSONLimit(w, r, &req, maxAuthBodyBytes) {
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if len(req.Username) < 2 || len(req.Username) > 128 || len(req.AuthHashHex) < 32 {
		writeError(w, http.StatusBadRequest, "username or auth_hash_hex invalid")
		return
	}
	if !s.checkAuthUserRateLimit(w, r, "register", req.Username) {
		return
	}
	if req.VaultID != "" || len(req.HeaderJSON) > 0 {
		if req.VaultID == "" || validateHeaderJSON(req.VaultID, req.HeaderJSON) != nil {
			writeError(w, http.StatusBadRequest, "invalid vault_id or header_json")
			return
		}
	}
	saltHex, hashHex, err := auth.HashAuthKey(req.AuthHashHex)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to hash credentials")
		return
	}
	if err := s.store.CreateUserWithHeader(store.User{
		Username:     req.Username,
		PasswordSalt: saltHex,
		PasswordHash: hashHex,
	}, req.VaultID, req.HeaderJSON); err != nil {
		if errors.Is(err, store.ErrAlreadyExists) {
			writeError(w, http.StatusConflict, "user already exists")
			return
		}
		if errors.Is(err, store.ErrInvalidInput) {
			writeError(w, http.StatusBadRequest, "invalid registration request")
			return
		}
		log.Printf("register store error: %v", err)
		writeError(w, http.StatusInternalServerError, "internal storage error")
		return
	}

	tok, err := s.tokens.Issue(req.Username, req.DeviceID, 0)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "token issue failed")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{
		"token":    tok,
		"username": req.Username,
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuthIPRateLimit(w, r, "login") {
		return
	}
	var req authRequest
	if !decodeJSONLimit(w, r, &req, maxAuthBodyBytes) {
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if len(req.Username) < 2 || len(req.Username) > 128 {
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if !s.checkAuthUserRateLimit(w, r, "login", req.Username) {
		return
	}
	u, err := s.store.GetUser(req.Username)
	if err != nil {
		auth.DummyVerifyAuthKey(req.AuthHashHex)
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if !auth.VerifyAuthKey(req.AuthHashHex, u.PasswordSalt, u.PasswordHash) {
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	tok, err := s.tokens.Issue(u.Username, req.DeviceID, u.AuthEpoch)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "token issue failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"token":    tok,
		"username": u.Username,
	})
}

type changePasswordRequest struct {
	Username       string          `json:"username"`
	OldAuthHashHex string          `json:"old_auth_hash_hex"`
	NewAuthHashHex string          `json:"new_auth_hash_hex"`
	DeviceID       string          `json:"device_id"`
	VaultID        string          `json:"vault_id"`
	HeaderJSON     json.RawMessage `json:"header_json"`
}

// handleChangePassword replaces the login credential and the vault header (re-wrapped under
// the new master password) in one step. It authenticates with the old credential rather than
// a bearer token, so a stolen token cannot take over the account, and it bumps the auth epoch
// so every existing session (including other devices still on the old password) must log in
// again. The response carries a fresh token for the calling device.
func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuthIPRateLimit(w, r, "change-password") {
		return
	}
	var req changePasswordRequest
	if !decodeJSONLimit(w, r, &req, maxAuthBodyBytes) {
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if len(req.Username) < 2 || len(req.Username) > 128 {
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if !s.checkAuthUserRateLimit(w, r, "change-password", req.Username) {
		return
	}
	if len(req.NewAuthHashHex) < 32 || req.VaultID == "" ||
		validateHeaderJSON(req.VaultID, req.HeaderJSON) != nil {
		writeError(w, http.StatusBadRequest, "new_auth_hash_hex, vault_id and header_json required")
		return
	}
	u, err := s.store.GetUser(req.Username)
	if err != nil {
		auth.DummyVerifyAuthKey(req.OldAuthHashHex)
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if !auth.VerifyAuthKey(req.OldAuthHashHex, u.PasswordSalt, u.PasswordHash) {
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	saltHex, hashHex, err := auth.HashAuthKey(req.NewAuthHashHex)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to hash credentials")
		return
	}
	epoch, err := s.store.ChangeUserAuth(u.Username, u.PasswordHash, saltHex, hashHex,
		req.VaultID, req.HeaderJSON)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrConflict):
			writeError(w, http.StatusConflict, "credential changed concurrently, retry")
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusForbidden, "vault access denied")
		case errors.Is(err, store.ErrInvalidInput):
			writeError(w, http.StatusBadRequest, "invalid change-password request")
		default:
			log.Printf("change password store error: %v", err)
			writeError(w, http.StatusInternalServerError, "internal storage error")
		}
		return
	}
	s.disconnectUserStreams(u.Username)
	tok, err := s.tokens.Issue(u.Username, req.DeviceID, epoch)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "token issue failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"token":    tok,
		"username": u.Username,
	})
}

type headerPutRequest struct {
	VaultID    string          `json:"vault_id"`
	HeaderJSON json.RawMessage `json:"header_json"`
}

func (s *Server) handlePutHeader(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	var req headerPutRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.VaultID == "" || validateHeaderJSON(req.VaultID, req.HeaderJSON) != nil {
		writeError(w, http.StatusBadRequest, "valid vault_id and header_json required")
		return
	}
	if err := s.store.PutVaultHeader(claims.Username, req.VaultID, req.HeaderJSON); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusForbidden, "vault access denied")
			return
		}
		if errors.Is(err, store.ErrInvalidInput) {
			writeError(w, http.StatusBadRequest, "invalid header payload")
			return
		}
		if errors.Is(err, store.ErrConflict) {
			// The stored header wraps the vault key under a different master password: this
			// device is behind a password change made elsewhere and must not revert it.
			writeError(w, http.StatusConflict, "vault master password was changed on another device")
			return
		}
		log.Printf("put header store error: %v", err)
		writeError(w, http.StatusInternalServerError, "internal storage error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "saved"})
}

func (s *Server) handleGetHeader(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	vaultID := r.URL.Query().Get("vault_id")
	hdr, err := s.store.GetVaultHeader(claims.Username, vaultID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "vault header not found")
			return
		}
		log.Printf("get header store error: %v", err)
		writeError(w, http.StatusInternalServerError, "internal storage error")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(hdr)
}

type pullRequest struct {
	VaultID string `json:"vault_id"`
	Cursor  string `json:"cursor"`
	// Limit is the page size; 0 means store.DefaultPullLimit. Clients repeat the pull while
	// the response has has_more set.
	Limit int `json:"limit,omitempty"`
}

func (s *Server) handlePull(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	var req pullRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	res, err := s.store.PullRecords(claims.Username, req.VaultID, req.Cursor, req.Limit)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusForbidden, "vault access denied")
			return
		}
		if errors.Is(err, store.ErrInvalidInput) {
			writeError(w, http.StatusBadRequest, "invalid pull request")
			return
		}
		log.Printf("pull store error: %v", err)
		writeError(w, http.StatusInternalServerError, "internal storage error")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

type pushRequest struct {
	VaultID string             `json:"vault_id"`
	Records []store.SyncRecord `json:"records"`
}

func (s *Server) handlePush(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	var req pushRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	res, err := s.store.PushRecords(claims.Username, req.VaultID, req.Records)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusForbidden, "vault access denied")
			return
		}
		if errors.Is(err, store.ErrInvalidInput) {
			writeError(w, http.StatusBadRequest, "invalid push records")
			return
		}
		log.Printf("push store error: %v", err)
		writeError(w, http.StatusInternalServerError, "internal storage error")
		return
	}
	if res.Mutated {
		s.notifyVault(req.VaultID, res.NewCursor)
	}
	status := http.StatusOK
	if len(res.Conflicts) > 0 && len(res.AcceptedIDs) == 0 {
		status = http.StatusConflict
	}
	writeJSON(w, status, res)
}

type sseSub struct {
	username string
	ch       chan string
	revoked  chan struct{}
	once     sync.Once
}

func (sub *sseSub) revoke() {
	sub.once.Do(func() { close(sub.revoked) })
}

func (s *Server) notifyVault(vaultID, cursor string) {
	s.sseMu.Lock()
	subs := s.sseSubs[vaultID]
	for sub := range subs {
		select {
		case sub.ch <- cursor:
		default:
		}
	}
	s.sseMu.Unlock()
}

// disconnectUserStreams ends every open event stream of the user; used after a credential
// change so sessions authenticated with a revoked token stop receiving events.
func (s *Server) disconnectUserStreams(username string) {
	s.sseMu.Lock()
	defer s.sseMu.Unlock()
	for _, subs := range s.sseSubs {
		for sub := range subs {
			if sub.username == username {
				sub.revoke()
			}
		}
	}
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request, claims *auth.Claims) {
	vaultID := r.URL.Query().Get("vault_id")
	if vaultID == "" {
		writeError(w, http.StatusBadRequest, "vault_id required")
		return
	}
	if !s.store.VerifyVaultOwner(claims.Username, vaultID) {
		writeError(w, http.StatusForbidden, "vault access denied")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}

	sub := &sseSub{
		username: claims.Username,
		ch:       make(chan string, 16),
		revoked:  make(chan struct{}),
	}
	s.sseMu.Lock()
	if s.sseSubs[vaultID] == nil {
		s.sseSubs[vaultID] = make(map[*sseSub]struct{})
	}
	if len(s.sseSubs[vaultID]) >= maxSSESubsPerVault {
		s.sseMu.Unlock()
		writeError(w, http.StatusTooManyRequests, "too many concurrent event streams")
		return
	}
	s.sseSubs[vaultID][sub] = struct{}{}
	s.sseMu.Unlock()

	defer func() {
		s.sseMu.Lock()
		if m := s.sseSubs[vaultID]; m != nil {
			delete(m, sub)
			if len(m) == 0 {
				delete(s.sseSubs, vaultID)
			}
		}
		s.sseMu.Unlock()
	}()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	rc := http.NewResponseController(w)
	writeSSE := func(payload string) bool {
		_ = rc.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := fmt.Fprint(w, payload); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}

	if !writeSSE(fmt.Sprintf("event: ready\ndata: {\"vault_id\":%q}\n\n", vaultID)) {
		return
	}

	ticker := time.NewTicker(25 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-s.shutdownCh:
			return
		case <-r.Context().Done():
			return
		case <-sub.revoked:
			return
		case cursor := <-sub.ch:
			if !writeSSE(fmt.Sprintf("event: sync\ndata: {\"cursor\":%q}\n\n", cursor)) {
				return
			}
		case <-ticker.C:
			if !writeSSE(": keepalive\n\n") {
				return
			}
		}
	}
}
