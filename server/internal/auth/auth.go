package auth

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

var (
	ErrInvalidToken = errors.New("invalid or expired token")
)

const pbkdf2Iterations = 100000

// Fixed valid 16-byte salt and 32-byte hash used to equalize PBKDF2 timing when user lookup fails.
const (
	dummySaltHex = "000102030405060708090a0b0c0d0e0f"
	dummyHashHex = "0000000000000000000000000000000000000000000000000000000000000000"
)

type Claims struct {
	Username string `json:"sub"`
	DeviceID string `json:"dev"`
	Expires  int64  `json:"exp"`
	// Epoch is the user's auth epoch at issue time; a credential change bumps the stored
	// epoch, which invalidates every token issued before it.
	Epoch uint64 `json:"aep,omitempty"`
}

func HashAuthKey(clientAuthHex string) (saltHex string, hashHex string, err error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", "", err
	}
	derived, err := pbkdf2.Key(sha256.New, clientAuthHex, salt, pbkdf2Iterations, 32)
	if err != nil {
		return "", "", err
	}
	return hex.EncodeToString(salt), hex.EncodeToString(derived), nil
}

func VerifyAuthKey(clientAuthHex, saltHex, expectedHashHex string) bool {
	salt, err := hex.DecodeString(saltHex)
	if err != nil {
		return false
	}
	expected, err := hex.DecodeString(expectedHashHex)
	if err != nil {
		return false
	}
	derived, err := pbkdf2.Key(sha256.New, clientAuthHex, salt, pbkdf2Iterations, len(expected))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(derived, expected) == 1
}

// DummyVerifyAuthKey runs a constant-cost PBKDF2 derivation to prevent user-enumeration timing leaks.
func DummyVerifyAuthKey(clientAuthHex string) {
	_ = VerifyAuthKey(clientAuthHex, dummySaltHex, dummyHashHex)
}

type TokenManager struct {
	secret []byte
	ttl    time.Duration
}

func NewTokenManager(secret string, ttl time.Duration) *TokenManager {
	if secret == "" {
		rnd := make([]byte, 32)
		_, _ = rand.Read(rnd)
		return &TokenManager{secret: rnd, ttl: ttl}
	}
	return &TokenManager{secret: []byte(secret), ttl: ttl}
}

func (tm *TokenManager) Issue(username, deviceID string, epoch uint64) (string, error) {
	claims := Claims{
		Username: username,
		DeviceID: deviceID,
		Expires:  time.Now().Add(tm.ttl).Unix(),
		Epoch:    epoch,
	}
	raw, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	sig := tm.sign(payload)
	return payload + "." + sig, nil
}

func (tm *TokenManager) Verify(token string) (*Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return nil, ErrInvalidToken
	}
	expectedSig := tm.sign(parts[0])
	if subtle.ConstantTimeCompare([]byte(parts[1]), []byte(expectedSig)) != 1 {
		return nil, ErrInvalidToken
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, ErrInvalidToken
	}
	var claims Claims
	if err := json.Unmarshal(raw, &claims); err != nil {
		return nil, ErrInvalidToken
	}
	if claims.Username == "" || time.Now().Unix() > claims.Expires {
		return nil, ErrInvalidToken
	}
	return &claims, nil
}

func (tm *TokenManager) sign(payload string) string {
	mac := hmac.New(sha256.New, tm.secret)
	_, _ = mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// DeriveSubkey derives a deterministic 32-byte HMAC-SHA256 digest keyed by the server token secret.
func (tm *TokenManager) DeriveSubkey(domain, input string) [32]byte {
	mac := hmac.New(sha256.New, tm.secret)
	_, _ = mac.Write([]byte(domain))
	_, _ = mac.Write([]byte(":"))
	_, _ = mac.Write([]byte(input))
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}
