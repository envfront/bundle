// Package bundle defines the envfront release format: a base64url payload signed
// with Ed25519 over a domain-separated prefix. The server stores the payload
// bytes untouched; verification happens against the exact bytes the publisher
// signed, so no canonicalization is involved.
package bundle

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	// Domain is prepended to the payload bytes before signing.
	Domain = "envfront/release/v1\n"
	// FormatVersion is the payload "v" field.
	FormatVersion = 1

	PublicKeyPrefix = "ed25519:"
	HashPrefix      = "sha256:"
	KIDPrefix       = "k_"

	MaxKeyLen   = 128
	MaxValueLen = 8 * 1024
	// ClockSkew is the tolerated issued_at drift into the future, in seconds.
	ClockSkew = 300
)

var (
	ErrUnknownKey = errors.New("unknown_key")
	ErrBadSig     = errors.New("bad_sig")
	ErrBadFormat  = errors.New("bad_format")
	ErrMismatch   = errors.New("mismatch")
	ErrRollback   = errors.New("rollback")
	ErrFuture     = errors.New("future")
	ErrStale      = errors.New("stale")
	ErrTooLarge   = errors.New("too_large")
	ErrBadChain   = errors.New("bad_chain")
)

var (
	b64    = base64.RawURLEncoding
	keyRe  = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
	hashRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// Envelope is the wire format served to SDKs.
type Envelope struct {
	Payload string `json:"payload"`
	Sig     string `json:"sig"`
	Kid     string `json:"kid"`
}

// Payload is the decoded, signed content.
type Payload struct {
	V         int               `json:"v"`
	Project   string            `json:"project"`
	Env       string            `json:"env"`
	Version   int64             `json:"version"`
	IssuedAt  int64             `json:"issued_at"`
	ExpiresAt *int64            `json:"expires_at"`
	Prev      *string           `json:"prev"`
	Kid       string            `json:"kid"`
	Values    map[string]string `json:"values"`
}

// KeySet maps kid -> public key.
type KeySet map[string]ed25519.PublicKey

// NewKeySet parses "ed25519:<base64url>" strings and indexes them by kid.
func NewKeySet(encoded ...string) (KeySet, error) {
	ks := KeySet{}
	for _, s := range encoded {
		pub, err := ParsePublicKey(s)
		if err != nil {
			return nil, err
		}
		ks[KID(pub)] = pub
	}
	return ks, nil
}

// EncodePublicKey renders a public key as "ed25519:<base64url raw 32 bytes>".
func EncodePublicKey(pub ed25519.PublicKey) string {
	return PublicKeyPrefix + b64.EncodeToString(pub)
}

// ParsePublicKey parses the output of EncodePublicKey.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	if !strings.HasPrefix(s, PublicKeyPrefix) {
		return nil, fmt.Errorf("%w: public key must start with %q", ErrBadFormat, PublicKeyPrefix)
	}
	raw, err := b64.DecodeString(strings.TrimPrefix(s, PublicKeyPrefix))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: public key must be 32 raw bytes base64url", ErrBadFormat)
	}
	return ed25519.PublicKey(raw), nil
}

// KID derives the key id: "k_" + first 8 hex chars of sha256(pub).
func KID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return KIDPrefix + hex.EncodeToString(sum[:])[:8]
}

// Hash returns "sha256:<hex>" of the raw payload bytes.
func Hash(payload []byte) string {
	sum := sha256.Sum256(payload)
	return HashPrefix + hex.EncodeToString(sum[:])
}

func signInput(payload []byte) []byte {
	in := make([]byte, 0, len(Domain)+len(payload))
	in = append(in, Domain...)
	return append(in, payload...)
}

// Marshal serializes a payload. Field order is fixed by the struct; map keys
// are sorted by encoding/json. HTML escaping is disabled so bytes stay readable.
func Marshal(p *Payload) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(p); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// Sign signs payload bytes and returns the envelope.
func Sign(priv ed25519.PrivateKey, payload []byte) Envelope {
	pub := priv.Public().(ed25519.PublicKey)
	sig := ed25519.Sign(priv, signInput(payload))
	return Envelope{
		Payload: b64.EncodeToString(payload),
		Sig:     b64.EncodeToString(sig),
		Kid:     KID(pub),
	}
}

// ParsePayload decodes and structurally validates payload bytes.
// Unknown fields are tolerated for forward compatibility.
func ParsePayload(b []byte) (*Payload, error) {
	var p Payload
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadFormat, err)
	}
	if p.V != FormatVersion {
		return nil, fmt.Errorf("%w: unsupported v=%d", ErrBadFormat, p.V)
	}
	if p.Project == "" || p.Env == "" || p.Kid == "" {
		return nil, fmt.Errorf("%w: project, env, kid required", ErrBadFormat)
	}
	if p.Version < 1 {
		return nil, fmt.Errorf("%w: version must be >= 1", ErrBadFormat)
	}
	if p.IssuedAt <= 0 {
		return nil, fmt.Errorf("%w: issued_at required", ErrBadFormat)
	}
	if p.Prev != nil && !hashRe.MatchString(*p.Prev) {
		return nil, fmt.Errorf("%w: prev must be sha256:<64 hex>", ErrBadFormat)
	}
	if p.Values == nil {
		p.Values = map[string]string{}
	}
	if err := ValidateValues(p.Values); err != nil {
		return nil, err
	}
	return &p, nil
}

// ValidateValues enforces key/value constraints.
func ValidateValues(values map[string]string) error {
	for k, v := range values {
		if len(k) > MaxKeyLen || !keyRe.MatchString(k) {
			return fmt.Errorf("%w: invalid key %q", ErrBadFormat, k)
		}
		if len(v) > MaxValueLen {
			return fmt.Errorf("%w: value for %q exceeds %d bytes", ErrTooLarge, k, MaxValueLen)
		}
	}
	return nil
}

// Verify performs steps 1-3 of the verification order: known kid, valid
// signature over the exact payload bytes, parseable payload. It returns the
// raw payload bytes (for hashing) and the parsed payload.
func Verify(e Envelope, keys KeySet) ([]byte, *Payload, error) {
	pub, ok := keys[e.Kid]
	if !ok {
		return nil, nil, fmt.Errorf("%w: %s", ErrUnknownKey, e.Kid)
	}
	payload, err := b64.DecodeString(e.Payload)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: payload base64url", ErrBadFormat)
	}
	sig, err := b64.DecodeString(e.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, nil, fmt.Errorf("%w: sig must be 64 bytes base64url", ErrBadFormat)
	}
	if !ed25519.Verify(pub, signInput(payload), sig) {
		return nil, nil, ErrBadSig
	}
	p, err := ParsePayload(payload)
	if err != nil {
		return nil, nil, err
	}
	if p.Kid != e.Kid {
		return nil, nil, fmt.Errorf("%w: envelope kid %s != payload kid %s", ErrBadFormat, e.Kid, p.Kid)
	}
	return payload, p, nil
}

// State is what a client currently holds.
type State struct {
	Version int64
	Hash    string
}

// CheckOptions drives steps 4-8 (client-side policy).
type CheckOptions struct {
	Project    string
	Env        string
	Current    State
	Now        time.Time
	OnStale    string // "warn" (default) | "reject"
	MaxPayload int    // 0 = unlimited
}

// CheckResult reports soft findings that did not cause rejection.
type CheckResult struct {
	Gap   bool // prev did not link to current hash
	Stale bool // expires_at passed, OnStale == warn
}

// Check performs steps 4-8 against the client's current state.
func Check(p *Payload, payload []byte, o CheckOptions) (CheckResult, error) {
	var r CheckResult
	if o.MaxPayload > 0 && len(payload) > o.MaxPayload {
		return r, fmt.Errorf("%w: payload %d > %d", ErrTooLarge, len(payload), o.MaxPayload)
	}
	if p.Project != o.Project || p.Env != o.Env {
		return r, fmt.Errorf("%w: payload %s/%s, expected %s/%s", ErrMismatch, p.Project, p.Env, o.Project, o.Env)
	}
	if p.Version <= o.Current.Version {
		return r, fmt.Errorf("%w: got %d, current %d", ErrRollback, p.Version, o.Current.Version)
	}
	now := o.Now
	if now.IsZero() {
		now = time.Now()
	}
	if p.IssuedAt > now.Unix()+ClockSkew {
		return r, fmt.Errorf("%w: issued_at %d", ErrFuture, p.IssuedAt)
	}
	if p.ExpiresAt != nil && now.Unix() > *p.ExpiresAt {
		r.Stale = true
		if o.OnStale == "reject" {
			return r, fmt.Errorf("%w: expired at %d", ErrStale, *p.ExpiresAt)
		}
	}
	if o.Current.Version > 0 && (p.Prev == nil || *p.Prev != o.Current.Hash) {
		r.Gap = true
	}
	return r, nil
}

// CheckNext is the strict server-side rule when accepting a release:
// version must be exactly latest+1 and prev must equal the latest hash
// (nil for the genesis release).
func CheckNext(p *Payload, latestVersion int64, latestHash string) error {
	if p.Version != latestVersion+1 {
		return fmt.Errorf("%w: version %d, expected %d", ErrBadChain, p.Version, latestVersion+1)
	}
	if latestVersion == 0 {
		if p.Prev != nil {
			return fmt.Errorf("%w: genesis must have prev=null", ErrBadChain)
		}
		return nil
	}
	if p.Prev == nil || *p.Prev != latestHash {
		return fmt.Errorf("%w: prev does not match latest hash", ErrBadChain)
	}
	return nil
}

// ChainItem is one entry of the public chain endpoint. Payload is omitted
// once pruned by retention; hash/prev links remain verifiable.
type ChainItem struct {
	Version  int64   `json:"version"`
	Hash     string  `json:"hash"`
	Prev     *string `json:"prev"`
	Kid      string  `json:"kid"`
	Sig      string  `json:"sig"`
	IssuedAt int64   `json:"issued_at"`
	Payload  string  `json:"payload,omitempty"`
}

// VerifyChain checks consecutive versions, prev links, and, where payload is
// present, that hash and signature match. Items may be in any order.
func VerifyChain(items []ChainItem, keys KeySet) error {
	if len(items) == 0 {
		return nil
	}
	sorted := make([]ChainItem, len(items))
	copy(sorted, items)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Version < sorted[j].Version })
	for i, it := range sorted {
		if i == 0 {
			if it.Version == 1 && it.Prev != nil {
				return fmt.Errorf("%w: genesis has prev", ErrBadChain)
			}
		} else {
			prev := sorted[i-1]
			if it.Version != prev.Version+1 {
				return fmt.Errorf("%w: version gap %d -> %d", ErrBadChain, prev.Version, it.Version)
			}
			if it.Prev == nil || *it.Prev != prev.Hash {
				return fmt.Errorf("%w: v%d prev does not link to v%d", ErrBadChain, it.Version, prev.Version)
			}
		}
		if it.Payload == "" {
			continue
		}
		raw, p, err := Verify(Envelope{Payload: it.Payload, Sig: it.Sig, Kid: it.Kid}, keys)
		if err != nil {
			return fmt.Errorf("v%d: %w", it.Version, err)
		}
		if Hash(raw) != it.Hash {
			return fmt.Errorf("%w: v%d hash mismatch", ErrBadChain, it.Version)
		}
		if p.Version != it.Version {
			return fmt.Errorf("%w: v%d payload version %d", ErrBadChain, it.Version, p.Version)
		}
		if (p.Prev == nil) != (it.Prev == nil) || (p.Prev != nil && *p.Prev != *it.Prev) {
			return fmt.Errorf("%w: v%d prev mismatch payload/item", ErrBadChain, it.Version)
		}
	}
	return nil
}
