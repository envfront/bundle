// Package keys implements the client-side key material formats used by envfront:
//
//   - User key: an X25519 keypair whose private half is encrypted with a KEK
//     derived from a passphrase (Argon2id) and optionally a recovery key (HKDF).
//   - Grant: a project signing key wrapped for one recipient's X25519 public
//     key (ephemeral ECDH + HKDF-SHA256 + AES-256-GCM).
//
// The server only ever stores the encrypted blobs produced here. The same
// formats are implemented in TypeScript for the dashboard; testdata/vectors.json
// is the interop contract.
package keys

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	UserKeyAAD   = "envfront/userkey/v1"
	GrantInfo    = "envfront/grant/v1"
	RecoveryInfo = "envfront/recovery/v1"

	SaltLen          = 16
	NonceLen         = 12
	KeyLen           = 32
	RecoveryKeyBytes = 20 // -> 32 base32 chars
)

var (
	ErrDecrypt   = errors.New("decrypt_failed")
	ErrBadFormat = errors.New("bad_format")

	b64 = base64.RawURLEncoding
	b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

	// DefaultKDF: Argon2id 64 MiB, 3 passes, 1 lane.
	DefaultKDF = KDFParams{M: 64 * 1024, T: 3, P: 1}
)

// KDFParams are Argon2id parameters (M in KiB).
type KDFParams struct {
	M uint32 `json:"m"`
	T uint32 `json:"t"`
	P uint8  `json:"p"`
}

// UserKeyBlob is what the server stores for a user's X25519 key.
type UserKeyBlob struct {
	Pub             string    `json:"pub"`
	Salt            string    `json:"salt"`
	KDF             KDFParams `json:"kdf"`
	Nonce           string    `json:"nonce"`
	PrivEnc         string    `json:"priv_enc"`
	RecoveryNonce   string    `json:"recovery_nonce,omitempty"`
	RecoveryPrivEnc string    `json:"recovery_priv_enc,omitempty"`
}

// Grant is a project signing key wrapped for one recipient.
type Grant struct {
	EPK   string `json:"epk"`
	Nonce string `json:"nonce"`
	CT    string `json:"ct"`
}

// GenerateX25519 returns raw 32-byte private and public keys.
func GenerateX25519(r io.Reader) (priv, pub []byte, err error) {
	if r == nil {
		r = rand.Reader
	}
	k, err := ecdh.X25519().GenerateKey(r)
	if err != nil {
		return nil, nil, err
	}
	return k.Bytes(), k.PublicKey().Bytes(), nil
}

// PublicFromPrivate derives the X25519 public key.
func PublicFromPrivate(priv []byte) ([]byte, error) {
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return k.PublicKey().Bytes(), nil
}

// DeriveKEK runs Argon2id over the passphrase.
func DeriveKEK(passphrase string, salt []byte, p KDFParams) []byte {
	return argon2.IDKey([]byte(passphrase), salt, p.T, p.M, p.P, KeyLen)
}

func gcm(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func seal(key, nonce, pt []byte, aad string) ([]byte, error) {
	g, err := gcm(key)
	if err != nil {
		return nil, err
	}
	return g.Seal(nil, nonce, pt, []byte(aad)), nil
}

func open(key, nonce, ct []byte, aad string) ([]byte, error) {
	g, err := gcm(key)
	if err != nil {
		return nil, err
	}
	pt, err := g.Open(nil, nonce, ct, []byte(aad))
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

func randBytes(r io.Reader, n int) ([]byte, error) {
	if r == nil {
		r = rand.Reader
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}

// EncryptUserKey builds the blob for a fresh or re-encrypted user key.
// recovery may be "" to skip the recovery copy.
func EncryptUserKey(priv, pub []byte, passphrase, recovery string, p KDFParams, r io.Reader) (UserKeyBlob, error) {
	var out UserKeyBlob
	if len(priv) != KeyLen || len(pub) != KeyLen {
		return out, fmt.Errorf("%w: keys must be 32 bytes", ErrBadFormat)
	}
	salt, err := randBytes(r, SaltLen)
	if err != nil {
		return out, err
	}
	nonce, err := randBytes(r, NonceLen)
	if err != nil {
		return out, err
	}
	kek := DeriveKEK(passphrase, salt, p)
	ct, err := seal(kek, nonce, priv, UserKeyAAD)
	if err != nil {
		return out, err
	}
	out = UserKeyBlob{Pub: b64.EncodeToString(pub), Salt: b64.EncodeToString(salt), KDF: p,
		Nonce: b64.EncodeToString(nonce), PrivEnc: b64.EncodeToString(ct)}
	if recovery != "" {
		rkek, err := RecoveryKEK(recovery, salt)
		if err != nil {
			return out, err
		}
		rnonce, err := randBytes(r, NonceLen)
		if err != nil {
			return out, err
		}
		rct, err := seal(rkek, rnonce, priv, UserKeyAAD)
		if err != nil {
			return out, err
		}
		out.RecoveryNonce = b64.EncodeToString(rnonce)
		out.RecoveryPrivEnc = b64.EncodeToString(rct)
	}
	return out, nil
}

// DecryptUserKey recovers the private key with the passphrase.
func DecryptUserKey(b UserKeyBlob, passphrase string) ([]byte, error) {
	salt, nonce, ct, err := decode3(b.Salt, b.Nonce, b.PrivEnc)
	if err != nil {
		return nil, err
	}
	return open(DeriveKEK(passphrase, salt, b.KDF), nonce, ct, UserKeyAAD)
}

// DecryptUserKeyRecovery recovers the private key with the recovery key.
func DecryptUserKeyRecovery(b UserKeyBlob, recovery string) ([]byte, error) {
	if b.RecoveryPrivEnc == "" {
		return nil, fmt.Errorf("%w: no recovery copy", ErrBadFormat)
	}
	salt, nonce, ct, err := decode3(b.Salt, b.RecoveryNonce, b.RecoveryPrivEnc)
	if err != nil {
		return nil, err
	}
	kek, err := RecoveryKEK(recovery, salt)
	if err != nil {
		return nil, err
	}
	return open(kek, nonce, ct, UserKeyAAD)
}

// NewRecoveryKey returns 32 uppercase base32 chars (160 bits), unformatted.
func NewRecoveryKey(r io.Reader) (string, error) {
	b, err := randBytes(r, RecoveryKeyBytes)
	if err != nil {
		return "", err
	}
	return b32.EncodeToString(b), nil
}

// NormalizeRecoveryKey strips separators/whitespace and uppercases.
func NormalizeRecoveryKey(s string) string {
	var sb strings.Builder
	for _, c := range strings.ToUpper(s) {
		if (c >= 'A' && c <= 'Z') || (c >= '2' && c <= '7') {
			sb.WriteRune(c)
		}
	}
	return sb.String()
}

// FormatRecoveryKey renders XXXX-XXXX-... for display.
func FormatRecoveryKey(s string) string {
	s = NormalizeRecoveryKey(s)
	parts := make([]string, 0, len(s)/4+1)
	for i := 0; i < len(s); i += 4 {
		end := i + 4
		if end > len(s) {
			end = len(s)
		}
		parts = append(parts, s[i:end])
	}
	return strings.Join(parts, "-")
}

// RecoveryKEK derives the KEK from a recovery key via HKDF-SHA256.
func RecoveryKEK(recovery string, salt []byte) ([]byte, error) {
	ikm, err := b32.DecodeString(NormalizeRecoveryKey(recovery))
	if err != nil || len(ikm) != RecoveryKeyBytes {
		return nil, fmt.Errorf("%w: recovery key", ErrBadFormat)
	}
	return hkdf.Key(sha256.New, ikm, salt, RecoveryInfo, KeyLen)
}

// Wrap encrypts secret for recipientPub (raw X25519 32 bytes).
func Wrap(secret, recipientPub []byte, r io.Reader) (Grant, error) {
	var g Grant
	if r == nil {
		r = rand.Reader
	}
	curve := ecdh.X25519()
	rpub, err := curve.NewPublicKey(recipientPub)
	if err != nil {
		return g, fmt.Errorf("%w: recipient pub", ErrBadFormat)
	}
	esk, err := curve.GenerateKey(r)
	if err != nil {
		return g, err
	}
	epk := esk.PublicKey().Bytes()
	shared, err := esk.ECDH(rpub)
	if err != nil {
		return g, err
	}
	key, err := grantKey(shared, epk, recipientPub)
	if err != nil {
		return g, err
	}
	nonce, err := randBytes(r, NonceLen)
	if err != nil {
		return g, err
	}
	ct, err := seal(key, nonce, secret, GrantInfo)
	if err != nil {
		return g, err
	}
	return Grant{EPK: b64.EncodeToString(epk), Nonce: b64.EncodeToString(nonce), CT: b64.EncodeToString(ct)}, nil
}

// Unwrap decrypts a grant with the recipient's raw X25519 private key.
func Unwrap(g Grant, recipientPriv []byte) ([]byte, error) {
	epk, nonce, ct, err := decode3(g.EPK, g.Nonce, g.CT)
	if err != nil {
		return nil, err
	}
	curve := ecdh.X25519()
	sk, err := curve.NewPrivateKey(recipientPriv)
	if err != nil {
		return nil, fmt.Errorf("%w: recipient priv", ErrBadFormat)
	}
	pk, err := curve.NewPublicKey(epk)
	if err != nil {
		return nil, fmt.Errorf("%w: epk", ErrBadFormat)
	}
	shared, err := sk.ECDH(pk)
	if err != nil {
		return nil, err
	}
	key, err := grantKey(shared, epk, sk.PublicKey().Bytes())
	if err != nil {
		return nil, err
	}
	return open(key, nonce, ct, GrantInfo)
}

func grantKey(shared, epk, recipientPub []byte) ([]byte, error) {
	info := make([]byte, 0, len(GrantInfo)+len(epk)+len(recipientPub))
	info = append(info, GrantInfo...)
	info = append(info, epk...)
	info = append(info, recipientPub...)
	return hkdf.Key(sha256.New, shared, nil, string(info), KeyLen)
}

func decode3(a, b, c string) ([]byte, []byte, []byte, error) {
	x, err := b64.DecodeString(a)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: base64url", ErrBadFormat)
	}
	y, err := b64.DecodeString(b)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: base64url", ErrBadFormat)
	}
	z, err := b64.DecodeString(c)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: base64url", ErrBadFormat)
	}
	return x, y, z, nil
}
