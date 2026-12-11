package keys

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"testing"
)

var update = flag.Bool("update", false, "regenerate testdata/vectors.json")

// detRand yields a deterministic byte stream: sha256(seed || counter).
type detRand struct {
	seed []byte
	ctr  uint64
	buf  []byte
}

func (d *detRand) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		if len(d.buf) == 0 {
			h := sha256.New()
			h.Write(d.seed)
			var c [8]byte
			for i := 0; i < 8; i++ {
				c[i] = byte(d.ctr >> (8 * i))
			}
			h.Write(c[:])
			d.buf = h.Sum(nil)
			d.ctr++
		}
		m := copy(p[n:], d.buf)
		d.buf = d.buf[m:]
		n += m
	}
	return n, nil
}

func TestUserKeyRoundTrip(t *testing.T) {
	priv, pub, err := GenerateX25519(nil)
	if err != nil {
		t.Fatal(err)
	}
	rec, _ := NewRecoveryKey(nil)
	blob, err := EncryptUserKey(priv, pub, "correct horse", rec, KDFParams{M: 8 * 1024, T: 1, P: 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecryptUserKey(blob, "correct horse")
	if err != nil || !bytes.Equal(got, priv) {
		t.Fatal("passphrase decrypt", err)
	}
	if _, err := DecryptUserKey(blob, "wrong"); !errors.Is(err, ErrDecrypt) {
		t.Fatal("wrong passphrase must fail", err)
	}
	got, err = DecryptUserKeyRecovery(blob, FormatRecoveryKey(rec))
	if err != nil || !bytes.Equal(got, priv) {
		t.Fatal("recovery decrypt", err)
	}
	if len(rec) != 32 || len(FormatRecoveryKey(rec)) != 39 {
		t.Fatal("recovery key shape", rec, FormatRecoveryKey(rec))
	}
}

func TestGrantRoundTrip(t *testing.T) {
	priv, pub, _ := GenerateX25519(nil)
	secret := bytes.Repeat([]byte{7}, 32)
	g, err := Wrap(secret, pub, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Unwrap(g, priv)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatal(err)
	}
	other, _, _ := GenerateX25519(nil)
	if _, err := Unwrap(g, other); !errors.Is(err, ErrDecrypt) {
		t.Fatal("other key must fail", err)
	}
}

type vectors struct {
	UserKey struct {
		Passphrase  string      `json:"passphrase"`
		RecoveryKey string      `json:"recovery_key"`
		PrivHex     string      `json:"priv_hex"`
		Blob        UserKeyBlob `json:"blob"`
	} `json:"user_key"`
	Grant struct {
		RecipientPrivHex string `json:"recipient_priv_hex"`
		RecipientPubHex  string `json:"recipient_pub_hex"`
		SecretHex        string `json:"secret_hex"`
		Grant            Grant  `json:"grant"`
	} `json:"grant"`
}

func TestVectors(t *testing.T) {
	const path = "testdata/vectors.json"
	if *update {
		r := &detRand{seed: []byte("envfront-keys-vectors")}
		var v vectors
		priv, pub, _ := GenerateX25519(r)
		rec, _ := NewRecoveryKey(r)
		blob, err := EncryptUserKey(priv, pub, "correct horse battery staple", rec, DefaultKDF, r)
		if err != nil {
			t.Fatal(err)
		}
		v.UserKey.Passphrase = "correct horse battery staple"
		v.UserKey.RecoveryKey = FormatRecoveryKey(rec)
		v.UserKey.PrivHex = hex.EncodeToString(priv)
		v.UserKey.Blob = blob

		rpriv, rpub, _ := GenerateX25519(r)
		secret := sha256.Sum256([]byte("project-signing-seed"))
		g, err := Wrap(secret[:], rpub, r)
		if err != nil {
			t.Fatal(err)
		}
		v.Grant.RecipientPrivHex = hex.EncodeToString(rpriv)
		v.Grant.RecipientPubHex = hex.EncodeToString(rpub)
		v.Grant.SecretHex = hex.EncodeToString(secret[:])
		v.Grant.Grant = g
		b, _ := json.MarshalIndent(v, "", "  ")
		if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	want, _ := hex.DecodeString(v.UserKey.PrivHex)
	got, err := DecryptUserKey(v.UserKey.Blob, v.UserKey.Passphrase)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("vector passphrase", err)
	}
	got, err = DecryptUserKeyRecovery(v.UserKey.Blob, v.UserKey.RecoveryKey)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("vector recovery", err)
	}
	pub, _ := PublicFromPrivate(want)
	if hex.EncodeToString(pub) != "" && b64.EncodeToString(pub) != v.UserKey.Blob.Pub {
		t.Fatal("pub mismatch")
	}
	rpriv, _ := hex.DecodeString(v.Grant.RecipientPrivHex)
	secret, _ := hex.DecodeString(v.Grant.SecretHex)
	got, err = Unwrap(v.Grant.Grant, rpriv)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatal("vector grant", err)
	}
}
