package bundle

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "regenerate testdata/vectors.json")

func seedKey(label string) ed25519.PrivateKey {
	s := sha256.Sum256([]byte(label))
	return ed25519.NewKeyFromSeed(s[:])
}

func ptr[T any](v T) *T { return &v }

func mk(t *testing.T, priv ed25519.PrivateKey, version int64, prev *string) (Envelope, []byte, *Payload) {
	t.Helper()
	p := &Payload{
		V: 1, Project: "prj_test", Env: "production", Version: version,
		IssuedAt: 1730700000 + version, Prev: prev, Kid: KID(priv.Public().(ed25519.PublicKey)),
		Values: map[string]string{"API_URL": "https://api.example.com", "FEATURE_X": "true", "EMPTY": ""},
	}
	raw, err := Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return Sign(priv, raw), raw, p
}

func TestRoundTrip(t *testing.T) {
	priv := seedKey("rt")
	pub := priv.Public().(ed25519.PublicKey)
	ks, err := NewKeySet(EncodePublicKey(pub))
	if err != nil {
		t.Fatal(err)
	}
	env, raw, _ := mk(t, priv, 1, nil)
	got, p, err := Verify(env, ks)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(raw) || p.Version != 1 || p.Values["API_URL"] != "https://api.example.com" {
		t.Fatalf("bad verify: %+v", p)
	}
	if _, err := Check(p, raw, CheckOptions{Project: "prj_test", Env: "production", Now: time.Unix(1730700100, 0)}); err != nil {
		t.Fatal(err)
	}
}

func TestRejects(t *testing.T) {
	priv := seedKey("rej")
	other := seedKey("other")
	pub := priv.Public().(ed25519.PublicKey)
	ks, _ := NewKeySet(EncodePublicKey(pub))
	env, raw, p := mk(t, priv, 5, ptr("sha256:aa"))
	now := time.Unix(1730700100, 0)

	t.Run("unknown_key", func(t *testing.T) {
		e := env
		e.Kid = "k_deadbeef"
		if _, _, err := Verify(e, ks); !errors.Is(err, ErrUnknownKey) {
			t.Fatal(err)
		}
	})
	t.Run("tamper_payload", func(t *testing.T) {
		mod := []byte(string(raw))
		mod[len(mod)-2] ^= 1
		e := Sign(other, mod) // wrong key
		e.Kid = env.Kid
		if _, _, err := Verify(e, ks); !errors.Is(err, ErrBadSig) {
			t.Fatal(err)
		}
		e2 := env
		e2.Payload = b64.EncodeToString(mod)
		if _, _, err := Verify(e2, ks); !errors.Is(err, ErrBadSig) {
			t.Fatal(err)
		}
	})
	t.Run("mismatch", func(t *testing.T) {
		if _, err := Check(p, raw, CheckOptions{Project: "prj_x", Env: "production", Now: now}); !errors.Is(err, ErrMismatch) {
			t.Fatal(err)
		}
	})
	t.Run("rollback", func(t *testing.T) {
		if _, err := Check(p, raw, CheckOptions{Project: "prj_test", Env: "production", Now: now, Current: State{Version: 5}}); !errors.Is(err, ErrRollback) {
			t.Fatal(err)
		}
	})
	t.Run("future", func(t *testing.T) {
		if _, err := Check(p, raw, CheckOptions{Project: "prj_test", Env: "production", Now: time.Unix(1730000000, 0)}); !errors.Is(err, ErrFuture) {
			t.Fatal(err)
		}
	})
	t.Run("stale", func(t *testing.T) {
		q := *p
		q.ExpiresAt = ptr(int64(1730700050))
		r, err := Check(&q, raw, CheckOptions{Project: "prj_test", Env: "production", Now: now})
		if err != nil || !r.Stale {
			t.Fatal(r, err)
		}
		if _, err := Check(&q, raw, CheckOptions{Project: "prj_test", Env: "production", Now: now, OnStale: "reject"}); !errors.Is(err, ErrStale) {
			t.Fatal(err)
		}
	})
	t.Run("gap", func(t *testing.T) {
		r, err := Check(p, raw, CheckOptions{Project: "prj_test", Env: "production", Now: now, Current: State{Version: 3, Hash: "sha256:bb"}})
		if err != nil || !r.Gap {
			t.Fatal(r, err)
		}
	})
	t.Run("too_large", func(t *testing.T) {
		if _, err := Check(p, raw, CheckOptions{Project: "prj_test", Env: "production", Now: now, MaxPayload: 10}); !errors.Is(err, ErrTooLarge) {
			t.Fatal(err)
		}
	})
	t.Run("bad_prev_format", func(t *testing.T) {
		if _, err := ParsePayload([]byte(`{"v":1,"project":"p","env":"e","version":1,"issued_at":1,"prev":"sha256:ab","kid":"k","values":{}}`)); !errors.Is(err, ErrBadFormat) {
			t.Fatal(err)
		}
	})
	t.Run("bad_key_name", func(t *testing.T) {
		if err := ValidateValues(map[string]string{"lower": "x"}); !errors.Is(err, ErrBadFormat) {
			t.Fatal(err)
		}
	})
}

func TestChain(t *testing.T) {
	priv := seedKey("chain")
	ks, _ := NewKeySet(EncodePublicKey(priv.Public().(ed25519.PublicKey)))
	var items []ChainItem
	var prev *string
	var latestHash string
	for v := int64(1); v <= 4; v++ {
		env, raw, p := mk(t, priv, v, prev)
		if err := CheckNext(p, v-1, latestHash); err != nil {
			t.Fatal(err)
		}
		h := Hash(raw)
		items = append(items, ChainItem{Version: v, Hash: h, Prev: prev, Kid: env.Kid, Sig: env.Sig, IssuedAt: p.IssuedAt, Payload: env.Payload})
		prev = ptr(h)
		latestHash = h
	}
	if err := VerifyChain(items, ks); err != nil {
		t.Fatal(err)
	}
	pruned := append([]ChainItem{}, items...)
	pruned[0].Payload = ""
	if err := VerifyChain(pruned, ks); err != nil {
		t.Fatal(err)
	}
	broken := append([]ChainItem{}, items...)
	broken[2].Hash = "sha256:00"
	if err := VerifyChain(broken, ks); !errors.Is(err, ErrBadChain) {
		t.Fatal(err)
	}
	gap := []ChainItem{items[0], items[2]}
	if err := VerifyChain(gap, ks); !errors.Is(err, ErrBadChain) {
		t.Fatal(err)
	}
	if err := CheckNext(&Payload{Version: 3, Prev: ptr("sha256:zz")}, 2, "sha256:yy"); !errors.Is(err, ErrBadChain) {
		t.Fatal(err)
	}
}

// Vectors are shared with the TypeScript implementations (SDK, dashboard).
type vectors struct {
	Domain          string      `json:"domain"`
	Seed            string      `json:"seed_hex"`
	PublicKey       string      `json:"public_key"`
	Kid             string      `json:"kid"`
	PayloadJSON     string      `json:"payload_json"`
	Envelope        Envelope    `json:"envelope"`
	Hash            string      `json:"hash"`
	TamperedPayload string      `json:"tampered_payload"`
	Chain           []ChainItem `json:"chain"`
}

func TestVectors(t *testing.T) {
	const path = "testdata/vectors.json"
	s := sha256.Sum256([]byte("envfront-test-vector-ed25519-seed"))
	priv := ed25519.NewKeyFromSeed(s[:])
	pub := priv.Public().(ed25519.PublicKey)
	ks, _ := NewKeySet(EncodePublicKey(pub))

	if *update {
		var chain []ChainItem
		var prev *string
		var first Envelope
		var firstRaw []byte
		for v := int64(1); v <= 3; v++ {
			p := &Payload{V: 1, Project: "prj_01HX8KTESTVECTOR", Env: "production", Version: v, IssuedAt: 1730700000 + v*10,
				Prev: prev, Kid: KID(pub), Values: map[string]string{"API_URL": "https://api.example.com", "FEATURE_X": "true", "UNICODE": "xin chào <b>&</b>"}}
			if v == 2 {
				p.ExpiresAt = ptr(int64(1800000000))
			}
			raw, _ := Marshal(p)
			env := Sign(priv, raw)
			h := Hash(raw)
			chain = append(chain, ChainItem{Version: v, Hash: h, Prev: prev, Kid: env.Kid, Sig: env.Sig, IssuedAt: p.IssuedAt, Payload: env.Payload})
			if v == 1 {
				first, firstRaw = env, raw
			}
			prev = ptr(h)
		}
		tam := []byte(string(firstRaw))
		tam[len(tam)-3] ^= 1
		out := vectors{Domain: Domain, Seed: hexOf(s[:]), PublicKey: EncodePublicKey(pub), Kid: KID(pub),
			PayloadJSON: string(firstRaw), Envelope: first, Hash: Hash(firstRaw), TamperedPayload: b64.EncodeToString(tam), Chain: chain}
		b, _ := json.MarshalIndent(out, "", "  ")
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
	if v.PublicKey != EncodePublicKey(pub) || v.Kid != KID(pub) {
		t.Fatal("key mismatch with vectors")
	}
	raw, p, err := Verify(v.Envelope, ks)
	if err != nil || Hash(raw) != v.Hash || p.Version != 1 {
		t.Fatal(err)
	}
	if string(raw) != v.PayloadJSON {
		t.Fatal("payload bytes differ")
	}
	e := v.Envelope
	e.Payload = v.TamperedPayload
	if _, _, err := Verify(e, ks); !errors.Is(err, ErrBadSig) {
		t.Fatal("tampered must fail", err)
	}
	if err := VerifyChain(v.Chain, ks); err != nil {
		t.Fatal(err)
	}
}

func hexOf(b []byte) string {
	const h = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, c := range b {
		out[i*2], out[i*2+1] = h[c>>4], h[c&15]
	}
	return string(out)
}
