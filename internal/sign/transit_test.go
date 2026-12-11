package sign

import (
	"context"
	"crypto"
	"errors"
	"net/http"
	"testing"

	"github.com/hugr-lab/tresor-server/internal/material"
	"github.com/hugr-lab/tresor-server/internal/vault"
	"github.com/hugr-lab/tresor-server/internal/vault/vaulttest"
)

func transitOf(t *testing.T, s vaulttest.Server) Transit {
	t.Helper()
	c, err := vault.New(vault.Config{Address: s.Address, Auth: vault.Auth{Method: "token_file", TokenFile: s.TokenFile(t)}})
	if err != nil {
		t.Fatal(err)
	}
	return Transit{V: c, Mount: s.Mount(t, "transit")}
}

// every Transit algorithm against OpenBao and Vault: made non-exportable, signed by the version named, verified
func TestTransitSigns(t *testing.T) {
	for _, s := range vaulttest.Servers(t) {
		t.Run(s.Name, func(t *testing.T) {
			tr := transitOf(t, s)
			ctx := context.Background()
			for _, name := range []string{"rsa-2048-pkcs1v15-sha256", "rsa-2048-pss-sha384", "ecdsa-p256-sha256",
				"ecdsa-p384-sha384", "ed25519"} {
				a, _ := Lookup(name)
				key := "k-" + name
				if err := tr.Create(ctx, key, a, ""); err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				vs, err := tr.Versions(ctx, key, a)
				if err != nil || len(vs) != 1 || vs[0].Number != 1 {
					t.Fatalf("%s: %v %v", name, vs, err)
				}
				input := []byte("the message")
				if a.Prehashed() {
					input = digest(a.Hash, input)
				}
				sig, err := tr.Sign(ctx, key, 1, a, input)
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				if err := Verify(a, vs[0].Public, input, sig, ""); err != nil {
					t.Fatalf("%s: Transit's signature: %v", name, err)
				}
				var cfg struct {
					Data struct {
						Exportable bool `json:"exportable"`
						Backup     bool `json:"allow_plaintext_backup"`
					} `json:"data"`
				}
				s.Call(t, http.MethodGet, tr.Mount+"/keys/"+key, nil, &cfg)
				if cfg.Data.Exportable || cfg.Data.Backup {
					t.Fatalf("%s: exportable", name)
				}
			}
		})
	}
}

// a rotation in Transit adds a version that signs at once; one raised past min_decryption_version leaves the list;
// the rotation period set, changed and off; delete
func TestTransitVersions(t *testing.T) {
	for _, s := range vaulttest.Servers(t) {
		t.Run(s.Name, func(t *testing.T) {
			tr := transitOf(t, s)
			ctx := context.Background()
			a, _ := Lookup("ecdsa-p256-sha256")
			if err := tr.Create(ctx, "k", a, "90d"); err != nil {
				t.Fatal(err)
			}
			var cfg struct {
				Data struct {
					Period int64 `json:"auto_rotate_period"`
				} `json:"data"`
			}
			s.Call(t, http.MethodGet, tr.Mount+"/keys/k", nil, &cfg)
			if cfg.Data.Period != 90*24*3600 {
				t.Fatalf("auto_rotate_period: %d", cfg.Data.Period)
			}
			s.Call(t, http.MethodPost, tr.Mount+"/keys/k/rotate", nil, nil)
			vs, err := tr.Versions(ctx, "k", a)
			if err != nil || len(vs) != 2 || vs[0].Public.Fingerprint == vs[1].Public.Fingerprint {
				t.Fatalf("%v %v", vs, err)
			}
			d := digest(crypto.SHA256, []byte("x"))
			for _, v := range vs {
				sig, err := tr.Sign(ctx, "k", v.Number, a, d)
				if err != nil || Verify(a, v.Public, d, sig, "") != nil {
					t.Fatalf("version %d: %v", v.Number, err)
				}
			}
			s.Call(t, http.MethodPost, tr.Mount+"/keys/k/config", map[string]any{"min_decryption_version": 2}, nil)
			if vs, err := tr.Versions(ctx, "k", a); err != nil || len(vs) != 1 || vs[0].Number != 2 {
				t.Fatalf("after min_decryption_version: %v %v", vs, err)
			}
			if err := tr.SetRotation(ctx, "k", "30d"); err != nil {
				t.Fatal(err)
			}
			if err := tr.SetRotation(ctx, "k", ""); err != nil {
				t.Fatal(err)
			}
			s.Call(t, http.MethodGet, tr.Mount+"/keys/k", nil, &cfg)
			if cfg.Data.Period != 0 {
				t.Fatalf("rotation off: %d", cfg.Data.Period)
			}
			if err := tr.Delete(ctx, "k"); err != nil {
				t.Fatal(err)
			}
			if _, err := tr.Versions(ctx, "k", a); !errors.Is(err, material.ErrKeyGone) {
				t.Fatalf("deleted: %v", err)
			}
			if err := tr.Delete(ctx, "k"); err != nil {
				t.Fatalf("a delete of one gone: %v", err)
			}
		})
	}
}

// ML-DSA: community Vault and OpenBao make none - the write's 422, not an outage
func TestTransitMLDSARefused(t *testing.T) {
	for _, s := range vaulttest.Servers(t) {
		t.Run(s.Name, func(t *testing.T) {
			tr := transitOf(t, s)
			a, _ := Lookup("ml-dsa-65")
			if err := tr.Create(context.Background(), "pq", a, ""); !errors.Is(err, ErrKeyType) {
				t.Fatalf("%v", err)
			}
		})
	}
}
