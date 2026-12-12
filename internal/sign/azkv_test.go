package sign

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/hugr-lab/tresor-server/internal/material"
	"github.com/hugr-lab/tresor-server/internal/sign/signtest"
)

// every Key Vault algorithm: a key made non-exportable, its version's public half, a signature (ES as DER) that
// verifies; Ed25519 and ML-DSA not made
func TestAzKVMakesAndSigns(t *testing.T) {
	v := signtest.NewVault(t)
	m := AzKVMaker{Ops: v.Ops()}
	ctx := context.Background()
	for _, name := range []string{"rsa-2048-pkcs1v15-sha256", "rsa-2048-pss-sha512", "rsa-3072-pkcs1v15-sha384",
		"ecdsa-p256-sha256", "ecdsa-p384-sha384"} {
		a, _ := Lookup(name)
		if !m.Serves(a) {
			t.Fatalf("%s not served", name)
		}
		key, err := m.Make(ctx, a, "")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		vs, err := m.Versions(ctx, key, a)
		if err != nil || len(vs) != 1 {
			t.Fatalf("%s: %v %v", name, vs, err)
		}
		d := digest(a.Hash, []byte("x"))
		sig, err := m.Sign(ctx, key, vs[0].ID, a, d)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := Verify(a, vs[0].Public, d, sig, ""); err != nil {
			t.Fatalf("%s: Key Vault's signature: %v", name, err)
		}
	}
	if !strings.Contains(string(v.Created[0]), `"exportable":false`) || strings.Contains(string(v.Created[0]), "release_policy") {
		t.Fatalf("made exportable: %s", v.Created[0])
	}
	for _, name := range []string{"ed25519", "ml-dsa-65"} {
		a, _ := Lookup(name)
		if m.Serves(a) {
			t.Errorf("%s served", name)
		}
		if _, err := m.Make(ctx, a, ""); !errors.Is(err, ErrKeyType) {
			t.Errorf("%s: %v", name, err)
		}
	}
	hsm := AzKVMaker{Ops: v.Ops(), HSM: true}
	a, _ := Lookup("ecdsa-p256-sha256")
	if _, err := hsm.Make(ctx, a, ""); err != nil || !strings.Contains(string(v.Created[len(v.Created)-1]), `"EC-HSM"`) {
		t.Fatalf("hsm: %v %s", err, v.Created[len(v.Created)-1])
	}
}

// the rotation policy: days, 28 at least; a rotation in the vault adds a version; a disabled or expired version is
// not listed; delete and purge, purge protection said
func TestAzKVRotationAndDelete(t *testing.T) {
	v := signtest.NewVault(t)
	m := AzKVMaker{Ops: v.Ops()}
	ctx := context.Background()
	a, _ := Lookup("ecdsa-p256-sha256")
	for _, bad := range []string{"12h", "27d", "30m"} {
		if _, err := m.Make(ctx, a, bad); !errors.Is(err, ErrKeyType) {
			t.Errorf("rotation %s: %v", bad, err)
		}
	}
	key, err := m.Make(ctx, a, "90d")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(v.Policies[key]), `"timeAfterCreate":"P90D"`) || !strings.Contains(string(v.Policies[key]), `"Rotate"`) {
		t.Fatalf("policy: %s", v.Policies[key])
	}
	if err := m.SetRotation(ctx, key, ""); err != nil || strings.Contains(string(v.Policies[key]), "Rotate") {
		t.Fatalf("rotation off: %v %s", err, v.Policies[key])
	}
	v.Rotate(key)
	vs, err := m.Versions(ctx, key, a)
	if err != nil || len(vs) != 2 || vs[0].Public.Fingerprint == vs[1].Public.Fingerprint {
		t.Fatalf("after a rotation: %v %v", vs, err)
	}
	d := digest(a.Hash, []byte("x"))
	if sig, err := m.Sign(ctx, key, vs[0].ID, a, d); err != nil || Verify(a, vs[0].Public, d, sig, "") != nil {
		t.Fatalf("the older version: %v", err)
	}
	v.Expire(key, 0, time.Now().Add(-time.Hour))
	if vs, _ := m.Versions(ctx, key, a); len(vs) != 1 || vs[0].ID != "v01" {
		t.Fatalf("an expired version listed: %v", vs)
	}
	if err := m.Destroy(ctx, key); err != nil {
		t.Fatal(err)
	}
	if v.Deleted[key] {
		t.Fatal("deleted, not purged")
	}
	if _, err := m.Versions(ctx, key, a); !errors.Is(err, material.ErrKeyGone) {
		t.Fatalf("after destroy: %v", err)
	}
	if err := m.Destroy(ctx, key); err != nil {
		t.Fatalf("a destroy of one gone: %v", err)
	}
	v.Protect = true
	key2, _ := m.Make(ctx, a, "")
	if err := m.Destroy(ctx, key2); !errors.Is(err, ErrPurgeRefused) {
		t.Fatalf("under purge protection: %v", err)
	}
}

// failures by class: 403 refused, 429 and 5xx unavailable
func TestAzKVFailures(t *testing.T) {
	v := signtest.NewVault(t)
	m := AzKVMaker{Ops: v.Ops()}
	a, _ := Lookup("ecdsa-p256-sha256")
	key, _ := m.Make(context.Background(), a, "")
	for status, want := range map[int]error{403: material.ErrKeyRefused, 429: material.ErrKeyUnavailable, 503: material.ErrKeyUnavailable} {
		v.Fail = status
		if _, err := m.Versions(context.Background(), key, a); !errors.Is(err, want) {
			t.Errorf("%d: %v", status, err)
		}
	}
}

// a source's keys made outside: within allow[].keys, never the made vault nor the service's own keys
func TestAzKVSourceParse(t *testing.T) {
	s := AzKVSource{Allow: []AzKVAllow{{Vault: "corp-kv", Keys: []string{"release-"}}}, Made: "tresor-sign",
		Reserved: map[string]bool{"corp-kv/release-kek": true}}
	if key, err := s.Parse("Corp-KV/release-2026"); err != nil || key != "corp-kv/release-2026" {
		t.Fatalf("%q %v", key, err)
	}
	for _, where := range []string{"corp-kv/other", "tresor-sign/k0a", "corp-kv/release-kek", "corp-kv", "corp-kv/a/b", "x/release-1"} {
		if _, err := s.Parse(where); err == nil {
			t.Errorf("%s admitted", where)
		}
	}
}
