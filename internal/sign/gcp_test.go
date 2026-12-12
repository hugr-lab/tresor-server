package sign

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"google.golang.org/grpc/codes"

	"github.com/hugr-lab/tresor-server/internal/material"
	"github.com/hugr-lab/tresor-server/internal/sign/signtest"
)

const testRing = "projects/tresor-test/locations/europe-west1/keyRings/tresor-sign"

// every Cloud KMS algorithm: a key made in the ring (waited for while it generates), its version's public half
// (ML-DSA's from NIST's raw bytes), a signature that verifies; RSA only as Cloud KMS has it; no rotation
func TestGCPMakesAndSigns(t *testing.T) {
	gcpPoll = 10 * time.Millisecond
	t.Cleanup(func() { gcpPoll = 500 * time.Millisecond })
	k := signtest.NewCloudKMS(t)
	m := GCPMaker{KMS: k, KeyRing: testRing}
	ctx := context.Background()
	for _, name := range []string{"rsa-2048-pkcs1v15-sha256", "rsa-4096-pss-sha512", "ecdsa-p256-sha256", "ecdsa-p384-sha384",
		"ed25519", "ml-dsa-65"} {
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
		in := []byte("a release")
		if a.Prehashed() {
			in = digest(a.Hash, in)
		} else if a.Kind == KindMLDSA {
			in = bytes.Repeat([]byte("x"), 20000)
		}
		sig, err := m.Sign(ctx, key, vs[0].ID, a, in)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := Verify(a, vs[0].Public, in, sig, ""); err != nil {
			t.Fatalf("%s: Cloud KMS's signature: %v", name, err)
		}
	}
	for _, name := range []string{"rsa-2048-pkcs1v15-sha384", "rsa-3072-pss-sha512"} {
		a, _ := Lookup(name)
		if m.Serves(a) {
			t.Errorf("%s served: Cloud KMS has it not", name)
		}
	}
	a, _ := Lookup("ecdsa-p256-sha256")
	if _, err := m.Make(ctx, a, "90d"); !errors.Is(err, ErrKeyType) {
		t.Fatalf("a rotation: %v", err)
	}
}

// a new version listed and signed with; destroy schedules every version's destruction; a key outside the ring is
// none of the service's; failures by class
func TestGCPVersionsAndDestroy(t *testing.T) {
	k := signtest.NewCloudKMS(t)
	m := GCPMaker{KMS: k, KeyRing: testRing}
	ctx := context.Background()
	a, _ := Lookup("ecdsa-p256-sha256")
	key, _ := m.Make(ctx, a, "")
	k.Rotate(key)
	vs, err := m.Versions(ctx, key, a)
	if err != nil || len(vs) != 2 {
		t.Fatalf("%v %v", vs, err)
	}
	d := digest(a.Hash, []byte("x"))
	if sig, err := m.Sign(ctx, key, vs[1].ID, a, d); err != nil || Verify(a, vs[1].Public, d, sig, "") != nil {
		t.Fatalf("the newer version: %v", err)
	}
	if err := m.Destroy(ctx, key); err != nil {
		t.Fatal(err)
	}
	for _, st := range k.States(key) {
		if st != kmspb.CryptoKeyVersion_DESTROY_SCHEDULED {
			t.Fatalf("states: %v", k.States(key))
		}
	}
	if err := m.Destroy(ctx, key); err != nil {
		t.Fatalf("again: %v", err)
	}
	if _, err := m.Versions(ctx, key, a); !errors.Is(err, material.ErrKeyGone) {
		t.Fatalf("destroyed: %v", err)
	}
	other := k.Add("projects/tresor-test/locations/europe-west1/keyRings/other", "k1", kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256)
	if _, err := m.Versions(ctx, other, a); !errors.Is(err, material.ErrKeyFault) {
		t.Fatalf("a key outside the ring: %v", err)
	}
	failures := map[codes.Code]error{codes.PermissionDenied: material.ErrKeyRefused, codes.Unavailable: material.ErrKeyUnavailable}
	for code, want := range failures {
		k.Fail = code
		src := GCPSource{KMS: k}
		if _, err := src.Versions(ctx, other, a); !errors.Is(err, want) {
			t.Errorf("%s: %v", code, err)
		}
	}
}

// a source's keys made outside: within allow[].keys, never the service's ring
func TestGCPSourceParse(t *testing.T) {
	s := GCPSource{Allow: []GCPAllow{{Project: "corp-keys", Keys: []string{"europe-west1/release/"}}}, Made: testRing}
	if key, err := s.Parse("corp-keys/europe-west1/release/k2026"); err != nil ||
		key != "projects/corp-keys/locations/europe-west1/keyRings/release/cryptoKeys/k2026" {
		t.Fatalf("%q %v", key, err)
	}
	for _, where := range []string{"corp-keys/europe-west1/other/k", "tresor-test/europe-west1/tresor-sign/k1", "corp-keys/europe-west1/release",
		"other-proj/europe-west1/release/k"} {
		if _, err := s.Parse(where); err == nil {
			t.Errorf("%s admitted", where)
		}
	}
}

// the service's own Cloud KMS keys are never a reference's, a version of one included
func TestGCPSourceReserved(t *testing.T) {
	s := GCPSource{Allow: []GCPAllow{{Project: "corp-keys", Keys: []string{"europe-west1/"}}},
		Reserved: []string{"projects/corp-keys/locations/europe-west1/keyRings/idp/cryptoKeys/assertion/cryptoKeyVersions/1"}}
	if _, err := s.Parse("corp-keys/europe-west1/idp/assertion"); err == nil {
		t.Fatal("the service's own key admitted")
	}
	// a project is its id or its number: the service's keys and ring are compared past it
	s.Reserved = []string{"projects/123456789012/locations/europe-west1/keyRings/idp/cryptoKeys/assertion"}
	if _, err := s.Parse("corp-keys/europe-west1/idp/assertion"); err == nil {
		t.Fatal("the service's own key, configured by its project's number, admitted")
	}
	s.Made = "projects/123456789012/locations/europe-west1/keyRings/tresor-sign"
	if _, err := s.Parse("corp-keys/europe-west1/tresor-sign/k1"); err == nil {
		t.Fatal("the made ring, named by another spelling of its project, admitted")
	}
}
