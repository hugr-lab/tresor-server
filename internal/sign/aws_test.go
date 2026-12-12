package sign

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms/types"

	"github.com/hugr-lab/tresor-server/internal/material"
	"github.com/hugr-lab/tresor-server/internal/sign/signtest"
)

// every KMS algorithm: a key made with the service's tag, its one key pair, a signature that verifies - a digest
// (DIGEST), Ed25519's message (RAW), ML-DSA's message (RAW, and past 4096 bytes its external μ, computed here)
func TestAWSMakesAndSigns(t *testing.T) {
	k := signtest.NewKMS(t)
	m := AWSMaker{KMS: k}
	ctx := context.Background()
	for _, name := range []string{"rsa-2048-pkcs1v15-sha384", "rsa-3072-pss-sha256", "ecdsa-p256-sha256",
		"ecdsa-p384-sha384", "ed25519", "ml-dsa-44", "ml-dsa-87"} {
		a, _ := Lookup(name)
		key, err := m.Make(ctx, a, "")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		vs, err := m.Versions(ctx, key, a)
		if err != nil || len(vs) != 1 {
			t.Fatalf("%s: %v %v", name, vs, err)
		}
		inputs := [][]byte{[]byte("a release")}
		if a.Prehashed() {
			inputs = [][]byte{digest(a.Hash, inputs[0])}
		} else if a.Kind == KindMLDSA {
			inputs = append(inputs, bytes.Repeat([]byte("x"), 20000)) // past RAW's 4096: its μ
		}
		for _, in := range inputs {
			sig, err := m.Sign(ctx, key, vs[0].ID, a, in)
			if err != nil {
				t.Fatalf("%s (%d bytes): %v", name, len(in), err)
			}
			if err := Verify(a, vs[0].Public, in, sig, ""); err != nil {
				t.Fatalf("%s (%d bytes): KMS's signature: %v", name, len(in), err)
			}
		}
	}
	if !contains(k.Signed, types.MessageTypeExternalMu) || !contains(k.Signed, types.MessageTypeDigest) {
		t.Fatalf("message types: %v", k.Signed)
	}
	// Ed25519 past KMS's 4096 bytes: the one invalid_input
	a, _ := Lookup("ed25519")
	key, _ := m.Make(ctx, a, "")
	if _, err := m.Sign(ctx, key, "1", a, make([]byte, 5000)); !errors.Is(err, ErrInput) {
		t.Fatalf("a long Ed25519 message: %v", err)
	}
	if m.Rotates() {
		t.Fatal("KMS rotates no asymmetric key")
	}
	if _, err := m.Make(ctx, a, "90d"); !errors.Is(err, ErrKeyType) {
		t.Fatalf("a rotation: %v", err)
	}
}

func contains(list []types.MessageType, x types.MessageType) bool {
	for _, v := range list {
		if v == x {
			return true
		}
	}
	return false
}

// a key the service did not make is none of its own; its deletion is scheduled (7 days), a second one no error; a
// disabled or pending key gone; failures by class
func TestAWSOwnsAndDestroys(t *testing.T) {
	k := signtest.NewKMS(t)
	m := AWSMaker{KMS: k}
	ctx := context.Background()
	a, _ := Lookup("ecdsa-p256-sha256")
	outside := k.Add(types.KeySpecEccNistP256)
	if _, err := m.Versions(ctx, outside, a); !errors.Is(err, material.ErrKeyFault) {
		t.Fatalf("an untagged key as a made one: %v", err)
	}
	key, _ := m.Make(ctx, a, "")
	if err := m.Destroy(ctx, key); err != nil || k.State(key) != types.KeyStatePendingDeletion {
		t.Fatalf("destroy: %v %s", err, k.State(key))
	}
	if err := m.Destroy(ctx, key); err != nil {
		t.Fatalf("again: %v", err)
	}
	if _, err := m.Versions(ctx, key, a); !errors.Is(err, material.ErrKeyGone) {
		t.Fatalf("pending deletion: %v", err)
	}
	for code, want := range map[string]error{"AccessDeniedException": material.ErrKeyRefused,
		"ThrottlingException": material.ErrKeyUnavailable, "NotFoundException": material.ErrKeyGone} {
		k.Fail = code
		if _, err := m.Versions(ctx, outside, a); !errors.Is(err, want) {
			t.Errorf("%s: %v", code, err)
		}
	}
}

// a source's keys made outside: within allow[].keys, never one the service made
func TestAWSSource(t *testing.T) {
	k := signtest.NewKMS(t)
	ctx := context.Background()
	a, _ := Lookup("ecdsa-p256-sha256")
	outside := k.Add(types.KeySpecEccNistP256)
	made, _ := AWSMaker{KMS: k}.Make(ctx, a, "")
	s := AWSSource{KMS: k, Allow: []string{"arn:aws:kms:eu-central-1:123456789012:", "alias/release-"},
		MadeAccount: "123456789012", Tag: "true"}
	if key, err := s.Parse(outside); err != nil || key != outside {
		t.Fatalf("%q %v", key, err)
	}
	for _, where := range []string{"arn:aws:kms:us-east-1:123456789012:key/x", "alias/other", "../x", "alias/release-1/../x"} {
		if _, err := s.Parse(where); err == nil {
			t.Errorf("%s admitted", where)
		}
	}
	if vs, err := s.Versions(ctx, outside, a); err != nil || len(vs) != 1 {
		t.Fatalf("%v %v", vs, err)
	}
	if _, err := s.Versions(ctx, made, a); !errors.Is(err, material.ErrKeyFault) {
		t.Fatalf("a made key as a reference's: %v", err)
	}
	// an alias, or an alias's ARN, of a made key: resolved first, so refused the same
	k.Alias("release-made", made)
	k.Alias("release-own", outside)
	for _, alias := range []string{"alias/release-made", "arn:aws:kms:eu-central-1:123456789012:alias/release-made"} {
		if _, err := s.Versions(ctx, alias, a); !errors.Is(err, material.ErrKeyFault) {
			t.Errorf("%s of a made key: %v", alias, err)
		}
	}
	if vs, err := s.Versions(ctx, "alias/release-own", a); err != nil || len(vs) != 1 {
		t.Fatalf("an alias of a key made outside: %v %v", vs, err)
	}
	// another deployment's tag in the account: not this one's key
	other := AWSSource{KMS: k, Allow: s.Allow, MadeAccount: "123456789012", Tag: "other"}
	if _, err := other.Versions(ctx, made, a); err != nil {
		t.Fatalf("another deployment's key: %v", err)
	}
	// a tag check that cannot be answered fails closed
	k.Fail = "ValidationException"
	if err := s.CheckAttach(ctx, outside); err == nil {
		t.Fatal("a failed tag check admitted")
	}
	k.Fail = ""
}

// the service's own KMS keys (its KEK, its assertion keys) are never a reference's - by the ARN KMS answers
func TestAWSSourceReserved(t *testing.T) {
	k := signtest.NewKMS(t)
	a, _ := Lookup("ecdsa-p256-sha256")
	own := k.Add(types.KeySpecEccNistP256)
	s := AWSSource{KMS: k, Allow: []string{"arn:aws:kms:"}, Reserved: []string{own}}
	if _, err := s.Versions(context.Background(), own, a); !errors.Is(err, material.ErrKeyFault) {
		t.Fatalf("the service's own key: %v", err)
	}
}
