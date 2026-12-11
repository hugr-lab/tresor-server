package sign

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func digest(h crypto.Hash, msg []byte) []byte {
	switch h {
	case crypto.SHA256:
		s := sha256.Sum256(msg)
		return s[:]
	case crypto.SHA384:
		s := sha512.Sum384(msg)
		return s[:]
	case crypto.SHA512:
		s := sha512.Sum512(msg)
		return s[:]
	}
	return msg
}

// every algorithm served: a key made, a signature that verifies as a verifier would, the same after the key is
// sealed and opened again
func TestEveryAlgorithm(t *testing.T) {
	names := make([]string, 0, len(served))
	for n := range served {
		names = append(names, n)
	}
	slices.Sort(names)
	if len(names) != 18+2+1+3 {
		t.Fatalf("the registry served: %d names", len(names))
	}
	msg := []byte("a release, a document, a token")
	for _, name := range names {
		a, _ := Lookup(name)
		if a.Kind == KindRSAPKCS1 || a.Kind == KindRSAPSS {
			if a.Bits != 2048 || a.Hash != crypto.SHA256 {
				continue // the sizes and hashes are the same code: one each keeps the test quick
			}
		}
		t.Run(name, func(t *testing.T) {
			signer, pub, err := Generate(a)
			if err != nil {
				t.Fatal(err)
			}
			input := msg
			if a.Prehashed() {
				input = digest(a.Hash, msg)
			}
			ctx := ""
			if a.Contextual() {
				ctx = "release"
			}
			sig, err := Sign(a, signer, input, ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := Verify(a, pub, input, sig, ctx); err != nil {
				t.Fatal(err)
			}
			if a.Contextual() && Verify(a, pub, input, sig, "another") == nil {
				t.Fatal("the context is not bound")
			}
			der, err := MarshalPrivate(signer)
			if err != nil {
				t.Fatal(err)
			}
			again, err := ParsePrivateDER(der)
			if err != nil {
				t.Fatal(err)
			}
			if p2, err := PublicOf(a, again); err != nil || p2.Fingerprint != pub.Fingerprint {
				t.Fatalf("sealed and opened: %v", err)
			}
		})
	}
}

// the RSA sizes and hashes the quick test skips, signed and verified once each
func TestRSASizes(t *testing.T) {
	if testing.Short() {
		t.Skip("RSA 3072 and 4096 keys")
	}
	for _, bits := range []int{3072, 4096} {
		a, _ := Lookup(fmt.Sprintf("rsa-%d-pss-sha512", bits))
		signer, pub, err := Generate(a)
		if err != nil {
			t.Fatal(err)
		}
		d := digest(crypto.SHA512, []byte("x"))
		sig, err := Sign(a, signer, d, "")
		if err != nil || Verify(a, pub, d, sig, "") != nil || len(sig) != bits/8 {
			t.Fatalf("%d: %v", bits, err)
		}
	}
}

// a key that does not fit the algorithm: another type, size, curve or parameter set
func TestFits(t *testing.T) {
	rsa2048, _ := rsa.GenerateKey(rand.Reader, 2048)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	der := func(k crypto.PublicKey) []byte { b, _ := x509.MarshalPKIXPublicKey(k); return b }
	for _, c := range []struct {
		alg string
		key crypto.PublicKey
	}{
		{"rsa-3072-pkcs1v15-sha256", &rsa2048.PublicKey},
		{"ecdsa-p256-sha256", &p384.PublicKey},
		{"ed25519", &rsa2048.PublicKey},
		{"ml-dsa-65", &p384.PublicKey},
	} {
		a, _ := Lookup(c.alg)
		if _, err := ParsePublic(a, der(c.key)); err == nil {
			t.Errorf("%s took a key that does not fit", c.alg)
		}
	}
	a, _ := Lookup("rsa-2048-pkcs1v15-sha256")
	if _, err := ParsePublic(a, der(&rsa2048.PublicKey)); err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePublic(a, []byte("not der")); err == nil {
		t.Fatal("garbage parsed")
	}
	// an ML-DSA-65 key for ML-DSA-44
	_, pub65, _ := Generate(served["ml-dsa-65"])
	if _, err := ParsePublic(served["ml-dsa-44"], pub65.DER); err == nil {
		t.Fatal("ML-DSA-65's key for ML-DSA-44")
	}
}

// what is not served: SLH-DSA and the hash- forms (the owner: no SLH-DSA of our own), the unsized RSA names
func TestNotServed(t *testing.T) {
	for _, name := range []string{"slh-dsa-sha2-128s", "hash-ml-dsa-65-sha512", "rsa-pkcs1v15-sha256",
		"RSA-2048-PKCS1V15-SHA256", "ecdsa-p521-sha512", ""} {
		if _, ok := Lookup(name); ok {
			t.Errorf("%q served", name)
		}
	}
}

// a private key that is not the public half's: the verification refuses it
func TestMismatch(t *testing.T) {
	a := served["ecdsa-p256-sha256"]
	_, pub, _ := Generate(a)
	other, _, _ := Generate(a)
	d := digest(crypto.SHA256, []byte("x"))
	sig, err := Sign(a, other, d, "")
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(Verify(a, pub, d, sig, ""), ErrMismatch) {
		t.Fatal("another key's signature verified")
	}
}

func TestInputSizes(t *testing.T) {
	if !CheckInput(served["ecdsa-p384-sha384"], make([]byte, 48)) || CheckInput(served["ecdsa-p384-sha384"], make([]byte, 32)) {
		t.Fatal("a digest's size")
	}
	if !CheckInput(served["ed25519"], nil) || CheckInput(served["ed25519"], make([]byte, MaxMessage+1)) {
		t.Fatal("a message's size")
	}
}

func TestKeyNames(t *testing.T) {
	for in, want := range map[string]string{"sha256:ABCD": "abcd", "abcd": "abcd", " SHA256:Ab ": "ab"} {
		if got := NormalizeKey(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

// a key record's forms: PKCS#8, PKCS#1 and SEC1 PEM, base64 PKCS#8; errors quote no key
func TestParsePrivate(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p8, _ := x509.MarshalPKCS8PrivateKey(rk)
	sec1, _ := x509.MarshalECPrivateKey(ek)
	for name, text := range map[string]string{
		"pkcs8":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p8})),
		"pkcs1":  string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rk)})),
		"sec1":   string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1})),
		"base64": base64.StdEncoding.EncodeToString(p8),
	} {
		if _, err := ParsePrivate(text); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	secret := base64.StdEncoding.EncodeToString(p8[:40])
	if _, err := ParsePrivate(secret); err == nil || strings.Contains(err.Error(), secret[:10]) {
		t.Fatalf("%v", err)
	}
	two := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p8})) +
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p8}))
	if _, err := ParsePrivate(two); err == nil {
		t.Fatal("two blocks for one key")
	}
}
