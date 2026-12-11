// Package sign is spec 045's signature (tresor specs/060): the secret names the algorithm, which fixes the key's
// type and size; a key is named by the SHA-256 of its public half's DER; every signature is verified with that
// public half before it is answered. The service knows no secret type: what signs is wherever the reference says.
// Nothing here logs or puts in an error a key's bytes, an input or a signature.
package sign

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// MaxMessage is the most a pure algorithm signs (the protocol's input cap).
const MaxMessage = 64 << 10

// Kind is an algorithm's family.
type Kind int

const (
	KindRSAPKCS1 Kind = iota + 1
	KindRSAPSS
	KindECDSA
	KindEd25519
	KindMLDSA
)

// Algorithm is one name of the registry this service serves.
type Algorithm struct {
	Name string
	Kind Kind
	// Hash is the prehashed algorithm's: the input is its digest. Zero for a pure one (the message).
	Hash crypto.Hash
	// Bits is an RSA key's size; Curve an ECDSA key's; MLDSA the parameter set.
	Bits  int
	Curve elliptic.Curve
	MLDSA mldsa.Parameters
}

// Prehashed: the input is a digest of Hash's size, not the message.
func (a Algorithm) Prehashed() bool { return a.Hash != 0 }

// InputSize is a prehashed algorithm's digest size; 0 for a pure one.
func (a Algorithm) InputSize() int {
	if a.Hash == 0 {
		return 0
	}
	return a.Hash.Size()
}

// Contextual: the algorithm signs with a FIPS 204/205 context string (signature_context).
func (a Algorithm) Contextual() bool { return a.Kind == KindMLDSA }

var hashes = map[string]crypto.Hash{"sha256": crypto.SHA256, "sha384": crypto.SHA384, "sha512": crypto.SHA512}

// served is the registry's part this service signs with Go's standard library (the owner, 2026-12-11: no SLH-DSA of
// our own; HashML-DSA has no API there either).
var served = func() map[string]Algorithm {
	out := map[string]Algorithm{}
	for _, bits := range []int{2048, 3072, 4096} {
		for name, h := range hashes {
			n := fmt.Sprintf("rsa-%d-pkcs1v15-%s", bits, name)
			out[n] = Algorithm{Name: n, Kind: KindRSAPKCS1, Hash: h, Bits: bits}
			n = fmt.Sprintf("rsa-%d-pss-%s", bits, name)
			out[n] = Algorithm{Name: n, Kind: KindRSAPSS, Hash: h, Bits: bits}
		}
	}
	out["ecdsa-p256-sha256"] = Algorithm{Name: "ecdsa-p256-sha256", Kind: KindECDSA, Hash: crypto.SHA256, Curve: elliptic.P256()}
	out["ecdsa-p384-sha384"] = Algorithm{Name: "ecdsa-p384-sha384", Kind: KindECDSA, Hash: crypto.SHA384, Curve: elliptic.P384()}
	out["ed25519"] = Algorithm{Name: "ed25519", Kind: KindEd25519}
	out["ml-dsa-44"] = Algorithm{Name: "ml-dsa-44", Kind: KindMLDSA, MLDSA: mldsa.MLDSA44()}
	out["ml-dsa-65"] = Algorithm{Name: "ml-dsa-65", Kind: KindMLDSA, MLDSA: mldsa.MLDSA65()}
	out["ml-dsa-87"] = Algorithm{Name: "ml-dsa-87", Kind: KindMLDSA, MLDSA: mldsa.MLDSA87()}
	return out
}()

// Lookup finds an algorithm this service serves. Names are lower case and matched exactly, never parsed.
func Lookup(name string) (Algorithm, bool) {
	a, ok := served[name]
	return a, ok
}

// Fingerprint names a key: the SHA-256 of its public half's DER, in lower-case hex.
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// NormalizeKey reads a caller's key name: hex, any case, with or without "sha256:".
func NormalizeKey(name string) string {
	name = strings.TrimSpace(name)
	if len(name) > 7 && strings.EqualFold(name[:7], "sha256:") {
		name = name[7:]
	}
	return strings.ToLower(name)
}

// PublicKey is one public half: its DER (SubjectPublicKeyInfo), fingerprint and parsed key.
type PublicKey struct {
	DER         []byte
	Fingerprint string
	Key         crypto.PublicKey
}

// ParsePublic reads a DER SubjectPublicKeyInfo and checks that it fits the algorithm: its type, and its size,
// curve or parameter set exactly.
func ParsePublic(a Algorithm, der []byte) (PublicKey, error) {
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return PublicKey{}, errors.New("not a SubjectPublicKeyInfo")
	}
	if err := fits(a, key); err != nil {
		return PublicKey{}, err
	}
	return PublicKey{DER: der, Fingerprint: Fingerprint(der), Key: key}, nil
}

// fits checks a public key against the algorithm.
func fits(a Algorithm, key crypto.PublicKey) error {
	switch a.Kind {
	case KindRSAPKCS1, KindRSAPSS:
		k, ok := key.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("%s takes an RSA key", a.Name)
		}
		if k.N.BitLen() != a.Bits {
			return fmt.Errorf("%s takes an RSA key of %d bits", a.Name, a.Bits)
		}
	case KindECDSA:
		k, ok := key.(*ecdsa.PublicKey)
		if !ok || k.Curve != a.Curve {
			return fmt.Errorf("%s takes an ECDSA key on %s", a.Name, a.Curve.Params().Name)
		}
	case KindEd25519:
		if _, ok := key.(ed25519.PublicKey); !ok {
			return fmt.Errorf("%s takes an Ed25519 key", a.Name)
		}
	case KindMLDSA:
		k, ok := key.(*mldsa.PublicKey)
		if !ok || k.Parameters() != a.MLDSA {
			return fmt.Errorf("%s takes an %s key", a.Name, a.MLDSA)
		}
	default:
		return errors.New("an algorithm this service does not serve")
	}
	return nil
}

// Generate makes a key of the algorithm (the sealed store's), returning it and its public half.
func Generate(a Algorithm) (crypto.Signer, PublicKey, error) {
	var signer crypto.Signer
	var err error
	switch a.Kind {
	case KindRSAPKCS1, KindRSAPSS:
		signer, err = rsa.GenerateKey(rand.Reader, a.Bits)
	case KindECDSA:
		signer, err = ecdsa.GenerateKey(a.Curve, rand.Reader)
	case KindEd25519:
		_, signer, err = ed25519.GenerateKey(rand.Reader)
	case KindMLDSA:
		signer, err = mldsa.GenerateKey(a.MLDSA)
	default:
		return nil, PublicKey{}, errors.New("an algorithm this service does not serve")
	}
	if err != nil {
		return nil, PublicKey{}, fmt.Errorf("generating a key: %w", err)
	}
	pub, err := PublicOf(a, signer)
	return signer, pub, err
}

// PublicOf is a private key's public half, checked against the algorithm.
func PublicOf(a Algorithm, signer crypto.Signer) (PublicKey, error) {
	der, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		return PublicKey{}, errors.New("the key's public half does not encode")
	}
	return ParsePublic(a, der)
}

// Sign signs input (a digest, or the message for a pure algorithm) with a private key the service holds.
func Sign(a Algorithm, signer crypto.Signer, input []byte, context string) ([]byte, error) {
	switch a.Kind {
	case KindRSAPKCS1, KindECDSA:
		return signer.Sign(rand.Reader, input, a.Hash)
	case KindRSAPSS:
		return signer.Sign(rand.Reader, input, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: a.Hash})
	case KindEd25519:
		return signer.Sign(rand.Reader, input, crypto.Hash(0))
	case KindMLDSA:
		return signer.Sign(rand.Reader, input, &mldsa.Options{Context: context})
	}
	return nil, errors.New("an algorithm this service does not serve")
}

// ErrMismatch: a signature the chosen public half does not verify - a private key that is not its other half.
var ErrMismatch = errors.New("the signature does not verify with the chosen key")

// Verify checks a signature with the public half, as the protocol's verifier would: the service answers none it
// has not verified.
func Verify(a Algorithm, pub PublicKey, input, signature []byte, context string) error {
	ok := false
	switch a.Kind {
	case KindRSAPKCS1:
		ok = rsa.VerifyPKCS1v15(pub.Key.(*rsa.PublicKey), a.Hash, input, signature) == nil
	case KindRSAPSS:
		ok = rsa.VerifyPSS(pub.Key.(*rsa.PublicKey), a.Hash, input, signature,
			&rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: a.Hash}) == nil
	case KindECDSA:
		ok = ecdsa.VerifyASN1(pub.Key.(*ecdsa.PublicKey), input, signature)
	case KindEd25519:
		ok = ed25519.Verify(pub.Key.(ed25519.PublicKey), input, signature)
	case KindMLDSA:
		ok = mldsa.Verify(pub.Key.(*mldsa.PublicKey), input, signature, &mldsa.Options{Context: context}) == nil
	}
	if !ok {
		return ErrMismatch
	}
	return nil
}

// CheckInput: a prehashed algorithm takes its digest's size exactly; a pure one at most MaxMessage.
func CheckInput(a Algorithm, input []byte) bool {
	if a.Prehashed() {
		return len(input) == a.InputSize()
	}
	return len(input) <= MaxMessage
}
