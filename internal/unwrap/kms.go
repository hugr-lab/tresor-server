package unwrap

// A key in a KMS (spec 039, phases 2-5): mint+unwrap://<source>/<key> names a key a configured reference source
// holds (material: the same sources, credentials and allowlists as ref+), every version of it. The versions that
// serve a secret are those whose public key is one of its certificates' - never "the latest".

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/hugr-lab/tresor-server/internal/material"
)

// kmsKinds are the KMS references of spec 039's later phases: refused by this version, unless a source of that
// name unwraps.
var kmsKinds = []string{"aws", "gcp", "vault"}

// KMSKey is the source and the key a KMS reference names: a configured source that unwraps, and admits the key
// (its allowlist, no version). Its error says what is wrong, never a value.
func KMSKey(r *material.Resolver, ref Ref) (material.KeySource, material.KeyRef, error) {
	src, configured, ok := r.KeySource(ref.Scheme)
	switch {
	case !configured && slices.Contains(kmsKinds, ref.Scheme):
		return nil, material.KeyRef{}, fmt.Errorf("names a key in a KMS (mint+unwrap://%s/…): not served by this "+
			"version - a sealed key (mint+unwrap://key/<name>) or Azure Key Vault's (mint+unwrap://azkv/<vault>/<key>)", ref.Scheme)
	case !configured:
		return nil, material.KeyRef{}, fmt.Errorf("names a key in %s: no source for %s is configured (material:)", ref.Scheme, ref.Scheme)
	case !ok:
		return nil, material.KeyRef{}, fmt.Errorf("names a key in %s: that source does not unwrap in this version "+
			"(Azure Key Vault's does: mint+unwrap://azkv/<vault>/<key>)", ref.Scheme)
	}
	kref, err := src.ParseKey(ref.Where)
	if err != nil {
		return nil, material.KeyRef{}, fmt.Errorf("names a key it does not admit: %v", err)
	}
	return src, kref, nil
}

// publicKeyOf is a certificate's RSA public key, or nil.
func publicKeyOf(der []byte) *rsa.PublicKey {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil
	}
	pub, _ := cert.PublicKey.(*rsa.PublicKey)
	return pub
}

// kmsVersionOf is the version among versions whose public key is cert's.
func kmsVersionOf(versions []material.KeyVersion, cert []byte) (material.KeyVersion, bool) {
	pub := publicKeyOf(cert)
	if pub == nil {
		return material.KeyVersion{}, false
	}
	for _, v := range versions {
		if v.Public != nil && v.Public.Equal(pub) {
			return v, true
		}
	}
	return material.KeyVersion{}, false
}

// KMSVersions are a KMS key's versions for certs: as last read, and read again when one of certs has none (a
// version imported since). The source's errors are returned as they are (material.ErrKey*).
func KMSVersions(ctx context.Context, src material.KeySource, kref material.KeyRef, certs [][]byte) ([]material.KeyVersion, error) {
	versions, err := src.KeyVersions(ctx, kref, false)
	if err != nil {
		return nil, err
	}
	for _, c := range certs {
		if _, ok := kmsVersionOf(versions, c); !ok {
			return src.KeyVersions(ctx, kref, true)
		}
	}
	return versions, nil
}

// KMSVersionFor is cert's version of a KMS key: as last read, then read again on a miss; ok false when none is.
func KMSVersionFor(ctx context.Context, src material.KeySource, kref material.KeyRef, cert []byte) (material.KeyVersion, bool, error) {
	versions, err := KMSVersions(ctx, src, kref, [][]byte{cert})
	if err != nil {
		return material.KeyVersion{}, false, err
	}
	v, ok := kmsVersionOf(versions, cert)
	return v, ok, nil
}

// CheckKMSSecret checks, at a write, a secret whose param unwraps with a KMS key: as CheckSecret, each certificate
// an enabled version's public key, the versions read now. A source that does not answer is its error (material.ErrKey*): the write fails
// closed.
func CheckKMSSecret(ctx context.Context, src material.KeySource, kref material.KeyRef, params map[string]json.RawMessage) error {
	certs, err := CertificatesOf(params)
	if err != nil {
		return err
	}
	var versions []material.KeyVersion
	if len(certs) > 0 { // read now: a write sees the vault as it is (a version disabled a minute ago)
		if versions, err = src.KeyVersions(ctx, kref, true); err != nil {
			return err
		}
	}
	return CheckSecretBy(params, func(c []byte) bool { _, ok := kmsVersionOf(versions, c); return ok },
		kref.String()+" (an enabled version, RSA, allowed unwrapKey or decrypt)")
}
