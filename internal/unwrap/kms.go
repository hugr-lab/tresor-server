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
	"time"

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

// kmsVersionOf is the version among versions whose public key is cert's, within its dates now.
func kmsVersionOf(versions []material.KeyVersion, cert []byte) (material.KeyVersion, bool) {
	pub := publicKeyOf(cert)
	if pub == nil {
		return material.KeyVersion{}, false
	}
	now := time.Now()
	for _, v := range versions {
		if v.Public != nil && v.Public.Equal(pub) && v.Usable(now) {
			return v, true
		}
	}
	return material.KeyVersion{}, false
}

// CertificateSize is a certificate's RSA modulus in bytes - what a wrapped key's size must be - or 0.
func CertificateSize(cert []byte) int {
	if pub := publicKeyOf(cert); pub != nil {
		return pub.Size()
	}
	return 0
}

// KMSVersionFor is cert's version of a KMS key: as last read, then read again on a miss (at most once a while per
// key: the source's KeyOnMiss); ok false when none is. The source's errors are returned as they are
// (material.ErrKey*).
func KMSVersionFor(ctx context.Context, src material.KeySource, kref material.KeyRef, cert []byte) (material.KeyVersion, bool, error) {
	versions, err := src.KeyVersions(ctx, kref, material.KeyCached)
	if err != nil {
		return material.KeyVersion{}, false, err
	}
	if v, ok := kmsVersionOf(versions, cert); ok {
		return v, true, nil
	}
	if versions, err = src.KeyVersions(ctx, kref, material.KeyOnMiss); err != nil {
		return material.KeyVersion{}, false, err
	}
	v, ok := kmsVersionOf(versions, cert)
	return v, ok, nil
}

// KMSKeyVersions are a KMS key's versions read now, for a write or a check (an administrator's): the vault as it is
// (a version disabled a minute ago).
func KMSKeyVersions(ctx context.Context, src material.KeySource, kref material.KeyRef) ([]material.KeyVersion, error) {
	return src.KeyVersions(ctx, kref, material.KeyNow)
}

// CheckKMSCertificates checks a secret whose param unwraps with a KMS key against its versions: as CheckSecret,
// each certificate an enabled version's public key, within its dates.
func CheckKMSCertificates(params map[string]json.RawMessage, kref material.KeyRef, versions []material.KeyVersion) error {
	return CheckSecretBy(params, func(c []byte) bool { _, ok := kmsVersionOf(versions, c); return ok },
		kref.String()+" (an enabled version, RSA, allowed unwrapKey or decrypt, within its dates)")
}

// CheckKMSSecret checks, at a write, a secret whose param unwraps with a KMS key, its versions read now. A source
// that does not answer is its error (material.ErrKey*): the write fails closed.
func CheckKMSSecret(ctx context.Context, src material.KeySource, kref material.KeyRef, params map[string]json.RawMessage) error {
	certs, err := CertificatesOf(params)
	if err != nil {
		return err
	}
	var versions []material.KeyVersion
	if len(certs) > 0 {
		if versions, err = KMSKeyVersions(ctx, src, kref); err != nil {
			return err
		}
	}
	return CheckKMSCertificates(params, kref, versions)
}
