package material

// Keys in a source that unwrap (spec 039): `mint+unwrap://<scheme>/<where>` names a key a configured source holds
// - with the same configuration, credential and allowlist as its ref+ references - and a mint calls the source's
// decrypt with it. Nothing is read: the key never leaves the source, and nothing it decrypts is logged here.

import (
	"context"
	"crypto/rsa"
	"errors"
	"time"
)

// KeyRef is a key a source holds, every version of it: mint+unwrap://<scheme>/<vault>/<name>.
type KeyRef struct {
	Scheme, Kind string
	Vault, Name  string
}

// String is the reference as logged: where, never a value.
func (k KeyRef) String() string { return "mint+unwrap://" + k.Scheme + "/" + k.Vault + "/" + k.Name }

// KeyVersion is one version of a key that may unwrap - enabled, RSA, allowed to unwrap or decrypt: its id, its
// public key and its dates, never more.
type KeyVersion struct {
	ID                 string
	Public             *rsa.PublicKey
	NotBefore, Expires *time.Time // the source refuses the key outside them; nil: no such date
	Created            *time.Time // when the version was made: the newest are tried first (an EKM key's); nil: unknown
}

// KeyAlg is the padding a source decrypts with: RSA-OAEP-256 (SHA-256 for the hash and MGF1: SQL Server 2025's
// backup keys) or RSA-OAEP (SHA-1: SQL Server Connector's EKM keys, tresor specs/050).
type KeyAlg string

const (
	KeyAlgOAEP256 KeyAlg = "RSA-OAEP-256"
	KeyAlgOAEP    KeyAlg = "RSA-OAEP"
)

// Usable says whether the version is within its dates at now: checked again at each use, the versions being read
// a while ago.
func (v KeyVersion) Usable(now time.Time) bool {
	return (v.NotBefore == nil || !now.Before(*v.NotBefore)) && (v.Expires == nil || now.Before(*v.Expires))
}

// KeyRead is how a key's versions are read.
type KeyRead int

const (
	// KeyCached: as last read, within the source's cache - a mint's.
	KeyCached KeyRead = iota
	// KeyOnMiss: read again, for a certificate no version held as last read (a version imported since) - at most
	// once a while per key, whoever asks: a persistent miss is no flood. A failed read answers so a few seconds.
	KeyOnMiss
	// KeyNow: read now - a write's, a references check's (an administrator's).
	KeyNow
)

// KeySource is a source that unwraps with the keys it holds (spec 039).
type KeySource interface {
	Scheme() string
	Kind() string
	// ParseKey checks a key's reference (after mint+unwrap://<scheme>/) and the allowlist: no version - a key is
	// every version of it, the secret's certificates choose among them.
	ParseKey(where string) (KeyRef, error)
	// KeyVersions are the key's versions that may unwrap, read as how says (KeyCached, KeyOnMiss, KeyNow); one
	// read of a key at a time, its waiters taking what it read, each within its own ctx.
	KeyVersions(ctx context.Context, ref KeyRef, how KeyRead) ([]KeyVersion, error)
	// Decrypt is RSA-OAEP of ciphertext (big-endian, the key's size) with one version, in the source: alg its hash.
	Decrypt(ctx context.Context, ref KeyRef, version string, ciphertext []byte, alg KeyAlg) ([]byte, error)
}

// The classes of a key source's failures, as a mint answers them (tresor specs/048).
var (
	// ErrKeyInput: the source does not decrypt this input (a ciphertext that is not the key's) - the mint's one
	// 422, the source's answer told from no other cause.
	ErrKeyInput = errors.New("the key's source does not decrypt the input")
	// ErrKeyRefused: the source refuses the service (its permission, its credential) - 403 mint_refused.
	ErrKeyRefused = errors.New("the key's source refuses the service")
	// ErrKeyGone: the key or its version is not in the source - 500, an operator's.
	ErrKeyGone = errors.New("the key or its version is not in the source")
	// ErrKeyUnavailable: the source does not answer now (the network, a throttle, its outage) - 503.
	ErrKeyUnavailable = errors.New("the key's source does not answer")
	// ErrKeyFault: the source answered what the service cannot use (a request it calls malformed, not the
	// input's) - 500, an operator's.
	ErrKeyFault = errors.New("the key's source answered what the service cannot use")
)

// RetryAfter is how long a source asked to wait (its Retry-After), or 0.
func RetryAfter(err error) time.Duration {
	var ra interface{ RetryAfter() time.Duration }
	if errors.As(err, &ra) {
		return ra.RetryAfter()
	}
	return 0
}

// KeySource is the source of scheme when one is configured (configured) and it unwraps (ok).
func (r *Resolver) KeySource(scheme string) (src KeySource, configured, ok bool) {
	if r == nil {
		return nil, false, false
	}
	s, configured := r.sources[scheme]
	if !configured {
		return nil, false, false
	}
	ks, ok := s.(KeySource)
	return ks, true, ok
}
