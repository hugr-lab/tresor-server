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

// KeyVersion is one version of a key that may unwrap - enabled, RSA, allowed to unwrap or decrypt: its id and its
// public key, never more.
type KeyVersion struct {
	ID     string
	Public *rsa.PublicKey
}

// KeySource is a source that unwraps with the keys it holds (spec 039).
type KeySource interface {
	Scheme() string
	Kind() string
	// ParseKey checks a key's reference (after mint+unwrap://<scheme>/) and the allowlist: no version - a key is
	// every version of it, the secret's certificates choose among them.
	ParseKey(where string) (KeyRef, error)
	// KeyVersions are the key's versions that may unwrap, as last read (within a while); fresh reads them again
	// (a version made since), at most so often.
	KeyVersions(ctx context.Context, ref KeyRef, fresh bool) ([]KeyVersion, error)
	// Decrypt is RSA-OAEP-256 of ciphertext (big-endian, the key's size) with one version, in the source.
	Decrypt(ctx context.Context, ref KeyRef, version string, ciphertext []byte) ([]byte, error)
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
