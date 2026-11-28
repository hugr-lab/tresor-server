package azurekeyvault

// A key in Key Vault that unwraps (spec 039, phase 2): `mint+unwrap://azkv/<vault>/<key>` - every version of the
// key, within the same allowlist as the source's secrets (its vaults, its name prefixes), read and used with the
// same credential. The key never leaves the vault: its versions' public keys are read (to match the secret's
// certificates), and a mint is one unwrapKey (or decrypt) of one version, RSA-OAEP-256. Its role: Key Vault Crypto
// User (keys/read, keys/unwrap/action, keys/decrypt/action) - nothing more.

import (
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/runtime"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"

	"github.com/hugr-lab/tresor-server/internal/material"
)

// KeyOps are the vault's key operations an unwrap uses: azkeys.Client, or a test's.
type KeyOps interface {
	NewListKeyPropertiesVersionsPager(name string, opts *azkeys.ListKeyPropertiesVersionsOptions) *runtime.Pager[azkeys.ListKeyPropertiesVersionsResponse]
	GetKey(ctx context.Context, name, version string, opts *azkeys.GetKeyOptions) (azkeys.GetKeyResponse, error)
	UnwrapKey(ctx context.Context, name, version string, p azkeys.KeyOperationParameters, opts *azkeys.UnwrapKeyOptions) (azkeys.UnwrapKeyResponse, error)
	Decrypt(ctx context.Context, name, version string, p azkeys.KeyOperationParameters, opts *azkeys.DecryptOptions) (azkeys.DecryptResponse, error)
}

const (
	// keyVersionsTTL: how long a key's versions are taken as read - a version disabled in the vault stops serving
	// within it (the vault refuses it at once anyway), one imported is read at its first use (a miss).
	keyVersionsTTL = 5 * time.Minute
	// keyTimeout bounds one operation on a key (a listing, a decryption), its retries included.
	keyTimeout = 15 * time.Second
)

// keyClientOptions: few, short retries - a mint waits for no long throttle (a Retry-After past 2s is answered
// as is: 503 with it).
var keyClientOptions = azkeys.ClientOptions{ClientOptions: azcore.ClientOptions{Retry: policy.RetryOptions{
	MaxRetries: 2, RetryDelay: 200 * time.Millisecond, MaxRetryDelay: 2 * time.Second, TryTimeout: 10 * time.Second}}}

// keyEntry is a key's versions as last read.
type keyEntry struct {
	versions   []material.KeyVersion
	useDecrypt map[string]bool // a version allowed decrypt but not unwrapKey
	readAt     time.Time
}

// WithKeyOps sets how the source reaches a vault's keys (tests; New sets azkeys clients with its credential).
func (s *Source) WithKeyOps(newKeyOps func(vaultURL string) (KeyOps, error)) *Source {
	s.newKeyOps = newKeyOps
	return s
}

// keyName is a key's name in its reference, <vault>/<key>
var keyName = secretName // Key Vault: 1 to 127 letters, digits or dashes, as a secret's

// ParseKey checks <vault>/<key>: strict names, no version, no other segment - and the allowlist, as a secret's.
func (s *Source) ParseKey(where string) (material.KeyRef, error) {
	parts := strings.Split(where, "/")
	if len(parts) == 3 && versionName.MatchString(parts[2]) {
		return material.KeyRef{}, fmt.Errorf("a key, all its versions: no version in the reference "+
			"(mint+unwrap://%s/<vault>/<key>; the secret's certificates choose the versions)", s.name)
	}
	if len(parts) != 2 {
		return material.KeyRef{}, fmt.Errorf("mint+unwrap://%s/<vault>/<key>", s.name)
	}
	ref := material.KeyRef{Scheme: s.name, Kind: "azkv", Vault: strings.ToLower(parts[0]), Name: parts[1]}
	switch {
	case !vaultName.MatchString(ref.Vault):
		return material.KeyRef{}, errors.New("a vault's name is 3 to 24 letters, digits or dashes")
	case !keyName.MatchString(ref.Name):
		return material.KeyRef{}, errors.New("a Key Vault key's name is 1 to 127 letters, digits or dashes")
	case !s.allowedKey(ref):
		return material.KeyRef{}, fmt.Errorf("%s is outside the allowlist (%s)", ref, s.allowlist())
	}
	return ref, nil
}

func (s *Source) allowedKey(ref material.KeyRef) bool {
	return s.allowed(material.Ref{Vault: ref.Vault, Name: ref.Name})
}

func cacheKey(ref material.KeyRef) string { return ref.Vault + "/" + strings.ToLower(ref.Name) }

func (s *Source) keyOpsOf(vault string) (KeyOps, error) {
	s.mu.Lock()
	ops := s.keyOps[vault]
	s.mu.Unlock()
	if ops != nil {
		return ops, nil
	}
	if s.newKeyOps == nil {
		return nil, fmt.Errorf("%w: the source reaches no vault's keys", material.ErrKeyUnavailable)
	}
	ops, err := s.newKeyOps("https://" + vault + s.suffix)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", material.ErrKeyUnavailable, err)
	}
	s.mu.Lock()
	s.keyOps[vault] = ops
	s.mu.Unlock()
	return ops, nil
}

// cachedKey is a key's entry when it serves: read after since (a read finished while the caller waited for its
// own), or - not fresh - within keyVersionsTTL.
func (s *Source) cachedKey(k string, fresh bool, since time.Time) *keyEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.keys[k]
	switch {
	case e == nil:
		return nil
	case e.readAt.After(since), !fresh && time.Since(e.readAt) < keyVersionsTTL:
		return e
	}
	return nil
}

// KeyVersions are the key's versions that may unwrap: enabled (and within their dates), RSA or RSA-HSM, allowed
// unwrapKey or decrypt - their public keys, read from the vault at most once a keyVersionsTTL, or now on fresh (a
// version imported since). Reads of one source are one at a time: those who waited take the one that finished.
func (s *Source) KeyVersions(ctx context.Context, ref material.KeyRef, fresh bool) ([]material.KeyVersion, error) {
	if !s.allowedKey(ref) { // the allowlist again: a key is never used outside it
		return nil, fmt.Errorf("%w: %s is outside the allowlist", material.ErrKeyRefused, ref)
	}
	k, asked := cacheKey(ref), time.Now()
	if e := s.cachedKey(k, fresh, asked); e != nil {
		return e.versions, nil
	}
	s.refresh.Lock()
	defer s.refresh.Unlock()
	if e := s.cachedKey(k, fresh, asked); e != nil {
		return e.versions, nil
	}
	ops, err := s.keyOpsOf(ref.Vault)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.keyTimeout)
	defer cancel()
	now := time.Now()
	e := &keyEntry{versions: []material.KeyVersion{}, useDecrypt: map[string]bool{}, readAt: now}
	pager := ops.NewListKeyPropertiesVersionsPager(ref.Name, nil)
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, classify(err, false, "listing the versions of "+ref.String())
		}
		for _, p := range page.Value {
			if p == nil || p.KID == nil || !usable(p.Attributes, now) {
				continue
			}
			version := p.KID.Version()
			if version == "" || !strings.EqualFold(p.KID.Name(), ref.Name) {
				continue
			}
			resp, err := ops.GetKey(ctx, ref.Name, version, nil)
			if err != nil {
				return nil, classify(err, false, "reading "+ref.String()+" version "+version)
			}
			pub, decrypt, ok := publicOf(resp.Key)
			if !ok || !usable(resp.Attributes, now) {
				continue
			}
			e.versions = append(e.versions, material.KeyVersion{ID: version, Public: pub})
			if decrypt {
				e.useDecrypt[version] = true
			}
		}
	}
	s.mu.Lock()
	s.keys[k] = e
	s.mu.Unlock()
	return e.versions, nil
}

// usable: enabled, and within its dates (Key Vault refuses an operation outside them).
func usable(a *azkeys.KeyAttributes, now time.Time) bool {
	if a == nil {
		return true
	}
	return (a.Enabled == nil || *a.Enabled) && (a.NotBefore == nil || !now.Before(*a.NotBefore)) &&
		(a.Expires == nil || now.Before(*a.Expires))
}

// publicOf is a version's RSA public key, and whether it unwraps by decrypt (allowed decrypt, not unwrapKey); ok
// false for a key that is not RSA, or allowed neither.
func publicOf(k *azkeys.JSONWebKey) (pub *rsa.PublicKey, decrypt, ok bool) {
	if k == nil || k.Kty == nil || (*k.Kty != azkeys.KeyTypeRSA && *k.Kty != azkeys.KeyTypeRSAHSM) ||
		len(k.N) == 0 || len(k.E) == 0 || len(k.E) > 4 {
		return nil, false, false
	}
	unwrapKey, dec := false, false
	for _, op := range k.KeyOps {
		switch {
		case op == nil:
		case *op == azkeys.KeyOperationUnwrapKey:
			unwrapKey = true
		case *op == azkeys.KeyOperationDecrypt:
			dec = true
		}
	}
	if !unwrapKey && !dec {
		return nil, false, false
	}
	e := new(big.Int).SetBytes(k.E)
	if !e.IsInt64() || e.Int64() < 3 {
		return nil, false, false
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(k.N), E: int(e.Int64())}, !unwrapKey, true
}

// Decrypt is one version's unwrapKey (or decrypt, for a version allowed only that) of ciphertext, RSA-OAEP-256,
// in the vault.
func (s *Source) Decrypt(ctx context.Context, ref material.KeyRef, version string, ciphertext []byte) ([]byte, error) {
	if !s.allowedKey(ref) {
		return nil, fmt.Errorf("%w: %s is outside the allowlist", material.ErrKeyRefused, ref)
	}
	if !versionName.MatchString(version) {
		return nil, fmt.Errorf("%w: %s: a version that is not one", material.ErrKeyGone, ref)
	}
	ops, err := s.keyOpsOf(ref.Vault)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	decrypt := false
	if e := s.keys[cacheKey(ref)]; e != nil {
		decrypt = e.useDecrypt[version]
	}
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, s.keyTimeout)
	defer cancel()
	alg := azkeys.EncryptionAlgorithmRSAOAEP256
	params := azkeys.KeyOperationParameters{Algorithm: &alg, Value: ciphertext}
	var result []byte
	if decrypt {
		resp, err := ops.Decrypt(ctx, ref.Name, version, params, nil)
		if err != nil {
			return nil, classify(err, true, "decrypt with "+ref.String()+" version "+version)
		}
		result = resp.Result
	} else {
		resp, err := ops.UnwrapKey(ctx, ref.Name, version, params, nil)
		if err != nil {
			return nil, classify(err, true, "unwrapKey with "+ref.String()+" version "+version)
		}
		result = resp.Result
	}
	if len(result) == 0 {
		return nil, fmt.Errorf("%w: the vault answered %s version %s with no value", material.ErrKeyUnavailable, ref, version)
	}
	return result, nil
}

// keyError is a vault's failure on a key: its class, what was done and the vault's status and code - never a body
// - and the Retry-After it gave.
type keyError struct {
	class      error
	detail     string
	retryAfter time.Duration
}

func (e *keyError) Error() string             { return e.detail }
func (e *keyError) Unwrap() error             { return e.class }
func (e *keyError) RetryAfter() time.Duration { return e.retryAfter }

// classify sorts a vault's or a credential's error: a decryption's 400 is the input's (input), any other 400 or a
// 404 the key's (gone), 401/403 the service's permission (refused), a throttle, a 5xx or no answer an outage.
func classify(err error, input bool, what string) error {
	var re *azcore.ResponseError
	if errors.As(err, &re) {
		e := &keyError{detail: fmt.Sprintf("%s: the vault answered %d %s", what, re.StatusCode, re.ErrorCode)}
		switch {
		case re.StatusCode == http.StatusBadRequest && input:
			e.class = material.ErrKeyInput
		case re.StatusCode == http.StatusUnauthorized || re.StatusCode == http.StatusForbidden:
			e.class = material.ErrKeyRefused
		case re.StatusCode == http.StatusNotFound || re.StatusCode == http.StatusBadRequest:
			e.class = material.ErrKeyGone
		default: // 408, 409, 429, 5xx
			e.class = material.ErrKeyUnavailable
			if re.RawResponse != nil {
				e.retryAfter = retryAfter(re.RawResponse.Header.Get("Retry-After"))
			}
		}
		return e
	}
	var auth *azidentity.AuthenticationFailedError
	if errors.As(err, &auth) {
		return &keyError{class: material.ErrKeyRefused,
			detail: what + ": the service's Azure credential did not get a token (azure.identity)"}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return &keyError{class: material.ErrKeyUnavailable, detail: what + ": the vault did not answer in time"}
	}
	return &keyError{class: material.ErrKeyUnavailable, detail: what + ": the vault was not reached: " + err.Error()}
}

// retryAfter reads a Retry-After: seconds, or an HTTP date.
func retryAfter(v string) time.Duration {
	if v = strings.TrimSpace(v); v == "" {
		return 0
	}
	if n, err := strconv.Atoi(v); err == nil && n > 0 {
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}
