package azurekeyvault

// A key in Key Vault that unwraps (spec 039, phase 2): `mint+unwrap://azkv/<vault>/<key>` - every version of the
// key, within the same allowlist as the source's secrets (its vaults, its name prefixes), read and used with the
// same credential. The key never leaves the vault: its versions' public keys are read (to match the secret's
// certificates), and a mint is one unwrapKey (or decrypt) of one version, RSA-OAEP-256. Its role: Key Vault Crypto
// User grants it, and more (encrypt, wrap, sign, verify): a custom role of keys/read, keys/unwrap/action and
// keys/decrypt/action is all it needs. The keys an unwrap may use are allow[].keys: never the service's own.

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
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

const (
	// keyRefreshEvery: the least time between two reads of a key's versions for a miss (KeyOnMiss) - a certificate
	// no version holds, minted again and again, reads the vault at most so often, whoever mints.
	keyRefreshEvery = 30 * time.Second
	// keyFailTTL: how long a failed read is answered as it failed, before the vault is asked again.
	keyFailTTL = 5 * time.Second
)

// keyEntry is a key's versions as last read, and how the last read went.
type keyEntry struct {
	versions   []material.KeyVersion // the last good read's; nil: none
	useDecrypt map[string]bool       // a version allowed decrypt but not unwrapKey
	readAt     time.Time             // the last good read's end
	err        error                 // the last read's failure; nil: it succeeded
	triedAt    time.Time             // the last read's end
}

// flight is a read of a key's versions under way: those who need it wait for it, each within its own ctx.
type flight struct{ done chan struct{} }

// serves is what e answers a caller who asked at asked, reading as how says; ok false: a read is needed.
func (e *keyEntry) serves(how material.KeyRead, asked, now time.Time) ([]material.KeyVersion, error, bool) {
	if e == nil {
		return nil, nil, false
	}
	if how == material.KeyCached && e.versions != nil && now.Sub(e.readAt) < keyVersionsTTL {
		return e.versions, nil, true
	}
	if e.triedAt.After(asked) { // a read that ended since the caller asked: its answer
		return e.versions, e.err, true
	}
	// a failed read answers so a few seconds - a mint's (an administrator's write reads the vault again)
	failed := how != material.KeyNow && e.err != nil && now.Sub(e.triedAt) < keyFailTTL
	switch {
	case failed:
		return nil, e.err, true
	case how == material.KeyOnMiss && e.err == nil && now.Sub(e.triedAt) < keyRefreshEvery:
		return e.versions, nil, true // read again a moment ago: a persistent miss is no flood
	}
	return nil, nil, false
}

// WithKeyOps sets how the source reaches a vault's keys (tests; New sets azkeys clients with its credential).
func (s *Source) WithKeyOps(newKeyOps func(vaultURL string) (KeyOps, error)) *Source {
	s.newKeyOps = newKeyOps
	return s
}

// reservedKeys reads key URLs, https://<host>/keys/<name>[/<version>], as host/name in lower case.
func reservedKeys(urls []string) map[string]bool {
	out := map[string]bool{}
	for _, raw := range urls {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			continue
		}
		parts := strings.Split(strings.Trim(u.Path, "/"), "/")
		if len(parts) >= 2 && parts[0] == "keys" && parts[1] != "" {
			out[strings.ToLower(u.Hostname())+"/"+strings.ToLower(parts[1])] = true
		}
	}
	return out
}

// keyName is a key's name in its reference, <vault>/<key>
var keyName = secretName // Key Vault: 1 to 127 letters, digits or dashes, as a secret's

// ParseKey checks <vault>/<key>: strict names, no version, no other segment - never the service's own key, and
// within the allowlist's keys (allow[].keys: an entry without keys admits none).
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
	}
	if err := s.keyAdmitted(ref); err != nil {
		return material.KeyRef{}, err
	}
	return ref, nil
}

// keyAdmitted: not the service's own key, and within the allowlist's keys - checked at the parse and at every use.
func (s *Source) keyAdmitted(ref material.KeyRef) error {
	if s.reserved[ref.Vault+s.suffix+"/"+strings.ToLower(ref.Name)] {
		return fmt.Errorf("%s is the service's own key (keys: its KEK, or its signing key): never an unwrap's", ref)
	}
	for _, a := range s.allow {
		if !strings.EqualFold(a.Vault, ref.Vault) {
			continue
		}
		for _, p := range a.Keys {
			if strings.HasPrefix(strings.ToLower(ref.Name), strings.ToLower(p)) {
				return nil
			}
		}
	}
	return fmt.Errorf("%s is outside the allowlist (%s[].keys: the keys an unwrap may use - an entry without keys "+
		"admits none)", ref, s.allowlist())
}

// cacheKey is a key's, normalised: its vault and name in lower case, as Key Vault compares them.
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

// KeyVersions are the key's versions that may unwrap: enabled, RSA or RSA-HSM, allowed unwrapKey or decrypt -
// their public keys and dates (checked at each use: KeyVersion.Usable). KeyCached: as read within keyVersionsTTL;
// KeyOnMiss: read again, unless read keyRefreshEvery ago; KeyNow: read now. A failed read answers so for
// keyFailTTL (to KeyCached and KeyOnMiss). One read per key at a time: those who need it wait for it, each until its own ctx ends.
func (s *Source) KeyVersions(ctx context.Context, ref material.KeyRef, how material.KeyRead) ([]material.KeyVersion, error) {
	if err := s.keyAdmitted(ref); err != nil { // again: a key is never used outside the allowlist
		return nil, fmt.Errorf("%w: %v", material.ErrKeyRefused, err)
	}
	k, asked := cacheKey(ref), time.Now()
	for {
		s.mu.Lock()
		if versions, err, ok := s.keys[k].serves(how, asked, time.Now()); ok {
			s.mu.Unlock()
			return versions, err
		}
		f := s.flights[k]
		if f == nil {
			f = &flight{done: make(chan struct{})}
			s.flights[k] = f
			go s.readKey(context.WithoutCancel(ctx), ref, k, f) // its own timeout: a waiter's end ends no read
		}
		s.mu.Unlock()
		select {
		case <-f.done:
		case <-ctx.Done():
			return nil, &keyError{class: material.ErrKeyUnavailable,
				detail: "reading the versions of " + ref.String() + ": the request ended first"}
		}
	}
}

// readKey reads a key's versions from the vault, and keeps how it went.
func (s *Source) readKey(ctx context.Context, ref material.KeyRef, k string, f *flight) {
	versions, useDecrypt, err := s.listKey(ctx, ref)
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.keys[k]
	if e == nil {
		e = &keyEntry{}
		s.keys[k] = e
	}
	e.err, e.triedAt = err, time.Now()
	if err == nil {
		e.versions, e.useDecrypt, e.readAt = versions, useDecrypt, e.triedAt
	}
	delete(s.flights, k)
	close(f.done)
}

func (s *Source) listKey(ctx context.Context, ref material.KeyRef) ([]material.KeyVersion, map[string]bool, error) {
	ops, err := s.keyOpsOf(ref.Vault)
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.keyTimeout)
	defer cancel()
	versions, useDecrypt := []material.KeyVersion{}, map[string]bool{}
	pager := ops.NewListKeyPropertiesVersionsPager(ref.Name, nil)
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, nil, classify(err, false, "listing the versions of "+ref.String())
		}
		for _, p := range page.Value {
			if p == nil || p.KID == nil || !enabled(p.Attributes) {
				continue
			}
			version := p.KID.Version()
			if version == "" || !strings.EqualFold(p.KID.Name(), ref.Name) {
				continue
			}
			resp, err := ops.GetKey(ctx, ref.Name, version, nil)
			if err != nil {
				return nil, nil, classify(err, false, "reading "+ref.String()+" version "+version)
			}
			pub, decrypt, ok := publicOf(resp.Key)
			if !ok || !enabled(resp.Attributes) {
				continue
			}
			v := material.KeyVersion{ID: version, Public: pub}
			if a := resp.Attributes; a != nil {
				v.NotBefore, v.Expires, v.Created = a.NotBefore, a.Expires, a.Created
			}
			versions = append(versions, v)
			if decrypt {
				useDecrypt[version] = true
			}
		}
	}
	return versions, useDecrypt, nil
}

// enabled: a version not disabled (its dates are the KeyVersion's, checked at each use).
func enabled(a *azkeys.KeyAttributes) bool { return a == nil || a.Enabled == nil || *a.Enabled }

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

// Decrypt is one version's unwrapKey (or decrypt, for a version allowed only that) of ciphertext, RSA-OAEP-256 or
// RSA-OAEP (alg), in the vault. The vault refusing it, or not holding it, drops the key's cached versions: the next
// use reads them.
func (s *Source) Decrypt(ctx context.Context, ref material.KeyRef, version string, ciphertext []byte, alg material.KeyAlg) ([]byte, error) {
	if alg != material.KeyAlgOAEP256 && alg != material.KeyAlgOAEP {
		return nil, fmt.Errorf("%w: %s: no such algorithm", material.ErrKeyFault, ref)
	}
	if err := s.keyAdmitted(ref); err != nil {
		return nil, fmt.Errorf("%w: %v", material.ErrKeyRefused, err)
	}
	if !versionName.MatchString(version) {
		return nil, fmt.Errorf("%w: %s: a version that is not one", material.ErrKeyGone, ref)
	}
	ops, err := s.keyOpsOf(ref.Vault)
	if err != nil {
		return nil, err
	}
	k := cacheKey(ref)
	s.mu.Lock()
	decrypt := false
	if e := s.keys[k]; e != nil {
		decrypt = e.useDecrypt[version]
	}
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, s.keyTimeout)
	defer cancel()
	algorithm := azkeys.EncryptionAlgorithm(alg) // RSA-OAEP-256, RSA-OAEP: Key Vault's names
	params := azkeys.KeyOperationParameters{Algorithm: &algorithm, Value: ciphertext}
	var result []byte
	if decrypt {
		var resp azkeys.DecryptResponse
		if resp, err = ops.Decrypt(ctx, ref.Name, version, params, nil); err == nil {
			result = resp.Result
		} else {
			err = classify(err, true, "decrypt with "+ref.String()+" version "+version)
		}
	} else {
		var resp azkeys.UnwrapKeyResponse
		if resp, err = ops.UnwrapKey(ctx, ref.Name, version, params, nil); err == nil {
			result = resp.Result
		} else {
			err = classify(err, true, "unwrapKey with "+ref.String()+" version "+version)
		}
	}
	if errors.Is(err, material.ErrKeyRefused) || errors.Is(err, material.ErrKeyGone) {
		s.mu.Lock()
		delete(s.keys, k) // a version disabled or deleted since: read again at the next use
		s.mu.Unlock()
	}
	if err != nil {
		return nil, err
	}
	if len(result) == 0 {
		return nil, fmt.Errorf("%w: the vault answered %s version %s with no value", material.ErrKeyFault, ref, version)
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

// innerCode is a vault error's innererror.code (KeyDisabled under 403 Forbidden), "" without one. The body is read
// for that code only.
func innerCode(re *azcore.ResponseError) string {
	if re.RawResponse == nil {
		return ""
	}
	body, err := runtime.Payload(re.RawResponse)
	if err != nil {
		return ""
	}
	var e struct {
		Error struct {
			Inner struct {
				Code string `json:"code"`
			} `json:"innererror"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &e) != nil || len(e.Error.Inner.Code) > 64 {
		return ""
	}
	return e.Error.Inner.Code
}

// classify sorts a vault's or a credential's error: a decryption's 400 BadParameter is the input's (input: the
// ciphertext does not decrypt), any other 400 the service's request (a fault), a 404 the key's (gone), 401/403 and
// a credential that refuses or cannot be used the service's permission (refused) - but a 403 KeyDisabled the key's
// (a version disabled in the vault, as live: an operator's, as one gone) -, a throttle, a 5xx or no answer an outage.
// The status and codes are named, never a body.
func classify(err error, input bool, what string) error {
	var re *azcore.ResponseError
	if errors.As(err, &re) {
		inner := innerCode(re)
		e := &keyError{detail: strings.TrimSpace(fmt.Sprintf("%s: the vault answered %d %s %s", what, re.StatusCode, re.ErrorCode, inner))}
		switch {
		case re.StatusCode == http.StatusForbidden && inner == "KeyDisabled":
			e.class = material.ErrKeyGone
		case re.StatusCode == http.StatusBadRequest && input && re.ErrorCode == "BadParameter":
			e.class = material.ErrKeyInput
		case re.StatusCode == http.StatusBadRequest:
			e.class = material.ErrKeyFault
		case re.StatusCode == http.StatusUnauthorized || re.StatusCode == http.StatusForbidden:
			e.class = material.ErrKeyRefused
		case re.StatusCode == http.StatusNotFound:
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
	if credentialUnavailable(err) {
		return &keyError{class: material.ErrKeyRefused,
			detail: what + ": the service's Azure credential cannot be used here (azure.identity)"}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return &keyError{class: material.ErrKeyUnavailable, detail: what + ": the vault did not answer in time"}
	}
	return &keyError{class: material.ErrKeyUnavailable, detail: what + ": the vault was not reached: " + err.Error()}
}

// credentialUnavailable: azidentity's credential-unavailable error (unexported: told by its type's name) anywhere
// in err's chain - a credential that cannot be used here, as lasting as a refusal.
func credentialUnavailable(err error) bool {
	queue := []error{err}
	for len(queue) > 0 {
		e := queue[0]
		queue = queue[1:]
		if e == nil {
			continue
		}
		if strings.HasSuffix(fmt.Sprintf("%T", e), "azidentity.credentialUnavailableError") {
			return true
		}
		switch u := e.(type) {
		case interface{ Unwrap() error }:
			queue = append(queue, u.Unwrap())
		case interface{ Unwrap() []error }:
			queue = append(queue, u.Unwrap()...)
		}
	}
	return false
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
