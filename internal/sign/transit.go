package sign

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/hugr-lab/tresor-server/internal/material"
	"github.com/hugr-lab/tresor-server/internal/vault"
)

// Caller is the Vault/OpenBao API (vault.Client).
type Caller interface {
	Do(ctx context.Context, method, path string, body, out any) error
}

// Transit signs with keys in Vault/OpenBao Transit (spec 045): a key the service made there (non-exportable, its
// own rotation) or one an operator made. Its failures are the key sources' classes (material.ErrKey*); nothing
// here names a signature or an input.
type Transit struct {
	V     Caller
	Mount string
}

// ErrKeyType: the store makes no key of this algorithm (a write's 422).
var ErrKeyType = errors.New("the key store makes no key of this algorithm")

// TransitType is the Transit key type an algorithm signs with. ML-DSA is Vault Enterprise's (community Vault and
// OpenBao refuse it: the write's 422), with its parameter set (transitParameterSet).
func TransitType(a Algorithm) (string, bool) {
	switch a.Kind {
	case KindMLDSA:
		return "ml-dsa", true
	case KindRSAPKCS1, KindRSAPSS:
		return "rsa-" + strconv.Itoa(a.Bits), true
	case KindECDSA:
		return "ecdsa-p" + strings.TrimPrefix(a.Curve.Params().Name, "P-"), true
	case KindEd25519:
		return "ed25519", true
	}
	return "", false
}

func (t Transit) keyPath(name string) string { return t.Mount + "/keys/" + name }

// errNotConnected: no Vault connection (sign.keys moved off transit, a key made there still referenced) - an
// operator's, never a panic.
var errNotConnected = fmt.Errorf("%w: Transit is not connected (sign.keys, sign.transit)", material.ErrKeyFault)

// classify is a Vault error as a key source's failure.
func classify(err error) error {
	var ve *vault.Error
	switch {
	case err == nil:
		return nil
	case errors.As(err, &ve) && ve.Status == http.StatusForbidden:
		return fmt.Errorf("%w (Transit: 403)", material.ErrKeyRefused)
	case errors.As(err, &ve) && ve.Status == http.StatusNotFound:
		return fmt.Errorf("%w (Transit: 404)", material.ErrKeyGone)
	case errors.As(err, &ve) && (ve.Status == http.StatusTooManyRequests || ve.Status >= 500 || ve.Status == 0):
		return fmt.Errorf("%w (Transit: %d)", material.ErrKeyUnavailable, ve.Status)
	case errors.As(err, &ve):
		return fmt.Errorf("%w (Transit: %d)", material.ErrKeyFault, ve.Status)
	}
	return fmt.Errorf("%w (Transit)", material.ErrKeyUnavailable)
}

// Create makes a key for the algorithm, non-exportable, with its own rotation when rotation is set.
func (t Transit) Create(ctx context.Context, name string, a Algorithm, rotation string) error {
	if t.V == nil {
		return errNotConnected
	}
	typ, ok := TransitType(a)
	if !ok {
		return ErrKeyType
	}
	body := map[string]any{"type": typ, "exportable": false, "allow_plaintext_backup": false}
	if a.Kind == KindMLDSA {
		body["parameter_set"] = strings.TrimPrefix(a.Name, "ml-dsa-") // 44, 65, 87
	}
	if rotation != "" {
		body["auto_rotate_period"] = rotation
	}
	err := t.V.Do(ctx, http.MethodPost, t.keyPath(name), body, nil)
	var ve *vault.Error
	if errors.As(err, &ve) && ve.Status == http.StatusBadRequest {
		return fmt.Errorf("%w: Transit refused the key (400)", ErrKeyType)
	}
	return classify(err)
}

// SetRotation sets (or, "0", turns off) the key's own rotation.
func (t Transit) SetRotation(ctx context.Context, name, rotation string) error {
	if t.V == nil {
		return errNotConnected
	}
	if rotation == "" {
		rotation = "0"
	}
	err := t.V.Do(ctx, http.MethodPost, t.keyPath(name)+"/config", map[string]any{"auto_rotate_period": rotation}, nil)
	var ve *vault.Error
	if errors.As(err, &ve) && ve.Status == http.StatusBadRequest {
		return fmt.Errorf("%w: Transit refused the rotation period (400)", ErrKeyType)
	}
	return classify(err)
}

// Delete deletes the key: deletion allowed first, as Transit asks. One already gone is no error (Transit answers
// a config of a missing key 400, so it is looked up first).
func (t Transit) Delete(ctx context.Context, name string) error {
	if t.V == nil {
		return errNotConnected
	}
	var ve *vault.Error
	if err := t.V.Do(ctx, http.MethodGet, t.keyPath(name), nil, nil); err != nil {
		if errors.As(err, &ve) && ve.Status == http.StatusNotFound {
			return nil
		}
		return classify(err)
	}
	if err := t.V.Do(ctx, http.MethodPost, t.keyPath(name)+"/config", map[string]any{"deletion_allowed": true}, nil); err != nil {
		return classify(err)
	}
	err := t.V.Do(ctx, http.MethodDelete, t.keyPath(name), nil, nil)
	if errors.As(err, &ve) && ve.Status == http.StatusNotFound {
		return nil
	}
	return classify(err)
}


// Versions are the key's versions Transit still signs with (at or above min_encryption_version and
// min_decryption_version), each with its public half checked against the algorithm - oldest first.
func (t Transit) Versions(ctx context.Context, name string, a Algorithm) ([]Version, error) {
	if t.V == nil {
		return nil, errNotConnected
	}
	var out struct {
		Data struct {
			Type                 string `json:"type"`
			MinEncryptionVersion int    `json:"min_encryption_version"`
			MinDecryptionVersion int    `json:"min_decryption_version"`
			Keys                 map[string]struct {
				PublicKey string `json:"public_key"`
			} `json:"keys"`
		} `json:"data"`
	}
	if err := t.V.Do(ctx, http.MethodGet, t.keyPath(name), nil, &out); err != nil {
		return nil, classify(err)
	}
	if typ, _ := TransitType(a); out.Data.Type != typ {
		return nil, fmt.Errorf("%w: the Transit key is a %s, not for %s", material.ErrKeyFault, out.Data.Type, a.Name)
	}
	floor := max(out.Data.MinEncryptionVersion, out.Data.MinDecryptionVersion, 1)
	var versions []Version
	for v, k := range out.Data.Keys {
		n, err := strconv.Atoi(v)
		if err != nil || n < floor {
			continue
		}
		der, err := transitPublicDER(a, k.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("%w: version %d's public key: %v", material.ErrKeyFault, n, err)
		}
		pub, err := ParsePublic(a, der)
		if err != nil {
			return nil, fmt.Errorf("%w: version %d: %v", material.ErrKeyFault, n, err)
		}
		versions = append(versions, Version{ID: strconv.Itoa(n), Public: pub, order: n})
	}
	sort.Slice(versions, func(i, j int) bool { return versions[i].order < versions[j].order })
	if len(versions) == 0 {
		return nil, fmt.Errorf("%w: no version signs", material.ErrKeyGone)
	}
	return versions, nil
}

// transitPublicDER is a version's public key as DER SubjectPublicKeyInfo: Transit gives RSA and ECDSA keys as PEM,
// an Ed25519 key as base64 of its 32 bytes.
func transitPublicDER(a Algorithm, text string) ([]byte, error) {
	if block, _ := pem.Decode([]byte(text)); block != nil {
		return block.Bytes, nil
	}
	if a.Kind == KindEd25519 {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(text))
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, errors.New("not an Ed25519 key")
		}
		return x509.MarshalPKIXPublicKey(ed25519.PublicKey(raw))
	}
	return nil, errors.New("not a PEM public key")
}

// transitHash is Transit's name of a hash.
func transitHash(h crypto.Hash) string {
	switch h {
	case crypto.SHA256:
		return "sha2-256"
	case crypto.SHA384:
		return "sha2-384"
	case crypto.SHA512:
		return "sha2-512"
	}
	return ""
}

// Sign signs input with exactly that version: a digest prehashed, or Ed25519's message.
func (t Transit) Sign(ctx context.Context, name, version string, a Algorithm, input []byte) ([]byte, error) {
	if t.V == nil {
		return nil, errNotConnected
	}
	n, err := strconv.Atoi(version)
	if err != nil || n < 1 {
		return nil, fmt.Errorf("%w: not a Transit version", material.ErrKeyGone)
	}
	body := map[string]any{"input": base64.StdEncoding.EncodeToString(input), "key_version": n}
	switch a.Kind {
	case KindRSAPKCS1:
		body["prehashed"], body["hash_algorithm"], body["signature_algorithm"] = true, transitHash(a.Hash), "pkcs1v15"
	case KindRSAPSS:
		// a salt as long as the hash (the protocol): Transit's default (auto) is the longest
		body["prehashed"], body["hash_algorithm"], body["signature_algorithm"] = true, transitHash(a.Hash), "pss"
		body["salt_length"] = "hash"
	case KindECDSA:
		body["prehashed"], body["hash_algorithm"], body["marshaling_algorithm"] = true, transitHash(a.Hash), "asn1"
	case KindEd25519, KindMLDSA: // pure: the message (a context only through the sealed store: see the write)
	default:
		return nil, ErrKeyType
	}
	var out struct {
		Data struct {
			Signature string `json:"signature"`
		} `json:"data"`
	}
	if err := t.V.Do(ctx, http.MethodPost, t.Mount+"/sign/"+name, body, &out); err != nil {
		return nil, classify(err)
	}
	// vault:v<N>:<base64>
	parts := strings.SplitN(out.Data.Signature, ":", 3)
	if len(parts) != 3 || parts[1] != "v"+version {
		return nil, fmt.Errorf("%w: a signature by another version, or of another form", material.ErrKeyFault)
	}
	sig, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: a signature that does not decode", material.ErrKeyFault)
	}
	return sig, nil
}
