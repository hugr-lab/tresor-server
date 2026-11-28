package unwrap

// Keys the service holds (spec 039, tresor specs/050): a key record's `keys` - each inline, or a ref+ reference
// read at each use - or a reference source's value (mint+unwrap://ref+...). Each value is one key or several: PEM
// (PKCS#8 "PRIVATE KEY" or PKCS#1 "RSA PRIVATE KEY", unencrypted; blocks one after the other), or base64 of a
// PKCS#8 or PKCS#1 DER. Parsed at each use - a parse kept a minute, by the reference and the value's hash.

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/hugr-lab/tresor-server/internal/keys"
	"github.com/hugr-lab/tresor-server/internal/material"
	"github.com/hugr-lab/tresor-server/internal/state"
)

// The modulus' bounds: what SQL Server's certificates are, 1024 (older ones) to 4096 - the service refuses no key
// a backup is already wrapped under (the owner, 2026-11-28; tresor specs/050).
const (
	MinBits = 1024
	MaxBits = 4096
)

// The classes of a held key's failures: what, never a value.
var (
	// ErrKeyInvalid: the reference names no key the service can use - no such record, a value that does not
	// parse, a source the configuration does not admit. A write's 422; a mint's 500 (an operator's).
	ErrKeyInvalid = errors.New("the key does not serve")
	// ErrKeyUnavailable: the store or the key's source does not answer now - 503.
	ErrKeyUnavailable = errors.New("the key's source does not answer")
)

// ParseKeys reads the private keys of one value: PEM blocks (PRIVATE KEY, RSA PRIVATE KEY) or base64 DER (PKCS#8,
// PKCS#1); RSA of 1024-4096 bits. Its error says what is wrong, never a byte of the value.
func ParseKeys(text string) ([]*rsa.PrivateKey, error) {
	data := []byte(strings.TrimSpace(text))
	if bytes.Contains(data, []byte("-----BEGIN")) {
		var out []*rsa.PrivateKey
		for rest := data; ; {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				if len(bytes.TrimSpace(rest)) > 0 || len(out) == 0 {
					return nil, errors.New("holds a PEM that does not decode")
				}
				return out, nil
			}
			switch {
			case block.Type == "ENCRYPTED PRIVATE KEY" || block.Headers["Proc-Type"] != "":
				return nil, errors.New("holds an encrypted key: write it unencrypted (openssl pkey -in key.pem -out " +
					"plain.pem), the record redacts it and the service seals it")
			case block.Type != "PRIVATE KEY" && block.Type != "RSA PRIVATE KEY":
				return nil, fmt.Errorf("holds a PEM %q: a private key is PRIVATE KEY or RSA PRIVATE KEY", block.Type)
			}
			priv, err := parseDER(block.Bytes)
			clear(block.Bytes)
			if err != nil {
				return nil, err
			}
			out = append(out, priv)
		}
	}
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(data)), ""))
	if err != nil || len(der) == 0 {
		return nil, errors.New("is neither a PEM nor base64 DER (PKCS#8, PKCS#1)")
	}
	defer clear(der)
	priv, err := parseDER(der)
	if err != nil {
		return nil, err
	}
	return []*rsa.PrivateKey{priv}, nil
}

// parseDER reads a PKCS#8 or a PKCS#1 RSA key, of 1024-4096 bits.
func parseDER(der []byte) (*rsa.PrivateKey, error) {
	var priv *rsa.PrivateKey
	if parsed, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		rsaKey, ok := parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("holds a key that is not RSA")
		}
		priv = rsaKey
	} else if rsaKey, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		priv = rsaKey
	} else {
		return nil, errors.New("holds a key that does not parse (PKCS#8 or PKCS#1)")
	}
	if bits := priv.N.BitLen(); bits < MinBits || bits > MaxBits {
		return nil, fmt.Errorf("holds an RSA key of %d bits: %d to %d are taken", bits, MinBits, MaxBits)
	}
	return priv, nil
}

// KeyFor is the key among keys whose public key is cert's, or nil.
func KeyFor(keys []*rsa.PrivateKey, cert []byte) *rsa.PrivateKey {
	pub := publicKeyOf(cert)
	if pub == nil {
		return nil
	}
	for _, k := range keys {
		if pub.Equal(&k.PublicKey) {
			return k
		}
	}
	return nil
}

// recordValues are a key record's `keys`: its texts, in order (a VARCHAR, or a VARCHAR[]).
func recordValues(params map[string]json.RawMessage) ([]string, error) {
	raw, ok := params[ParamKeys]
	if !ok {
		return nil, fmt.Errorf("a %s holds its keys in %q", Type, ParamKeys)
	}
	list, err := texts(raw)
	if err != nil {
		return nil, fmt.Errorf("parameter %q %v", ParamKeys, err)
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("parameter %q holds no key", ParamKeys)
	}
	return list, nil
}

// CheckRecordShape checks a key record's params at a write, before any value is read: `keys` only, a VARCHAR or a
// VARCHAR[] of keys; a value that is a ref+ reference admitted by the configuration (admits).
func CheckRecordShape(params map[string]json.RawMessage, admits func(text string) bool) error {
	for k := range params {
		if k != ParamKeys {
			return fmt.Errorf("a %s holds %q only, not %q", Type, ParamKeys, k)
		}
	}
	list, err := recordValues(params)
	if err != nil {
		return err
	}
	for i, text := range list {
		if strings.HasPrefix(text, material.Prefix) && !admits(text) {
			return fmt.Errorf("parameter %q: key %d is a reference the configuration does not admit (material:)", ParamKeys, i+1)
		}
		if strings.HasPrefix(text, RefPrefix) {
			return fmt.Errorf("parameter %q: key %d is an operation - a key record holds keys, never another reference to one", ParamKeys, i+1)
		}
	}
	return nil
}

// keyError is a held key's failure: its class (ErrKeyInvalid, ErrKeyUnavailable) for errors.Is, its message what
// failed - never the class's words, never a value.
type keyError struct {
	class error
	msg   string
}

func (e *keyError) Error() string        { return e.msg }
func (e *keyError) Is(target error) bool { return target == e.class }

func keyFailure(class error, format string, args ...any) error {
	return &keyError{class: class, msg: fmt.Sprintf(format, args...)}
}

// Reader reads the keys a held reference names: a key record from Store (its references by Material), or a value
// by Material. A parse is kept a minute in Cache (nil: none), by the reference and the value's hash - the value
// itself is read each time, as any reference's.
type Reader struct {
	Store    state.Store
	Material *material.Resolver
	Cache    *ParseCache
	Now      func() time.Time
}

// ParseCache keeps parsed keys a minute (parseTTL), by the reference and the value's hash: in memory only.
type ParseCache struct {
	mu sync.Mutex
	m  map[string]parsed
}

type parsed struct {
	keys []*rsa.PrivateKey
	at   time.Time
}

// parseTTL is how long a parse is kept; maxParsed how many.
const (
	parseTTL  = time.Minute
	maxParsed = 256
)

func (k *Reader) now() time.Time {
	if k.Now != nil {
		return k.Now()
	}
	return time.Now()
}

// Record reads the key record name: ErrKeyInvalid when there is none (or not a key record, or it does not open),
// ErrKeyUnavailable when the store does not answer.
func (k *Reader) Record(ctx context.Context, name string) (*state.Secret, error) {
	sec, err := k.Store.Get(ctx, name)
	switch {
	case errors.Is(err, state.ErrNotFound):
		return nil, keyFailure(ErrKeyInvalid, "no %s %q", Type, name)
	case errors.Is(err, keys.ErrSealed):
		return nil, keyFailure(ErrKeyInvalid, "the %s %q does not open", Type, name)
	case err != nil:
		return nil, keyFailure(ErrKeyUnavailable, "the %s %q could not be read: %v", Type, name, err)
	case !IsType(sec.Type):
		return nil, keyFailure(ErrKeyInvalid, "%q is no %s (its type is %s)", name, Type, sec.Type)
	}
	return sec, nil
}

// RecordKeys are a key record's keys, its references read now.
func (k *Reader) RecordKeys(ctx context.Context, rec *state.Secret) ([]*rsa.PrivateKey, error) {
	out, err := k.recordKeys(ctx, Ref{Record: rec.Name}.String(), rec.Params)
	if err != nil {
		return nil, fmt.Errorf("the %s %q: %w", Type, rec.Name, err)
	}
	return out, nil
}

// CheckRecord checks a key record's params at a write: its shape (CheckRecordShape), and every key written inline
// parsed - a reference is admitted by the shape, and read (so checked) at the first mint (tresor specs/050). Its
// error names the key by its place, never a value.
func (k *Reader) CheckRecord(params map[string]json.RawMessage) error {
	if err := CheckRecordShape(params, k.Material.Admits); err != nil {
		return keyFailure(ErrKeyInvalid, "%v", err)
	}
	list, _ := recordValues(params)
	for i, text := range list {
		if strings.HasPrefix(text, material.Prefix) {
			continue
		}
		if _, err := ParseKeys(text); err != nil {
			if len(list) > 1 {
				return keyFailure(ErrKeyInvalid, "parameter %q key %d %v", ParamKeys, i+1, err)
			}
			return keyFailure(ErrKeyInvalid, "parameter %q %v", ParamKeys, err)
		}
	}
	return nil
}

// ResolveRecord reads and parses every key of a key record's params now - its references resolved: the
// references check's (an operator's), never a write's.
func (k *Reader) ResolveRecord(ctx context.Context, params map[string]json.RawMessage) error {
	if err := k.CheckRecord(params); err != nil {
		return err
	}
	_, err := k.recordKeys(ctx, "", params) // not kept
	return err
}

// recordKeys are the keys of a record's params; cacheID "" keeps no parse.
func (k *Reader) recordKeys(ctx context.Context, cacheID string, params map[string]json.RawMessage) ([]*rsa.PrivateKey, error) {
	list, err := recordValues(params)
	if err != nil {
		return nil, keyFailure(ErrKeyInvalid, "%v", err)
	}
	values := make([]string, len(list))
	for i, text := range list {
		if !strings.HasPrefix(text, material.Prefix) {
			values[i] = text
			continue
		}
		if values[i], err = k.resolve(ctx, text); err != nil {
			return nil, fmt.Errorf("parameter %q, key %d: %w", ParamKeys, i+1, err)
		}
	}
	out, err := k.parse(cacheID, values)
	if err != nil {
		return nil, keyFailure(ErrKeyInvalid, "parameter %q %v", ParamKeys, err)
	}
	return out, nil
}

// Keys are the keys a held reference names, read now.
func (k *Reader) Keys(ctx context.Context, ref Ref) ([]*rsa.PrivateKey, error) {
	if ref.Record != "" {
		rec, err := k.Record(ctx, ref.Record)
		if err != nil {
			return nil, err
		}
		return k.RecordKeys(ctx, rec)
	}
	value, err := k.resolve(ctx, ref.Material)
	if err != nil {
		return nil, err
	}
	out, err := k.parse(ref.String(), []string{value})
	if err != nil {
		return nil, keyFailure(ErrKeyInvalid, "the value of %s %v", ref.Material, err)
	}
	return out, nil
}

// resolve reads one reference's value: within its source's allowlist (ErrKeyInvalid outside it), ErrKeyUnavailable
// when the source does not answer (or has no such value: a source tells it from no outage).
func (k *Reader) resolve(ctx context.Context, text string) (string, error) {
	value, err := k.Material.ResolveOne(ctx, text)
	switch {
	case errors.Is(err, material.ErrUnresolved):
		return "", keyFailure(ErrKeyUnavailable, "%v", err)
	case err != nil:
		return "", keyFailure(ErrKeyInvalid, "%v", err)
	}
	return value, nil
}

// parse reads values' keys, as kept a minute for cacheID (none: "") and the values' hash.
func (k *Reader) parse(cacheID string, values []string) ([]*rsa.PrivateKey, error) {
	c := k.Cache
	if cacheID == "" {
		c = nil
	}
	h := sha256.New()
	for _, v := range values {
		h.Write([]byte(v))
		h.Write([]byte{0})
	}
	id := cacheID + "\x00" + string(h.Sum(nil))
	now := k.now()
	if c != nil {
		c.mu.Lock()
		p, ok := c.m[id]
		c.mu.Unlock()
		if ok && now.Sub(p.at) < parseTTL {
			return p.keys, nil
		}
	}
	var out []*rsa.PrivateKey
	for i, v := range values {
		got, err := ParseKeys(v)
		if err != nil {
			if len(values) > 1 {
				return nil, fmt.Errorf("key %d %v", i+1, err)
			}
			return nil, err
		}
		out = append(out, got...)
	}
	if c != nil {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.m == nil {
			c.m = map[string]parsed{}
		}
		for id, p := range c.m { // the old go: a parse is kept no longer than it serves
			if now.Sub(p.at) >= parseTTL {
				delete(c.m, id)
			}
		}
		if len(c.m) >= maxParsed {
			clear(c.m)
		}
		c.m[id] = parsed{keys: out, at: now}
	}
	return out, nil
}
