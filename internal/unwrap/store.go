package unwrap

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/hugr-lab/tresor-server/internal/state"
)

// The store's refusals: what, never a value.
var (
	// ErrExists: the certificate is a version of the record already.
	ErrExists = errors.New("the certificate is already a version of the sealed key")
	// ErrNotAKey: the name is held by a secret, not a sealed key.
	ErrNotAKey = errors.New("the name is held by a secret, not a sealed key")
	// ErrRecord: the record is not a sealed key's as written (an operator's to look at).
	ErrRecord = errors.New("the sealed key does not read")
	// ErrLastVersion: a record keeps one version at least - delete the record instead.
	ErrLastVersion = errors.New("the version is the sealed key's last: delete the key instead")
)

// Record is a sealed key as it may be shown: its versions, never a key.
type Record struct {
	Name      string
	Owner     string
	CreatedAt time.Time
	UpdatedAt time.Time
	Versions  []Version // newest first, Info only
}

// ValidName checks a sealed key's name as a secret's (spec 002): it is a name in the secrets' namespace.
func ValidName(name string) error {
	switch {
	case name == "":
		return errors.New("the name is empty")
	case utf8.RuneCountInString(name) > 200:
		return errors.New("the name is longer than 200 characters")
	case !utf8.ValidString(name):
		return errors.New("the name is not UTF-8")
	case strings.TrimSpace(name) != name:
		return errors.New("the name begins or ends with whitespace")
	case strings.IndexFunc(name, unicode.IsControl) >= 0:
		return errors.New("the name holds a control character")
	}
	return nil
}

// Add stores k as the next version of the record name - the record made with it, owned by owner, when there is
// none. Compare-and-set, as every write.
func Add(ctx context.Context, st state.Store, name string, k *Key, owner string, now time.Time) (version int, created bool, err error) {
	if err := ValidName(name); err != nil {
		return 0, false, err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(k.Private)
	if err != nil {
		return 0, false, errors.New("the key could not be normalised")
	}
	defer clear(pkcs8)
	_, err = st.Update(ctx, name, func(current *state.Secret) (*state.Secret, error) {
		version, created = 1, current == nil // fn may run again, on a fresher record
		var versions []Version
		var next *state.Secret
		if current == nil {
			next = &state.Secret{Name: name, Type: Type, Provider: "config", Owner: owner, CreatedAt: now, Version: 1}
		} else {
			if !IsType(current.Type) {
				return nil, ErrNotAKey
			}
			var err error
			if versions, err = Versions(current.Params); err != nil {
				return nil, err
			}
			for _, v := range versions {
				if bytes.Equal(v.Certificate, k.Certificate) {
					return nil, fmt.Errorf("%w (version %d)", ErrExists, v.Version)
				}
			}
			version = NextVersion(current.Params, versions)
			next = state.Clone(current)
			next.Version++
		}
		versions = append(versions, Version{Version: version, Certificate: k.Certificate, Thumbprint: k.Thumbprint,
			Bits: k.Bits, PrivateKey: pkcs8, CreatedAt: now.UTC()})
		params, err := encodeVersions(versions, version+1)
		if err != nil {
			return nil, err
		}
		next.Params, next.RedactKeys, next.UpdatedAt = params, []string{ParamVersions}, now
		return next, nil
	})
	return version, created, err
}

// Read is a record with its versions (their keys too, for a mint), or state.ErrNotFound for a name that is not a
// sealed key.
func Read(ctx context.Context, st state.Store, name string) (*state.Secret, []Version, error) {
	sec, err := st.Get(ctx, name)
	if err != nil {
		return nil, nil, err
	}
	if !IsType(sec.Type) {
		return nil, nil, state.ErrNotFound
	}
	versions, err := Versions(sec.Params)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrRecord, err)
	}
	return sec, versions, nil
}

// List is every sealed key, by name: versions without their keys.
func List(ctx context.Context, st state.Store) ([]Record, error) {
	listed, err := st.List(ctx)
	if err != nil {
		return nil, err
	}
	out := []Record{}
	for _, d := range listed {
		if !IsType(d.Type) {
			continue
		}
		sec, versions, err := Read(ctx, st, d.Name)
		if errors.Is(err, state.ErrNotFound) {
			continue // deleted meanwhile
		}
		if err != nil {
			return nil, fmt.Errorf("the sealed key %q: %w", d.Name, err)
		}
		r := Record{Name: sec.Name, Owner: sec.Owner, CreatedAt: sec.CreatedAt, UpdatedAt: sec.UpdatedAt}
		for _, v := range versions {
			r.Versions = append(r.Versions, v.Info())
		}
		out = append(out, r)
	}
	return out, nil
}

// Delete removes the record name.
func Delete(ctx context.Context, st state.Store, name string) error {
	_, err := st.Update(ctx, name, func(current *state.Secret) (*state.Secret, error) {
		if current == nil || !IsType(current.Type) {
			return nil, state.ErrNotFound
		}
		return nil, nil
	})
	return err
}

// DeleteVersion removes one version of the record name; never its last.
func DeleteVersion(ctx context.Context, st state.Store, name string, version int, now time.Time) error {
	_, err := st.Update(ctx, name, func(current *state.Secret) (*state.Secret, error) {
		if current == nil || !IsType(current.Type) {
			return nil, state.ErrNotFound
		}
		versions, err := Versions(current.Params)
		if err != nil {
			return nil, err
		}
		kept := slices.DeleteFunc(slices.Clone(versions), func(v Version) bool { return v.Version == version })
		if len(kept) == len(versions) {
			return nil, fmt.Errorf("%w: no version %d", state.ErrNotFound, version)
		}
		if len(kept) == 0 {
			return nil, ErrLastVersion
		}
		params, err := encodeVersions(kept, NextVersion(current.Params, versions))
		if err != nil {
			return nil, err
		}
		next := state.Clone(current)
		next.Params, next.Version, next.UpdatedAt = params, current.Version+1, now
		return next, nil
	})
	return err
}

// Referrer is a secret that unwraps with a sealed key, and the certificates it allows.
type Referrer struct {
	Secret       string
	Certificates [][]byte
}

// References are the secrets that unwrap with each sealed key, by the key's name. Every secret is read: one that
// does not open is an error (whether it refers to a key cannot be told).
func References(ctx context.Context, st state.Store) (map[string][]Referrer, error) {
	listed, err := st.List(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string][]Referrer{}
	for _, d := range listed {
		if IsType(d.Type) {
			continue
		}
		sec, err := st.Get(ctx, d.Name)
		if errors.Is(err, state.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("the secret %q could not be read: %w", d.Name, err)
		}
		names := map[string]bool{}
		for _, ref := range Operations(sec.Params) {
			if parsed, err := ParseRef(ref); err == nil && parsed.Sealed != "" {
				names[parsed.Sealed] = true
			}
		}
		if len(names) == 0 {
			continue
		}
		certs, _ := CertificatesOf(sec.Params) // checked at its write
		for name := range names {
			out[name] = append(out[name], Referrer{Secret: sec.Name, Certificates: certs})
		}
	}
	for _, list := range out {
		slices.SortFunc(list, func(a, b Referrer) int { return strings.Compare(a.Secret, b.Secret) })
	}
	return out, nil
}

// SecretsOf are the names of the secrets that unwrap with a key - with its version's certificate, when cert is
// not nil.
func SecretsOf(refs []Referrer, cert []byte) []string {
	out := []string{}
	for _, r := range refs {
		if cert == nil || slices.ContainsFunc(r.Certificates, func(c []byte) bool { return bytes.Equal(c, cert) }) {
			out = append(out, r.Secret)
		}
	}
	return out
}
