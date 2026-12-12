package sign

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
)

// Version is one version of a key that signs: its id in the store, and its public half. A store with no versions
// (an AWS KMS key) has one.
type Version struct {
	ID     string
	Public PublicKey
	order  int // the store's own order, oldest first, where it has one
}

// Store signs with the keys of one key store (spec 046): Transit, Key Vault, AWS KMS, Cloud KMS. A key is named as
// the store has it: a Transit key's name in its mount, a Key Vault key's in its vault, a KMS key's id or name.
// Failures are the key sources' classes (material.ErrKey*); none names a key's bytes, an input or a signature.
type Store interface {
	// Versions are the key's versions that sign now, each its public half checked against the algorithm.
	Versions(ctx context.Context, key string, a Algorithm) ([]Version, error)
	// Sign signs input - a digest, or a pure algorithm's message - with exactly that version.
	Sign(ctx context.Context, key, version string, a Algorithm, input []byte) ([]byte, error)
}

// Maker makes keys in the place a deployment gives the service, and destroys them (specs 045, 046).
type Maker interface {
	Store
	// Serves: the store makes keys of the algorithm (a try may still be refused: ErrKeyType).
	Serves(a Algorithm) bool
	// Rotates: the store rotates its keys by itself (rotation_period).
	Rotates() bool
	// Make makes a key of the algorithm, non-exportable, rotating on its own by rotation where the store can
	// ("": none); its name in the store. ErrKeyType: the store makes no such key, or refuses the rotation.
	Make(ctx context.Context, a Algorithm, rotation string) (string, error)
	// SetRotation sets, changes or ("") turns off the key's own rotation; ErrKeyType where it refuses.
	SetRotation(ctx context.Context, key, rotation string) error
	// Destroy destroys the key as far as the store allows; one already gone is no error.
	Destroy(ctx context.Context, key string) error
}

// randomName is a name of no meaning for a key the service makes: a place given whole needs none.
func randomName() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// TransitMaker makes the service's keys in a Transit mount, named <prefix><random> (spec 045: the prefix its
// Vault policy grants).
type TransitMaker struct {
	Transit
	Prefix string
}

func (t TransitMaker) Make(ctx context.Context, a Algorithm, rotation string) (string, error) {
	name := t.Prefix + randomName()
	if err := t.Create(ctx, name, a, rotation); err != nil {
		return "", err
	}
	return name, nil
}

func (t TransitMaker) Destroy(ctx context.Context, key string) error { return t.Delete(ctx, key) }

func (t TransitMaker) Serves(a Algorithm) bool { _, ok := TransitType(a); return ok }

func (t TransitMaker) Rotates() bool { return true }

// Source is a key store whose keys made outside a secret may reference, within its allowlist (spec 046):
// mint+sign://<source>/<where>.
type Source interface {
	Store
	// Parse reads <where> as the source writes a key, within its allowlist, never a place of the service's own
	// keys: the key's name in the store.
	Parse(where string) (string, error)
}

// ErrInput: an input a store bounds lower than the protocol does (AWS KMS signs a message of 4096 bytes at most) -
// the mint's one invalid_input.
var ErrInput = errors.New("the input is past the key store's bound")
