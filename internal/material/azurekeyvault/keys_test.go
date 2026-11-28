package azurekeyvault_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/hugr-lab/tresor-server/internal/material"
	azkv "github.com/hugr-lab/tresor-server/internal/material/azurekeyvault"
	"github.com/hugr-lab/tresor-server/internal/material/azurekeyvault/kvtest"
)

func rsaKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func keySource(v *kvtest.Vault, opts azkv.Options) *azkv.Source {
	return azkv.NewWithGetter([]azkv.Allow{{Vault: "corp-vault", Prefixes: []string{"backup"}}, {Vault: "open-vault"}}, nil, opts).
		WithKeyOps(v.KeyOps())
}

// a key's reference: <vault>/<key>, every version - none named - within the source's allowlist
func TestParseKey(t *testing.T) {
	s := keySource(kvtest.New(t), azkv.Options{})
	for where, want := range map[string]string{
		"corp-vault/backup-2026": "mint+unwrap://azkv/corp-vault/backup-2026",
		"Corp-Vault/BACKUP":      "mint+unwrap://azkv/corp-vault/BACKUP",
		"open-vault/anything":    "mint+unwrap://azkv/open-vault/anything",
	} {
		ref, err := s.ParseKey(where)
		if err != nil || ref.String() != want || ref.Kind != "azkv" {
			t.Errorf("%s: %s %v", where, ref, err)
		}
	}
	if _, err := s.ParseKey("corp-vault/backup/0123456789abcdef0123456789abcdef"); err == nil ||
		!strings.Contains(err.Error(), "no version in the reference") {
		t.Fatalf("a version named: %v", err)
	}
	for _, where := range []string{"corp-vault/other", "evil-vault/backup", "corp-vault/backup/v/x", "corp-vault/backup/1",
		"corp-vault/back%2fup", "corp-vault", "corp-vault/", "/backup", ""} {
		if ref, err := s.ParseKey(where); err == nil {
			t.Errorf("%s: accepted as %s", where, ref)
		}
	}
	if _, err := s.ParseKey("corp-vault/other"); err == nil || !strings.Contains(err.Error(), "material.azkv.allow") {
		t.Fatalf("outside: %v", err)
	}
}

// a key's versions: enabled, allowed to unwrap or decrypt - their public keys, cached, read again when asked; an
// unwrap by the version's own operation, RSA-OAEP-256
func TestKeyVersions(t *testing.T) {
	ctx := context.Background()
	v := kvtest.New(t)
	k1, k2, k3, k4 := rsaKey(t), rsaKey(t), rsaKey(t), rsaKey(t)
	id1 := v.Add("backup", k1)
	id2 := v.Add("backup", k2, "decrypt") // allowed decrypt only: unwrapped by decrypt
	v.Add("backup", k3, "sign", "verify") // allowed neither: never a version that unwraps
	s := keySource(v, azkv.Options{})
	ref, err := s.ParseKey("corp-vault/backup")
	if err != nil {
		t.Fatal(err)
	}
	versions, err := s.KeyVersions(ctx, ref, false)
	if err != nil || len(versions) != 2 || versions[0].ID != id1 || !versions[0].Public.Equal(&k1.PublicKey) ||
		versions[1].ID != id2 || !versions[1].Public.Equal(&k2.PublicKey) {
		t.Fatalf("%+v %v", versions, err)
	}
	// cached: a version imported meanwhile is read only when asked (a miss)
	id4 := v.Add("backup", k4)
	if versions, _ = s.KeyVersions(ctx, ref, false); len(versions) != 2 {
		t.Fatalf("cached: %d versions", len(versions))
	}
	if lists, _ := v.Counts(); lists != 1 {
		t.Fatalf("%d listings", lists)
	}
	if versions, _ = s.KeyVersions(ctx, ref, true); len(versions) != 3 || versions[2].ID != id4 {
		t.Fatalf("fresh: %+v", versions)
	}
	// disabled: no longer a version, once read again
	v.SetEnabled("backup", id1, false)
	if versions, _ = s.KeyVersions(ctx, ref, true); len(versions) != 2 || versions[0].ID != id2 {
		t.Fatalf("disabled: %+v", versions)
	}
	// each version's decryption, as the vault does it; what it was sent is the ciphertext as given
	for _, c := range []struct {
		id  string
		key *rsa.PrivateKey
	}{{id2, k2}, {id4, k4}} {
		ct, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, &c.key.PublicKey, []byte("a content key"), nil)
		out, err := s.Decrypt(ctx, ref, c.id, ct)
		if err != nil || string(out) != "a content key" {
			t.Fatalf("%s: %q %v", c.id, out, err)
		}
		if got := v.Received(); !bytes.Equal(got[len(got)-1], ct) {
			t.Fatal("the vault was sent another ciphertext")
		}
	}
	// a ciphertext that is not the key's: the vault's 400, the input's
	if _, err := s.Decrypt(ctx, ref, id4, make([]byte, 256)); !errors.Is(err, material.ErrKeyInput) {
		t.Fatalf("a bad ciphertext: %v", err)
	}
	// a disabled version: the vault's 403
	ct, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, &k1.PublicKey, []byte("x"), nil)
	if _, err := s.Decrypt(ctx, ref, id1, ct); !errors.Is(err, material.ErrKeyRefused) {
		t.Fatalf("a disabled version: %v", err)
	}
	// no such key: gone
	gone, _ := s.ParseKey("corp-vault/backup-gone")
	if _, err := s.KeyVersions(ctx, gone, false); !errors.Is(err, material.ErrKeyGone) {
		t.Fatalf("no such key: %v", err)
	}
	// the allowlist again: a reference parsed under a wider one is never used
	narrow := azkv.NewWithGetter([]azkv.Allow{{Vault: "open-vault"}}, nil, azkv.Options{}).WithKeyOps(v.KeyOps())
	if _, err := narrow.KeyVersions(ctx, ref, false); !errors.Is(err, material.ErrKeyRefused) {
		t.Fatalf("outside the allowlist: %v", err)
	}
	if _, err := narrow.Decrypt(ctx, ref, id4, ct); !errors.Is(err, material.ErrKeyRefused) {
		t.Fatalf("outside the allowlist: %v", err)
	}
}

// the vault's failures, sorted: its permission refused, a throttle (with its Retry-After), an outage, no answer
func TestKeyFailures(t *testing.T) {
	ctx := context.Background()
	v := kvtest.New(t)
	k := rsaKey(t)
	id := v.Add("backup", k)
	s := keySource(v, azkv.Options{KeyTimeout: 300 * time.Millisecond})
	ref, _ := s.ParseKey("corp-vault/backup")
	ct, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, &k.PublicKey, []byte("x"), nil)
	for _, c := range []struct {
		status     int
		code, wait string
		want       error
		retryAfter time.Duration
	}{
		{403, "Forbidden", "", material.ErrKeyRefused, 0},
		{401, "Unauthorized", "", material.ErrKeyRefused, 0},
		{404, "KeyNotFound", "", material.ErrKeyGone, 0},
		{429, "Throttled", "7", material.ErrKeyUnavailable, 7 * time.Second},
		{500, "InternalError", "", material.ErrKeyUnavailable, 0},
		{503, "ServiceUnavailable", "", material.ErrKeyUnavailable, 0},
	} {
		v.Fail(c.status, c.code, c.wait, false)
		_, err := s.KeyVersions(ctx, ref, true)
		if !errors.Is(err, c.want) || material.RetryAfter(err) != c.retryAfter {
			t.Errorf("%d, listing: %v (retry after %s)", c.status, err, material.RetryAfter(err))
		}
		_, err = s.Decrypt(ctx, ref, id, ct)
		if !errors.Is(err, c.want) || material.RetryAfter(err) != c.retryAfter {
			t.Errorf("%d, decrypting: %v", c.status, err)
		}
		if err != nil && (strings.Contains(err.Error(), "message") || !strings.Contains(err.Error(), c.code)) {
			t.Errorf("%d: the error names the status and code, never a body: %v", c.status, err)
		}
	}
	v.Fail(0, "", "", false)
	v.Delay(time.Second)
	start := time.Now()
	if _, err := s.Decrypt(ctx, ref, id, ct); !errors.Is(err, material.ErrKeyUnavailable) || time.Since(start) > 900*time.Millisecond {
		t.Fatalf("no answer in time: %v after %s", err, time.Since(start))
	}
}
