package azurekeyvault_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"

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

// the allowlist of the tests: corp-vault's keys named backup…, open-vault's secrets only (no keys)
func keySource(v *kvtest.Vault, opts azkv.Options) *azkv.Source {
	return azkv.NewWithGetter([]azkv.Allow{{Vault: "corp-vault", Prefixes: []string{"lake-"}, Keys: []string{"backup"}},
		{Vault: "open-vault"}}, nil, opts).WithKeyOps(v.KeyOps())
}

func encrypt(t *testing.T, k *rsa.PrivateKey, msg string) []byte {
	t.Helper()
	ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &k.PublicKey, []byte(msg), nil)
	if err != nil {
		t.Fatal(err)
	}
	return ct
}

// a key's reference: <vault>/<key>, every version - none named - within the source's keys (allow[].keys: an entry
// without keys admits none, whatever its secrets' prefixes), never the service's own key
func TestParseKey(t *testing.T) {
	s := keySource(kvtest.New(t), azkv.Options{ReservedKeys: []string{"https://corp-vault.vault.azure.net/keys/backup-kek",
		"https://CORP-vault.vault.azure.net/keys/Backup-Signer/0123456789abcdef0123456789abcdef"}})
	for where, want := range map[string]string{
		"corp-vault/backup-2026": "mint+unwrap://azkv/corp-vault/backup-2026",
		"Corp-Vault/BACKUP":      "mint+unwrap://azkv/corp-vault/BACKUP",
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
	for _, where := range []string{"corp-vault/backup-kek", "corp-vault/backup-signer"} {
		if _, err := s.ParseKey(where); err == nil || !strings.Contains(err.Error(), "the service's own key") {
			t.Fatalf("%s: %v", where, err)
		}
	}
	for _, where := range []string{"corp-vault/lake-key", "open-vault/anything", "evil-vault/backup", "corp-vault/backup/v/x",
		"corp-vault/backup/1", "corp-vault/back%2fup", "corp-vault", "corp-vault/", "/backup", ""} {
		if ref, err := s.ParseKey(where); err == nil {
			t.Errorf("%s: accepted as %s", where, ref)
		}
	}
	if _, err := s.ParseKey("open-vault/anything"); err == nil || !strings.Contains(err.Error(), "material.azkv.allow[].keys") {
		t.Fatalf("a vault with no keys: %v", err)
	}
	// and at every use: a reference parsed before the configuration changed is never used
	ref, _ := keySource(kvtest.New(t), azkv.Options{}).ParseKey("corp-vault/backup-kek")
	if _, err := s.KeyVersions(context.Background(), ref, material.KeyCached); !errors.Is(err, material.ErrKeyRefused) {
		t.Fatalf("the KEK used: %v", err)
	}
	if _, err := s.Decrypt(context.Background(), ref, "0123456789abcdef0123456789abcdef", []byte{1}, material.KeyAlgOAEP256); !errors.Is(err, material.ErrKeyRefused) {
		t.Fatalf("the KEK used: %v", err)
	}
}

// a key's versions: enabled, allowed to unwrap or decrypt - their public keys and dates, cached, read again on a
// miss at most once a while, now when asked; an unwrap by the version's own operation, RSA-OAEP-256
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
	versions, err := s.KeyVersions(ctx, ref, material.KeyCached)
	if err != nil || len(versions) != 2 || versions[0].ID != id1 || !versions[0].Public.Equal(&k1.PublicKey) ||
		versions[1].ID != id2 || !versions[1].Public.Equal(&k2.PublicKey) {
		t.Fatalf("%+v %v", versions, err)
	}
	// cached; a miss reads again at most once a while, whoever asks - a version imported meanwhile waits for it
	id4 := v.Add("backup", k4)
	for range 20 {
		if versions, _ = s.KeyVersions(ctx, ref, material.KeyCached); len(versions) != 2 {
			t.Fatalf("cached: %d versions", len(versions))
		}
		if versions, _ = s.KeyVersions(ctx, ref, material.KeyOnMiss); len(versions) != 2 {
			t.Fatalf("a miss read a moment ago: %d versions", len(versions))
		}
	}
	if lists, _ := v.Counts(); lists != 1 {
		t.Fatalf("%d listings for a persistent miss", lists)
	}
	// now (a write's): read
	if versions, _ = s.KeyVersions(ctx, ref, material.KeyNow); len(versions) != 3 || versions[2].ID != id4 {
		t.Fatalf("now: %+v", versions)
	}
	// disabled: no longer a version, once read again
	v.SetEnabled("backup", id1, false)
	if versions, _ = s.KeyVersions(ctx, ref, material.KeyNow); len(versions) != 2 || versions[0].ID != id2 {
		t.Fatalf("disabled: %+v", versions)
	}
	// the dates: kept, for each use to check
	past, future := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	v.SetDates("backup", id4, &future, nil)
	v.SetDates("backup", id2, nil, &past)
	versions, _ = s.KeyVersions(ctx, ref, material.KeyNow)
	for _, ver := range versions {
		if ver.Usable(time.Now()) {
			t.Fatalf("a version outside its dates usable: %s", ver.ID)
		}
		if ver.ID == id4 && (ver.NotBefore == nil || !ver.Usable(future.Add(time.Second))) {
			t.Fatalf("not before: %+v", ver)
		}
	}
	v.SetDates("backup", id4, nil, nil)
	v.SetDates("backup", id2, nil, nil)
	s.KeyVersions(ctx, ref, material.KeyNow)
	// each version's decryption, as the vault does it; what it was sent is the ciphertext as given
	for _, c := range []struct {
		id  string
		key *rsa.PrivateKey
	}{{id2, k2}, {id4, k4}} {
		ct := encrypt(t, c.key, "a content key")
		out, err := s.Decrypt(ctx, ref, c.id, ct, material.KeyAlgOAEP256)
		if err != nil || string(out) != "a content key" {
			t.Fatalf("%s: %q %v", c.id, out, err)
		}
		if got := v.Received(); !bytes.Equal(got[len(got)-1], ct) {
			t.Fatal("the vault was sent another ciphertext")
		}
	}
	// a ciphertext that is not the key's: the vault's 400 BadParameter, the input's
	if _, err := s.Decrypt(ctx, ref, id4, make([]byte, 256), material.KeyAlgOAEP256); !errors.Is(err, material.ErrKeyInput) {
		t.Fatalf("a bad ciphertext: %v", err)
	}
	// a disabled version: the vault's 403 KeyDisabled, the key's (gone) - and the cached versions dropped, read at
	// the next use
	lists, _ := v.Counts()
	if _, err := s.Decrypt(ctx, ref, id1, encrypt(t, k1, "x"), material.KeyAlgOAEP256); !errors.Is(err, material.ErrKeyGone) {
		t.Fatalf("a disabled version: %v", err)
	}
	s.KeyVersions(ctx, ref, material.KeyCached)
	if after, _ := v.Counts(); after != lists+1 {
		t.Fatalf("the cache kept after the vault's 403: %d listings", after-lists)
	}
	// no such key: gone
	gone, _ := s.ParseKey("corp-vault/backup-gone")
	if _, err := s.KeyVersions(ctx, gone, material.KeyCached); !errors.Is(err, material.ErrKeyGone) {
		t.Fatalf("no such key: %v", err)
	}
	// the allowlist again: a reference parsed under a wider one is never used
	narrow := azkv.NewWithGetter([]azkv.Allow{{Vault: "corp-vault", Prefixes: []string{"backup"}}}, nil, azkv.Options{}).WithKeyOps(v.KeyOps())
	if _, err := narrow.KeyVersions(ctx, ref, material.KeyCached); !errors.Is(err, material.ErrKeyRefused) {
		t.Fatalf("outside the keys: %v", err)
	}
	if _, err := narrow.Decrypt(ctx, ref, id4, encrypt(t, k4, "x"), material.KeyAlgOAEP256); !errors.Is(err, material.ErrKeyRefused) {
		t.Fatalf("outside the keys: %v", err)
	}
}

// one read of a key at a time: those who need it share it, each waiting within its own ctx; a failed read
// answers so a few seconds, the vault not asked again meanwhile
func TestKeyReads(t *testing.T) {
	v := kvtest.New(t)
	v.Add("backup", rsaKey(t))
	s := keySource(v, azkv.Options{KeyTimeout: 2 * time.Second})
	ref, _ := s.ParseKey("corp-vault/backup")
	v.Delay(200 * time.Millisecond)
	var wg sync.WaitGroup
	errs := make(chan error, 10)
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.KeyVersions(context.Background(), ref, material.KeyNow)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if lists, _ := v.Counts(); lists != 1 {
		t.Fatalf("%d listings for 10 waiters", lists)
	}
	// a waiter's ctx ends: it returns, the read goes on
	v.Delay(time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := s.KeyVersions(ctx, ref, material.KeyNow); !errors.Is(err, material.ErrKeyUnavailable) || time.Since(start) > 500*time.Millisecond {
		t.Fatalf("a cancelled wait: %v after %s", err, time.Since(start))
	}
	v.Delay(0)
	time.Sleep(1100 * time.Millisecond) // the read that went on ends
	// a failed read: answered as failed for a few seconds to the mints (a fresh source: nothing cached); a write
	// (KeyNow) reads again
	s = keySource(v, azkv.Options{KeyTimeout: 2 * time.Second})
	v.Fail(503, "ServiceUnavailable", "", "")
	before := v.Requests()
	for range 5 {
		for _, how := range []material.KeyRead{material.KeyCached, material.KeyOnMiss} {
			if _, err := s.KeyVersions(context.Background(), ref, how); !errors.Is(err, material.ErrKeyUnavailable) {
				t.Fatalf("failing: %v", err)
			}
		}
	}
	if n := v.Requests() - before; n > 2 { // one read, and its one retry
		t.Fatalf("%d requests for 10 reads while failing", n)
	}
	v.Fail(0, "", "", "")
	if _, err := s.KeyVersions(context.Background(), ref, material.KeyNow); err != nil {
		t.Fatalf("a write after the vault healed: %v", err)
	}
}

// a credential that cannot be used here: refused, as a vault that refuses the service
type unavailable struct{}

func (unavailable) GetToken(context.Context, policy.TokenRequestOptions) (azcore.AccessToken, error) {
	return azcore.AccessToken{}, azidentity.NewCredentialUnavailableError("no managed identity endpoint")
}

// the vault's failures, sorted: its permission refused, a request it calls bad, a throttle (with its Retry-After),
// an outage, no answer
func TestKeyFailures(t *testing.T) {
	ctx := context.Background()
	v := kvtest.New(t)
	k := rsaKey(t)
	id := v.Add("backup", k)
	ct := encrypt(t, k, "x")
	for _, c := range []struct {
		status     int
		code, wait string
		on         string
		want       error
		retryAfter time.Duration
	}{
		{403, "Forbidden", "", "", material.ErrKeyRefused, 0},
		{401, "Unauthorized", "", "", material.ErrKeyRefused, 0},
		{404, "KeyNotFound", "", "", material.ErrKeyGone, 0},
		{400, "BadParameter", "", "list", material.ErrKeyFault, 0},
		{400, "BadParameter", "", "get", material.ErrKeyFault, 0},
		{429, "Throttled", "7", "", material.ErrKeyUnavailable, 7 * time.Second},
		{500, "InternalError", "", "", material.ErrKeyUnavailable, 0},
		{503, "ServiceUnavailable", "", "", material.ErrKeyUnavailable, 0},
	} {
		s := keySource(v, azkv.Options{KeyTimeout: 300 * time.Millisecond}) // a fresh one: no failure cached
		ref, _ := s.ParseKey("corp-vault/backup")
		v.Fail(c.status, c.code, c.wait, c.on)
		_, err := s.KeyVersions(ctx, ref, material.KeyNow)
		if !errors.Is(err, c.want) || material.RetryAfter(err) != c.retryAfter {
			t.Errorf("%d on %q, listing: %v (retry after %s)", c.status, c.on, err, material.RetryAfter(err))
		}
		if err != nil && (strings.Contains(err.Error(), "message") || !strings.Contains(err.Error(), c.code)) {
			t.Errorf("%d: the error names the status and code, never a body: %v", c.status, err)
		}
		if c.on == "" {
			if _, err = s.Decrypt(ctx, ref, id, ct, material.KeyAlgOAEP256); !errors.Is(err, c.want) || material.RetryAfter(err) != c.retryAfter {
				t.Errorf("%d, decrypting: %v", c.status, err)
			}
		}
	}
	// a decryption's 400 other than BadParameter: the service's request, not the input's
	s := keySource(v, azkv.Options{KeyTimeout: 300 * time.Millisecond})
	ref, _ := s.ParseKey("corp-vault/backup")
	v.Fail(400, "KeyNotSupported", "", "ops")
	if _, err := s.Decrypt(ctx, ref, id, ct, material.KeyAlgOAEP256); !errors.Is(err, material.ErrKeyFault) {
		t.Fatalf("another 400: %v", err)
	}
	v.Fail(0, "", "", "")
	v.Delay(time.Second)
	start := time.Now()
	if _, err := s.Decrypt(ctx, ref, id, ct, material.KeyAlgOAEP256); !errors.Is(err, material.ErrKeyUnavailable) || time.Since(start) > 900*time.Millisecond {
		t.Fatalf("no answer in time: %v after %s", err, time.Since(start))
	}
	v.Delay(0)
	// the credential cannot be used: refused
	noCred := azkv.NewWithGetter([]azkv.Allow{{Vault: "corp-vault", Keys: []string{"backup"}}}, nil, azkv.Options{}).
		WithKeyOps(v.KeyOpsWith(unavailable{}))
	if _, err := noCred.KeyVersions(ctx, ref, material.KeyNow); !errors.Is(err, material.ErrKeyRefused) {
		t.Fatalf("an unavailable credential: %v", err)
	}
}
