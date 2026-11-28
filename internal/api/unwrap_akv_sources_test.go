package api

import (
	"strings"
	"testing"
	"time"

	"github.com/hugr-lab/tresor-server/internal/material"
	azkv "github.com/hugr-lab/tresor-server/internal/material/azurekeyvault"
	"github.com/hugr-lab/tresor-server/internal/material/azurekeyvault/kvtest"
	"github.com/hugr-lab/tresor-server/internal/traced"
)

// a named azkv source, a version allowed decrypt only, the keys' allowlist (an entry without keys admits none), the
// service's own key refused, a version expired, and a persistent miss: one listing for many mints
func TestMintAzureKeyVaultSources(t *testing.T) {
	f := newFixture(t, "")
	withConsole(f)
	v := kvtest.New(t)
	k2048, k3072 := syntheticKey(t, "2048"), syntheticKey(t, "3072")
	v.Add("backup", k2048.Private, "decrypt") // unwrapKey not allowed: the vault would refuse it (403)
	id3072 := v.Add("backup", k3072.Private)
	partner := azkv.NewWithGetter([]azkv.Allow{{Vault: "corp-vault", Keys: []string{"backup"}}}, nil,
		azkv.Options{ReservedKeys: []string{"https://corp-vault.vault.azure.net/keys/backup-kek"}}).
		WithKeyOps(v.KeyOps()).Named("partner")
	secretsOnly := azkv.NewWithGetter([]azkv.Allow{{Vault: "corp-vault", Prefixes: []string{"backup"}}}, nil,
		azkv.Options{}).WithKeyOps(v.KeyOps())
	f.srv.material = material.New(traced.Source(partner), traced.Source(secretsOnly))
	vs := mintVectors(t)
	v2048, v3072 := vs["rsa2048_aes_256"], vs["rsa3072_aes_128"]
	both := []string{b64(k2048), b64(k3072)}

	for name, c := range map[string]struct{ body, detail string }{
		"secrets only, no keys": {backupSecret("mint+unwrap://azkv/corp-vault/backup", both, nil), "allow[].keys"},
		"the service's own key": {backupSecret("mint+unwrap://partner/corp-vault/backup-kek", both, nil), "the service's own key"},
	} {
		if r := f.do("PUT", "/v1/secrets/restore", f.admin, c.body); r.status != 422 || !strings.Contains(string(r.body), c.detail) {
			t.Fatalf("%s: %d %s", name, r.status, r.body)
		}
	}
	const ref = "mint+unwrap://partner/corp-vault/backup"
	if r := f.do("PUT", "/v1/secrets/restore", f.admin, backupSecret(ref, both, nil)); r.status != 201 {
		t.Fatalf("a named source's key: %d %s", r.status, r.body)
	}
	// the console's edit: the key read once, before the store's compare-and-set (two versions: two pages, two
	// reads), never again inside it
	before := v.Requests()
	if r := f.do("PATCH", "/admin/v1/secrets/restore/params", f.admin, `{"keep":["unwrap","certificates"],"set":{"note":"x"}}`,
		"If-Match", `"1"`); r.status != 200 {
		t.Fatalf("the console's edit: %d %s", r.status, r.body)
	}
	if n := v.Requests() - before; n != 4 {
		t.Fatalf("the console's edit: %d requests to the vault, want one read's 4", n)
	}
	v.Fail(503, "ServiceUnavailable", "", "")
	if r := f.do("PATCH", "/admin/v1/secrets/restore/params", f.admin, `{"keep":["unwrap","certificates","note"],"set":{"other":"y"}}`,
		"If-Match", `"2"`); r.status != 503 || r.problemType(t) != "service_unavailable" {
		t.Fatalf("the console's edit, the vault down: %d %s", r.status, r.body)
	}
	v.Fail(0, "", "", "")
	f.do("PUT", "/v1/secrets/restore/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	mint := func(vec mintVector) reply {
		return f.do("POST", "/v1/secrets/restore/mint", f.alice, mintBodyOf("unwrap", vec.input(t), vec.Thumbprint))
	}
	if r := mint(v2048); r.status != 200 || r.json(t)["value"] != v2048.value(t) {
		t.Fatalf("a version allowed decrypt only: %d %s", r.status, r.body)
	}
	// a persistent miss: the version disabled - the vault's 403 KeyDisabled once (cached: an operator's, 500),
	// then its versions are read once, whatever the mints
	v.SetEnabled("backup", id3072, false)
	if r := mint(v3072); r.status != 500 {
		t.Fatalf("a disabled version, cached: %d %s", r.status, r.body)
	}
	lists, _ := v.Counts()
	for range 10 {
		if r := mint(v3072); r.status != 500 {
			t.Fatalf("a disabled version, read again: %d %s", r.status, r.body)
		}
	}
	if after, _ := v.Counts(); after-lists != 1 {
		t.Fatalf("%d listings for 10 mints of a persistent miss", after-lists)
	}
	// a version expired: refused at the write
	v.SetEnabled("backup", id3072, true)
	past := time.Now().Add(-time.Minute)
	v.SetDates("backup", id3072, nil, &past)
	if r := f.do("PUT", "/v1/secrets/restore", f.admin, backupSecret(ref, both, nil)); r.status != 422 ||
		!strings.Contains(string(r.body), k3072.Thumbprint) {
		t.Fatalf("an expired version's certificate: %d %s", r.status, r.body)
	}
}
