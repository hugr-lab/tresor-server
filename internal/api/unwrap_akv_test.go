package api

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hugr-lab/tresor-server/internal/audit"
	"github.com/hugr-lab/tresor-server/internal/material"
	azkv "github.com/hugr-lab/tresor-server/internal/material/azurekeyvault"
	"github.com/hugr-lab/tresor-server/internal/material/azurekeyvault/kvtest"
	"github.com/hugr-lab/tresor-server/internal/traced"
	"github.com/hugr-lab/tresor-server/internal/unwrap"
)

// syntheticKey opens a synthetic certificate's key, as an administrator would import it into Key Vault
func syntheticKey(t *testing.T, bits string) *unwrap.Key {
	t.Helper()
	k, err := unwrap.Import(readFile(t, "rsa"+bits+".cer"), readFile(t, "rsa"+bits+".pvk"),
		bytes.TrimSuffix(readFile(t, "pvk_password"), []byte("\n")))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// withKeyVault: an azkv source over a fake vault, its allowlist the vault's keys named backup…, as the service
// builds it (traced)
func withKeyVault(f *fixture, v *kvtest.Vault) {
	src := azkv.NewWithGetter([]azkv.Allow{{Vault: "corp-vault", Keys: []string{"backup"}}}, nil,
		azkv.Options{KeyTimeout: 400 * time.Millisecond}).WithKeyOps(v.KeyOps())
	f.srv.material = material.New(traced.Source(src))
}

func reversed(t *testing.T, hexed string) []byte {
	t.Helper()
	b, err := hex.DecodeString(hexed)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(b)
	return b
}

// a key in Azure Key Vault (spec 039, phase 2): every version of it, those whose public key is one of the secret's
// certificates serve it; checked at the write, the version chosen by the thumbprint, the vault's failures answered
// as the protocol says
func TestMintAzureKeyVault(t *testing.T) {
	f := newFixture(t, "")
	buf := audited(f, audit.All)
	v := kvtest.New(t)
	withKeyVault(f, v)
	k2048, k3072, k4096 := syntheticKey(t, "2048"), syntheticKey(t, "3072"), syntheticKey(t, "4096")
	id2048 := v.Add("backup", k2048.Private)
	v.Add("backup", k3072.Private)
	vs := mintVectors(t)
	v2048, v3072, v4096 := vs["rsa2048_aes_256"], vs["rsa3072_aes_128"], vs["rsa4096_aes_192"]
	const ref = "mint+unwrap://azkv/corp-vault/backup"
	both := []string{b64(k2048), b64(k3072)}

	// writes: within the allowlist, no version named, every certificate a version's
	for name, c := range map[string]struct{ body, detail string }{
		"a version named":       {backupSecret(ref+"/0123456789abcdef0123456789abcdef", both, nil), "no version in the reference"},
		"outside the prefixes":  {backupSecret("mint+unwrap://azkv/corp-vault/other", both, nil), "outside the allowlist"},
		"outside the vaults":    {backupSecret("mint+unwrap://azkv/evil-vault/backup", both, nil), "outside the allowlist"},
		"no such source":        {backupSecret("mint+unwrap://partner/corp-vault/backup", both, nil), "no source for partner"},
		"another KMS":           {backupSecret("mint+unwrap://aws/arn:aws:kms:eu-west-1:1:key/k", both, nil), "not served by this version"},
		"a certificate not one": {backupSecret(ref, []string{b64(k2048), b64(k4096)}, nil), k4096.Thumbprint},
		"thumbprints reordered": {backupSecret(ref, both, []string{k3072.Thumbprint, k2048.Thumbprint}), "thumbprint"},
		"no such key":           {backupSecret("mint+unwrap://azkv/corp-vault/backup-gone", both, nil), "not in the source"},
		"no certificate":        {`{"type":"mssql_backup_key","params":{"unwrap":"` + ref + `"}}`, "certificates"},
		"the marker over a key": {`{"type":"mssql_backup_key","params":{"unwrap":"computed"}}`, "computed"},
	} {
		r := f.do("PUT", "/v1/secrets/restore", f.admin, c.body)
		if r.status != 422 || r.problemType(t) != "invalid_secret" || !strings.Contains(string(r.body), c.detail) {
			t.Fatalf("%s: %d %s", name, r.status, r.body)
		}
	}
	// the vault not answering at a write: 503, fail closed
	v.Fail(503, "ServiceUnavailable", "", "")
	if r := f.do("PUT", "/v1/secrets/restore", f.admin, backupSecret(ref, both, nil)); r.status != 503 || r.problemType(t) != "service_unavailable" {
		t.Fatalf("the vault down at a write: %d %s", r.status, r.body)
	}
	v.Fail(0, "", "", "")
	if r := f.do("PUT", "/v1/secrets/restore", f.admin, backupSecret(ref, both, []string{k2048.Thumbprint, k3072.Thumbprint})); r.status != 201 {
		t.Fatalf("the secret: %d %s", r.status, r.body)
	}
	f.do("PUT", "/v1/secrets/restore/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	m := f.do("GET", "/v1/secrets/restore", f.alice, "").json(t)
	if _, ok := m["params"].(map[string]any)["unwrap"]; ok || m["operations"].([]any)[0] != "unwrap" {
		t.Fatalf("the material: %v", m)
	}

	// the mint: each version by its thumbprint (any case); the vault sent the wrapped key reversed
	mint := func(secret string, vec mintVector, thumbprint string) reply {
		return f.do("POST", "/v1/secrets/"+secret+"/mint", f.alice, mintBodyOf("unwrap", vec.input(t), thumbprint))
	}
	for _, c := range []struct {
		v          mintVector
		thumbprint string
	}{{v2048, v2048.Thumbprint}, {v3072, strings.ToLower(v3072.Thumbprint)}} {
		r := mint("restore", c.v, c.thumbprint)
		if r.status != 200 || r.json(t)["value"] != c.v.value(t) || r.header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: %d %s", c.v.Name, r.status, r.body)
		}
		if got := v.Received(); !bytes.Equal(got[len(got)-1], reversed(t, c.v.Wrapped)) {
			t.Fatalf("%s: the vault was not sent the wrapped key reversed", c.v.Name)
		}
	}
	// what the caller knows is refused before the vault is called; what needs the key, by the vault (its 400) -
	// the one answer for all
	_, before := v.Counts()
	for name, body := range map[string]string{
		"no thumbprint, two certificates": mintBodyOf("unwrap", v2048.input(t), ""),
		"an unknown thumbprint":           mintBodyOf("unwrap", v2048.input(t), v4096.Thumbprint),
		"not base64":                      mintBodyOf("unwrap", "%%%", v2048.Thumbprint),
		"not the key's size":              mintBodyOf("unwrap", v3072.input(t), v2048.Thumbprint),
	} {
		if r := f.do("POST", "/v1/secrets/restore/mint", f.alice, body); r.status != 422 || r.json(t)["detail"] != invalidInput {
			t.Fatalf("%s: %d %s", name, r.status, r.body)
		}
	}
	if _, after := v.Counts(); after != before {
		t.Fatalf("%d decryptions for inputs refused before the vault", after-before)
	}
	tampered, _ := hex.DecodeString(v2048.Wrapped)
	tampered[7] ^= 1
	r := f.do("POST", "/v1/secrets/restore/mint", f.alice, mintBodyOf("unwrap", base64.StdEncoding.EncodeToString(tampered), v2048.Thumbprint))
	if r.status != 422 || r.problemType(t) != "invalid_input" || r.json(t)["detail"] != invalidInput {
		t.Fatalf("tampered (the vault's 400): %d %s", r.status, r.body)
	}
	if _, after := v.Counts(); after != before+1 {
		t.Fatalf("the tampered input: %d decryptions", after-before)
	}

	// a secret of one certificate: no thumbprint needed
	f.do("PUT", "/v1/secrets/one", f.admin, backupSecret(ref, []string{b64(k3072)}, nil))
	f.do("PUT", "/v1/secrets/one/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	if r := mint("one", v3072, ""); r.status != 200 || r.json(t)["value"] != v3072.value(t) {
		t.Fatalf("one certificate: %d %s", r.status, r.body)
	}

	// rotation: a new version imported into the vault, its certificate added to the secret - read on the miss,
	// the old versions still serve
	v.Add("backup", k4096.Private)
	r = f.do("PUT", "/v1/secrets/restore", f.admin, backupSecret(ref, []string{b64(k2048), b64(k3072), b64(k4096)},
		[]string{k2048.Thumbprint, k3072.Thumbprint, k4096.Thumbprint}))
	if r.status != 200 {
		t.Fatalf("the third certificate: %d %s", r.status, r.body)
	}
	for _, c := range []struct {
		v          mintVector
		thumbprint string
	}{{v4096, v4096.Thumbprint}, {v2048, v2048.Thumbprint}, {v3072, v3072.Thumbprint}} {
		if r := mint("restore", c.v, c.thumbprint); r.status != 200 || r.json(t)["value"] != c.v.value(t) {
			t.Fatalf("after the rotation, %s: %d %s", c.v.Name, r.status, r.body)
		}
	}

	// the vault's failures: refused (403, audited refused), throttled or down (503, its Retry-After), no answer
	for _, c := range []struct {
		status        int
		code, wait    string
		want, problem string
		retryAfter    string
		delay         time.Duration
	}{
		{403, "Forbidden", "", "", "mint_refused", "", 0},
		{401, "Unauthorized", "", "", "mint_refused", "", 0},
		{429, "Throttled", "7", "", "service_unavailable", "7", 0},
		{500, "InternalError", "", "", "service_unavailable", "", 0},
		{400, "KeyNotSupported", "", "", "service_error", "", 0}, // a 400 not the input's: the service's
		{0, "", "", "", "service_unavailable", "", time.Second},
		{404, "KeyNotFound", "", "", "service_error", "", 0}, // and the cached versions dropped
	} {
		v.Fail(c.status, c.code, c.wait, "ops")
		v.Delay(c.delay)
		r := mint("restore", v2048, v2048.Thumbprint)
		want := map[string]int{"mint_refused": 403, "service_unavailable": 503, "service_error": 500}[c.problem]
		if r.status != want || r.problemType(t) != c.problem || r.header.Get("Retry-After") != c.retryAfter {
			t.Fatalf("the vault's %d (delay %s): %d %s %q", c.status, c.delay, r.status, r.body, r.header.Get("Retry-After"))
		}
	}
	v.Fail(0, "", "", "")
	v.Delay(0)
	if e := find(events(t, buf), audit.KindMint, "refused", "restore"); e == nil {
		t.Fatal("a refused mint's event")
	}
	if !strings.Contains(f.logs.String(), "the vault answered 403 Forbidden") {
		t.Fatal("the vault's refusal is logged, by its status and code")
	}

	// a version disabled in the vault: it answers 403 KeyDisabled (as live), an operator's (500) at once; read
	// again, a write naming its certificate is refused, and a mint by it is still the operator's
	if r := mint("restore", v3072, v3072.Thumbprint); r.status != 200 { // read again: the 404 dropped the cache
		t.Fatalf("after the vault healed: %d %s", r.status, r.body)
	}
	v.SetEnabled("backup", id2048, false)
	if r := mint("restore", v2048, v2048.Thumbprint); r.status != 500 || r.problemType(t) != "service_error" {
		t.Fatalf("a disabled version: %d %s", r.status, r.body)
	}
	if r := f.do("PUT", "/v1/secrets/other", f.admin, backupSecret(ref, []string{b64(k2048)}, nil)); r.status != 422 ||
		!strings.Contains(string(r.body), k2048.Thumbprint) {
		t.Fatalf("a disabled version's certificate written: %d %s", r.status, r.body)
	}
	if r := mint("restore", v2048, v2048.Thumbprint); r.status != 500 || r.problemType(t) != "service_error" {
		t.Fatalf("a disabled version, read again: %d %s", r.status, r.body)
	}
	if r := mint("restore", v3072, v3072.Thumbprint); r.status != 200 {
		t.Fatalf("the other versions serve: %d %s", r.status, r.body)
	}

	// the key version's own bucket, per vault, key and version
	found := false
	for k := range f.srv.mintLimit.buckets {
		found = found || strings.HasPrefix(k, "kms\x00"+ref+"\x00")
	}
	if !found {
		t.Fatal("no bucket for the key's version")
	}
	// the allowlist narrowed after the write: the stored reference does not serve (an operator's)
	f.srv.material = material.New(azkv.NewWithGetter([]azkv.Allow{{Vault: "open-vault"}}, nil, azkv.Options{}).WithKeyOps(v.KeyOps()))
	if r := mint("restore", v3072, v3072.Thumbprint); r.status != 500 {
		t.Fatalf("outside the allowlist now: %d %s", r.status, r.body)
	}
	// never an input or a value in the audit or the log
	for _, vec := range []mintVector{v2048, v3072, v4096} {
		for _, secret := range []string{vec.input(t), vec.value(t), vec.Blob, vec.Wrapped} {
			if strings.Contains(buf.String(), secret) || strings.Contains(f.logs.String(), secret) {
				t.Fatalf("%s: an input or a value reached the audit or the log", vec.Name)
			}
		}
	}
}
