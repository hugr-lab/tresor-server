//go:build live

package api

// A live run of spec 039's phase 2 against a real Key Vault (scripts/dev/akv_unwrap_live.sh), with the developer's
// az CLI login (DefaultAzureCredential): the service as it runs (a memory store, the test IdP), an azkv source over
// the vault, a secret with SQL Server's two sample certificates over the key's two versions, the samples' wrapped
// keys minted - then a rotation (a new version imported with az, its certificate added) read on the miss, and the
// old versions still serving. Nothing is printed of a key, an input or a value: they are compared.
//
//	TRESOR_LIVE_VAULT=<vault> TRESOR_LIVE_KEY=sqlbackup TRESOR_MINT_DATA=~/projects/hugr-lab/tresor/test/data/mint \
//	  go test -tags live -count=1 -run TestLiveMintAzureKeyVault -v ./internal/api

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hugr-lab/tresor-server/internal/azure"
	"github.com/hugr-lab/tresor-server/internal/material"
	azkv "github.com/hugr-lab/tresor-server/internal/material/azurekeyvault"
	"github.com/hugr-lab/tresor-server/internal/traced"
)

type liveVector struct {
	Name        string `json:"name"`
	Thumbprint  string `json:"thumbprint"`
	Certificate string `json:"certificate"`
	Key         string `json:"key"`
	Wrapped     string `json:"wrapped_hex_as_in_backup"`
	Blob        string `json:"plaintextkeyblob_hex"`
}

func TestLiveMintAzureKeyVault(t *testing.T) {
	vault, key, data := os.Getenv("TRESOR_LIVE_VAULT"), os.Getenv("TRESOR_LIVE_KEY"), os.Getenv("TRESOR_MINT_DATA")
	if vault == "" || key == "" || data == "" {
		t.Skip("TRESOR_LIVE_VAULT / TRESOR_LIVE_KEY / TRESOR_MINT_DATA name no key")
	}
	raw, err := os.ReadFile(filepath.Join(data, "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var list []liveVector
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	vs := map[string]liveVector{}
	for _, v := range list {
		vs[v.Name] = v
	}
	enc, tde, rotated := vs["enc_sample__backup_key__20"], vs["tde_sample__tde_dek__11460"], vs["rsa2048_aes_256"]
	cert := func(v liveVector) string {
		der, err := os.ReadFile(filepath.Join(data, v.Certificate))
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(der)
	}
	b64hex := func(h string) string {
		b, err := hex.DecodeString(h)
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(b)
	}
	step := func(name string, ok bool, detail ...any) {
		t.Helper()
		if ok {
			t.Logf("PASS: %s", name)
			return
		}
		t.Errorf("FAIL: %s %v", name, detail)
	}

	f := newFixture(t, "")
	cred, err := azure.Credential(azure.Identity{Kind: "default"})
	if err != nil {
		t.Fatal(err)
	}
	f.srv.material = material.New(traced.Source(azkv.New([]azkv.Allow{{Vault: vault, Keys: []string{key}}}, cred, azkv.Options{})))
	ref := "mint+unwrap://azkv/" + vault + "/" + key
	mint := func(v liveVector) bool {
		r := f.do("POST", "/v1/secrets/restore/mint", f.alice, mintBodyOf("unwrap", b64hex(v.Wrapped), v.Thumbprint))
		if r.status != 200 {
			t.Logf("  the mint of %s: %d %s", v.Name, r.status, r.problemType(t)) // the problem's type, never a value
			return false
		}
		return r.json(t)["value"] == b64hex(v.Blob)
	}

	r := f.do("PUT", "/v1/secrets/restore", f.admin, backupSecret(ref+"/0123456789abcdef0123456789abcdef", []string{cert(enc)}, nil))
	step("a reference with a version is refused", r.status == 422 && strings.Contains(string(r.body), "no version"), r.status)
	r = f.do("PUT", "/v1/secrets/restore", f.admin, backupSecret(ref, []string{cert(enc), cert(tde)}, []string{enc.Thumbprint, tde.Thumbprint}))
	step("the secret written: both certificates are versions of "+ref, r.status == 201, r.status, string(r.body))
	if r.status != 201 {
		t.FailNow()
	}
	f.do("PUT", "/v1/secrets/restore/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	step("mint "+enc.Name+" (version 1)", mint(enc))
	step("mint "+tde.Name+" (version 2)", mint(tde))
	tampered, _ := hex.DecodeString(enc.Wrapped)
	tampered[7] ^= 1
	r = f.do("POST", "/v1/secrets/restore/mint", f.alice, mintBodyOf("unwrap", base64.StdEncoding.EncodeToString(tampered), enc.Thumbprint))
	step("a tampered input: the vault's answer is the one 422 invalid_input", r.status == 422 && r.problemType(t) == "invalid_input", r.status)

	// rotation: a new version of the same key, imported now; its certificate added to the secret
	pemFile := filepath.Join(data, rotated.Key)
	cmd := exec.Command("az", "keyvault", "key", "import", "--vault-name", vault, "-n", key, "--pem-file", pemFile,
		"--ops", "unwrapKey", "decrypt", "-o", "none")
	cmd.Stdout, cmd.Stderr = nil, os.Stderr
	step("a new version imported ("+rotated.Certificate+")", cmd.Run() == nil)
	r = f.do("PUT", "/v1/secrets/restore", f.admin, backupSecret(ref, []string{cert(enc), cert(tde), cert(rotated)},
		[]string{enc.Thumbprint, tde.Thumbprint, rotated.Thumbprint}))
	step("the secret with the new certificate written (no vault call at write)", r.status == 200, r.status)
	// the key's versions are read again on a miss at most once every 30 s: a version imported just after a read
	// serves from the next window - the documented lag of a rotation
	time.Sleep(31 * time.Second)
	step("mint "+rotated.Name+" (the new version, read on the miss)", mint(rotated))
	step("mint "+enc.Name+" after the rotation", mint(enc))
	step("mint "+tde.Name+" after the rotation", mint(tde))
	for _, v := range []liveVector{enc, tde, rotated} {
		for _, secret := range []string{b64hex(v.Wrapped), b64hex(v.Blob), v.Blob, v.Wrapped} {
			if strings.Contains(f.logs.String(), secret) {
				t.Fatalf("FAIL: %s: an input or a value reached the log", v.Name)
			}
		}
	}
	t.Log("PASS: nothing of an input or a value in the service's log")
}
