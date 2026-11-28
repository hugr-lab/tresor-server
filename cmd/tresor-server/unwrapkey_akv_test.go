package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hugr-lab/tresor-server/internal/material"
	azkv "github.com/hugr-lab/tresor-server/internal/material/azurekeyvault"
	"github.com/hugr-lab/tresor-server/internal/material/azurekeyvault/kvtest"
	"github.com/hugr-lab/tresor-server/internal/state"
	"github.com/hugr-lab/tresor-server/internal/state/memory"
	"github.com/hugr-lab/tresor-server/internal/unwrap"
)

// the references check of keys in Key Vault (spec 039, phase 2): a key the configuration does not admit, always;
// with resolve (check and read), a certificate no enabled version holds, or a vault that refuses - never one that
// serves
func TestRefsKeyVault(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	file := func(name string) string { return filepath.Join(syntheticKeys, name) }
	cert, _ := os.ReadFile(file("rsa2048.cer"))
	other, _ := os.ReadFile(file("rsa3072.cer"))
	pem, _ := os.ReadFile(file("rsa2048.key.pem"))
	k, err := unwrap.Import(cert, pem, nil)
	if err != nil {
		t.Fatal(err)
	}
	v := kvtest.New(t)
	v.Add("backup", k.Private)
	r := material.New(azkv.NewWithGetter([]azkv.Allow{{Vault: "corp-vault", Keys: []string{"backup"}}}, nil, azkv.Options{}).
		WithKeyOps(v.KeyOps()))
	secret := func(name, ref string, der []byte) {
		if _, err := st.Update(ctx, name, func(*state.Secret) (*state.Secret, error) {
			return &state.Secret{Name: name, Type: "mssql_backup_key", Version: 1, Params: map[string]json.RawMessage{
				"unwrap": json.RawMessage(`"` + ref + `"`), "certificate": json.RawMessage(`"` + base64.StdEncoding.EncodeToString(der) + `"`)}}, nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	secret("serves", "mint+unwrap://azkv/corp-vault/backup", cert)
	secret("outside", "mint+unwrap://azkv/corp-vault/other", cert)
	secret("stale", "mint+unwrap://azkv/corp-vault/backup", other)
	var out bytes.Buffer
	if n, _, err := checkRefs(ctx, st, r, false, &out); err != nil || n != 1 ||
		!strings.Contains(out.String(), "secret\toutside\tunwrap\tthe reference names a key it does not admit") {
		t.Fatalf("%d %v:\n%s", n, err, out.String())
	}
	out.Reset()
	n, _, err := checkRefs(ctx, st, r, true, &out)
	if err != nil || n != 2 || !strings.Contains(out.String(), "secret\tstale\tunwrap\tthe certificate C87512") ||
		strings.Contains(out.String(), "serves") {
		t.Fatalf("resolve: %d %v:\n%s", n, err, out.String())
	}
	if lists, _ := v.Counts(); lists != 1 { // two secrets over one key: read once a run
		t.Fatalf("%d listings in one run", lists)
	}
	v.Fail(403, "Forbidden", "", "")
	out.Reset()
	if n, _, err := checkRefs(ctx, st, r, true, &out); err != nil || n != 3 || !strings.Contains(out.String(), "403 Forbidden") {
		t.Fatalf("the vault refuses: %d %v:\n%s", n, err, out.String())
	}
}
