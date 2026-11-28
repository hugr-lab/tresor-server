package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hugr-lab/tresor-server/internal/audit"
	"github.com/hugr-lab/tresor-server/internal/config"
	"github.com/hugr-lab/tresor-server/internal/material"
	"github.com/hugr-lab/tresor-server/internal/state"
	"github.com/hugr-lab/tresor-server/internal/state/memory"
	"github.com/hugr-lab/tresor-server/internal/unwrap"
)

const syntheticKeys = "../../testdata/mint/synthetic"

// the command line: a subcommand is required, its flags only; the password from a file, never argv
func TestUnwrapKeyArgs(t *testing.T) {
	inv, err := parseArgs([]string{"unwrap-key", "import", "-config", "c.yaml", "-name", "backup", "-certificate", "c.cer",
		"-key", "k.pvk", "-password-file", "pw"})
	if err != nil || inv.command != "unwrap-key" || inv.unwrapKey.sub != "import" || inv.unwrapKey.passwordFile != "pw" {
		t.Fatalf("import: %+v %v", inv, err)
	}
	if inv, err := parseArgs([]string{"unwrap-key", "delete-version", "-name", "b", "-version", "2", "-force"}); err != nil ||
		inv.unwrapKey.version != 2 || !inv.unwrapKey.force {
		t.Fatalf("delete-version: %+v %v", inv, err)
	}
	for _, args := range [][]string{{"unwrap-key"}, {"unwrap-key", "export"}, {"unwrap-key", "import", "-password", "x"},
		{"unwrap-key", "list", "-name", "x"}, {"unwrap-key", "delete", "-version", "1"}} {
		if _, err := parseArgs(args); err == nil {
			t.Fatalf("%v: accepted", args)
		}
	}
}

// import, list, delete-version and delete on a SQLite store under a local KEK, as next to the service: a second
// certificate is a version, a key or a version in use kept unless forced; every change audited, never a key
func TestUnwrapKeyCommands(t *testing.T) {
	dir := t.TempDir()
	kek := filepath.Join(dir, "kek")
	if err := os.WriteFile(kek, []byte(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "server.yaml")
	doc := "listen: 127.0.0.1:8443\npublic_url: http://127.0.0.1:8443\nstate: {kind: sqlite, path: " + filepath.Join(dir, "t.db") +
		"}\nkeys: {kind: local, key_file: " + kek + "}\nissuers: [{issuer: 'http://127.0.0.1:18080/realms/t', audience: duckdb-secrets}]\n" +
		"policy: {admins: [role:secrets_admin]}\n"
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx := context.Background()
	st, _, err := openState(ctx, cfg, log, false) // the database made, as the service makes it
	if err != nil {
		t.Fatal(err)
	}
	pw := filepath.Join(dir, "pw")
	password, _ := os.ReadFile(filepath.Join(syntheticKeys, "pvk_password")) // with its newline, as written by echo
	if err := os.WriteFile(pw, password, 0o600); err != nil {
		t.Fatal(err)
	}
	var out, audited bytes.Buffer
	aud := audit.New(audit.All, &audited)
	run := func(a unwrapKeyArgs) error {
		return runUnwrapKey(ctx, st, a, &out, aud, log, "host:ops", time.Now())
	}
	file := func(name string) string { return filepath.Join(syntheticKeys, name) }
	if err := run(unwrapKeyArgs{sub: "import", name: "backup", certificate: file("rsa2048.cer"), key: file("rsa2048.pvk"),
		passwordFile: filepath.Join(dir, "nope")}); err == nil {
		t.Fatal("a missing password file")
	}
	wrong := filepath.Join(dir, "wrong")
	_ = os.WriteFile(wrong, []byte("wrong\n"), 0o600)
	if err := run(unwrapKeyArgs{sub: "import", name: "backup", certificate: file("rsa2048.cer"), key: file("rsa2048.pvk"),
		passwordFile: wrong}); err == nil || err.Error() != unwrap.ErrPassword.Error() {
		t.Fatalf("a wrong password: %v", err)
	}
	if err := run(unwrapKeyArgs{sub: "import", name: "backup", certificate: file("rsa3072.cer"), key: file("rsa2048.pvk"),
		passwordFile: pw}); err == nil {
		t.Fatal("another certificate")
	}
	if err := run(unwrapKeyArgs{sub: "import", name: "backup", certificate: file("rsa2048.cer"), key: file("rsa2048.pvk"),
		passwordFile: pw}); err != nil {
		t.Fatal(err)
	}
	if err := run(unwrapKeyArgs{sub: "import", name: "backup", certificate: file("rsa3072.cert.pem"), key: file("rsa3072.key.pem")}); err != nil {
		t.Fatalf("a PEM key, no password: %v", err)
	}
	if err := run(unwrapKeyArgs{sub: "import", name: "backup", certificate: file("rsa2048.cer"), key: file("rsa2048.pvk"),
		passwordFile: pw}); err == nil {
		t.Fatal("a certificate twice")
	}
	if err := run(unwrapKeyArgs{sub: "list"}); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[1], "backup\t2\tC87512C8325222926301E0D7F6F37250B2EC039B\t3072\t") ||
		!strings.HasPrefix(lines[2], "backup\t1\tBE5EFFD2B559AF26B36CF41D3174EBEA522BA82F\t2048\t") {
		t.Fatalf("the list: %q", out.String())
	}

	// a secret that unwraps with version 1
	cert, _ := os.ReadFile(file("rsa2048.cer"))
	if _, err := st.Update(ctx, "restore", func(*state.Secret) (*state.Secret, error) {
		return &state.Secret{Name: "restore", Type: "mssql_backup_key", Provider: "config", Version: 1, Params: map[string]json.RawMessage{
			"unwrap": json.RawMessage(`"mint+unwrap://key/backup"`), "certificate": json.RawMessage(`"` + base64.StdEncoding.EncodeToString(cert) + `"`)}}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := run(unwrapKeyArgs{sub: "delete-version", name: "backup", version: 1}); err == nil || !strings.Contains(err.Error(), "restore") {
		t.Fatalf("a version in use: %v", err)
	}
	if err := run(unwrapKeyArgs{sub: "delete-version", name: "backup", version: 2}); err != nil {
		t.Fatal(err)
	}
	if err := run(unwrapKeyArgs{sub: "delete", name: "backup"}); err == nil || !strings.Contains(err.Error(), "restore") {
		t.Fatalf("a key in use: %v", err)
	}
	if err := run(unwrapKeyArgs{sub: "delete", name: "restore", force: true}); err == nil {
		t.Fatal("a secret deleted as a key")
	}
	if err := run(unwrapKeyArgs{sub: "delete", name: "backup", force: true}); err != nil {
		t.Fatal(err)
	}
	st.Close()

	var kinds []string
	for _, line := range strings.Split(strings.TrimSpace(audited.String()), "\n") {
		var e audit.Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		if e.Principal != "host:ops" || e.Entry != "unwrap_key" || e.Name != "backup" && e.Name != "restore" {
			t.Fatalf("an event: %s", line)
		}
		kinds = append(kinds, e.Kind+" "+e.Outcome+" "+e.Reason+e.Detail)
	}
	want := "write invalid invalid_key,write invalid invalid_key,write ok created,write ok version 2 added,write invalid exists," +
		"delete invalid in_use,delete ok version 2 deleted,delete invalid in_use,delete invalid not_found,delete ok "
	if strings.Join(kinds, ",") != want {
		t.Fatalf("the audit: %q", strings.Join(kinds, ","))
	}
	pvk, _ := os.ReadFile(file("rsa2048.pvk"))
	for _, secret := range [][]byte{bytes.TrimSpace(password), []byte(base64.StdEncoding.EncodeToString(pvk)[:40])} {
		if bytes.Contains(audited.Bytes(), secret) || bytes.Contains(out.Bytes(), secret) {
			t.Fatal("a password or a key in the output")
		}
	}

	// the command as run: the configuration's store, the audit on stdout
	if err := unwrapKey(path, unwrapKeyArgs{sub: "import", name: "again", certificate: file("rsa2048.cer"),
		key: file("rsa2048.pvk"), passwordFile: pw}, log); err != nil {
		t.Fatal(err)
	}
	st, _, err = openState(ctx, cfg, log, true)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if records, err := unwrap.List(ctx, st); err != nil || len(records) != 1 || records[0].Name != "again" || records[0].Owner == "" {
		t.Fatalf("stored: %+v %v", records, err)
	}
}

// the references check names the secrets whose mint+unwrap:// would not serve: no such key, a certificate no
// version holds, a KMS this version does not serve - never one that serves
func TestRefsDanglingUnwrap(t *testing.T) {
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
	if _, _, err := unwrap.Add(ctx, st, "backup", k, "host:ops", time.Now()); err != nil {
		t.Fatal(err)
	}
	secret := func(name, ref string, der []byte) {
		if _, err := st.Update(ctx, name, func(*state.Secret) (*state.Secret, error) {
			return &state.Secret{Name: name, Type: "mssql_backup_key", Version: 1, Params: map[string]json.RawMessage{
				"unwrap": json.RawMessage(`"` + ref + `"`), "certificate": json.RawMessage(`"` + base64.StdEncoding.EncodeToString(der) + `"`)}}, nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	secret("serves", "mint+unwrap://key/backup", cert)
	secret("gone", "mint+unwrap://key/nope", cert)
	secret("stale", "mint+unwrap://key/backup", other)
	secret("kms", "mint+unwrap://azkv/v/k", cert)
	var out bytes.Buffer
	n, _, err := checkRefs(ctx, st, material.New(), false, &out)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"secret\tgone\tunwrap\tno sealed key", "secret\tstale\tunwrap\tthe certificate C87512",
		"secret\tkms\tunwrap\tthe reference names a key in azkv: no source"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in:\n%s", want, out.String())
		}
	}
	if n != 3 || strings.Contains(out.String(), "serves") {
		t.Fatalf("%d findings:\n%s", n, out.String())
	}
}
