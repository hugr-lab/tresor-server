package api

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hugr-lab/tresor-server/internal/audit"
	"github.com/hugr-lab/tresor-server/internal/config"
	"github.com/hugr-lab/tresor-server/internal/material"
	"github.com/hugr-lab/tresor-server/internal/policy"
	"github.com/hugr-lab/tresor-server/internal/state"
	"github.com/hugr-lab/tresor-server/internal/testidp"
	"github.com/hugr-lab/tresor-server/internal/unwrap"
)

// mssql's synthetic, test-only vectors (mssql-extension spec 087, R8); SQL Server 2019/2022's v1.5 ones (v15)
const (
	synthetic = "../../testdata/mint/synthetic"
	v15Data   = "../../testdata/mint/v15"
)

type mintVector struct {
	Name       string `json:"name"`
	Cert       string `json:"certificate_der"`
	Thumbprint string `json:"thumbprint"`
	Wrapped    string `json:"wrapped_hex_as_in_backup"`
	Blob       string `json:"plaintextkeyblob_hex"`
}

func (v mintVector) input(t *testing.T) string {
	b, err := hex.DecodeString(v.Wrapped)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func (v mintVector) value(t *testing.T) string {
	b, err := hex.DecodeString(v.Blob)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func readFile(t *testing.T, name string) []byte {
	t.Helper()
	path := name
	if !strings.Contains(name, "/") {
		path = filepath.Join(synthetic, name)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func mintVectors(t *testing.T) map[string]mintVector {
	t.Helper()
	var list []mintVector
	if err := json.Unmarshal(readFile(t, "vectors.json"), &list); err != nil {
		t.Fatal(err)
	}
	out := map[string]mintVector{}
	for _, v := range list {
		out[v.Name] = v
	}
	return out
}

// testKey is a certificate and its private key, from a test-only PEM
type testKey struct {
	Certificate []byte
	Thumbprint  string
	PEM         string
	Private     *rsa.PrivateKey
}

// keyOf reads a certificate (.cer) and its key (.key.pem) by the path without the extension
func keyOf(t *testing.T, base string) *testKey {
	t.Helper()
	cert, keyPEM := readFile(t, base+".cer"), string(readFile(t, base+".key.pem"))
	keys, err := unwrap.ParseKeys(keyPEM)
	if err != nil || len(keys) != 1 || unwrap.KeyFor(keys, cert) == nil {
		t.Fatalf("%s: %v", base, err)
	}
	return &testKey{Certificate: cert, Thumbprint: unwrap.Thumbprint(cert), PEM: keyPEM, Private: keys[0]}
}

// syntheticKey is a synthetic certificate and its key
func syntheticKey(t *testing.T, bits string) *testKey {
	return keyOf(t, filepath.Join(synthetic, "rsa"+bits))
}

// generatedKey is a new key of bits and a certificate for it
func generatedKey(t *testing.T, bits int) *testKey {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(priv)
	return &testKey{Certificate: der, Thumbprint: unwrap.Thumbprint(der), Private: priv,
		PEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))}
}

func b64(k *testKey) string { return base64.StdEncoding.EncodeToString(k.Certificate) }

// keyRecord is a tresor_unwrap_key's body: its keys (each a PEM or a reference)
func keyRecord(keys ...string) string {
	body, _ := json.Marshal(map[string]any{"type": unwrap.Type, "provider": "config",
		"params": map[string]any{"keys": map[string]any{"type": "VARCHAR[]", "value": keys}}})
	return string(body)
}

func backupSecret(ref string, certs, thumbprints []string) string {
	params := map[string]any{"unwrap": ref,
		"certificates": map[string]any{"type": "VARCHAR[]", "value": certs}}
	if thumbprints != nil {
		params["thumbprints"] = map[string]any{"type": "VARCHAR[]", "value": thumbprints}
	}
	body, _ := json.Marshal(map[string]any{"type": "mssql_backup_key", "provider": "config",
		"scope": []string{"az://backups/"}, "params": params})
	return string(body)
}

func mintBodyOf(param, input, thumbprint string, padding ...string) string {
	body := map[string]any{"param": param, "operation": "unwrap", "input": input}
	ctx := map[string]string{}
	if thumbprint != "" {
		ctx["thumbprint"] = thumbprint
	}
	if len(padding) > 0 {
		ctx["padding"] = padding[0]
	}
	if len(ctx) > 0 {
		body["context"] = ctx
	}
	raw, _ := json.Marshal(body)
	return string(raw)
}

// testSource is a reference source of test values: ref+test://<name>, ref+test://outside/... outside its
// allowlist; down: every read fails (as an outage)
type testSource struct {
	values map[string]string
	reads  int
	down   bool
}

func (*testSource) Scheme() string { return "test" }
func (*testSource) Kind() string   { return "test" }
func (s *testSource) Parse(text string) (material.Ref, error) {
	if strings.HasPrefix(text, "outside/") {
		return material.Ref{}, errors.New("outside the allowlist")
	}
	return material.Ref{Scheme: "test", Vault: "v", Name: text}, nil
}
func (s *testSource) Resolve(_ context.Context, ref material.Ref) (string, string, error) {
	s.reads++
	if s.down {
		return "", "", errors.New("the source does not answer")
	}
	v, ok := s.values[ref.Name]
	if !ok {
		return "", "", errors.New("no such value")
	}
	return v, "1", nil
}

// a key record (tresor_unwrap_key) is written with the ordinary PUT by an administrator, its keys checked (the
// service's own type: inline keys parsed, a reference admitted - read at the first mint) and redacted; never served - not listed, 404 on a read and a mint, granted to no one; the console edits it as any
// (its keys never shown)
func TestKeyRecord(t *testing.T) {
	f := newFixture(t, "")
	withConsole(f)
	src := &testSource{values: map[string]string{"k3072": syntheticKey(t, "3072").PEM}}
	f.srv.material = material.New(src)
	k2048 := syntheticKey(t, "2048")
	for name, c := range map[string]struct{ body, says string }{
		"not a key":        {keyRecord(k2048.PEM, "not a key"), "key 2 is neither"},
		"another param":    {`{"type":"tresor_unwrap_key","params":{"keys":"x","password":"y"}}`, `not "password"`},
		"no keys":          {`{"type":"tresor_unwrap_key","params":{}}`, `holds its keys in "keys"`},
		"encrypted":        {keyRecord("-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIB\n-----END ENCRYPTED PRIVATE KEY-----\n"), "encrypted"},
		"a 512-bit key":    {keyRecord(string(readFile(t, "../../testdata/mint/bounds/rsa512.key.pem"))), "512 bits"},
		"a 4160-bit key":   {keyRecord(string(readFile(t, "../../testdata/mint/bounds/rsa4160.key.pem"))), "4160 bits"},
		"a ref outside":    {keyRecord("ref+test://outside/k"), "does not admit"},
		"an operation":     {keyRecord("mint+unwrap://key/backup"), `"keys"`},
		"an operation too": {`{"type":"tresor_unwrap_key","params":{"keys":"mint+unwrap://key/backup"}}`, `parameter "keys"`},
		"an unwrap":        {`{"type":"tresor_unwrap_key","params":{"unwrap":"mint+unwrap://key/backup"}}`, `not "unwrap"`},
	} {
		r := f.do("PUT", "/v1/secrets/backup", f.admin, c.body)
		if r.status != 422 || r.problemType(t) != "invalid_secret" || !strings.Contains(r.json(t)["detail"].(string), c.says) {
			t.Fatalf("%s: %d %s", name, r.status, r.brief())
		}
		if strings.Contains(string(r.body), "MII") {
			t.Fatalf("%s: a refusal names a value: %s", name, r.brief())
		}
	}
	src.down = true
	reads := src.reads
	if r := f.do("PUT", "/v1/secrets/by-ref", f.admin, keyRecord("ref+test://k3072")); r.status != 201 || src.reads != reads {
		t.Fatalf("a reference at the write, not read: %d %s (%d reads)", r.status, r.brief(), src.reads-reads)
	}
	src.down = false
	f.do("DELETE", "/v1/secrets/by-ref", f.admin, "")
	if r := f.do("PUT", "/v1/secrets/backup", f.alice, keyRecord(k2048.PEM)); r.status != 403 {
		t.Fatalf("a user's key record: %d", r.status)
	}
	redacted := func() bool {
		rec, err := f.srv.store.Get(context.Background(), "backup")
		return err == nil && slices.Equal(rec.RedactKeys, []string{"keys"})
	}
	r := f.do("PUT", "/v1/secrets/backup", f.admin, keyRecord(k2048.PEM, "ref+test://k3072"))
	if r.status != 201 || !redacted() {
		t.Fatalf("the record: %d %s", r.status, r.brief())
	}
	// never served
	if r := f.do("GET", "/v1/secrets/backup", f.admin, ""); r.status != 404 {
		t.Fatalf("a key record read: %d", r.status)
	}
	if strings.Contains(string(f.do("GET", "/v1/secrets", f.admin, "").body), `"backup"`) {
		t.Fatal("a key record listed")
	}
	if r := f.do("POST", "/v1/secrets/backup/mint", f.admin, mintBodyOf("keys", "AAAA", "")); r.status != 404 {
		t.Fatalf("a key record minted: %d", r.status)
	}
	if r := f.do("PUT", "/v1/secrets/backup/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`); r.status != 422 ||
		!strings.Contains(string(r.body), "granted to no one") {
		t.Fatalf("a key record granted: %d %s", r.status, r.brief())
	}
	// a replace never changes a type into or out of the service's own: a granted secret made a key record keeping
	// its grants, or a key record made servable to read its keys
	f.do("PUT", "/v1/secrets/lake", f.admin, s3Secret)
	f.do("PUT", "/v1/secrets/lake/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	if r := f.do("PUT", "/v1/secrets/lake", f.admin, keyRecord(k2048.PEM)); r.status != 422 || r.problemType(t) != "invalid_secret" {
		t.Fatalf("a secret replaced by a key record: %d %s", r.status, r.brief())
	}
	if r := f.do("PUT", "/v1/secrets/backup", f.admin, s3Secret); r.status != 422 || r.problemType(t) != "invalid_secret" {
		t.Fatalf("a key record replaced by a secret: %d %s", r.status, r.brief())
	}
	if _, err := f.srv.store.Update(context.Background(), "svc", func(*state.Secret) (*state.Secret, error) {
		return &state.Secret{Name: "svc", Type: "tresor_service_login", Version: 1}, nil
	}); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"a login made a key record": keyRecord(k2048.PEM), "a login made a secret": s3Secret} {
		if r := f.do("PUT", "/v1/secrets/svc", f.admin, body); r.status != 422 {
			t.Fatalf("%s: %d %s", name, r.status, r.brief())
		}
	}
	// the console's shape names its keys, never shows them
	shape := f.do("GET", "/admin/v1/secrets/backup/shape?values=1", f.admin, "")
	if shape.status != 200 || strings.Contains(string(shape.body), "MII") || !strings.Contains(string(shape.body), `"redacted":true`) {
		t.Fatalf("the shape: %d %s", shape.status, shape.brief())
	}
	// its edit: a key added, checked as at the PUT
	k4096 := syntheticKey(t, "4096")
	set := func(keys ...string) string {
		raw, _ := json.Marshal(map[string]any{"set": map[string]any{"keys": map[string]any{"type": "VARCHAR[]", "value": keys}}})
		return string(raw)
	}
	if r := f.do("PATCH", "/admin/v1/secrets/backup/params", f.admin, set(k2048.PEM, "x"), "If-Match", `"1"`); r.status != 422 {
		t.Fatalf("the console's edit with a bad key: %d %s", r.status, r.brief())
	}
	if r := f.do("PATCH", "/admin/v1/secrets/backup/params", f.admin, set(k2048.PEM, k4096.PEM), "If-Match", `"1"`); r.status != 200 ||
		!redacted() {
		t.Fatalf("the console's edit: %d %s", r.status, r.brief())
	}
	// deleted, annotated as a secret is
	if r := f.do("PATCH", "/v1/secrets/backup", f.admin, `{"comment":"SQL Server's backup keys"}`); r.status != 200 {
		t.Fatalf("annotated: %d %s", r.status, r.brief())
	}
	for _, secret := range []string{k2048.PEM[40:80], k4096.PEM[40:80]} {
		if strings.Contains(f.logs.String(), secret) {
			t.Fatal("a key reached the log")
		}
	}
}

// a secret that unwraps with a key record: its reference checked at its write (a key record, the writer's update on
// it - never the secret's values: a service stores what it is given), served with its operation named (never as
// material), and minted - OAEP and v1.5, the padding hint, the one error (a certificate no key holds too), the
// audit with the key's size and padding
func TestMintUnwrap(t *testing.T) {
	f := newFixture(t, "")
	buf := audited(f, audit.All)
	k2048, k3072, k4096 := syntheticKey(t, "2048"), syntheticKey(t, "3072"), syntheticKey(t, "4096")
	if r := f.do("PUT", "/v1/secrets/backup", f.admin, keyRecord(k2048.PEM, k3072.PEM)); r.status != 201 {
		t.Fatalf("the key record: %d %s", r.status, r.brief())
	}
	f.do("PUT", "/v1/secrets/lake", f.admin, s3Secret)
	if _, err := f.srv.store.Update(context.Background(), "svc", func(*state.Secret) (*state.Secret, error) {
		return &state.Secret{Name: "svc", Type: "tresor_service_login", Version: 1}, nil
	}); err != nil {
		t.Fatal(err)
	}
	vs := mintVectors(t)
	v2048, v3072, v4096 := vs["rsa2048_aes_256"], vs["rsa3072_aes_128"], vs["rsa4096_aes_192"]

	// writes: a key record, no other KMS, no chain
	both := []string{b64(k2048), b64(k3072)}
	for name, c := range map[string]struct{ body, says string }{
		"no such key":      {backupSecret("mint+unwrap://key/gone", both, nil), `no tresor_unwrap_key "gone"`},
		"not a key record": {backupSecret("mint+unwrap://key/lake", both, nil), "is no tresor_unwrap_key"},
		"a service login":  {backupSecret("mint+unwrap://key/svc", both, nil), "is no tresor_unwrap_key"},
		"another KMS":      {backupSecret("mint+unwrap://aws/arn:aws:kms:x", both, nil), "not served by this version"},
		"not a reference":  {backupSecret("mint+unwrap://other", both, nil), "is no mint+unwrap://"},
		"in a login":       {`{"type":"tresor_service_login","params":{"unwrap":"mint+unwrap://key/backup"}}`, ""},
	} {
		r := f.do("PUT", "/v1/secrets/restore", f.admin, c.body)
		if r.status != 422 || r.problemType(t) != "invalid_secret" || !strings.Contains(r.json(t)["detail"].(string), c.says) {
			t.Fatalf("%s: %d %s", name, r.status, r.brief())
		}
	}
	// the service refuses no value: "computed" is a string like any, in any param (the owner, 2026-11-28)
	if r := f.do("PUT", "/v1/secrets/plain", f.admin, `{"type":"mssql_backup_key","params":{"unwrap":"computed"}}`); r.status != 201 {
		t.Fatalf("a value that reads computed: %d %s", r.status, r.brief())
	}
	if plain, err := f.srv.store.Get(context.Background(), "plain"); err != nil || string(plain.Params["unwrap"]) != `"computed"` {
		t.Fatalf("stored as written: %v", err)
	}
	f.do("DELETE", "/v1/secrets/plain", f.admin, "")
	if r := f.do("PUT", "/v1/secrets/restore", f.admin, backupSecret("mint+unwrap://key/backup", both,
		[]string{strings.ToLower(k2048.Thumbprint), k3072.Thumbprint})); r.status != 201 {
		t.Fatalf("the secret: %d %s", r.status, r.brief())
	}
	f.do("PUT", "/v1/secrets/restore/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	// values as given: a certificate no key holds, thumbprints not theirs, no certificate - each stored, the mint's 422
	for name, body := range map[string]string{
		"a certificate not one":  backupSecret("mint+unwrap://key/backup", []string{b64(k4096)}, nil),
		"thumbprints not theirs": backupSecret("mint+unwrap://key/backup", both, []string{"X", "Y"}),
		"no certificate":         `{"type":"mssql_backup_key","params":{"unwrap":"mint+unwrap://key/backup"}}`,
	} {
		if r := f.do("PUT", "/v1/secrets/given", f.admin, body); r.status != 201 && r.status != 200 {
			t.Fatalf("%s: %d %s", name, r.status, r.brief())
		}
		f.do("PUT", "/v1/secrets/given/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
		for _, input := range []string{v4096.input(t), v2048.input(t)} {
			if r := f.do("POST", "/v1/secrets/given/mint", f.alice, mintBodyOf("unwrap", input, "")); r.status != 422 ||
				r.json(t)["detail"] != invalidInput {
				if !(name == "thumbprints not theirs" && r.status == 200) { // the thumbprints are not what chooses
					t.Fatalf("%s: %d %s", name, r.status, r.brief())
				}
			}
		}
	}

	// the material: the operation served as stored (its reference), not redacted; no operations, nothing public
	m := f.do("GET", "/v1/secrets/restore", f.alice, "").json(t)
	if m["params"].(map[string]any)["unwrap"] != "mint+unwrap://key/backup" || m["operations"] != nil {
		t.Fatalf("the material: %v", m)
	}
	if slices.Contains(m["redact_keys"].([]any), any("unwrap")) || m["public"] != nil {
		t.Fatalf("an operation redacted, or a public: %v", m)
	}
	// a mint+unwrap:// in another param is no operation (computed only as the operation of its own name)
	if r := f.do("POST", "/v1/secrets/restore/mint", f.alice, mintBodyOf("certificates", v2048.input(t), "")); r.status != 404 {
		t.Fatalf("not an operation: %d", r.status)
	}
	if strings.Contains(string(f.do("GET", "/v1/secrets/restore", f.alice, "").body), "PRIVATE KEY") {
		t.Fatal("the key in the material")
	}

	// the mint: each key by its thumbprint, in any case; cache_ttl the default; OAEP with the hint
	for _, c := range []struct {
		v          mintVector
		thumbprint string
		padding    []string
	}{{v2048, v2048.Thumbprint, nil}, {v3072, strings.ToLower(v3072.Thumbprint), []string{"oaep-sha256"}}} {
		r := f.do("POST", "/v1/secrets/restore/mint", f.alice, mintBodyOf("unwrap", c.v.input(t), c.thumbprint, c.padding...))
		if r.status != 200 || r.json(t)["value"] != c.v.value(t) || r.json(t)["cache_ttl"] != float64(300) ||
			r.header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s (thumbprint %q): %d %s", c.v.Name, c.thumbprint, r.status, r.brief())
		}
	}
	// no thumbprint: the certificates of the input's size in turn (tresor specs/050)
	if r := f.do("POST", "/v1/secrets/restore/mint", f.alice, mintBodyOf("unwrap", v2048.input(t), "")); r.status != 200 ||
		r.json(t)["value"] != v2048.value(t) {
		t.Fatalf("no thumbprint, two certificates: %d %s", r.status, r.brief())
	}
	// one answer for whatever does not compute
	tampered, _ := hex.DecodeString(v2048.Wrapped)
	tampered[7] ^= 1
	for name, body := range map[string]string{
		"another key's thumbprint": mintBodyOf("unwrap", v2048.input(t), v3072.Thumbprint),
		"an unknown thumbprint":    mintBodyOf("unwrap", v2048.input(t), v4096.Thumbprint),
		"not a thumbprint":         mintBodyOf("unwrap", v2048.input(t), "zz"),
		"a key not the secret's":   mintBodyOf("unwrap", v4096.input(t), v2048.Thumbprint),
		"tampered":                 mintBodyOf("unwrap", base64.StdEncoding.EncodeToString(tampered), v2048.Thumbprint),
		"OAEP's input, v1.5 asked": mintBodyOf("unwrap", v2048.input(t), v2048.Thumbprint, "pkcs1v15"),
		"an unknown padding":       mintBodyOf("unwrap", v2048.input(t), v2048.Thumbprint, "rsa1_5"),
		"a padding not text":       `{"param":"unwrap","operation":"unwrap","input":"` + v2048.input(t) + `","context":{"thumbprint":"` + v2048.Thumbprint + `","padding":1}}`,
		"not base64":               mintBodyOf("unwrap", "%%%", ""),
		"unpadded":                 mintBodyOf("unwrap", strings.TrimRight(base64.StdEncoding.EncodeToString(make([]byte, 256)), "="), ""),
		"too large":                mintBodyOf("unwrap", base64.StdEncoding.EncodeToString(make([]byte, 600)), ""),
		"empty":                    mintBodyOf("unwrap", "", ""),
		"not a body":               `[1]`,
		"a context of numbers":     `{"param":"unwrap","operation":"unwrap","input":"` + v2048.input(t) + `","context":{"thumbprint":1}}`,
		"no param":                 `{"input":"` + v2048.input(t) + `"}`,
		"an input not a string":    `{"param":"unwrap","operation":"unwrap","input":1}`,
	} {
		r := f.do("POST", "/v1/secrets/restore/mint", f.alice, body)
		if r.status != 422 || r.problemType(t) != "invalid_input" || r.json(t)["detail"] != invalidInput {
			t.Fatalf("%s: %d %s", name, r.status, r.brief())
		}
	}
	// who: no use is 403 (visible) or 404 (not); a param that is no operation 404
	if r := f.do("POST", "/v1/secrets/restore/mint", f.carol, mintBodyOf("unwrap", v2048.input(t), "")); r.status != 404 {
		t.Fatalf("invisible: %d", r.status)
	}
	if r := f.do("POST", "/v1/secrets/restore/mint", f.admin, mintBodyOf("unwrap", v2048.input(t), "")); r.status != 403 || r.problemType(t) != "no_verb" {
		t.Fatalf("no use: %d %s", r.status, r.brief())
	}
	if r := f.do("POST", "/v1/secrets/restore/mint", f.alice, mintBodyOf("certificates", v2048.input(t), "")); r.status != 404 {
		t.Fatalf("not an operation: %d", r.status)
	}
	if r := f.do("POST", "/v1/secrets/restore/mint", "", mintBodyOf("unwrap", v2048.input(t), "")); r.status != 401 {
		t.Fatalf("unauthenticated: %d", r.status)
	}

	// the audit: who, the param, the key used (thumbprint, bits), the input's hash, the context - never the key,
	// the input or the value
	es := events(t, buf)
	ok := find(es, audit.KindMint, "ok", "restore")
	sum := hexSHA256(t, v2048.Wrapped)
	if ok == nil || ok.Param != "unwrap" || ok.Thumbprint != v2048.Thumbprint || ok.Bits != 2048 || ok.Padding != "oaep-sha256" || ok.Input != "sha256:"+sum ||
		ok.Context["thumbprint"] != v2048.Thumbprint || !strings.HasPrefix(ok.Principal, "subject:") {
		t.Fatalf("the mint's event: %+v", ok)
	}
	var hinted, badPadding bool
	for _, e := range es {
		hinted = hinted || (e.Kind == audit.KindMint && e.Outcome == "ok" && e.Context["padding"] == "oaep-sha256" && e.Bits == 3072)
		badPadding = badPadding || (e.Kind == audit.KindMint && e.Context["padding"] == "(not a padding)")
	}
	if !hinted || !badPadding {
		t.Fatalf("the padding's audit: %v %v", hinted, badPadding)
	}
	if bad := find(es, audit.KindMint, "invalid_input", "restore"); bad == nil || bad.Reason != "invalid_input" {
		t.Fatalf("an invalid input's event: %+v", bad)
	}
	if d := find(es, audit.KindMint, "denied", "restore"); d == nil {
		t.Fatal("a denied mint's event")
	}
	for _, v := range []mintVector{v2048, v3072} {
		for _, secret := range []string{v.input(t), v.value(t), v.Blob, v.Wrapped, k2048.PEM[40:80], k3072.PEM[40:80]} {
			if strings.Contains(buf.String(), secret) || strings.Contains(f.logs.String(), secret) {
				t.Fatalf("%s: a key, an input or a value reached the audit or the log", v.Name)
			}
		}
	}
}

// tresor specs/050: a write that references a key record is refused unless the writer holds update on it - a
// server that may create (for an administrator) but not update computes with no key it cannot manage
func TestMintKeyWriterUpdate(t *testing.T) {
	f := newFixture(t, "")
	f.srv.policy = policy.New(config.Policy{Admins: []config.Admin{{Principal: "role:secrets_admin"}}, Actors: []config.ActorRule{
		{Principal: "client:creator", Verbs: []string{"use", "create"}},
		{Principal: "client:admin-node", Verbs: []string{"use", "create", "update", "delete", "annotate", "grant"}},
	}})
	k := syntheticKey(t, "2048")
	if r := f.do("PUT", "/v1/secrets/backup", f.admin, keyRecord(k.PEM)); r.status != 201 {
		t.Fatalf("the key record: %d %s", r.status, r.brief())
	}
	creator := f.idp.Service(t, "duckdb-secrets", "creator")
	grant, gr := f.grantFor(creator, f.admin)
	if grant == "" {
		t.Fatalf("the creator's grant: %d %s", gr.status, gr.brief())
	}
	r := f.do("PUT", "/v1/secrets/restore", creator, backupSecret("mint+unwrap://key/backup", []string{b64(k)}, nil), "Delegation", grant)
	if r.status != 422 || r.problemType(t) != "invalid_secret" || !strings.Contains(r.json(t)["detail"].(string), `holds no update on the tresor_unwrap_key "backup"`) {
		t.Fatalf("a writer with create, no update: %d %s", r.status, r.brief())
	}
	// the same secret with no operation: created (create is what it holds)
	if r := f.do("PUT", "/v1/secrets/lake", creator, s3Secret, "Delegation", grant); r.status != 201 {
		t.Fatalf("the creator's plain secret: %d %s", r.status, r.brief())
	}
	node := f.idp.Service(t, "duckdb-secrets", "admin-node")
	grant, _ = f.grantFor(node, f.admin)
	if r := f.do("PUT", "/v1/secrets/restore", node, backupSecret("mint+unwrap://key/backup", []string{b64(k)}, nil), "Delegation", grant); r.status != 201 {
		t.Fatalf("an administrator's server, with update: %d %s", r.status, r.brief())
	}
}

// SQL Server 2019 and 2022 (PKCS#1 v1.5, tresor specs/050): every vector unwraps through a key record and through
// a reference source's value; a tampered one is the one 422; the hint pkcs1v15 serves, oaep-sha256 refuses
func TestMintV15(t *testing.T) {
	f := newFixture(t, "")
	buf := audited(f, audit.All)
	src := &testSource{values: map[string]string{}}
	f.srv.material = material.New(src)
	type vec struct {
		name, secret, thumbprint string
		wrapped, blob            []byte
	}
	var vecs []vec
	for _, ver := range []string{"2019", "2022"} {
		enc, tde := keyOf(t, filepath.Join(v15Data, ver+"__enc_cert")), keyOf(t, filepath.Join(v15Data, ver+"__tde_cert"))
		// by a key record (both keys in one), and by a reference whose value holds both PEMs one after the other
		src.values["sql-"+ver] = enc.PEM + tde.PEM
		if r := f.do("PUT", "/v1/secrets/keys-"+ver, f.admin, keyRecord(enc.PEM, tde.PEM)); r.status != 201 {
			t.Fatalf("%s's key record: %d %s", ver, r.status, r.brief())
		}
		certs, tps := []string{b64(enc), b64(tde)}, []string{enc.Thumbprint, tde.Thumbprint}
		for name, ref := range map[string]string{"rec-" + ver: "mint+unwrap://key/keys-" + ver, "ref-" + ver: "mint+unwrap://ref+test://sql-" + ver} {
			if r := f.do("PUT", "/v1/secrets/"+name, f.admin, backupSecret(ref, certs, tps)); r.status != 201 {
				t.Fatalf("%s: %d %s", name, r.status, r.brief())
			}
			f.do("PUT", "/v1/secrets/"+name+"/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
		}
		files, _ := filepath.Glob(filepath.Join(v15Data, ver+"__*.wrapped.bin"))
		for _, file := range files {
			name := strings.TrimSuffix(filepath.Base(file), ".wrapped.bin")
			tp := enc.Thumbprint
			if strings.HasSuffix(name, "__tde_dek") {
				tp = tde.Thumbprint
			}
			for _, secret := range []string{"rec-" + ver, "ref-" + ver} {
				vecs = append(vecs, vec{name: name, secret: secret, thumbprint: tp, wrapped: readFile(t, file),
					blob: readFile(t, filepath.Join(v15Data, name+".plaintextkeyblob.bin"))})
			}
		}
	}
	if len(vecs) != 20 {
		t.Fatalf("%d mints, 20 expected", len(vecs))
	}
	enc := base64.StdEncoding.EncodeToString
	for _, v := range vecs {
		for _, c := range []struct {
			thumbprint string
			padding    []string
		}{{v.thumbprint, nil}, {v.thumbprint, []string{"pkcs1v15"}}, {"", nil}} { // none: each key in turn
			r := f.do("POST", "/v1/secrets/"+v.secret+"/mint", f.alice, mintBodyOf("unwrap", enc(v.wrapped), c.thumbprint, c.padding...))
			if r.status != 200 || r.json(t)["value"] != enc(v.blob) {
				t.Fatalf("%s through %s (%v): %d %s", v.name, v.secret, c, r.status, r.brief())
			}
		}
		tampered := slices.Clone(v.wrapped)
		tampered[len(tampered)/3] ^= 0x10
		for name, body := range map[string]string{
			"tampered":        mintBodyOf("unwrap", enc(tampered), v.thumbprint),
			"tampered, no tp": mintBodyOf("unwrap", enc(tampered), ""),
			"tampered, v1.5":  mintBodyOf("unwrap", enc(tampered), v.thumbprint, "pkcs1v15"),
			"OAEP only asked": mintBodyOf("unwrap", enc(v.wrapped), v.thumbprint, "oaep-sha256"),
		} {
			r := f.do("POST", "/v1/secrets/"+v.secret+"/mint", f.alice, body)
			if r.status != 422 || r.problemType(t) != "invalid_input" || r.json(t)["detail"] != invalidInput {
				t.Fatalf("%s through %s, %s: %d %s", v.name, v.secret, name, r.status, r.brief())
			}
		}
		f.srv.mintLimit = mintLimiter{} // the vectors are more than a burst
	}
	if e := find(events(t, buf), audit.KindMint, "ok", "ref-2022"); e == nil || e.Bits != 3072 || e.Padding != "pkcs1v15" {
		t.Fatalf("a 2022 mint's event: %+v", e)
	}
	for _, v := range vecs {
		if strings.Contains(buf.String(), enc(v.blob)) || strings.Contains(f.logs.String(), enc(v.blob)) {
			t.Fatalf("%s: a value reached the audit or the log", v.name)
		}
	}
}

// a key by reference (mint+unwrap://ref+...): within the allowlist at the write (never read then), read at each
// mint - 503 when the source does not answer, 500 when the value is no key, the one 422 when it is not the
// certificate's; a 1024-bit key, v1.5
func TestMintByReference(t *testing.T) {
	f := newFixture(t, "")
	k1024, k2048 := generatedKey(t, 1024), syntheticKey(t, "2048")
	src := &testSource{values: map[string]string{"k1024": k1024.PEM, "k2048": k2048.PEM, "bad": "no key"}}
	f.srv.material = material.New(src)
	cert := []string{b64(k1024)}
	for name, ref := range map[string]string{
		"outside":   "mint+unwrap://ref+test://outside/k",
		"no source": "mint+unwrap://ref+vault://kv/x#y",
	} {
		r := f.do("PUT", "/v1/secrets/restore", f.admin, backupSecret(ref, cert, nil))
		if r.status != 422 || !strings.Contains(r.json(t)["detail"].(string), "does not admit") {
			t.Fatalf("%s: %d %s", name, r.status, r.brief())
		}
	}
	// what the reference holds is read at the mint, not at the write: no value, not a key, another key - stored,
	// then 503, 500 (an operator's: the key's size in the log) and the one 422
	reads := src.reads
	for name, c := range map[string]struct {
		ref    string
		status int
	}{"no value": {"gone", 503}, "not a key": {"bad", 500}, "another key": {"k2048", 422}} {
		secret := "w-" + c.ref
		if r := f.do("PUT", "/v1/secrets/"+secret, f.admin, backupSecret("mint+unwrap://ref+test://"+c.ref, cert, nil)); r.status != 201 {
			t.Fatalf("%s at the write: %d %s", name, r.status, r.brief())
		}
		f.do("PUT", "/v1/secrets/"+secret+"/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
		defer func(secret string, status int) {
			if r := f.do("POST", "/v1/secrets/"+secret+"/mint", f.alice, mintBodyOf("unwrap", base64.StdEncoding.EncodeToString(make([]byte, 128)), "")); r.status != status {
				t.Errorf("%s at the mint: %d %s", secret, r.status, r.brief())
			}
		}(secret, c.status)
	}
	if src.reads != reads {
		t.Fatalf("%d reads at a write", src.reads-reads)
	}
	if r := f.do("PUT", "/v1/secrets/restore", f.admin, backupSecret("mint+unwrap://ref+test://k1024", cert, nil)); r.status != 201 {
		t.Fatalf("the secret: %d %s", r.status, r.brief())
	}
	f.do("PUT", "/v1/secrets/restore/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	blob := append([]byte{0x08, 0x02, 0, 0, 0x03, 0x66, 0, 0, 24, 0, 0, 0}, make([]byte, 32)...)
	copy(blob[12:], []byte("0123456789abcdef01234567")) // 3DES, 24 bytes, zeros to 44
	ct, err := rsa.EncryptPKCS1v15(rand.Reader, &k1024.Private.PublicKey, blob)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(ct)
	input := base64.StdEncoding.EncodeToString(ct)
	reads = src.reads
	r := f.do("POST", "/v1/secrets/restore/mint", f.alice, mintBodyOf("unwrap", input, ""))
	if r.status != 200 || r.json(t)["value"] != base64.StdEncoding.EncodeToString(blob) || src.reads != reads+1 {
		t.Fatalf("a 1024-bit key's v1.5 mint: %d %s (%d reads)", r.status, r.brief(), src.reads-reads)
	}
	src.down = true
	if r := f.do("POST", "/v1/secrets/restore/mint", f.alice, mintBodyOf("unwrap", input, "")); r.status != 503 ||
		r.problemType(t) != "service_unavailable" {
		t.Fatalf("the source down: %d %s", r.status, r.brief())
	}
	src.down = false
	src.values["k1024"] = k2048.PEM // replaced in the vault by another key
	if r := f.do("POST", "/v1/secrets/restore/mint", f.alice, mintBodyOf("unwrap", input, "")); r.status != 422 ||
		r.problemType(t) != "invalid_input" {
		t.Fatalf("the value no longer the certificate's key: %d %s", r.status, r.brief())
	}
	src.values["k1024"] = "no key"
	if r := f.do("POST", "/v1/secrets/restore/mint", f.alice, mintBodyOf("unwrap", input, "")); r.status != 500 {
		t.Fatalf("the value no longer a key: %d %s", r.status, r.brief())
	}
	if strings.Contains(f.logs.String(), k1024.PEM[40:80]) {
		t.Fatal("a key reached the log")
	}
}

func hexSHA256(t *testing.T, hexed string) string {
	t.Helper()
	b, err := hex.DecodeString(hexed)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// the rate limit: a burst per caller and secret, then 429 with Retry-After; another caller has its own; no
// cache_ttl when set to 0
func TestMintRateLimit(t *testing.T) {
	f := newFixture(t, "")
	buf := audited(f, audit.All)
	k := syntheticKey(t, "2048")
	f.srv.cfg.Mint.Burst, f.srv.cfg.Mint.PerSecond = 2, 1
	zero := f.srv.cfg.Mint.CacheTTLOr() * 0
	f.srv.cfg.Mint.CacheTTL = &zero
	f.do("PUT", "/v1/secrets/backup", f.admin, keyRecord(k.PEM))
	f.do("PUT", "/v1/secrets/restore", f.admin, backupSecret("mint+unwrap://key/backup", []string{b64(k)}, nil))
	f.do("PUT", "/v1/secrets/restore/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	v := mintVectors(t)["rsa2048_aes_128"]
	for i := range 2 {
		r := f.do("POST", "/v1/secrets/restore/mint", f.alice, mintBodyOf("unwrap", v.input(t), ""))
		if _, has := r.json(t)["cache_ttl"]; r.status != 200 || has {
			t.Fatalf("mint %d: %d %s", i, r.status, r.brief())
		}
	}
	r := f.do("POST", "/v1/secrets/restore/mint", f.alice, mintBodyOf("unwrap", v.input(t), ""))
	if r.status != 429 || r.problemType(t) != "rate_limited" || r.header.Get("Retry-After") != "1" {
		t.Fatalf("past the burst: %d %s %q", r.status, r.brief(), r.header.Get("Retry-After"))
	}
	if find(events(t, buf), audit.KindMint, "rate_limited", "restore") == nil {
		t.Fatal("a rate-limited mint's event")
	}
	// the key's own bucket is spent too (two mints of it): a fresh limiter for the server's part
	keyBucket := "key\x00mint+unwrap://key/backup\x00" + k.Thumbprint
	if _, ok := f.srv.mintLimit.buckets[keyBucket]; !ok {
		t.Fatal("no bucket for the key")
	}
	f.srv.mintLimit = mintLimiter{}
	f.srv.cfg.Mint.Burst = 3
	// a server for several users, each using the key by their own grant (spec 043): one bucket, the server's -
	// K users are not K bursts
	node := f.idp.Service(t, "duckdb-secrets", "node", "nodes")
	dave := f.idp.Token(t, testidp.Claims{"sub": "dave-id", "aud": "duckdb-secrets",
		"realm_access": map[string]any{"roles": []any{"analysts"}}})
	g, _ := f.grantFor(node, f.alice)
	g2, _ := f.grantFor(node, dave)
	for i, grant := range []string{g, g2} {
		if r := f.do("POST", "/v1/secrets/restore/mint", node, mintBodyOf("unwrap", v.input(t), ""), "Delegation", grant); r.status != 200 {
			t.Fatalf("under grant %d: %d %s", i, r.status, r.brief())
		}
	}
	var keys []string
	for k := range f.srv.mintLimit.buckets {
		keys = append(keys, strings.ReplaceAll(k, "\x00", " "))
	}
	slices.Sort(keys)
	if len(keys) != 2 || keys[0] != "actor:"+f.idp.URL+"|client:node restore" || keys[1] != strings.ReplaceAll(keyBucket, "\x00", " ") {
		t.Fatalf("the buckets: %q", keys)
	}
	e := find(events(t, buf), audit.KindMint, "ok", "restore")
	for _, ev := range events(t, buf) {
		if ev.Kind == audit.KindMint && ev.Actor != "" {
			e = &ev
			break
		}
	}
	if e == nil || e.Actor != "client:node" || e.Principal != "subject:"+f.idp.URL+"|alice-id" {
		t.Fatalf("the grant's mint event: %+v", e)
	}
	// the key's secret granted to the node: nothing for a user with no roles through it (spec 043)
	f.do("PUT", "/v1/secrets/restore/grants/n", f.admin, `{"principal":"role:nodes","verbs":["use"]}`)
	g3, _ := f.grantFor(node, f.carol)
	if r := f.do("POST", "/v1/secrets/restore/mint", node, mintBodyOf("unwrap", v.input(t), ""), "Delegation", g3); r.status != 404 {
		t.Fatalf("the node's key through carol's grant: %d %s", r.status, r.brief())
	}
	// revoked: the user's use gone, the next mint through the node refused
	f.do("DELETE", "/v1/secrets/restore/grants/a", f.admin, "")
	if r := f.do("POST", "/v1/secrets/restore/mint", node, mintBodyOf("unwrap", v.input(t), ""), "Delegation", g); r.status != 404 && r.status != 403 {
		t.Fatalf("revoked: %d %s", r.status, r.brief())
	}
}

// the limiter is bounded: idle buckets swept once a minute, past the cap a new key shares the overflow bucket
func TestMintLimiterBounded(t *testing.T) {
	var l mintLimiter
	now := time.Now()
	for i := range maxBuckets + 10 {
		if _, ok := l.take(strconv.Itoa(i), now, 2, 1); !ok && i < maxBuckets {
			t.Fatalf("key %d refused", i)
		}
	}
	if len(l.buckets) != maxBuckets+1 { // and the overflow's
		t.Fatalf("%d buckets", len(l.buckets))
	}
	if _, ok := l.take("another", now, 2, 1); ok {
		t.Fatal("the overflow bucket was spent: another new key must wait")
	}
	if _, ok := l.take("another", now.Add(sweepEvery+time.Second), 2, 1); !ok || len(l.buckets) != 1 {
		t.Fatalf("after the sweep: %d buckets", len(l.buckets))
	}
}

// what needs an operator is 500 service_error: a record deleted, replaced by a secret of another type; a record
// whose reference does not answer 503; a record whose keys no longer hold the certificate the caller's one 422 (a
// secret's values are as given)
func TestMintServiceErrors(t *testing.T) {
	f := newFixture(t, "")
	src := &testSource{values: map[string]string{}}
	f.srv.material = material.New(src)
	k2048, k3072 := syntheticKey(t, "2048"), syntheticKey(t, "3072")
	src.values["k3072"] = k3072.PEM
	f.do("PUT", "/v1/secrets/backup", f.admin, keyRecord(k2048.PEM, "ref+test://k3072"))
	if r := f.do("PUT", "/v1/secrets/restore", f.admin, backupSecret("mint+unwrap://key/backup", []string{b64(k2048), b64(k3072)}, nil)); r.status != 201 {
		t.Fatalf("the secret: %d %s", r.status, r.brief())
	}
	f.do("PUT", "/v1/secrets/restore/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	v := mintVectors(t)["rsa3072_aes_256"]
	mint := func() reply {
		f.srv.mintLimit = mintLimiter{}
		return f.do("POST", "/v1/secrets/restore/mint", f.alice, mintBodyOf("unwrap", v.input(t), k3072.Thumbprint))
	}
	if r := mint(); r.status != 200 {
		t.Fatalf("by the record's reference: %d %s", r.status, r.brief())
	}
	src.down = true
	if r := mint(); r.status != 503 || r.problemType(t) != "service_unavailable" {
		t.Fatalf("the record's reference down: %d %s", r.status, r.brief())
	}
	src.down = false
	f.do("PUT", "/v1/secrets/backup", f.admin, keyRecord(k2048.PEM))
	if r := mint(); r.status != 422 || r.problemType(t) != "invalid_input" {
		t.Fatalf("the certificate's key gone from the record: %d %s", r.status, r.brief())
	}
	f.do("DELETE", "/v1/secrets/backup", f.admin, "")
	if r := mint(); r.status != 500 || r.problemType(t) != "service_error" {
		t.Fatalf("the record deleted: %d %s", r.status, r.brief())
	}
	f.do("PUT", "/v1/secrets/backup", f.admin, s3Secret)
	if r := mint(); r.status != 500 || r.problemType(t) != "service_error" {
		t.Fatalf("the record replaced by a secret: %d %s", r.status, r.brief())
	}
}

func b64bytes(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
