package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hugr-lab/tresor-server/internal/audit"
	"github.com/hugr-lab/tresor-server/internal/unwrap"
)

// mssql's synthetic, test-only vectors (mssql-extension spec 087, R8)
const synthetic = "../../testdata/mint/synthetic"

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
	data, err := os.ReadFile(filepath.Join(synthetic, name))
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

// sealedKey imports a synthetic certificate's key as a version of name, as the host's command does
func sealedKey(t *testing.T, f *fixture, name, bits string) *unwrap.Key {
	t.Helper()
	k, err := unwrap.Import(readFile(t, "rsa"+bits+".cer"), readFile(t, "rsa"+bits+".pvk"),
		bytes.TrimSuffix(readFile(t, "pvk_password"), []byte("\n")))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := unwrap.Add(context.Background(), f.srv.store, name, k, "host:test", f.srv.now()); err != nil {
		t.Fatal(err)
	}
	return k
}

func b64(k *unwrap.Key) string { return base64.StdEncoding.EncodeToString(k.Certificate) }

func backupSecret(ref string, certs, thumbprints []string) string {
	params := map[string]any{"unwrap": ref,
		"certificates": map[string]any{"type": "VARCHAR[]", "value": certs}}
	if thumbprints != nil {
		params["thumbprints"] = map[string]any{"type": "VARCHAR[]", "value": thumbprints}
	}
	body, _ := json.Marshal(map[string]any{"type": "mssql_backup_key", "provider": "config",
		"scope": []string{"mssql_backup://"}, "params": params})
	return string(body)
}

func mintBodyOf(param, input, thumbprint string) string {
	body := map[string]any{"param": param, "input": input}
	if thumbprint != "" {
		body["context"] = map[string]string{"thumbprint": thumbprint}
	}
	raw, _ := json.Marshal(body)
	return string(raw)
}

// the sealed key's record is never served, nor written over the protocol; a secret that unwraps with it is
// checked at its write, served with its operation named (never as material) and its public params, and minted
func TestMintUnwrap(t *testing.T) {
	f := newFixture(t, "")
	buf := audited(f, audit.All)
	// the operator's public params (the service knows no type): none without them
	f.srv.cfg.PublicParams = map[string][]string{"mssql_backup_key": {"certificates", "thumbprints", "certificate", "thumbprint"}}
	k2048, k3072 := sealedKey(t, f, "backup", "2048"), sealedKey(t, f, "backup", "3072")
	vs := mintVectors(t)
	v2048, v3072, v4096 := vs["rsa2048_aes_256"], vs["rsa3072_aes_128"], vs["rsa4096_aes_192"]

	// the record: never listed, read, shaped, replaced, deleted or annotated over the protocol
	if r := f.do("GET", "/v1/secrets/backup", f.admin, ""); r.status != 404 {
		t.Fatalf("a sealed key read: %d", r.status)
	}
	if strings.Contains(string(f.do("GET", "/v1/secrets", f.admin, "").body), `"backup"`) {
		t.Fatal("a sealed key listed")
	}
	if r := f.do("GET", "/admin/v1/secrets/backup/shape?values=1", f.admin, ""); r.status != 404 {
		t.Fatalf("a sealed key's shape: %d", r.status)
	}
	for _, probe := range [][2]string{{"DELETE", ""}, {"PATCH", `{"comment":"x"}`}} {
		if r := f.do(probe[0], "/v1/secrets/backup", f.admin, probe[1]); r.status != 404 {
			t.Fatalf("%s of a sealed key: %d", probe[0], r.status)
		}
	}
	for _, probe := range [][3]string{{"GET", "/v1/secrets/backup/grants", ""},
		{"PUT", "/v1/secrets/backup/grants/a", `{"principal":"role:analysts","verbs":["use"]}`},
		{"DELETE", "/v1/secrets/backup/grants/a", ""}} {
		if r := f.do(probe[0], probe[1], f.admin, probe[2]); r.status != 404 {
			t.Fatalf("%s %s on a sealed key: %d %s", probe[0], probe[1], r.status, r.body)
		}
	}
	withConsole(f)
	if r := f.do("PATCH", "/admin/v1/secrets/backup/params", f.admin, `{"set":{},"keep":["versions","next_version"]}`,
		"If-Match", `"2"`); r.status != 404 {
		t.Fatalf("the console's params on a sealed key: %d %s", r.status, r.body)
	}
	if r := f.do("PUT", "/v1/secrets/backup", f.admin, s3Secret); r.status != 422 || !strings.Contains(string(r.body), "unwrap-key import") {
		t.Fatalf("a secret over a sealed key: %d %s", r.status, r.body)
	}
	if r := f.do("PUT", "/v1/secrets/forged", f.admin, `{"type":"tresor_unwrap_key","params":{"versions":"[]"}}`); r.status != 422 ||
		r.problemType(t) != "invalid_secret" || !strings.Contains(string(r.body), "unwrap-key import") {
		t.Fatalf("a sealed key written: %d %s", r.status, r.body)
	}

	// writes: the key held, a version for every certificate, the thumbprints theirs in order, no KMS yet, no marker
	both := []string{b64(k2048), b64(k3072)}
	for name, body := range map[string]string{
		"no such key":           backupSecret("mint+unwrap://key/gone", both, nil),
		"a KMS":                 backupSecret("mint+unwrap://azkv/v/k", both, nil),
		"not a reference":       backupSecret("mint+unwrap://other", both, nil),
		"a certificate not one": backupSecret("mint+unwrap://key/backup", []string{b64(k2048), base64.StdEncoding.EncodeToString(readFile(t, "rsa4096.cer"))}, nil),
		"thumbprints reordered": backupSecret("mint+unwrap://key/backup", both, []string{k3072.Thumbprint, k2048.Thumbprint}),
		"no certificate":        `{"type":"mssql_backup_key","params":{"unwrap":"mint+unwrap://key/backup"}}`,
		"the client's marker":   `{"type":"mssql_backup_key","params":{"unwrap":"computed"}}`,
		"the marker, typed":     `{"type":"mssql_backup_key","params":{"unwrap":{"type":"VARCHAR","value":"computed"}}}`,
		"the marker, any type":  `{"type":"s3","params":{"unwrap":"computed"}}`,
		"nested in a list":      `{"type":"mssql_backup_key","params":{"keys":{"type":"VARCHAR[]","value":["mint+unwrap://key/backup"]},"certificate":"` + b64(k2048) + `"}}`,
		"a key's name":          `{"type":"mssql_backup_key","params":{"unwrap":"mint+unwrap://key/lake","certificate":"` + b64(k2048) + `"}}`,
	} {
		if r := f.do("PUT", "/v1/secrets/restore", f.admin, body); r.status != 422 || r.problemType(t) != "invalid_secret" {
			t.Fatalf("%s: %d %s", name, r.status, r.body)
		}
	}
	// the service knows no type: "computed" in another param is a value like any
	if r := f.do("PUT", "/v1/secrets/plain", f.admin, `{"type":"mssql_backup_key","params":{"comment":"computed"}}`); r.status != 201 {
		t.Fatalf("a value that reads computed: %d %s", r.status, r.body)
	}
	f.do("DELETE", "/v1/secrets/plain", f.admin, "")
	if r := f.do("PUT", "/v1/secrets/restore", f.admin, backupSecret("mint+unwrap://key/backup", both,
		[]string{strings.ToLower(k2048.Thumbprint), k3072.Thumbprint})); r.status != 201 {
		t.Fatalf("the secret: %d %s", r.status, r.body)
	}
	f.do("PUT", "/v1/secrets/restore/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)

	// the material: the operation named, not a param, not redacted; public params with use only
	m := f.do("GET", "/v1/secrets/restore", f.alice, "").json(t)
	if _, ok := m["params"].(map[string]any)["unwrap"]; ok || len(m["operations"].([]any)) != 1 || m["operations"].([]any)[0] != "unwrap" {
		t.Fatalf("the material: %v", m)
	}
	if slices.Contains(m["redact_keys"].([]any), any("unwrap")) {
		t.Fatalf("an operation redacted: %v", m["redact_keys"])
	}
	public, _ := m["public"].(map[string]any)
	if public["thumbprints"] == nil || public["certificates"] == nil || public["unwrap"] != nil {
		t.Fatalf("the material's public: %v", m["public"])
	}
	var listed []map[string]any
	_ = json.Unmarshal(f.do("GET", "/v1/secrets", f.alice, "").body, &listed)
	if len(listed) != 1 || listed[0]["public"].(map[string]any)["thumbprints"].(map[string]any)["type"] != "VARCHAR[]" {
		t.Fatalf("listed with use: %v", listed)
	}
	listed = nil
	_ = json.Unmarshal(f.do("GET", "/v1/secrets", f.admin, "").body, &listed)
	if len(listed) != 1 || listed[0]["public"] != nil {
		t.Fatalf("listed without use: %v", listed)
	}

	// the mint: each version by its thumbprint, in any case; cache_ttl the default
	for _, c := range []struct {
		v          mintVector
		thumbprint string
	}{{v2048, v2048.Thumbprint}, {v3072, strings.ToLower(v3072.Thumbprint)}} {
		r := f.do("POST", "/v1/secrets/restore/mint", f.alice, mintBodyOf("unwrap", c.v.input(t), c.thumbprint))
		if r.status != 200 || r.json(t)["value"] != c.v.value(t) || r.json(t)["cache_ttl"] != float64(300) ||
			r.header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s (thumbprint %q): %d %s", c.v.Name, c.thumbprint, r.status, r.body)
		}
	}
	// one answer for whatever does not compute
	tampered, _ := hex.DecodeString(v2048.Wrapped)
	tampered[7] ^= 1
	for name, body := range map[string]string{
		"another version's thumbprint":    mintBodyOf("unwrap", v2048.input(t), v3072.Thumbprint),
		"no thumbprint, two certificates": mintBodyOf("unwrap", v2048.input(t), ""),
		"an unknown thumbprint":           mintBodyOf("unwrap", v2048.input(t), v4096.Thumbprint),
		"not a thumbprint":                mintBodyOf("unwrap", v2048.input(t), "zz"),
		"a key not the secret's":          mintBodyOf("unwrap", v4096.input(t), v2048.Thumbprint),
		"tampered":                        mintBodyOf("unwrap", base64.StdEncoding.EncodeToString(tampered), v2048.Thumbprint),
		"not base64":                      mintBodyOf("unwrap", "%%%", ""),
		"unpadded":                        mintBodyOf("unwrap", strings.TrimRight(base64.StdEncoding.EncodeToString(make([]byte, 256)), "="), ""),
		"too large":                       mintBodyOf("unwrap", base64.StdEncoding.EncodeToString(make([]byte, 600)), ""),
		"empty":                           mintBodyOf("unwrap", "", ""),
		"not a body":                      `[1]`,
		"a context of numbers":            `{"param":"unwrap","input":"` + v2048.input(t) + `","context":{"thumbprint":1}}`,
		"no param":                        `{"input":"` + v2048.input(t) + `"}`,
		"an input not a string":           `{"param":"unwrap","input":1}`,
	} {
		r := f.do("POST", "/v1/secrets/restore/mint", f.alice, body)
		if r.status != 422 || r.problemType(t) != "invalid_input" || r.json(t)["detail"] != invalidInput {
			t.Fatalf("%s: %d %s", name, r.status, r.body)
		}
	}
	// who: no use is 403 (visible) or 404 (not); a param that is no operation 404; a sealed key 404
	if r := f.do("POST", "/v1/secrets/restore/mint", f.carol, mintBodyOf("unwrap", v2048.input(t), "")); r.status != 404 {
		t.Fatalf("invisible: %d", r.status)
	}
	if r := f.do("POST", "/v1/secrets/restore/mint", f.admin, mintBodyOf("unwrap", v2048.input(t), "")); r.status != 403 || r.problemType(t) != "no_verb" {
		t.Fatalf("no use: %d %s", r.status, r.body)
	}
	if r := f.do("POST", "/v1/secrets/restore/mint", f.alice, mintBodyOf("certificates", v2048.input(t), "")); r.status != 404 {
		t.Fatalf("not an operation: %d", r.status)
	}
	if r := f.do("POST", "/v1/secrets/backup/mint", f.admin, mintBodyOf("versions", v2048.input(t), "")); r.status != 404 {
		t.Fatalf("a sealed key minted: %d", r.status)
	}
	if r := f.do("POST", "/v1/secrets/restore/mint", "", mintBodyOf("unwrap", v2048.input(t), "")); r.status != 401 {
		t.Fatalf("unauthenticated: %d", r.status)
	}

	// the audit: who, the param, the version used, the input's hash, the context - never the input or the value
	es := events(t, buf)
	ok := find(es, audit.KindMint, "ok", "restore")
	sum := hexSHA256(t, v2048.Wrapped)
	if ok == nil || ok.Param != "unwrap" || ok.Thumbprint != v2048.Thumbprint || ok.Input != "sha256:"+sum ||
		ok.Context["thumbprint"] != v2048.Thumbprint || !strings.HasPrefix(ok.Principal, "subject:") {
		t.Fatalf("the mint's event: %+v", ok)
	}
	if bad := find(es, audit.KindMint, "invalid_input", "restore"); bad == nil || bad.Reason != "invalid_input" {
		t.Fatalf("an invalid input's event: %+v", bad)
	}
	if d := find(es, audit.KindMint, "denied", "restore"); d == nil {
		t.Fatal("a denied mint's event")
	}
	for _, v := range []mintVector{v2048, v3072} {
		for _, secret := range []string{v.input(t), v.value(t), v.Blob, v.Wrapped} {
			if strings.Contains(buf.String(), secret) || strings.Contains(f.logs.String(), secret) {
				t.Fatalf("%s: an input or a value reached the audit or the log", v.Name)
			}
		}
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
	k := sealedKey(t, f, "backup", "2048")
	f.srv.cfg.Mint.Burst, f.srv.cfg.Mint.PerSecond = 2, 1
	zero := f.srv.cfg.Mint.CacheTTLOr() * 0
	f.srv.cfg.Mint.CacheTTL = &zero
	f.do("PUT", "/v1/secrets/restore", f.admin, backupSecret("mint+unwrap://key/backup", []string{b64(k)}, nil))
	f.do("PUT", "/v1/secrets/restore/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	v := mintVectors(t)["rsa2048_aes_128"]
	for i := range 2 {
		r := f.do("POST", "/v1/secrets/restore/mint", f.alice, mintBodyOf("unwrap", v.input(t), ""))
		if _, has := r.json(t)["cache_ttl"]; r.status != 200 || has {
			t.Fatalf("mint %d: %d %s", i, r.status, r.body)
		}
	}
	r := f.do("POST", "/v1/secrets/restore/mint", f.alice, mintBodyOf("unwrap", v.input(t), ""))
	if r.status != 429 || r.problemType(t) != "rate_limited" || r.header.Get("Retry-After") != "1" {
		t.Fatalf("past the burst: %d %s %q", r.status, r.body, r.header.Get("Retry-After"))
	}
	if find(events(t, buf), audit.KindMint, "rate_limited", "restore") == nil {
		t.Fatal("a rate-limited mint's event")
	}
	// the key version's own bucket is spent too (two mints of it): a fresh limiter for the server's part
	if _, ok := f.srv.mintLimit.buckets["key\x00backup\x001"]; !ok {
		t.Fatal("no bucket for the key's version")
	}
	f.srv.mintLimit = mintLimiter{}
	f.srv.cfg.Mint.Burst = 3
	// a server for several users: one bucket, the server's - K users are not K bursts
	node := f.idp.Service(t, "duckdb-secrets", "node", "nodes")
	f.do("PUT", "/v1/secrets/restore/grants/n", f.admin, `{"principal":"role:nodes","verbs":["use"]}`)
	g, _ := f.grantFor(node, f.alice)
	g2, _ := f.grantFor(node, f.carol)
	for i, grant := range []string{g, g2} {
		if r := f.do("POST", "/v1/secrets/restore/mint", node, mintBodyOf("unwrap", v.input(t), ""), "Delegation", grant); r.status != 200 {
			t.Fatalf("under grant %d: %d %s", i, r.status, r.body)
		}
	}
	var keys []string
	for k := range f.srv.mintLimit.buckets {
		keys = append(keys, strings.ReplaceAll(k, "\x00", " "))
	}
	slices.Sort(keys)
	if len(keys) != 2 || keys[0] != "actor:"+f.idp.URL+"|client:node restore" || keys[1] != "key backup 1" {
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
	// revoked: the node's use gone, its next mint refused
	f.do("DELETE", "/v1/secrets/restore/grants/n", f.admin, "")
	if r := f.do("POST", "/v1/secrets/restore/mint", node, mintBodyOf("unwrap", v.input(t), ""), "Delegation", g); r.status != 404 && r.status != 403 {
		t.Fatalf("revoked: %d %s", r.status, r.body)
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

// the console's sealed keys: administrators only; an import adds a version, a certificate twice is a conflict;
// a key or a version in use is not deleted unless forced; nothing secret answered or logged
func TestAdminUnwrapKeys(t *testing.T) {
	f := newFixture(t, "")
	withConsole(f)
	buf := audited(f, audit.All)
	password := string(bytes.TrimSuffix(readFile(t, "pvk_password"), []byte("\n")))
	importBody := func(name, bits, password string, pemCert bool) string {
		cert := base64.StdEncoding.EncodeToString(readFile(t, "rsa"+bits+".cer"))
		if pemCert {
			cert = string(readFile(t, "rsa"+bits+".cert.pem"))
		}
		raw, _ := json.Marshal(map[string]any{"name": name, "certificate": cert,
			"key": base64.StdEncoding.EncodeToString(readFile(t, "rsa"+bits+".pvk")), "password": password})
		return string(raw)
	}
	if r := f.do("POST", "/admin/v1/unwrap-keys", f.alice, importBody("backup", "2048", password, false)); r.status != 403 {
		t.Fatalf("a user's import: %d", r.status)
	}
	if r := f.do("GET", "/admin/v1/unwrap-keys", f.alice, ""); r.status != 403 {
		t.Fatalf("a user's list: %d", r.status)
	}
	if r := f.do("POST", "/admin/v1/unwrap-keys", f.admin, importBody("backup", "2048", "wrong", false)); r.status != 422 ||
		r.json(t)["detail"] != unwrap.ErrPassword.Error() {
		t.Fatalf("a wrong password: %d %s", r.status, r.body)
	}
	r := f.do("POST", "/admin/v1/unwrap-keys", f.admin, importBody("backup", "2048", password, false))
	if r.status != 201 || r.json(t)["version"] != float64(1) || r.json(t)["created"] != true || r.json(t)["bits"] != float64(2048) {
		t.Fatalf("the import: %d %s", r.status, r.body)
	}
	if r := f.do("POST", "/admin/v1/unwrap-keys", f.admin, importBody("backup", "3072", password, true)); r.status != 201 ||
		r.json(t)["version"] != float64(2) || r.json(t)["created"] != false {
		t.Fatalf("a second version: %d %s", r.status, r.body)
	}
	if r := f.do("POST", "/admin/v1/unwrap-keys", f.admin, importBody("backup", "2048", password, false)); r.status != 409 {
		t.Fatalf("a certificate twice: %d %s", r.status, r.body)
	}
	f.do("PUT", "/v1/secrets/lake", f.admin, s3Secret)
	if r := f.do("POST", "/admin/v1/unwrap-keys", f.admin, importBody("lake", "2048", password, false)); r.status != 409 {
		t.Fatalf("over a secret: %d %s", r.status, r.body)
	}
	if r := f.do("POST", "/admin/v1/unwrap-keys", f.admin, `{"name":"x","certificate":"%%","key":"","password":"`+password+`"}`); r.status != 422 {
		t.Fatalf("a certificate not base64: %d", r.status)
	}
	cert2048 := base64.StdEncoding.EncodeToString(readFile(t, "rsa2048.cer"))
	if r := f.do("PUT", "/v1/secrets/restore", f.admin, backupSecret("mint+unwrap://key/backup", []string{cert2048}, nil)); r.status != 201 {
		t.Fatalf("the secret: %d %s", r.status, r.body)
	}

	var list []map[string]any
	_ = json.Unmarshal(f.do("GET", "/admin/v1/unwrap-keys", f.admin, "").body, &list)
	if len(list) != 1 || len(list[0]["versions"].([]any)) != 2 || list[0]["referenced_by"].([]any)[0] != "restore" {
		t.Fatalf("the list: %v", list)
	}
	versions := list[0]["versions"].([]any)
	if v := versions[1].(map[string]any); v["version"] != float64(1) || len(v["referenced_by"].([]any)) != 1 {
		t.Fatalf("version 1: %v", v)
	}
	if v := versions[0].(map[string]any); len(v["referenced_by"].([]any)) != 0 {
		t.Fatalf("version 2 is not the secret's: %v", v)
	}

	// deletes: a version in use, the key in use - conflicts naming the secret; force; the last version kept
	if r := f.do("DELETE", "/admin/v1/unwrap-keys/backup/versions/1", f.admin, ""); r.status != 409 || !strings.Contains(string(r.body), "restore") {
		t.Fatalf("a version in use: %d %s", r.status, r.body)
	}
	if r := f.do("DELETE", "/admin/v1/unwrap-keys/backup/versions/9", f.admin, ""); r.status != 404 {
		t.Fatalf("no such version: %d", r.status)
	}
	if r := f.do("DELETE", "/admin/v1/unwrap-keys/backup/versions/2", f.admin, ""); r.status != 204 {
		t.Fatalf("a version not in use: %d %s", r.status, r.body)
	}
	if r := f.do("DELETE", "/admin/v1/unwrap-keys/backup/versions/1?force=true", f.admin, ""); r.status != 409 {
		t.Fatalf("the last version: %d %s", r.status, r.body)
	}
	if r := f.do("DELETE", "/admin/v1/unwrap-keys/backup", f.admin, ""); r.status != 409 || !strings.Contains(string(r.body), "restore") {
		t.Fatalf("a key in use: %d %s", r.status, r.body)
	}
	if r := f.do("DELETE", "/admin/v1/unwrap-keys/backup", f.alice, ""); r.status != 403 {
		t.Fatalf("a user's delete: %d", r.status)
	}
	if r := f.do("DELETE", "/admin/v1/unwrap-keys/backup?force=true", f.admin, ""); r.status != 204 {
		t.Fatalf("forced: %d %s", r.status, r.body)
	}
	if r := f.do("DELETE", "/admin/v1/unwrap-keys/backup", f.admin, ""); r.status != 404 {
		t.Fatalf("gone: %d", r.status)
	}
	if r := f.do("DELETE", "/admin/v1/unwrap-keys/lake?force=true", f.admin, ""); r.status != 404 {
		t.Fatalf("a secret deleted as a key: %d", r.status)
	}

	es := events(t, buf)
	if e := find(es, audit.KindWrite, "ok", "backup"); e == nil || e.Entry != "unwrap_key" || e.Detail != "created" || e.Thumbprint == "" {
		t.Fatalf("the import's event: %+v", e)
	}
	if e := find(es, audit.KindDelete, "ok", "backup"); e == nil || e.Entry != "unwrap_key" {
		t.Fatalf("the delete's event: %+v", e)
	}
	key := base64.StdEncoding.EncodeToString(readFile(t, "rsa2048.pvk"))
	for _, secret := range []string{password, key[:40]} {
		if strings.Contains(buf.String(), secret) || strings.Contains(f.logs.String(), secret) {
			t.Fatal("a password or a key reached the audit or the log")
		}
	}
}

// what needs an operator is 500 service_error, never the caller's 422: a key deleted by force under a secret, a
// version of one of the secret's certificates gone
func TestMintServiceErrors(t *testing.T) {
	f := newFixture(t, "")
	k2048, k3072 := sealedKey(t, f, "backup", "2048"), sealedKey(t, f, "backup", "3072")
	f.do("PUT", "/v1/secrets/restore", f.admin, backupSecret("mint+unwrap://key/backup", []string{b64(k2048), b64(k3072)}, nil))
	f.do("PUT", "/v1/secrets/restore/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	v := mintVectors(t)["rsa3072_aes_256"]
	if err := unwrap.DeleteVersion(context.Background(), f.srv.store, "backup", 2, f.srv.now()); err != nil {
		t.Fatal(err)
	}
	r := f.do("POST", "/v1/secrets/restore/mint", f.alice, mintBodyOf("unwrap", v.input(t), k3072.Thumbprint))
	if r.status != 500 || r.problemType(t) != "service_error" {
		t.Fatalf("the secret's certificate, its version gone: %d %s", r.status, r.body)
	}
	if err := unwrap.Delete(context.Background(), f.srv.store, "backup"); err != nil {
		t.Fatal(err)
	}
	r = f.do("POST", "/v1/secrets/restore/mint", f.alice, mintBodyOf("unwrap", v.input(t), k3072.Thumbprint))
	if r.status != 500 || r.problemType(t) != "service_error" {
		t.Fatalf("the key gone: %d %s", r.status, r.body)
	}
}
