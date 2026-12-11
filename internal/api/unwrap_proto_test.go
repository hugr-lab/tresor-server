package api

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/hugr-lab/tresor-server/internal/audit"
	"github.com/hugr-lab/tresor-server/internal/state"
	"github.com/hugr-lab/tresor-server/internal/unwrap"
)

// tresor specs/050: a computed param of any name holds the reference to its operation, served as stored; the mint
// names the param and the operation; a typed VARCHAR is the bare string; an escaped literal that would read
// mint+unwrap:// is refused; the audit names the context's other keys, never their values
func TestMintAnyParam(t *testing.T) {
	f := newFixture(t, "")
	buf := audited(f, audit.All)
	k := syntheticKey(t, "2048")
	f.do("PUT", "/v1/secrets/backup", f.admin, keyRecord(k.PEM))
	body := func(param string, value any) string {
		raw, _ := json.Marshal(map[string]any{"type": "mssql_backup_key", "params": map[string]any{
			param: value, "certificates": map[string]any{"type": "VARCHAR[]", "value": []string{b64(k)}}}})
		return string(raw)
	}
	if r := f.do("PUT", "/v1/secrets/restore", f.admin, body("private_key", "mint+unwrap://key/backup")); r.status != 201 {
		t.Fatalf("a computed private_key: %d", r.status)
	}
	f.do("PUT", "/v1/secrets/restore/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	// a typed VARCHAR is the same reference: checked as one
	typed := map[string]any{"type": "VARCHAR", "value": "mint+unwrap://key/gone"}
	if r := f.do("PUT", "/v1/secrets/typed", f.admin, body("key", typed)); r.status != 422 ||
		!strings.Contains(r.json(t)["detail"].(string), `no tresor_unwrap_key "gone"`) {
		t.Fatalf("a typed reference to no key record: %d", r.status)
	}
	typed["value"] = "mint+unwrap://key/backup"
	if r := f.do("PUT", "/v1/secrets/typed", f.admin, body("key", typed)); r.status != 201 {
		t.Fatalf("a typed reference: %d", r.status)
	}
	f.do("PUT", "/v1/secrets/typed/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	// an escaped literal served as mint+unwrap://: the service's own syntax, refused
	if r := f.do("PUT", "/v1/secrets/escaped", f.admin, body("note", "mint++unwrap://key/backup")); r.status != 422 {
		t.Fatalf("an escaped literal: %d", r.status)
	}
	// the material: as stored, whatever the param's name
	m := f.do("GET", "/v1/secrets/restore", f.alice, "").json(t)
	if m["params"].(map[string]any)["private_key"] != "mint+unwrap://key/backup" || m["operations"] != nil {
		t.Fatal("the computed param not served as stored")
	}
	v := mintVectors(t)["rsa2048_aes_256"]
	mint := func(secret, raw string) reply {
		f.srv.mintLimit = mintLimiter{}
		return f.do("POST", "/v1/secrets/"+secret+"/mint", f.alice, raw)
	}
	req := func(param, operation string) string {
		raw, _ := json.Marshal(map[string]any{"param": param, "operation": operation, "input": v.input(t),
			"context": map[string]string{"thumbprint": v.Thumbprint, "note": "a value never audited"}})
		return string(raw)
	}
	for name, c := range map[string]struct {
		secret, body string
		status       int
	}{
		"private_key, unwrap":   {"restore", req("private_key", "unwrap"), 200},
		"a typed reference":     {"typed", req("key", "unwrap"), 200},
		"another operation":     {"restore", req("private_key", "login"), 404},
		"an unknown operation":  {"restore", req("private_key", "sign"), 404},
		"a param no operation":  {"restore", req("certificates", "unwrap"), 404},
		"no such param":         {"restore", req("unwrap", "unwrap"), 404},
		"no operation":          {"restore", req("private_key", ""), 422},
		"the operation missing": {"restore", `{"param":"private_key","input":"` + v.input(t) + `"}`, 422},
	} {
		if r := mint(c.secret, c.body); r.status != c.status {
			t.Fatalf("%s: %d", name, r.status)
		}
	}
	e := find(events(t, buf), audit.KindMint, "ok", "restore")
	if e == nil || e.Param != "private_key" || e.Context["note"] != "(not audited)" || e.Context["thumbprint"] != v.Thumbprint {
		t.Fatalf("the audit's context: %+v", e)
	}
	if strings.Contains(buf.String(), "a value never audited") {
		t.Fatal("a context value not the operation's was audited")
	}
}

// swapStore answers Get with another record than Describe saw: a secret deleted and written anew between a
// request's two reads
type swapStore struct {
	state.Store
	swapped *state.Secret
}

func (s swapStore) Get(ctx context.Context, name string) (*state.Secret, error) {
	if s.swapped != nil && s.swapped.Name == name {
		return s.swapped, nil
	}
	return s.Store.Get(ctx, name)
}

// a read and a mint judge the record as read with its material: written anew as a key record, or without the
// caller's use, between the two reads, it is not served
func TestReadRechecks(t *testing.T) {
	f := newFixture(t, "")
	k := syntheticKey(t, "2048")
	f.do("PUT", "/v1/secrets/backup", f.admin, keyRecord(k.PEM))
	if r := f.do("PUT", "/v1/secrets/restore", f.admin, backupSecret("mint+unwrap://key/backup", []string{b64(k)}, nil)); r.status != 201 {
		t.Fatalf("the secret: %d", r.status)
	}
	f.do("PUT", "/v1/secrets/restore/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	asKey := &state.Secret{Name: "restore", Type: unwrap.Type, Version: 9, RedactKeys: []string{"keys"},
		Params: map[string]json.RawMessage{"keys": json.RawMessage(`"secret-material"`)},
		Grants: []state.Grant{{ID: "a", Principal: "role:analysts", Verbs: []string{"use"}}}}
	noUse := &state.Secret{Name: "restore", Type: "mssql_backup_key", Version: 9,
		Params: map[string]json.RawMessage{"unwrap": json.RawMessage(`"mint+unwrap://key/backup"`)}}
	store := f.srv.store
	v := mintVectors(t)["rsa2048_aes_256"]
	for name, swapped := range map[string]*state.Secret{"a key record now": asKey, "no use now": noUse} {
		f.srv.store = swapStore{Store: store, swapped: swapped}
		r := f.do("GET", "/v1/secrets/restore", f.alice, "")
		if r.status != 404 && r.status != 403 || strings.Contains(string(r.body), "secret-material") {
			t.Fatalf("%s, the read: %d", name, r.status)
		}
		f.srv.mintLimit = mintLimiter{}
		if r := f.do("POST", "/v1/secrets/restore/mint", f.alice, mintBodyOf("unwrap", v.input(t), "")); r.status != 404 && r.status != 403 {
			t.Fatalf("%s, the mint: %d", name, r.status)
		}
	}
	f.srv.store = store
	if r := f.do("GET", "/v1/secrets/restore", f.alice, ""); r.status != 200 {
		t.Fatalf("as it is: %d", r.status)
	}
}

// tresor's DuckDB type sends keys as one VARCHAR: the conformance bundle - every PEM of testdata/mint, one block
// after another - loads as that many keys, and serves an OAEP and a v1.5 vector
func TestKeyRecordBundle(t *testing.T) {
	f := newFixture(t, "")
	var files []string
	for _, glob := range []string{"../../testdata/mint/*/*.key.pem"} {
		got, _ := filepath.Glob(glob)
		for _, file := range got {
			if !strings.Contains(file, "/bounds/") { // keys out of bounds, refused by design
				files = append(files, file)
			}
		}
	}
	sort.Strings(files)
	var bundle strings.Builder
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		bundle.Write(data)
	}
	keys, err := unwrap.ParseKeys(bundle.String())
	if err != nil || len(keys) != len(files) || len(files) < 9 {
		t.Fatalf("the bundle: %d keys of %d files, %v", len(keys), len(files), err)
	}
	raw, _ := json.Marshal(map[string]any{"type": unwrap.Type, "params": map[string]any{"keys": bundle.String()}})
	if r := f.do("PUT", "/v1/secrets/bundle", f.admin, string(raw)); r.status != 201 {
		t.Fatalf("the bundle as one VARCHAR: %d %s", r.status, r.brief())
	}
	oaep := syntheticKey(t, "3072")
	v15 := keyOf(t, filepath.Join(v15Data, "2022__enc_cert"))
	if r := f.do("PUT", "/v1/secrets/restore", f.admin, backupSecret("mint+unwrap://key/bundle", []string{b64(oaep), b64(v15)}, nil)); r.status != 201 {
		t.Fatalf("the secret: %d %s", r.status, r.brief())
	}
	f.do("PUT", "/v1/secrets/restore/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	vec := mintVectors(t)["rsa3072_aes_128"]
	if r := f.do("POST", "/v1/secrets/restore/mint", f.alice, mintBodyOf("unwrap", vec.input(t), vec.Thumbprint)); r.status != 200 ||
		r.json(t)["value"] != vec.value(t) {
		t.Fatalf("an OAEP vector by the bundle: %d %s", r.status, r.brief())
	}
	wrapped := readFile(t, filepath.Join(v15Data, "2022__enc_aes_128_none_ck__backup_key.wrapped.bin"))
	blob := readFile(t, filepath.Join(v15Data, "2022__enc_aes_128_none_ck__backup_key.plaintextkeyblob.bin"))
	if r := f.do("POST", "/v1/secrets/restore/mint", f.alice, mintBodyOf("unwrap", b64bytes(wrapped), v15.Thumbprint)); r.status != 200 ||
		r.json(t)["value"] != b64bytes(blob) {
		t.Fatalf("a v1.5 vector by the bundle: %d %s", r.status, r.brief())
	}
}

// tresor's protocol after specs/050: every exit of a mint is audited with its outcome (ok, invalid_input,
// rate_limited, denied, refused - unwrap_akv_test - not_found, error) and the request's operation, never the input or
// the value; the operation compares as written (lower case), the param in any case (by the secret's own name)
func TestMintAuditOutcomes(t *testing.T) {
	f := newFixture(t, "")
	buf := audited(f, audit.All)
	k := syntheticKey(t, "2048")
	f.do("PUT", "/v1/secrets/backup", f.admin, keyRecord(k.PEM))
	raw, _ := json.Marshal(map[string]any{"type": "mssql_backup_key", "params": map[string]any{
		"Private_Key": "mint+unwrap://key/backup", "certificates": map[string]any{"type": "VARCHAR[]", "value": []string{b64(k)}}}})
	if r := f.do("PUT", "/v1/secrets/restore", f.admin, string(raw)); r.status != 201 {
		t.Fatalf("the secret: %d %s", r.status, r.brief())
	}
	f.do("PUT", "/v1/secrets/restore/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	v := mintVectors(t)["rsa2048_aes_256"]
	req := func(param, operation string) string {
		raw, _ := json.Marshal(map[string]any{"param": param, "operation": operation, "input": v.input(t)})
		return string(raw)
	}
	type exit struct {
		secret, caller, body string
		status               int
		outcome, operation   string
	}
	for name, c := range map[string]exit{
		"ok, the param in another case": {"restore", f.alice, req("private_key", "unwrap"), 200, "ok", "unwrap"},
		"the body no object":            {"restore", f.alice, `[1]`, 422, "invalid_input", ""},
		"no operation":                  {"restore", f.alice, req("private_key", ""), 422, "invalid_input", ""},
		"another operation":             {"restore", f.alice, req("private_key", "sign"), 404, "not_found", "sign"},
		"the operation upper case":      {"restore", f.alice, req("private_key", "UNWRAP"), 404, "not_found", "(not an operation)"},
		"the operation mixed case":      {"restore", f.alice, req("private_key", "Unwrap"), 404, "not_found", "(not an operation)"},
		"a param no operation":          {"restore", f.alice, req("certificates", "unwrap"), 404, "not_found", "unwrap"},
		"no such param":                 {"restore", f.alice, req("nope", "unwrap"), 404, "not_found", "unwrap"},
		"invisible":                     {"restore", f.carol, req("private_key", "unwrap"), 404, "not_found", ""},
		"the key record":                {"backup", f.admin, req("keys", "unwrap"), 404, "not_found", ""},
		"no use":                        {"restore", f.admin, req("private_key", "unwrap"), 403, "denied", ""},
	} {
		buf.Reset()
		f.srv.mintLimit = mintLimiter{}
		r := f.do("POST", "/v1/secrets/"+c.secret+"/mint", c.caller, c.body)
		if r.status != c.status {
			t.Errorf("%s: %d %s", name, r.status, r.brief())
			continue
		}
		e := find(events(t, buf), audit.KindMint, c.outcome, c.secret)
		if e == nil || e.Operation != c.operation {
			t.Errorf("%s: the event %+v, want outcome %s, operation %q", name, e, c.outcome, c.operation)
			continue
		}
		if c.outcome == "ok" && e.Param != "Private_Key" {
			t.Errorf("%s: the param audited by the secret's own name: %q", name, e.Param)
		}
	}
	// the rate limit
	buf.Reset()
	f.srv.cfg.Mint.Burst, f.srv.cfg.Mint.PerSecond = 1, 1
	f.srv.mintLimit = mintLimiter{}
	f.do("POST", "/v1/secrets/restore/mint", f.alice, req("private_key", "unwrap"))
	if r := f.do("POST", "/v1/secrets/restore/mint", f.alice, req("private_key", "unwrap")); r.status != 429 {
		t.Fatalf("past the burst: %d", r.status)
	}
	if e := find(events(t, buf), audit.KindMint, "rate_limited", "restore"); e == nil || e.Operation != "unwrap" {
		t.Fatalf("a rate-limited mint's event: %+v", e)
	}
	f.srv.cfg.Mint.Burst, f.srv.cfg.Mint.PerSecond = 0, 0
	// error: the key record gone (500 service_error)
	buf.Reset()
	f.srv.mintLimit = mintLimiter{}
	f.do("DELETE", "/v1/secrets/backup", f.admin, "")
	if r := f.do("POST", "/v1/secrets/restore/mint", f.alice, req("private_key", "unwrap")); r.status != 500 {
		t.Fatalf("the key record gone: %d", r.status)
	}
	if e := find(events(t, buf), audit.KindMint, "error", "restore"); e == nil || e.Reason != "service_error" {
		t.Fatalf("an erring mint's event: %+v", e)
	}
	if strings.Contains(buf.String(), v.input(t)) || strings.Contains(buf.String(), v.value(t)) {
		t.Fatal("the audit holds the input or the value")
	}
}

// the reserved form (tresor's protocol after specs/050): a VARCHAR served beginning mint+<operation>:// (lower case)
// is a computed param - so a write may not store what would be served so without being a reference this service
// computes: an escaped literal of any operation, a typed VARCHAR too; the refusal names the param, never the value.
// Another spelling is no operation, an escape of it a literal; a string in a list is no VARCHAR a client reads so.
func TestMintReservedForm(t *testing.T) {
	f := newFixture(t, "")
	k := syntheticKey(t, "2048")
	f.do("PUT", "/v1/secrets/backup", f.admin, keyRecord(k.PEM))
	put := func(value string) reply {
		return f.do("PUT", "/v1/secrets/w", f.admin, `{"type":"other","provider":"config","params":{"note":`+value+`}}`)
	}
	for name, value := range map[string]string{
		"an escaped unwrap":       `"mint++unwrap://key/backup"`,
		"an escaped unwrap, junk": `"mint++unwrap://anything"`,
		"an escaped claim":        `"mint++claim://sub"`,
		"an escaped login":        `"mint++login://x"`,
		"an escaped op of digits": `"mint++a-b_9://x"`,
		"a typed escape":          `{"type":"VARCHAR","value":"mint++claim://sub"}`,
		"a typed escape, varchar": `{"type":" varchar ","value":"mint++unwrap://x"}`,
		"a typed verify":          `{"type":"VARCHAR","value":"mint+verify://key/k"}`, // an operation not served
		"a bare verify":           `"mint+verify://key/k"`,
		"another spelling":        `"mint+Unwrap://key/backup"`,
	} {
		r := put(value)
		if r.status != 422 || r.problemType(t) != "invalid_secret" || !strings.Contains(string(r.body), `\"note\"`) {
			t.Errorf("%s: %d %s", name, r.status, r.body)
			continue
		}
		if op := value[strings.Index(value, "mint+")+5 : strings.Index(value, "://")]; strings.Contains(string(r.body), strings.TrimLeft(op, "+")+"://") {
			t.Errorf("%s: the refusal quotes the value: %s", name, r.body)
		}
	}
	// stored as given: an escape not of the reserved form (served mint++…, mint+Claim://…, mint+x), an escape in a
	// list, a typed reference to unwrap in any case of its type
	for name, value := range map[string]string{
		"two pluses":         `"mint+++unwrap://k"`,
		"an escape, upper":   `"mint++Claim://x"`,
		"no scheme":          `"mint++x"`,
		"in a list":          `{"type":"VARCHAR[]","value":["mint++unwrap://k"]}`,
		"a typed reference":  `{"type":"varchar","value":"mint+unwrap://key/backup"}`,
		"the former marker":  `"computed"`,
		"an escaped mint+ +": `"mint++unwrap:/x"`,
	} {
		if r := put(value); r.status != 201 && r.status != 200 {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
	// a stored mint+Unwrap:// would be no computed param: unwrap.IsOperation compares the scheme as written
	if unwrap.IsOperation("x", json.RawMessage(`"mint+Unwrap://key/backup"`)) || unwrap.IsOperation("x", json.RawMessage(`"MINT+unwrap://key/backup"`)) {
		t.Fatal("another spelling is computed")
	}
	if !unwrap.IsOperation("x", json.RawMessage(`{"type":" VARCHAR","value":"mint+unwrap://key/backup"}`)) {
		t.Fatal("a typed reference is not computed")
	}
}

// two params whose names differ only in case are refused at a write (422 invalid_secret naming both): DuckDB's keys
// are case-insensitive, and a mint finds its param in any case (as tresor's reference server)
func TestParamsCaseDuplicates(t *testing.T) {
	f := newFixture(t, "")
	k := syntheticKey(t, "2048")
	f.do("PUT", "/v1/secrets/backup", f.admin, keyRecord(k.PEM))
	for name, params := range map[string]string{
		"a reference and a value": `"private_key":"mint+unwrap://key/backup","Private_Key":"x"`,
		"two values":              `"host":"a","HOST":"b"`,
		"Unicode folding":         `"k":"a","K":"b"`,
	} {
		r := f.do("PUT", "/v1/secrets/dup", f.admin, `{"type":"mssql_backup_key","provider":"config","params":{`+params+`}}`)
		if r.status != 422 || r.problemType(t) != "invalid_secret" || !strings.Contains(string(r.body), "differ only in case") {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
	if r := f.do("PUT", "/v1/secrets/dup", f.admin, `{"type":"x","provider":"config","params":{"host":"a","hosts":"b"}}`); r.status != 201 {
		t.Fatalf("distinct names: %d %s", r.status, r.body)
	}
	if a, b, ok := caseDuplicate(map[string]json.RawMessage{"Unwrap": nil, "unwrap": nil, "x": nil}); !ok || a != "Unwrap" || b != "unwrap" {
		t.Fatalf("caseDuplicate: %q %q %v", a, b, ok)
	}
}
