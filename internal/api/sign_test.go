package api

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"slices"
	"strings"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"

	"github.com/hugr-lab/tresor-server/internal/audit"
	"github.com/hugr-lab/tresor-server/internal/sign"
	"github.com/hugr-lab/tresor-server/internal/sign/signtest"
	"github.com/hugr-lab/tresor-server/internal/state"
	"github.com/hugr-lab/tresor-server/internal/vault"
	"github.com/hugr-lab/tresor-server/internal/vault/vaulttest"
)

// signSecret is a sign secret's body: its algorithm, the reference, more params.
func signSecret(alg, ref, more string) string {
	return `{"type":"release_signing","provider":"config","params":{"algorithm":"` + alg + `","sign":"` + ref + `"` + more + `}}`
}

// publicKeysOf reads the material's public_keys, as a verifier would.
func publicKeysOf(t *testing.T, f *fixture, name, token string, alg sign.Algorithm) []sign.PublicKey {
	t.Helper()
	r := f.do("GET", "/v1/secrets/"+name, token, "")
	if r.status != 200 {
		t.Fatalf("material: %s", r.brief())
	}
	var m struct {
		Params     map[string]json.RawMessage `json:"params"`
		RedactKeys []string                   `json:"redact_keys"`
		ExpiresAt  *string                    `json:"expires_at"`
	}
	if err := json.Unmarshal(r.body, &m); err != nil {
		t.Fatal(err)
	}
	keys, err := sign.PublicKeys(alg, m.Params["public_keys"])
	if err != nil || len(keys) == 0 {
		t.Fatalf("public_keys: %v %s", err, r.body)
	}
	if string(m.Params["sign"]) != `"mint+sign://generate"` && strings.Contains(string(m.Params["sign"]), "generate") {
		t.Fatalf("the reference is served as stored: %s", m.Params["sign"])
	}
	return keys
}

func mintSignBody(input []byte, key string) string {
	b := map[string]any{"param": "sign", "operation": "sign", "input": base64.StdEncoding.EncodeToString(input)}
	if key != "" {
		b["context"] = map[string]string{"key": key}
	}
	raw, _ := json.Marshal(b)
	return string(raw)
}

func hashOf(h crypto.Hash, msg []byte) []byte {
	switch h {
	case crypto.SHA256:
		s := sha256.Sum256(msg)
		return s[:]
	case crypto.SHA384:
		s := sha512.Sum384(msg)
		return s[:]
	case crypto.SHA512:
		s := sha512.Sum512(msg)
		return s[:]
	}
	return msg
}

// a key the service made in its sealed store, for every algorithm it serves there: public_keys generated (redacted,
// dynamic), the reference served as stored, a signature by alice (use) that verifies; the audit names the key
func TestSignSealed(t *testing.T) {
	f := newFixtureConfig(t, "", true, "", WithConsole(Console{UI: http.NotFoundHandler()}))
	buf := audited(f, audit.All)
	for _, name := range []string{"rsa-2048-pkcs1v15-sha256", "rsa-2048-pss-sha512", "ecdsa-p256-sha256",
		"ecdsa-p384-sha384", "ed25519", "ml-dsa-44"} {
		t.Run(name, func(t *testing.T) {
			a, _ := sign.Lookup(name)
			more := ""
			ctx := ""
			if a.Contextual() {
				more, ctx = `,"signature_context":"releases"`, "releases"
			}
			secret := "s-" + strings.ReplaceAll(name, "-", "_")
			if r := f.do("PUT", "/v1/secrets/"+secret, f.admin, signSecret(name, sign.GenerateRef, more)); r.status != 201 {
				t.Fatalf("create: %s", r.brief())
			}
			if r := f.do("PUT", "/v1/secrets/"+secret+"/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`); r.status != 200 {
				t.Fatalf("grant: %s", r.brief())
			}
			keys := publicKeysOf(t, f, secret, f.alice, a)
			if len(keys) != 1 {
				t.Fatalf("one key: %d", len(keys))
			}
			input := []byte("a release")
			if a.Prehashed() {
				input = hashOf(a.Hash, input)
			}
			r := f.do("POST", "/v1/secrets/"+secret+"/mint", f.alice, mintSignBody(input, "sha256:"+strings.ToUpper(keys[0].Fingerprint)))
			if r.status != 200 {
				t.Fatalf("sign: %s", r.brief())
			}
			sig, _ := base64.StdEncoding.DecodeString(r.json(t)["value"].(string))
			if err := sign.Verify(a, keys[0], input, sig, ctx); err != nil {
				t.Fatalf("the signature: %v", err)
			}
			// the only key: no key named is that one
			if r := f.do("POST", "/v1/secrets/"+secret+"/mint", f.alice, mintSignBody(input, "")); r.status != 200 {
				t.Fatalf("without key: %s", r.brief())
			}
		})
	}
	if !strings.Contains(buf.String(), `"algorithm":"ed25519"`) || !strings.Contains(buf.String(), `"key":"sha256:`) {
		t.Fatalf("the audit names the key and the algorithm:\n%s", buf.String())
	}
	// material: public_keys redacted, an expiry
	r := f.do("GET", "/v1/secrets/s-ed25519", f.alice, "")
	m := r.json(t)
	if m["expires_at"] == nil || !strings.Contains(string(r.body), `"public_keys"`) ||
		!strings.Contains(strings.Join(anyStrings(m["redact_keys"]), ","), "public_keys") {
		t.Fatalf("dynamic material: %s", r.body)
	}
	if strings.Contains(string(r.body), "tresor/") || strings.Contains(string(r.body), "private") {
		t.Fatalf("the made key served: %s", r.body)
	}
	// the console's view of the secret shows no private half either
	if r := f.do("GET", "/admin/v1/secrets/s-ed25519/shape?values=1", f.admin, ""); r.status != 200 || strings.Contains(string(r.body), "tresor/") ||
		strings.Contains(string(r.body), "private") || strings.Contains(string(r.body), `\u0000`) {
		t.Fatalf("the console: %s", r.brief())
	}
}

func anyStrings(v any) []string {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, x := range list {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}

// the write's refusals (tresor specs/060), and a replace's rules over a key the service made
func TestSignWrites(t *testing.T) {
	f := newFixtureConfig(t, "", true, "", WithConsole(Console{UI: http.NotFoundHandler()}))
	for name, body := range map[string]string{
		"no algorithm":            `{"type":"x","params":{"sign":"mint+sign://generate"}}`,
		"an algorithm not served": signSecret("slh-dsa-sha2-128s", sign.GenerateRef, ""),
		"an unsized rsa":          signSecret("rsa-pkcs1v15-sha256", sign.GenerateRef, ""),
		"public_keys beside":      signSecret("ed25519", sign.GenerateRef, `,"public_keys":{"type":"VARCHAR[]","value":["AAAA"]}`),
		"a rotation, sealed":      signSecret("ed25519", sign.GenerateRef, `,"rotation_period":"90d"`),
		"a context not ML-DSA":    signSecret("ed25519", sign.GenerateRef, `,"signature_context":"x"`),
		"two references":          signSecret("ed25519", sign.GenerateRef, `,"other":"mint+sign://generate"`),
		"keys made outside, none": signSecret("ed25519", "mint+sign://key/nothing", ""),
		"a Transit key unadmitted": signSecret("ed25519", "mint+sign://transit/transit/k",
			`,"public_keys":{"type":"VARCHAR[]","value":["MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE="]}`),
		"a hidden name":   `{"type":"x","params":{"\u0000tresor/sign":"x"}}`,
		"in a key record": `{"type":"tresor_signing_key","params":{"keys":"x","sign":"mint+sign://generate"}}`,
	} {
		if r := f.do("PUT", "/v1/secrets/w", f.admin, body); r.status != 422 {
			t.Errorf("%s: %s", name, r.brief())
		}
	}
	if r := f.do("PUT", "/v1/secrets/k", f.admin, signSecret("ecdsa-p256-sha256", sign.GenerateRef, "")); r.status != 201 {
		t.Fatal(r.brief())
	}
	f.do("PUT", "/v1/secrets/k/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	a, _ := sign.Lookup("ecdsa-p256-sha256")
	first := publicKeysOf(t, f, "k", f.alice, a)[0].Fingerprint
	// a create that finds it makes none; a replace keeps the key
	if r := f.do("PUT", "/v1/secrets/k", f.admin, signSecret("ecdsa-p256-sha256", sign.GenerateRef, ""), "If-None-Match", "*"); r.status != 412 {
		t.Fatalf("create-if-absent: %s", r.brief())
	}
	if r := f.do("PUT", "/v1/secrets/k", f.admin, signSecret("ecdsa-p256-sha256", sign.GenerateRef, `,"note":"x"`)); r.status != 200 {
		t.Fatalf("replace: %s", r.brief())
	}
	if got := publicKeysOf(t, f, "k", f.alice, a)[0].Fingerprint; got != first {
		t.Fatal("a replace made another key")
	}
	for name, body := range map[string]string{
		"another algorithm": signSecret("ed25519", sign.GenerateRef, ""),
		"drops generate":    `{"type":"release_signing","params":{"algorithm":"ecdsa-p256-sha256"}}`,
		"keys made outside": signSecret("ecdsa-p256-sha256", "mint+sign://key/r", `,"public_keys":{"type":"VARCHAR[]","value":["AAAA"]}`),
		"public_keys":       signSecret("ecdsa-p256-sha256", sign.GenerateRef, `,"public_keys":{"type":"VARCHAR[]","value":["AAAA"]}`),
	} {
		if r := f.do("PUT", "/v1/secrets/k", f.admin, body); r.status != 422 {
			t.Errorf("replace, %s: %s", name, r.brief())
		}
	}
	if got := publicKeysOf(t, f, "k", f.alice, a)[0].Fingerprint; got != first {
		t.Fatal("a refused replace changed the key")
	}
	// a console edit keeps what it signs with
	if r := f.do("PATCH", "/admin/v1/secrets/k/params", f.admin, `{"set":{"algorithm":"ed25519"},"keep":["sign"]}`, "If-Match", `"3"`); r.status != 422 {
		t.Errorf("an edit of the algorithm: %s", r.brief())
	}
	// generate over a secret with no mint+sign:// makes a key
	f.do("PUT", "/v1/secrets/plain", f.admin, `{"type":"release_signing","params":{"note":"x"}}`)
	if r := f.do("PUT", "/v1/secrets/plain", f.admin, signSecret("ed25519", sign.GenerateRef, "")); r.status != 200 {
		t.Fatalf("generate over a plain secret: %s", r.brief())
	}
	// deleted: gone with its key; made again, another key
	if r := f.do("DELETE", "/v1/secrets/k", f.admin, ""); r.status != 204 {
		t.Fatal(r.brief())
	}
	f.do("PUT", "/v1/secrets/k", f.admin, signSecret("ecdsa-p256-sha256", sign.GenerateRef, ""))
	f.do("PUT", "/v1/secrets/k/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	if got := publicKeysOf(t, f, "k", f.alice, a)[0].Fingerprint; got == first {
		t.Fatal("a secret made again kept the deleted key")
	}
}

// the mint's refusals: one invalid_input for the input and the key, use required
func TestSignMintRefusals(t *testing.T) {
	f := newFixture(t, "")
	f.do("PUT", "/v1/secrets/k", f.admin, signSecret("ecdsa-p256-sha256", sign.GenerateRef, ""))
	f.do("PUT", "/v1/secrets/k/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	d := hashOf(crypto.SHA256, []byte("x"))
	for name, body := range map[string]string{
		"a digest's size":     mintSignBody(d[:31], ""),
		"an unknown key":      mintSignBody(d, strings.Repeat("ab", 32)),
		"a key not hex":       mintSignBody(d, "nope"),
		"not base64":          `{"param":"sign","operation":"sign","input":"%%%"}`,
		"a message for ECDSA": mintSignBody([]byte("a message, not its digest"), ""),
	} {
		r := f.do("POST", "/v1/secrets/k/mint", f.alice, body)
		if r.status != 422 || r.problemType(t) != "invalid_input" {
			t.Errorf("%s: %s", name, r.brief())
		}
	}
	if r := f.do("POST", "/v1/secrets/k/mint", f.carol, mintSignBody(d, "")); r.status != 404 && r.status != 403 {
		t.Fatalf("no use: %s", r.brief())
	}
	if r := f.do("POST", "/v1/secrets/k/mint", f.alice, `{"param":"sign","operation":"unwrap","input":"AAAA"}`); r.status != 404 {
		t.Fatalf("another operation: %s", r.brief())
	}
}

// a key made outside, in a key record (never served, granted to no one): public_keys as written; a listed key the
// record does not hold fails closed (500), never signs
func TestSignKeyRecord(t *testing.T) {
	f := newFixture(t, "")
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p8, _ := x509.MarshalPKCS8PrivateKey(k)
	pemText, _ := json.Marshal(string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p8})))
	if r := f.do("PUT", "/v1/secrets/rec", f.admin, `{"type":"tresor_signing_key","params":{"keys":`+string(pemText)+`}}`); r.status != 201 {
		t.Fatal(r.brief())
	}
	if r := f.do("GET", "/v1/secrets/rec", f.admin, ""); r.status != 404 {
		t.Fatalf("a key record is served: %s", r.brief())
	}
	if r := f.do("PUT", "/v1/secrets/rec/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`); r.status != 422 {
		t.Fatalf("a key record granted: %s", r.brief())
	}
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherDER, _ := x509.MarshalPKIXPublicKey(&other.PublicKey)
	list, _ := json.Marshal(map[string]any{"type": "VARCHAR[]", "value": []string{
		base64.StdEncoding.EncodeToString(der), base64.StdEncoding.EncodeToString(otherDER)}})
	if r := f.do("PUT", "/v1/secrets/s", f.admin, signSecret("ecdsa-p256-sha256", "mint+sign://key/rec", `,"public_keys":`+string(list))); r.status != 201 {
		t.Fatal(r.brief())
	}
	f.do("PUT", "/v1/secrets/s/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	a, _ := sign.Lookup("ecdsa-p256-sha256")
	d := hashOf(crypto.SHA256, []byte("x"))
	// two keys listed: the key is required
	if r := f.do("POST", "/v1/secrets/s/mint", f.alice, mintSignBody(d, "")); r.status != 422 {
		t.Fatalf("no key named of two: %s", r.brief())
	}
	r := f.do("POST", "/v1/secrets/s/mint", f.alice, mintSignBody(d, sign.Fingerprint(der)))
	if r.status != 200 {
		t.Fatal(r.brief())
	}
	sig, _ := base64.StdEncoding.DecodeString(r.json(t)["value"].(string))
	pub, _ := sign.ParsePublic(a, der)
	if err := sign.Verify(a, pub, d, sig, ""); err != nil {
		t.Fatal(err)
	}
	if r := f.do("POST", "/v1/secrets/s/mint", f.alice, mintSignBody(d, sign.Fingerprint(otherDER))); r.status != 500 {
		t.Fatalf("a listed key not held: %s", r.brief())
	}
}

// a key the service made in Transit (OpenBao and Vault): made non-exportable with its rotation; public_keys its
// versions, a rotation in Transit shown and signed with by the version named; deleting the secret deletes the key
func TestSignTransit(t *testing.T) {
	for _, s := range vaulttest.Servers(t) {
		t.Run(s.Name, func(t *testing.T) {
			mount := s.Mount(t, "transit")
			c, err := vault.New(vault.Config{Address: s.Address, Auth: vault.Auth{Method: "token_file", TokenFile: s.TokenFile(t)}})
			if err != nil {
				t.Fatal(err)
			}
			f := newFixtureConfig(t, "", true, `vault: {address: `+s.Address+`, auth: {method: token_file, token_file: `+s.TokenFile(t)+`}}
sign: {keys: transit, transit: {mount: `+mount+`}}
`, WithSignTransit(c))
			if r := f.do("PUT", "/v1/secrets/t", f.admin, signSecret("rsa-2048-pss-sha256", sign.GenerateRef, `,"rotation_period":"30d"`)); r.status != 201 {
				t.Fatal(r.brief())
			}
			f.do("PUT", "/v1/secrets/t/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
			a, _ := sign.Lookup("rsa-2048-pss-sha256")
			keys := publicKeysOf(t, f, "t", f.alice, a)
			var list struct {
				Data struct {
					Keys []string `json:"keys"`
				} `json:"data"`
			}
			transitKeys := func() []string {
				req, _ := http.NewRequest("LIST", s.Address+"/v1/"+mount+"/keys", nil)
				req.Header.Set("X-Vault-Token", s.Token)
				res, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer res.Body.Close()
				if res.StatusCode == 404 { // no key: Vault's empty list
					return nil
				}
				var out struct {
					Data struct {
						Keys []string `json:"keys"`
					} `json:"data"`
				}
				_ = json.NewDecoder(res.Body).Decode(&out)
				return out.Data.Keys
			}
			list.Data.Keys = transitKeys()
			if len(list.Data.Keys) != 1 || !strings.HasPrefix(list.Data.Keys[0], "tresor-sign-") {
				t.Fatalf("Transit's keys: %v", list.Data.Keys)
			}
			key := list.Data.Keys[0]
			var cfg struct {
				Data struct {
					Period     int64 `json:"auto_rotate_period"`
					Exportable bool  `json:"exportable"`
				} `json:"data"`
			}
			s.Call(t, "GET", mount+"/keys/"+key, nil, &cfg)
			if cfg.Data.Period != 30*24*3600 || cfg.Data.Exportable {
				t.Fatalf("the key's config: %+v", cfg.Data)
			}
			d := hashOf(crypto.SHA256, []byte("x"))
			// rotated in Transit: the new version signs when named (read again on a miss), the old still does
			s.Call(t, "POST", mount+"/keys/"+key+"/rotate", nil, nil)
			f.srv.signLists.forget("made/transit:")
			after := publicKeysOf(t, f, "t", f.alice, a)
			if len(after) != 2 || after[0].Fingerprint != keys[0].Fingerprint {
				t.Fatalf("after the rotation: %d keys", len(after))
			}
			for _, k := range after {
				r := f.do("POST", "/v1/secrets/t/mint", f.alice, mintSignBody(d, k.Fingerprint))
				if r.status != 200 {
					t.Fatalf("version %s: %s", k.Fingerprint[:8], r.brief())
				}
				sig, _ := base64.StdEncoding.DecodeString(r.json(t)["value"].(string))
				if err := sign.Verify(a, k, d, sig, ""); err != nil {
					t.Fatal(err)
				}
			}
			// two live versions: the key is required
			if r := f.do("POST", "/v1/secrets/t/mint", f.alice, mintSignBody(d, "")); r.status != 422 {
				t.Fatalf("no key named: %s", r.brief())
			}
			// a replace that drops the rotation turns it off in Transit
			if r := f.do("PUT", "/v1/secrets/t", f.admin, signSecret("rsa-2048-pss-sha256", sign.GenerateRef, "")); r.status != 200 {
				t.Fatal(r.brief())
			}
			s.Call(t, "GET", mount+"/keys/"+key, nil, &cfg)
			if cfg.Data.Period != 0 {
				t.Fatalf("rotation after the replace: %d", cfg.Data.Period)
			}
			// ML-DSA: community Vault and OpenBao make none - 422, and no key left
			if r := f.do("PUT", "/v1/secrets/pq", f.admin, signSecret("ml-dsa-65", sign.GenerateRef, "")); r.status != 422 {
				t.Fatalf("ml-dsa in Transit: %s", r.brief())
			}
			// deleted: the key goes from Transit
			if r := f.do("DELETE", "/v1/secrets/t", f.admin, ""); r.status != 204 {
				t.Fatal(r.brief())
			}
			if left := transitKeys(); len(left) != 0 {
				t.Fatalf("left in Transit: %v", left)
			}
			// a create that is not stored leaves no key (a create under If-Match on a missing name: 412)
			if r := f.do("PUT", "/v1/secrets/gone", f.admin, signSecret("ed25519", sign.GenerateRef, ""), "If-Match", `"7"`); r.status != 412 {
				t.Fatalf("a create that is not stored: %s", r.brief())
			}
			if left := transitKeys(); len(left) != 0 {
				t.Fatalf("a key left by a write not stored: %v", left)
			}
		})
	}
}

// the console's Keys view: every sign secret, where its keys are, their public halves - never a private one; for
// administrators only
func TestSignConsoleView(t *testing.T) {
	f := newFixtureConfig(t, "", true, "", WithConsole(Console{UI: http.NotFoundHandler()}))
	f.do("PUT", "/v1/secrets/made", f.admin, signSecret("ed25519", sign.GenerateRef, ""))
	f.do("PUT", "/v1/secrets/plain", f.admin, `{"type":"x","params":{"note":"y"}}`)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p8, _ := x509.MarshalPKCS8PrivateKey(k)
	pemText, _ := json.Marshal(string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p8})))
	f.do("PUT", "/v1/secrets/rec", f.admin, `{"type":"tresor_signing_key","params":{"keys":`+string(pemText)+`}}`)
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	list, _ := json.Marshal(map[string]any{"type": "VARCHAR[]", "value": []string{base64.StdEncoding.EncodeToString(der)}})
	if r := f.do("PUT", "/v1/secrets/outside", f.admin, signSecret("ecdsa-p256-sha256", "mint+sign://key/rec", `,"public_keys":`+string(list))); r.status != 201 {
		t.Fatal(r.brief())
	}
	r := f.do("GET", "/admin/v1/signing", f.admin, "")
	if r.status != 200 {
		t.Fatal(r.brief())
	}
	var view struct {
		Secrets []signingView `json:"secrets"`
	}
	if err := json.Unmarshal(r.body, &view); err != nil {
		t.Fatal(err)
	}
	if len(view.Secrets) != 2 || view.Secrets[0].Name != "made" || view.Secrets[0].Store != "sealed" ||
		len(view.Secrets[0].Keys) != 1 || view.Secrets[1].Store != "record" || view.Secrets[1].Where != "rec" ||
		view.Secrets[1].Keys[0].Held == nil || !*view.Secrets[1].Keys[0].Held {
		t.Fatalf("%s", r.body)
	}
	if strings.Contains(string(r.body), "PRIVATE") || strings.Contains(string(r.body), "private") {
		t.Fatal("a private half in the view")
	}
	if r := f.do("GET", "/admin/v1/signing", f.alice, ""); r.status != 403 {
		t.Fatalf("not an administrator: %s", r.brief())
	}
}

// review findings, in the sealed store: a caller who may not write spends nothing and learns nothing; a comment
// keeps the key; a generate secret with no key is 500, never public_keys empty; the guard keeps the key a
// concurrent create made
func TestSignReviewSealed(t *testing.T) {
	f := newFixture(t, "")
	// carol (no verbs) and alice (use): 403 before any key is made or any record read - the same answer as for a
	// name that does not exist
	for name, token := range map[string]string{"carol": f.carol, "alice": f.alice} {
		r := f.do("PUT", "/v1/secrets/new", token, signSecret("rsa-4096-pss-sha512", sign.GenerateRef, ""))
		if r.status != 403 {
			t.Fatalf("%s: %s", name, r.brief())
		}
	}
	f.do("PUT", "/v1/secrets/x", f.admin, `{"type":"plain","params":{"note":"y"}}`)
	missing := f.do("PUT", "/v1/secrets/absent", f.carol, signSecret("ed25519", "mint+sign://key/x", `,"public_keys":{"type":"VARCHAR[]","value":["AAAA"]}`))
	present := f.do("PUT", "/v1/secrets/x", f.carol, signSecret("ed25519", "mint+sign://key/x", `,"public_keys":{"type":"VARCHAR[]","value":["AAAA"]}`))
	if missing.status != 403 || present.status != 403 || string(missing.body) != strings.ReplaceAll(string(present.body), `\"x\"`, `\"absent\"`) {
		t.Fatalf("an existence oracle: %s / %s", missing.body, present.body)
	}
	// a comment, a grant: the key stays
	f.do("PUT", "/v1/secrets/k", f.admin, signSecret("ed25519", sign.GenerateRef, ""))
	f.do("PUT", "/v1/secrets/k/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	a, _ := sign.Lookup("ed25519")
	first := publicKeysOf(t, f, "k", f.alice, a)[0].Fingerprint
	if r := f.do("PATCH", "/v1/secrets/k", f.admin, `{"comment":"release key"}`); r.status != 200 {
		t.Fatal(r.brief())
	}
	if got := publicKeysOf(t, f, "k", f.alice, a)[0].Fingerprint; got != first {
		t.Fatal("a comment changed the key")
	}
	// signature params plain only
	if r := f.do("PUT", "/v1/secrets/ctx", f.admin, signSecret("ml-dsa-44", sign.GenerateRef, `,"signature_context":"mint+claim://sub"`)); r.status != 422 {
		t.Fatalf("a generated context: %s", r.brief())
	}
	// a generate secret holding no key (a row as no write of this service leaves it): 500, never an empty list
	if _, err := f.srv.store.Update(context.Background(), "keyless", func(*state.Secret) (*state.Secret, error) {
		return &state.Secret{Name: "keyless", Type: "release_signing", Version: 1, Dynamic: true,
			Params: map[string]json.RawMessage{"algorithm": json.RawMessage(`"ed25519"`), "sign": json.RawMessage(`"mint+sign://generate"`)},
			Grants: []state.Grant{{ID: "a", Principal: "role:analysts", Verbs: []string{"use"}}}}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if r := f.do("GET", "/v1/secrets/keyless", f.alice, ""); r.status != 500 {
		t.Fatalf("material of a keyless generate: %s", r.brief())
	}
	// a replace with generate over it makes a key (no key: never taken for keys made outside)
	if r := f.do("PUT", "/v1/secrets/keyless", f.admin, signSecret("ed25519", sign.GenerateRef, "")); r.status != 200 {
		t.Fatalf("generate over a keyless secret: %s", r.brief())
	}
	// the guard: a key made by another write since - an unconditional write keeps it, a conditional one 412
	theirs := sign.Made{Store: "sealed", Private: []byte{1}}
	mine := sign.Made{Store: "sealed", Private: []byte{2}}
	plan := &signPlan{param: "sign", alg: a, generate: true}
	current := &state.Secret{Params: map[string]json.RawMessage{"algorithm": json.RawMessage(`"ed25519"`),
		"sign": json.RawMessage(`"mint+sign://generate"`)}, Hidden: theirs.Hidden()}
	next := &state.Secret{Hidden: mine.Hidden()}
	if err := (&signWrite{plan: plan, made: &mine}).guard(current, next); err != nil {
		t.Fatal(err)
	}
	if m, _ := sign.MadeOf(next.Hidden); string(m.Private) != string(theirs.Private) {
		t.Fatal("an unconditional write did not keep the key made since")
	}
	if err := (&signWrite{plan: plan, made: &mine, ifNoneMatch: "*"}).guard(current, &state.Secret{}); err != errPrecondition {
		t.Fatalf("a conditional write: %v", err)
	}
	// no key in hand (a create-if-absent that found the secret, gone since): 412, never a secret with no key
	if err := (&signWrite{plan: plan}).guard(nil, &state.Secret{}); err != errPrecondition {
		t.Fatalf("no key in hand: %v", err)
	}
}

// review findings in Transit: a refused write leaves the key's rotation and makes no key; a key made outside is
// signed with by fingerprint within the allowlist as configured now; without the connection, 500 - never a panic
func TestSignReviewTransit(t *testing.T) {
	for _, s := range vaulttest.Servers(t) {
		t.Run(s.Name, func(t *testing.T) {
			mount := s.Mount(t, "transit")
			c, err := vault.New(vault.Config{Address: s.Address, Auth: vault.Auth{Method: "token_file", TokenFile: s.TokenFile(t)}})
			if err != nil {
				t.Fatal(err)
			}
			f := newFixtureConfig(t, "", true, `vault: {address: `+s.Address+`, auth: {method: token_file, token_file: `+s.TokenFile(t)+`}}
sign: {keys: transit, transit: {mount: `+mount+`, allow: [{mount: `+mount+`, prefixes: [ops-]}]}}
`, WithSignTransit(c))
			keyCount := func() int {
				req, _ := http.NewRequest("LIST", s.Address+"/v1/"+mount+"/keys", nil)
				req.Header.Set("X-Vault-Token", s.Token)
				res, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer res.Body.Close()
				var out struct {
					Data struct {
						Keys []string `json:"keys"`
					} `json:"data"`
				}
				_ = json.NewDecoder(res.Body).Decode(&out)
				return len(out.Data.Keys)
			}
			period := func(key string) int64 {
				var cfg struct {
					Data struct {
						Period int64 `json:"auto_rotate_period"`
					} `json:"data"`
				}
				s.Call(t, "GET", mount+"/keys/"+key, nil, &cfg)
				return cfg.Data.Period
			}
			// no verbs, or use only: no key made, no rotation touched
			if r := f.do("PUT", "/v1/secrets/new", f.carol, signSecret("ed25519", sign.GenerateRef, "")); r.status != 403 || keyCount() != 0 {
				t.Fatalf("carol's create: %s, %d keys", r.brief(), keyCount())
			}
			f.do("PUT", "/v1/secrets/t", f.admin, signSecret("ecdsa-p256-sha256", sign.GenerateRef, `,"rotation_period":"30d"`))
			f.do("PUT", "/v1/secrets/t/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
			var list struct {
				Data struct {
					Keys []string `json:"keys"`
				} `json:"data"`
			}
			s.Call(t, "LIST", mount+"/keys", nil, &list)
			made := list.Data.Keys[0]
			for name, token := range map[string]string{"carol": f.carol, "alice": f.alice} {
				if r := f.do("PUT", "/v1/secrets/t", token, signSecret("ecdsa-p256-sha256", sign.GenerateRef, `,"rotation_period":"1h"`)); r.status != 403 {
					t.Fatalf("%s: %s", name, r.brief())
				}
			}
			// an administrator's replace refused (another algorithm), or stale (If-Match): the rotation stays
			if r := f.do("PUT", "/v1/secrets/t", f.admin, signSecret("ed25519", sign.GenerateRef, `,"rotation_period":"2h"`)); r.status != 422 {
				t.Fatal(r.brief())
			}
			if r := f.do("PUT", "/v1/secrets/t", f.admin, signSecret("ecdsa-p256-sha256", sign.GenerateRef, `,"rotation_period":"2h"`), "If-Match", `"1"`); r.status != 412 {
				t.Fatal(r.brief())
			}
			if p := period(made); p != 30*24*3600 {
				t.Fatalf("the rotation after refused writes: %d", p)
			}
			// a key made outside, within sign.transit.allow; the service's own prefix never
			s.Call(t, "POST", mount+"/keys/ops-release", map[string]any{"type": "ecdsa-p256"}, nil)
			a, _ := sign.Lookup("ecdsa-p256-sha256")
			vs, err := sign.Transit{V: c, Mount: mount}.Versions(context.Background(), "ops-release", a)
			if err != nil {
				t.Fatal(err)
			}
			one, _ := json.Marshal(map[string]any{"type": "VARCHAR[]", "value": []string{base64.StdEncoding.EncodeToString(vs[0].Public.DER)}})
			if r := f.do("PUT", "/v1/secrets/own", f.admin, signSecret("ecdsa-p256-sha256", "mint+sign://transit/"+mount+"/"+made, `,"public_keys":`+string(one))); r.status != 422 {
				t.Fatalf("a reference to a key the service made: %s", r.brief())
			}
			if r := f.do("PUT", "/v1/secrets/o", f.admin, signSecret("ecdsa-p256-sha256", "mint+sign://transit/"+mount+"/ops-release", `,"public_keys":`+string(one))); r.status != 201 {
				t.Fatal(r.brief())
			}
			f.do("PUT", "/v1/secrets/o/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
			d := hashOf(crypto.SHA256, []byte("x"))
			r := f.do("POST", "/v1/secrets/o/mint", f.alice, mintSignBody(d, vs[0].Public.Fingerprint))
			if r.status != 200 {
				t.Fatal(r.brief())
			}
			sig, _ := base64.StdEncoding.DecodeString(r.json(t)["value"].(string))
			if err := sign.Verify(a, vs[0].Public, d, sig, ""); err != nil {
				t.Fatal(err)
			}
			// the allowlist narrowed: never resolved outside it
			f.srv.cfg.Sign.Transit.Allow = nil
			if r := f.do("POST", "/v1/secrets/o/mint", f.alice, mintSignBody(d, vs[0].Public.Fingerprint)); r.status != 500 {
				t.Fatalf("outside the allowlist now: %s", r.brief())
			}
			// the connection gone: 500 on a read and a mint; a delete answers, and says the key is left
			f.srv.signVault = nil
			if r := f.do("GET", "/v1/secrets/t", f.alice, ""); r.status != 500 {
				t.Fatalf("material without Transit: %s", r.brief())
			}
			if r := f.do("POST", "/v1/secrets/t/mint", f.alice, mintSignBody(d, "")); r.status != 500 {
				t.Fatalf("a mint without Transit: %s", r.brief())
			}
			if r := f.do("DELETE", "/v1/secrets/t", f.admin, ""); r.status != 204 || !strings.Contains(f.logs.String(), made) {
				t.Fatalf("a delete without Transit: %s\n%s", r.brief(), f.logs)
			}
		})
	}
}

// spec 046, Azure Key Vault: a key made in the vault given whole (non-exportable, its rotation policy), its versions
// as public_keys, signed by the version named, deleted and purged with the secret; a key made outside within the
// source's allowlist; the made vault never a reference's; what Key Vault has not, 422 and no key left
func TestSignAzKV(t *testing.T) {
	made := signtest.NewVault(t)
	corp := signtest.NewVault(t)
	f := newFixtureConfig(t, "", true, `sign: {keys: azkv, azkv: {vault: tresor-sign}}
`, WithSignMaker("azkv", sign.AzKVMaker{Ops: made.Ops()}),
		WithSignSource("azkv", sign.AzKVSource{Ops: func(string) (sign.AzKVOps, error) { return corp.Ops(), nil },
			Allow: []sign.AzKVAllow{{Vault: "corp-kv", Keys: []string{"k"}}}, Made: "tresor-sign"}))
	if r := f.do("PUT", "/v1/secrets/az", f.admin, signSecret("ecdsa-p256-sha256", sign.GenerateRef, `,"rotation_period":"90d"`)); r.status != 201 {
		t.Fatal(r.brief())
	}
	f.do("PUT", "/v1/secrets/az/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	names := made.Names()
	if len(names) != 1 || !strings.Contains(string(made.Policies[names[0]]), "P90D") {
		t.Fatalf("the vault's keys: %v %s", names, made.Policies)
	}
	a, _ := sign.Lookup("ecdsa-p256-sha256")
	keys := publicKeysOf(t, f, "az", f.alice, a)
	d := hashOf(crypto.SHA256, []byte("x"))
	r := f.do("POST", "/v1/secrets/az/mint", f.alice, mintSignBody(d, keys[0].Fingerprint))
	if r.status != 200 {
		t.Fatal(r.brief())
	}
	sig, _ := base64.StdEncoding.DecodeString(r.json(t)["value"].(string))
	if err := sign.Verify(a, keys[0], d, sig, ""); err != nil {
		t.Fatal(err)
	}
	// rotated by the vault: a second version, signed with when named
	made.Rotate(names[0])
	f.srv.signLists.forget("made/azkv:" + names[0] + "#")
	after := publicKeysOf(t, f, "az", f.alice, a)
	if len(after) != 2 {
		t.Fatalf("after the vault's rotation: %d", len(after))
	}
	if r := f.do("POST", "/v1/secrets/az/mint", f.alice, mintSignBody(d, after[1].Fingerprint)); r.status != 200 {
		t.Fatal(r.brief())
	}
	// what Key Vault has not, or a rotation it refuses: 422, no key left
	for name, body := range map[string]string{
		"ed25519":       signSecret("ed25519", sign.GenerateRef, ""),
		"a context":     signSecret("ml-dsa-44", sign.GenerateRef, `,"signature_context":"x"`),
		"every 6 days":  signSecret("ecdsa-p256-sha256", sign.GenerateRef, `,"rotation_period":"6d"`),
		"every 2 hours": signSecret("ecdsa-p256-sha256", sign.GenerateRef, `,"rotation_period":"2h"`),
	} {
		if r := f.do("PUT", "/v1/secrets/no", f.admin, body); r.status != 422 {
			t.Errorf("%s: %s", name, r.brief())
		}
	}
	if n := len(made.Names()); n != 1 {
		t.Fatalf("keys left by refused writes: %d", n)
	}
	// deleted: the key deleted and purged
	if r := f.do("DELETE", "/v1/secrets/az", f.admin, ""); r.status != 204 || len(made.Names()) != 0 || len(made.Deleted) != 0 {
		t.Fatalf("delete: %s %v %v", r.brief(), made.Names(), made.Deleted)
	}
	// a key made outside, in a vault of the source's allowlist
	outside, err := sign.AzKVMaker{Ops: corp.Ops()}.Make(context.Background(), a, "")
	if err != nil {
		t.Fatal(err)
	}
	vs, _ := sign.AzKVMaker{Ops: corp.Ops()}.Versions(context.Background(), outside, a)
	one, _ := json.Marshal(map[string]any{"type": "VARCHAR[]", "value": []string{base64.StdEncoding.EncodeToString(vs[0].Public.DER)}})
	if r := f.do("PUT", "/v1/secrets/attached", f.admin, signSecret("ecdsa-p256-sha256", "mint+sign://azkv/corp-kv/"+outside, `,"public_keys":`+string(one))); r.status != 201 {
		t.Fatal(r.brief())
	}
	f.do("PUT", "/v1/secrets/attached/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	r = f.do("POST", "/v1/secrets/attached/mint", f.alice, mintSignBody(d, ""))
	if r.status != 200 {
		t.Fatal(r.brief())
	}
	sig, _ = base64.StdEncoding.DecodeString(r.json(t)["value"].(string))
	if err := sign.Verify(a, vs[0].Public, d, sig, ""); err != nil {
		t.Fatal(err)
	}
	for name, ref := range map[string]string{"the made vault": "mint+sign://azkv/tresor-sign/k1", "outside the allowlist": "mint+sign://azkv/corp-kv/release",
		"no such source": "mint+sign://azkv-eu/corp-kv/k1"} {
		if r := f.do("PUT", "/v1/secrets/bad", f.admin, signSecret("ecdsa-p256-sha256", ref, `,"public_keys":`+string(one))); r.status != 422 {
			t.Errorf("%s: %s", name, r.brief())
		}
	}
	// the vault refusing the service: 403 mint_refused
	corp.Fail = 403
	f.srv.signLists.forget("ref/azkv:corp-kv/" + outside + "#")
	if r := f.do("POST", "/v1/secrets/attached/mint", f.alice, mintSignBody(d, "")); r.status != 403 || r.problemType(t) != "mint_refused" {
		t.Fatalf("refused: %s", r.brief())
	}
}

// spec 046, AWS KMS: a key made with the service's tag, its one key pair as public_keys, ML-DSA past 4096 bytes by its
// external μ, Ed25519 past them the one invalid_input; no rotation; deleted as KMS allows (pending 7 days); a key made
// outside within the allowlist, never a made one
func TestSignAWS(t *testing.T) {
	k := signtest.NewKMS(t)
	f := newFixtureConfig(t, "", true, `sign: {keys: aws, aws: {region: eu-central-1}}
`, WithSignMaker("aws", sign.AWSMaker{KMS: k}),
		WithSignSource("aws", sign.AWSSource{KMS: k, Allow: []string{"arn:aws:kms:eu-central-1:123456789012:key/"},
			MadeAccount: "123456789012", Tag: "true"}))
	if r := f.do("PUT", "/v1/secrets/pq", f.admin, signSecret("ml-dsa-65", sign.GenerateRef, "")); r.status != 201 {
		t.Fatal(r.brief())
	}
	f.do("PUT", "/v1/secrets/pq/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	a, _ := sign.Lookup("ml-dsa-65")
	keys := publicKeysOf(t, f, "pq", f.alice, a)
	msg := make([]byte, 20000)
	r := f.do("POST", "/v1/secrets/pq/mint", f.alice, mintSignBody(msg, ""))
	if r.status != 200 {
		t.Fatal(r.brief())
	}
	sig, _ := base64.StdEncoding.DecodeString(r.json(t)["value"].(string))
	if err := sign.Verify(a, keys[0], msg, sig, ""); err != nil {
		t.Fatalf("ML-DSA by external μ: %v", err)
	}
	f.do("PUT", "/v1/secrets/ed", f.admin, signSecret("ed25519", sign.GenerateRef, ""))
	f.do("PUT", "/v1/secrets/ed/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	if r := f.do("POST", "/v1/secrets/ed/mint", f.alice, mintSignBody(make([]byte, 5000), "")); r.status != 422 || r.problemType(t) != "invalid_input" {
		t.Fatalf("Ed25519 past 4096 bytes: %s", r.brief())
	}
	if r := f.do("PUT", "/v1/secrets/rot", f.admin, signSecret("ecdsa-p256-sha256", sign.GenerateRef, `,"rotation_period":"90d"`)); r.status != 422 {
		t.Fatalf("a rotation in KMS: %s", r.brief())
	}
	made := k.Keys()
	if r := f.do("DELETE", "/v1/secrets/pq", f.admin, ""); r.status != 204 {
		t.Fatal(r.brief())
	}
	pending := 0
	for _, arn := range made {
		if k.State(arn) == "PendingDeletion" {
			pending++
		}
	}
	if pending != 1 {
		t.Fatalf("pending deletion: %d", pending)
	}
	// a key made outside, within the allowlist; a made key's ARN never signs for another secret
	e, _ := sign.Lookup("ecdsa-p256-sha256")
	outside := k.Add("ECC_NIST_P256")
	vs, _ := sign.AWSSource{KMS: k}.Versions(context.Background(), outside, e)
	one, _ := json.Marshal(map[string]any{"type": "VARCHAR[]", "value": []string{base64.StdEncoding.EncodeToString(vs[0].Public.DER)}})
	if r := f.do("PUT", "/v1/secrets/attached", f.admin, signSecret("ecdsa-p256-sha256", "mint+sign://aws/"+outside, `,"public_keys":`+string(one))); r.status != 201 {
		t.Fatal(r.brief())
	}
	f.do("PUT", "/v1/secrets/attached/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	d := hashOf(crypto.SHA256, []byte("x"))
	r = f.do("POST", "/v1/secrets/attached/mint", f.alice, mintSignBody(d, ""))
	if r.status != 200 {
		t.Fatal(r.brief())
	}
	sig, _ = base64.StdEncoding.DecodeString(r.json(t)["value"].(string))
	if err := sign.Verify(e, vs[0].Public, d, sig, ""); err != nil {
		t.Fatal(err)
	}
	f.do("PUT", "/v1/secrets/edk", f.admin, signSecret("ecdsa-p256-sha256", sign.GenerateRef, ""))
	f.do("PUT", "/v1/secrets/edk/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	var madeKey string
	for _, arn := range k.Keys() {
		if arn != outside && k.State(arn) == "Enabled" {
			if !slices.Contains(made, arn) {
				madeKey = arn
			}
		}
	}
	// the made key's own public key, its list warm in the cache: still never a reference's - refused at the write
	victim := publicKeysOf(t, f, "edk", f.alice, e)
	real, _ := json.Marshal(map[string]any{"type": "VARCHAR[]", "value": []string{base64.StdEncoding.EncodeToString(victim[0].DER)}})
	if r := f.do("POST", "/v1/secrets/edk/mint", f.alice, mintSignBody(d, "")); r.status != 200 {
		t.Fatal(r.brief())
	}
	if r := f.do("PUT", "/v1/secrets/stolen", f.admin, signSecret("ecdsa-p256-sha256", "mint+sign://aws/"+madeKey, `,"public_keys":`+string(real))); r.status != 422 {
		t.Fatalf("a made key through a reference: %s", r.brief())
	}
	// the same key through an alias
	k.Alias("made", madeKey)
	if r := f.do("PUT", "/v1/secrets/stolen", f.admin, signSecret("ecdsa-p256-sha256", "mint+sign://aws/arn:aws:kms:eu-central-1:123456789012:key/../alias/made", `,"public_keys":`+string(real))); r.status != 422 {
		t.Fatalf("a path trick: %s", r.brief())
	}
}

// spec 046, Cloud KMS: a key made in the ring given whole, its versions as public_keys, signed by the version named;
// no rotation; deleted as Cloud KMS allows (every version's destruction scheduled); a key made outside within the
// allowlist; the service's ring never a reference's
func TestSignGCP(t *testing.T) {
	k := signtest.NewCloudKMS(t)
	ring := "projects/tresor-test/locations/europe-west1/keyRings/tresor-sign"
	f := newFixtureConfig(t, "", true, `sign: {keys: gcp, gcp: {project: tresor-test, location: europe-west1, keyring: tresor-sign}}
`, WithSignMaker("gcp", sign.GCPMaker{KMS: k, KeyRing: ring}),
		WithSignSource("gcp", sign.GCPSource{KMS: k, Allow: []sign.GCPAllow{{Project: "corp-keys", Keys: []string{"europe-west1/release/"}}}, Made: ring}))
	if r := f.do("PUT", "/v1/secrets/g", f.admin, signSecret("ecdsa-p384-sha384", sign.GenerateRef, "")); r.status != 201 {
		t.Fatal(r.brief())
	}
	f.do("PUT", "/v1/secrets/g/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	a, _ := sign.Lookup("ecdsa-p384-sha384")
	keys := publicKeysOf(t, f, "g", f.alice, a)
	d := hashOf(crypto.SHA384, []byte("x"))
	r := f.do("POST", "/v1/secrets/g/mint", f.alice, mintSignBody(d, keys[0].Fingerprint))
	if r.status != 200 {
		t.Fatal(r.brief())
	}
	sig, _ := base64.StdEncoding.DecodeString(r.json(t)["value"].(string))
	if err := sign.Verify(a, keys[0], d, sig, ""); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"a rotation":               signSecret("ecdsa-p256-sha256", sign.GenerateRef, `,"rotation_period":"90d"`),
		"an RSA Cloud KMS has not": signSecret("rsa-2048-pss-sha384", sign.GenerateRef, ""),
	} {
		if r := f.do("PUT", "/v1/secrets/no", f.admin, body); r.status != 422 {
			t.Errorf("%s: %s", name, r.brief())
		}
	}
	made := k.Keys()
	if r := f.do("DELETE", "/v1/secrets/g", f.admin, ""); r.status != 204 {
		t.Fatal(r.brief())
	}
	for _, st := range k.States(made[0]) {
		if st.String() != "DESTROY_SCHEDULED" {
			t.Fatalf("after delete: %v", k.States(made[0]))
		}
	}
	// a key made outside, within the allowlist; the service's ring never a reference's
	outside := k.Add("projects/corp-keys/locations/europe-west1/keyRings/release", "k2026", kmspb.CryptoKeyVersion_EC_SIGN_P384_SHA384)
	vs, _ := sign.GCPSource{KMS: k}.Versions(context.Background(), outside, a)
	one, _ := json.Marshal(map[string]any{"type": "VARCHAR[]", "value": []string{base64.StdEncoding.EncodeToString(vs[0].Public.DER)}})
	if r := f.do("PUT", "/v1/secrets/attached", f.admin, signSecret("ecdsa-p384-sha384", "mint+sign://gcp/corp-keys/europe-west1/release/k2026", `,"public_keys":`+string(one))); r.status != 201 {
		t.Fatal(r.brief())
	}
	f.do("PUT", "/v1/secrets/attached/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	if r := f.do("POST", "/v1/secrets/attached/mint", f.alice, mintSignBody(d, "")); r.status != 200 {
		t.Fatal(r.brief())
	}
	if r := f.do("PUT", "/v1/secrets/bad", f.admin, signSecret("ecdsa-p384-sha384", "mint+sign://gcp/tresor-test/europe-west1/tresor-sign/k1", `,"public_keys":`+string(one))); r.status != 422 {
		t.Fatalf("the service's ring: %s", r.brief())
	}
}

// spec 046: a replace is judged by the store its kept key is in, not by where new keys go now - an Ed25519 key made
// in Cloud KMS is kept by a replace after sign.keys names Key Vault (which makes no Ed25519 key); a new one is 422
func TestSignReplaceAfterSwitch(t *testing.T) {
	k := signtest.NewCloudKMS(t)
	v := signtest.NewVault(t)
	ring := "projects/tresor-test/locations/europe-west1/keyRings/tresor-sign"
	f := newFixtureConfig(t, "", true, `sign: {keys: gcp, gcp: {project: tresor-test, location: europe-west1, keyring: tresor-sign}, azkv: {vault: tresor-sign}}
`, WithSignMaker("gcp", sign.GCPMaker{KMS: k, KeyRing: ring}), WithSignMaker("azkv", sign.AzKVMaker{Ops: v.Ops()}))
	if r := f.do("PUT", "/v1/secrets/ed", f.admin, signSecret("ed25519", sign.GenerateRef, "")); r.status != 201 {
		t.Fatal(r.brief())
	}
	f.do("PUT", "/v1/secrets/ed/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	a, _ := sign.Lookup("ed25519")
	before := publicKeysOf(t, f, "ed", f.alice, a)
	f.srv.cfg.Sign.Keys = "azkv"
	if r := f.do("PUT", "/v1/secrets/ed", f.admin, signSecret("ed25519", sign.GenerateRef, `,"description":"kept"`)); r.status != 200 {
		t.Fatalf("a replace keeping the Cloud KMS key: %s", r.brief())
	}
	if after := publicKeysOf(t, f, "ed", f.alice, a); len(after) != 1 || after[0].Fingerprint != before[0].Fingerprint {
		t.Fatal("the replace did not keep the key")
	}
	if r := f.do("PUT", "/v1/secrets/ed2", f.admin, signSecret("ed25519", sign.GenerateRef, "")); r.status != 422 {
		t.Fatalf("a new Ed25519 key in Key Vault: %s", r.brief())
	}
	if n := len(v.Names()); n != 0 {
		t.Fatalf("keys made in Key Vault: %d", n)
	}
}
