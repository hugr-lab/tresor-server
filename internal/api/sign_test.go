package api

import (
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
	"strings"
	"testing"

	"github.com/hugr-lab/tresor-server/internal/audit"
	"github.com/hugr-lab/tresor-server/internal/sign"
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
			f.srv.signLists.forget(mount + "/" + key)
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
