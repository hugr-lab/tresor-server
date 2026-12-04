package api

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/hugr-lab/tresor-server/internal/audit"
	"github.com/hugr-lab/tresor-server/internal/material/azurekeyvault/kvtest"
)

// ekmSecret is an EKM key's secret: the key in Key Vault, the thumbprints SQL Server shows - no certificate
func ekmSecret(ref string, thumbprints ...string) string {
	body, _ := json.Marshal(map[string]any{"type": "mssql_backup_key", "provider": "config", "scope": []string{"az://backups/ekm/"},
		"params": map[string]any{"unwrap": ref, "thumbprints": map[string]any{"type": "VARCHAR[]", "value": thumbprints}}})
	return string(body)
}

// ekmWrapped is what SQL Server Connector writes: the PLAINTEXTKEYBLOB, RSA-OAEP with SHA-1, not reversed
func ekmWrapped(t *testing.T, pub *rsa.PublicKey, blob []byte) []byte {
	t.Helper()
	ct, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, pub, blob, nil)
	if err != nil {
		t.Fatal(err)
	}
	return ct
}

// an EKM key (an ASYMMETRIC KEY in Key Vault through SQL Server Connector; tresor specs/050): chosen by the
// secret's thumbprints, the wrapped key decrypted as given with RSA-OAEP (SHA-1) by the key's versions, the newest
// first and the one that answered last before them, at most five; the blob's check tells the right one
func TestMintEKM(t *testing.T) {
	f := newFixture(t, "")
	buf := audited(f, audit.All)
	v := kvtest.New(t)
	withKeyVault(f, v)
	const ref = "mint+unwrap://azkv/corp-vault/backup-ekm"
	const tp, tp2 = "33F0C71AEB8DA5C8BC7716E8C28616109DB930C8", "C80CAB9A00481D4B8FB78F27F747B737CE24B113"
	right := syntheticKey(t, "2048").Private
	v.Add("backup-ekm", right)
	other := generatedKey(t, 2048).Private
	v.Add("backup-ekm", other) // newer: tried first, does not decrypt
	blob := append([]byte{0x08, 0x02, 0, 0, 0x10, 0x66, 0, 0, 32, 0, 0, 0}, bytes.Repeat([]byte{9}, 32)...)
	wrapped := ekmWrapped(t, &right.PublicKey, blob)
	input, value := base64.StdEncoding.EncodeToString(wrapped), base64.StdEncoding.EncodeToString(blob)

	lists, _ := v.Counts()
	if r := f.do("PUT", "/v1/secrets/ekm", f.admin, ekmSecret(ref, tp)); r.status != 201 {
		t.Fatalf("the EKM secret: %d %s", r.status, r.brief())
	}
	if now, _ := v.Counts(); now != lists {
		t.Fatal("the vault read at a write")
	}
	f.do("PUT", "/v1/secrets/ekm/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	_, ops := v.Counts()
	r := f.do("POST", "/v1/secrets/ekm/mint", f.alice, mintBodyOf("unwrap", input, strings.ToLower(tp)))
	if r.status != 200 || r.json(t)["value"] != value {
		t.Fatalf("the EKM mint: %d %s", r.status, r.brief())
	}
	if _, now := v.Counts(); now-ops != 2 { // the newer version first, then the right one
		t.Fatalf("%d decryptions, 2 expected", now-ops)
	}
	got := v.Received()
	if !bytes.Equal(got[len(got)-1], wrapped) || slices.ContainsFunc(v.Algs(), func(a string) bool { return a != "RSA-OAEP" }) {
		t.Fatalf("the vault was not sent the wrapped key as given, RSA-OAEP: %v", v.Algs())
	}
	// the version that answered is tried first now; no thumbprint with one: its own
	_, ops = v.Counts()
	if r := f.do("POST", "/v1/secrets/ekm/mint", f.alice, mintBodyOf("unwrap", input, "")); r.status != 200 || r.json(t)["value"] != value {
		t.Fatalf("the second mint: %d %s", r.status, r.brief())
	}
	if _, now := v.Counts(); now-ops != 1 {
		t.Fatalf("%d decryptions for a remembered version", now-ops)
	}
	e := find(events(t, buf), audit.KindMint, "ok", "ekm")
	if e == nil || e.Thumbprint != tp || e.Bits != 2048 || e.Padding != "oaep-sha1" {
		t.Fatalf("the EKM mint's event: %+v", e)
	}
	// the one 422: an unknown thumbprint, a padding asked (no call), tampered, not the key's size
	_, ops = v.Counts()
	tampered := bytes.Clone(wrapped)
	tampered[3] ^= 1
	for name, c := range map[string]struct {
		body  string
		calls bool
	}{
		"an unknown thumbprint": {mintBodyOf("unwrap", input, tp2), false},
		"v1.5 asked":            {mintBodyOf("unwrap", input, tp, "pkcs1v15"), false},
		"OAEP-256 asked":        {mintBodyOf("unwrap", input, tp, "oaep-sha256"), false},
		"not the key's size":    {mintBodyOf("unwrap", base64.StdEncoding.EncodeToString(make([]byte, 384)), tp), false},
		"tampered":              {mintBodyOf("unwrap", base64.StdEncoding.EncodeToString(tampered), tp), true},
		"reversed":              {mintBodyOf("unwrap", base64.StdEncoding.EncodeToString(reversedBytes(wrapped)), tp), true},
	} {
		f.srv.mintLimit = mintLimiter{}
		r := f.do("POST", "/v1/secrets/ekm/mint", f.alice, c.body)
		if r.status != 422 || r.json(t)["detail"] != invalidInput {
			t.Fatalf("%s: %d %s", name, r.status, r.brief())
		}
		if _, now := v.Counts(); !c.calls && now != ops {
			t.Fatalf("%s: the vault called", name)
		}
		_, ops = v.Counts()
	}
	// two thumbprints: one in the context, or the one 422
	f.do("PUT", "/v1/secrets/ekm2", f.admin, ekmSecret(ref, tp, tp2))
	f.do("PUT", "/v1/secrets/ekm2/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	if r := f.do("POST", "/v1/secrets/ekm2/mint", f.alice, mintBodyOf("unwrap", input, "")); r.status != 422 {
		t.Fatalf("no thumbprint, two: %d %s", r.status, r.brief())
	}
	if r := f.do("POST", "/v1/secrets/ekm2/mint", f.alice, mintBodyOf("unwrap", input, tp)); r.status != 200 {
		t.Fatalf("by its thumbprint: %d %s", r.status, r.brief())
	}
	// at most five versions are tried: five newer that do not decrypt hide the right one
	for range 5 {
		v.Add("backup-ekm", generatedKey(t, 2048).Private)
	}
	withKeyVault(f, v) // a fresh source: its versions read again
	f.srv.ekmAnswered = ekmMemory{}
	_, ops = v.Counts()
	if r := f.do("POST", "/v1/secrets/ekm2/mint", f.alice, mintBodyOf("unwrap", input, tp2)); r.status != 422 {
		t.Fatalf("past five versions: %d %s", r.status, r.brief())
	}
	if _, now := v.Counts(); now-ops != 5 {
		t.Fatalf("%d decryptions, at most 5", now-ops)
	}
	// every vault call costs a token of the key's bucket: two versions to try, a burst of one - the second is 429
	f.srv.cfg.Mint.Burst = 1
	f.srv.mintLimit, f.srv.ekmAnswered = mintLimiter{}, ekmMemory{}
	_, ops = v.Counts()
	if r := f.do("POST", "/v1/secrets/ekm2/mint", f.alice, mintBodyOf("unwrap", input, tp)); r.status != 429 {
		t.Fatalf("a second vault call past the burst: %d", r.status)
	}
	if _, now := v.Counts(); now-ops != 1 {
		t.Fatalf("%d decryptions for one token", now-ops)
	}
	for _, secret := range []string{input, value} {
		if strings.Contains(buf.String(), secret) || strings.Contains(f.logs.String(), secret) {
			t.Fatal("an input or a value reached the audit or the log")
		}
	}
}

func reversedBytes(b []byte) []byte {
	out := bytes.Clone(b)
	slices.Reverse(out)
	return out
}
