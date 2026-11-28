package unwrap

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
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
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hugr-lab/tresor-server/internal/material"
	"github.com/hugr-lab/tresor-server/internal/state"
	"github.com/hugr-lab/tresor-server/internal/state/memory"
)

// mssql's public, test-only vectors (mssql-extension spec 087, R8; tresor specs/050): 12 synthetic and 5 from its
// SQL Server 2025 samples (OAEP), 10 from SQL Server 2019 and 2022 (PKCS#1 v1.5, in v15/)
const mintData = "../../testdata/mint"

type vector struct {
	Name        string `json:"name"`
	Bits        int    `json:"modulus_bits"`
	Certificate string `json:"certificate_der"`
	Thumbprint  string `json:"thumbprint"`
	Wrapped     string `json:"wrapped_hex_as_in_backup"`
	Blob        string `json:"plaintextkeyblob_hex"`
	dir         string
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func (v vector) file(t *testing.T, name string) []byte {
	t.Helper()
	return readFile(t, filepath.Join(v.dir, filepath.Base(name)))
}

// key is the vector's private key: its certificate's name, .key.pem for .cer
func (v vector) key(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	keys, err := ParseKeys(string(v.file(t, strings.TrimSuffix(filepath.Base(v.Certificate), ".cer")+".key.pem")))
	if err != nil || len(keys) != 1 {
		t.Fatalf("%s: the key: %v", v.Name, err)
	}
	return keys[0]
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func vectors(t *testing.T) []vector {
	t.Helper()
	var out []vector
	for _, set := range []struct{ file, dir string }{
		{filepath.Join(mintData, "synthetic", "vectors.json"), filepath.Join(mintData, "synthetic")},
		{filepath.Join(mintData, "vectors.json"), filepath.Join(mintData, "samples")},
	} {
		var vs []vector
		if err := json.Unmarshal(readFile(t, set.file), &vs); err != nil {
			t.Fatal(err)
		}
		for i := range vs {
			vs[i].dir = set.dir
		}
		out = append(out, vs...)
	}
	if len(out) != 17 {
		t.Fatalf("%d vectors, 17 expected", len(out))
	}
	return out
}

// v15Vector is one of the 2019/2022 vectors: <ver>__<set>__backup_key|tde_dek.{wrapped,plaintextkeyblob}.bin, under
// <ver>__enc_cert (a backup key) or <ver>__tde_cert (a DEK)
type v15Vector struct {
	name, cert, keyPEM string
	wrapped, blob      []byte
}

func v15Vectors(t *testing.T) []v15Vector {
	t.Helper()
	dir := filepath.Join(mintData, "v15")
	files, err := filepath.Glob(filepath.Join(dir, "*.wrapped.bin"))
	if err != nil {
		t.Fatal(err)
	}
	var out []v15Vector
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), ".wrapped.bin")
		ver, _, _ := strings.Cut(name, "__")
		cert := ver + "__enc_cert"
		if strings.HasSuffix(name, "__tde_dek") {
			cert = ver + "__tde_cert"
		}
		out = append(out, v15Vector{name: name, cert: filepath.Join(dir, cert+".cer"), keyPEM: filepath.Join(dir, cert+".key.pem"),
			wrapped: readFile(t, f), blob: readFile(t, filepath.Join(dir, name+".plaintextkeyblob.bin"))})
	}
	if len(out) != 10 {
		t.Fatalf("%d v1.5 vectors, 10 expected", len(out))
	}
	return out
}

// every OAEP vector: the key (PEM) is its certificate's, and the blob as the backup stores it unwraps to the
// PLAINTEXTKEYBLOB expected - with both steps, OAEP only; never with PKCS#1 v1.5 only
func TestVectors(t *testing.T) {
	for _, v := range vectors(t) {
		k := v.key(t)
		cert := v.file(t, v.Certificate)
		if Thumbprint(cert) != v.Thumbprint || k.N.BitLen() != v.Bits || KeyFor([]*rsa.PrivateKey{k}, cert) != k {
			t.Fatalf("%s: thumbprint %s, bits %d", v.Name, Thumbprint(cert), k.N.BitLen())
		}
		for _, p := range []Padding{PaddingAny, PaddingOAEP} {
			blob, used, err := Unwrap(k, unhex(t, v.Wrapped), p)
			if err != nil || used != PaddingOAEP || !bytes.Equal(blob, unhex(t, v.Blob)) {
				t.Fatalf("%s (%d): unwrapped %x, %v", v.Name, p, blob, err)
			}
		}
		if blob, _, err := Unwrap(k, unhex(t, v.Wrapped), PaddingPKCS1v15); !errors.Is(err, ErrInput) || blob != nil {
			t.Fatalf("%s: v1.5 only: %v", v.Name, err)
		}
	}
}

// every 2019/2022 vector (PKCS#1 v1.5): the key is its certificate's, the PLAINTEXTKEYBLOB 44 bytes; it unwraps
// after OAEP fails, and with v1.5 only - never with OAEP only
func TestV15Vectors(t *testing.T) {
	for _, v := range v15Vectors(t) {
		keys, err := ParseKeys(string(readFile(t, v.keyPEM)))
		if err != nil || len(keys) != 1 || KeyFor(keys, readFile(t, v.cert)) == nil {
			t.Fatalf("%s: the key: %v", v.name, err)
		}
		if len(v.blob) != blobSize {
			t.Fatalf("%s: a %d-byte PLAINTEXTKEYBLOB", v.name, len(v.blob))
		}
		for _, p := range []Padding{PaddingAny, PaddingPKCS1v15} {
			blob, used, err := Unwrap(keys[0], v.wrapped, p)
			if err != nil || used != PaddingPKCS1v15 || !bytes.Equal(blob, v.blob) {
				t.Fatalf("%s (%d): unwrapped %x, %v", v.name, p, blob, err)
			}
		}
		if blob, _, err := Unwrap(keys[0], v.wrapped, PaddingOAEP); !errors.Is(err, ErrInput) || blob != nil {
			t.Fatalf("%s: OAEP only: %v", v.name, err)
		}
		// implicit rejection: a tampered ciphertext is the one error, whatever the padding
		tampered := bytes.Clone(v.wrapped)
		tampered[len(tampered)/2] ^= 0x40
		for _, p := range []Padding{PaddingAny, PaddingPKCS1v15} {
			if out, _, err := Unwrap(keys[0], tampered, p); !errors.Is(err, ErrInput) || out != nil {
				t.Fatalf("%s: tampered: %x %v", v.name, out, err)
			}
		}
	}
}

func reversed(b []byte) []byte {
	out := bytes.Clone(b)
	slices.Reverse(out)
	return out
}

// every failure is the one error: a tampered byte, a wrong size, nothing, OAEP or v1.5 of a blob with a bad header
// or of a short blob (v1.5's decoy is 44 bytes: a shorter message is no blob), the blob not reversed
func TestUnwrapOneError(t *testing.T) {
	v := vectors(t)[2] // rsa2048, AES-256
	k := v.key(t)
	wrapped, blob := unhex(t, v.Wrapped), unhex(t, v.Blob)
	tampered := bytes.Clone(wrapped)
	tampered[100] ^= 1
	badHeader := bytes.Clone(blob)
	badHeader[0] = 0x07
	badLength := bytes.Clone(blob)
	badLength[8] = 16 // AES-256 with 16 bytes
	notPadded := bytes.Clone(unhex(t, vectors(t)[0].Blob))
	notPadded[43] = 1 // AES-128: bytes after its key are zero
	oaep := func(b []byte) []byte {
		ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &k.PublicKey, b, nil)
		if err != nil {
			t.Fatal(err)
		}
		return reversed(ct)
	}
	v15 := func(b []byte) []byte {
		ct, err := rsa.EncryptPKCS1v15(rand.Reader, &k.PublicKey, b)
		if err != nil {
			t.Fatal(err)
		}
		return reversed(ct)
	}
	for name, input := range map[string][]byte{
		"tampered": tampered, "short": wrapped[:255], "long": append(bytes.Clone(wrapped), 0), "empty": nil,
		"too large": make([]byte, 513), "a bad header": oaep(badHeader), "a bad length": oaep(badLength),
		"not zero-padded": oaep(notPadded), "not reversed": reversed(wrapped), "a short blob": oaep(blob[:28]),
		"v1.5, a bad header": v15(badHeader), "v1.5, a short blob": v15(blob[:28]), "v1.5, not padded": v15(notPadded),
		"v1.5, random": reversed(bytes.Repeat([]byte{0x5a}, 256)),
	} {
		for _, p := range []Padding{PaddingAny, PaddingOAEP, PaddingPKCS1v15} {
			out, _, err := Unwrap(k, input, p)
			if !errors.Is(err, ErrInput) || out != nil {
				t.Fatalf("%s (%d): %x, %v", name, p, out, err)
			}
		}
	}
	if out, _, err := Unwrap(k, oaep(blob), PaddingAny); err != nil || !bytes.Equal(out, blob) {
		t.Fatalf("the blob, OAEP here: %v", err)
	}
	if out, _, err := Unwrap(k, v15(blob), PaddingAny); err != nil || !bytes.Equal(out, blob) {
		t.Fatalf("the blob, v1.5 here: %v", err)
	}
	for text, want := range map[string]Padding{"oaep-sha256": PaddingOAEP, "pkcs1v15": PaddingPKCS1v15} {
		if p, ok := ParsePadding(text); !ok || p != want {
			t.Fatalf("%s: %d", text, p)
		}
	}
	for _, text := range []string{"", "OAEP-SHA256", "oaep", "pkcs1", "rsa1_5"} {
		if _, ok := ParsePadding(text); ok {
			t.Fatalf("%q: a padding", text)
		}
	}
}

// an older certificate's 1024-bit key unwraps, both paddings (a backup is already wrapped under it)
func Test1024(t *testing.T) {
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	_, keyPEM := selfSigned(t, small)
	keys, err := ParseKeys(string(keyPEM))
	if err != nil || keys[0].N.BitLen() != 1024 {
		t.Fatalf("a 1024-bit key: %v", err)
	}
	blob := append([]byte{0x08, 0x02, 0, 0, 0x10, 0x66, 0, 0, 32, 0, 0, 0}, bytes.Repeat([]byte{7}, 32)...)
	oaep, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &small.PublicKey, blob, nil)
	if err != nil {
		t.Fatal(err)
	}
	v15, err := rsa.EncryptPKCS1v15(rand.Reader, &small.PublicKey, blob)
	if err != nil {
		t.Fatal(err)
	}
	for _, ct := range [][]byte{oaep, v15} {
		if got, _, err := Unwrap(keys[0], reversed(ct), PaddingAny); err != nil || !bytes.Equal(got, blob) {
			t.Fatalf("a 1024-bit key's unwrap: %v", err)
		}
	}
}

// a value's keys: PEM (PKCS#8, PKCS#1, several blocks), base64 DER (PKCS#8, PKCS#1); refused, by what and never
// a value: encrypted, a certificate, not RSA, too small or large, neither PEM nor base64
func TestParseKeys(t *testing.T) {
	syn := vector{dir: filepath.Join(mintData, "synthetic")}
	k2048 := string(syn.file(t, "rsa2048.key.pem"))
	k3072 := string(syn.file(t, "rsa3072.key.pem"))
	block, _ := pem.Decode([]byte(k2048))
	priv, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pkcs1 := x509.MarshalPKCS1PrivateKey(priv.(*rsa.PrivateKey))
	for name, text := range map[string]string{
		"PKCS#8 PEM":       k2048,
		"PKCS#1 PEM":       string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: pkcs1})),
		"PKCS#8 DER":       base64.StdEncoding.EncodeToString(block.Bytes),
		"PKCS#1 DER":       base64.StdEncoding.EncodeToString(pkcs1),
		"DER, line broken": strings.Join(chunks(base64.StdEncoding.EncodeToString(block.Bytes), 64), "\n"),
	} {
		keys, err := ParseKeys(text)
		if err != nil || len(keys) != 1 || keys[0].N.BitLen() != 2048 {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if keys, err := ParseKeys(k2048 + "\n" + k3072); err != nil || len(keys) != 2 || keys[1].N.BitLen() != 3072 {
		t.Fatalf("two blocks: %v", err)
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecDER, _ := x509.MarshalPKCS8PrivateKey(ec)
	encrypted := "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIB\n-----END ENCRYPTED PRIVATE KEY-----\n"
	legacy := "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nMIIB\n-----END RSA PRIVATE KEY-----\n"
	bounds := vector{dir: filepath.Join(mintData, "bounds")}
	for name, c := range map[string]struct{ text, says string }{
		"encrypted":         {encrypted, "encrypted"},
		"encrypted, legacy": {legacy, "encrypted"},
		"a certificate":     {string(syn.file(t, "rsa2048.cert.pem")), `"CERTIFICATE"`},
		"not RSA":           {string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDER})), "not RSA"},
		"512 bits":          {string(bounds.file(t, "rsa512.key.pem")), "512 bits"},
		"4160 bits":         {string(bounds.file(t, "rsa4160.key.pem")), "4160 bits"},
		"text":              {"a password", "neither a PEM nor base64"},
		"empty":             {"", "neither"},
		"base64 of nothing": {"aGVsbG8=", "does not parse"},
		"a PEM then junk":   {k2048 + "\njunk", "does not decode"},
	} {
		_, err := ParseKeys(c.text)
		if err == nil || !strings.Contains(err.Error(), c.says) {
			t.Fatalf("%s: %v", name, err)
		}
		if strings.Contains(err.Error(), "MII") {
			t.Fatalf("%s: the error names a value: %v", name, err)
		}
	}
}

func chunks(s string, n int) []string {
	var out []string
	for len(s) > n {
		out, s = append(out, s[:n]), s[n:]
	}
	return append(out, s)
}

// references: a key record's name, a reference source's value, a key in a source (its scheme and the rest: the
// source's to parse); a KMS this version does not serve refused when no source of its name unwraps; anything else
// malformed
func TestParseRef(t *testing.T) {
	for text, want := range map[string]Ref{
		"mint+unwrap://key/backup-2026":                       {Record: "backup-2026"},
		"mint+unwrap://ref+azkv://corp-vault/sql-backup-key":  {Material: "ref+azkv://corp-vault/sql-backup-key"},
		"mint+unwrap://ref+vault://secret/sql/backup#key_pem": {Material: "ref+vault://secret/sql/backup#key_pem"},
		"mint+unwrap://azkv/corp-vault/backup":                {Scheme: "azkv", Where: "corp-vault/backup"},
	} {
		ref, err := ParseRef(text)
		if err != nil || ref != want || ref.String() != text || ref.Held() != (want.Scheme == "") {
			t.Fatalf("%s: %+v %v", text, ref, err)
		}
	}
	for _, text := range []string{"mint+unwrap://aws/arn:aws:kms:x", "mint+unwrap://gcp/projects/p", "mint+unwrap://vault/transit/k"} {
		ref, err := ParseRef(text)
		if err != nil {
			t.Fatalf("%s: %v", text, err)
		}
		if _, _, err := KMSKey(material.New(), ref); err == nil || !strings.Contains(err.Error(), "not served by this version") {
			t.Fatalf("%s: %v", text, err)
		}
	}
	{
		ref, _ := ParseRef("mint+unwrap://azkv/v/k")
		if _, _, err := KMSKey(nil, ref); err == nil || !strings.Contains(err.Error(), "no source for azkv is configured") {
			t.Fatalf("no azkv source: %v", err)
		}
	}
	for _, ref := range []string{"mint+unwrap://key/", "mint+unwrap://other", "mint+unwrap://Azkv/v/k", "mint+unwrap://azkv/",
		"ref+vault://x"} {
		if _, err := ParseRef(ref); err == nil {
			t.Fatalf("%s: accepted", ref)
		}
	}
}

// source is a reference source of test values: ref+test://<name>; down fails every read (an outage)
type source struct {
	values map[string]string
	reads  int
	down   bool
}

func (*source) Scheme() string { return "test" }
func (*source) Kind() string   { return "test" }
func (s *source) Parse(text string) (material.Ref, error) {
	if strings.HasPrefix(text, "outside/") {
		return material.Ref{}, errors.New("outside the allowlist")
	}
	return material.Ref{Scheme: "test", Vault: "v", Name: text}, nil
}
func (s *source) Resolve(_ context.Context, ref material.Ref) (string, string, error) {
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

func list(values ...string) json.RawMessage {
	raw, _ := json.Marshal(map[string]any{"type": "VARCHAR[]", "value": values})
	return raw
}

// a key record's keys, inline and by reference; a reference source's value; a parse kept a minute by the value's
// hash (a changed value parsed again); the record refused when none, not a key record; a source down is
// unavailable, outside its allowlist or a value that does not parse invalid
func TestReader(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	syn := vector{dir: filepath.Join(mintData, "synthetic")}
	k2048, k3072 := string(syn.file(t, "rsa2048.key.pem")), string(syn.file(t, "rsa3072.key.pem"))
	src := &source{values: map[string]string{"k3072": k3072, "bad": "not a key"}}
	now := time.Unix(1000, 0)
	r := &Reader{Store: st, Material: material.New(src), Cache: &ParseCache{}, Now: func() time.Time { return now }}
	put := func(name, typ string, params map[string]json.RawMessage) {
		t.Helper()
		if _, err := st.Update(ctx, name, func(*state.Secret) (*state.Secret, error) {
			return &state.Secret{Name: name, Type: typ, Version: 1, Params: params}, nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	put("backup", Type, map[string]json.RawMessage{ParamKeys: list(k2048, "ref+test://k3072")})
	put("other", "mssql_backup_key", map[string]json.RawMessage{ParamKeys: list(k2048)})
	keys, err := r.Keys(ctx, Ref{Record: "backup"})
	if err != nil || len(keys) != 2 || keys[1].N.BitLen() != 3072 || src.reads != 1 {
		t.Fatalf("the record's keys: %d %v (%d reads)", len(keys), err, src.reads)
	}
	if again, err := r.Keys(ctx, Ref{Record: "backup"}); err != nil || again[0] != keys[0] || src.reads != 2 {
		t.Fatalf("read again (the value each time), the parse kept: %v", err)
	}
	now = now.Add(2 * time.Minute)
	if again, _ := r.Keys(ctx, Ref{Record: "backup"}); again[0] == keys[0] {
		t.Fatal("a parse kept past its minute")
	}
	if keys, err := r.Keys(ctx, Ref{Material: "ref+test://k3072"}); err != nil || len(keys) != 1 {
		t.Fatalf("a reference's value: %v", err)
	}
	for name, c := range map[string]struct {
		ref  Ref
		want error
		says string
	}{
		"no record":          {Ref{Record: "none"}, ErrKeyInvalid, `no tresor_unwrap_key "none"`},
		"not a record":       {Ref{Record: "other"}, ErrKeyInvalid, "is no tresor_unwrap_key"},
		"a value not a key":  {Ref{Material: "ref+test://bad"}, ErrKeyInvalid, "neither a PEM"},
		"outside":            {Ref{Material: "ref+test://outside/x"}, ErrKeyInvalid, "outside the allowlist"},
		"no source":          {Ref{Material: "ref+vault://kv/x#y"}, ErrKeyInvalid, "no source"},
		"no value (or down)": {Ref{Material: "ref+test://none"}, ErrKeyUnavailable, "no such value"},
	} {
		_, err := r.Keys(ctx, c.ref)
		if !errors.Is(err, c.want) || !strings.Contains(err.Error(), c.says) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	src.down = true
	if _, err := r.Keys(ctx, Ref{Record: "backup"}); !errors.Is(err, ErrKeyUnavailable) || !strings.Contains(err.Error(), "key 2") {
		t.Fatalf("a record's source down: %v", err)
	}
	src.down = false
	// a write's check: the shape, every key read and parsed, by its place
	for name, c := range map[string]struct {
		params map[string]json.RawMessage
		want   error
		says   string
	}{
		"no keys":       {map[string]json.RawMessage{}, ErrKeyInvalid, `holds its keys in "keys"`},
		"another param": {map[string]json.RawMessage{ParamKeys: list(k2048), "password": json.RawMessage(`"x"`)}, ErrKeyInvalid, `not "password"`},
		"an empty list": {map[string]json.RawMessage{ParamKeys: list()}, ErrKeyInvalid, "holds no key"},
		"not a key":     {map[string]json.RawMessage{ParamKeys: list(k2048, "not a key")}, ErrKeyInvalid, "key 2 is neither"},
		"a ref outside": {map[string]json.RawMessage{ParamKeys: list("ref+test://outside/k")}, ErrKeyInvalid, "does not admit"},
		"an operation":  {map[string]json.RawMessage{ParamKeys: list("mint+unwrap://key/backup")}, ErrKeyInvalid, "never another reference"},
		"a number":      {map[string]json.RawMessage{ParamKeys: json.RawMessage(`{"type":"INTEGER","value":1}`)}, ErrKeyInvalid, "not VARCHAR"},
	} {
		err := r.CheckRecord(c.params)
		if !errors.Is(err, c.want) || !strings.Contains(err.Error(), c.says) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if err := r.CheckRecord(map[string]json.RawMessage{ParamKeys: json.RawMessage(fmt.Sprintf("%q", k2048))}); err != nil {
		t.Fatalf("one key, a VARCHAR: %v", err)
	}
	// a reference is admitted at a write, not read: read (and checked) at the first mint, or by the references check
	reads := src.reads
	if err := r.CheckRecord(map[string]json.RawMessage{ParamKeys: list("ref+test://none")}); err != nil || src.reads != reads {
		t.Fatalf("a reference at a write: %v (%d reads)", err, src.reads-reads)
	}
	if err := r.ResolveRecord(ctx, map[string]json.RawMessage{ParamKeys: list("ref+test://none")}); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("a reference resolved: %v", err)
	}
	if err := r.ResolveRecord(ctx, map[string]json.RawMessage{ParamKeys: list("ref+test://bad")}); !errors.Is(err, ErrKeyInvalid) {
		t.Fatalf("a reference resolved to no key: %v", err)
	}
}

// a secret's certificates against a key's: each one served, the thumbprints in order
func TestCheckSecretBy(t *testing.T) {
	syn := vector{dir: filepath.Join(mintData, "synthetic")}
	c2048, c3072 := syn.file(t, "rsa2048.cer"), syn.file(t, "rsa3072.cer")
	keys, err := ParseKeys(string(syn.file(t, "rsa2048.key.pem")))
	if err != nil {
		t.Fatal(err)
	}
	held := func(c []byte) bool { return KeyFor(keys, c) != nil }
	b64 := base64.StdEncoding.EncodeToString
	params := func(certs []string, tps []string) map[string]json.RawMessage {
		out := map[string]json.RawMessage{"certificates": list(certs...)}
		if tps != nil {
			out["thumbprints"] = list(tps...)
		}
		return out
	}
	if err := CheckSecretBy(params([]string{b64(c2048)}, []string{Thumbprint(c2048)}), held, "k"); err != nil {
		t.Fatal(err)
	}
	if err := CheckSecretBy(params([]string{b64(c2048), b64(c3072)}, nil), held, "k"); err == nil ||
		!strings.Contains(err.Error(), Thumbprint(c3072)+" matches no key of k") {
		t.Fatalf("a certificate of another key: %v", err)
	}
	if err := CheckSecretBy(params([]string{b64(c2048)}, []string{Thumbprint(c3072)}), held, "k"); err == nil {
		t.Fatal("a thumbprint not its certificate's")
	}
	if err := CheckSecretBy(map[string]json.RawMessage{}, held, "k"); err == nil {
		t.Fatal("no certificate")
	}
}

// selfSigned is a certificate for priv (DER) and priv as a PKCS#8 PEM
func selfSigned(t *testing.T, priv *rsa.PrivateKey) ([]byte, []byte) {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return der, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
}
