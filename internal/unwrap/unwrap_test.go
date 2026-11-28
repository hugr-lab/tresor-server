package unwrap

import (
	"bytes"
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
	"strings"
	"testing"
	"time"

	"github.com/hugr-lab/tresor-server/internal/material"
	"github.com/hugr-lab/tresor-server/internal/state"
	"github.com/hugr-lab/tresor-server/internal/state/memory"
)

// mssql's public, test-only vectors (mssql-extension spec 087, R8): 12 synthetic, 5 from its SQL Server samples
const mintData = "../../testdata/mint"

type vector struct {
	Name        string `json:"name"`
	Bits        int    `json:"modulus_bits"`
	Certificate string `json:"certificate_der"`
	PEM         string `json:"private_key_pem"`
	PVK         string `json:"private_key_pvk"`
	Password    string `json:"pvk_password_file"`
	Thumbprint  string `json:"thumbprint"`
	Wrapped     string `json:"wrapped_hex_as_in_backup"`
	Blob        string `json:"plaintextkeyblob_hex"`
	dir         string
}

func (v vector) file(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(v.dir, filepath.Base(name)))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// password is a password file's content, its one trailing newline dropped (as the command reads it)
func (v vector) password(t *testing.T) []byte {
	return bytes.TrimSuffix(v.file(t, v.Password), []byte("\n"))
}

func (v vector) hex(t *testing.T, s string) []byte {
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
		data, err := os.ReadFile(set.file)
		if err != nil {
			t.Fatal(err)
		}
		var vs []vector
		if err := json.Unmarshal(data, &vs); err != nil {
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

// every vector: the PVK opens with its password (the PEM too), the thumbprint is the certificate's, and the blob
// as the backup stores it unwraps to the PLAINTEXTKEYBLOB expected
func TestVectors(t *testing.T) {
	keys := map[string]*Key{}
	for _, v := range vectors(t) {
		k := keys[v.Certificate]
		if k == nil {
			var err error
			if k, err = Import(v.file(t, v.Certificate), v.file(t, v.PVK), v.password(t)); err != nil {
				t.Fatalf("%s: the PVK: %v", v.Name, err)
			}
			keys[v.Certificate] = k
			if v.PEM != "" {
				p, err := Import(v.file(t, v.Certificate), v.file(t, v.PEM), nil)
				if err != nil || !p.Private.Equal(k.Private) {
					t.Fatalf("%s: the PEM: %v", v.Name, err)
				}
			}
		}
		if k.Thumbprint != v.Thumbprint || k.Bits != v.Bits {
			t.Fatalf("%s: thumbprint %s, bits %d", v.Name, k.Thumbprint, k.Bits)
		}
		blob, err := Unwrap(k.Private, v.hex(t, v.Wrapped))
		if err != nil || !bytes.Equal(blob, v.hex(t, v.Blob)) {
			t.Fatalf("%s: unwrapped %x, %v", v.Name, blob, err)
		}
	}
}

// the import's refusals: a wrong password, a missing one, a key that is not the certificate's, a small key, a
// key that is not RSA, a container that is none
func TestImportRefusals(t *testing.T) {
	syn := vector{dir: filepath.Join(mintData, "synthetic")}
	cert2048, pvk2048 := syn.file(t, "rsa2048.cer"), syn.file(t, "rsa2048.pvk")
	password := bytes.TrimSuffix(syn.file(t, "pvk_password"), []byte("\n"))
	if _, err := Import(cert2048, pvk2048, []byte("wrong")); !errors.Is(err, ErrPassword) {
		t.Fatalf("a wrong password: %v", err)
	}
	if _, err := Import(cert2048, pvk2048, nil); !errors.Is(err, ErrNoPassword) {
		t.Fatalf("no password: %v", err)
	}
	if _, err := Import(syn.file(t, "rsa3072.cer"), pvk2048, password); !errors.Is(err, ErrNotTheCerts) {
		t.Fatalf("another certificate: %v", err)
	}
	if _, err := Import(cert2048, []byte("neither"), nil); err == nil {
		t.Fatal("a file that is no key")
	}
	if _, err := Import([]byte("no certificate"), pvk2048, password); err == nil {
		t.Fatal("a file that is no certificate")
	}
	// the certificate as PEM is read too
	if _, err := Import(syn.file(t, "rsa2048.cert.pem"), pvk2048, password); err != nil {
		t.Fatalf("a PEM certificate: %v", err)
	}
	// an older certificate's 1024-bit key: imported, and it unwraps (a backup is already wrapped under it)
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	smallCert, smallKey := selfSigned(t, small)
	k1024, err := Import(smallCert, smallKey, nil)
	if err != nil || k1024.Bits != 1024 {
		t.Fatalf("a 1024-bit key: %v", err)
	}
	blob := append([]byte{0x08, 0x02, 0, 0, 0x10, 0x66, 0, 0, 32, 0, 0, 0}, bytes.Repeat([]byte{7}, 32)...)
	ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &small.PublicKey, blob, nil)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(ct) // as the backup stores it
	if got, err := Unwrap(k1024.Private, ct); err != nil || !bytes.Equal(got, blob) {
		t.Fatalf("a 1024-bit key's unwrap: %v", err)
	}
	// an unencrypted PVK opens with no password
	plain := unencryptedPVK(t, syn.file(t, "rsa2048.key.pem"))
	if k, err := Import(cert2048, plain, nil); err != nil || k.Bits != 2048 {
		t.Fatalf("an unencrypted PVK: %v", err)
	}
}

// a PFX with a SHA-1 MAC (openssl -legacy, made from the synthetic rsa2048) opens with its password; the sample's
// (BACKUP CERTIFICATE … FORMAT = 'PFX', a SHA-256 MAC) opens too
func TestPFX(t *testing.T) {
	syn := vector{dir: filepath.Join(mintData, "synthetic")}
	synPassword := bytes.TrimSuffix(syn.file(t, "pvk_password"), []byte("\n"))
	if k, err := Import(syn.file(t, "rsa2048.cer"), syn.file(t, "rsa2048.pfx"), synPassword); err != nil || k.Bits != 2048 {
		t.Fatalf("a PFX: %v", err)
	}
	if _, err := Import(syn.file(t, "rsa2048.cer"), syn.file(t, "rsa2048.pfx"), []byte("wrong")); !errors.Is(err, ErrPassword) {
		t.Fatalf("a PFX with a wrong password: %v", err)
	}
	s := vector{dir: filepath.Join(mintData, "samples")}
	password := bytes.TrimSuffix(s.file(t, "pvk_password"), []byte("\n"))
	k, err := Import(s.file(t, "sample_enc_cert.cer"), s.file(t, "sample_enc_cert_rc2.pfx"), password)
	if err != nil {
		t.Fatalf("SQL Server 2025's PFX: %v", err)
	}
	if k.Thumbprint != "9C82C6069FDE173E437E9EDD304DC6F4111246EF" {
		t.Fatalf("the PFX's key: %s", k.Thumbprint)
	}
	if _, err := Import(s.file(t, "sample_enc_cert.cer"), s.file(t, "sample_enc_cert_rc2.pfx"), []byte("wrong")); !errors.Is(err, ErrPassword) {
		t.Fatalf("the PFX with a wrong password: %v", err)
	}
}

// every failure is the one error: a tampered byte, a wrong size, nothing, a PKCS#1 v1.5 ciphertext of a valid
// blob, OAEP of a blob with a bad header, the blob not reversed
func TestUnwrapOneError(t *testing.T) {
	v := vectors(t)[2] // rsa2048, AES-256
	k, err := Import(v.file(t, v.Certificate), v.file(t, v.PVK), v.password(t))
	if err != nil {
		t.Fatal(err)
	}
	wrapped, blob := v.hex(t, v.Wrapped), v.hex(t, v.Blob)
	reversed := func(b []byte) []byte {
		out := make([]byte, len(b))
		for i, c := range b {
			out[len(b)-1-i] = c
		}
		return out
	}
	tampered := bytes.Clone(wrapped)
	tampered[100] ^= 1
	v15, err := rsa.EncryptPKCS1v15(rand.Reader, &k.Private.PublicKey, blob)
	if err != nil {
		t.Fatal(err)
	}
	badHeader := bytes.Clone(blob)
	badHeader[0] = 0x07
	badLength := bytes.Clone(blob)
	badLength[8] = 16 // AES-256 with 16 bytes
	notPadded := bytes.Clone(v.hex(t, vectors(t)[0].Blob))
	notPadded[43] = 1 // AES-128: bytes after its key are zero
	oaep := func(b []byte) []byte {
		ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &k.Private.PublicKey, b, nil)
		if err != nil {
			t.Fatal(err)
		}
		return reversed(ct)
	}
	for name, input := range map[string][]byte{
		"tampered": tampered, "short": wrapped[:255], "long": append(bytes.Clone(wrapped), 0), "empty": nil,
		"too large": make([]byte, 513), "PKCS#1 v1.5": reversed(v15), "a bad header": oaep(badHeader),
		"a bad length": oaep(badLength), "not zero-padded": oaep(notPadded), "not reversed": reversed(wrapped),
		"a short blob": oaep(blob[:28]),
	} {
		out, err := Unwrap(k.Private, input)
		if !errors.Is(err, ErrInput) || out != nil {
			t.Fatalf("%s: %x, %v", name, out, err)
		}
	}
	if out, err := Unwrap(k.Private, oaep(blob)); err != nil || !bytes.Equal(out, blob) {
		t.Fatalf("the blob, wrapped here: %v", err)
	}
}

// references: a sealed key's name; a key in a source, its scheme and the rest (the source's to parse); a KMS this
// version does not serve refused when no source of its name unwraps; anything else malformed
func TestParseRef(t *testing.T) {
	if ref, err := ParseRef("mint+unwrap://key/backup-2026"); err != nil || ref != (Ref{Sealed: "backup-2026"}) {
		t.Fatalf("a sealed key: %+v %v", ref, err)
	}
	if ref, err := ParseRef("mint+unwrap://azkv/corp-vault/backup"); err != nil || ref != (Ref{Scheme: "azkv", Where: "corp-vault/backup"}) {
		t.Fatalf("a key in Key Vault: %+v %v", ref, err)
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

// a record with two versions: added, listed (never a key), read, a certificate twice refused, a version deleted,
// the last refused; a secret's certificates checked against them
func TestRecord(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	syn := vector{dir: filepath.Join(mintData, "synthetic")}
	password := bytes.TrimSuffix(syn.file(t, "pvk_password"), []byte("\n"))
	k2048, err := Import(syn.file(t, "rsa2048.cer"), syn.file(t, "rsa2048.pvk"), password)
	if err != nil {
		t.Fatal(err)
	}
	k3072, err := Import(syn.file(t, "rsa3072.cer"), syn.file(t, "rsa3072.pvk"), password)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if v, created, err := Add(ctx, st, "backup", k2048, "host:ops", now); err != nil || v != 1 || !created {
		t.Fatalf("the first version: %d %v %v", v, created, err)
	}
	if v, created, err := Add(ctx, st, "backup", k3072, "host:ops", now); err != nil || v != 2 || created {
		t.Fatalf("the second version: %d %v %v", v, created, err)
	}
	if _, _, err := Add(ctx, st, "backup", k2048, "host:ops", now); !errors.Is(err, ErrExists) {
		t.Fatalf("a certificate twice: %v", err)
	}
	put(t, st, "lake", "s3")
	if _, _, err := Add(ctx, st, "lake", k2048, "host:ops", now); !errors.Is(err, ErrNotAKey) {
		t.Fatalf("over a secret: %v", err)
	}
	records, err := List(ctx, st)
	if err != nil || len(records) != 1 || len(records[0].Versions) != 2 || records[0].Versions[0].Version != 2 {
		t.Fatalf("the list: %+v %v", records, err)
	}
	for _, v := range records[0].Versions {
		if v.PrivateKey != nil {
			t.Fatal("a listed version holds its key")
		}
	}
	sec, versions, err := Read(ctx, st, "backup")
	if err != nil || len(versions) != 2 || sec.RedactKeys[0] != ParamVersions {
		t.Fatalf("read: %v", err)
	}
	for _, v := range versions {
		if _, err := v.Open(); err != nil {
			t.Fatalf("version %d: %v", v.Version, err)
		}
	}

	b64 := func(k *Key) string { return base64.StdEncoding.EncodeToString(k.Certificate) }
	list := func(items ...string) json.RawMessage {
		raw, _ := json.Marshal(map[string]any{"type": "LIST(VARCHAR)", "value": items})
		return raw
	}
	str := func(s string) json.RawMessage { raw, _ := json.Marshal(s); return raw }
	good := map[string]json.RawMessage{"certificates": list(b64(k2048), b64(k3072)),
		"thumbprints": list(strings.ToLower(k2048.Thumbprint), k3072.Thumbprint)}
	if err := CheckSecret(good, versions, "backup"); err != nil {
		t.Fatalf("both certificates: %v", err)
	}
	if err := CheckSecret(map[string]json.RawMessage{"certificate": str(b64(k2048)), "thumbprint": str(k2048.Thumbprint)},
		versions, "backup"); err != nil {
		t.Fatalf("one certificate: %v", err)
	}
	k4096, err := Import(syn.file(t, "rsa4096.cer"), syn.file(t, "rsa4096.pvk"), password)
	if err != nil {
		t.Fatal(err)
	}
	for name, params := range map[string]map[string]json.RawMessage{
		"no certificate":         {},
		"another certificate":    {"certificates": list(b64(k2048), b64(k4096))},
		"thumbprints reordered":  {"certificates": list(b64(k2048), b64(k3072)), "thumbprints": list(k3072.Thumbprint, k2048.Thumbprint)},
		"a thumbprint too few":   {"certificates": list(b64(k2048), b64(k3072)), "thumbprints": list(k2048.Thumbprint)},
		"another's thumbprint":   {"certificate": str(b64(k2048)), "thumbprint": str(k3072.Thumbprint)},
		"a certificate not b64":  {"certificate": str("%%%")},
		"a number":               {"certificate": json.RawMessage(`{"type":"INTEGER","value":1}`)},
		"a list of not text":     {"certificates": json.RawMessage(`{"type":"LIST(VARCHAR)","value":[1]}`)},
		"a certificate unparsed": {"certificate": str(base64.StdEncoding.EncodeToString([]byte("x")))},
	} {
		if err := CheckSecret(params, versions, "backup"); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	if m := Matching(versions, [][]byte{k2048.Certificate}); len(m) != 1 || m[0].Version != 1 {
		t.Fatalf("matching: %+v", m)
	}

	if err := DeleteVersion(ctx, st, "backup", 9, now); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("no such version: %v", err)
	}
	if err := DeleteVersion(ctx, st, "backup", 1, now); err != nil {
		t.Fatal(err)
	}
	if err := DeleteVersion(ctx, st, "backup", 2, now); !errors.Is(err, ErrLastVersion) {
		t.Fatalf("the last version: %v", err)
	}
	// a version's number is never given again: the next is 3, though 1 is gone
	if v, _, err := Add(ctx, st, "backup", k2048, "host:ops", now); err != nil || v != 3 {
		t.Fatalf("after a delete: version %d, %v", v, err)
	}
	if err := DeleteVersion(ctx, st, "backup", 3, now); err != nil {
		t.Fatal(err)
	}
	if v, _, err := Add(ctx, st, "backup", k4096, "host:ops", now); err != nil || v != 4 {
		t.Fatalf("after the newest's delete: version %d, %v", v, err)
	}
	if err := Delete(ctx, st, "lake"); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("a secret is no sealed key: %v", err)
	}
	if err := Delete(ctx, st, "backup"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Read(ctx, st, "backup"); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("deleted: %v", err)
	}
}

// the secrets that unwrap with a key, and with which certificates
func TestReferences(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	if _, err := st.Update(ctx, "restore", func(*state.Secret) (*state.Secret, error) {
		return &state.Secret{Name: "restore", Type: "mssql_backup_key", Version: 1, Params: map[string]json.RawMessage{
			"unwrap": json.RawMessage(`"mint+unwrap://key/backup"`), "certificate": json.RawMessage(`"` +
				base64.StdEncoding.EncodeToString([]byte("not parsed here")) + `"`)}}, nil
	}); err != nil {
		t.Fatal(err)
	}
	put(t, st, "lake", "s3")
	refs, err := References(ctx, st)
	if err != nil || len(refs) != 1 || len(refs["backup"]) != 1 || refs["backup"][0].Secret != "restore" {
		t.Fatalf("references: %+v %v", refs, err)
	}
	if names := SecretsOf(refs["backup"], nil); len(names) != 1 {
		t.Fatalf("users: %v", names)
	}
}

func put(t *testing.T, st state.Store, name, typ string) {
	t.Helper()
	if _, err := st.Update(context.Background(), name, func(*state.Secret) (*state.Secret, error) {
		return &state.Secret{Name: name, Type: typ, Version: 1, Params: map[string]json.RawMessage{"k": json.RawMessage(`"v"`)}}, nil
	}); err != nil {
		t.Fatal(err)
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

// unencryptedPVK writes a PEM key as a PVK with no encryption
func unencryptedPVK(t *testing.T, keyPEM []byte) []byte {
	t.Helper()
	block, _ := pem.Decode(keyPEM)
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	priv := parsed.(*rsa.PrivateKey)
	priv.Precompute()
	bits := priv.N.BitLen()
	le := func(v *big.Int, n int) []byte {
		be := v.FillBytes(make([]byte, n))
		out := make([]byte, n)
		for i, c := range be {
			out[n-1-i] = c
		}
		return out
	}
	u32 := func(v uint32) []byte { return []byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)} }
	var blob bytes.Buffer
	blob.Write([]byte{0x07, 0x02, 0, 0, 0x00, 0xA4, 0, 0})
	blob.WriteString("RSA2")
	blob.Write(u32(uint32(bits)))
	blob.Write(u32(uint32(priv.E)))
	blob.Write(le(priv.N, bits/8))
	blob.Write(le(priv.Primes[0], bits/16))
	blob.Write(le(priv.Primes[1], bits/16))
	blob.Write(le(priv.Precomputed.Dp, bits/16))
	blob.Write(le(priv.Precomputed.Dq, bits/16))
	blob.Write(le(priv.Precomputed.Qinv, bits/16))
	blob.Write(le(priv.D, bits/8))
	var out bytes.Buffer
	out.Write(u32(pvkMagic))
	out.Write(u32(0))
	out.Write(u32(1))
	out.Write(u32(0)) // not encrypted
	out.Write(u32(0)) // no salt
	out.Write(u32(uint32(blob.Len())))
	out.Write(blob.Bytes())
	return out.Bytes()
}
