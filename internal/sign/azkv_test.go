package sign

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"

	"github.com/hugr-lab/tresor-server/internal/material"
)

// fakeVault is a Key Vault's keys as sign uses them: create (RSA, EC), versions, a version's public JWK, sign (RS*,
// PS*, ES* as r‖s), the rotation policy, delete and purge - over TLS, with the vault's authentication challenge.
type fakeVault struct {
	t   *testing.T
	srv *httptest.Server

	mu       sync.Mutex
	keys     map[string][]*fakeVersion
	deleted  map[string]bool
	policies map[string]json.RawMessage
	protect  bool // purge protection: a purge is 403
	fail     int  // every request answers this status
	created  []json.RawMessage
}

type fakeVersion struct {
	id      string
	signer  crypto.Signer
	enabled bool
	expires *time.Time
	created time.Time
}

func newFakeVault(t *testing.T) *fakeVault {
	v := &fakeVault{t: t, keys: map[string][]*fakeVersion{}, deleted: map[string]bool{}, policies: map[string]json.RawMessage{}}
	v.srv = httptest.NewTLSServer(http.HandlerFunc(v.serve))
	t.Cleanup(v.srv.Close)
	return v
}

type fakeToken struct{}

func (fakeToken) GetToken(context.Context, policy.TokenRequestOptions) (azcore.AccessToken, error) {
	return azcore.AccessToken{Token: "fake", ExpiresOn: time.Now().Add(time.Hour)}, nil
}

func (v *fakeVault) ops() AzKVOps {
	c, err := azkeys.NewClient(v.srv.URL, fakeToken{}, &azkeys.ClientOptions{ClientOptions: azcore.ClientOptions{
		Transport: v.srv.Client(), Retry: policy.RetryOptions{MaxRetries: -1}}, DisableChallengeResourceVerification: true})
	if err != nil {
		v.t.Fatal(err)
	}
	return c
}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func fakeAnswer(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if body != nil {
		_ = json.NewEncoder(w).Encode(body)
	}
}

func fakeError(w http.ResponseWriter, status int, code string) {
	fakeAnswer(w, status, map[string]any{"error": map[string]string{"code": code, "message": code}})
}

// rotate adds a version of the key's kind, as the vault's rotation does.
func (v *fakeVault) rotate(name string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	last := v.keys[name][len(v.keys[name])-1]
	v.keys[name] = append(v.keys[name], newFakeVersion(v.t, last.signer.Public(), len(v.keys[name])))
}

func newFakeVersion(t *testing.T, like crypto.PublicKey, n int) *fakeVersion {
	var signer crypto.Signer
	var err error
	switch k := like.(type) {
	case *rsa.PublicKey:
		signer, err = rsa.GenerateKey(rand.Reader, k.N.BitLen())
	case *ecdsa.PublicKey:
		signer, err = ecdsa.GenerateKey(k.Curve, rand.Reader)
	}
	if err != nil {
		t.Fatal(err)
	}
	return &fakeVersion{id: fmt.Sprintf("v%02d", n), signer: signer, enabled: true, created: time.Now().Add(time.Duration(n) * time.Second)}
}

func (v *fakeVault) jwk(name string, ver *fakeVersion) map[string]any {
	k := map[string]any{"kid": v.srv.URL + "/keys/" + name + "/" + ver.id}
	switch p := ver.signer.Public().(type) {
	case *rsa.PublicKey:
		k["kty"], k["n"], k["e"] = "RSA", b64u(p.N.Bytes()), b64u(big.NewInt(int64(p.E)).Bytes())
	case *ecdsa.PublicKey:
		raw, _ := p.Bytes()
		size := (p.Curve.Params().BitSize + 7) / 8
		k["kty"], k["crv"], k["x"], k["y"] = "EC", p.Curve.Params().Name, b64u(raw[1:1+size]), b64u(raw[1+size:])
	}
	return k
}

func fakeAttrs(ver *fakeVersion) map[string]any {
	a := map[string]any{"enabled": ver.enabled, "created": ver.created.Unix(), "exportable": false}
	if ver.expires != nil {
		a["exp"] = ver.expires.Unix()
	}
	return a
}

func (v *fakeVault) serve(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		w.Header().Set("WWW-Authenticate", `Bearer authorization="https://login.microsoftonline.com/tenant", resource="https://vault.azure.net"`)
		fakeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.fail != 0 {
		fakeError(w, v.fail, "Failed")
		return
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	switch {
	case len(parts) == 2 && parts[0] == "deletedkeys" && r.Method == http.MethodDelete:
		switch {
		case !v.deleted[parts[1]]:
			fakeError(w, http.StatusNotFound, "KeyNotFound")
		case v.protect:
			fakeError(w, http.StatusForbidden, "Forbidden")
		default:
			delete(v.deleted, parts[1])
			w.WriteHeader(http.StatusNoContent)
		}
		return
	case len(parts) < 2 || parts[0] != "keys":
		fakeError(w, http.StatusNotFound, "NotFound")
		return
	}
	name := parts[1]
	versions := v.keys[name]
	switch {
	case len(parts) == 3 && parts[2] == "create" && r.Method == http.MethodPost:
		var body struct {
			Kty     string `json:"kty"`
			KeySize int    `json:"key_size"`
			Crv     string `json:"crv"`
		}
		raw, _ := readAll(r)
		v.created = append(v.created, raw)
		_ = json.Unmarshal(raw, &body)
		var like crypto.PublicKey
		switch {
		case (body.Kty == "RSA" || body.Kty == "RSA-HSM") && (body.KeySize == 2048 || body.KeySize == 3072 || body.KeySize == 4096):
			like = &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), uint(body.KeySize-1)), E: 65537}
		case (body.Kty == "EC" || body.Kty == "EC-HSM") && body.Crv == "P-256":
			like = &ecdsa.PublicKey{Curve: elliptic.P256()}
		case (body.Kty == "EC" || body.Kty == "EC-HSM") && body.Crv == "P-384":
			like = &ecdsa.PublicKey{Curve: elliptic.P384()}
		default:
			fakeError(w, http.StatusBadRequest, "BadParameter")
			return
		}
		ver := newFakeVersion(v.t, like, len(versions))
		v.keys[name] = append(versions, ver)
		fakeAnswer(w, http.StatusOK, map[string]any{"key": v.jwk(name, ver), "attributes": fakeAttrs(ver)})
	case len(versions) == 0:
		fakeError(w, http.StatusNotFound, "KeyNotFound")
	case len(parts) == 3 && parts[2] == "versions" && r.Method == http.MethodGet:
		var list []any
		for _, ver := range versions {
			list = append(list, map[string]any{"kid": v.srv.URL + "/keys/" + name + "/" + ver.id, "attributes": fakeAttrs(ver)})
		}
		fakeAnswer(w, http.StatusOK, map[string]any{"value": list})
	case len(parts) == 3 && parts[2] == "rotationpolicy" && r.Method == http.MethodPut:
		raw, _ := readAll(r)
		var p struct {
			LifetimeActions []struct {
				Trigger struct {
					TimeAfterCreate string `json:"timeAfterCreate"`
				} `json:"trigger"`
			} `json:"lifetimeActions"`
		}
		_ = json.Unmarshal(raw, &p)
		for _, a := range p.LifetimeActions {
			if a.Trigger.TimeAfterCreate != "" && a.Trigger.TimeAfterCreate < "P28D" && len(a.Trigger.TimeAfterCreate) <= 4 {
				fakeError(w, http.StatusBadRequest, "BadParameter") // under 28 days (P1D-P27D)
				return
			}
		}
		v.policies[name] = raw
		fakeAnswer(w, http.StatusOK, json.RawMessage(raw))
	case len(parts) == 2 && r.Method == http.MethodDelete:
		delete(v.keys, name)
		v.deleted[name] = true
		fakeAnswer(w, http.StatusOK, map[string]any{"recoveryId": v.srv.URL + "/deletedkeys/" + name})
	case len(parts) == 3 && r.Method == http.MethodGet:
		for _, ver := range versions {
			if ver.id == parts[2] {
				fakeAnswer(w, http.StatusOK, map[string]any{"key": v.jwk(name, ver), "attributes": fakeAttrs(ver)})
				return
			}
		}
		fakeError(w, http.StatusNotFound, "KeyNotFound")
	case len(parts) == 4 && parts[3] == "sign" && r.Method == http.MethodPost:
		var body struct {
			Alg   string `json:"alg"`
			Value string `json:"value"`
		}
		raw, _ := readAll(r)
		_ = json.Unmarshal(raw, &body)
		digest, _ := base64.RawURLEncoding.DecodeString(strings.TrimRight(body.Value, "="))
		var ver *fakeVersion
		for _, x := range versions {
			if x.id == parts[2] {
				ver = x
			}
		}
		if ver == nil || !ver.enabled {
			fakeError(w, http.StatusForbidden, "Forbidden")
			return
		}
		h := map[string]crypto.Hash{"256": crypto.SHA256, "384": crypto.SHA384, "512": crypto.SHA512}[body.Alg[2:]]
		var sig []byte
		var err error
		switch body.Alg[:2] {
		case "RS":
			sig, err = rsa.SignPKCS1v15(rand.Reader, ver.signer.(*rsa.PrivateKey), h, digest)
		case "PS":
			sig, err = rsa.SignPSS(rand.Reader, ver.signer.(*rsa.PrivateKey), h, digest, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		case "ES":
			k := ver.signer.(*ecdsa.PrivateKey)
			var rr, ss *big.Int
			rr, ss, err = ecdsa.Sign(rand.Reader, k, digest)
			if err == nil {
				size := (k.Curve.Params().BitSize + 7) / 8
				sig = append(pad(rr.Bytes(), size), pad(ss.Bytes(), size)...)
			}
		}
		if err != nil || h == 0 {
			fakeError(w, http.StatusBadRequest, "BadParameter")
			return
		}
		fakeAnswer(w, http.StatusOK, map[string]any{"kid": v.srv.URL + "/keys/" + name + "/" + ver.id, "value": b64u(sig)})
	default:
		fakeError(w, http.StatusBadRequest, "BadParameter")
	}
}

func readAll(r *http.Request) ([]byte, error) {
	defer r.Body.Close()
	var b strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := r.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			return []byte(b.String()), nil
		}
	}
}

// every Key Vault algorithm: a key made non-exportable, its version's public half, a signature (ES as DER) that
// verifies; Ed25519 and ML-DSA not made
func TestAzKVMakesAndSigns(t *testing.T) {
	v := newFakeVault(t)
	m := AzKVMaker{Ops: v.ops()}
	ctx := context.Background()
	for _, name := range []string{"rsa-2048-pkcs1v15-sha256", "rsa-2048-pss-sha512", "rsa-3072-pkcs1v15-sha384",
		"ecdsa-p256-sha256", "ecdsa-p384-sha384"} {
		a, _ := Lookup(name)
		if !m.Serves(a) {
			t.Fatalf("%s not served", name)
		}
		key, err := m.Make(ctx, a, "")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		vs, err := m.Versions(ctx, key, a)
		if err != nil || len(vs) != 1 {
			t.Fatalf("%s: %v %v", name, vs, err)
		}
		d := digest(a.Hash, []byte("x"))
		sig, err := m.Sign(ctx, key, vs[0].ID, a, d)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := Verify(a, vs[0].Public, d, sig, ""); err != nil {
			t.Fatalf("%s: Key Vault's signature: %v", name, err)
		}
	}
	if !strings.Contains(string(v.created[0]), `"exportable":false`) || strings.Contains(string(v.created[0]), "release_policy") {
		t.Fatalf("made exportable: %s", v.created[0])
	}
	for _, name := range []string{"ed25519", "ml-dsa-65"} {
		a, _ := Lookup(name)
		if m.Serves(a) {
			t.Errorf("%s served", name)
		}
		if _, err := m.Make(ctx, a, ""); !errors.Is(err, ErrKeyType) {
			t.Errorf("%s: %v", name, err)
		}
	}
	hsm := AzKVMaker{Ops: v.ops(), HSM: true}
	a, _ := Lookup("ecdsa-p256-sha256")
	if _, err := hsm.Make(ctx, a, ""); err != nil || !strings.Contains(string(v.created[len(v.created)-1]), `"EC-HSM"`) {
		t.Fatalf("hsm: %v %s", err, v.created[len(v.created)-1])
	}
}

// the rotation policy: days, 28 at least; a rotation in the vault adds a version; a disabled or expired version is
// not listed; delete and purge, purge protection said
func TestAzKVRotationAndDelete(t *testing.T) {
	v := newFakeVault(t)
	m := AzKVMaker{Ops: v.ops()}
	ctx := context.Background()
	a, _ := Lookup("ecdsa-p256-sha256")
	for _, bad := range []string{"12h", "27d", "30m"} {
		if _, err := m.Make(ctx, a, bad); !errors.Is(err, ErrKeyType) {
			t.Errorf("rotation %s: %v", bad, err)
		}
	}
	key, err := m.Make(ctx, a, "90d")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(v.policies[key]), `"timeAfterCreate":"P90D"`) || !strings.Contains(string(v.policies[key]), `"Rotate"`) {
		t.Fatalf("policy: %s", v.policies[key])
	}
	if err := m.SetRotation(ctx, key, ""); err != nil || strings.Contains(string(v.policies[key]), "Rotate") {
		t.Fatalf("rotation off: %v %s", err, v.policies[key])
	}
	v.rotate(key)
	vs, err := m.Versions(ctx, key, a)
	if err != nil || len(vs) != 2 || vs[0].Public.Fingerprint == vs[1].Public.Fingerprint {
		t.Fatalf("after a rotation: %v %v", vs, err)
	}
	d := digest(a.Hash, []byte("x"))
	if sig, err := m.Sign(ctx, key, vs[0].ID, a, d); err != nil || Verify(a, vs[0].Public, d, sig, "") != nil {
		t.Fatalf("the older version: %v", err)
	}
	v.mu.Lock()
	past := time.Now().Add(-time.Hour)
	v.keys[key][0].expires = &past
	v.mu.Unlock()
	if vs, _ := m.Versions(ctx, key, a); len(vs) != 1 || vs[0].ID != "v01" {
		t.Fatalf("an expired version listed: %v", vs)
	}
	if err := m.Destroy(ctx, key); err != nil {
		t.Fatal(err)
	}
	if v.deleted[key] {
		t.Fatal("deleted, not purged")
	}
	if _, err := m.Versions(ctx, key, a); !errors.Is(err, material.ErrKeyGone) {
		t.Fatalf("after destroy: %v", err)
	}
	if err := m.Destroy(ctx, key); err != nil {
		t.Fatalf("a destroy of one gone: %v", err)
	}
	v.protect = true
	key2, _ := m.Make(ctx, a, "")
	if err := m.Destroy(ctx, key2); !errors.Is(err, ErrPurgeRefused) {
		t.Fatalf("under purge protection: %v", err)
	}
}

// failures by class: 403 refused, 429 and 5xx unavailable
func TestAzKVFailures(t *testing.T) {
	v := newFakeVault(t)
	m := AzKVMaker{Ops: v.ops()}
	a, _ := Lookup("ecdsa-p256-sha256")
	key, _ := m.Make(context.Background(), a, "")
	for status, want := range map[int]error{403: material.ErrKeyRefused, 429: material.ErrKeyUnavailable, 503: material.ErrKeyUnavailable} {
		v.fail = status
		if _, err := m.Versions(context.Background(), key, a); !errors.Is(err, want) {
			t.Errorf("%d: %v", status, err)
		}
	}
}

// a source's keys made outside: within allow[].keys, never the made vault nor the service's own keys
func TestAzKVSourceParse(t *testing.T) {
	s := AzKVSource{Allow: []AzKVAllow{{Vault: "corp-kv", Keys: []string{"release-"}}}, Made: "tresor-sign",
		Reserved: map[string]bool{"corp-kv/release-kek": true}}
	if key, err := s.Parse("Corp-KV/release-2026"); err != nil || key != "corp-kv/release-2026" {
		t.Fatalf("%q %v", key, err)
	}
	for _, where := range []string{"corp-kv/other", "tresor-sign/k0a", "corp-kv/release-kek", "corp-kv", "corp-kv/a/b", "x/release-1"} {
		if _, err := s.Parse(where); err == nil {
			t.Errorf("%s admitted", where)
		}
	}
}
