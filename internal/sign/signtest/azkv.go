// Package signtest is a Key Vault's keys for the tests of sign (spec 046): an HTTPS server speaking the vault's REST
// for create (RSA, EC), versions, a version's public JWK, sign (RS*, PS*, ES* as r‖s), the rotation policy, delete
// and purge - with the vault's authentication challenge - reached by the azkeys client.
package signtest

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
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
)

// fakeVault is a Key Vault's keys as sign uses them: create (RSA, EC), versions, a version's public JWK, sign (RS*,
// PS*, ES* as r‖s), the rotation policy, delete and purge - over TLS, with the vault's authentication challenge.
type Vault struct {
	t   *testing.T
	srv *httptest.Server

	mu            sync.Mutex
	keys          map[string][]*fakeVersion
	Deleted       map[string]bool
	pendingDelete map[string]int
	Policies      map[string]json.RawMessage
	Protect       bool              // purge protection: a purge is 403
	Fail          int               // every request answers this status
	Created       []json.RawMessage // the creations' bodies
}

type fakeVersion struct {
	id      string
	signer  crypto.Signer
	enabled bool
	expires *time.Time
	created time.Time
}

// NewVault starts a vault, closed with the test.
func NewVault(t *testing.T) *Vault {
	v := &Vault{t: t, keys: map[string][]*fakeVersion{}, Deleted: map[string]bool{}, pendingDelete: map[string]int{}, Policies: map[string]json.RawMessage{}}
	v.srv = httptest.NewTLSServer(http.HandlerFunc(v.serve))
	t.Cleanup(v.srv.Close)
	return v
}

type fakeToken struct{}

func (fakeToken) GetToken(context.Context, policy.TokenRequestOptions) (azcore.AccessToken, error) {
	return azcore.AccessToken{Token: "fake", ExpiresOn: time.Now().Add(time.Hour)}, nil
}

// Ops is the azkeys client reaching the vault.
func (v *Vault) Ops() *azkeys.Client {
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

// Rotate adds a version of the key's kind, as the vault's rotation does.
func (v *Vault) Rotate(name string) {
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

func (v *Vault) jwk(name string, ver *fakeVersion) map[string]any {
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

func (v *Vault) serve(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		w.Header().Set("WWW-Authenticate", `Bearer authorization="https://login.microsoftonline.com/tenant", resource="https://vault.azure.net"`)
		fakeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.Fail != 0 {
		fakeError(w, v.Fail, "Failed")
		return
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	switch {
	case len(parts) == 2 && parts[0] == "deletedkeys" && r.Method == http.MethodGet:
		switch {
		case !v.Deleted[parts[1]]:
			fakeError(w, http.StatusNotFound, "KeyNotFound")
		case v.pendingDelete[parts[1]] > 0: // the deletion still completing
			v.pendingDelete[parts[1]]--
			fakeError(w, http.StatusNotFound, "KeyNotFound")
		default:
			fakeAnswer(w, http.StatusOK, map[string]any{"recoveryId": v.srv.URL + "/deletedkeys/" + parts[1]})
		}
		return
	case len(parts) == 2 && parts[0] == "deletedkeys" && r.Method == http.MethodDelete:
		switch {
		case !v.Deleted[parts[1]]:
			fakeError(w, http.StatusNotFound, "KeyNotFound")
		case v.Protect:
			fakeError(w, http.StatusForbidden, "Forbidden")
		default:
			delete(v.Deleted, parts[1])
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
		v.Created = append(v.Created, raw)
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
			var days int
			if _, err := fmt.Sscanf(a.Trigger.TimeAfterCreate, "P%dD", &days); a.Trigger.TimeAfterCreate != "" && (err != nil || days < 7) {
				fakeError(w, http.StatusBadRequest, "BadParameter") // Key Vault's minimum rotation time: 7 days
				return
			}
		}
		v.Policies[name] = raw
		fakeAnswer(w, http.StatusOK, json.RawMessage(raw))
	case len(parts) == 2 && r.Method == http.MethodDelete:
		delete(v.keys, name)
		v.Deleted[name] = true
		v.pendingDelete[name] = 2 // read as missing twice before the deletion completes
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
	return io.ReadAll(r.Body)
}

// Expire sets a version's expiry (by its order, oldest first).
func (v *Vault) Expire(name string, i int, at time.Time) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.keys[name][i].expires = &at
}

// Names are the keys the vault holds.
func (v *Vault) Names() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	var out []string
	for k := range v.keys {
		out = append(out, k)
	}
	return out
}

func pad(b []byte, n int) []byte {
	if len(b) >= n {
		return b
	}
	return append(make([]byte, n-len(b)), b...)
}
