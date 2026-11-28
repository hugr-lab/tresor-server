// Package kvtest is a Key Vault's keys for the tests (spec 039): an HTTPS server speaking the vault's REST - the
// challenge of its authentication, a key's versions listed (one a page), a version read (its public JWK only),
// unwrapKey and decrypt with RSA-OAEP-256 - reached by the azkeys client as the service builds it. A version is
// one of the tests' RSA keys; what it decrypts is recorded, so a test sees the bytes the service sent.
package kvtest

import (
	"context"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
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

	"github.com/hugr-lab/tresor-server/internal/material/azurekeyvault"
)

// Vault is a fake Key Vault's keys.
type Vault struct {
	URL string
	srv *httptest.Server

	mu       sync.Mutex
	keys     map[string][]*Version // by name, oldest first
	failure  *failure
	delay    time.Duration
	lists    int
	ops      int
	requests int
	received [][]byte
	algs     []string
}

// Version is one version of a key.
type Version struct {
	ID                 string
	Key                *rsa.PrivateKey
	Enabled            bool
	Ops                []string
	NotBefore, Expires *time.Time
	Created            time.Time // each Add a second after the last: the newest is the last added
}

type failure struct {
	status     int
	code       string
	retryAfter string
	on         string // "": every request; "ops": unwrapKey and decrypt; "get": reading a version; "list": listing
}

// New starts a vault, closed with the test.
func New(t *testing.T) *Vault {
	t.Helper()
	v := &Vault{keys: map[string][]*Version{}}
	v.srv = httptest.NewTLSServer(http.HandlerFunc(v.serve))
	v.URL = v.srv.URL
	t.Cleanup(v.srv.Close)
	return v
}

// Add imports key as a new version of name, allowed ops (default unwrapKey, decrypt); its version id.
func (v *Vault) Add(name string, key *rsa.PrivateKey, ops ...string) string {
	if len(ops) == 0 {
		ops = []string{"unwrapKey", "decrypt"}
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	n := 0
	for _, list := range v.keys {
		n += len(list)
	}
	id := fmt.Sprintf("%032x", n+1)
	v.keys[name] = append(v.keys[name], &Version{ID: id, Key: key, Enabled: true, Ops: ops,
		Created: time.Unix(1_700_000_000+int64(n), 0)})
	return id
}

// SetEnabled enables or disables a version.
func (v *Vault) SetEnabled(name, id string, enabled bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, ver := range v.keys[name] {
		if ver.ID == id {
			ver.Enabled = enabled
		}
	}
}

// Fail makes the requests on names ("": every one; "ops": unwrapKey and decrypt; "get": reading a version; "list":
// listing the versions) answer status with code, and a Retry-After when given; 0 heals it.
func (v *Vault) Fail(status int, code, retryAfter, on string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if status == 0 {
		v.failure = nil
		return
	}
	v.failure = &failure{status: status, code: code, retryAfter: retryAfter, on: on}
}

// Delay holds every answer so long (a vault that does not answer in time).
func (v *Vault) Delay(d time.Duration) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.delay = d
}

// Counts are the listings of versions, and the unwrapKey or decrypt calls, made so far.
func (v *Vault) Counts() (lists, ops int) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.lists, v.ops
}

// Requests are the authenticated requests made so far, failed ones too.
func (v *Vault) Requests() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.requests
}

// SetDates sets a version's not-before and expiry (nil: none).
func (v *Vault) SetDates(name, id string, notBefore, expires *time.Time) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, ver := range v.keys[name] {
		if ver.ID == id {
			ver.NotBefore, ver.Expires = notBefore, expires
		}
	}
}

// Algs are the algorithms unwrapKey and decrypt were asked, in order.
func (v *Vault) Algs() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return append([]string(nil), v.algs...)
}

// Received are the ciphertexts unwrapKey and decrypt were sent, in order.
func (v *Vault) Received() [][]byte {
	v.mu.Lock()
	defer v.mu.Unlock()
	return append([][]byte(nil), v.received...)
}

// KeyOps reaches the vault as the source does, whatever vault URL it names: the azkeys client, over the test
// server's TLS, a fake token, short retries.
func (v *Vault) KeyOps() func(vaultURL string) (azurekeyvault.KeyOps, error) {
	return v.KeyOpsWith(token{})
}

// KeyOpsWith is KeyOps with another credential.
func (v *Vault) KeyOpsWith(cred azcore.TokenCredential) func(vaultURL string) (azurekeyvault.KeyOps, error) {
	return func(string) (azurekeyvault.KeyOps, error) {
		return azkeys.NewClient(v.URL, cred, &azkeys.ClientOptions{
			ClientOptions: azcore.ClientOptions{Transport: v.srv.Client(),
				Retry: policy.RetryOptions{MaxRetries: 1, RetryDelay: time.Millisecond, MaxRetryDelay: 10 * time.Millisecond}},
			DisableChallengeResourceVerification: true,
		})
	}
}

type token struct{}

func (token) GetToken(context.Context, policy.TokenRequestOptions) (azcore.AccessToken, error) {
	return azcore.AccessToken{Token: "kvtest", ExpiresOn: time.Now().Add(time.Hour)}, nil
}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (v *Vault) kid(name, id string) string { return v.URL + "/keys/" + name + "/" + id }

func answer(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func vaultError(w http.ResponseWriter, status int, code string) {
	answer(w, status, map[string]any{"error": map[string]string{"code": code, "message": code}})
}

func (v *Vault) serve(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		// Key Vault's challenge: the client learns where to get its token, then sends the request again
		w.Header().Set("WWW-Authenticate", `Bearer authorization="https://login.microsoftonline.com/tenant", resource="https://vault.azure.net"`)
		vaultError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	v.mu.Lock()
	delay, fail := v.delay, v.failure
	v.requests++
	v.mu.Unlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return
		}
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) < 2 || parts[0] != "keys" {
		vaultError(w, http.StatusNotFound, "NotFound")
		return
	}
	isOp := len(parts) == 4 && r.Method == http.MethodPost
	isList := len(parts) == 3 && parts[2] == "versions"
	target := map[bool]string{true: "ops"}[isOp]
	if isList {
		target = "list"
	} else if len(parts) == 3 && r.Method == http.MethodGet {
		target = "get"
	}
	if fail != nil && (fail.on == "" || fail.on == target) {
		if fail.retryAfter != "" {
			w.Header().Set("Retry-After", fail.retryAfter)
		}
		vaultError(w, fail.status, fail.code)
		return
	}
	name := parts[1]
	v.mu.Lock()
	versions := append([]*Version(nil), v.keys[name]...)
	v.mu.Unlock()
	if len(versions) == 0 {
		vaultError(w, http.StatusNotFound, "KeyNotFound")
		return
	}
	switch {
	case len(parts) == 3 && parts[2] == "versions" && r.Method == http.MethodGet:
		v.list(w, r, name, versions)
	case len(parts) == 3 && r.Method == http.MethodGet:
		ver := find(versions, parts[2])
		if ver == nil {
			vaultError(w, http.StatusNotFound, "KeyNotFound")
			return
		}
		answer(w, http.StatusOK, map[string]any{
			"key": map[string]any{"kid": v.kid(name, ver.ID), "kty": "RSA", "key_ops": ver.Ops,
				"n": b64u(ver.Key.N.Bytes()), "e": b64u(big.NewInt(int64(ver.Key.E)).Bytes())},
			"attributes": attributes(ver)})
	case isOp && (parts[3] == "unwrapkey" || parts[3] == "decrypt"):
		v.decrypt(w, r, name, find(versions, parts[2]), parts[3])
	default:
		vaultError(w, http.StatusBadRequest, "BadParameter")
	}
}

// attributes are a version's, as Key Vault has them: its dates in Unix seconds.
func attributes(ver *Version) map[string]any {
	a := map[string]any{"enabled": ver.Enabled, "created": ver.Created.Unix()}
	if ver.NotBefore != nil {
		a["nbf"] = ver.NotBefore.Unix()
	}
	if ver.Expires != nil {
		a["exp"] = ver.Expires.Unix()
	}
	return a
}

func find(versions []*Version, id string) *Version {
	for _, ver := range versions {
		if ver.ID == id {
			return ver
		}
	}
	return nil
}

// list answers one version a page: the client follows nextLink.
func (v *Vault) list(w http.ResponseWriter, r *http.Request, name string, versions []*Version) {
	v.mu.Lock()
	if r.URL.Query().Get("$skiptoken") == "" {
		v.lists++
	}
	v.mu.Unlock()
	i := 0
	if skip := r.URL.Query().Get("$skiptoken"); skip != "" {
		_, _ = fmt.Sscanf(skip, "%d", &i)
	}
	body := map[string]any{"value": []any{}}
	if i < len(versions) {
		ver := versions[i]
		body["value"] = []any{map[string]any{"kid": v.kid(name, ver.ID), "attributes": map[string]any{"enabled": ver.Enabled}}}
		if i+1 < len(versions) {
			body["nextLink"] = fmt.Sprintf("%s/keys/%s/versions?api-version=%s&$skiptoken=%d", v.URL, name,
				r.URL.Query().Get("api-version"), i+1)
		}
	}
	answer(w, http.StatusOK, body)
}

// decrypt is unwrapKey or decrypt: RSA-OAEP-256 or RSA-OAEP (SHA-1), a key allowed the operation, enabled - Key
// Vault's 400 for a ciphertext that does not decrypt, its 403 for a disabled key or an operation not allowed.
func (v *Vault) decrypt(w http.ResponseWriter, r *http.Request, name string, ver *Version, op string) {
	var body struct {
		Alg   string `json:"alg"`
		Value string `json:"value"`
	}
	if ver == nil {
		vaultError(w, http.StatusNotFound, "KeyNotFound")
		return
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil || (body.Alg != "RSA-OAEP-256" && body.Alg != "RSA-OAEP") {
		vaultError(w, http.StatusBadRequest, "BadParameter")
		return
	}
	ct, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(body.Value, "="))
	if err != nil {
		vaultError(w, http.StatusBadRequest, "BadParameter")
		return
	}
	v.mu.Lock()
	v.ops++
	v.received = append(v.received, ct)
	v.mu.Unlock()
	allowed := false
	for _, o := range ver.Ops {
		allowed = allowed || strings.EqualFold(o, map[string]string{"unwrapkey": "unwrapKey", "decrypt": "decrypt"}[op])
	}
	if !ver.Enabled { // as Key Vault answers: 403 Forbidden, innererror KeyDisabled
		answer(w, http.StatusForbidden, map[string]any{"error": map[string]any{"code": "Forbidden", "message": "Forbidden",
			"innererror": map[string]string{"code": "KeyDisabled"}}})
		return
	}
	if !allowed {
		vaultError(w, http.StatusForbidden, "Forbidden")
		return
	}
	hash := sha256.New()
	if body.Alg == "RSA-OAEP" {
		hash = sha1.New()
	}
	v.mu.Lock()
	v.algs = append(v.algs, body.Alg)
	v.mu.Unlock()
	out, err := rsa.DecryptOAEP(hash, nil, ver.Key, ct, nil)
	if err != nil {
		vaultError(w, http.StatusBadRequest, "BadParameter")
		return
	}
	answer(w, http.StatusOK, map[string]any{"kid": v.kid(name, ver.ID), "value": b64u(out)})
}
