package api

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/hugr-lab/tresor-server/internal/audit"
	"github.com/hugr-lab/tresor-server/internal/clientauth"
	"github.com/hugr-lab/tresor-server/internal/config"
	"github.com/hugr-lab/tresor-server/internal/mint"
	"github.com/hugr-lab/tresor-server/internal/testidp"
)

const mintedSecret = `{"type":"http","provider":"token_exchange","scope":["https://echo.example"],
  "params":{"audience":"echo-api","extra_http_headers":{"type":"MAP(VARCHAR, VARCHAR)","value":{"X-From":"tresor"}}},
  "redact_keys":[]}`

// claimsOf reads a minted token's payload (the test IdP signed it; only its claims matter here).
func claimsOf(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", token)
	}
	data, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var out map[string]any
	_ = json.Unmarshal(data, &out)
	return out
}

func (f *fixture) mintedMaterial(token string, headers ...string) (string, map[string]any, reply) {
	f.t.Helper()
	r := f.do("GET", "/v1/secrets/echo", token, "", headers...)
	if r.status != 200 {
		return "", nil, r
	}
	body := r.json(f.t)
	bearer, _ := body["params"].(map[string]any)["bearer_token"].(string)
	return bearer, body, r
}

func TestMintedValidation(t *testing.T) {
	f := newFixture(t, "")
	for name, body := range map[string]string{
		"a type with no token": `{"type":"s3","provider":"token_exchange","params":{"audience":"x"}}`,
		"no audience":          `{"type":"http","provider":"token_exchange","params":{}}`,
		"a token of its own":   `{"type":"http","provider":"token_exchange","params":{"audience":"x","bearer_token":"t"}}`,
		"quack with its token": `{"type":"quack","provider":"token_exchange","params":{"audience":"x","token":"t"}}`,
		"an audience not text": `{"type":"http","provider":"token_exchange","params":{"audience":{"type":"INTEGER","value":1}}}`,
		"this service's own":   `{"type":"http","provider":"token_exchange","params":{"audience":"duckdb-secrets"}}`,
		"a scope not text":     `{"type":"http","provider":"token_exchange","params":{"audience":"x","scope":{"type":"INTEGER","value":1}}}`,
		"its token, any case":  `{"type":"http","provider":"token_exchange","params":{"audience":"x","BEARER_TOKEN":"t"}}`,
	} {
		if r := f.do("PUT", "/v1/secrets/m", f.admin, body); r.status != 422 {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
	r := f.do("PUT", "/v1/secrets/echo", f.admin, mintedSecret)
	if r.status != 201 || r.json(t)["dynamic"] != true {
		t.Fatalf("a minted secret is dynamic: %d %s", r.status, r.body)
	}
}

// a user reading directly gets a token of their own for the audience, minted on demand and cached
func TestMintedDirect(t *testing.T) {
	f := newFixture(t, "")
	f.do("PUT", "/v1/secrets/echo", f.admin, mintedSecret)
	f.do("PUT", "/v1/secrets/echo/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	bearer, body, r := f.mintedMaterial(f.alice)
	if bearer == "" {
		t.Fatalf("material: %d %s", r.status, r.body)
	}
	if c := claimsOf(t, bearer); c["sub"] != "alice-id" || c["aud"] != "echo-api" {
		t.Fatalf("the token is alice's, for echo-api: %v", c)
	}
	if !strings.Contains(string(r.body), `"X-From"`) || !strings.Contains(string(r.body), `"bearer_token"`) {
		t.Fatalf("the other params pass through, the token is redacted: %s", r.body)
	}
	if redact := body["redact_keys"].([]any); len(redact) != 1 || redact[0] != "bearer_token" {
		t.Fatalf("redact_keys: %v", redact)
	}
	if expires, err := time.Parse(time.RFC3339, body["expires_at"].(string)); err != nil || time.Until(expires) > 6*time.Minute {
		t.Fatalf("expires_at: %v", body["expires_at"])
	}
	f.idp.LastForm = nil
	if again, _, _ := f.mintedMaterial(f.alice); again != bearer || f.idp.Exchanges != 1 {
		t.Fatalf("cached until it nears its expiry: %d exchanges", f.idp.Exchanges)
	}
	if strings.Contains(f.logs.String(), bearer) || strings.Contains(f.logs.String(), f.alice) {
		t.Fatal("a token reached the log")
	}
}

// under a delegation grant the token is the grant's user's - minted at the exchange with a refresh token,
// renewed from it - never the server's
func TestMintedUnderGrant(t *testing.T) {
	f := newFixture(t, "")
	node := f.idp.Service(t, "duckdb-secrets", "node", "nodes")
	f.do("PUT", "/v1/secrets/echo", f.admin, mintedSecret)
	f.do("PUT", "/v1/secrets/echo/grants/n", f.admin, `{"principal":"role:nodes","verbs":["use"]}`)
	f.do("PUT", "/v1/secrets/echo/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`) // alice's own, through the node (spec 043)
	g, r := f.grantFor(node, f.alice)
	if g == "" {
		t.Fatalf("exchange: %d %s", r.status, r.body)
	}
	if f.idp.Exchanges != 1 || f.idp.LastForm.Get("requested_token_type") != "urn:ietf:params:oauth:token-type:refresh_token" {
		t.Fatalf("the grant's exchange asks for a refresh token: %d %v", f.idp.Exchanges, f.idp.LastForm)
	}
	bearer, _, r := f.mintedMaterial(node, "Delegation", g)
	if bearer == "" {
		t.Fatalf("under the grant: %d %s", r.status, r.body)
	}
	if c := claimsOf(t, bearer); c["sub"] != "alice-id" || c["aud"] != "echo-api" {
		t.Fatalf("the grant's user's token, never the node's: %v", c)
	}
	// carol, with no roles: nothing through the node, though the node itself holds use (spec 043)
	if cg, _ := f.grantFor(node, f.carol); f.do("GET", "/v1/secrets/echo", node, "", "Delegation", cg).status != 404 {
		t.Fatal("carol through the node")
	}
	// the node itself holds use too, and reads it as itself: its own token
	own, _, _ := f.mintedMaterial(node)
	if c := claimsOf(t, own); c["sub"] != "sa-node" {
		t.Fatalf("the node as itself: %v", c)
	}
	// near its expiry the user's token is renewed from the refresh token
	f.srv.now = func() time.Time { return time.Now().Add(290 * time.Second) }
	renewed, _, r := f.mintedMaterial(node, "Delegation", g)
	if renewed == "" || f.idp.Refreshed != 1 || claimsOf(t, renewed)["sub"] != "alice-id" {
		t.Fatalf("renewed: %d %s (refreshes %d)", r.status, r.body, f.idp.Refreshed)
	}
	// the user's IdP session ends: nothing more is minted for her
	f.idp.Kill()
	f.srv.now = func() time.Time { return time.Now().Add(590 * time.Second) }
	if _, _, r := f.mintedMaterial(node, "Delegation", g); r.status != 403 || r.problemType(t) != "mint_refused" ||
		!strings.Contains(string(r.body), "session at the identity provider has ended") {
		t.Fatalf("after the IdP session: %d %s", r.status, r.body)
	}
	if _, _, r := f.mintedMaterial(node, "Delegation", g); !strings.Contains(string(r.body), "session at the identity provider has ended") {
		t.Fatalf("and it stays said: %d %s", r.status, r.body)
	}
	f.srv.now = time.Now
	// a secret the user was granted after the grant was made: minted lazily from the grant's subject token
	// while it lives (an outage at the exchange heals the same way); after it, a new session mints it
	f.do("PUT", "/v1/secrets/later", f.admin, strings.Replace(mintedSecret, "echo-api", "later-api", 1))
	f.do("PUT", "/v1/secrets/later/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	if r := f.do("GET", "/v1/secrets/later", node, "", "Delegation", g); r.status != 200 ||
		claimsOf(t, r.json(t)["params"].(map[string]any)["bearer_token"].(string))["sub"] != "alice-id" {
		t.Fatalf("a secret newer than the grant, while its subject token lives: %d %s", r.status, r.body)
	}
	f.do("PUT", "/v1/secrets/later2", f.admin, strings.Replace(mintedSecret, "echo-api", "later2-api", 1))
	f.do("PUT", "/v1/secrets/later2/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	f.srv.now = func() time.Time { return time.Now().Add(6 * time.Minute) }
	if r := f.do("GET", "/v1/secrets/later2", node, "", "Delegation", g); r.status != 403 ||
		r.problemType(t) != "mint_refused" || !strings.Contains(string(r.body), "a new session mints it") {
		t.Fatalf("after the subject token: %d %s", r.status, r.body)
	}
	f.srv.now = time.Now
	// revocation drops the grant, and its tokens with it
	f.do("DELETE", "/v1/delegations/"+g, node, "")
	if r := f.do("GET", "/v1/secrets/echo", node, "", "Delegation", g); r.status != 401 {
		t.Fatalf("a revoked grant: %d", r.status)
	}
	if strings.Contains(f.logs.String(), bearer) {
		t.Fatal("a minted token reached the log")
	}
}

// the grant's exchange mints what its user may use through the server (spec 043): not what only the node was
// granted, and nothing through a server whose actor rule does not list use
func TestExchangeMintsWhatTheUserMayUse(t *testing.T) {
	f := newFixture(t, "")
	node := f.idp.Service(t, "duckdb-secrets", "node", "nodes")
	manager := f.idp.Service(t, "duckdb-secrets", "manager-node")
	f.do("PUT", "/v1/secrets/echo", f.admin, mintedSecret)
	f.do("PUT", "/v1/secrets/echo/grants/n", f.admin, `{"principal":"role:nodes","verbs":["use"]}`)
	if g, r := f.grantFor(node, f.alice); g == "" || f.idp.Exchanges != 0 {
		t.Fatalf("granted to the node only: %d %s, %d exchanges", r.status, r.body, f.idp.Exchanges)
	} else if r := f.do("GET", "/v1/secrets/echo", node, "", "Delegation", g); r.status != 404 {
		t.Fatalf("the node's through alice's grant: %d %s", r.status, r.body)
	}
	f.do("PUT", "/v1/secrets/echo/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	if g, r := f.grantFor(manager, f.alice); g == "" || f.idp.Exchanges != 0 {
		t.Fatalf("a server whose rule has no use: %d %s, %d exchanges", r.status, r.body, f.idp.Exchanges)
	} else if r := f.do("GET", "/v1/secrets/echo", manager, "", "Delegation", g); r.status != 404 {
		t.Fatalf("alice's through a server that passes no use: %d %s", r.status, r.body)
	}
	if g, r := f.grantFor(node, f.alice); g == "" || f.idp.Exchanges != 1 {
		t.Fatalf("alice's own: %d %s, %d exchanges", r.status, r.body, f.idp.Exchanges)
	}
}

// the IdP refuses the user: 403, the IdP's word with what was presented redacted - the user's token is never
// quoted back
func TestMintedRefused(t *testing.T) {
	f := newFixture(t, "")
	f.do("PUT", "/v1/secrets/echo", f.admin, strings.Replace(mintedSecret, "echo-api", "refused-api", 1))
	f.do("PUT", "/v1/secrets/echo/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	_, _, r := f.mintedMaterial(f.alice)
	detail, _ := r.json(t)["detail"].(string)
	if r.status != 403 || r.problemType(t) != "mint_refused" || !strings.Contains(detail, "invalid_grant") ||
		!strings.Contains(detail, "<redacted>") || strings.Contains(string(r.body), f.alice) {
		t.Fatalf("refused: %d %s", r.status, r.body)
	}
	if strings.Contains(f.logs.String(), f.alice) {
		t.Fatal("the user's token reached the log")
	}
}

// the IdP refuses the service's own client (spec 017): the service's problem - 503, the IdP's word in the log
// and not in the answer, nothing kept in a grant; once the operator fixes it, everything mints again
func TestMintedClientRefused(t *testing.T) {
	f := newFixture(t, "")
	node := f.idp.Service(t, "duckdb-secrets", "node", "nodes")
	f.do("PUT", "/v1/secrets/echo", f.admin, mintedSecret)
	f.do("PUT", "/v1/secrets/echo/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	f.do("PUT", "/v1/secrets/echo/grants/n", f.admin, `{"principal":"role:nodes","verbs":["use"]}`)
	unavailable := func(what string, r reply) {
		t.Helper()
		if r.status != 503 || r.problemType(t) != "service_unavailable" || !strings.Contains(string(r.body), "service's own client") ||
			strings.Contains(string(r.body), "invalid_client") || strings.Contains(string(r.body), "app-7f3a") ||
			strings.Contains(string(r.body), f.alice) {
			t.Fatalf("%s: %d %s", what, r.status, r.body)
		}
	}
	good := f.srv.cfg.Issuers[0].Exchange.ClientSecret
	trail := audited(f, audit.All)
	t.Cleanup(func() { f.srv.now = time.Now })

	// directly: a wrong secret, then an app the IdP does not know
	f.srv.cfg.Issuers[0].Exchange.ClientSecret = "wrong"
	_, _, r := f.mintedMaterial(f.alice)
	unavailable("directly, a wrong secret", r)
	if logs := f.logs.String(); !strings.Contains(logs, "level=ERROR") || !strings.Contains(logs, "invalid_client") {
		t.Fatalf("the log, a wrong secret: %s", logs)
	}
	f.srv.cfg.Issuers[0].Exchange.ClientSecret = good
	f.idp.UnauthorizedClient = true
	_, _, r = f.mintedMaterial(f.alice)
	unavailable("directly, an unknown app", r)

	// a grant made meanwhile keeps no refusal: fixed, its token is minted from the subject token
	g, r := f.grantFor(node, f.alice)
	if g == "" {
		t.Fatalf("exchange: %d %s", r.status, r.body)
	}
	_, _, r = f.mintedMaterial(node, "Delegation", g)
	unavailable("under a grant, minted lazily", r)
	f.idp.UnauthorizedClient = false
	if bearer, _, r := f.mintedMaterial(node, "Delegation", g); bearer == "" || claimsOf(t, bearer)["sub"] != "alice-id" {
		t.Fatalf("fixed, the grant mints: %d %s", r.status, r.body)
	}

	// a refresh refused for the client: the refresh token is kept, and renews once fixed
	f.srv.now = func() time.Time { return time.Now().Add(290 * time.Second) }
	f.idp.UnauthorizedClient = true
	_, _, r = f.mintedMaterial(node, "Delegation", g)
	unavailable("under a grant, renewed", r)
	f.idp.UnauthorizedClient = false
	if renewed, _, r := f.mintedMaterial(node, "Delegation", g); renewed == "" || f.idp.Refreshed != 1 {
		t.Fatalf("fixed, the grant renews: %d %s (refreshes %d)", r.status, r.body, f.idp.Refreshed)
	}
	f.srv.now = time.Now

	if es := events(t, trail); find(es, audit.KindMint, "error", "echo") == nil || find(es, audit.KindMint, "refused", "echo") != nil {
		t.Fatalf("the audit: an error, never a refusal: %+v", es)
	}
	logs := f.logs.String()
	if !strings.Contains(logs, "refused the service's own client") || !strings.Contains(logs, "unauthorized_client") ||
		!strings.Contains(logs, "level=ERROR") || strings.Contains(logs, f.alice) {
		t.Fatalf("the log: %s", logs)
	}
}

// the direct cache is keyed by what a token depends on: a secret deleted and recreated for another audience
// never serves the old audience's token
func TestMintedRecreated(t *testing.T) {
	f := newFixture(t, "")
	f.do("PUT", "/v1/secrets/echo", f.admin, mintedSecret)
	f.do("PUT", "/v1/secrets/echo/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	first, _, _ := f.mintedMaterial(f.alice)
	f.do("DELETE", "/v1/secrets/echo", f.admin, "")
	f.do("PUT", "/v1/secrets/echo", f.admin, strings.Replace(mintedSecret, "echo-api", "other-api", 1))
	f.do("PUT", "/v1/secrets/echo/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	second, _, r := f.mintedMaterial(f.alice)
	if second == "" || second == first || claimsOf(t, second)["aud"] != "other-api" {
		t.Fatalf("the recreated secret's own audience: %d %s", r.status, r.body)
	}
}

// an IdP that ignores the audience: a token not meant for it is never served
func TestMintedAudienceChecked(t *testing.T) {
	f := newFixture(t, "")
	f.do("PUT", "/v1/secrets/echo", f.admin, strings.Replace(mintedSecret, "echo-api", "ignored-api", 1))
	f.do("PUT", "/v1/secrets/echo/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	r := f.do("GET", "/v1/secrets/echo", f.alice, "")
	if r.status != 403 || r.problemType(t) != "mint_refused" || !strings.Contains(string(r.body), "not meant for ignored-api") {
		t.Fatalf("a token for another audience: %d %s", r.status, r.body)
	}
}

// no exchange client for the caller's issuer: a minted secret cannot be served
func TestMintedWithoutExchangeClient(t *testing.T) {
	f := newFixtureWith(t, "", false)
	f.do("PUT", "/v1/secrets/echo", f.admin, mintedSecret)
	f.do("PUT", "/v1/secrets/echo/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	if r := f.do("GET", "/v1/secrets/echo", f.alice, ""); r.status != 422 || r.problemType(t) != "invalid_secret" {
		t.Fatalf("no exchange client: %d %s", r.status, r.body)
	}
}

// spec 006: the service logs in at the IdP with a signed assertion, no client secret; with no assertion it
// does not log in at all (503), never without one
func TestMintWithAssertion(t *testing.T) {
	f := newFixture(t, "")
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	f.idp.ClientKeys = map[string]any{"k1": &key.PublicKey}
	source := clientauth.JWT(testidp.ExchangeClient, clientauth.Header{KID: "k1"}, clientauth.Audience{Issuer: f.idp.Issuer}, rsaKey{key})
	f.srv.exchangeAuth = map[ExchangeKey]mint.ClientAuth{{Issuer: config.IssuerKey(f.idp.Issuer)}: mint.AssertionAuth{ID: testidp.ExchangeClient, Assertion: source}}
	f.do("PUT", "/v1/secrets/echo", f.admin, mintedSecret)
	f.do("PUT", "/v1/secrets/echo/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	for range 2 { // a fresh assertion each time: the IdP refuses a jti it saw
		f.srv.direct = directCache{}
		if r := f.do("GET", "/v1/secrets/echo", f.alice, ""); r.status != 200 {
			t.Fatalf("minted with an assertion: %d %s", r.status, r.body)
		}
	}
	if f.idp.LastForm.Get("client_secret") != "" || f.idp.LastForm.Get("client_assertion") == "" {
		t.Fatalf("the token request: %v", f.idp.LastForm)
	}
	failing := func(context.Context, string) (string, error) { return "", errors.New("no identity") }
	f.srv.exchangeAuth = map[ExchangeKey]mint.ClientAuth{{Issuer: config.IssuerKey(f.idp.Issuer)}: mint.AssertionAuth{ID: testidp.ExchangeClient, Assertion: failing}}
	f.srv.direct = directCache{}
	before := f.idp.Exchanges
	if r := f.do("GET", "/v1/secrets/echo", f.alice, ""); r.status != 503 {
		t.Fatalf("no assertion: %d %s", r.status, r.body)
	}
	if f.idp.Exchanges != before {
		t.Fatal("a request went to the IdP with no client authentication")
	}
}

type rsaKey struct{ key *rsa.PrivateKey }

func (rsaKey) Alg() string { return "RS256" }
func (k rsaKey) Sign(_ context.Context, digest []byte) ([]byte, error) {
	return rsa.SignPKCS1v15(rand.Reader, k.key, crypto.SHA256, digest)
}

// an IdP that issues no refresh token by exchange (ZITADEL): the grant gets an access token, and exchanges
// again from its subject token - never a lasting refusal
func TestMintedUnderGrantWithoutRefresh(t *testing.T) {
	f := newFixture(t, "")
	f.idp.NoRefreshByExchange = true
	node := f.idp.Service(t, "duckdb-secrets", "node", "nodes")
	f.do("PUT", "/v1/secrets/echo", f.admin, mintedSecret)
	f.do("PUT", "/v1/secrets/echo/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	g, r := f.grantFor(node, f.alice)
	if g == "" {
		t.Fatalf("exchange: %d %s", r.status, r.body)
	}
	if f.idp.LastForm.Get("requested_token_type") != "urn:ietf:params:oauth:token-type:access_token" {
		t.Fatalf("the second ask is for an access token: %v", f.idp.LastForm)
	}
	if _, _, r := f.mintedMaterial(node, "Delegation", g); r.status != 200 {
		t.Fatalf("the grant's token: %d %s", r.status, r.body)
	}
}

// a renewal that gives a token for another audience, or for this service (spec 051): a lasting refusal with its reason,
// not an outage. The token is never served, and the grant renews again once the identity provider is put right.
func TestRenewedForTheWrongAudience(t *testing.T) {
	for _, oneTime := range []bool{false, true} {
		for reason, aud := range map[string][]string{
			"a token meant for this service": {"duckdb-secrets", "echo-api"}, // as Keycloak: every audience of the client
			"not meant for echo-api":         {"somewhere-else"},
		} {
			t.Run(fmt.Sprintf("%s, one-time refresh %v", reason, oneTime), func(t *testing.T) {
				f := newFixture(t, "")
				f.do("PUT", "/v1/secrets/echo", f.admin, mintedSecret)
				f.do("PUT", "/v1/secrets/echo/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
				node := f.idp.Service(t, "duckdb-secrets", "node", "nodes")
				g, r := f.grantFor(node, f.alice)
				if g == "" {
					t.Fatalf("a grant: %d %s", r.status, r.body)
				}
				f.idp.RefreshAudience, f.idp.OneTimeRefresh = aud, oneTime
				f.srv.now = func() time.Time { return time.Now().Add(290 * time.Second) }
				b, _ := f.replica(t)
				b.srv.now = f.srv.now
				for i, on := range []*fixture{f, f, b} { // again, and on another replica: the same answer
					r := on.do("GET", "/v1/secrets/echo", node, "", "Delegation", g)
					if r.status != http.StatusForbidden || r.problemType(t) != "mint_refused" || !strings.Contains(string(r.body), reason) {
						t.Fatalf("read %d: %d %s", i, r.status, r.brief())
					}
				}
				f.idp.RefreshAudience = nil
				if bearer, _, r := b.mintedMaterial(node, "Delegation", g); bearer == "" || claimsOf(t, bearer)["aud"] != "echo-api" {
					t.Fatalf("put right: %d %s", r.status, r.brief())
				}
			})
		}
	}
}
