package api

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/hugr-lab/tresor-server/internal/auth"
	"github.com/hugr-lab/tresor-server/internal/config"
	"github.com/hugr-lab/tresor-server/internal/mint"
	"github.com/hugr-lab/tresor-server/internal/state"
	"github.com/hugr-lab/tresor-server/internal/testidp"
)

// sessionsFixture is an Entra-shaped service (spec 050): a second audience, the nodes' API, whose tokens are a
// delegation's subject tokens, exchanged On-Behalf-Of by that API's own client. The issuer's exchange stays its own.
func sessionsFixture(t *testing.T) (f *fixture, node, person string) {
	t.Helper()
	f = newFixture(t, "")
	f.withSessions(t, &config.ExchangeClient{ClientID: testidp.SessionsClient, ClientSecret: testidp.SessionsSecret,
		ClientAuth: "secret", Grant: "on_behalf_of"})
	f.srv.cfg.Issuers[0].Exchange.Grant = "on_behalf_of"
	f.do("PUT", "/v1/secrets/echo", f.admin, mintedSecret)
	f.do("PUT", "/v1/secrets/echo/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	return f, f.idp.Service(t, "duckdb-secrets", "node", "nodes"), f.idp.Person(t, testidp.SessionsClient, "analysts")
}

func (f *fixture) withSessions(t *testing.T, ex *config.ExchangeClient) {
	t.Helper()
	f.srv.cfg.Issuers[0].Sessions = &config.Sessions{Audience: testidp.SessionsClient, Exchange: ex}
	f.srv.verifier = auth.NewVerifier(f.srv.cfg.Issuers)
}

// a grant from the user's token for the nodes: minted at the grant and renewed by the sessions client, from that very
// token; a grant from a token for the service still by the service's own client
func TestSessionsGrant(t *testing.T) {
	f, node, person := sessionsFixture(t)
	g, r := f.grantFor(node, person)
	if g == "" {
		t.Fatalf("a grant from a token of the sessions audience: %d %s", r.status, r.body)
	}
	if form := f.idp.LastForm; form.Get("client_id") != testidp.SessionsClient || form.Get("assertion") != person || f.idp.OBOs != 1 {
		t.Fatalf("exchanged by %q, the user's own token: %v (%d OBO)", form.Get("client_id"), form.Get("assertion") == person, f.idp.OBOs)
	}
	bearer, _, r := f.mintedMaterial(node, "Delegation", g)
	if bearer == "" {
		t.Fatalf("under the grant: %d %s", r.status, r.body)
	}
	if c := claimsOf(t, bearer); c["sub"] != "alice-id" || c["aud"] != "echo-api" {
		t.Fatalf("the user's token: %v", c)
	}
	f.srv.now = func() time.Time { return time.Now().Add(290 * time.Second) }
	if renewed, _, r := f.mintedMaterial(node, "Delegation", g); renewed == "" || f.idp.Refreshed != 1 ||
		f.idp.LastForm.Get("client_id") != testidp.SessionsClient {
		t.Fatalf("renewed by the same client: %d %s (%q)", r.status, r.body, f.idp.LastForm.Get("client_id"))
	}
	f.srv.now = time.Now

	// the service's own audience, or both: the service's own client
	both := f.idp.Token(t, testidp.Claims{"sub": "alice-id", "aud": []string{testidp.SessionsClient, "duckdb-secrets"},
		"azp": "duckdb", "realm_access": map[string]any{"roles": []any{"analysts"}}})
	for name, token := range map[string]string{"its own": f.alice, "both": both} {
		if g, r := f.grantFor(node, token); g == "" || f.idp.LastForm.Get("client_id") != testidp.ExchangeClient {
			t.Fatalf("%s: %d %s, by %q", name, r.status, r.body, f.idp.LastForm.Get("client_id"))
		}
	}
	if logs := f.logs.String(); strings.Contains(logs, person) || strings.Contains(logs, bearer) {
		t.Fatal("a token reached the log")
	}
}

// minted lazily, on another replica: the grant remembers the audience it came by
func TestSessionsLazyOnAnotherReplica(t *testing.T) {
	f, node, person := sessionsFixture(t)
	f.idp.UnauthorizedClient = true // nothing minted at the grant, and nothing kept
	g, r := f.grantFor(node, person)
	if g == "" {
		t.Fatalf("a grant: %d %s", r.status, r.body)
	}
	if !strings.Contains(f.logs.String(), "setting=sessions.exchange") {
		t.Fatalf("the log names the client refused: %s", f.logs)
	}
	f.idp.UnauthorizedClient = false
	b, _ := f.replica(t)
	bearer, _, r := b.mintedMaterial(node, "Delegation", g)
	if bearer == "" || f.idp.LastForm.Get("client_id") != testidp.SessionsClient || f.idp.LastForm.Get("assertion") != person {
		t.Fatalf("minted on b: %d %s, by %q", r.status, r.body, f.idp.LastForm.Get("client_id"))
	}
}

// the sessions audience is a subject token's only: as a bearer it is 401 on every route, the administrator's too
func TestSessionsAudienceIsNoLogin(t *testing.T) {
	f, node, _ := sessionsFixture(t)
	withConsole(f)
	admin := f.idp.Person(t, testidp.SessionsClient, "secrets_admin", "analysts")
	service := f.idp.Service(t, testidp.SessionsClient, "node", "nodes")
	g, _ := f.grantFor(node, f.alice)
	routes := authedRoutes(t)
	if len(routes) < 30 {
		t.Fatalf("the routes read from the source: %d", len(routes))
	}
	for _, route := range routes {
		method, path, _ := strings.Cut(route, " ")
		path = strings.NewReplacer("{name}", "echo", "{id}", "x", "{alias}", "a", "{type}", "http").Replace(path)
		for who, token := range map[string]string{"a person": admin, "a service": service} {
			for _, headers := range [][]string{nil, {"Delegation", g}} {
				if r := f.do(method, path, token, "{}", headers...); r.status != http.StatusUnauthorized {
					t.Errorf("%s, %s %s: %d %s", who, method, path, r.status, r.brief())
				}
			}
		}
	}
}

// authedRoutes are every route a caller logs in to, read from the source: a new one is checked too
func authedRoutes(t *testing.T) (out []string) {
	t.Helper()
	files, _ := filepath.Glob("*.go")
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile(`mux\.HandleFunc\("([A-Z]+ [^"]+)", s\.authed\(`).FindAllSubmatch(src, -1) {
			out = append(out, string(m[1]))
		}
	}
	return out
}

// who may bring one, and whose: as with the service's own audience
func TestSessionsSubjectRefused(t *testing.T) {
	f, node, person := sessionsFixture(t)
	rogue := f.idp.Service(t, "duckdb-secrets", "rogue", "nodes")
	for name, c := range map[string]struct {
		actor, subject string
		status         int
	}{
		"an actor not in the policy": {rogue, person, 403},
		"a person as the actor":      {f.alice, person, 403},
		"a service's token":          {node, f.idp.Service(t, testidp.SessionsClient, "etl"), 201},
		"the actor's own":            {node, f.idp.Token(t, testidp.Claims{"sub": "sa-node", "aud": testidp.SessionsClient}), 422},
		"another audience":           {node, f.stranger, 401},
		"expired": {node, f.idp.Token(t, testidp.Claims{"sub": "alice-id", "aud": testidp.SessionsClient,
			"exp": time.Now().Add(-time.Hour).Unix()}), 401},
	} {
		if g, r := f.grantFor(c.actor, c.subject); r.status != c.status || (g != "") != (c.status == 201) {
			t.Errorf("%s: %d %s", name, r.status, r.brief())
		}
	}
	// no sessions configured: today's 401
	f.srv.cfg.Issuers[0].Sessions = nil
	f.srv.verifier = auth.NewVerifier(f.srv.cfg.Issuers)
	if _, r := f.grantFor(node, person); r.status != 401 {
		t.Errorf("no sessions: %d %s", r.status, r.brief())
	}
}

// sessions with no client: a grant, and nothing minted under it - never by the issuer's own client in its place
func TestSessionsWithoutExchange(t *testing.T) {
	f, node, person := sessionsFixture(t)
	f.withSessions(t, nil)
	g, r := f.grantFor(node, person)
	if g == "" {
		t.Fatalf("a grant: %d %s", r.status, r.body)
	}
	if r := f.do("GET", "/v1/secrets/echo", node, "", "Delegation", g); r.status != 422 || f.idp.LastForm != nil {
		t.Fatalf("nothing minted: %d %s, asked the IdP: %v", r.status, r.brief(), f.idp.LastForm != nil)
	}
}

// each client logs in with its own assertion; the sessions one missing is never the other's
func TestSessionsAssertion(t *testing.T) {
	f, node, person := sessionsFixture(t)
	f.srv.cfg.Issuers[0].Sessions.Exchange = &config.ExchangeClient{ClientID: testidp.SessionsClient, ClientAuth: "azure", Grant: "on_behalf_of"}
	key := config.IssuerKey(f.idp.Issuer)
	f.srv.exchangeAuth = map[ExchangeKey]mint.ClientAuth{{Issuer: key}: mint.SecretAuth{ID: testidp.ExchangeClient, Secret: testidp.ExchangeSecret}}
	g, _ := f.grantFor(node, person)
	if r := f.do("GET", "/v1/secrets/echo", node, "", "Delegation", g); r.status != 503 || f.idp.LastForm != nil {
		t.Fatalf("no assertion for the sessions client: %d %s", r.status, r.brief())
	}
	f.srv.exchangeAuth[ExchangeKey{Issuer: key, Sessions: true}] = mint.SecretAuth{ID: testidp.SessionsClient, Secret: testidp.SessionsSecret}
	if r := f.do("GET", "/v1/secrets/echo", node, "", "Delegation", g); r.status != 200 || f.idp.LastForm.Get("client_id") != testidp.SessionsClient {
		t.Fatalf("its own: %d %s", r.status, r.brief())
	}
}

// the doors' secret (spec 052): a token for the nodes, minted for who reads it with their own login - by the issuer's
// own client, from the token for this service - and never under a grant
func TestSessionsAudienceMintedDirectlyOnly(t *testing.T) {
	f, node, person := sessionsFixture(t)
	for name, body := range map[string]string{
		"token_exchange": `{"type":"http","provider":"token_exchange","params":{"audience":"duckdb-nodes"}}`,
		"a generator":    `{"type":"http","provider":"config","params":{"bearer_token":"mint+exchange://duckdb-nodes"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			if r := f.do("PUT", "/v1/secrets/door", f.admin, body); r.status/100 != 2 {
				t.Fatalf("the write: %d %s", r.status, r.brief())
			}
			f.do("PUT", "/v1/secrets/door/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
			r := f.do("GET", "/v1/secrets/door", f.alice, "")
			var got struct{ Params map[string]any }
			if err := json.Unmarshal(r.body, &got); err != nil || r.status != 200 {
				t.Fatalf("directly: %d %s", r.status, r.brief())
			}
			token, _ := got.Params["bearer_token"].(string)
			if c := claimsOf(t, token); c["sub"] != "alice-id" || c["aud"] != testidp.SessionsClient ||
				c["azp"] != testidp.ExchangeClient {
				t.Fatalf("the user's token for the nodes: %v", c)
			}
			for whose, subject := range map[string]string{"a token of the service's audience": f.alice, "of the sessions audience": person} {
				asked := f.idp.OBOs
				g, _ := f.grantFor(node, subject)
				if g == "" || f.idp.OBOs != asked+1 { // echo's only
					t.Fatalf("a grant from %s: %d exchanges", whose, f.idp.OBOs-asked)
				}
				if r := f.do("GET", "/v1/secrets/door", node, "", "Delegation", g); r.status != 403 ||
					r.problemType(t) != "mint_refused" || f.idp.OBOs != asked+1 {
					t.Errorf("under a grant from %s: %d %s", whose, r.status, r.brief())
				}
			}
		})
	}
	if r := f.do("GET", "/v1/secrets/door", person, ""); r.status != 401 {
		t.Errorf("a token for the nodes gets no other one: %d", r.status)
	}
}

// the service's own audience is never minted, sessions or not; nor a sessions audience nobody asked for
func TestSessionsAudienceNotAsked(t *testing.T) {
	f, _, _ := sessionsFixture(t)
	for _, aud := range []string{"duckdb-secrets", "duckdb-secrets/"} {
		body := `{"type":"http","provider":"config","params":{"bearer_token":"mint+exchange://` + aud + `"}}`
		if r := f.do("PUT", "/v1/secrets/m", f.admin, body); r.status != 422 {
			t.Errorf("%s: %d %s", aud, r.status, r.brief())
		}
	}
	for _, c := range []struct {
		asked  string
		auds   []string
		reason string
	}{
		{"echo-api", []string{"echo-api", testidp.SessionsClient}, "meant for a sessions audience too"},
		{testidp.SessionsClient, []string{testidp.SessionsClient, "duckdb-secrets"}, "meant for this service"},
		{testidp.SessionsClient, []string{testidp.SessionsClient}, ""},
	} {
		token := &mint.Token{Access: f.idp.Token(t, testidp.Claims{"sub": "alice-id", "aud": c.auds})}
		if err := f.srv.checkMinted(token, c.asked); (err == nil) != (c.reason == "") ||
			(err != nil && !strings.Contains(err.Error(), c.reason)) {
			t.Errorf("%v for %s: %v", c.auds, c.asked, err)
		}
	}
}

// a secret written before its audience became the sessions audience: refused under a grant, with the token the grant
// already holds; read directly as before
func TestSessionsAudienceOfAnOlderSecret(t *testing.T) {
	f, node, _ := sessionsFixture(t)
	g, _ := f.grantFor(node, f.alice)
	if r := f.do("GET", "/v1/secrets/echo", node, "", "Delegation", g); r.status != 200 {
		t.Fatalf("under a grant, before: %d %s", r.status, r.brief())
	}
	f.srv.cfg.Issuers[0].Sessions.Audience = "echo-api"
	asked := f.idp.OBOs
	if r := f.do("GET", "/v1/secrets/echo", node, "", "Delegation", g); r.status != 403 || r.problemType(t) != "mint_refused" {
		t.Errorf("under a grant: %d %s", r.status, r.brief())
	}
	if g, _ := f.grantFor(node, f.alice); g == "" || f.idp.OBOs != asked {
		t.Fatalf("a new grant asks the IdP for nothing: %d exchanges", f.idp.OBOs-asked)
	}
	if r := f.do("GET", "/v1/secrets/echo", f.alice, ""); r.status != 200 {
		t.Errorf("directly: %d %s", r.status, r.brief())
	}
}

// Entra names https://storage.azure.com with no slash, whatever was asked
func TestMintedAudienceTrailingSlash(t *testing.T) {
	f := newFixture(t, "")
	minted := func(aud string) *mint.Token {
		return &mint.Token{Access: f.idp.Token(t, testidp.Claims{"sub": "alice-id", "aud": aud})}
	}
	for _, c := range []struct {
		aud, asked string
		ok         bool
	}{
		{"https://storage.azure.com", "https://storage.azure.com/", true},
		{"https://storage.azure.com/", "https://storage.azure.com", true},
		{"https://storage.azure.com//", "https://storage.azure.com", false},
		{"https://storage.azure.com.evil.example", "https://storage.azure.com/", false},
		{"duckdb-secrets/", "duckdb-secrets/", false},
	} {
		if err := f.srv.checkMinted(minted(c.aud), c.asked); (err == nil) != c.ok {
			t.Errorf("aud %q for %q: %v", c.aud, c.asked, err)
		}
	}
}

// a grant stored by the version before has no mark: it reads, and exchanges by the issuer's own client; and one of the
// service's own audience is stored as that version stored it
func TestGrantStoredBefore(t *testing.T) {
	f, node, _ := sessionsFixture(t)
	users := &capturedUsers{DelegationStore: f.srv.store.Delegations()}
	f.srv.store = &capturingStore{Store: f.srv.store, d: users}
	g, r := f.grantFor(node, f.alice)
	if g == "" {
		t.Fatalf("a grant: %d %s", r.status, r.body)
	}
	if strings.Contains(string(users.last), "Sessions") {
		t.Fatal("an unmarked grant's user names the mark")
	}
	var c auth.Caller
	if err := json.Unmarshal(users.last, &c); err != nil || c.Sessions || c.Subject != "alice-id" {
		t.Fatalf("read back: %v, sessions %v", err, c.Sessions)
	}
	f.srv.now = func() time.Time { return time.Now().Add(290 * time.Second) }
	if _, _, r := f.mintedMaterial(node, "Delegation", g); r.status != 200 || f.idp.LastForm.Get("client_id") != testidp.ExchangeClient {
		t.Fatalf("renewed: %d %s, by %q", r.status, r.brief(), f.idp.LastForm.Get("client_id"))
	}
}

type capturingStore struct {
	state.Store
	d *capturedUsers
}

func (s *capturingStore) Delegations() state.DelegationStore { return s.d }

type capturedUsers struct {
	state.DelegationStore
	last []byte
}

func (d *capturedUsers) Put(ctx context.Context, g state.Delegation, max int) error {
	d.last = append([]byte(nil), g.User...)
	return d.DelegationStore.Put(ctx, g, max)
}

// the administrators see it, never a secret; a sessions client alone reports token_exchange
func TestSessionsInAdminService(t *testing.T) {
	f, _, _ := sessionsFixture(t)
	withConsole(f)
	f.srv.cfg.Issuers[0].Exchange = nil
	r := f.do("GET", "/admin/v1/service", f.admin, "")
	if r.status != 200 {
		t.Fatalf("%d %s", r.status, r.brief())
	}
	var got struct {
		Capabilities []string
		Issuers      []struct {
			Exchange any
			Sessions struct {
				Audience string
				Exchange map[string]any
			}
		}
	}
	if err := json.Unmarshal(r.body, &got); err != nil {
		t.Fatal(err)
	}
	s := got.Issuers[0].Sessions
	if s.Audience != testidp.SessionsClient || s.Exchange["client_id"] != testidp.SessionsClient ||
		s.Exchange["grant"] != "on_behalf_of" || got.Issuers[0].Exchange != nil {
		t.Fatalf("%+v", got)
	}
	if !strings.Contains(strings.Join(got.Capabilities, " "), "token_exchange") || strings.Contains(string(r.body), testidp.SessionsSecret) {
		t.Fatalf("capabilities %v", got.Capabilities)
	}
	// discovery is the same with it: a client never asks for a token of this audience for the service
	if d := f.do("GET", "/.well-known/duckdb-secrets", "", ""); strings.Contains(string(d.body), testidp.SessionsClient) {
		t.Fatal("discovery names the sessions audience")
	}
}

// a workload identity's token as the assertion (spec 052, seen on AKS): the log says what to do, the reader only that
// it is the service's own client; nothing is kept in the grant
func TestSessionsClientHint(t *testing.T) {
	f, node, person := sessionsFixture(t)
	f.idp.ClientError = "AADSTS700231: Token obtained using a federated identity credential may not be used. Trace ID: t-9"
	g, _ := f.grantFor(node, person)
	r := f.do("GET", "/v1/secrets/echo", node, "", "Delegation", g)
	if r.status != 503 || strings.Contains(string(r.body), "AADSTS") {
		t.Fatalf("the reader: %d %s", r.status, r.brief())
	}
	if logs := f.logs.String(); !strings.Contains(logs, "client_auth: file") || strings.Contains(logs, "t-9") {
		t.Fatalf("the hint: %s", logs)
	}
	f.idp.ClientError = ""
	if r := f.do("GET", "/v1/secrets/echo", node, "", "Delegation", g); r.status != 200 {
		t.Fatalf("put right: %d %s", r.status, r.brief())
	}
}

// a secret written before its audience became the service's own: refused at the read, asking the IdP for nothing
func TestOwnAudienceOfAnOlderSecret(t *testing.T) {
	f, node, _ := sessionsFixture(t)
	g, _ := f.grantFor(node, f.alice)
	f.srv.cfg.Issuers = append(f.srv.cfg.Issuers, config.Issuer{Issuer: "https://other.example", Audience: "echo-api"})
	asked := f.idp.OBOs
	for name, r := range map[string]reply{
		"under a grant": f.do("GET", "/v1/secrets/echo", node, "", "Delegation", g),
		"directly":      f.do("GET", "/v1/secrets/echo", f.alice, ""),
	} {
		if r.status != 403 || r.problemType(t) != "mint_refused" || !strings.Contains(string(r.body), "this service's own") {
			t.Errorf("%s: %d %s", name, r.status, r.brief())
		}
	}
	if f.idp.OBOs != asked {
		t.Errorf("%d exchanges", f.idp.OBOs-asked)
	}
}

// a token a grant holds that names the sessions audience beside its own, stored before `sessions` was set: not served,
// renewed instead
func TestGrantHoldsAWiderToken(t *testing.T) {
	f, node, _ := sessionsFixture(t)
	g, _ := f.grantFor(node, f.alice)
	wide := &mint.Token{Access: f.idp.Token(t, testidp.Claims{"sub": "alice-id",
		"aud": []string{"echo-api", testidp.SessionsClient}}), Expiry: time.Now().Add(time.Hour)}
	tokens := &heldToken{DelegationStore: f.srv.store.Delegations(), token: wide}
	f.srv.store = &heldStore{Store: f.srv.store, d: tokens}
	bearer, _, r := f.mintedMaterial(node, "Delegation", g)
	if bearer == wide.Access || r.status == 200 && claimsOf(t, bearer)["aud"] != "echo-api" {
		t.Fatalf("the wider token was served: %d", r.status)
	}
	if r.status != 200 || f.idp.Refreshed != 1 {
		t.Fatalf("renewed: %d %s, %d refreshes", r.status, r.brief(), f.idp.Refreshed)
	}
}

type heldStore struct {
	state.Store
	d *heldToken
}

func (s *heldStore) Delegations() state.DelegationStore { return s.d }

// heldToken gives a grant's token another access token, with the refresh token it has
type heldToken struct {
	state.DelegationStore
	token *mint.Token
}

func (d *heldToken) Token(ctx context.Context, idHash []byte, key string) (*state.MintedToken, error) {
	t, err := d.DelegationStore.Token(ctx, idHash, key)
	if err != nil || t.Token == nil {
		return t, err
	}
	var held mint.Token
	if err := json.Unmarshal(t.Token, &held); err != nil {
		return t, err
	}
	held.Access, held.Expiry = d.token.Access, d.token.Expiry
	out := *t
	out.Token, err = json.Marshal(held)
	return &out, err
}
