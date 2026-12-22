// Package testidp is an in-process OIDC issuer for the server's tests: discovery, a JWKS, and tokens
// signed with its key (or with anything else a test needs to see refused).
//
// Taken over from tresor's reference server at 6133d0d (MIT, the same owner; see NOTICE). specs/NNN here are
// tresor's specs; spec NNN (with a space) are this repository's.
package testidp

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// IdP serves an issuer at URL; Issuer is its identifier (URL, or URL + "/" for NewSlashed).
type IdP struct {
	URL    string
	Issuer string
	Key    *rsa.PrivateKey
	server *httptest.Server
	t      *testing.T

	// the token endpoint (specs/010): RFC 8693 exchange and refresh, for ExchangeClient/ExchangeSecret
	mu        sync.Mutex
	refreshes map[string]Claims // refresh token -> the claims its tokens carry
	Exchanges int               // exchanges answered
	OBOs      int               // On-Behalf-Of exchanges answered (Entra's; spec 013)
	Refreshed int               // refreshes answered
	LastForm  url.Values        // the last token request (tests read the parameters)
	// ClientKeys lets the exchange client log in with a signed assertion (spec 006): kid -> public key. An
	// assertion must name the client, the issuer as its audience, be live, and never come twice (its jti).
	ClientKeys map[string]any
	// NoRefreshByExchange: no refresh token by exchange, as ZITADEL (an access token only).
	NoRefreshByExchange bool
	// UnauthorizedClient: the service's client is not allowed to exchange (Entra's app not found, Keycloak's
	// token-exchange permission missing; spec 017)
	UnauthorizedClient bool
	// ClientError: the client is refused as invalid_client with this description (spec 052)
	ClientError string
	// RefreshAudience: refreshed tokens are for this audience instead of the one they were minted for, as Keycloak
	// drops the narrowed audience at a refresh (spec 051)
	RefreshAudience []string
	// OneTimeRefresh: a refresh spends the refresh token presented; only the new one works
	OneTimeRefresh bool
	seenJTI        map[string]bool
	// rotated: the key the JWKS publishes instead of Key after Rotate (kid k2) - Key's tokens then fail
	rotated *rsa.PrivateKey
}

// Rotate replaces the published key (spec 038): the JWKS serves a new one only (kid k2), as an issuer that
// revoked its key; tokens signed with Key (k1) no longer verify once the service reads the keys again.
func (idp *IdP) Rotate(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	idp.mu.Lock()
	idp.rotated = key
	idp.mu.Unlock()
	return key
}

// The service's exchange client at this IdP (specs/010).
const (
	ExchangeClient = "duckdb-secrets"
	ExchangeSecret = "svc-secret"
	// SessionsClient is the nodes' API (spec 050): the application people's tokens for the nodes are issued for,
	// and the client that exchanges them. Its id is its audience, as Entra's.
	SessionsClient = "duckdb-nodes"
	SessionsSecret = "nodes-secret"
)

// New starts an issuer; it stops with the test.
func New(t *testing.T) *IdP { return start(t, "") }

// NewSlashed starts an issuer whose identifier ends in '/' (Auth0, Entra v1).
func NewSlashed(t *testing.T) *IdP { return start(t, "/") }

func start(t *testing.T, suffix string) *IdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	idp := &IdP{Key: key, t: t, refreshes: map[string]Claims{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                idp.Issuer,
			"jwks_uri":                              idp.URL + "/jwks",
			"authorization_endpoint":                idp.URL + "/authorize",
			"token_endpoint":                        idp.URL + "/token",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		published := jose.JSONWebKey{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}
		idp.mu.Lock()
		if idp.rotated != nil {
			published = jose.JSONWebKey{Key: &idp.rotated.PublicKey, KeyID: "k2", Algorithm: "RS256", Use: "sig"}
		}
		idp.mu.Unlock()
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{published}})
	})
	mux.HandleFunc("/token", idp.token)
	idp.server = httptest.NewServer(mux)
	idp.URL = idp.server.URL
	idp.Issuer = idp.URL + suffix
	t.Cleanup(idp.server.Close)
	return idp
}

// Claims are a token's claims; Token fills iss/iat/exp when absent.
type Claims map[string]any

// Token signs claims with the issuer's key (RS256, kid k1).
func (idp *IdP) Token(t *testing.T, claims Claims) string {
	t.Helper()
	return Sign(t, idp.Key, "k1", jose.RS256, idp.fill(claims))
}

func (idp *IdP) fill(claims Claims) Claims {
	out := Claims{"iss": idp.Issuer, "iat": time.Now().Unix(), "exp": time.Now().Add(5 * time.Minute).Unix()}
	for k, v := range claims {
		out[k] = v
	}
	return out
}

// Person is alice with Keycloak-shaped realm roles, for the audience given.
func (idp *IdP) Person(t *testing.T, audience string, roles ...string) string {
	t.Helper()
	anyRoles := make([]any, len(roles))
	for i, r := range roles {
		anyRoles[i] = r
	}
	return idp.Token(t, Claims{"sub": "alice-id", "aud": []string{audience, "account"}, "azp": "duckdb",
		"realm_access": map[string]any{"roles": anyRoles}, "preferred_username": "alice"})
}

// Service is a Keycloak service-account token of client `client`.
func (idp *IdP) Service(t *testing.T, audience, client string, roles ...string) string {
	t.Helper()
	anyRoles := make([]any, len(roles))
	for i, r := range roles {
		anyRoles[i] = r
	}
	return idp.Token(t, Claims{"sub": "sa-" + client, "aud": audience, "azp": client, "client_id": client,
		"realm_access": map[string]any{"roles": anyRoles}})
}

// Sign signs claims with any key and algorithm - the refusal tests' tool.
func Sign(t *testing.T, key any, kid string, alg jose.SignatureAlgorithm, claims Claims) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", kid))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jwt.Signed(signer).Claims(map[string]any(claims)).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// token answers the service's exchanges and refreshes: the minted token keeps the subject's sub and roles,
// with aud = the requested audience; a refresh token is issued when asked for. "dead-refresh" and a subject
// token "refused" are the IdP's refusals.
func (idp *IdP) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	deny := func(code, desc string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "error_description": desc})
	}
	idp.mu.Lock()
	defer idp.mu.Unlock()
	idp.LastForm = r.PostForm
	if !idp.clientAuthentic(r.PostForm) {
		deny("invalid_client", "bad client")
		return
	}
	if idp.ClientError != "" {
		deny("invalid_client", idp.ClientError)
		return
	}
	if idp.UnauthorizedClient {
		deny("unauthorized_client", "AADSTS700016: Application with identifier 'app-7f3a' was not found in the directory")
		return
	}
	var claims Claims
	withRefresh := false
	client := r.PostForm.Get("client_id")
	switch r.PostForm.Get("grant_type") {
	case "urn:ietf:params:oauth:grant-type:token-exchange":
		subject := r.PostForm.Get("subject_token")
		payload, ok := unverifiedClaims(subject)
		if !ok || subject == "refused" {
			deny("invalid_grant", "the subject token "+subject+" is not valid")
			return
		}
		aud := r.PostForm.Get("audience")
		if aud == "refused-api" { // a lasting refusal of the user, quoting what was presented
			deny("invalid_grant", "the subject token "+subject+" may not be exchanged for "+aud)
			return
		}
		if aud == "ignored-api" { // an IdP that ignores the audience asked for
			aud = "somewhere-else"
		}
		claims = Claims{"sub": payload["sub"], "aud": aud, "azp": client,
			"realm_access": payload["realm_access"]}
		withRefresh = r.PostForm.Get("requested_token_type") == "urn:ietf:params:oauth:token-type:refresh_token"
		if withRefresh && idp.NoRefreshByExchange { // as ZITADEL answers (spec 006)
			deny("invalid_request", "requested_token_type: TypeNotSupported")
			return
		}
		idp.Exchanges++
	case "urn:ietf:params:oauth:grant-type:jwt-bearer":
		// Entra's On-Behalf-Of (spec 013): no issued_token_type in the answer; the audience from the scope
		if r.PostForm.Get("requested_token_use") != "on_behalf_of" {
			deny("invalid_request", "requested_token_use")
			return
		}
		subject := r.PostForm.Get("assertion")
		payload, ok := unverifiedClaims(subject)
		if !ok {
			deny("invalid_grant", "AADSTS50013: Assertion failed signature validation. Trace ID: t-1 Correlation ID: c-1")
			return
		}
		if !audIncludes(payload["aud"], client) { // the assertion was issued for the client that presents it
			deny("invalid_grant", "AADSTS50013: Assertion audience does not match the client. Trace ID: t-3")
			return
		}
		if sub, _ := payload["sub"].(string); strings.HasPrefix(sub, "sa-") { // an app's token: OBO is for users
			// as seen live (spec 054)
			deny("unauthorized_client", "AADSTS7000114: Application 'x' is not allowed to make application on-behalf-of calls. Trace ID: t-4")
			return
		}
		if payload["sub"] == "no-consent" {
			deny("invalid_grant", "AADSTS65001: The user or administrator has not consented to use the application "+
				"with ID 'x' named 'tresor'. Trace ID: t-2 Correlation ID: c-2 Timestamp: now")
			return
		}
		var aud string
		for _, sc := range strings.Fields(r.PostForm.Get("scope")) {
			if sc == "offline_access" {
				withRefresh = true
			} else if aud == "" {
				aud = strings.TrimSuffix(sc, "/.default")
			}
		}
		claims = Claims{"sub": payload["sub"], "aud": aud, "azp": client, "realm_access": payload["realm_access"], "obo": true}
		idp.OBOs++
		answer := map[string]any{"access_token": idp.Token(idp.t, claims), "token_type": "Bearer", "expires_in": 300}
		if withRefresh {
			refresh := fmt.Sprintf("rt-%d-%d", time.Now().UnixNano(), len(idp.refreshes))
			idp.refreshes[refresh] = claims
			answer["refresh_token"] = refresh
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(answer)
		return
	case "refresh_token":
		stored, ok := idp.refreshes[r.PostForm.Get("refresh_token")]
		if !ok || stored["azp"] != client { // a refresh token is the client's it was issued to
			deny("invalid_grant", "refresh token not active")
			return
		}
		claims, withRefresh = stored, true
		if stored["obo"] == true {
			// as Entra: an OBO refresh names its resource again; one for another resource, or none, is refused
			// here (Entra could answer for another resource, which the service would refuse anyway)
			scope := strings.Fields(r.PostForm.Get("scope"))
			if len(scope) == 0 || strings.TrimSuffix(scope[0], "/.default") != stored["aud"] {
				deny("invalid_grant", "AADSTS70000: the refresh's scope does not name the token's resource. Trace ID: t-5")
				return
			}
			idp.Refreshed++
			answer := map[string]any{"access_token": idp.Token(idp.t, claims), "token_type": "Bearer", "expires_in": 300,
				"refresh_token": r.PostForm.Get("refresh_token")}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(answer)
			return
		}
		idp.Refreshed++
		if idp.OneTimeRefresh {
			delete(idp.refreshes, r.PostForm.Get("refresh_token"))
		}
	default:
		deny("unsupported_grant_type", "")
		return
	}
	access := claims
	if idp.RefreshAudience != nil && r.PostForm.Get("grant_type") == "refresh_token" {
		access = maps.Clone(claims)
		access["aud"] = idp.RefreshAudience
	}
	answer := map[string]any{"access_token": idp.Token(idp.t, access), "token_type": "Bearer", "expires_in": 300,
		"issued_token_type": "urn:ietf:params:oauth:token-type:access_token"}
	if withRefresh {
		refresh := fmt.Sprintf("rt-%d-%d", time.Now().UnixNano(), len(idp.refreshes))
		idp.refreshes[refresh] = claims
		answer["refresh_token"] = refresh
		answer["issued_token_type"] = "urn:ietf:params:oauth:token-type:refresh_token"
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(answer)
}

// Kill ends every refresh token: the users' IdP sessions are over.
func (idp *IdP) Kill() {
	idp.mu.Lock()
	defer idp.mu.Unlock()
	idp.refreshes = map[string]Claims{}
}

// audIncludes says whether a token's aud (a string or a list) names want.
func audIncludes(aud any, want string) bool {
	switch v := aud.(type) {
	case string:
		return v == want
	case []any:
		for _, a := range v {
			if a == want {
				return true
			}
		}
	}
	return false
}

func unverifiedClaims(raw string) (map[string]any, bool) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, false
	}
	data, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, false
	}
	var out map[string]any
	return out, json.Unmarshal(data, &out) == nil
}

// Stop closes the issuer's server: the identity provider is down.
func (idp *IdP) Stop() { idp.server.Close() }

// clientAuthentic: the exchange client's secret, or a signed assertion (private_key_jwt) under one of
// ClientKeys - its iss and sub the client, its aud the issuer, live, its jti never seen before.
func (idp *IdP) clientAuthentic(form url.Values) bool {
	client := form.Get("client_id")
	secret, ok := map[string]string{ExchangeClient: ExchangeSecret, SessionsClient: SessionsSecret}[client]
	if !ok {
		return false
	}
	if form.Get("client_secret") != "" {
		return form.Get("client_secret") == secret && form.Get("client_assertion") == ""
	}
	if form.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
		return false
	}
	tok, err := jwt.ParseSigned(form.Get("client_assertion"), []jose.SignatureAlgorithm{jose.RS256, jose.ES256})
	if err != nil || len(tok.Headers) != 1 {
		return false
	}
	key, ok := idp.ClientKeys[tok.Headers[0].KeyID]
	if !ok {
		return false
	}
	var claims jwt.Claims
	if err := tok.Claims(key, &claims); err != nil {
		return false
	}
	if claims.Issuer != client || claims.Subject != client || claims.ID == "" ||
		claims.ValidateWithLeeway(jwt.Expected{AnyAudience: jwt.Audience{idp.Issuer}, Time: time.Now()}, time.Minute) != nil {
		return false
	}
	if idp.seenJTI == nil {
		idp.seenJTI = map[string]bool{}
	}
	if idp.seenJTI[claims.ID] {
		return false // replayed, as Keycloak refuses one
	}
	idp.seenJTI[claims.ID] = true
	return true
}
