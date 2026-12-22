package api

// Secrets minted for the caller (specs/010): `provider: token_exchange`, an `audience` (and a `scope`); the
// material is a token for the caller at the identity provider - the caller's own when it reads directly, the
// grant's user's under a delegation grant (never the server's). Tokens are never logged nor put in an error.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/hugr-lab/tresor-server/internal/auth"
	"github.com/hugr-lab/tresor-server/internal/config"
	"github.com/hugr-lab/tresor-server/internal/keys"
	"github.com/hugr-lab/tresor-server/internal/mint"
	"github.com/hugr-lab/tresor-server/internal/policy"
	"github.com/hugr-lab/tresor-server/internal/state"
)

const (
	tokenExchangeProvider = "token_exchange"
	mintMargin            = 30 * time.Second // a minted token is renewed this long before it expires
	mintNoExpiry          = 60 * time.Second // a minted token the IdP gave no expiry is reused this long
	grantMintDeadline     = 10 * time.Second // all of a grant's exchanges, together
	refreshTimeout        = 15 * time.Second
)

// tokenParam is where a minted token goes, per secret type; a type not listed cannot be minted.
var tokenParam = map[string]string{"http": "bearer_token", "quack": "token"}

// errWrongAudience: the identity provider answered with a token for another audience than the one asked, or for this
// service itself. Its configuration is wrong: lasting, not an outage (spec 051).
var errWrongAudience = errors.New("the identity provider minted a token")

var errNoExchange = errors.New("this service cannot mint tokens for the caller's issuer (no exchange client)")

func isMinted(sec *state.Secret) bool { return sec.Provider == tokenExchangeProvider }

// mintTarget is a minted secret's audience and scope, from its params.
func mintTarget(params map[string]json.RawMessage) (audience, scope string) {
	str := func(key string) string {
		var v string
		if raw, ok := params[key]; ok {
			_ = json.Unmarshal(raw, &v)
		}
		return v
	}
	return str("audience"), str("scope")
}

// validMinted checks a token_exchange secret at PUT: a known type, a text audience that is not this
// service's own, a text scope if any, and no token of its own.
func (s *Server) validMinted(typ string, params map[string]json.RawMessage) error {
	param, ok := tokenParam[strings.ToLower(typ)]
	if !ok {
		return fmt.Errorf("a %s secret has no token parameter to mint (http, quack)", tokenExchangeProvider)
	}
	audience, scope := mintTarget(params)
	if audience == "" {
		return fmt.Errorf("a %s secret names its audience (a string parameter)", tokenExchangeProvider)
	}
	if raw, has := params["scope"]; has && scope == "" && string(raw) != `""` {
		return fmt.Errorf("a %s secret's scope is a string", tokenExchangeProvider)
	}
	if s.cfg.OwnAudience(audience) {
		// a user's token for this service, in a secret sent to another server, could be replayed here
		return fmt.Errorf("a %s secret's audience is another service's, never this one's", tokenExchangeProvider)
	}
	for key := range params {
		if strings.EqualFold(key, param) {
			return fmt.Errorf("a %s secret stores no %s: the service mints it", tokenExchangeProvider, param)
		}
	}
	return nil
}

// mintKey identifies a minted token: the audience and the scope - all a token depends on.
func mintKey(audience, scope string) string { return audience + "\x00" + scope }

// mintResult is what minting at a grant's exchange gave for one audience: a token, or the IdP's lasting
// refusal (an outage leaves both empty: minted lazily later).
type mintResult struct {
	token  *mint.Token
	failed string
}

// mintLocks serialise one replica's renewals of one grant's token for one audience (other replicas are held
// off by the store's compare-and-set). A lock lives while someone holds or waits for it; waiting ends with
// the request.
type mintLocks struct {
	mu    sync.Mutex
	locks map[string]*mintLock
}

type mintLock struct {
	ch   chan struct{}
	refs int
}

func (m *mintLocks) lock(ctx context.Context, key string) (unlock func(), err error) {
	m.mu.Lock()
	if m.locks == nil {
		m.locks = map[string]*mintLock{}
	}
	l := m.locks[key]
	if l == nil {
		l = &mintLock{ch: make(chan struct{}, 1)}
		m.locks[key] = l
	}
	l.refs++
	m.mu.Unlock()
	release := func() {
		m.mu.Lock()
		if l.refs--; l.refs == 0 {
			delete(m.locks, key)
		}
		m.mu.Unlock()
	}
	select {
	case l.ch <- struct{}{}:
		return func() { <-l.ch; release() }, nil
	case <-ctx.Done():
		release()
		return nil, ctx.Err()
	}
}

// storeMinted stores a grant's minted token (or its refusal) at a version, sealed by the store.
func (s *Server) storeMinted(ctx context.Context, idHash []byte, key string, version int64, res mintResult) error {
	t := state.MintedToken{Key: key, Version: version, Failed: res.failed}
	if res.token != nil {
		raw, err := json.Marshal(res.token)
		if err != nil {
			return err
		}
		t.Token = raw
	}
	return s.store.Delegations().PutToken(ctx, idHash, t)
}

// loadMinted reads a grant's minted token: the token (nil when none, or refused), the refusal, the version.
func (s *Server) loadMinted(ctx context.Context, idHash []byte, key string) (*mint.Token, string, int64, error) {
	t, err := s.store.Delegations().Token(ctx, idHash, key)
	if errors.Is(err, state.ErrNotFound) {
		return nil, "", 0, nil
	}
	if err != nil {
		return nil, "", 0, err
	}
	var token *mint.Token
	if t.Token != nil {
		token = &mint.Token{}
		if err := json.Unmarshal(t.Token, token); err != nil {
			return nil, "", 0, fmt.Errorf("a minted token does not read (%v): %w", err, keys.ErrSealed)
		}
	}
	return token, t.Failed, t.Version, nil
}

// directCache caches the tokens minted for callers reading directly, until shortly before they expire.
type directCache struct {
	mu     sync.Mutex
	tokens map[string]*mint.Token // caller owner \x00 audience \x00 scope -> token
}

// mintProblem is a minted secret's refusal: status, type and a detail with no token in it.
type mintProblem struct {
	status       int
	kind, detail string
}

func refusedMint(detail string) *mintProblem {
	return &mintProblem{http.StatusForbidden, "mint_refused", detail}
}

func unavailableMint(detail string) *mintProblem {
	return &mintProblem{http.StatusServiceUnavailable, "service_unavailable", detail}
}

// clientRefused is the IdP refusing the service's own client (spec 017): the service's problem, an error in its
// log with the IdP's word (no token in it), and a 503 that names none of it - nothing is kept in a grant.
func (s *Server) clientRefused(user *auth.Caller, err error) *mintProblem {
	s.logClientRefused(user, err)
	return unavailableMint("the identity provider does not accept the service's own client (its configuration)")
}

func (s *Server) logClientRefused(user *auth.Caller, err error) {
	setting := "exchange"
	if user.Sessions {
		setting = "sessions.exchange"
	}
	attrs := []any{"issuer", user.Issuer, "setting", setting, "reason", err.Error()}
	if hint := clientHint(err); hint != "" {
		attrs = append(attrs, "hint", hint)
	}
	s.log.Error("the identity provider refused the service's own client: its exchange configuration", attrs...)
}

// clientHint is what to do about an Entra code whose cause is known (spec 052, seen on AKS).
func clientHint(err error) string {
	switch {
	case strings.Contains(err.Error(), "AADSTS700231"):
		return "a workload identity's token cannot be the assertion of another application: on Kubernetes use " +
			"client_auth: file with a projected ServiceAccount token"
	case strings.Contains(err.Error(), "AADSTS700211"):
		return "no federated credential of the application names the assertion's issuer; a new one takes minutes to work"
	}
	return ""
}

// storeMintProblem is a store failure under a grant: a token that does not open is 500 service_error (an
// operator acts), anything else 503 (try later).
func storeMintProblem(err error, detail string) *mintProblem {
	if errors.Is(err, keys.ErrSealed) {
		return &mintProblem{http.StatusInternalServerError, "service_error", "a value the service holds does not open"}
	}
	return unavailableMint(detail)
}

// ExchangeKey names one of the service's clients at an issuer: its own, or its sessions audience's (spec 050).
type ExchangeKey struct {
	Issuer   string // config.IssuerKey
	Sessions bool
}

// mintClient is the client that exchanges this caller's token: the one of the audience the token was issued for
// (spec 050) - never the other in its place.
func (s *Server) mintClient(ctx context.Context, user *auth.Caller) (*mint.Client, *mintProblem) {
	key := ExchangeKey{Issuer: config.IssuerKey(user.Issuer), Sessions: user.Sessions}
	var ex *config.ExchangeClient
	for _, is := range s.cfg.Issuers {
		if config.IssuerKey(is.Issuer) != key.Issuer {
			continue
		}
		if !key.Sessions {
			ex = is.Exchange
		} else if is.Sessions != nil {
			ex = is.Sessions.Exchange
		}
	}
	if ex == nil {
		return nil, &mintProblem{http.StatusUnprocessableEntity, "invalid_secret", errNoExchange.Error()}
	}
	tokenURL, err := s.verifier.TokenURL(ctx, user.Issuer)
	if err != nil {
		return nil, unavailableMint("the identity provider's token endpoint is not known yet")
	}
	// the client's secret or assertion goes there: https, or http only to this machine (as the issuers themselves)
	if u, err := url.Parse(tokenURL); err != nil ||
		!(u.Scheme == "https" || (u.Scheme == "http" && config.IsLoopback(u.Hostname()))) {
		return nil, unavailableMint("the identity provider's token endpoint is not https")
	}
	// how the service logs in there (spec 006): an assertion made for it at start, or the client secret - and
	// never an empty secret for an issuer meant to send an assertion
	auth, ok := s.exchangeAuth[key]
	if !ok {
		if ex.ClientAuth != "" && ex.ClientAuth != "secret" {
			return nil, unavailableMint("the service's client authentication at the identity provider is not set up")
		}
		auth = mint.SecretAuth{ID: ex.ClientID, Secret: ex.ClientSecret}
	}
	return &mint.Client{TokenURL: tokenURL, Auth: auth, Now: s.now, Grant: ex.Grant}, nil
}

// checkMinted refuses a token not meant for the audience asked, or meant for this service itself, or for a sessions
// audience (spec 050) that was not asked: an IdP that ignored the audience must not have a token for the service end
// up in a secret sent elsewhere.
func (s *Server) checkMinted(token *mint.Token, audience string) error {
	auds, isJWT := mint.Audiences(token.Access)
	if !isJWT {
		return nil // an opaque token: its audience is the IdP's word
	}
	if !slices.ContainsFunc(auds, func(aud string) bool { return config.SameAudience(aud, audience) }) {
		return fmt.Errorf("%w not meant for %s", errWrongAudience, audience)
	}
	if slices.ContainsFunc(auds, s.cfg.OwnAudience) {
		return fmt.Errorf("%w meant for this service", errWrongAudience)
	}
	if slices.ContainsFunc(auds, func(aud string) bool {
		return s.cfg.SessionsAudience(aud) && !config.SameAudience(aud, audience)
	}) {
		return fmt.Errorf("%w meant for a sessions audience too", errWrongAudience)
	}
	return nil
}

// grantGenerators are the generators of every dynamic secret the grant's user may use through it - by a grant, or
// the use-by-type rule of its type (spec 042; spec 043: the user's own) - (spec 023; the token_exchange alias's
// too): what a grant's exchange mints now, and the claims it keeps. The exchange calls it only when the actor rule
// lists `use`.
func (s *Server) grantGenerators(ctx context.Context, user *auth.Caller) []*generator {
	secrets, err := s.store.List(ctx)
	if err != nil {
		s.log.Error("store read failed", "error", err.Error())
		return nil // minted lazily from the subject token, while it lives
	}
	rules := typeRules{}
	if types, err := s.store.Types().List(ctx); err != nil {
		s.log.Error("store read failed", "error", err.Error()) // by grants only: what a rule gives is made lazily
	} else {
		for _, t := range types {
			rules[t.Name] = t.Grants
		}
	}
	var out []*generator
	// the variables too (spec 024): a variable's generators are as a secret's
	vars, err := s.store.Variables().List(ctx)
	if err != nil {
		s.log.Error("store read failed", "error", err.Error())
	}
	for _, v := range vars {
		if !v.Dynamic || !policy.Usable(v, user.Principals) {
			continue
		}
		full, err := s.store.Variables().Get(ctx, v.Name)
		if err != nil {
			s.log.Error("store read failed", "variable", v.Name, "error", err.Error())
			continue // made lazily, or refused at the read with the reason
		}
		gens, err := generatorsOf(full.Type, full.Provider, full.Params, s.material.Refs(full.Params))
		if err != nil {
			s.log.Warn("a variable's generators do not read: the grant keeps none of them", "variable", v.Name,
				"error", err.Error())
			continue
		}
		for _, list := range gens {
			out = append(out, list...)
		}
	}
	for _, listed := range secrets {
		if isDynamic(listed) && (policy.Usable(listed, user.Principals) ||
			policy.UsableByRule(rules[listed.Type], user.Principals)) {
			sec, err := s.store.Get(ctx, listed.Name) // a list carries no params: the generators are in them
			if err != nil {
				s.log.Error("store read failed", "secret", listed.Name, "error", err.Error())
				continue // minted lazily, or refused at the read with the reason
			}
			gens, err := generatorsOf(sec.Type, sec.Provider, sec.Params, s.material.Refs(sec.Params))
			if err != nil {
				continue // refused at the read, with the reason
			}
			for _, list := range gens {
				out = append(out, list...)
			}
		}
	}
	// a login's inputs may take the user's claims: kept with the grant when its user may use a login
	for _, gen := range out {
		if gen.kind != "login" {
			continue
		}
		for _, listed := range secrets {
			if !isLogin(listed) || !policy.Usable(listed, user.Principals) {
				continue
			}
			if sec, err := s.store.Get(ctx, listed.Name); err == nil {
				gens, _ := generatorsOf(sec.Type, sec.Provider, sec.Params, s.material.Refs(sec.Params))
				for _, list := range gens {
					out = append(out, list...)
				}
			}
		}
		break
	}
	return out
}

// mintAtGrant: at a grant's exchange, the user's token is exchanged - with a refresh token - for every
// audience the user may mint through it, concurrently and under one deadline; the results are stored with the grant.
// The subject token is kept (sealed) until it expires, for what could not be minted now.
func (s *Server) mintAtGrant(ctx context.Context, user *auth.Caller, subject string, actor *auth.Caller,
	gens []*generator) map[string]mintResult {
	targets := map[string][2]string{}
	for _, gen := range gens {
		// their reads are refused (mintedToken)
		if gen.kind == "exchange" && !s.cfg.OwnAudience(gen.audience) && !s.cfg.SessionsAudience(gen.audience) {
			targets[mintKey(gen.audience, gen.scope)] = [2]string{gen.audience, gen.scope}
		}
	}
	if len(targets) == 0 {
		return nil
	}
	client, problem := s.mintClient(ctx, user)
	if problem != nil {
		return nil // minted lazily from the subject token, or refused at the read with the reason
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), grantMintDeadline)
	defer cancel()
	results := map[string]mintResult{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for key, target := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			token, err := exchangeForGrant(ctx, client, subject, target[0], target[1])
			if err == nil {
				err = s.checkMinted(token, target[0])
			}
			s.auditMint(ctx, user, actor, target[0], "minted", err)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				results[key] = mintResult{token: token}
			case mint.IsClientRefused(err):
				s.logClientRefused(user, err) // minted lazily, as after an outage
			case isRefusal(err):
				results[key] = mintResult{failed: err.Error()} // the IdP's word, redacted; outages retried lazily
				fallthrough
			default:
				s.log.Warn("minting at a grant failed", "actor", actor.Client(), "user", user.Owner(),
					"audience", target[0], "reason", err.Error())
			}
		}()
	}
	wg.Wait()
	return results
}

// exchangeForGrant asks for a refresh token with the access token, renewed from it for the grant's life; an
// IdP that issues none by exchange (ZITADEL, spec 006) gives an access token only, and the grant exchanges
// again from its subject token when that one expires.
func exchangeForGrant(ctx context.Context, client *mint.Client, subject, audience, scope string) (*mint.Token, error) {
	token, err := client.Exchange(ctx, subject, audience, scope, true)
	if mint.IsUnsupported(err) {
		return client.Exchange(ctx, subject, audience, scope, false)
	}
	return token, err
}

// isRefusal: the IdP answered no (a lasting refusal), as opposed to not answering (an outage) or refusing the
// service's own client (its configuration, spec 017).
func isRefusal(err error) bool {
	var e *mint.Error
	return errors.As(err, &e) && !e.Transient() && !e.ClientRefused()
}

// mintedToken is a token for the audience and scope, for this request's caller (under a grant, the grant's
// user), or the problem.
func (s *Server) mintedToken(r *http.Request, c *auth.Caller, audience, scope string) (*mint.Token, *mintProblem) {
	if s.cfg.OwnAudience(audience) {
		// refused at the write; a secret written before the audience became the service's is refused here
		return nil, refusedMint("the secret's audience is this service's own: never minted")
	}
	gr := grantOf(r)
	if gr != nil && s.cfg.SessionsAudience(audience) {
		// a server holding a grant must not get itself a new token to sign in as the user (spec 052) - nor one the
		// grant holds from before the audience became the sessions one
		return nil, refusedMint("the secret's audience is the one users bring to servers (sessions): minted for who " +
			"reads directly, never under a delegation grant")
	}
	key := mintKey(audience, scope)
	now := s.now()
	fresh := func(t *mint.Token) bool { return t != nil && t.Expiry.Sub(now) > mintMargin }
	if gr != nil {
		return s.mintedForGrant(r, gr, key, audience, scope, fresh)
	}
	// directly: the caller's own token, exchanged on demand; cached per caller and audience until shortly
	// before it expires
	cacheKey := c.Owner() + "\x00" + key
	s.direct.mu.Lock()
	if token := s.direct.tokens[cacheKey]; fresh(token) {
		s.direct.mu.Unlock()
		return token, nil
	}
	s.direct.mu.Unlock()
	client, problem := s.mintClient(r.Context(), c)
	if problem != nil {
		return nil, problem
	}
	token, err := client.Exchange(r.Context(), bearerOf(r), audience, scope, false)
	if err == nil {
		err = s.checkMinted(token, audience)
	}
	s.auditMint(r.Context(), c, nil, audience, "minted", err)
	if mint.IsClientRefused(err) {
		return nil, s.clientRefused(c, err)
	}
	if err != nil {
		s.log.Warn("minting for the caller failed", "caller", c.Owner(), "audience", audience, "reason", err.Error())
		if isRefusal(err) || errors.Is(err, errWrongAudience) {
			return nil, refusedMint("the identity provider refused to mint a token for the caller: " + err.Error())
		}
		return nil, unavailableMint("the identity provider did not answer")
	}
	if token.Expiry.IsZero() {
		token.Expiry = now.Add(mintNoExpiry)
	}
	s.direct.mu.Lock()
	if s.direct.tokens == nil {
		s.direct.tokens = map[string]*mint.Token{}
	}
	for k, t := range s.direct.tokens { // expired entries go: a bounded cache
		if !t.Expiry.After(now) {
			delete(s.direct.tokens, k)
		}
	}
	s.direct.tokens[cacheKey] = token
	s.direct.mu.Unlock()
	return token, nil
}

// mintedForGrant: under a grant, the grant's user's token - minted at the exchange (or lazily from the
// subject token while it lives), renewed from its refresh token. Every replica reads it from the store; a
// renewal is compare-and-set, and a replica that loses the race takes the winner's token rather than spend a
// rotated refresh token twice.
func (s *Server) mintedForGrant(r *http.Request, gr *grant, key, audience, scope string,
	fresh func(*mint.Token) bool) (*mint.Token, *mintProblem) {
	// a token stored before the configuration named one of its audiences is not served: renewed, or refused (spec 052)
	usable := func(t *mint.Token) bool {
		return t != nil && (fresh(t) || t.Expiry.IsZero()) && s.checkMinted(t, audience) == nil
	}
	// a fresh token needs no lock
	if token, _, _, err := s.loadMinted(r.Context(), gr.idHash, key); err == nil && usable(token) {
		return token, nil
	}
	unlock, err := s.mintLocks.lock(r.Context(), hex.EncodeToString(gr.idHash)+"\x00"+key)
	if err != nil {
		return nil, unavailableMint("the request ended while the grant's token was being renewed")
	}
	defer unlock()
	// detached from the request: a refresh token the IdP rotated must not be lost with a dropped connection
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), refreshTimeout)
	defer cancel()
	for range 3 {
		token, failed, version, err := s.loadMinted(ctx, gr.idHash, key)
		if err != nil {
			s.log.Error("a grant's minted token: the store failed", "error", err.Error())
			return nil, storeMintProblem(err, "the grant's token could not be read")
		}
		if usable(token) {
			return token, nil
		}
		client, problem := s.mintClient(ctx, &gr.user)
		if problem != nil {
			return nil, problem
		}
		var next mintResult
		switch {
		case token != nil && token.Refresh != "":
			renewed, err := client.Refresh(ctx, token.Refresh, audience, scope)
			if err == nil {
				err = s.checkMinted(renewed, audience)
			}
			s.auditMint(ctx, callerOf(r), nil, audience, "refreshed", err)
			if err != nil {
				if _, _, now, rerr := s.loadMinted(ctx, gr.idHash, key); rerr == nil && now != version {
					continue // another replica renewed it meanwhile (and spent the refresh token): take its
				}
				if mint.IsClientRefused(err) {
					return nil, s.clientRefused(&gr.user, err) // the refresh token was not spent: kept
				}
				if mint.IsInvalidGrant(err) {
					next = mintResult{failed: sessionEnded}
					break
				}
				s.log.Warn("renewing a minted token failed", "user", gr.user.Owner(), "audience", audience,
					"reason", err.Error())
				if errors.Is(err, errWrongAudience) {
					s.keepRefresh(ctx, gr.idHash, key, version, token, renewed)
					return nil, refusedMint(renewRefused + err.Error())
				}
				if !isRefusal(err) {
					return nil, unavailableMint("the identity provider did not renew the token")
				}
				next = mintResult{failed: renewRefused + err.Error()}
				break
			}
			next = mintResult{token: renewed}
		case failed != "":
			return nil, refusedMint(refusal(failed))
		case !gr.keepsSubject:
			return nil, refusedMint("this grant carries no minted tokens: a new session mints them")
		default:
			// nothing minted yet (an outage at the exchange, or a secret granted to the user since): from
			// the subject token, while it lives
			subject, err := s.store.Delegations().SubjectToken(ctx, gr.idHash, s.now())
			if errors.Is(err, state.ErrNotFound) {
				return nil, refusedMint("the grant's user token has expired: a new session mints it")
			}
			if err != nil {
				s.log.Error("a grant's subject token: the store failed", "error", err.Error())
				return nil, storeMintProblem(err, "the grant's token could not be read")
			}
			minted, err := exchangeForGrant(ctx, client, string(subject), audience, scope)
			clear(subject)
			if err == nil {
				err = s.checkMinted(minted, audience)
			}
			s.auditMint(ctx, callerOf(r), nil, audience, "minted", err)
			if mint.IsClientRefused(err) {
				return nil, s.clientRefused(&gr.user, err)
			}
			if err != nil {
				s.log.Warn("minting for the grant's user failed", "user", gr.user.Owner(), "audience", audience,
					"reason", err.Error())
				if !isRefusal(err) && !errors.Is(err, errWrongAudience) {
					return nil, unavailableMint("the identity provider did not answer")
				}
				next = mintResult{failed: "minting for the user was refused: " + err.Error()}
				break
			}
			next = mintResult{token: minted}
		}
		err = s.storeMintedRetried(ctx, gr.idHash, key, version+1, next)
		if errors.Is(err, state.ErrConflict) && next.token != nil {
			// another replica wrote first. When it wrote a failure - it may have tried the refresh token this
			// replica had just spent - the good token this one holds goes over it
			if now, failedNow, v, rerr := s.loadMinted(ctx, gr.idHash, key); rerr == nil && now == nil && failedNow != "" {
				err = s.storeMintedRetried(ctx, gr.idHash, key, v+1, next)
			}
		}
		switch {
		case errors.Is(err, state.ErrConflict):
			continue // another replica stored a token first: read it
		case errors.Is(err, state.ErrNotFound):
			return nil, refusedMint("the delegation grant has been revoked")
		case err != nil:
			// a renewed refresh token that could not be stored is lost: an outage, said as one
			s.log.Error("a grant's minted token could not be stored", "error", err.Error())
			return nil, unavailableMint("the grant's renewed token could not be stored")
		}
		if next.token == nil {
			return nil, refusedMint(refusal(next.failed))
		}
		return next.token, nil
	}
	return nil, unavailableMint("the grant's token kept changing")
}

const (
	sessionEnded = "the user's session at the identity provider has ended"
	renewRefused = "renewing the user's token was refused: "
)

// keepRefresh: a renewal gave a token for the wrong audience (spec 051). That token is dropped, and no refusal is kept
// in the grant: once the identity provider is put right, the next read renews. A rotated refresh token is stored with
// the old, expired token: the one before it is spent.
func (s *Server) keepRefresh(ctx context.Context, idHash []byte, key string, version int64, old, renewed *mint.Token) {
	if renewed.Refresh == old.Refresh {
		return
	}
	kept := *old
	kept.Refresh = renewed.Refresh
	err := s.storeMintedRetried(ctx, idHash, key, version+1, mintResult{token: &kept})
	if err != nil && !errors.Is(err, state.ErrConflict) && !errors.Is(err, state.ErrNotFound) {
		s.log.Error("a grant's minted token could not be stored", "error", err.Error())
	}
}

// refusal is a kept failure as the caller reads it.
func refusal(failed string) string {
	if failed == sessionEnded || strings.HasPrefix(failed, renewRefused) ||
		strings.HasPrefix(failed, "minting for the user was refused") {
		return failed
	}
	return "minting for the user was refused: " + failed // a refusal kept at the exchange
}

// storeMintedRetried stores a token, again after a failure that is neither a conflict nor a revoked grant: a
// renewed refresh token is lost if it is not stored.
func (s *Server) storeMintedRetried(ctx context.Context, idHash []byte, key string, version int64, res mintResult) error {
	var err error
	for attempt := range 3 {
		err = s.storeMinted(ctx, idHash, key, version, res)
		if err == nil || errors.Is(err, state.ErrConflict) || errors.Is(err, state.ErrNotFound) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(time.Duration(100*(attempt+1)) * time.Millisecond):
		}
	}
	return err
}

// bearerOf is the raw bearer token of the request (verified already by authed).
func bearerOf(r *http.Request) string {
	_, raw, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	return strings.TrimSpace(raw)
}
