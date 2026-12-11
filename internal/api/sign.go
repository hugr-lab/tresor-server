package api

// sign (spec 045; tresor specs/060): a param holding mint+sign://… signs, by POST /v1/secrets/{name}/mint, with a
// key the service holds - one it made for the secret (mint+sign://generate: sealed in the secret's own row, or in
// Transit), a key record an administrator wrote (mint+sign://key/<name>), or a Transit key an operator made
// (mint+sign://transit/<mount>/<key>). The secret's algorithm fixes the key's type and size; public_keys lists the
// keys it signs with - computed on each read for a key the service made. Every signature is verified with the
// chosen public half before it is answered. Nothing here logs or puts in an error a key, an input or a signature.

import (
	"context"
	"crypto"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/hugr-lab/tresor-server/internal/auth"
	"github.com/hugr-lab/tresor-server/internal/config"
	"github.com/hugr-lab/tresor-server/internal/material"
	"github.com/hugr-lab/tresor-server/internal/sign"
	"github.com/hugr-lab/tresor-server/internal/state"
)

// signListTTL is how long a made key's public halves are kept (tresor specs/060: about a minute), and the material's
// expires_at.
const signListTTL = time.Minute

// WithSignTransit gives the server the Vault/OpenBao connection its signing keys in Transit use (spec 045).
func WithSignTransit(v sign.Caller) Option { return func(s *Server) { s.signVault = v } }

// isSignKey: a key record for sign (spec 045), never served - as an unwrap key record.
func isSignKey(sec *state.Secret) bool { return sign.IsType(sec.Type) }

// signPlan is what a write of a sign secret needs, checked before any key is made.
type signPlan struct {
	param     string // the param holding the reference
	ref       sign.Ref
	alg       sign.Algorithm
	rotation  string
	generate  bool
	signature string // signature_context
}

// checkSign checks a write's sign reference (tresor specs/060): one per secret; the algorithm one this service
// serves; the context and the rotation where they apply; public_keys written for keys made outside, never beside
// generate; a key record the writer may update; a Transit key the configuration admits. nil when the secret signs
// nothing.
func (s *Server) checkSign(ctx context.Context, c *auth.Caller, typ string, params map[string]json.RawMessage) (*signPlan, error) {
	ops := sign.Operations(params)
	if len(ops) == 0 {
		return nil, nil
	}
	switch {
	case isLogin(&state.Secret{Type: typ}) || isUnwrapKey(&state.Secret{Type: typ}) || sign.IsType(typ):
		return nil, errors.New("a service login or a key record holds no mint+sign:// reference")
	case len(ops) > 1:
		return nil, errors.New("a secret holds one mint+sign:// reference")
	}
	p := &signPlan{}
	for k, v := range ops {
		p.param = k
		ref, err := sign.ParseRef(v)
		if err != nil {
			return nil, fmt.Errorf("parameter %q %v", k, err)
		}
		p.ref = ref
	}
	name, ok := sign.Text(params, sign.ParamAlgorithm)
	if !ok || name == "" {
		return nil, errors.New("a sign secret names its algorithm (algorithm)")
	}
	alg, ok := sign.Lookup(name)
	if !ok {
		return nil, fmt.Errorf("algorithm %q is not one this service signs with", name)
	}
	p.alg = alg
	var err error
	if p.signature, err = sign.CheckContext(alg, params); err != nil {
		return nil, err
	}
	if p.rotation, err = sign.ParseRotation(params); err != nil {
		return nil, err
	}
	raw, hasKeys := params[sign.ParamPublicKeys]
	if p.ref.Generate {
		p.generate = true
		if hasKeys {
			if texts, err := sign.Texts(raw); err != nil || len(texts) > 0 {
				return nil, errors.New("public_keys is not given beside mint+sign://generate: the service makes the key")
			}
		}
		switch s.cfg.Sign.KeysOr() {
		case config.SignKeysSealed:
			if p.rotation != "" {
				return nil, errors.New("rotation_period: the service's own key store does not rotate keys (a new key is a new secret)")
			}
		case config.SignKeysTransit:
			if s.signVault == nil {
				return nil, errors.New("the service's key store (Transit) is not connected")
			}
			if _, ok := sign.TransitType(alg); !ok {
				return nil, fmt.Errorf("the service's key store makes no %s keys", alg.Name)
			}
			if p.signature != "" {
				return nil, errors.New("signature_context: not with the service's key store in Transit (checked for the sealed store only)")
			}
		}
		return p, nil
	}
	if p.rotation != "" {
		return nil, errors.New("rotation_period is only beside mint+sign://generate")
	}
	if !hasKeys {
		return nil, errors.New("public_keys lists the keys a key made outside signs with")
	}
	keys, err := sign.PublicKeys(alg, raw)
	if err != nil {
		return nil, fmt.Errorf("public_keys: %v", err)
	}
	if len(keys) == 0 {
		return nil, errors.New("public_keys lists no key")
	}
	if p.ref.Record != "" {
		return p, s.checkSignRecord(ctx, c, p.param, p.ref.Record)
	}
	if s.signVault == nil {
		return nil, fmt.Errorf("parameter %q: Transit is not connected (sign.transit)", p.param)
	}
	if !s.signTransitAdmits(p.ref) {
		return nil, fmt.Errorf("parameter %q names a Transit key the configuration does not admit (sign.transit.allow)", p.param)
	}
	if signature := p.signature; signature != "" {
		return nil, errors.New("signature_context: not with a key in Transit")
	}
	return p, nil
}

// signTransitAdmits: a Transit key made outside within sign.transit.allow - never one the service made (its prefix
// in its mount: a reference never names a key the service made, tresor specs/060).
func (s *Server) signTransitAdmits(ref sign.Ref) bool {
	t := s.cfg.Sign.Transit
	if ref.Mount == t.MountOr() && strings.HasPrefix(ref.Key, t.PrefixOr()) {
		return false
	}
	for _, a := range t.Allow {
		if a.Mount != ref.Mount {
			continue
		}
		if len(a.Prefixes) == 0 {
			return true
		}
		for _, p := range a.Prefixes {
			if strings.HasPrefix(ref.Key, p) {
				return true
			}
		}
	}
	return false
}

// checkSignRecord: a key record that is one, and that the writer may update (tresor specs/060, as unwrap's).
func (s *Server) checkSignRecord(ctx context.Context, c *auth.Caller, param, name string) error {
	rec, err := s.store.Describe(ctx, name)
	switch {
	case errors.Is(err, state.ErrNotFound):
		return fmt.Errorf("parameter %q: no %s %q", param, sign.Type, name)
	case err != nil:
		s.log.Warn("a key record could not be read at a write", "key", name, "error", err.Error())
		return fmt.Errorf("%w: parameter %q: the key record could not be read now - try again", errKeyUnavailable, param)
	case !sign.IsType(rec.Type):
		return fmt.Errorf("parameter %q: %q is no %s (its type is %s)", param, name, sign.Type, rec.Type)
	case !slices.Contains(s.policy.Verbs(c, rec), "update"):
		return fmt.Errorf("parameter %q: the writer holds no update on the %s %q", param, sign.Type, name)
	}
	return nil
}

// checkSignKeyRecord checks a key record's params at a write: `keys` only, each a private key that parses.
func checkSignKeyRecord(params map[string]json.RawMessage) error {
	for k := range params {
		if k != sign.ParamKeys {
			return fmt.Errorf("a %s holds keys only (parameter %q)", sign.Type, k)
		}
	}
	raw, ok := params[sign.ParamKeys]
	if !ok {
		return fmt.Errorf("a %s holds its private keys (keys)", sign.Type)
	}
	texts, err := sign.Texts(raw)
	if err != nil || len(texts) == 0 {
		return errors.New("keys: one or more private keys, PEM or base64 PKCS#8")
	}
	for i, t := range texts {
		if _, err := sign.ParsePrivate(t); err != nil {
			return fmt.Errorf("keys[%d]: %v", i, err)
		}
	}
	return nil
}

// --- a write that generates --------------------------------------------------------------------------------

// signWrite is a write's sign: the key it made (to keep, or to destroy when the write does not store it), and the
// key the secret held when the write began (kept by a replace).
type signWrite struct {
	plan    *signPlan
	made    *sign.Made // a key this write made
	kept    *sign.Made // the key the secret held, kept
	outside bool       // the secret held a mint+sign:// reference to a key made outside
}

// prepareSign reads the secret as it is and makes a key when the write asks for one and the secret has none
// (tresor specs/060): a create, or a replace over a secret with no mint+sign://. A create that finds the secret
// (If-None-Match: *) makes none. A replace that changes rotation_period applies it to the store first.
func (s *Server) prepareSign(ctx context.Context, name string, plan *signPlan, ifNoneMatch string) (*signWrite, error) {
	sw := &signWrite{plan: plan}
	if plan == nil {
		return sw, nil // the guard refuses a replace over a secret with a key the service made
	}
	cur, err := s.store.Get(ctx, name)
	switch {
	case errors.Is(err, state.ErrNotFound):
		cur = nil
	case err != nil:
		return nil, fmt.Errorf("%w: the secret could not be read now", errKeyUnavailable)
	}
	if cur != nil {
		if m, ok := sign.MadeOf(cur.Hidden); ok {
			sw.kept = &m
		} else if len(sign.Operations(cur.Params)) > 0 {
			sw.outside = true
		}
	}
	if !plan.generate {
		return sw, nil
	}
	if cur != nil && ifNoneMatch == "*" {
		return sw, nil // the write answers 412: no key
	}
	if sw.outside {
		return nil, fmt.Errorf("%w: mint+sign://generate over a secret whose keys were made outside - delete the secret to stop signing", errInvalid)
	}
	if sw.kept != nil {
		// a replace keeps the key; a changed rotation reaches the store first (tresor specs/060)
		if old, _ := sign.ParseRotation(cur.Params); sw.kept.Store == "transit" && old != plan.rotation {
			if err := s.signTransit(sw.kept.Mount).SetRotation(ctx, sw.kept.Name, plan.rotation); err != nil {
				return nil, s.signStoreErr(err)
			}
		}
		return sw, nil
	}
	made, err := s.makeKey(ctx, plan)
	if err != nil {
		return nil, err
	}
	sw.made = made
	return sw, nil
}

// makeKey makes one key of the plan's algorithm where the configuration keeps keys.
func (s *Server) makeKey(ctx context.Context, plan *signPlan) (*sign.Made, error) {
	if s.cfg.Sign.KeysOr() == config.SignKeysTransit {
		t := s.cfg.Sign.Transit
		id := make([]byte, 12)
		_, _ = rand.Read(id)
		name := t.PrefixOr() + hex.EncodeToString(id)
		if err := s.signTransit(t.MountOr()).Create(ctx, name, plan.alg, plan.rotation); err != nil {
			return nil, s.signStoreErr(err)
		}
		s.log.Info("a signing key was made", "store", "transit", "key", t.MountOr()+"/"+name, "algorithm", plan.alg.Name)
		return &sign.Made{Store: "transit", Mount: t.MountOr(), Name: name}, nil
	}
	signer, _, err := sign.Generate(plan.alg)
	if err != nil {
		return nil, err
	}
	der, err := sign.MarshalPrivate(signer)
	if err != nil {
		return nil, err
	}
	return &sign.Made{Store: "sealed", Private: der}, nil
}

// signStoreErr is a key store's failure at a write: a key type or a period it refuses is the write's 422, a store
// that does not answer 503, one that refuses the service 503 too (an operator's), with what it said logged.
func (s *Server) signStoreErr(err error) error {
	switch {
	case errors.Is(err, sign.ErrKeyType):
		return fmt.Errorf("%w: the service's key store refuses the key or its rotation_period", errInvalid)
	default:
		s.log.Warn("the signing key store failed a write", "reason", err.Error())
		return fmt.Errorf("%w: the service's key store does not answer now - try again", errKeyUnavailable)
	}
}

// guard checks, inside the write's compare-and-set, the secret as it is now against what the write began from
// (tresor specs/060): a key this write made only for a secret that has none; a kept key the same one; a secret
// with a key the service made keeps its reference and its algorithm, and takes no public_keys.
func (sw *signWrite) guard(current, next *state.Secret) error {
	var now *sign.Made
	if current != nil {
		if m, ok := sign.MadeOf(current.Hidden); ok {
			now = &m
		}
	}
	if sw.plan == nil || !sw.plan.generate {
		// no generate: over a secret whose key the service made, a replace never moves it to keys made outside
		// nor drops its reference (tresor specs/060)
		if now != nil {
			return fmt.Errorf("%w: a replace keeps mint+sign://generate - to stop signing, delete the secret", errInvalid)
		}
		return nil
	}
	switch {
	case sw.made != nil && now != nil:
		return errPrecondition // made concurrently: this write's key goes
	case sw.kept != nil && (now == nil || now.Store != sw.kept.Store || now.Name != sw.kept.Name ||
		string(now.Private) != string(sw.kept.Private)):
		return errPrecondition // the secret changed since it was read
	case sw.made == nil && sw.kept == nil && current != nil:
		return errPrecondition // a create that found the secret, or one made since it was read: no key here
	}
	if now == nil {
		return nil
	}
	if prev, ok := sign.Text(current.Params, sign.ParamAlgorithm); !ok || prev != sw.plan.alg.Name {
		return fmt.Errorf("%w: a replace keeps the algorithm of a key the service made", errInvalid)
	}
	if _, ok := sign.Operations(current.Params)[sw.plan.param]; !ok {
		return fmt.Errorf("%w: a replace keeps the param holding mint+sign://generate", errInvalid)
	}
	return nil
}

// hidden is what the write stores of the key: the one it made, or the one kept.
func (sw *signWrite) hidden() map[string]json.RawMessage {
	switch {
	case sw.made != nil:
		return sw.made.Hidden()
	case sw.kept != nil:
		return sw.kept.Hidden()
	}
	return nil
}

// discard destroys a key this write made and did not store (tresor specs/060: a write that does not store the
// secret leaves no key).
func (s *Server) discard(sw *signWrite, saved *state.Secret) {
	if sw == nil || sw.made == nil || sw.made.Store != "transit" {
		return
	}
	if saved != nil {
		if m, ok := sign.MadeOf(saved.Hidden); ok && m.Name == sw.made.Name {
			return
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := s.signTransit(sw.made.Mount).Delete(ctx, sw.made.Name); err != nil {
		s.log.Error("a signing key made for a write that did not store it was not deleted: delete it in Transit",
			"key", sw.made.Mount+"/"+sw.made.Name, "reason", err.Error())
	}
}

// destroyKey deletes the key of a secret deleted (tresor specs/060): sealed keys went with the row; a Transit key
// is deleted there.
func (s *Server) destroyKey(name string, hidden map[string]json.RawMessage) {
	m, ok := sign.MadeOf(hidden)
	if !ok || m.Store != "transit" {
		return
	}
	s.signLists.forget(m.Mount + "/" + m.Name)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := s.signTransit(m.Mount).Delete(ctx, m.Name); err != nil {
		s.log.Error("the signing key of a deleted secret was not deleted: delete it in Transit", "secret", name,
			"key", m.Mount+"/"+m.Name, "reason", err.Error())
		return
	}
	s.log.Info("the signing key of a deleted secret was deleted", "secret", name, "key", m.Mount+"/"+m.Name)
}

func (s *Server) signTransit(mount string) sign.Transit {
	return sign.Transit{V: s.signVault, Mount: mount}
}

// --- the keys a secret signs with -------------------------------------------------------------------------------

// signKey is one key a secret signs with: its public half, and how it signs.
type signKey struct {
	pub     sign.PublicKey
	signer  crypto.Signer // the sealed store's, a key record's
	version int           // Transit's
}

// signLists keeps a minute the public halves of Transit keys (tresor specs/060), one read at a time per key.
type signLists struct {
	mu      sync.Mutex
	entries map[string]*signListEntry
}

type signListEntry struct {
	mu    sync.Mutex
	until time.Time
	list  []sign.Version
}

func (l *signLists) entry(key string) *signListEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.entries == nil {
		l.entries = map[string]*signListEntry{}
	}
	e := l.entries[key]
	if e == nil {
		e = &signListEntry{}
		l.entries[key] = e
	}
	return e
}

func (l *signLists) forget(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, key)
}

// transitVersions are a Transit key's versions that sign, as read within a minute; fresh reads again now.
func (s *Server) transitVersions(ctx context.Context, mount, name string, a sign.Algorithm, fresh bool) ([]sign.Version, error) {
	e := s.signLists.entry(mount + "/" + name)
	e.mu.Lock()
	defer e.mu.Unlock()
	if !fresh && s.now().Before(e.until) {
		return e.list, nil
	}
	list, err := s.signTransit(mount).Versions(ctx, name, a)
	if err != nil {
		return nil, err
	}
	e.list, e.until = list, s.now().Add(signListTTL)
	return list, nil
}

// signKeys are the keys a secret signs with now: for a key the service made, read from where it is; for keys made
// outside, its written public_keys, each with how it signs (a key record's private key by its public half, a
// Transit version by its).
func (s *Server) signKeys(ctx context.Context, sec *state.Secret, ref sign.Ref, a sign.Algorithm, fresh bool) ([]signKey, error) {
	if ref.Generate {
		m, ok := sign.MadeOf(sec.Hidden)
		if !ok {
			return nil, fmt.Errorf("%w: the secret holds no key the service made", material.ErrKeyGone)
		}
		if m.Store == "sealed" {
			signer, err := sign.ParsePrivateDER(m.Private)
			if err != nil {
				return nil, fmt.Errorf("%w: the sealed key does not open", material.ErrKeyFault)
			}
			pub, err := sign.PublicOf(a, signer)
			if err != nil {
				return nil, fmt.Errorf("%w: the sealed key is not the algorithm's", material.ErrKeyFault)
			}
			return []signKey{{pub: pub, signer: signer}}, nil
		}
		versions, err := s.transitVersions(ctx, m.Mount, m.Name, a, fresh)
		if err != nil {
			return nil, err
		}
		out := make([]signKey, len(versions))
		for i, v := range versions {
			out[i] = signKey{pub: v.Public, version: v.Number}
		}
		return out, nil
	}
	written, err := sign.PublicKeys(a, sec.Params[sign.ParamPublicKeys])
	if err != nil || len(written) == 0 {
		return nil, fmt.Errorf("%w: public_keys does not read", material.ErrKeyFault)
	}
	out := make([]signKey, 0, len(written))
	if ref.Record != "" {
		rec, err := s.store.Get(ctx, ref.Record)
		if errors.Is(err, state.ErrNotFound) || (err == nil && !sign.IsType(rec.Type)) {
			return nil, fmt.Errorf("%w: no %s %q", material.ErrKeyGone, sign.Type, ref.Record)
		}
		if err != nil {
			return nil, fmt.Errorf("%w: the key record", material.ErrKeyUnavailable)
		}
		texts, _ := sign.Texts(rec.Params[sign.ParamKeys])
		held := map[string]crypto.Signer{}
		for _, t := range texts {
			if signer, err := sign.ParsePrivate(t); err == nil {
				if pub, err := sign.PublicOf(a, signer); err == nil {
					held[pub.Fingerprint] = signer
				}
			}
		}
		for _, pub := range written {
			out = append(out, signKey{pub: pub, signer: held[pub.Fingerprint]}) // nil: no private half held - 500 at a sign
		}
		return out, nil
	}
	versions, err := s.transitVersions(ctx, ref.Mount, ref.Key, a, fresh)
	if err != nil {
		return nil, err
	}
	byFP := map[string]int{}
	for _, v := range versions {
		byFP[v.Public.Fingerprint] = v.Number
	}
	for _, pub := range written {
		out = append(out, signKey{pub: pub, version: byFP[pub.Fingerprint]}) // 0: not in Transit now - the one 422
	}
	return out, nil
}

// signPublicKeys is a made key's public_keys for a read: the list, never empty, or the problem to answer.
func (s *Server) signPublicKeys(ctx context.Context, sec *state.Secret) (json.RawMessage, *mintProblem) {
	ops := sign.Operations(sec.Params)
	var ref sign.Ref
	for _, v := range ops {
		ref, _ = sign.ParseRef(v)
	}
	name, _ := sign.Text(sec.Params, sign.ParamAlgorithm)
	a, ok := sign.Lookup(name)
	if !ok || !ref.Generate {
		return nil, &mintProblem{http.StatusInternalServerError, "service_error", "the secret's signing key cannot be served by this version"}
	}
	keys, err := s.signKeys(ctx, sec, ref, a, false)
	if err != nil {
		return nil, s.signRefusal(sec.Name, err)
	}
	pubs := make([]sign.PublicKey, len(keys))
	for i, k := range keys {
		pubs[i] = k.pub
	}
	return sign.PublicKeysParam(pubs), nil
}

// signRefusal is a key store's failure at a read or a sign (tresor specs/060): refused 403 mint_refused,
// unreachable 503, no key or an answer it cannot use 500.
func (s *Server) signRefusal(secret string, err error) *mintProblem {
	switch {
	case errors.Is(err, material.ErrKeyRefused):
		s.log.Warn("the signing key's store refuses the service", "secret", secret, "reason", err.Error())
		return &mintProblem{http.StatusForbidden, "mint_refused", "the signing key's store refuses this service"}
	case errors.Is(err, material.ErrKeyGone), errors.Is(err, material.ErrKeyFault):
		s.log.Error("the signing key does not serve", "secret", secret, "reason", err.Error())
		return &mintProblem{http.StatusInternalServerError, "service_error", "the secret's signing key does not serve"}
	}
	s.log.Warn("the signing key's store did not answer", "secret", secret, "reason", err.Error())
	return &mintProblem{http.StatusServiceUnavailable, "service_unavailable", "the signing key's store does not answer now"}
}

// --- the mint ---------------------------------------------------------------------------------------------------

// mintSign is a mint of operation sign (tresor specs/060): the key the context names (or the only one), the input a
// digest of the algorithm's hash or the message, the signature verified with the key's public half before it is
// answered.
func (s *Server) mintSign(w http.ResponseWriter, r *http.Request, o *observation, full *state.Secret, ref string,
	body mintBody, input []byte, decodeErr error, refuseInput func(string)) {
	parsed, err := sign.ParseRef(ref)
	name, _ := sign.Text(full.Params, sign.ParamAlgorithm)
	a, served := sign.Lookup(name)
	if err != nil || !served {
		s.log.Error("a stored sign cannot be served", "secret", full.Name, "param", body.Param)
		problem(w, http.StatusInternalServerError, "service_error", "the operation cannot be served by this version")
		return
	}
	o.event.Algorithm = a.Name
	context, _ := sign.CheckContext(a, full.Params)
	// the context's key, audited as sent when it is one by its form
	want := ""
	if raw, ok := body.Context["key"]; ok {
		var k string
		if json.Unmarshal(raw, &k) != nil || !keyText(sign.NormalizeKey(k)) {
			o.event.Context = map[string]string{"key": "(not a fingerprint)"}
			refuseInput("the context's key is not a fingerprint")
			return
		}
		want = sign.NormalizeKey(k)
		o.event.Context = map[string]string{"key": "sha256:" + want}
	}
	if decodeErr != nil || strings.ContainsAny(body.Input, "\r\n") {
		refuseInput("the input is not base64")
		return
	}
	if !sign.CheckInput(a, input) {
		refuseInput("the input's size")
		return
	}
	keys, err := s.signKeys(r.Context(), full, parsed, a, false)
	if err == nil && want != "" && !slices.ContainsFunc(keys, func(k signKey) bool { return k.pub.Fingerprint == want }) &&
		(parsed.Mount != "" || (parsed.Generate && full.Hidden != nil)) {
		keys, err = s.signKeys(r.Context(), full, parsed, a, true) // a version made since the list was read
	}
	if err != nil {
		ref := s.signRefusal(full.Name, err)
		if ref.status == http.StatusForbidden {
			o.outcome = "refused"
		}
		problem(w, ref.status, ref.kind, ref.detail)
		return
	}
	var key *signKey
	switch {
	case want != "":
		if i := slices.IndexFunc(keys, func(k signKey) bool { return k.pub.Fingerprint == want }); i >= 0 {
			key = &keys[i]
		}
	case len(keys) == 1:
		key = &keys[0]
	}
	if key == nil {
		refuseInput("no key named, or one the secret does not list")
		return
	}
	o.event.Key = "sha256:" + key.pub.Fingerprint
	var sig []byte
	switch {
	case key.signer != nil:
		sig, err = sign.Sign(a, key.signer, input, context)
	case key.version > 0:
		m, _ := sign.MadeOf(full.Hidden)
		mount, kname := parsed.Mount, parsed.Key
		if parsed.Generate {
			mount, kname = m.Mount, m.Name
		}
		sig, err = s.signTransit(mount).Sign(r.Context(), kname, key.version, a, input)
		if err != nil {
			ref := s.signRefusal(full.Name, err)
			if ref.status == http.StatusForbidden {
				o.outcome = "refused"
			}
			problem(w, ref.status, ref.kind, ref.detail)
			return
		}
	case parsed.Mount != "":
		refuseInput("the key is not in Transit now")
		return
	default:
		err = errors.New("no private half of the key is held")
	}
	if err == nil {
		err = sign.Verify(a, key.pub, input, sig, context)
	}
	if err != nil {
		// a private key that is not the chosen public half's, or none held: an operator's (fails for every input)
		s.log.Error("a signature did not verify with the chosen key: the key does not serve", "secret", full.Name,
			"key", "sha256:"+key.pub.Fingerprint)
		problem(w, http.StatusInternalServerError, "service_error", "the secret's signing key does not serve")
		return
	}
	out := map[string]any{"value": base64.StdEncoding.EncodeToString(sig)}
	if ttl := s.cfg.Mint.CacheTTLOr(); ttl > 0 {
		out["cache_ttl"] = int64(ttl / time.Second)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, out)
}

// keyText is a fingerprint's form: 64 hex digits.
func keyText(k string) bool {
	if len(k) != 64 {
		return false
	}
	_, err := hex.DecodeString(k)
	return err == nil
}

// --- the console ------------------------------------------------------------------------------------------------

// signingView is a sign secret as the console's Keys view shows it (spec 045): where its keys are and their public
// halves - never a private one. Read-only: a rotation is the store's own, or a new secret.
type signingView struct {
	Name      string           `json:"name"`
	Type      string           `json:"type"`
	Algorithm string           `json:"algorithm"`
	Store     string           `json:"store"` // sealed, transit (made by the service); record, transit-outside
	Where     string           `json:"where,omitempty"`
	Rotation  string           `json:"rotation_period,omitempty"`
	Keys      []signingKeyView `json:"keys"`
	Error     string           `json:"error,omitempty"`
}

type signingKeyView struct {
	Key       string `json:"key"`
	PublicKey string `json:"public_key"`
	Version   int    `json:"version,omitempty"`
	Held      *bool  `json:"held,omitempty"` // a key record's: whether it holds the private half
}

// adminSigning is GET /admin/v1/signing: every sign secret and its keys, read now.
func (s *Server) adminSigning(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.List(r.Context())
	if err != nil {
		s.unavailable(w, "read", "", err)
		return
	}
	out := []signingView{}
	for _, d := range list {
		if neverServed(d) {
			continue
		}
		sec, err := s.store.Get(r.Context(), d.Name)
		if err != nil {
			continue // gone meanwhile, or not opening: the secrets list says so
		}
		ops := sign.Operations(sec.Params)
		if len(ops) != 1 {
			continue
		}
		v := signingView{Name: sec.Name, Type: sec.Type}
		var ref sign.Ref
		for _, text := range ops {
			ref, _ = sign.ParseRef(text)
		}
		v.Algorithm, _ = sign.Text(sec.Params, sign.ParamAlgorithm)
		v.Rotation, _ = sign.Text(sec.Params, sign.ParamRotation)
		switch {
		case ref.Generate:
			m, _ := sign.MadeOf(sec.Hidden)
			v.Store = m.Store
			if m.Store == "transit" {
				v.Where = m.Mount + "/" + m.Name
			}
		case ref.Record != "":
			v.Store, v.Where = "record", ref.Record
		default:
			v.Store, v.Where = "transit-outside", ref.Mount+"/"+ref.Key
		}
		a, ok := sign.Lookup(v.Algorithm)
		if !ok {
			v.Error = "an algorithm this version does not serve"
			out = append(out, v)
			continue
		}
		keys, err := s.signKeys(r.Context(), sec, ref, a, false)
		if err != nil {
			v.Error = s.signRefusal(sec.Name, err).detail
		}
		for _, k := range keys {
			kv := signingKeyView{Key: "sha256:" + k.pub.Fingerprint, PublicKey: base64.StdEncoding.EncodeToString(k.pub.DER), Version: k.version}
			if ref.Record != "" {
				held := k.signer != nil
				kv.Held = &held
			}
			v.Keys = append(v.Keys, kv)
		}
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, map[string]any{"secrets": out})
}
