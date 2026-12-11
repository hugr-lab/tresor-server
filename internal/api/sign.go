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
	"strconv"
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
	// what defines the signature is plain: served as stored, so a verifier reads what the service signs with
	for _, k := range []string{sign.ParamAlgorithm, sign.ParamContext, sign.ParamRotation} {
		if raw, ok := params[k]; ok && !plainValue(raw) {
			return nil, fmt.Errorf("%s is plain text: no reference, generated value or ${…}", k)
		}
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

// signWrite is a write's sign: the key it made (to keep, or to destroy when the write does not store it), the key
// the secret held when the write began (kept by a replace), and a rotation it set in Transit (undone when the write
// does not store it).
type signWrite struct {
	plan                 *signPlan
	made                 *sign.Made // a key this write made
	kept                 *sign.Made // the key the secret held, kept
	ifNoneMatch, ifMatch string
	rotationSet          bool   // the write set the kept key's rotation in Transit before it stored the secret
	rotationOld          string // ... and what it was
}

// generateOf: the secret's mint+sign:// reference is generate (a key the service made, or one it should hold).
func generateOf(params map[string]json.RawMessage) (param string, ok bool) {
	for k, v := range sign.Operations(params) {
		if ref, err := sign.ParseRef(v); err == nil && ref.Generate {
			return k, true
		}
	}
	return "", false
}

// prepareSign reads the secret as it is and makes a key when the write asks for one and the secret has none
// (tresor specs/060): a create, or a replace over a secret with no mint+sign://. A create that finds the secret
// (If-None-Match: *) makes none. A replace that changes rotation_period, checked first against the secret as it
// is, applies it to the store before the secret is stored. The caller is authorized before (mayWrite).
func (s *Server) prepareSign(ctx context.Context, name string, plan *signPlan, ifNoneMatch, ifMatch string) (*signWrite, error) {
	sw := &signWrite{plan: plan, ifNoneMatch: ifNoneMatch, ifMatch: ifMatch}
	if plan == nil || !plan.generate {
		return sw, nil // the guard refuses a replace over a secret with a key the service made
	}
	cur, err := s.store.Get(ctx, name)
	switch {
	case errors.Is(err, state.ErrNotFound):
		cur = nil
	case err != nil:
		return nil, fmt.Errorf("%w: the secret could not be read now", errKeyUnavailable)
	}
	if cur != nil && ifNoneMatch == "*" {
		return sw, nil // the write answers 412: no key
	}
	if cur != nil {
		if m, ok := sign.MadeOf(cur.Hidden); ok {
			sw.kept = &m
		} else if _, gen := generateOf(cur.Params); !gen && len(sign.Operations(cur.Params)) > 0 {
			return nil, fmt.Errorf("%w: mint+sign://generate over a secret whose keys were made outside - delete the secret to stop signing", errInvalid)
		}
	}
	if sw.kept != nil {
		// a replace keeps the key: checked now as the guard will, so a refused replace never reaches the store
		if ifMatch != "" && ifMatch != "*" && ifMatch != strconv.Quote(strconv.FormatInt(cur.Version, 10)) {
			return nil, errPrecondition
		}
		if err := keepsMade(cur, plan); err != nil {
			return nil, err
		}
		old, _ := sign.ParseRotation(cur.Params)
		if sw.kept.Store == "transit" && old != plan.rotation {
			t, err := s.madeTransit(*sw.kept)
			if err == nil {
				err = t.SetRotation(ctx, sw.kept.Name, plan.rotation)
			}
			if err != nil {
				return nil, s.signStoreErr(err)
			}
			sw.rotationSet, sw.rotationOld = true, old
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

// keepsMade: a replace over a secret whose key the service made keeps its algorithm and the param holding generate
// (tresor specs/060).
func keepsMade(current *state.Secret, plan *signPlan) error {
	if prev, ok := sign.Text(current.Params, sign.ParamAlgorithm); !ok || prev != plan.alg.Name {
		return fmt.Errorf("%w: a replace keeps the algorithm of a key the service made", errInvalid)
	}
	if param, ok := generateOf(current.Params); !ok || param != plan.param {
		return fmt.Errorf("%w: a replace keeps the param holding mint+sign://generate", errInvalid)
	}
	return nil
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
	case errors.Is(err, errPrecondition), errors.Is(err, errInvalid):
		return err
	case errors.Is(err, sign.ErrKeyType):
		return fmt.Errorf("%w: the service's key store refuses the key or its rotation_period", errInvalid)
	default:
		s.log.Warn("the signing key store failed a write", "reason", err.Error())
		return fmt.Errorf("%w: the service's key store does not answer now - try again", errKeyUnavailable)
	}
}

func sameMade(a, b *sign.Made) bool {
	return a != nil && b != nil && a.Store == b.Store && a.Mount == b.Mount && a.Name == b.Name &&
		string(a.Private) == string(b.Private)
}

// guard checks, inside the write's compare-and-set, the secret as it is now against what the write began from
// (tresor specs/060). A key this write made goes to a secret that has none; a secret made since by another write
// keeps its own key (an unconditional write replaces it). A kept key is the same one. A secret with a key the
// service made keeps its reference and its algorithm, and takes no public_keys.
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
	case sw.made == nil && sw.kept == nil:
		return errPrecondition // no key in hand: a create that found the secret, gone since - never a secret with none
	case sw.made != nil && now != nil && !sameMade(sw.made, now):
		if sw.ifNoneMatch != "" || sw.ifMatch != "" {
			return errPrecondition
		}
		// made by another write since: this one replaces it, keeping that key - its own goes
		if err := keepsMade(current, sw.plan); err != nil {
			return err
		}
		next.Hidden = current.Hidden
		return nil
	case sw.kept != nil && !sameMade(sw.kept, now):
		return errPrecondition // the secret changed since it was read
	}
	if now == nil {
		if current != nil {
			if _, gen := generateOf(current.Params); !gen && len(sign.Operations(current.Params)) > 0 {
				return fmt.Errorf("%w: mint+sign://generate over a secret whose keys were made outside - delete the secret to stop signing", errInvalid)
			}
		}
		return nil
	}
	return keepsMade(current, sw.plan)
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

// settle makes the stores agree with what the write stored, read again now (tresor specs/060: a write that does not
// store the secret leaves no key): a Transit key it made that the secret does not hold is deleted; a rotation it set
// on a kept key the secret does not hold is set back. A secret that does not read now keeps both, logged - a write
// may have committed and failed to say so.
func (s *Server) settle(sw *signWrite, name string) {
	if sw == nil || ((sw.made == nil || sw.made.Store != "transit") && !sw.rotationSet) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cur, err := s.store.Get(ctx, name)
	if err != nil && !errors.Is(err, state.ErrNotFound) {
		s.log.Error("a signing key write could not be checked: its key and rotation are left as they are", "secret", name,
			"reason", err.Error())
		return
	}
	var held *sign.Made
	if err == nil {
		if m, ok := sign.MadeOf(cur.Hidden); ok {
			held = &m
		}
	}
	if sw.made != nil && sw.made.Store == "transit" && !sameMade(sw.made, held) {
		if t, err := s.madeTransit(*sw.made); err == nil {
			err = t.Delete(ctx, sw.made.Name)
			if err == nil {
				return
			}
			s.log.Error("a signing key made for a write that did not store it was not deleted: delete it in Transit",
				"key", sw.made.Mount+"/"+sw.made.Name, "reason", err.Error())
		}
	}
	if sw.rotationSet && sameMade(sw.kept, held) {
		if now, _ := sign.ParseRotation(cur.Params); now != sw.plan.rotation {
			if t, err := s.madeTransit(*sw.kept); err == nil {
				if err := t.SetRotation(ctx, sw.kept.Name, sw.rotationOld); err != nil {
					s.log.Error("a signing key's rotation set for a replace that was not stored was not set back",
						"secret", name, "key", sw.kept.Mount+"/"+sw.kept.Name, "reason", err.Error())
				}
			}
		}
	}
}

// madeTransit is the Transit a key the service made is in - only its configured mount and prefix (a key named
// anywhere else, in a row from before control characters were refused in param names, is none of the service's).
func (s *Server) madeTransit(m sign.Made) (sign.Transit, error) {
	t := s.cfg.Sign.Transit
	if m.Mount != t.MountOr() || !strings.HasPrefix(m.Name, t.PrefixOr()) {
		return sign.Transit{}, fmt.Errorf("%w: a made key outside sign.transit's mount and prefix", material.ErrKeyFault)
	}
	return s.signTransit(m.Mount), nil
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
	t, err := s.madeTransit(m)
	if err == nil {
		err = t.Delete(ctx, m.Name)
	}
	if err != nil {
		s.log.Error("the signing key of a deleted secret was not deleted: delete it in Transit", "secret", name,
			"key", m.Mount+"/"+m.Name, "reason", err.Error())
		return
	}
	s.log.Info("the signing key of a deleted secret was deleted", "secret", name, "key", m.Mount+"/"+m.Name)
}

func (s *Server) signTransit(mount string) sign.Transit {
	return sign.Transit{V: s.signVault, Mount: mount}
}

// mayWrite says, before any check that reads another entry or a key store (spec 045), whether the caller may write
// name - as upsert decides it again inside the compare-and-set - and answers 403 when not: the same answer for a
// name it cannot see as for a missing one it may not create.
func (s *Server) mayWrite(w http.ResponseWriter, r *http.Request, c *auth.Caller, name, typ string) bool {
	ns, _ := s.of(r)
	cur, err := ns.Describe(r.Context(), name)
	switch {
	case errors.Is(err, state.ErrNotFound):
		if s.mayCreate(r, c, typ) {
			return true
		}
	case err != nil:
		s.unavailable(w, "read", name, err)
		return false
	default:
		verbs := s.verbs(r, c, cur)
		if slices.Contains(verbs, "update") {
			return true
		}
		if len(verbs) > 0 && s.mayCreate(r, c, typ) {
			kind, detail := s.refusal(c, "update")
			problem(w, http.StatusForbidden, kind, detail)
			return false
		}
	}
	kind, _ := s.refusal(c, "create")
	problem(w, http.StatusForbidden, kind, "the caller may not create "+strconv.Quote(name))
	return false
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
func (s *Server) transitVersions(ctx context.Context, t sign.Transit, name string, a sign.Algorithm, fresh bool) ([]sign.Version, time.Time, error) {
	e := s.signLists.entry(t.Mount + "/" + name)
	e.mu.Lock()
	defer e.mu.Unlock()
	if !fresh && s.now().Before(e.until) {
		return e.list, e.until, nil
	}
	list, err := t.Versions(ctx, name, a)
	if err != nil {
		return nil, time.Time{}, err
	}
	e.list, e.until = list, s.now().Add(signListTTL)
	return list, e.until, nil
}

// signKeys are the keys a secret signs with now: for a key the service made, read from where it is; for keys made
// outside, its written public_keys, each with how it signs (a key record's private key by its public half, a
// Transit version by its).
func (s *Server) signKeys(ctx context.Context, sec *state.Secret, ref sign.Ref, a sign.Algorithm, fresh bool) ([]signKey, time.Time, error) {
	keys, until, err := s.signKeysOf(ctx, sec, ref, a, fresh)
	if until.IsZero() {
		until = s.now().Add(signListTTL)
	}
	return keys, until, err
}

func (s *Server) signKeysOf(ctx context.Context, sec *state.Secret, ref sign.Ref, a sign.Algorithm, fresh bool) ([]signKey, time.Time, error) {
	var never time.Time
	if ref.Generate {
		m, ok := sign.MadeOf(sec.Hidden)
		if !ok {
			return nil, never, fmt.Errorf("%w: the secret holds no key the service made", material.ErrKeyGone)
		}
		if m.Store == "sealed" {
			signer, err := sign.ParsePrivateDER(m.Private)
			if err != nil {
				return nil, never, fmt.Errorf("%w: the sealed key does not open", material.ErrKeyFault)
			}
			pub, err := sign.PublicOf(a, signer)
			if err != nil {
				return nil, never, fmt.Errorf("%w: the sealed key is not the algorithm's", material.ErrKeyFault)
			}
			return []signKey{{pub: pub, signer: signer}}, never, nil
		}
		t, err := s.madeTransit(m)
		if err != nil {
			return nil, never, err
		}
		versions, until, err := s.transitVersions(ctx, t, m.Name, a, fresh)
		if err != nil {
			return nil, never, err
		}
		out := make([]signKey, len(versions))
		for i, v := range versions {
			out[i] = signKey{pub: v.Public, version: v.Number}
		}
		return out, until, nil
	}
	written, err := sign.PublicKeys(a, sec.Params[sign.ParamPublicKeys])
	if err != nil || len(written) == 0 {
		return nil, never, fmt.Errorf("%w: public_keys does not read", material.ErrKeyFault)
	}
	out := make([]signKey, 0, len(written))
	if ref.Record != "" {
		rec, err := s.store.Get(ctx, ref.Record)
		if errors.Is(err, state.ErrNotFound) || (err == nil && !sign.IsType(rec.Type)) {
			return nil, never, fmt.Errorf("%w: no %s %q", material.ErrKeyGone, sign.Type, ref.Record)
		}
		if err != nil {
			return nil, never, fmt.Errorf("%w: the key record", material.ErrKeyUnavailable)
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
		return out, never, nil
	}
	// a Transit key made outside: within the allowlist as configured now, as unwrap's (spec 039) - never resolved
	// outside it
	if !s.signTransitAdmits(ref) {
		return nil, never, fmt.Errorf("%w: the Transit key is not admitted by sign.transit.allow", material.ErrKeyFault)
	}
	versions, until, err := s.transitVersions(ctx, s.signTransit(ref.Mount), ref.Key, a, fresh)
	if err != nil {
		return nil, never, err
	}
	byFP := map[string]int{}
	for _, v := range versions {
		byFP[v.Public.Fingerprint] = v.Number
	}
	for _, pub := range written {
		out = append(out, signKey{pub: pub, version: byFP[pub.Fingerprint]}) // 0: not in Transit now - the one 422
	}
	return out, until, nil
}

// signPublicKeys is a made key's public_keys for a read - the list, never empty, and until when it holds - or the
// problem to answer.
func (s *Server) signPublicKeys(ctx context.Context, sec *state.Secret) (json.RawMessage, time.Time, *mintProblem) {
	name, _ := sign.Text(sec.Params, sign.ParamAlgorithm)
	a, ok := sign.Lookup(name)
	if !ok {
		return nil, time.Time{}, &mintProblem{http.StatusInternalServerError, "service_error", "the secret's signing key cannot be served by this version"}
	}
	keys, until, err := s.signKeys(ctx, sec, sign.Ref{Generate: true}, a, false)
	if err != nil {
		return nil, time.Time{}, s.signRefusal(sec.Name, err)
	}
	pubs := make([]sign.PublicKey, len(keys))
	for i, k := range keys {
		pubs[i] = k.pub
	}
	return sign.PublicKeysParam(pubs), until, nil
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
	inTransit := parsed.Mount != ""
	if m, ok := sign.MadeOf(full.Hidden); ok && m.Store == "transit" {
		inTransit = true
	}
	keys, _, err := s.signKeys(r.Context(), full, parsed, a, false)
	if err == nil && want != "" && inTransit && !slices.ContainsFunc(keys, func(k signKey) bool { return k.pub.Fingerprint == want }) {
		keys, _, err = s.signKeys(r.Context(), full, parsed, a, true) // a version made since the list was read
	}
	if err != nil {
		s.signFailed(w, o, full.Name, err)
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
		var t sign.Transit
		kname := parsed.Key
		if parsed.Generate {
			m, _ := sign.MadeOf(full.Hidden)
			t, err = s.madeTransit(m)
			kname = m.Name
		} else {
			t = s.signTransit(parsed.Mount)
		}
		if err == nil {
			sig, err = t.Sign(r.Context(), kname, key.version, a, input)
		}
		if err != nil && errors.Is(err, material.ErrKeyFault) {
			// a version retired in Transit since the list was read: read again - no longer listed, the one 422
			if again, _, rerr := s.signKeys(r.Context(), full, parsed, a, true); rerr == nil &&
				!slices.ContainsFunc(again, func(k signKey) bool { return k.pub.Fingerprint == key.pub.Fingerprint && k.version > 0 }) {
				refuseInput("the key is no longer one Transit signs with")
				return
			}
		}
		if err != nil {
			s.signFailed(w, o, full.Name, err)
			return
		}
	case inTransit:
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

// signFailed answers a key store's failure at a sign, the outcome audited.
func (s *Server) signFailed(w http.ResponseWriter, o *observation, secret string, err error) {
	ref := s.signRefusal(secret, err)
	if ref.status == http.StatusForbidden {
		o.outcome = "refused"
	}
	problem(w, ref.status, ref.kind, ref.detail)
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
		keys, _, err := s.signKeys(r.Context(), sec, ref, a, false)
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
