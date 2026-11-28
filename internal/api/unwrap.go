package api

// Operations (spec 039; tresor specs/048): a param whose value is `mint+unwrap://key/<name>` or
// `mint+unwrap://azkv/<vault>/<key>` is served only by POST /v1/secrets/{name}/mint - never in the material, which
// names it in `operations`. The key it unwraps with is a sealed record of type tresor_unwrap_key (internal/unwrap),
// never served, made only by an administrator (the host's command, or the console's import) - or a key in Azure
// Key Vault, within the azkv source's allowlist, that never leaves it. A mint needs `use`, is rate-limited per
// caller and secret, and every failure of the computation is the one 422 invalid_input; nothing it reads or
// answers is logged.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"

	"github.com/hugr-lab/tresor-server/internal/keys"
	"github.com/hugr-lab/tresor-server/internal/material"
	"github.com/hugr-lab/tresor-server/internal/state"
	"github.com/hugr-lab/tresor-server/internal/telemetry"
	"github.com/hugr-lab/tresor-server/internal/unwrap"
)

// isUnwrapKey: a sealed key (spec 039), never served and never written over the protocol.
func isUnwrapKey(sec *state.Secret) bool { return unwrap.IsType(sec.Type) }

// neverServed: a record no lookup is given - a service login (spec 023), a sealed key (spec 039).
func neverServed(sec *state.Secret) bool { return isLogin(sec) || isUnwrapKey(sec) }

// errUnwrapKeyWrite is the refusal of a sealed key's write anywhere but its import.
const errUnwrapKeyWrite = "a tresor_unwrap_key is made by `tresor-server unwrap-key import` or the console's import, never written as a secret"

// computedMarker is what a client shows for an operation's param (tresor specs/048): never stored.
const computedMarker = "computed"

// operationNames are a secret's operations, sorted.
func operationNames(params map[string]json.RawMessage) []string {
	ops := unwrap.Operations(params)
	out := make([]string, 0, len(ops))
	for k := range ops {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// errKeyUnavailable: a write's operation names a key whose source did not answer - the write fails closed, 503.
var errKeyUnavailable = errors.New("the key's source did not answer")

// checkOperations checks a write's operations (spec 039): each a sealed key's reference, the key held, the
// secret's certificates its versions' - or a key in a source that unwraps (azkv), within its allowlist, every
// certificate an enabled version's public key (the source read now: errKeyUnavailable when it does not answer).
// Another KMS's reference is refused by this version, as is the client's marker stored back (`computed`). It
// answers redact without the operations: they are never material. memo (nil: none) holds the KMS checks made
// before a store's compare-and-set (kmsPrecheck): within it, the source is not called again.
func (s *Server) checkOperations(ctx context.Context, typ string, params map[string]json.RawMessage, redact []string,
	memo kmsChecks) ([]string, error) {
	for k, raw := range params {
		if text, ok := stringOf(raw); ok && text == computedMarker && (k == "unwrap" || strings.EqualFold(typ, "mssql_backup_key")) {
			return nil, fmt.Errorf("parameter %q is %q: the marker a client shows for an operation, never stored - "+
				"write its mint+unwrap:// reference", k, computedMarker)
		}
	}
	ops := unwrap.Operations(params)
	if len(ops) == 0 {
		return redact, nil
	}
	if isLogin(&state.Secret{Type: typ}) {
		return nil, errors.New("a service login holds no operation (mint+unwrap://)")
	}
	names := make([]string, 0, len(ops))
	for k := range ops {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		ref, err := unwrap.ParseRef(ops[k])
		if err != nil {
			return nil, fmt.Errorf("parameter %q %v", k, err)
		}
		if ref.Sealed == "" {
			key := memo.key(k, ops[k], params)
			err, done := memo[key]
			if !done {
				err = s.checkKMSOperation(ctx, k, ref, params)
			}
			if err != nil {
				return nil, err
			}
			continue
		}
		name := ref.Sealed
		_, versions, err := unwrap.Read(ctx, s.store, name)
		if errors.Is(err, state.ErrNotFound) {
			return nil, fmt.Errorf("parameter %q: no sealed key %q (tresor-server unwrap-key import)", k, name)
		}
		if err != nil {
			s.log.Error("a sealed key could not be read", "key", name, "error", err.Error())
			return nil, fmt.Errorf("parameter %q: the sealed key %q could not be read", k, name)
		}
		if err := unwrap.CheckSecret(params, versions, name); err != nil {
			return nil, fmt.Errorf("parameter %q: %v", k, err)
		}
	}
	return slices.DeleteFunc(slices.Clone(redact), func(k string) bool { _, op := ops[k]; return op }), nil
}

// kmsChecks are KMS operations' checks made before a compare-and-set, by what they read: the param, its reference
// and the secret's certificates and thumbprints - the same params at a retry find their answer here, and the
// source is not called while the store holds its write.
type kmsChecks map[string]error

func (kmsChecks) key(param, ref string, params map[string]json.RawMessage) string {
	parts := []string{param, ref}
	for _, k := range []string{unwrap.SecretCertificate, unwrap.SecretCertificates, unwrap.SecretThumbprint, unwrap.SecretThumbprints} {
		parts = append(parts, string(params[k]))
	}
	return strings.Join(parts, "\x00")
}

// kmsPrecheck makes params' KMS checks now, outside the store's write, into a memo for checkOperations.
func (s *Server) kmsPrecheck(ctx context.Context, params map[string]json.RawMessage) kmsChecks {
	memo := kmsChecks{}
	for k, text := range unwrap.Operations(params) {
		if ref, err := unwrap.ParseRef(text); err == nil && ref.Sealed == "" {
			memo[memo.key(k, text, params)] = s.checkKMSOperation(ctx, k, ref, params)
		}
	}
	return memo
}

// checkKMSOperation checks one operation on a key in a source: admitted, and every certificate of the secret a
// version's - its source read now, a write failing closed when it does not answer.
func (s *Server) checkKMSOperation(ctx context.Context, param string, ref unwrap.Ref, params map[string]json.RawMessage) error {
	src, kref, err := unwrap.KMSKey(s.material, ref)
	if err != nil {
		return fmt.Errorf("parameter %q %v", param, err)
	}
	err = unwrap.CheckKMSSecret(ctx, src, kref, params)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, material.ErrKeyUnavailable):
		s.log.Warn("a key's versions could not be read at a write", "key", kref.String(), "error", err.Error())
		return fmt.Errorf("%w: parameter %q: %s could not be read now - try again", errKeyUnavailable, param, kref)
	case errors.Is(err, material.ErrKeyRefused):
		s.log.Warn("a key's source refuses the service at a write", "key", kref.String(), "error", err.Error())
		return fmt.Errorf("parameter %q: %s: the source refuses the service (%v) - its identity reads and unwraps "+
			"with the key (Key Vault Crypto User)", param, kref, err)
	case errors.Is(err, material.ErrKeyGone):
		return fmt.Errorf("parameter %q: %s is not in the source (%v)", param, kref, err)
	}
	return fmt.Errorf("parameter %q: %v", param, err)
}

// withPublic adds a descriptor's public params (tresor specs/048), for a caller who holds `use` only: the type's,
// as stored - never one it redacts, generates, serves by an operation or reads from a reference. params nil: they
// are read (a list holds none).
func (s *Server) withPublic(ctx context.Context, body map[string]any, sec *state.Secret, verbs []string,
	params map[string]json.RawMessage) {
	names := s.cfg.PublicParamsOf(sec.Type)
	if len(names) == 0 || !slices.Contains(verbs, "use") || neverServed(sec) {
		return
	}
	redact := sec.RedactKeys
	if params == nil { // a list opens the material of the secrets with public params, and only theirs
		full, err := s.store.Get(ctx, sec.Name)
		if err != nil {
			s.log.Warn("a secret's public params could not be read", "secret", sec.Name, "error", err.Error())
			return
		}
		params, redact = full.Params, full.RedactKeys // the same read's: a write between the two never mixes
	}
	refs := s.material.Refs(params)
	gens, _ := generatorsOf(sec.Type, sec.Provider, params, refs)
	public := map[string]json.RawMessage{}
	for _, k := range names {
		raw, ok := params[k]
		redacted := slices.ContainsFunc(redact, func(rk string) bool { return strings.EqualFold(rk, k) })
		if !ok || redacted || refs[k] || gens[k] != nil || unwrap.IsOperation(raw) {
			continue
		}
		public[k] = raw
	}
	if len(public) > 0 {
		body["public"] = public
	}
}

// --- the mint ------------------------------------------------------------------------------------------------

// invalidInput is the one answer for an input the operation cannot compute: no cause, no step, nothing echoed.
const invalidInput = "the input does not compute for this operation"

// thumbprintText is what a context's thumbprint may be, to be audited as sent.
var thumbprintText = regexp.MustCompile(`^[0-9A-Fa-f]{40}$`)

// mintBody is a mint's request (tresor specs/048).
type mintBody struct {
	Param   string                     `json:"param"`
	Input   string                     `json:"input"`
	Context map[string]json.RawMessage `json:"context"`
}

// mintSecret is POST /v1/secrets/{name}/mint.
func (s *Server) mintSecret(w http.ResponseWriter, r *http.Request) {
	c := callerOf(r)
	o := observed(r)
	limited := false // past the rate limit: a refusal is logged at Info; before it, at Debug (no log flood)
	refuseInput := func(reason string) {
		level := slog.LevelDebug
		if limited {
			level = slog.LevelInfo
		}
		s.log.Log(r.Context(), level, "a mint did not compute", "secret", r.PathValue("name"), "reason", reason) // the step, never a byte
		telemetry.Add(r.Context(), telemetry.Operations, attribute.String("outcome", "invalid_input"))
		o.outcome = "invalid_input"
		problem(w, http.StatusUnprocessableEntity, "invalid_input", invalidInput)
	}
	sec, verbs, ok := s.visible(w, r, c, r.PathValue("name"))
	if !ok {
		return
	}
	if neverServed(sec) {
		problem(w, http.StatusNotFound, "not_found", fmt.Sprintf("no secret %q", sec.Name))
		return
	}
	if !slices.Contains(verbs, "use") {
		s.refuse(w, c, "use")
		return
	}
	full, err := s.store.Get(r.Context(), sec.Name)
	if errors.Is(err, state.ErrNotFound) {
		problem(w, http.StatusNotFound, "not_found", fmt.Sprintf("no secret %q", sec.Name))
		return
	}
	if err != nil {
		s.unavailable(w, "read", sec.Name, err)
		return
	}
	o.event.Version = full.Version
	var body mintBody
	raw, err := io.ReadAll(io.LimitReader(r.Body, 96<<10+1))
	if err != nil || len(raw) > 96<<10 || json.Unmarshal(raw, &body) != nil || body.Param == "" {
		refuseInput("the body is not {param, input, context?}")
		return
	}
	ops := unwrap.Operations(full.Params)
	ref, declared := ops[body.Param]
	if !declared {
		problem(w, http.StatusNotFound, "not_found", "the secret declares no such operation")
		return
	}
	o.event.Param = body.Param // one of the secret's own params
	sum := sha256.Sum256([]byte(body.Input))
	input, decodeErr := base64.StdEncoding.Strict().DecodeString(body.Input)
	if decodeErr == nil {
		sum = sha256.Sum256(input)
	}
	o.event.Input = "sha256:" + hex.EncodeToString(sum[:])
	thumbprint, hasThumbprint := "", false
	if rawTP, ok := body.Context["thumbprint"]; ok {
		hasThumbprint = true
		if json.Unmarshal(rawTP, &thumbprint) != nil || !thumbprintText.MatchString(thumbprint) {
			o.event.Context = map[string]string{"thumbprint": "(not a thumbprint)"}
			refuseInput("the context's thumbprint is not one")
			return
		}
		thumbprint = strings.ToUpper(thumbprint)
		o.event.Context = map[string]string{"thumbprint": thumbprint}
	}
	// the caller's bucket: under a delegation grant the server's (its users share it - K users are not K bursts)
	caller := c.Owner()
	if c.Actor != "" {
		caller = "actor:" + c.ActorIssuer + "|" + c.Actor
	}
	if !s.rateLimited(w, r, o, caller+"\x00"+full.Name) {
		return
	}
	limited = true
	if decodeErr != nil || strings.ContainsAny(body.Input, "\r\n") {
		refuseInput("the input is not base64")
		return
	}
	if len(input) == 0 || len(input) > unwrap.MaxInput {
		refuseInput("the input's size")
		return
	}
	parsed, err := unwrap.ParseRef(ref)
	if err != nil {
		s.log.Error("a stored operation cannot be served", "secret", full.Name, "param", body.Param, "error", err.Error())
		problem(w, http.StatusInternalServerError, "service_error", "the operation cannot be served by this version")
		return
	}
	if parsed.Sealed == "" {
		s.mintKMS(w, r, o, full, parsed, input, thumbprint, hasThumbprint, refuseInput)
		return
	}
	name := parsed.Sealed
	_, versions, err := unwrap.Read(r.Context(), s.store, name)
	switch {
	case errors.Is(err, state.ErrNotFound) || errors.Is(err, keys.ErrSealed) || errors.Is(err, unwrap.ErrRecord):
		s.log.Error("a sealed key could not be read", "secret", full.Name, "key", name, "error", err.Error())
		problem(w, http.StatusInternalServerError, "service_error", "the operation's key does not open")
		return
	case err != nil:
		s.unavailable(w, "read", full.Name, err)
		return
	}
	certs, err := unwrap.CertificatesOf(full.Params)
	candidates := unwrap.Matching(versions, certs)
	if err != nil || len(candidates) == 0 {
		s.log.Error("no version of the sealed key serves the secret's certificates", "secret", full.Name, "key", name)
		problem(w, http.StatusInternalServerError, "service_error", "no version of the operation's key serves the secret's certificates")
		return
	}
	// the version: the context's thumbprint's (any case), or the secret's one certificate's - never tried in turn,
	// so a bad input costs one decryption
	switch {
	case hasThumbprint:
		candidates = slices.DeleteFunc(candidates, func(v unwrap.Version) bool { return v.Thumbprint != thumbprint })
		if len(candidates) == 0 && slices.ContainsFunc(certs, func(c []byte) bool { return unwrap.Thumbprint(c) == thumbprint }) {
			// the secret's own certificate, whose version is gone (deleted by force): an operator's
			s.log.Error("no version of the sealed key holds a certificate of the secret", "secret", full.Name, "key", name,
				"thumbprint", thumbprint)
			problem(w, http.StatusInternalServerError, "service_error", "no version of the operation's key serves the secret's certificate")
			return
		}
		if len(candidates) == 0 {
			refuseInput("the context's thumbprint is none of the secret's certificates")
			return
		}
	case len(certs) > 1:
		refuseInput("no thumbprint in the context, and the secret has several certificates")
		return
	}
	used := candidates[0]
	// and the key version's own bucket: every caller's mints with it, together
	if !s.rateLimited(w, r, o, "key\x00"+name+"\x00"+strconv.Itoa(used.Version)) {
		return
	}
	priv, err := used.Open()
	if err != nil {
		s.log.Error("a sealed key's version does not open", "key", name, "version", used.Version, "error", err.Error())
		problem(w, http.StatusInternalServerError, "service_error", "the operation's key does not open")
		return
	}
	value, err := unwrap.Unwrap(priv, input)
	if err != nil {
		refuseInput(err.Error()) // ErrInput and its step
		return
	}
	s.minted(w, r, o, value, used.Thumbprint)
}

// minted answers a mint's value: the version's thumbprint audited, the value never kept.
func (s *Server) minted(w http.ResponseWriter, r *http.Request, o *observation, value []byte, thumbprint string) {
	defer clear(value)
	o.event.Thumbprint = thumbprint
	telemetry.Add(r.Context(), telemetry.Operations, attribute.String("outcome", "ok"))
	out := map[string]any{"value": base64.StdEncoding.EncodeToString(value)}
	if ttl := s.cfg.Mint.CacheTTLOr(); ttl > 0 {
		out["cache_ttl"] = int64(ttl / time.Second)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, out)
}

// mintKMS is a mint with a key in a source (spec 039, phase 2: Azure Key Vault): the certificate chosen by the
// context's thumbprint - or the secret's one - before the source is called (the causes the caller knows are told
// as fast as a sealed key's); its version the key's whose public key is the certificate's (read again on a miss: a
// version imported since); one decryption in the source. The source refusing the service is 403 mint_refused, not
// answering 503 (with its Retry-After), the key or the version gone 500.
func (s *Server) mintKMS(w http.ResponseWriter, r *http.Request, o *observation, full *state.Secret, ref unwrap.Ref,
	input []byte, thumbprint string, hasThumbprint bool, refuseInput func(string)) {
	src, kref, err := unwrap.KMSKey(s.material, ref)
	if err != nil {
		// the source's configuration changed since the write (no source, a narrower allowlist): an operator's
		s.log.Error("a stored operation cannot be served", "secret", full.Name, "error", "the reference "+err.Error())
		problem(w, http.StatusInternalServerError, "service_error", "the operation's key is not admitted by the service's configuration")
		return
	}
	certs, err := unwrap.CertificatesOf(full.Params)
	if err != nil || len(certs) == 0 {
		s.log.Error("a secret that unwraps names no certificate", "secret", full.Name, "key", kref.String())
		problem(w, http.StatusInternalServerError, "service_error", "no version of the operation's key serves the secret's certificates")
		return
	}
	var cert []byte
	switch {
	case hasThumbprint:
		i := slices.IndexFunc(certs, func(c []byte) bool { return unwrap.Thumbprint(c) == thumbprint })
		if i < 0 {
			refuseInput("the context's thumbprint is none of the secret's certificates")
			return
		}
		cert = certs[i]
	case len(certs) > 1:
		refuseInput("no thumbprint in the context, and the secret has several certificates")
		return
	default:
		cert = certs[0]
	}
	if len(input) != unwrap.CertificateSize(cert) { // the certificate says the key's size: no call for a wrong one
		refuseInput("not the key's size")
		return
	}
	// the key version's own bucket - every caller's mints with it, together - taken before its versions are
	// looked up: a read of the vault for a miss is a mint the limit counts. The version is the certificate's.
	if !s.rateLimited(w, r, o, kmsBucket(kref, cert)) {
		return
	}
	version, ok, err := unwrap.KMSVersionFor(r.Context(), src, kref, cert)
	if err != nil {
		s.kmsFailed(w, r, o, full.Name, kref, err)
		return
	}
	if !ok {
		s.log.Error("no version of the key holds a certificate of the secret", "secret", full.Name, "key", kref.String(),
			"thumbprint", unwrap.Thumbprint(cert))
		problem(w, http.StatusInternalServerError, "service_error", "no version of the operation's key serves the secret's certificate")
		return
	}
	value, err := unwrap.UnwrapWith(version.Public.Size(), input, func(ct []byte) ([]byte, error) {
		out, err := src.Decrypt(r.Context(), kref, version.ID, ct)
		if errors.Is(err, material.ErrKeyInput) {
			return nil, unwrap.ErrInput // the vault's 400: the input's, told from no other cause
		}
		return out, err
	})
	switch {
	case errors.Is(err, unwrap.ErrInput):
		refuseInput(err.Error())
		return
	case err != nil:
		s.kmsFailed(w, r, o, full.Name, kref, err)
		return
	}
	s.minted(w, r, o, value, unwrap.Thumbprint(cert))
}

// kmsBucket is a KMS key version's rate bucket: the key, normalised (its source, vault and name in lower case, as
// they compare), and the version's certificate by its thumbprint.
func kmsBucket(kref material.KeyRef, cert []byte) string {
	return "kms\x00" + strings.ToLower(kref.String()) + "\x00" + unwrap.Thumbprint(cert)
}

// kmsFailed answers a key source's failure (tresor specs/048): it refuses the service - 403 mint_refused, audited
// refused; the key or its version gone, or an answer it cannot use - 500; it does not answer - 503, with its Retry-After. The reason is logged,
// never a value.
func (s *Server) kmsFailed(w http.ResponseWriter, r *http.Request, o *observation, secret string, kref material.KeyRef, err error) {
	switch {
	case errors.Is(err, material.ErrKeyRefused):
		s.log.Warn("the key's source refuses the service", "secret", secret, "key", kref.String(), "reason", err.Error())
		o.outcome = "refused"
		telemetry.Add(r.Context(), telemetry.Operations, attribute.String("outcome", "refused"))
		problem(w, http.StatusForbidden, "mint_refused", "the key's service refuses this service the operation")
	case errors.Is(err, material.ErrKeyFault):
		s.log.Error("the key's source answered what the service cannot use", "secret", secret, "key", kref.String(), "reason", err.Error())
		problem(w, http.StatusInternalServerError, "service_error", "the operation's key service answered what this service cannot use")
	case errors.Is(err, material.ErrKeyGone):
		s.log.Error("the operation's key is not in its source", "secret", secret, "key", kref.String(), "reason", err.Error())
		problem(w, http.StatusInternalServerError, "service_error", "the operation's key is not in its service")
	default:
		s.log.Warn("the key's source did not answer", "secret", secret, "key", kref.String(), "reason", err.Error())
		if wait := material.RetryAfter(err); wait > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(max(1, int(math.Ceil(wait.Seconds())))))
		}
		problem(w, http.StatusServiceUnavailable, "service_unavailable", "the operation's key service does not answer now")
	}
}

// rateLimited takes a token of key's bucket, or answers 429 rate_limited with Retry-After; false when it did.
func (s *Server) rateLimited(w http.ResponseWriter, r *http.Request, o *observation, key string) bool {
	wait, ok := s.mintLimit.take(key, s.now(), s.cfg.Mint.BurstOr(), s.cfg.Mint.PerSecondOr())
	if ok {
		return true
	}
	o.outcome = "rate_limited"
	telemetry.Add(r.Context(), telemetry.Operations, attribute.String("outcome", "rate_limited"))
	w.Header().Set("Retry-After", strconv.Itoa(max(1, int(math.Ceil(wait.Seconds())))))
	problem(w, http.StatusTooManyRequests, "rate_limited", "too many mints of this secret: try again later")
	return false
}

// mintLimiter is token buckets (spec 039) - per caller and secret, and per key version - in this replica's memory:
// a limit per replica. Bounded: idle (full) buckets are swept at most once a minute, and past maxBuckets a new key
// shares one overflow bucket - memory never grows with the callers, and no caller gets a fresh burst by crowding.
type mintLimiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	swept   time.Time
}

type bucket struct {
	tokens float64
	at     time.Time
}

// maxBuckets bounds the buckets kept; sweepEvery is how often idle ones go.
const (
	maxBuckets = 4096
	sweepEvery = time.Minute
	overflow   = "\x00overflow"
)

// take spends one token of key's bucket; when there is none, how long until there is.
func (l *mintLimiter) take(key string, now time.Time, burst, perSecond int) (time.Duration, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.buckets == nil {
		l.buckets = map[string]*bucket{}
	}
	refill := func(b *bucket) {
		b.tokens = min(float64(burst), b.tokens+now.Sub(b.at).Seconds()*float64(perSecond))
		b.at = now
	}
	if now.Sub(l.swept) >= sweepEvery {
		l.swept = now
		for k, b := range l.buckets {
			if refill(b); b.tokens >= float64(burst) {
				delete(l.buckets, k)
			}
		}
	}
	b := l.buckets[key]
	if b == nil && len(l.buckets) >= maxBuckets {
		key, b = overflow, l.buckets[overflow]
	}
	if b == nil {
		b = &bucket{tokens: float64(burst), at: now}
		l.buckets[key] = b
	}
	refill(b)
	if b.tokens < 1 {
		return time.Duration((1 - b.tokens) / float64(perSecond) * float64(time.Second)), false
	}
	b.tokens--
	return 0, true
}
