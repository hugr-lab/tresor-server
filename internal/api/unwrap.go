package api

// Operations (spec 039; tresor specs/048, 050): the param `unwrap` whose value is a `mint+unwrap://` reference is
// served as stored (the reference) and computed by POST /v1/secrets/{name}/mint. The key it unwraps with
// is one the service reads - a key record of type tresor_unwrap_key (`mint+unwrap://key/<name>`: written by an
// administrator with the ordinary PUT, never served, as a service login) or a reference source's value
// (`mint+unwrap://ref+<scheme>://...`, within its allowlist) - or a key in Azure Key Vault
// (`mint+unwrap://azkv/<vault>/<key>`) that never leaves it. The service knows no secret type: an operation is
// defined by its reference and the secret's certificates. A mint needs `use`, is rate-limited per caller and
// secret, and every failure of the computation is the one 422 invalid_input; nothing it reads or answers is
// logged.

import (
	"context"
	"crypto/rsa"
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

	"github.com/hugr-lab/tresor-server/internal/auth"
	"github.com/hugr-lab/tresor-server/internal/material"
	"github.com/hugr-lab/tresor-server/internal/sign"
	"github.com/hugr-lab/tresor-server/internal/state"
	"github.com/hugr-lab/tresor-server/internal/unwrap"
)

// isUnwrapKey: a key record (spec 039), never served - as a service login.
func isUnwrapKey(sec *state.Secret) bool { return unwrap.IsType(sec.Type) }

// neverServed: a record no lookup is given - a service login (spec 023), a key record (spec 039): not listed, 404
// on a read or a mint, never in material.
func neverServed(sec *state.Secret) bool { return isLogin(sec) || isUnwrapKey(sec) || isSignKey(sec) }

// ownType is a secret's type when it is one of the service's own (a service login, a key record), else "": a
// replace never moves a secret into or out of one (tresor specs/050).
func ownType(sec *state.Secret) string {
	if neverServed(sec) {
		return strings.ToLower(sec.Type)
	}
	return ""
}

// errUnwrapKeyGrant:a key record is granted to no one - it is read by the service only, for a mint.
const errUnwrapKeyGrant = "a tresor_unwrap_key is granted to no one: the service reads it for the secrets that " +
	"reference it (mint+unwrap://key/<name>), whose use is granted"

// errKeyUnavailable: a write's operation names a key record the store could not read now - the write fails
// closed, 503.
var errKeyUnavailable = errors.New("the key could not be read")

// keyReader reads the keys the service holds (a key record, a reference source's value), its parses kept a
// minute in this server's memory.
func (s *Server) keyReader() *unwrap.Reader {
	return &unwrap.Reader{Store: s.store, Material: s.material, Cache: &s.keyParses, Now: s.now}
}

// checkOperations checks a write's operations (spec 039) by the writer c - each a reference, which the service
// resolves: one this version serves, within the configuration - a key record that is one and that the writer
// holds `update` on (tresor specs/050), a reference source's value within its allowlist, a key in a source that
// unwraps (azkv) within its allowlist. No value is checked by its content, and no key is read: a secret's
// certificates are the allow-list a mint chooses its key by, and one that matches no key is that mint's 422
// (tresor's protocol: a service stores what it is given). An operation in a service login or a key record is
// refused. The operation is served as stored (its reference): redact is answered as written.
func (s *Server) checkOperations(ctx context.Context, c *auth.Caller, typ string, params map[string]json.RawMessage,
	redact []string) ([]string, error) {
	if err := refuseEscapedOperations(params); err != nil {
		return nil, err
	}
	ops := unwrap.Operations(params)
	if len(ops) == 0 {
		return redact, nil
	}
	switch {
	case isLogin(&state.Secret{Type: typ}):
		return nil, errors.New("a service login holds no operation (mint+unwrap://)")
	case unwrap.IsType(typ):
		return nil, errors.New("a tresor_unwrap_key holds keys, no operation (mint+unwrap://)")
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
		if err := s.checkReference(ctx, c, k, ref); err != nil {
			return nil, err
		}
	}
	return redact, nil
}

// refuseEscapedOperations refuses a param that would be served as the reserved form without being a reference this
// service computes (tresor's protocol, Computed parameters: a VARCHAR a service serves beginning
// mint+<operation>://, an operation lower case, is a computed param, never a literal). Of a VARCHAR - a string or a
// typed VARCHAR, both of which the generators read: an escaped literal mint++<operation>://… of any operation
// (served with one + dropped), and mint+<operation>://… for an operation that is neither served here nor a
// generator's kind. A bare mint+<kind>://… of a generator is resolved at a read and never served as written; a
// string in a list, a map or a struct is no VARCHAR a client reads so. The refusal names the param, never its value.
func refuseEscapedOperations(params map[string]json.RawMessage) error {
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		text, ok := unwrap.TextOf(params[k])
		if !ok {
			continue
		}
		if lit, escaped := strings.CutPrefix(text, generatorPrefix+"+"); escaped {
			if _, reserved := unwrap.ReservedOperation(generatorPrefix + lit); reserved {
				return fmt.Errorf("parameter %q is an escaped literal served as mint+<operation>://…, the form a client "+
					"takes for a computed parameter: write a reference to an operation this service serves (%s), or "+
					"another value", k, strings.Join(servedOperations, ", "))
			}
			continue
		}
		if op, reserved := unwrap.ReservedOperation(text); reserved && !slices.Contains(servedOperations, op) &&
			!slices.Contains(generatorKinds, op) {
			return fmt.Errorf("parameter %q is of the form mint+<operation>://…, which a client takes for a computed "+
				"parameter, for an operation this service does not serve (it serves %s)", k,
				strings.Join(servedOperations, ", "))
		}
	}
	return nil
}

// checkReference checks one operation's reference at a write: what it names is one the configuration admits, and
// a key record the writer may update.
func (s *Server) checkReference(ctx context.Context, c *auth.Caller, param string, ref unwrap.Ref) error {
	switch {
	case ref.Record != "":
		// its descriptor only: the type and the grants, never its keys unsealed
		rec, err := s.store.Describe(ctx, ref.Record)
		switch {
		case errors.Is(err, state.ErrNotFound):
			return fmt.Errorf("parameter %q: no %s %q", param, unwrap.Type, ref.Record)
		case err != nil:
			s.log.Warn("a key record could not be read at a write", "key", ref.String(), "error", err.Error())
			return fmt.Errorf("%w: parameter %q: %s could not be read now - try again", errKeyUnavailable, param, ref)
		case !unwrap.IsType(rec.Type):
			return fmt.Errorf("parameter %q: %q is no %s (its type is %s)", param, ref.Record, unwrap.Type, rec.Type)
		}
		// tresor specs/050: who may create a secret may not compute with a key it cannot manage
		if !slices.Contains(s.policy.Verbs(c, rec), "update") {
			return fmt.Errorf("parameter %q: the writer holds no update on the %s %q", param, unwrap.Type, ref.Record)
		}
	case ref.Material != "":
		if !s.material.Admits(ref.Material) {
			return fmt.Errorf("parameter %q names a key by a reference the configuration does not admit (material:)", param)
		}
	default:
		if _, _, err := unwrap.KMSKey(s.material, ref); err != nil {
			return fmt.Errorf("parameter %q %v", param, err)
		}
	}
	return nil
}

// checkKeyRecord checks a key record's params at a write (spec 039): the service's own type, its values checked -
// `keys` only, each a key that parses (RSA of 1024-4096 bits), or a reference within its allowlist (read, and so
// checked, at the first mint: tresor specs/050).
func (s *Server) checkKeyRecord(params map[string]json.RawMessage) error {
	return s.keyReader().CheckRecord(params)
}

// --- the mint ------------------------------------------------------------------------------------------------

// invalidInput is the one answer for an input the operation cannot compute: no cause, no step, nothing echoed.
const invalidInput = "the input does not compute for this operation"

// thumbprintText is what a context's thumbprint may be, to be audited as sent.
var thumbprintText = regexp.MustCompile(`^[0-9A-Fa-f]{40}$`)

// mintBody is a mint's request (tresor specs/048, 050): the param, the operation its stored value names, the input.
type mintBody struct {
	Param     string                     `json:"param"`
	Operation string                     `json:"operation"`
	Input     string                     `json:"input"`
	Context   map[string]json.RawMessage `json:"context"`
}

// servedOperations are the operations this version computes: mint+<operation>://... in a param's stored value.
var servedOperations = []string{"unwrap", "sign"}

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
	// the record as read now (deleted and written anew between the reads: a key record, or without the use)
	if neverServed(full) {
		problem(w, http.StatusNotFound, "not_found", fmt.Sprintf("no secret %q", sec.Name))
		return
	}
	if !slices.Contains(s.verbs(r, c, full), "use") {
		s.refuse(w, c, "use")
		return
	}
	o.event.Version = full.Version
	var body mintBody
	raw, err := io.ReadAll(io.LimitReader(r.Body, 96<<10+1))
	if err != nil || len(raw) > 96<<10 || json.Unmarshal(raw, &body) != nil || body.Param == "" || body.Operation == "" {
		refuseInput("the body is not {param, operation, input, context?}")
		return
	}
	// the request's operation, audited when it is one by its form (lower case: another spelling is another
	// operation) - never the caller's text otherwise
	if unwrap.OperationName(body.Operation) && len(body.Operation) <= 64 {
		o.event.Operation = body.Operation
	} else {
		o.event.Operation = "(not an operation)"
	}
	// the param in any case, as DuckDB's keys compare (a write refuses two that differ only in case); audited by
	// the secret's own name for it, never the caller's text
	param := ""
	if _, exact := full.Params[body.Param]; exact {
		param = body.Param
	} else { // in any case: the first in order, the same each time (a secret written before case duplicates were refused may hold two)
		names := make([]string, 0, len(full.Params))
		for k := range full.Params {
			names = append(names, k)
		}
		sort.Strings(names)
		if i := slices.IndexFunc(names, func(k string) bool { return strings.EqualFold(k, body.Param) }); i >= 0 {
			param = names[i]
		}
	}
	o.event.Param = param
	// the param's stored value names the operation that computes it, and the request the same, as written (tresor
	// specs/050)
	ref, declared := unwrap.Operations(full.Params)[param]
	if !declared {
		ref, declared = sign.Operations(full.Params)[param] // spec 045
	}
	if param == "" || !declared || !slices.Contains(servedOperations, body.Operation) ||
		!strings.HasPrefix(ref, "mint+"+body.Operation+"://") {
		problem(w, http.StatusNotFound, "not_found", "the secret declares no such operation")
		return
	}
	sum := sha256.Sum256([]byte(body.Input))
	input, decodeErr := base64.StdEncoding.Strict().DecodeString(body.Input)
	if decodeErr == nil {
		sum = sha256.Sum256(input)
	}
	o.event.Input = "sha256:" + hex.EncodeToString(sum[:])
	if body.Operation == "sign" { // spec 045 (tresor specs/060): the caller's bucket, then the signature
		caller := c.Owner()
		if c.Actor != "" {
			caller = "actor:" + c.ActorIssuer + "|" + c.Actor
		}
		if !s.rateLimited(w, r, o, caller+"\x00"+full.Name) {
			return
		}
		limited = true
		s.mintSign(w, r, o, full, ref, body, input, decodeErr, refuseInput)
		return
	}
	var m mintRequest
	if !m.readContext(body.Context, o, refuseInput) {
		return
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
	// the certificates: the context's thumbprint's (any case), or every one of the secret's in turn (tresor
	// specs/050) - those of the input's size; told before any key is read (the causes the caller knows are told fast)
	certs, err := unwrap.CertificatesOf(full.Params)
	if err == nil && len(certs) == 0 && !parsed.Held() {
		// an EKM key (an ASYMMETRIC KEY in Key Vault through SQL Server Connector, tresor specs/050): no
		// certificate, the thumbprints SQL Server shows for it
		if tps := unwrap.ThumbprintsOf(full.Params); len(tps) > 0 {
			s.mintEKM(w, r, o, full, parsed, input, tps, m, refuseInput)
			return
		}
	}
	if err != nil || len(certs) == 0 { // the secret's values: a service stores what it is given
		refuseInput("the secret names no certificate that reads")
		return
	}
	if m.hasThumbprint {
		i := slices.IndexFunc(certs, func(c []byte) bool { return unwrap.Thumbprint(c) == m.thumbprint })
		if i < 0 {
			refuseInput("the context's thumbprint is none of the secret's certificates")
			return
		}
		certs = certs[i : i+1]
	}
	// the certificate says the key's size: no key read for a wrong one
	certs = slices.DeleteFunc(slices.Clone(certs), func(c []byte) bool { return unwrap.CertificateSize(c) != len(input) })
	if len(certs) == 0 {
		refuseInput("not the key's size")
		return
	}
	if parsed.Held() {
		s.mintHeld(w, r, o, full, parsed, input, certs, m.padding, refuseInput)
		return
	}
	if m.padding == unwrap.PaddingPKCS1v15 { // a KMS decrypts OAEP only (tresor specs/050): no call for v1.5
		refuseInput("PKCS#1 v1.5 asked of a key in a KMS")
		return
	}
	s.mintKMS(w, r, o, full, parsed, input, certs, refuseInput)
}

// mintRequest is what a mint's context says: the certificate's thumbprint, the padding.
type mintRequest struct {
	thumbprint    string
	hasThumbprint bool
	padding       unwrap.Padding
}

// readContext reads a mint's context into m, audited as sent (a value that is not one: so named); false when it
// refused it. Unknown keys are ignored.
func (m *mintRequest) readContext(ctx map[string]json.RawMessage, o *observation, refuseInput func(string)) bool {
	audited := map[string]string{}
	for k := range ctx { // the keys sent, by name; a value only the operation's own (below)
		if k != "thumbprint" && k != "padding" {
			audited[k] = "(not audited)"
		}
	}
	defer func() {
		if len(audited) > 0 {
			o.event.Context = audited
		}
	}()
	if raw, ok := ctx["thumbprint"]; ok {
		m.hasThumbprint = true
		if json.Unmarshal(raw, &m.thumbprint) != nil || !thumbprintText.MatchString(m.thumbprint) {
			audited["thumbprint"] = "(not a thumbprint)"
			refuseInput("the context's thumbprint is not one")
			return false
		}
		m.thumbprint = strings.ToUpper(m.thumbprint)
		audited["thumbprint"] = m.thumbprint
	}
	if raw, ok := ctx["padding"]; ok { // tresor specs/050: one step only
		var text string
		padding, known := unwrap.PaddingAny, false
		if json.Unmarshal(raw, &text) == nil {
			padding, known = unwrap.ParsePadding(text)
		}
		if !known {
			audited["padding"] = "(not a padding)"
			refuseInput("the context's padding is not one")
			return false
		}
		m.padding = padding
		audited["padding"] = text
	}
	return true
}

// mintHeld is a mint with a key the service reads (a key record, a reference source's value; tresor specs/050):
// each certificate's key bucket taken first, the key read now and each certificate's key chosen by its public key,
// then OAEP and PKCS#1 v1.5 here (padding: one only) - with several certificates, each key in turn, every one both
// paddings when none serves (one cost for every failure). A store or a source that does not answer is 503, a key
// that does not serve 500 (an operator's).
func (s *Server) mintHeld(w http.ResponseWriter, r *http.Request, o *observation, full *state.Secret, ref unwrap.Ref,
	input []byte, certs [][]byte, padding unwrap.Padding, refuseInput func(string)) {
	// the key's own bucket, per certificate: every caller's mints with it, together - before it is read, so a read
	// is a mint the limit counts
	for _, cert := range certs {
		if !s.rateLimited(w, r, o, heldBucket(ref, cert)) {
			return
		}
	}
	keys, err := s.keyReader().Keys(r.Context(), ref)
	switch {
	case errors.Is(err, unwrap.ErrKeyUnavailable):
		s.log.Warn("the operation's key could not be read", "secret", full.Name, "key", ref.String(), "reason", err.Error())
		problem(w, http.StatusServiceUnavailable, "service_unavailable", "the operation's key could not be read now")
		return
	case err != nil:
		s.log.Error("the operation's key does not serve", "secret", full.Name, "key", ref.String(), "reason", err.Error())
		problem(w, http.StatusInternalServerError, "service_error", "the operation's key does not open")
		return
	}
	// each certificate's key, by its public key: a certificate no key holds is no key to try (the one 422, when
	// none is)
	var tried []int
	var privs []*rsa.PrivateKey
	for i, cert := range certs {
		if priv := unwrap.KeyFor(keys, cert); priv != nil {
			tried, privs = append(tried, i), append(privs, priv)
		}
	}
	last := errors.New("no key of the reference holds the certificate")
	for n, priv := range privs {
		value, used, err := unwrap.Unwrap(priv, input, padding)
		if err == nil {
			o.event.Bits, o.event.Padding = priv.N.BitLen(), used.String()
			s.minted(w, r, o, value, unwrap.Thumbprint(certs[tried[n]]))
			return
		}
		last = err
	}
	if len(privs) == 1 {
		o.event.Bits = privs[0].N.BitLen()
	}
	refuseInput(last.Error()) // ErrInput and its step
}

// minted answers a mint's value: the key's certificate's thumbprint audited, the value never kept.
func (s *Server) minted(w http.ResponseWriter, r *http.Request, o *observation, value []byte, thumbprint string) {
	defer clear(value)
	o.event.Thumbprint = thumbprint
	out := map[string]any{"value": base64.StdEncoding.EncodeToString(value)}
	if ttl := s.cfg.Mint.CacheTTLOr(); ttl > 0 {
		out["cache_ttl"] = int64(ttl / time.Second)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, out)
}

// mintKMS is a mint with a key in a source (spec 039, phase 2: Azure Key Vault), the certificates chosen: for each
// in turn, its version the key's whose public key is the certificate's (read again on a miss: a version imported
// since); one decryption in the source, RSA-OAEP-256 - the next certificate's when the source does not decrypt the
// input. The source refusing the service is 403 mint_refused, not answering 503 (with its Retry-After), the key or
// the version gone 500.
func (s *Server) mintKMS(w http.ResponseWriter, r *http.Request, o *observation, full *state.Secret, ref unwrap.Ref,
	input []byte, certs [][]byte, refuseInput func(string)) {
	src, kref, err := unwrap.KMSKey(s.material, ref)
	if err != nil {
		// the source's configuration changed since the write (no source, a narrower allowlist): an operator's
		s.log.Error("a stored operation cannot be served", "secret", full.Name, "error", "the reference "+err.Error())
		problem(w, http.StatusInternalServerError, "service_error", "the operation's key is not admitted by the service's configuration")
		return
	}
	// each key version's own bucket - every caller's mints with it, together - taken before its versions are
	// looked up: a read of the vault for a miss is a mint the limit counts. The version is the certificate's.
	for _, cert := range certs {
		if !s.rateLimited(w, r, o, kmsBucket(kref, cert)) {
			return
		}
	}
	last := unwrap.ErrInput
	for _, cert := range certs {
		version, ok, err := unwrap.KMSVersionFor(r.Context(), src, kref, cert)
		if err != nil {
			s.kmsFailed(w, r, o, full.Name, kref, err)
			return
		}
		if !ok { // a certificate no version holds is no version to try (the one 422, when none is)
			last = fmt.Errorf("%w: no version of the key holds the certificate", unwrap.ErrInput)
			continue
		}
		value, err := unwrap.UnwrapWith(version.Public.Size(), input, func(ct []byte) ([]byte, error) {
			out, err := src.Decrypt(r.Context(), kref, version.ID, ct, material.KeyAlgOAEP256)
			if errors.Is(err, material.ErrKeyInput) {
				return nil, unwrap.ErrInput // the vault's 400: the input's, told from no other cause
			}
			return out, err
		})
		switch {
		case errors.Is(err, unwrap.ErrInput):
			last = err
			continue
		case err != nil:
			s.kmsFailed(w, r, o, full.Name, kref, err)
			return
		}
		o.event.Bits, o.event.Padding = version.Public.N.BitLen(), unwrap.PaddingOAEP.String()
		s.minted(w, r, o, value, unwrap.Thumbprint(cert))
		return
	}
	refuseInput(last.Error())
}

// heldBucket is a held key's rate bucket, per certificate: the reference in lower case (its scheme, vault and key
// as they compare), the certificate's thumbprint. Shared by every caller: one holder of use may drain it (a limit
// of the key, by design).
func heldBucket(ref unwrap.Ref, cert []byte) string {
	return "key\x00" + strings.ToLower(ref.String()) + "\x00" + unwrap.Thumbprint(cert)
}

// ekmTries bounds the versions an EKM mint tries, newest first.
const ekmTries = 5

// mintEKM is a mint with an EKM key (tresor specs/050): a key in Key Vault that SQL Server Connector wraps with,
// named by a secret's thumbprints (SQL Server's, of no certificate: not the public key's). The thumbprint is the
// context's (any case) among the secret's, or its one; the wrapped key as the backup stores it (not reversed) is
// decrypted with RSA-OAEP (SHA-1) by the key's enabled versions of the input's size, the one that answered last
// for the thumbprint first, then the newest - at most ekmTries - the PLAINTEXTKEYBLOB's check telling the right
// one. OAEP only: a padding hint is the one 422.
func (s *Server) mintEKM(w http.ResponseWriter, r *http.Request, o *observation, full *state.Secret, ref unwrap.Ref,
	input []byte, tps []string, m mintRequest, refuseInput func(string)) {
	if m.padding != unwrap.PaddingAny {
		refuseInput("a padding asked of an EKM key (RSA-OAEP, SHA-1)")
		return
	}
	tp := tps[0]
	switch {
	case m.hasThumbprint:
		i := slices.IndexFunc(tps, func(t string) bool { return strings.EqualFold(t, m.thumbprint) })
		if i < 0 {
			refuseInput("the context's thumbprint is none of the secret's")
			return
		}
		tp = tps[i]
	case len(tps) > 1:
		refuseInput("no thumbprint in the context, and the secret has several")
		return
	}
	src, kref, err := unwrap.KMSKey(s.material, ref)
	if err != nil {
		s.log.Error("a stored operation cannot be served", "secret", full.Name, "error", "the reference "+err.Error())
		problem(w, http.StatusInternalServerError, "service_error", "the operation's key is not admitted by the service's configuration")
		return
	}
	bucket := "kms\x00" + strings.ToLower(kref.String()) + "\x00" + strings.ToUpper(tp)
	if !s.rateLimited(w, r, o, bucket) {
		return
	}
	tried := map[string]bool{}
	for _, how := range []material.KeyRead{material.KeyCached, material.KeyOnMiss} {
		versions, err := src.KeyVersions(r.Context(), kref, how)
		if err != nil {
			s.kmsFailed(w, r, o, full.Name, kref, err)
			return
		}
		for _, v := range s.ekmOrder(bucket, versions, len(input)) {
			if len(tried) >= ekmTries {
				break
			}
			if tried[v.ID] {
				continue
			}
			// every vault call costs a token of the key's bucket: the first was taken above, each next one here
			if len(tried) > 0 && !s.rateLimited(w, r, o, bucket) {
				return
			}
			tried[v.ID] = true
			value, err := unwrap.UnwrapAsGiven(v.Public.Size(), input, func(ct []byte) ([]byte, error) {
				out, err := src.Decrypt(r.Context(), kref, v.ID, ct, material.KeyAlgOAEP)
				if errors.Is(err, material.ErrKeyInput) {
					return nil, unwrap.ErrInput // the vault's 400: the input's, told from no other cause
				}
				return out, err
			})
			switch {
			case errors.Is(err, unwrap.ErrInput):
				continue // not this version's: the next
			case err != nil:
				s.kmsFailed(w, r, o, full.Name, kref, err)
				return
			}
			s.ekmAnswered.remember(bucket, v.ID)
			o.event.Bits, o.event.Padding = v.Public.N.BitLen(), "oaep-sha1"
			s.minted(w, r, o, value, tp)
			return
		}
		if len(tried) >= ekmTries {
			break
		}
	}
	refuseInput("no version of the EKM key unwraps the input")
}

// ekmOrder are an EKM key's versions to try: usable now, of the input's size; the one that answered last for the
// bucket first, then the newest.
func (s *Server) ekmOrder(bucket string, versions []material.KeyVersion, size int) []material.KeyVersion {
	now := s.now()
	out := slices.DeleteFunc(slices.Clone(versions), func(v material.KeyVersion) bool {
		return v.Public == nil || v.Public.Size() != size || !v.Usable(now)
	})
	last := s.ekmAnswered.last(bucket)
	created := func(v material.KeyVersion) int64 {
		if v.Created == nil {
			return 0
		}
		return v.Created.UnixNano()
	}
	slices.SortStableFunc(out, func(a, b material.KeyVersion) int {
		switch {
		case a.ID == last && b.ID != last:
			return -1
		case b.ID == last && a.ID != last:
			return 1
		case created(a) > created(b):
			return -1
		case created(a) < created(b):
			return 1
		}
		return 0
	})
	return out
}

// ekmMemory is which version of an EKM key answered last, per key and thumbprint: in this replica's memory,
// bounded (past maxBuckets it starts again).
type ekmMemory struct {
	mu sync.Mutex
	m  map[string]string
}

func (e *ekmMemory) last(bucket string) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.m[bucket]
}

func (e *ekmMemory) remember(bucket, version string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.m == nil || len(e.m) >= maxBuckets {
		e.m = map[string]string{}
	}
	e.m[bucket] = version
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
