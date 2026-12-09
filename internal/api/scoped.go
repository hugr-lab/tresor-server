package api

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/hugr-lab/tresor-server/internal/auth"
	"github.com/hugr-lab/tresor-server/internal/material"
	"github.com/hugr-lab/tresor-server/internal/policy"
	"github.com/hugr-lab/tresor-server/internal/state"
)

// Spec 041: a scoped administrator manages the secrets its names match - plain material only - and gives `use`
// on them to the principals its rule lists. Everything else stays the policy's (specs/009).

// verbs is what the caller may do with an entry: the policy's, and for a secret a scoped administrator's
// management verbs on one of plain material. A described entry (a list, a descriptor: no params) shows them
// unless its row says otherwise; every write decides on the entry as stored, params and all.
func (s *Server) verbs(r *http.Request, c *auth.Caller, sec *state.Secret) []string {
	verbs := s.policy.Verbs(c, sec)
	if s.scopedFor(r, c, sec.Name) && plain(sec) {
		verbs = append(verbs, policy.ManageVerbs...)
	}
	return verbs
}

// storedVerbs is verbs on an entry as stored, for a decision: a scoped administrator's verbs need its params
// opened. A store hands a write an entry whose params do not open (keys.ErrSealed) without them, and lets a delete
// through: to a scoped administrator that entry is none of its business, never plain by default. (An entry it wrote
// has params, {} at least; one an administrator wrote with none at all is the administrator's.)
func (s *Server) storedVerbs(r *http.Request, c *auth.Caller, sec *state.Secret) []string {
	if sec.Params == nil && s.scopedFor(r, c, sec.Name) {
		return s.policy.Verbs(c, sec)
	}
	return s.verbs(r, c, sec)
}

// scopedFor says whether the caller's rights on the secret name are a scoped administrator's: no administrator,
// a secret (never a variable), a name its rule matches.
func (s *Server) scopedFor(r *http.Request, c *auth.Caller, name string) bool {
	if _, kind := s.of(r); kind != "secret" || s.policy.IsAdmin(c) {
		return false
	}
	return s.policy.ScopedAdmin(c, name)
}

// mayCreate says whether the caller may create the entry name: an administrator (through a server as its actor
// policy lists), or a scoped administrator of the name.
func (s *Server) mayCreate(r *http.Request, c *auth.Caller, name string) bool {
	return s.policy.MayCreate(c) || s.scopedFor(r, c, name)
}

// plain: a secret's material as written - nothing the service resolves, makes or mints for it: no reference
// (ref+), no mint+ (an operation, a generated value, an escaped literal), case ignored; not dynamic, not a
// token_exchange one, not one of the service's own types. What a scoped administrator manages.
func plain(sec *state.Secret) bool {
	if ownType(sec) != "" || isMinted(sec) || sec.Dynamic {
		return false
	}
	for _, raw := range sec.Params {
		if !plainValue(raw) {
			return false
		}
	}
	return true
}

// plainValue: no string anywhere in a parameter's JSON - a string, a typed one's value, inside a MAP, a STRUCT or
// a LIST - begins with ref+ or mint+, case ignored. Nested ones are never resolved nor made; a scoped
// administrator writes none all the same. A value that is no JSON is not plain.
func plainValue(raw json.RawMessage) bool {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return false
	}
	var walk func(v any) bool
	walk = func(v any) bool {
		switch v := v.(type) {
		case string:
			lower := strings.ToLower(v)
			return !strings.HasPrefix(lower, material.Prefix) && !strings.HasPrefix(lower, generatorPrefix)
		case map[string]any:
			for _, e := range v {
				if !walk(e) {
					return false
				}
			}
		case []any:
			for _, e := range v {
				if !walk(e) {
					return false
				}
			}
		}
		return true
	}
	return walk(v)
}

// errScopedPlain: what a scoped administrator may not write.
const errScopedPlain = "a scoped administrator writes plain material only: no reference (ref+), no mint+, no " +
	"generated value, not token_exchange, not the service's own types"

// errScopedGrant: whom a scoped administrator may not give use to.
const errScopedGrant = "a scoped administrator gives use only to the principals its rule lists"
