package api

import (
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
		text, ok := paramText(raw)
		if !ok {
			continue
		}
		lower := strings.ToLower(text)
		if strings.HasPrefix(lower, material.Prefix) || strings.HasPrefix(lower, generatorPrefix) {
			return false
		}
	}
	return true
}

// errScopedPlain: what a scoped administrator may not write.
const errScopedPlain = "a scoped administrator writes plain material only: no reference (ref+), no mint+, no " +
	"generated value, not token_exchange, not the service's own types"

// errScopedGrant: whom a scoped administrator may not give use to.
const errScopedGrant = "a scoped administrator gives use only to the principals its rule lists"
