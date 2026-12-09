// Package policy is the permission model (tresor specs/009, spec 002): admins manage, roles use, a delegation
// grant acts with the server's own rights. It decides from the caller, the secret's grants and the configured
// policy (admins, actors) - no HTTP, no store: the API asks it, and so do the console's views.
package policy

import (
	"slices"
	"strings"

	"github.com/hugr-lab/tresor-server/internal/auth"
	"github.com/hugr-lab/tresor-server/internal/config"
	"github.com/hugr-lab/tresor-server/internal/state"
)

// ManageVerbs are the administrators' verbs on a secret; `use` comes from a grant only.
var ManageVerbs = []string{"update", "delete", "annotate", "grant"}

// Policy is the configured admins, scoped admins and actors.
type Policy struct {
	admins []string
	scoped []config.ScopedAdmin
	actors []config.ActorRule
}

// New is the policy configured.
func New(p config.Policy) *Policy {
	return &Policy{admins: p.Admins, scoped: p.ScopedAdmins, actors: p.Actors}
}

// scopedRules are the scoped administrators' rules the caller holds (spec 041): calling directly - never a server
// acting for a user - with the rule's principal, from the rule's issuer.
func (p *Policy) scopedRules(c *auth.Caller) []config.ScopedAdmin {
	if c == nil || c.Actor != "" {
		return nil
	}
	var out []config.ScopedAdmin
	for _, a := range p.scoped {
		if c.Has(a.Principal) && (a.Issuer == "" || config.IssuerKey(a.Issuer) == config.IssuerKey(c.Issuer)) {
			out = append(out, a)
		}
	}
	return out
}

// ScopedAdmin says whether the caller administers the secret name as a scoped administrator (spec 041). Its
// management verbs are for a secret of plain material only, which the API decides: the policy sees no params.
func (p *Policy) ScopedAdmin(c *auth.Caller, name string) bool {
	for _, a := range p.scopedRules(c) {
		if slices.ContainsFunc(a.Names, func(pattern string) bool { return NameMatches(pattern, name) }) {
			return true
		}
	}
	return false
}

// ScopedGrant says whether the caller, as a scoped administrator of the secret name, may give `use` on it to
// principal - or take it back (spec 041).
func (p *Policy) ScopedGrant(c *auth.Caller, name, principal string) bool {
	for _, a := range p.scopedRules(c) {
		if slices.ContainsFunc(a.Names, func(pattern string) bool { return NameMatches(pattern, name) }) &&
			slices.Contains(a.Grants, principal) {
			return true
		}
	}
	return false
}

// CreatePatterns are the name patterns the caller creates secrets by as a scoped administrator (spec 041): whoami's
// permissions.create when it is no administrator. None for anyone else.
func (p *Policy) CreatePatterns(c *auth.Caller) []string {
	var out []string
	for _, a := range p.scopedRules(c) {
		for _, pattern := range a.Names {
			if !slices.Contains(out, pattern) {
				out = append(out, pattern)
			}
		}
	}
	return out
}

// NameMatches: a pattern is an exact name, or a prefix ending in `*` that matches every name it begins (a `/`
// too).
func NameMatches(pattern, name string) bool {
	if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(name, prefix)
	}
	return pattern == name
}

// IsAdmin says whether one of the caller's principals is an administrator's.
func (p *Policy) IsAdmin(c *auth.Caller) bool {
	return slices.ContainsFunc(p.admins, c.Has)
}

// ActorVerbs is what the policy lets this server (its client: principal, from this issuer; principals, its token's)
// do for users; nil when it may not act at all. A rule naming the client wins; else one naming a role the server's
// token carries, from the rule's issuer (spec 031: every node group of a platform under one rule). Services only:
// with no client: principal, nothing.
func (p *Policy) ActorVerbs(client, issuer string, principals []string) []string {
	if client == "" {
		return nil
	}
	same := func(a config.ActorRule) bool {
		return a.Issuer == "" || config.IssuerKey(a.Issuer) == config.IssuerKey(issuer)
	}
	for _, a := range p.actors {
		if a.Principal == client && same(a) {
			return a.Verbs
		}
	}
	for _, a := range p.actors {
		if strings.HasPrefix(a.Principal, "role:") && a.Issuer != "" && same(a) && slices.Contains(principals, a.Principal) {
			return a.Verbs
		}
	}
	return nil
}

// ActorAllowed says whether this server may act for users at all.
func (p *Policy) ActorAllowed(client, issuer string, principals []string) bool {
	return len(p.ActorVerbs(client, issuer, principals)) > 0
}

// Verbs is what the caller may do with sec (specs/009): `use` when a grant names one of its roles or groups,
// and the management verbs for an admin (an admin role implies no `use`). Under a delegation grant `use` is
// the ACTOR's (a user gets nothing beyond what the server was granted), and a management verb passes only
// for a user who is an admin, when the actor policy lists it - administration through a duckdb-acl node.
func (p *Policy) Verbs(c *auth.Caller, sec *state.Secret) []string {
	out := []string{} // a list, never null
	if c.Actor != "" {
		allowed := p.ActorVerbs(c.Actor, c.ActorIssuer, c.ActorPrincipals)
		if slices.Contains(allowed, "use") && Usable(sec, c.ActorPrincipals) {
			out = append(out, "use")
		}
		// administration through a server: the user's own admin role, and the verbs the policy lets it pass on
		if p.IsAdmin(c) {
			for _, v := range ManageVerbs {
				if slices.Contains(allowed, v) {
					out = append(out, v)
				}
			}
		}
		return out
	}
	if Usable(sec, c.Principals) {
		out = append(out, "use")
	}
	if p.IsAdmin(c) {
		out = append(out, ManageVerbs...)
	}
	return out
}

// MayCreate: only admins create - through a server too, when the actor policy lists `create`.
func (p *Policy) MayCreate(c *auth.Caller) bool {
	if !p.IsAdmin(c) {
		return false
	}
	return c.Actor == "" || slices.Contains(p.ActorVerbs(c.Actor, c.ActorIssuer, c.ActorPrincipals), "create")
}

// Usable: a grant gives `use` to one of these principals - a role: or group: grant only. A grant a store kept
// from before specs/009 (to a subject: or a client:, or of other verbs) gives nothing: it is reported at
// start and ignored.
func Usable(sec *state.Secret, principals []string) bool {
	for _, g := range sec.Grants {
		if RoleOrGroup(g.Principal) && slices.Contains(g.Verbs, "use") && slices.Contains(principals, g.Principal) {
			return true
		}
	}
	return false
}

// RoleOrGroup says whether p is a role: or a group: principal - what a grant may name.
func RoleOrGroup(p string) bool {
	role, isRole := strings.CutPrefix(p, "role:")
	group, isGroup := strings.CutPrefix(p, "group:")
	return (isRole && role != "") || (isGroup && group != "")
}
