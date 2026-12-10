// Package policy is the permission model (tresor specs/009, spec 002): admins manage, roles use, under a
// delegation grant the user's own `use` (tresor specs/059, spec 043). It decides from the caller, the secret's grants, the use-by-type rule
// of its type (spec 042, which the API reads) and the configured policy (admins, actors) - no HTTP, no store: the
// API asks it, and so do the console's views.
package policy

import (
	"slices"
	"strings"

	"github.com/hugr-lab/tresor-server/internal/auth"
	"github.com/hugr-lab/tresor-server/internal/config"
	"github.com/hugr-lab/tresor-server/internal/state"
)

// ManageVerbs are the administrators' verbs on a secret; `use` comes from a grant (or a use-by-type rule) only.
var ManageVerbs = []string{"update", "delete", "annotate", "grant"}

// ScopedVerbs are an administrator's of some types on a secret of one of them (spec 042): no grant - `use` on its
// secrets comes from grants and the use-by-type rules, which administrators of every secret set.
var ScopedVerbs = []string{"update", "delete", "annotate"}

// Policy is the configured admins and actors.
type Policy struct {
	admins []config.Admin
	actors []config.ActorRule
}

// New is the policy configured.
func New(p config.Policy) *Policy {
	return &Policy{admins: p.Admins, actors: p.Actors}
}

// holds says whether the caller is the administrator a: its principal, from its issuer when one is named.
func holds(c *auth.Caller, a config.Admin) bool {
	return c.Has(a.Principal) && (a.Issuer == "" || config.IssuerKey(a.Issuer) == config.IssuerKey(c.Issuer))
}

// IsAdmin says whether the caller is an administrator of every secret: one of its principals is listed with no types.
func (p *Policy) IsAdmin(c *auth.Caller) bool {
	return slices.ContainsFunc(p.admins, func(a config.Admin) bool { return !a.Scoped() && holds(c, a) })
}

// scopedTypes are the secret types the caller administers as an administrator of some types (spec 042).
func (p *Policy) scopedTypes(c *auth.Caller) []string {
	var out []string
	for _, a := range p.admins {
		if a.Scoped() && holds(c, a) {
			for _, t := range a.Types {
				if !slices.Contains(out, t) {
					out = append(out, t)
				}
			}
		}
	}
	return out
}

// Scoped says whether the caller's management of a secret of type typ is an administrator's of some types (spec
// 042): no administrator of every secret, and typ is one of its types. Such an administrator manages plain material
// only, which the API decides: the policy sees no params.
func (p *Policy) Scoped(c *auth.Caller, typ string) bool {
	return !p.IsAdmin(c) && slices.Contains(p.scopedTypes(c), typ)
}

// manage is the caller's management verbs on a secret of type typ: an administrator's of every secret, or of its
// types; none for anyone else.
func (p *Policy) manage(c *auth.Caller, typ string) []string {
	switch {
	case p.IsAdmin(c):
		return ManageVerbs
	case slices.Contains(p.scopedTypes(c), typ):
		return ScopedVerbs
	}
	return nil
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

// Passes says whether, under a delegation grant, the actor rule lets the server pass verb on (tresor specs/059): a
// verb it does not pass is refused as actor_not_allowed, one it passes that the user does not hold as no_verb.
func (p *Policy) Passes(c *auth.Caller, verb string) bool {
	return slices.Contains(p.ActorVerbs(c.Actor, c.ActorIssuer, c.ActorPrincipals), verb)
}

// ActorAllowed says whether this server may act for users at all.
func (p *Policy) ActorAllowed(client, issuer string, principals []string) bool {
	return len(p.ActorVerbs(client, issuer, principals)) > 0
}

// Verbs is what the caller may do with a variable (spec 004), or any entry its type gives nothing: `use` when a
// grant names one of its roles or groups, and the management verbs for an administrator of every secret.
func (p *Policy) Verbs(c *auth.Caller, sec *state.Secret) []string {
	return p.verbs(c, sec, nil, false)
}

// SecretVerbs is what the caller may do with a secret (specs/009, spec 042): `use` when a grant, or the
// use-by-type rule of its type (rule: that rule's grants), names one of its roles or groups; the management verbs
// for an administrator of every secret, and an administrator's of some types on a secret of one of them (an
// administrator implies no `use`). Under a delegation grant `use` is the USER's own (tresor specs/059, spec 043:
// their grants and the rules that name them, as with their own login; nothing granted to the server passes to
// them), through a server whose actor rule lists `use`; a management verb passes only for a user who is an
// administrator, when the actor policy lists it - administration through a server acting for users.
func (p *Policy) SecretVerbs(c *auth.Caller, sec *state.Secret, rule []state.Grant) []string {
	return p.verbs(c, sec, rule, true)
}

func (p *Policy) verbs(c *auth.Caller, sec *state.Secret, rule []state.Grant, typed bool) []string {
	out := []string{} // a list, never null
	manage := ManageVerbs
	if !p.IsAdmin(c) {
		manage = nil
	}
	if typed {
		manage = p.manage(c, sec.Type)
	}
	if c.Actor != "" {
		allowed := p.ActorVerbs(c.Actor, c.ActorIssuer, c.ActorPrincipals)
		// the user's own use, passed on only by a server its actor rule lets use (spec 043)
		if slices.Contains(allowed, "use") && (Usable(sec, c.Principals) || granted(rule, c.Principals)) {
			out = append(out, "use")
		}
		// administration through a server: the user's own administrator role, and the verbs the policy lets it pass on
		for _, v := range manage {
			if slices.Contains(allowed, v) {
				out = append(out, v)
			}
		}
		return out
	}
	if Usable(sec, c.Principals) || granted(rule, c.Principals) {
		out = append(out, "use")
	}
	return append(out, manage...)
}

// MayCreate: administrators of every secret create - through a server too, when the actor policy lists `create`.
func (p *Policy) MayCreate(c *auth.Caller) bool {
	if !p.IsAdmin(c) {
		return false
	}
	return c.Actor == "" || slices.Contains(p.ActorVerbs(c.Actor, c.ActorIssuer, c.ActorPrincipals), "create")
}

// CreateTypes are the secret types the caller creates as an administrator of some types (spec 042) - through a
// server too, when the actor policy lists `create`: whoami's permissions.create when it is no administrator of
// every secret. None for anyone else.
func (p *Policy) CreateTypes(c *auth.Caller) []string {
	if p.IsAdmin(c) || (c.Actor != "" && !slices.Contains(p.ActorVerbs(c.Actor, c.ActorIssuer, c.ActorPrincipals), "create")) {
		return nil
	}
	return p.scopedTypes(c)
}

// MayCreateType says whether the caller may create a secret of type typ: an administrator of every secret, or of typ.
func (p *Policy) MayCreateType(c *auth.Caller, typ string) bool {
	return p.MayCreate(c) || slices.Contains(p.CreateTypes(c), typ)
}

// Usable: a grant gives `use` to one of these principals - a role: or group: grant only. A grant a store kept
// from before specs/009 (to a subject: or a client:, or of other verbs) gives nothing: it is reported at
// start and ignored.
func Usable(sec *state.Secret, principals []string) bool {
	return granted(sec.Grants, principals)
}

// UsableByRule: the use-by-type rule of a secret's type (spec 042: rule, its grants) gives `use` to one of these
// principals.
func UsableByRule(rule []state.Grant, principals []string) bool {
	return granted(rule, principals)
}

// granted says whether one of grants gives `use` to one of these principals: a role: or group: grant only.
func granted(grants []state.Grant, principals []string) bool {
	for _, g := range grants {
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
