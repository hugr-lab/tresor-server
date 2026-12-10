package api

// Spec 042: administrators of some secret types (policy.admins entries with types) and the use-by-type rules.
//   - An administrator of some types creates, replaces, annotates and drops the secrets of its types - plain
//     material only - and grants nothing. A replace stays within its types.
//   - A use-by-type rule gives `use` on every secret of a type, existing ones too, to the roles and groups its
//     grants name: the state's Types namespace, one entry per type, set by administrators of every secret through
//     /admin/v1/types. It is read with every request that decides on secrets, as a secret's grants are: every
//     replica honours a change at once. Its `use` shows in a descriptor's permissions, never among the secret's
//     grants (tresor specs/057).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/hugr-lab/tresor-server/internal/auth"
	"github.com/hugr-lab/tresor-server/internal/login"
	"github.com/hugr-lab/tresor-server/internal/material"
	"github.com/hugr-lab/tresor-server/internal/policy"
	"github.com/hugr-lab/tresor-server/internal/state"
	"github.com/hugr-lab/tresor-server/internal/unwrap"
)

// typeRules are the use-by-type rules, by secret type: each type's grants.
type typeRules map[string][]state.Grant

type rulesKey struct{}

// decidesOnSecrets says whether a request decides on secrets: the rules are read once for it.
func decidesOnSecrets(r *http.Request) bool {
	return strings.Contains(r.Pattern, " /v1/secrets") || strings.Contains(r.Pattern, " /admin/v1/secrets")
}

// withRules reads the use-by-type rules for a request: as they are now, on every replica. A store that fails
// fails the request - no decision is made without them.
func (s *Server) withRules(r *http.Request) (*http.Request, error) {
	list, err := s.store.Types().List(r.Context())
	if err != nil {
		return r, err
	}
	rules := make(typeRules, len(list))
	for _, t := range list {
		rules[t.Name] = t.Grants
	}
	return r.WithContext(context.WithValue(r.Context(), rulesKey{}, rules)), nil
}

// rulesOf are the rules read for the request; none for one that decides on no secret.
func rulesOf(r *http.Request) typeRules {
	rules, _ := r.Context().Value(rulesKey{}).(typeRules)
	return rules
}

// verbs is what the caller may do with an entry of the namespace the request addresses. A secret: its grants, its
// type's rule, and the caller's administration - of every secret, or of its type: a secret of plain material that
// no one granted (scopedOwn). A described entry (a list, a descriptor: no params) shows the latter unless its row
// says otherwise; a write decides on the entry as stored (storedVerbs). A variable: its grants and the
// administrators of every secret.
func (s *Server) verbs(r *http.Request, c *auth.Caller, sec *state.Secret) []string {
	if _, kind := s.of(r); kind != "secret" {
		return s.policy.Verbs(c, sec)
	}
	verbs := s.policy.SecretVerbs(c, sec, rulesOf(r)[sec.Type])
	if s.policy.Scoped(c, sec.Type) && !scopedOwn(sec) {
		verbs = withoutScoped(verbs)
	}
	return verbs
}

// scopedOwn: a secret an administrator of its type manages - plain material, and no grant of its own. A grant is an
// administrator's of every secret (one of a type grants nothing): the secret it names, and whom it reads for, are
// theirs - a replace by a type's administrator would hand those readers material, a scope and an endpoint of its
// choosing. Its readers come from the type's rule, which administrators of every secret set for the type.
func scopedOwn(sec *state.Secret) bool {
	return len(sec.Grants) == 0 && plain(sec)
}

// storedVerbs is verbs for a write's decision, on the entry as stored. A store hands a write an entry whose params
// do not open (keys.ErrSealed) without them, and lets a delete through: to an administrator of some types that entry
// is none of its business, never plain by default. (An entry it wrote has params, {} at least; one written with none
// at all is an administrator's of every secret.)
func (s *Server) storedVerbs(r *http.Request, c *auth.Caller, sec *state.Secret) []string {
	verbs := s.verbs(r, c, sec)
	if _, kind := s.of(r); kind == "secret" && sec.Params == nil && s.policy.Scoped(c, sec.Type) {
		verbs = withoutScoped(verbs)
	}
	return verbs
}

func withoutScoped(verbs []string) []string {
	return slices.DeleteFunc(verbs, func(v string) bool { return slices.Contains(policy.ScopedVerbs, v) })
}

// mayCreate says whether the caller may create an entry of type typ in the namespace the request addresses: an
// administrator of every secret (through a server as its actor policy lists), or of the secret's type.
func (s *Server) mayCreate(r *http.Request, c *auth.Caller, typ string) bool {
	if _, kind := s.of(r); kind != "secret" {
		return s.policy.MayCreate(c)
	}
	return s.policy.MayCreateType(c, typ)
}

// plain: a secret's material as written - nothing the service resolves, makes or mints for it, served as stored:
// no reference (ref+), no mint+ (an operation, a generated value, an escaped literal), case ignored; no ${…} made
// or escaped; not dynamic, not a token_exchange one, not one of the service's own types. What an administrator of
// some types writes and manages.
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

// plainValue: no string anywhere in a parameter's JSON - a string, a typed one's value, inside a MAP, a STRUCT or a
// LIST - is a reference, a mint+ or holds a ${…} the service makes or unescapes. Nested ones are never resolved
// nor made; an administrator of some types writes none all the same. A value that is no JSON is not plain.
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
			if strings.HasPrefix(lower, material.Prefix) || strings.HasPrefix(lower, generatorPrefix) {
				return false
			}
			_, special, err := parseString(v)
			return err == nil && !special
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

// errScopedPlain: what an administrator of some types may not write - checked before the value's syntax (tresor
// specs/057): 403 whatever the reference.
const errScopedPlain = "an administrator of some types writes plain material only: no reference (ref+), nothing " +
	"made or minted (mint+, ${…}), not token_exchange"

// errScopedType: a replace out of the caller's types.
const errScopedType = "an administrator of some types keeps a secret within its types"

// --- the use-by-type rules: /admin/v1/types -------------------------------------------------------------------

func (s *Server) typeRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/v1/types", s.authed(s.admin(s.adminTypes)))
	mux.HandleFunc("PUT /admin/v1/types/{type}/grants/{id}", s.authed(s.admin(s.adminTypeGrant)))
	mux.HandleFunc("DELETE /admin/v1/types/{type}/grants/{id}", s.authed(s.admin(s.adminTypeRevoke)))
}

// typeView is a rule as /admin/v1/types shows it.
func typeView(t *state.Secret) map[string]any {
	return map[string]any{"type": t.Name, "grants": grantList(t), "version": t.Version,
		"updated_at": t.UpdatedAt.UTC().Format(time.RFC3339)}
}

func (s *Server) adminTypes(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.Types().List(r.Context())
	if err != nil {
		s.unavailable(w, "read", "", err)
		return
	}
	out := make([]map[string]any, 0, len(list))
	for _, t := range list {
		if len(t.Grants) > 0 {
			out = append(out, typeView(t))
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// checkRuleType: a rule's type is a secret type as clients send it - lower case - and none of the service's own
// (a service login's use is its own grants'; a key record is granted to no one).
func checkRuleType(typ string) error {
	if err := validName("the type", typ); err != nil {
		return err
	}
	switch {
	case strings.IndexFunc(typ, unicode.IsSpace) >= 0:
		return errors.New("the type holds whitespace")
	case strings.ToLower(typ) != typ:
		return errors.New("the type is not in lower case: clients send a secret's type in lower case")
	case strings.EqualFold(typ, login.Type) || unwrap.IsType(typ):
		return fmt.Errorf("a rule gives no use on the service's own types (%s, %s)", login.Type, unwrap.Type)
	}
	return nil
}

// adminTypeGrant adds or replaces a rule's grant: `use` on every secret of the type, to a role or a group.
func (s *Server) adminTypeGrant(w http.ResponseWriter, r *http.Request) {
	typ, id := r.PathValue("type"), r.PathValue("id")
	o := observed(r)
	if err := checkRuleType(typ); err != nil {
		problem(w, http.StatusUnprocessableEntity, "invalid_secret", err.Error())
		return
	}
	o.event.Entry, o.event.Name = "type", typ
	if err := validName("the grant's id", id); err != nil {
		problem(w, http.StatusUnprocessableEntity, "invalid_secret", err.Error())
		return
	}
	var body struct {
		Principal string   `json:"principal"`
		Verbs     []string `json:"verbs"`
	}
	if err := readJSON(r, &body); err != nil {
		problem(w, http.StatusUnprocessableEntity, "invalid_secret", "a grant is {principal, verbs[]}")
		return
	}
	if !policy.RoleOrGroup(body.Principal) {
		problem(w, http.StatusUnprocessableEntity, "invalid_secret", "a grant names a role: or a group: principal")
		return
	}
	o.event.Target = body.Principal // a principal, checked
	if len(body.Verbs) != 1 || body.Verbs[0] != "use" {
		problem(w, http.StatusUnprocessableEntity, "invalid_secret", "a grant gives use, and only use")
		return
	}
	c := callerOf(r)
	now := s.now()
	saved, err := s.store.Types().Update(r.Context(), typ, func(current *state.Secret) (*state.Secret, error) {
		if current == nil {
			current = &state.Secret{Type: "type", Params: map[string]json.RawMessage{}, Owner: c.Owner(),
				CreatedAt: now}
		}
		grant := state.Grant{ID: id, Principal: body.Principal, Verbs: []string{"use"}}
		replaced := false
		for i := range current.Grants {
			if current.Grants[i].ID == id {
				current.Grants[i], replaced = grant, true
			}
		}
		if !replaced {
			current.Grants = append(current.Grants, grant)
		}
		current.Version++
		current.UpdatedAt = now
		return current, nil
	})
	if err != nil {
		s.unavailable(w, "written", typ, err)
		return
	}
	o.event.Version = saved.Version
	writeJSON(w, http.StatusOK, typeView(saved))
}

// adminTypeRevoke takes a rule's grant back; the type's entry goes with its last grant.
func (s *Server) adminTypeRevoke(w http.ResponseWriter, r *http.Request) {
	typ, id := r.PathValue("type"), r.PathValue("id")
	o := observed(r)
	if err := checkRuleType(typ); err != nil {
		problem(w, http.StatusNotFound, "not_found", "no such grant")
		return
	}
	o.event.Entry, o.event.Name = "type", typ
	now := s.now()
	_, err := s.store.Types().Update(r.Context(), typ, func(current *state.Secret) (*state.Secret, error) {
		if current == nil {
			return nil, state.ErrNotFound
		}
		kept := current.Grants[:0]
		found := false
		for _, g := range current.Grants {
			if g.ID == id {
				found = true
				o.event.Target = g.Principal
				continue
			}
			kept = append(kept, g)
		}
		if !found {
			return nil, state.ErrNotFound
		}
		if len(kept) == 0 {
			return nil, nil
		}
		current.Grants = kept
		current.Version++
		current.UpdatedAt = now
		return current, nil
	})
	switch {
	case errors.Is(err, state.ErrNotFound):
		problem(w, http.StatusNotFound, "not_found", "no such grant")
	case err != nil:
		s.unavailable(w, "written", typ, err)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}
