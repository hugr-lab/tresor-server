package policy

import (
	"slices"
	"testing"

	"github.com/hugr-lab/tresor-server/internal/auth"
	"github.com/hugr-lab/tresor-server/internal/config"
	"github.com/hugr-lab/tresor-server/internal/state"
)

// admins manage, roles use, a grant acts with the server's own rights (tresor specs/009)
func TestVerbs(t *testing.T) {
	p := New(config.Policy{Admins: []string{"role:secrets_admin"}, Actors: []config.ActorRule{
		{Principal: "client:node", Verbs: []string{"use", "update"}},
		{Principal: "client:creator", Verbs: []string{"use", "create"}, Issuer: "https://idp.example/"},
	}})
	sec := &state.Secret{Grants: []state.Grant{
		{Principal: "role:analysts", Verbs: []string{"use"}},
		{Principal: "subject:iss|alice", Verbs: []string{"use"}}, // before specs/009: gives nothing
		{Principal: "role:nodes", Verbs: []string{"use"}},
		{Principal: "group:lake", Verbs: []string{"use"}},
		{Principal: "role:editors", Verbs: []string{"update"}}, // a grant gives use only
	}}
	admin := &auth.Caller{Principals: []string{"role:secrets_admin"}}
	analyst := &auth.Caller{Principals: []string{"role:analysts", "subject:iss|bob"}}
	alice := &auth.Caller{Principals: []string{"subject:iss|alice"}}
	for name, c := range map[string]struct {
		caller *auth.Caller
		want   []string
	}{
		"an admin: management, no use":    {admin, ManageVerbs},
		"a role granted: use":             {analyst, []string{"use"}},
		"a subject grant: nothing":        {alice, []string{}},
		"an admin with the role too: all": {&auth.Caller{Principals: []string{"role:secrets_admin", "role:analysts"}}, append([]string{"use"}, ManageVerbs...)},
		// under a delegation grant: the actor's use; an admin user's management only as the actor policy passes it
		"a user through the node": {&auth.Caller{Principals: []string{"role:analysts"}, Actor: "client:node",
			ActorPrincipals: []string{"role:nodes"}}, []string{"use"}},
		"an admin through the node": {&auth.Caller{Principals: []string{"role:secrets_admin"}, Actor: "client:node",
			ActorPrincipals: []string{"role:nodes"}}, []string{"use", "update"}},
		"a group granted: use":    {&auth.Caller{Principals: []string{"group:lake"}}, []string{"use"}},
		"a grant of another verb": {&auth.Caller{Principals: []string{"role:editors"}}, []string{}},
		// use is the actor's: a user holding the granted role gets none through a node that does not
		"a user's role, not the node's": {&auth.Caller{Principals: []string{"role:analysts"}, Actor: "client:node",
			ActorPrincipals: []string{"role:other"}}, []string{}},
		"through a server from another issuer": {&auth.Caller{Principals: []string{"role:secrets_admin"}, Actor: "client:creator",
			ActorIssuer: "https://elsewhere.example", ActorPrincipals: []string{"role:nodes"}}, []string{}},
		"through a server not in the policy": {&auth.Caller{Principals: []string{"role:secrets_admin"}, Actor: "client:other",
			ActorPrincipals: []string{"role:nodes"}}, []string{}},
	} {
		if got := p.Verbs(c.caller, sec); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
	if !p.MayCreate(admin) || p.MayCreate(analyst) {
		t.Error("only admins create")
	}
	if p.MayCreate(&auth.Caller{Principals: []string{"role:secrets_admin"}, Actor: "client:node"}) {
		t.Error("an admin through a server whose policy has no create")
	}
	if !p.MayCreate(&auth.Caller{Principals: []string{"role:secrets_admin"}, Actor: "client:creator", ActorIssuer: "https://idp.example"}) {
		t.Error("through a server whose policy has create, from its issuer")
	}
	if p.ActorAllowed("client:creator", "https://elsewhere.example", nil) || !p.ActorAllowed("client:node", "any", nil) || p.ActorAllowed("", "", nil) {
		t.Error("actors: the issuer when named, a client always")
	}
}

// spec 031: an actor by role, a service from the rule's issuer whose token carries the role
func TestActorByRole(t *testing.T) {
	p := New(config.Policy{Admins: []string{"role:secrets_admin"}, Actors: []config.ActorRule{
		{Principal: "client:special", Verbs: []string{"use", "create"}, Issuer: "https://idp.example"},
		{Principal: "role:hugr_node", Verbs: []string{"use"}, Issuer: "https://idp.example/"},
	}})
	node := []string{"role:hugr_node", "client:node-a"}
	for name, c := range map[string]struct {
		client, issuer string
		principals     []string
		want           []string
	}{
		"a service with the role":                {"client:node-a", "https://idp.example", node, []string{"use"}},
		"another service with the role":          {"client:node-b", "https://idp.example/", []string{"role:hugr_node", "client:node-b"}, []string{"use"}},
		"the role from another issuer":           {"client:node-a", "https://elsewhere.example", node, nil},
		"a service without the role":             {"client:node-c", "https://idp.example", []string{"client:node-c"}, nil},
		"the role, but not a service":            {"", "https://idp.example", []string{"role:hugr_node"}, nil},
		"a client rule wins over the role":       {"client:special", "https://idp.example", []string{"role:hugr_node", "client:special"}, []string{"use", "create"}},
		"a group of the same name is not a role": {"client:node-d", "https://idp.example", []string{"group:hugr_node"}, nil},
	} {
		if got := p.ActorVerbs(c.client, c.issuer, c.principals); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
	// under a grant: the role actor's use, a user's admin role gives no create through it
	user := &auth.Caller{Principals: []string{"role:analysts"}, Actor: "client:node-a", ActorIssuer: "https://idp.example",
		ActorPrincipals: node}
	sec := &state.Secret{Grants: []state.Grant{{Principal: "role:hugr_node", Verbs: []string{"use"}}}}
	if got := p.Verbs(user, sec); !slices.Equal(got, []string{"use"}) {
		t.Errorf("through a node by role: %v", got)
	}
	if p.MayCreate(&auth.Caller{Principals: []string{"role:secrets_admin"}, Actor: "client:node-a", ActorIssuer: "https://idp.example", ActorPrincipals: node}) {
		t.Error("the role rule has no create")
	}
}

// spec 041: a scoped administrator's rule - its principal from its issuer, calling directly, the names it matches,
// the principals it may grant to
func TestScopedAdmin(t *testing.T) {
	p := New(config.Policy{Admins: []string{"role:secrets_admin"}, ScopedAdmins: []config.ScopedAdmin{
		{Principal: "group:acl-nodes", Issuer: "https://idp.example/", Names: []string{"acl_user_*", "acl_exact"}, Grants: []string{"group:acl-nodes"}},
		{Principal: "group:acl-nodes", Issuer: "https://idp.example", Names: []string{"acl_user_*", "acl_more_*"}},
	}})
	node := &auth.Caller{Issuer: "https://idp.example", Principals: []string{"group:acl-nodes", "client:node"}, Service: true}
	for name, want := range map[string]bool{"acl_user_ann": true, "acl_user_": true, "acl_user_a/b": true, "acl_exact": true,
		"acl_more_x": true, "acl_exactly": false, "acl_use": false, "ACL_USER_ann": false, "lake": false} {
		if p.ScopedAdmin(node, name) != want {
			t.Errorf("%s: want %v", name, want)
		}
	}
	if !p.ScopedGrant(node, "acl_user_ann", "group:acl-nodes") || p.ScopedGrant(node, "acl_user_ann", "role:analysts") ||
		p.ScopedGrant(node, "acl_more_x", "group:acl-nodes") || p.ScopedGrant(node, "lake", "group:acl-nodes") {
		t.Error("grants: the principals of a rule that matches the name")
	}
	if got := p.CreatePatterns(node); !slices.Equal(got, []string{"acl_user_*", "acl_exact", "acl_more_*"}) {
		t.Errorf("the create patterns: %v", got)
	}
	elsewhere := &auth.Caller{Issuer: "https://elsewhere.example", Principals: []string{"group:acl-nodes"}}
	if p.ScopedAdmin(elsewhere, "acl_user_ann") || len(p.CreatePatterns(elsewhere)) != 0 {
		t.Error("the group from another issuer")
	}
	// under a delegation grant: never - neither the user's principals nor the server's
	acting := &auth.Caller{Issuer: "https://idp.example", Principals: []string{"group:acl-nodes"}, Actor: "client:node",
		ActorIssuer: "https://idp.example", ActorPrincipals: []string{"group:acl-nodes", "client:node"}}
	if p.ScopedAdmin(acting, "acl_user_ann") || p.ScopedGrant(acting, "acl_user_ann", "group:acl-nodes") || len(p.CreatePatterns(acting)) != 0 {
		t.Error("a scoped administrator through a server")
	}
	// no administrator: no management verb from the policy itself, no create, no admin
	if p.IsAdmin(node) || p.MayCreate(node) || len(p.Verbs(node, &state.Secret{Name: "acl_user_ann"})) != 0 {
		t.Error("a scoped administrator is no administrator")
	}
}

func TestPrincipals(t *testing.T) {
	for p, want := range map[string][2]bool{
		"role:a": {true, true}, "group:g": {true, true}, "subject:iss|x": {false, true}, "client:c": {false, true},
		"role:": {false, false}, "user:x": {false, false}, "": {false, false},
	} {
		if RoleOrGroup(p) != want[0] {
			t.Errorf("%q: role or group %v", p, RoleOrGroup(p))
		}
	}
}
