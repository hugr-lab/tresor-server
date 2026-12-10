package policy

import (
	"slices"
	"testing"

	"github.com/hugr-lab/tresor-server/internal/auth"
	"github.com/hugr-lab/tresor-server/internal/config"
	"github.com/hugr-lab/tresor-server/internal/state"
)

// admins manage, roles use, under a grant the user's own use (tresor specs/009, 059; spec 043)
func TestVerbs(t *testing.T) {
	p := New(config.Policy{Admins: []config.Admin{{Principal: "role:secrets_admin"}}, Actors: []config.ActorRule{
		{Principal: "client:node", Verbs: []string{"use", "update"}},
		{Principal: "client:creator", Verbs: []string{"use", "create"}, Issuer: "https://idp.example/"},
		{Principal: "client:admin-only", Verbs: []string{"update"}},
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
		// under a delegation grant: the user's own use; an admin user's management only as the actor policy passes it
		"a user through the node": {&auth.Caller{Principals: []string{"role:analysts"}, Actor: "client:node",
			ActorPrincipals: []string{"role:other"}}, []string{"use"}},
		"an admin through the node": {&auth.Caller{Principals: []string{"role:secrets_admin"}, Actor: "client:node",
			ActorPrincipals: []string{"role:nodes"}}, []string{"update"}},
		"an admin with the role through the node": {&auth.Caller{Principals: []string{"role:secrets_admin", "role:analysts"},
			Actor: "client:node", ActorPrincipals: []string{"role:nodes"}}, []string{"use", "update"}},
		"a group granted: use":    {&auth.Caller{Principals: []string{"group:lake"}}, []string{"use"}},
		"a grant of another verb": {&auth.Caller{Principals: []string{"role:editors"}}, []string{}},
		// use is the user's: nothing granted to the node passes to its users
		"the node's role, not the user's": {&auth.Caller{Principals: []string{"role:other"}, Actor: "client:node",
			ActorPrincipals: []string{"role:nodes", "group:lake"}}, []string{}},
		"a user with no roles through the node": {&auth.Caller{Principals: []string{"subject:iss|carol"}, Actor: "client:node",
			ActorPrincipals: []string{"role:nodes"}}, []string{}},
		// the actor rule passes use on only when it lists it
		"a user's role through a server without use": {&auth.Caller{Principals: []string{"role:analysts"}, Actor: "client:admin-only",
			ActorPrincipals: []string{"role:nodes"}}, []string{}},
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
	p := New(config.Policy{Admins: []config.Admin{{Principal: "role:secrets_admin"}}, Actors: []config.ActorRule{
		{Principal: "client:special", Verbs: []string{"use", "create"}, Issuer: "https://idp.example"},
		{Principal: "role:query_node", Verbs: []string{"use"}, Issuer: "https://idp.example/"},
	}})
	node := []string{"role:query_node", "client:node-a"}
	for name, c := range map[string]struct {
		client, issuer string
		principals     []string
		want           []string
	}{
		"a service with the role":                {"client:node-a", "https://idp.example", node, []string{"use"}},
		"another service with the role":          {"client:node-b", "https://idp.example/", []string{"role:query_node", "client:node-b"}, []string{"use"}},
		"the role from another issuer":           {"client:node-a", "https://elsewhere.example", node, nil},
		"a service without the role":             {"client:node-c", "https://idp.example", []string{"client:node-c"}, nil},
		"the role, but not a service":            {"", "https://idp.example", []string{"role:query_node"}, nil},
		"a client rule wins over the role":       {"client:special", "https://idp.example", []string{"role:query_node", "client:special"}, []string{"use", "create"}},
		"a group of the same name is not a role": {"client:node-d", "https://idp.example", []string{"group:query_node"}, nil},
	} {
		if got := p.ActorVerbs(c.client, c.issuer, c.principals); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
	// under a grant: the user's own use, through a node the role rule lets act; the node's role gives the user none;
	// a user's admin role gives no create through it
	user := &auth.Caller{Principals: []string{"role:analysts"}, Actor: "client:node-a", ActorIssuer: "https://idp.example",
		ActorPrincipals: node}
	sec := &state.Secret{Grants: []state.Grant{{Principal: "role:analysts", Verbs: []string{"use"}}}}
	if got := p.Verbs(user, sec); !slices.Equal(got, []string{"use"}) {
		t.Errorf("through a node by role: %v", got)
	}
	nodes := &state.Secret{Grants: []state.Grant{{Principal: "role:query_node", Verbs: []string{"use"}}}}
	if got := p.Verbs(user, nodes); len(got) != 0 {
		t.Errorf("the node's secret through it: %v", got)
	}
	if got := p.Verbs(&auth.Caller{Principals: []string{"role:analysts"}, Actor: "client:node-a",
		ActorIssuer: "https://elsewhere.example", ActorPrincipals: node}, sec); len(got) != 0 {
		t.Errorf("through a node the role rule does not let act: %v", got)
	}
	if p.MayCreate(&auth.Caller{Principals: []string{"role:secrets_admin"}, Actor: "client:node-a", ActorIssuer: "https://idp.example", ActorPrincipals: node}) {
		t.Error("the role rule has no create")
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

// spec 042: an administrator of some types, pinned to its issuer, and the use-by-type rules
func TestTypeScoped(t *testing.T) {
	const issuer = "https://idp.example"
	p := New(config.Policy{Admins: []config.Admin{
		{Principal: "role:secrets_admin"},
		{Principal: "group:ops", Issuer: issuer + "/"},
		{Principal: "client:writer", Issuer: issuer, Types: []string{"user_hash", "http"}},
		{Principal: "role:hashes", Issuer: issuer, Types: []string{"user_hash"}},
	}, Actors: []config.ActorRule{
		{Principal: "client:admin-node", Verbs: []string{"use", "create", "update", "delete", "annotate", "grant"}},
		{Principal: "client:node", Verbs: []string{"use", "delete"}},
	}})
	writer := &auth.Caller{Issuer: issuer, Principals: []string{"client:writer"}}
	elsewhere := &auth.Caller{Issuer: "https://elsewhere.example", Principals: []string{"client:writer", "group:ops"}}
	ops := &auth.Caller{Issuer: issuer, Principals: []string{"group:ops"}}
	hash, s3 := &state.Secret{Type: "user_hash"}, &state.Secret{Type: "s3"}

	if p.IsAdmin(writer) || !p.IsAdmin(ops) || p.IsAdmin(elsewhere) {
		t.Error("an administrator of every secret: no types, from its issuer when one is named")
	}
	if got := p.SecretVerbs(writer, hash, nil); !slices.Equal(got, ScopedVerbs) {
		t.Errorf("its type: %v", got)
	}
	if got := p.SecretVerbs(writer, s3, nil); len(got) != 0 {
		t.Errorf("another type: %v", got)
	}
	if got := p.SecretVerbs(elsewhere, hash, nil); len(got) != 0 {
		t.Errorf("the same client from another issuer: %v", got)
	}
	if got := p.Verbs(writer, &state.Secret{Type: "user_hash"}); len(got) != 0 {
		t.Errorf("a variable, whatever its type: %v", got)
	}
	if !p.Scoped(writer, "http") || p.Scoped(writer, "s3") || p.Scoped(ops, "http") {
		t.Error("scoped: no administrator of every secret, one of its types")
	}
	if types := p.CreateTypes(writer); !slices.Equal(types, []string{"user_hash", "http"}) || p.MayCreate(writer) ||
		!p.MayCreateType(writer, "http") || p.MayCreateType(writer, "s3") {
		t.Errorf("create: %v", types)
	}
	if p.CreateTypes(ops) != nil || !p.MayCreateType(ops, "s3") {
		t.Error("an administrator of every secret creates every type")
	}

	// through a server: the user's types, the verbs it passes on
	user := func(actor string) *auth.Caller {
		return &auth.Caller{Issuer: issuer, Principals: []string{"role:hashes"}, Actor: actor, ActorIssuer: issuer,
			ActorPrincipals: []string{actor}}
	}
	if got := p.SecretVerbs(user("client:admin-node"), hash, nil); !slices.Equal(got, ScopedVerbs) {
		t.Errorf("through a server that passes them on: %v", got)
	}
	if got := p.SecretVerbs(user("client:node"), hash, nil); !slices.Equal(got, []string{"delete"}) {
		t.Errorf("through a server that passes delete on: %v", got)
	}
	if !slices.Equal(p.CreateTypes(user("client:admin-node")), []string{"user_hash"}) || p.CreateTypes(user("client:node")) != nil {
		t.Error("create through a server: when it passes create on")
	}

	// the rule of a secret's type gives use, as a grant does; under a grant the user's own (spec 043)
	rule := []state.Grant{{ID: "n", Principal: "role:nodes", Verbs: []string{"use"}}}
	node := &auth.Caller{Issuer: issuer, Principals: []string{"client:node", "role:nodes"}}
	if got := p.SecretVerbs(node, hash, rule); !slices.Equal(got, []string{"use"}) {
		t.Errorf("by the rule: %v", got)
	}
	if got := p.Verbs(node, hash); len(got) != 0 {
		t.Errorf("no rule, no use: %v", got)
	}
	for _, bad := range [][]state.Grant{
		{{Principal: "client:node", Verbs: []string{"use"}}}, // a rule names roles and groups only
		{{Principal: "role:nodes", Verbs: []string{"read"}}},
		{{Principal: "role:other", Verbs: []string{"use"}}},
	} {
		if got := p.SecretVerbs(node, hash, bad); len(got) != 0 {
			t.Errorf("%v: %v", bad, got)
		}
	}
	alice := &auth.Caller{Issuer: issuer, Principals: []string{"role:analysts"}, Actor: "client:node", ActorIssuer: issuer,
		ActorPrincipals: []string{"client:node", "role:nodes"}}
	if got := p.SecretVerbs(alice, hash, rule); len(got) != 0 {
		t.Errorf("the node's rule under a grant: %v", got)
	}
	analysts := []state.Grant{{ID: "a", Principal: "role:analysts", Verbs: []string{"use"}}}
	if got := p.SecretVerbs(alice, hash, analysts); !slices.Equal(got, []string{"use"}) {
		t.Errorf("the user's own rule under a grant: %v", got)
	}
	if got := p.SecretVerbs(&auth.Caller{Issuer: issuer, Principals: []string{"role:nodes"}, Actor: "client:nobody",
		ActorPrincipals: []string{"role:other"}}, hash, rule); len(got) != 0 {
		t.Errorf("the user's own rule through a server not in the policy: %v", got)
	}
}
