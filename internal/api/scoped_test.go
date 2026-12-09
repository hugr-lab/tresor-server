package api

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/hugr-lab/tresor-server/internal/keys"
	"github.com/hugr-lab/tresor-server/internal/state"

	azkv "github.com/hugr-lab/tresor-server/internal/material/azurekeyvault"
)

// plainUser is what a duckdb-acl node writes for a native user: material as written
const plainUser = `{"type":"acl_user","provider":"config","scope":[],"params":{"hash":"x-hash","salt":"x-salt"},"redact_keys":["hash"]}`

// a scoped administrator (spec 041): the secrets its names match, plain material only, use for its listed
// principals only - nothing else of an administrator's
func TestScopedAdmin(t *testing.T) {
	f := newFixture(t, "")
	withConsole(f)
	node := f.idp.Service(t, "duckdb-secrets", "acl-node", "acl_nodes")

	var who struct {
		Permissions struct {
			Create []string `json:"create"`
		} `json:"permissions"`
	}
	if r := f.do("GET", "/v1/whoami", node, ""); r.status != 200 || json.Unmarshal(r.body, &who) != nil ||
		!slices.Equal(who.Permissions.Create, []string{"acl_user_*", "acl_exact"}) {
		t.Fatalf("whoami's create: the patterns, %s", r.brief())
	}

	// its names, plain
	if r := f.do("PUT", "/v1/secrets/acl_user_ann", node, plainUser); r.status != 201 {
		t.Fatalf("a native user: %s", r.brief())
	}
	if r := f.do("PUT", "/v1/secrets/acl_exact", node, plainUser); r.status != 201 {
		t.Fatalf("an exact name: %s", r.brief())
	}
	for _, name := range []string{"lake", "acl_exactly", "acl_use", "ACL_USER_ann"} {
		if r := f.do("PUT", "/v1/secrets/"+name, node, plainUser); r.status != 403 {
			t.Fatalf("%s, not its name: %s", name, r.brief())
		}
	}
	if r := f.do("PUT", "/v1/variables/acl_user_ann", node, `{"value":"v"}`); r.status != 403 {
		t.Fatalf("a variable: %s", r.brief())
	}

	// plain material only: refused before anything is looked up or stored
	refused := map[string]string{
		"a reference":     `{"type":"s3","provider":"config","params":{"secret":"ref+azkv://corp-vault/lake-s3"}}`,
		"a typed one":     `{"type":"s3","provider":"config","params":{"secret":{"type":"VARCHAR","value":"REF+azkv://corp-vault/x"}}}`,
		"an operation":    `{"type":"mssql","provider":"config","params":{"key":"mint+unwrap://key/backup"}}`,
		"a generated one": `{"type":"http","provider":"config","params":{"bearer_token":"mint+claim://preferred_username"}}`,
		"an embedded one": `{"type":"http","provider":"config","params":{"bearer_token":"Bearer ${claim://preferred_username}"}}`,
		"an escape":       `{"type":"http","provider":"config","params":{"bearer_token":"mint++claim://x"}}`,
		"a nested escape": `{"type":"http","provider":"config","params":{"h":{"type":"MAP(VARCHAR, VARCHAR)","value":{"k":"mint++unwrap://key/backup"}}}}`,
		"a nested ref":    `{"type":"http","provider":"config","params":{"h":{"type":"VARCHAR[]","value":["a","ref+azkv://corp-vault/x"]}}}`,
		"token_exchange":  mintedSecret,
		"a service login": `{"type":"tresor_service_login","provider":"config","params":{"kind":"password"}}`,
	}
	for what, body := range refused {
		r := f.do("PUT", "/v1/secrets/acl_user_x", node, body)
		if r.status < 400 {
			t.Fatalf("%s written by a scoped administrator: %s", what, r.brief())
		}
	}
	if r := f.do("GET", "/v1/secrets/acl_user_x", f.admin, ""); r.status != 404 {
		t.Fatalf("a refused write stored: %s", r.brief())
	}

	// use for its listed principals only - and back
	if r := f.do("GET", "/v1/secrets/acl_user_ann", node, ""); r.status != 403 {
		t.Fatalf("no use before the grant: %s", r.brief())
	}
	if r := f.do("PUT", "/v1/secrets/acl_user_ann/grants/nodes", node, `{"principal":"role:acl_nodes","verbs":["use"]}`); r.status != 200 {
		t.Fatalf("the nodes' grant: %s", r.brief())
	}
	if r := f.do("GET", "/v1/secrets/acl_user_ann", node, ""); r.status != 200 {
		t.Fatalf("the node reads it: %s", r.brief())
	}
	if r := f.do("PUT", "/v1/secrets/acl_user_ann/grants/people", node, `{"principal":"role:analysts","verbs":["use"]}`); r.status != 403 {
		t.Fatalf("a grant to anyone else: %s", r.brief())
	}
	if r := f.do("GET", "/v1/secrets/acl_user_ann", f.alice, ""); r.status != 404 {
		t.Fatalf("alice reads it: %s", r.brief())
	}
	// an administrator's grant is not the scoped administrator's to take back
	if r := f.do("PUT", "/v1/secrets/acl_user_ann/grants/audit", f.admin, `{"principal":"role:analysts","verbs":["use"]}`); r.status != 200 {
		t.Fatalf("an administrator's grant: %s", r.brief())
	}
	if r := f.do("DELETE", "/v1/secrets/acl_user_ann/grants/audit", node, ""); r.status != 403 {
		t.Fatalf("taking back another's grant: %s", r.brief())
	}
	if r := f.do("PUT", "/v1/secrets/acl_user_ann/grants/audit", node, `{"principal":"role:acl_nodes","verbs":["use"]}`); r.status != 403 {
		t.Fatalf("replacing another's grant by its id: %s", r.brief())
	}
	if r := f.do("GET", "/v1/secrets/acl_user_ann/grants", f.admin, ""); r.status != 200 || !strings.Contains(string(r.body), `"audit","principal":"role:analysts"`) {
		t.Fatalf("the administrator's grant kept: %s", r.brief())
	}
	if r := f.do("GET", "/v1/secrets/acl_user_ann/grants", node, ""); r.status != 200 {
		t.Fatalf("its grants: %s", r.brief())
	}
	if r := f.do("DELETE", "/v1/secrets/acl_user_ann/grants/nodes", node, ""); r.status != 204 {
		t.Fatalf("taking back its own: %s", r.brief())
	}

	// replace, annotate, drop
	if r := f.do("PUT", "/v1/secrets/acl_user_ann", node, plainUser); r.status != 200 {
		t.Fatalf("a replace: %s", r.brief())
	}
	if r := f.do("PATCH", "/v1/secrets/acl_user_ann", node, `{"comment":"ann"}`); r.status != 200 {
		t.Fatalf("an annotation: %s", r.brief())
	}
	if r := f.do("DELETE", "/v1/secrets/acl_user_ann", node, ""); r.status != 204 {
		t.Fatalf("a drop: %s", r.brief())
	}

	// no administrator anywhere else
	if r := f.do("GET", "/admin/v1/service", node, ""); r.status != 403 {
		t.Fatalf("the console: %s", r.brief())
	}
}

// an entry of its names that is not plain - written by an administrator - is none of its business: no verb, no
// grant, no replace
func TestScopedAdminLeavesWhatIsNotPlain(t *testing.T) {
	f := newFixture(t, "")
	withVault(f, &kvSecrets{values: map[string]string{"lake-s3": "hunter2-from-the-vault"}},
		azkv.Allow{Vault: "corp-vault", Prefixes: []string{"lake-"}})
	node := f.idp.Service(t, "duckdb-secrets", "acl-node", "acl_nodes")
	if r := f.do("PUT", "/v1/secrets/acl_user_ref", f.admin, refSecret); r.status != 201 {
		t.Fatalf("an administrator's reference: %s", r.brief())
	}
	generated := `{"type":"http","provider":"config","scope":[],"params":{"bearer_token":"mint+claim://preferred_username"}}`
	if r := f.do("PUT", "/v1/secrets/acl_user_gen", f.admin, generated); r.status != 201 {
		t.Fatalf("an administrator's generated value: %s", r.brief())
	}
	// an operation, as a store may hold one
	stored(t, f.srv.store, "acl_user_op", `{"key":"mint+unwrap://key/backup"}`)
	for _, name := range []string{"acl_user_ref", "acl_user_gen", "acl_user_op"} {
		if r := f.do("PUT", "/v1/secrets/"+name+"/grants/nodes", node, `{"principal":"role:acl_nodes","verbs":["use"]}`); r.status != 404 {
			t.Fatalf("%s: a grant: %s", name, r.brief())
		}
		if r := f.do("GET", "/v1/secrets/"+name+"/grants", node, ""); r.status != 404 {
			t.Fatalf("%s: its grants: %s", name, r.brief())
		}
		if r := f.do("PATCH", "/v1/secrets/"+name, node, `{"comment":"x"}`); r.status != 404 {
			t.Fatalf("%s: an annotation: %s", name, r.brief())
		}
		if r := f.do("DELETE", "/v1/secrets/"+name, node, ""); r.status != 404 {
			t.Fatalf("%s: a drop: %s", name, r.brief())
		}
		if r := f.do("PUT", "/v1/secrets/"+name, node, plainUser); r.status != 403 {
			t.Fatalf("%s: a replace: %s", name, r.brief())
		}
		if r := f.do("GET", "/v1/secrets/"+name, f.admin, ""); r.status == 404 {
			t.Fatalf("%s is gone", name)
		}
	}
	// a dynamic one is not even listed: its row says so
	var list []map[string]any
	r := f.do("GET", "/v1/secrets", node, "")
	if r.status != 200 || json.Unmarshal(r.body, &list) != nil {
		t.Fatalf("the list: %s", r.brief())
	}
	for _, d := range list {
		if d["name"] == "acl_user_gen" {
			t.Fatal("a dynamic secret listed for a scoped administrator")
		}
	}
}

// where a grant gives the node use on a secret of its names that is not plain, it reads it - an administrator's
// grant - and manages nothing of it
func TestScopedAdminUsesWhatIsNotPlain(t *testing.T) {
	f := newFixture(t, "")
	withVault(f, &kvSecrets{values: map[string]string{"lake-s3": "hunter2-from-the-vault"}},
		azkv.Allow{Vault: "corp-vault", Prefixes: []string{"lake-"}})
	node := f.idp.Service(t, "duckdb-secrets", "acl-node", "acl_nodes")
	f.do("PUT", "/v1/secrets/acl_user_ref", f.admin, refSecret)
	f.do("PUT", "/v1/secrets/acl_user_ref/grants/nodes", f.admin, `{"principal":"role:acl_nodes","verbs":["use"]}`)
	if r := f.do("GET", "/v1/secrets/acl_user_ref", node, ""); r.status != 200 {
		t.Fatalf("its use: %s", r.brief())
	}
	for _, call := range [][3]string{{"DELETE", "/v1/secrets/acl_user_ref", ""}, {"PATCH", "/v1/secrets/acl_user_ref", `{"comment":"x"}`},
		{"PUT", "/v1/secrets/acl_user_ref", plainUser}, {"GET", "/v1/secrets/acl_user_ref/grants", ""},
		{"DELETE", "/v1/secrets/acl_user_ref/grants/nodes", ""}} {
		if r := f.do(call[0], call[1], node, call[2]); r.status != 403 {
			t.Fatalf("%s %s: %s", call[0], call[1], r.brief())
		}
	}
}

// sealedOn hands a write the descriptor of one entry without its params, as a store does when they do not open
// (keys.ErrSealed): a delete passes, a write fails
type sealedOn struct {
	state.Store
	name string
}

func (s sealedOn) Get(ctx context.Context, name string) (*state.Secret, error) {
	if name == s.name {
		return nil, keys.ErrSealed
	}
	return s.Store.Get(ctx, name)
}

func (s sealedOn) Update(ctx context.Context, name string, fn func(*state.Secret) (*state.Secret, error)) (*state.Secret, error) {
	if name != s.name {
		return s.Store.Update(ctx, name, fn)
	}
	var broken bool
	saved, err := s.Store.Update(ctx, name, func(current *state.Secret) (*state.Secret, error) {
		if current != nil {
			current.Params, broken = nil, true
		}
		next, err := fn(current)
		if err == nil && broken && next != nil {
			return nil, keys.ErrSealed
		}
		return next, err
	})
	return saved, err
}

// an entry of its names whose params do not open is none of its business: never plain by default, never dropped
func TestScopedAdminLeavesWhatDoesNotOpen(t *testing.T) {
	f := newFixture(t, "")
	withVault(f, &kvSecrets{values: map[string]string{"lake-s3": "hunter2-from-the-vault"}},
		azkv.Allow{Vault: "corp-vault", Prefixes: []string{"lake-"}})
	node := f.idp.Service(t, "duckdb-secrets", "acl-node", "acl_nodes")
	if r := f.do("PUT", "/v1/secrets/acl_user_sealed", f.admin, refSecret); r.status != 201 {
		t.Fatalf("an administrator's reference: %s", r.brief())
	}
	f.srv.store = sealedOn{Store: f.srv.store, name: "acl_user_sealed"}
	for _, call := range [][3]string{{"DELETE", "/v1/secrets/acl_user_sealed", ""}, {"PATCH", "/v1/secrets/acl_user_sealed", `{"comment":"x"}`},
		{"PUT", "/v1/secrets/acl_user_sealed/grants/nodes", `{"principal":"role:acl_nodes","verbs":["use"]}`},
		{"GET", "/v1/secrets/acl_user_sealed/grants", ""}} {
		if r := f.do(call[0], call[1], node, call[2]); r.status != 404 {
			t.Fatalf("%s %s: %s", call[0], call[1], r.brief())
		}
	}
	if r := f.do("PUT", "/v1/secrets/acl_user_sealed", node, plainUser); r.status != 403 {
		t.Fatalf("a replace: %s", r.brief())
	}
	if _, err := f.srv.store.Describe(context.Background(), "acl_user_sealed"); errors.Is(err, state.ErrNotFound) {
		t.Fatal("the entry was dropped")
	}
	// a plain one it wrote, with no params at all, opens as {}: still its own
	f.srv.store = f.srv.store.(sealedOn).Store
	if r := f.do("PUT", "/v1/secrets/acl_user_bare", node, `{"type":"acl_user","provider":"config"}`); r.status != 201 {
		t.Fatalf("a bare one: %s", r.brief())
	}
	if r := f.do("PATCH", "/v1/secrets/acl_user_bare", node, `{"comment":"x"}`); r.status != 200 {
		t.Fatalf("its annotation: %s", r.brief())
	}
}
