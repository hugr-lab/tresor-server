package api

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/hugr-lab/tresor-server/internal/keys"
	"github.com/hugr-lab/tresor-server/internal/policy"
	"github.com/hugr-lab/tresor-server/internal/state"

	azkv "github.com/hugr-lab/tresor-server/internal/material/azurekeyvault"
)

// plainHash is plain material of a type the fixture's writer administers
const plainHash = `{"type":"user_hash","provider":"config","scope":[],"params":{"hash":"x-hash","salt":"x-salt"},"redact_keys":["hash"]}`

func permissionsOf(t *testing.T, r reply) []string {
	t.Helper()
	var d struct {
		Permissions []string `json:"permissions"`
	}
	if err := json.Unmarshal(r.body, &d); err != nil {
		t.Fatalf("not a descriptor: %s", r.brief())
	}
	return d.Permissions
}

// an administrator of some types (spec 042): the secrets of its types, plain material only, no grant - nothing else of
// an administrator's
func TestTypeScopedAdmin(t *testing.T) {
	f := newFixture(t, "")
	withConsole(f)
	writer := f.idp.Service(t, "duckdb-secrets", "writer")

	var who struct {
		Permissions struct {
			Create struct {
				Types []string `json:"types"`
			} `json:"create"`
		} `json:"permissions"`
	}
	if r := f.do("GET", "/v1/whoami", writer, ""); r.status != 200 || json.Unmarshal(r.body, &who) != nil ||
		!slices.Equal(who.Permissions.Create.Types, []string{"user_hash", "http"}) {
		t.Fatalf("whoami's create: its types, %s", r.brief())
	}

	// its types, plain
	r := f.do("PUT", "/v1/secrets/user_ann", writer, plainHash)
	if r.status != 201 || !slices.Equal(permissionsOf(t, r), []string{"update", "delete", "annotate"}) {
		t.Fatalf("a secret of its type: %s %v", r.brief(), permissionsOf(t, r))
	}
	for name, body := range map[string]string{"lake": s3Secret, "upper": strings.Replace(plainHash, "user_hash", "USER_HASH", 1)} {
		if r := f.do("PUT", "/v1/secrets/"+name, writer, body); r.status != 403 {
			t.Fatalf("%s, not its type: %s", name, r.brief())
		}
	}
	if r := f.do("PUT", "/v1/variables/user_ann", writer, `{"value":"v"}`); r.status != 403 {
		t.Fatalf("a variable: %s", r.brief())
	}

	// plain material only: refused before anything is looked up or stored - whatever the reference (tresor specs/057)
	refused := map[string]string{
		"a reference":          `{"type":"http","provider":"config","params":{"bearer_token":"ref+azkv://corp-vault/lake-s3"}}`,
		"an unknown source":    `{"type":"http","provider":"config","params":{"bearer_token":"ref+vault://conformance/token"}}`,
		"a typed one":          `{"type":"http","provider":"config","params":{"secret":{"type":"VARCHAR","value":"REF+azkv://corp-vault/x"}}}`,
		"an operation":         `{"type":"user_hash","provider":"config","params":{"key":"mint+unwrap://key/backup"}}`,
		"a generated one":      `{"type":"http","provider":"config","params":{"bearer_token":"mint+claim://preferred_username"}}`,
		"an unknown login":     `{"type":"http","provider":"config","params":{"bearer_token":"mint+login://conformance"}}`,
		"an embedded one":      `{"type":"http","provider":"config","params":{"bearer_token":"Bearer ${claim://preferred_username}"}}`,
		"a broken embedded":    `{"type":"http","provider":"config","params":{"bearer_token":"Bearer ${login:scope#user"}}`,
		"an escape":            `{"type":"http","provider":"config","params":{"bearer_token":"mint++claim://x"}}`,
		"an escaped ${":        `{"type":"http","provider":"config","params":{"bearer_token":"$${claim://x}"}}`,
		"a nested escape":      `{"type":"http","provider":"config","params":{"h":{"type":"MAP(VARCHAR, VARCHAR)","value":{"k":"mint++unwrap://key/backup"}}}}`,
		"a nested ref":         `{"type":"http","provider":"config","params":{"h":{"type":"VARCHAR[]","value":["a","ref+azkv://corp-vault/x"]}}}`,
		"token_exchange":       mintedSecret,
		"a replace with a ref": `{"type":"user_hash","provider":"config","params":{"hash":"ref+azkv://corp-vault/lake-s3"}}`,
	}
	for what, body := range refused {
		name := "user_x"
		if what == "a replace with a ref" {
			name = "user_ann"
		}
		if r := f.do("PUT", "/v1/secrets/"+name, writer, body); r.status != 403 || r.problemType(t) != "no_verb" {
			t.Fatalf("%s written by an administrator of some types: %s", what, r.brief())
		}
	}
	if r := f.do("GET", "/v1/secrets/user_x", f.admin, ""); r.status != 404 {
		t.Fatalf("a refused write stored: %s", r.brief())
	}
	if r := f.do("GET", "/v1/secrets", f.admin, ""); !strings.Contains(string(r.body), `"name":"user_ann"`) ||
		!strings.Contains(string(r.body), `"version":"1"`) {
		t.Fatalf("a refused replace moved the version: %s", r.brief())
	}

	// no grant: use comes from administrators
	if r := f.do("GET", "/v1/secrets/user_ann/grants", writer, ""); r.status != 403 {
		t.Fatalf("its grants: %s", r.brief())
	}
	if r := f.do("PUT", "/v1/secrets/user_ann/grants/nodes", writer, `{"principal":"role:nodes","verbs":["use"]}`); r.status != 403 {
		t.Fatalf("a grant: %s", r.brief())
	}
	if r := f.do("GET", "/v1/secrets/user_ann", writer, ""); r.status != 403 {
		t.Fatalf("its use, with no grant: %s", r.brief())
	}

	// a replace stays within its types
	if r := f.do("PUT", "/v1/secrets/user_ann", writer, strings.Replace(plainHash, "user_hash", "http", 1)); r.status != 200 {
		t.Fatalf("a replace into another of its types: %s", r.brief())
	}
	if r := f.do("PUT", "/v1/secrets/user_ann", writer, s3Secret); r.status != 403 || r.problemType(t) != "no_verb" {
		t.Fatalf("a replace out of its types: %s", r.brief())
	}
	if r := f.do("GET", "/v1/secrets/user_ann", f.admin, ""); r.status != 403 {
		t.Fatalf("the administrator holds no use: %s", r.brief())
	}
	var listed []map[string]any
	if r := f.do("GET", "/v1/secrets", f.admin, ""); json.Unmarshal(r.body, &listed) != nil ||
		!slices.ContainsFunc(listed, func(d map[string]any) bool { return d["name"] == "user_ann" && d["type"] == "http" }) {
		t.Fatalf("still its type: %s", r.brief())
	}

	// an administrator's secret of another type: none of its business, not even its name
	f.do("PUT", "/v1/secrets/lake", f.admin, s3Secret)
	if r := f.do("PUT", "/v1/secrets/lake", writer, plainHash); r.status != 403 {
		t.Fatalf("a replace over another type: %s", r.brief())
	}
	for _, call := range [][3]string{{"DELETE", "/v1/secrets/lake", ""}, {"PATCH", "/v1/secrets/lake", `{"comment":"x"}`}} {
		if r := f.do(call[0], call[1], writer, call[2]); r.status != 404 {
			t.Fatalf("%s %s: %s", call[0], call[1], r.brief())
		}
	}

	// every plain secret of its type is its own, granted or not (the owner, 2026-12-10: an administrator of the type
	// is one): a replace keeps the secret's grants, and their readers read what it wrote
	finance := `{"type":"http","provider":"config","scope":["https://finance.internal"],"params":{"bearer_token":"finance-token"}}`
	f.do("PUT", "/v1/secrets/finance_api", f.admin, finance)
	f.do("PUT", "/v1/secrets/finance_api/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	replaced := `{"type":"http","provider":"config","scope":["https://finance.internal"],"params":{"bearer_token":"rotated"}}`
	if r := f.do("PUT", "/v1/secrets/finance_api", writer, replaced); r.status != 200 ||
		!slices.Equal(permissionsOf(t, r), policy.ScopedVerbs) {
		t.Fatalf("a replace of a granted secret of its type: %s", r.brief())
	}
	if r := f.do("GET", "/v1/secrets/finance_api", f.alice, ""); r.status != 200 || !strings.Contains(string(r.body), "rotated") {
		t.Fatalf("the grant kept, the material its: %s", r.brief())
	}
	if r := f.do("GET", "/v1/secrets/finance_api/grants", writer, ""); r.status != 403 {
		t.Fatalf("still no grant: %s", r.brief())
	}
	if r := f.do("DELETE", "/v1/secrets/finance_api", writer, ""); r.status != 204 {
		t.Fatalf("a drop of a granted secret of its type: %s", r.brief())
	}

	// annotate, drop
	if r := f.do("PATCH", "/v1/secrets/user_ann", writer, `{"comment":"ann"}`); r.status != 200 {
		t.Fatalf("an annotation: %s", r.brief())
	}
	if r := f.do("DELETE", "/v1/secrets/user_ann", writer, ""); r.status != 204 {
		t.Fatalf("a drop: %s", r.brief())
	}

	// no administrator anywhere else
	for _, path := range []string{"/admin/v1/service", "/admin/v1/types"} {
		if r := f.do("GET", path, writer, ""); r.status != 403 {
			t.Fatalf("%s: %s", path, r.brief())
		}
	}
	if r := f.do("PUT", "/admin/v1/types/user_hash/grants/me", writer, `{"principal":"role:writers","verbs":["use"]}`); r.status != 403 {
		t.Fatalf("a rule: %s", r.brief())
	}
}

// a secret of its type that is not plain - an administrator's - is none of its business; where a grant gives it use,
// it reads it and manages nothing
func TestTypeScopedAdminLeavesWhatIsNotPlain(t *testing.T) {
	f := newFixture(t, "")
	withVault(f, &kvSecrets{values: map[string]string{"lake-s3": "hunter2-from-the-vault"}},
		azkv.Allow{Vault: "corp-vault", Prefixes: []string{"lake-"}})
	writer := f.idp.Service(t, "duckdb-secrets", "writer")
	if r := f.do("PUT", "/v1/secrets/user_ref", f.admin, strings.Replace(refSecret, `"s3"`, `"user_hash"`, 1)); r.status != 201 {
		t.Fatalf("an administrator's reference: %s", r.brief())
	}
	generated := `{"type":"http","provider":"config","scope":[],"params":{"bearer_token":"mint+claim://preferred_username"}}`
	if r := f.do("PUT", "/v1/secrets/user_gen", f.admin, generated); r.status != 201 {
		t.Fatalf("an administrator's generated value: %s", r.brief())
	}
	for _, name := range []string{"user_ref", "user_gen"} {
		for _, call := range [][3]string{{"PATCH", "/v1/secrets/" + name, `{"comment":"x"}`}, {"DELETE", "/v1/secrets/" + name, ""}} {
			if r := f.do(call[0], call[1], writer, call[2]); r.status != 404 {
				t.Fatalf("%s %s: %s", call[0], call[1], r.brief())
			}
		}
		if r := f.do("PUT", "/v1/secrets/"+name, writer, plainHash); r.status != 403 {
			t.Fatalf("%s: a replace: %s", name, r.brief())
		}
	}
	// a dynamic one is not even listed: its row says so
	if r := f.do("GET", "/v1/secrets", writer, ""); r.status != 200 || strings.Contains(string(r.body), "user_gen") {
		t.Fatalf("the list: %s", r.brief())
	}
	// its use through a grant: it reads, it manages nothing
	f.do("PUT", "/v1/secrets/user_ref/grants/w", f.admin, `{"principal":"role:writers","verbs":["use"]}`)
	reader := f.idp.Service(t, "duckdb-secrets", "writer", "writers")
	r := f.do("GET", "/v1/secrets/user_ref", reader, "")
	if r.status != 200 || !slices.Equal(permissionsOf(t, r), []string{"use"}) {
		t.Fatalf("its use: %s", r.brief())
	}
	for _, call := range [][3]string{{"DELETE", "/v1/secrets/user_ref", ""}, {"PATCH", "/v1/secrets/user_ref", `{"comment":"x"}`},
		{"PUT", "/v1/secrets/user_ref", plainHash}} {
		if r := f.do(call[0], call[1], reader, call[2]); r.status != 403 {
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
	return s.Store.Update(ctx, name, func(current *state.Secret) (*state.Secret, error) {
		if current != nil {
			current.Params, broken = nil, true
		}
		next, err := fn(current)
		if err == nil && broken && next != nil {
			return nil, keys.ErrSealed
		}
		return next, err
	})
}

// a secret of its type whose params do not open is none of its business: never plain by default, never dropped
func TestTypeScopedAdminLeavesWhatDoesNotOpen(t *testing.T) {
	f := newFixture(t, "")
	writer := f.idp.Service(t, "duckdb-secrets", "writer")
	if r := f.do("PUT", "/v1/secrets/user_sealed", writer, plainHash); r.status != 201 {
		t.Fatalf("its own: %s", r.brief())
	}
	f.srv.store = sealedOn{Store: f.srv.store, name: "user_sealed"}
	for _, call := range [][3]string{{"DELETE", "/v1/secrets/user_sealed", ""}, {"PATCH", "/v1/secrets/user_sealed", `{"comment":"x"}`}} {
		if r := f.do(call[0], call[1], writer, call[2]); r.status != 404 {
			t.Fatalf("%s %s: %s", call[0], call[1], r.brief())
		}
	}
	if r := f.do("PUT", "/v1/secrets/user_sealed", writer, plainHash); r.status != 403 {
		t.Fatalf("a replace: %s", r.brief())
	}
	if _, err := f.srv.store.Describe(context.Background(), "user_sealed"); errors.Is(err, state.ErrNotFound) {
		t.Fatal("the entry was dropped")
	}
	// one it wrote with no params at all opens as {}: still its own
	f.srv.store = f.srv.store.(sealedOn).Store
	if r := f.do("PUT", "/v1/secrets/user_bare", writer, `{"type":"user_hash","provider":"config"}`); r.status != 201 {
		t.Fatalf("a bare one: %s", r.brief())
	}
	if r := f.do("PATCH", "/v1/secrets/user_bare", writer, `{"comment":"x"}`); r.status != 200 {
		t.Fatalf("its annotation: %s", r.brief())
	}
}

// through a server acting for a user (specs/009): the user's types, as the actor policy passes the verbs on
func TestTypeScopedAdminThroughAServer(t *testing.T) {
	f := newFixture(t, "")
	person := f.idp.Person(t, "duckdb-secrets", "hash_writers")
	adminNode := f.idp.Service(t, "duckdb-secrets", "admin-node")
	node := f.idp.Service(t, "duckdb-secrets", "node", "nodes")
	viaAdminNode, _ := f.grantFor(adminNode, person)
	viaNode, _ := f.grantFor(node, person)
	if w := f.do("GET", "/v1/whoami", adminNode, "", "Delegation", viaAdminNode).json(t); !reflect.DeepEqual(
		w["permissions"].(map[string]any)["create"], map[string]any{"types": []any{"user_hash"}}) {
		t.Fatalf("its types through a server that passes create on: %v", w)
	}
	if w := f.do("GET", "/v1/whoami", node, "", "Delegation", viaNode).json(t); w["permissions"].(map[string]any)["create"] != false {
		t.Fatalf("through a server that passes nothing on: %v", w)
	}
	if r := f.do("PUT", "/v1/secrets/user_via", adminNode, plainHash, "Delegation", viaAdminNode); r.status != 201 {
		t.Fatalf("a create through the server: %s", r.brief())
	}
	if r := f.do("PUT", "/v1/secrets/user_other", node, plainHash, "Delegation", viaNode); r.status != 403 ||
		r.problemType(t) != "actor_not_allowed" {
		t.Fatalf("a create through a server that passes nothing on: %s", r.brief())
	}
	if r := f.do("PUT", "/v1/secrets/user_via", adminNode, strings.Replace(plainHash, "user_hash", "http", 1),
		"Delegation", viaAdminNode); r.status != 403 {
		t.Fatalf("http is the writer client's type, not this user's: %s", r.brief())
	}
	if r := f.do("DELETE", "/v1/secrets/user_via", adminNode, "", "Delegation", viaAdminNode); r.status != 204 {
		t.Fatalf("a drop through the server: %s", r.brief())
	}
}

// a use-by-type rule (spec 042): use on every secret of the type, existing ones too, never among the secret's grants;
// set by administrators of every secret only, read on every request
func TestUseByType(t *testing.T) {
	f := newFixture(t, "")
	withConsole(f)
	writer := f.idp.Service(t, "duckdb-secrets", "writer")
	node := f.idp.Service(t, "duckdb-secrets", "node", "nodes")
	f.do("PUT", "/v1/secrets/user_before", writer, plainHash)
	f.do("PUT", "/v1/secrets/lake", f.admin, s3Secret)
	if r := f.do("GET", "/v1/secrets/user_before", node, ""); r.status != 404 {
		t.Fatalf("no use before the rule: %s", r.brief())
	}

	r := f.do("PUT", "/admin/v1/types/user_hash/grants/nodes", f.admin, `{"principal":"role:nodes","verbs":["use"]}`)
	if r.status != 200 || r.json(t)["type"] != "user_hash" {
		t.Fatalf("the rule: %s", r.brief())
	}
	f.do("PUT", "/v1/secrets/user_after", writer, plainHash)
	for _, name := range []string{"user_before", "user_after"} {
		r := f.do("GET", "/v1/secrets/"+name, node, "")
		if r.status != 200 || !slices.Equal(permissionsOf(t, r), []string{"use"}) {
			t.Fatalf("%s, by the rule: %s", name, r.brief())
		}
	}
	if r := f.do("GET", "/v1/secrets/lake", node, ""); r.status != 404 {
		t.Fatalf("another type: %s", r.brief())
	}
	var list []map[string]any
	if r := f.do("GET", "/v1/secrets", node, ""); r.status != 200 || json.Unmarshal(r.body, &list) != nil || len(list) != 2 {
		t.Fatalf("the node's list: %s", r.brief())
	}
	if r := f.do("GET", "/v1/secrets/user_after/grants", f.admin, ""); r.status != 200 || string(r.body) != "[]\n" {
		t.Fatalf("a rule is no grant of the secret's: %s", r.body)
	}
	// through a server: the user's own use (spec 043) - a rule that names the node gives its users nothing, one
	// that names the user does
	grant, _ := f.grantFor(node, f.alice)
	if r := f.do("GET", "/v1/secrets/user_after", node, "", "Delegation", grant); r.status != 404 {
		t.Fatalf("the node's rule under a grant: %s", r.brief())
	}
	if r := f.do("PUT", "/admin/v1/types/user_hash/grants/analysts", f.admin, `{"principal":"role:analysts","verbs":["use"]}`); r.status != 200 {
		t.Fatalf("the user's rule: %s", r.brief())
	}
	if r := f.do("GET", "/v1/secrets/user_after", node, "", "Delegation", grant); r.status != 200 ||
		!slices.Equal(permissionsOf(t, r), []string{"use"}) {
		t.Fatalf("the user's rule under a grant: %s", r.brief())
	}
	if r := f.do("DELETE", "/admin/v1/types/user_hash/grants/analysts", f.admin, ""); r.status != 204 {
		t.Fatalf("the user's rule taken back: %s", r.brief())
	}
	// the rules as administrators see them
	var rules []map[string]any
	if r := f.do("GET", "/admin/v1/types", f.admin, ""); r.status != 200 || json.Unmarshal(r.body, &rules) != nil ||
		len(rules) != 1 || rules[0]["type"] != "user_hash" {
		t.Fatalf("the rules: %s", r.brief())
	}
	if r := f.do("GET", "/admin/v1/grants?principal=role:nodes", f.admin, ""); r.status != 200 ||
		!strings.Contains(string(r.body), `"kind":"type","name":"user_hash"`) {
		t.Fatalf("the grants overview: %s", r.brief())
	}

	// what a rule is not
	for what, call := range map[string][3]string{
		"an upper-case type":    {"PUT", "/admin/v1/types/USER_HASH/grants/n", `{"principal":"role:nodes","verbs":["use"]}`},
		"a service login":       {"PUT", "/admin/v1/types/tresor_service_login/grants/n", `{"principal":"role:nodes","verbs":["use"]}`},
		"a key record":          {"PUT", "/admin/v1/types/tresor_unwrap_key/grants/n", `{"principal":"role:nodes","verbs":["use"]}`},
		"a person":              {"PUT", "/admin/v1/types/user_hash/grants/n", `{"principal":"subject:x|y","verbs":["use"]}`},
		"a management verb":     {"PUT", "/admin/v1/types/user_hash/grants/n", `{"principal":"role:nodes","verbs":["use","grant"]}`},
		"an id with whitespace": {"PUT", "/admin/v1/types/user_hash/grants/%20n", `{"principal":"role:nodes","verbs":["use"]}`},
	} {
		if r := f.do(call[0], call[1], f.admin, call[2]); r.status != 422 {
			t.Fatalf("%s: %s", what, r.brief())
		}
	}
	for _, who := range []string{f.alice, writer, node} {
		if r := f.do("PUT", "/admin/v1/types/user_hash/grants/n", who, `{"principal":"role:nodes","verbs":["use"]}`); r.status != 403 {
			t.Fatalf("a rule by no administrator: %s", r.brief())
		}
	}
	if r := f.do("PUT", "/admin/v1/types/user_hash/grants/nodes", node, `{"principal":"role:nodes","verbs":["use"]}`, "Delegation", grant); r.status != 403 {
		t.Fatalf("a rule through a server: %s", r.brief())
	}

	// taken back: at once
	if r := f.do("DELETE", "/admin/v1/types/user_hash/grants/nodes", f.admin, ""); r.status != 204 {
		t.Fatalf("the rule taken back: %s", r.brief())
	}
	if r := f.do("DELETE", "/admin/v1/types/user_hash/grants/nodes", f.admin, ""); r.status != 404 {
		t.Fatalf("taken back twice: %s", r.brief())
	}
	if r := f.do("GET", "/v1/secrets/user_after", node, ""); r.status != 404 {
		t.Fatalf("no use after the rule: %s", r.brief())
	}
	if r := f.do("GET", "/admin/v1/types", f.admin, ""); r.status != 200 || string(r.body) != "[]\n" {
		t.Fatalf("no rules: %s", r.body)
	}
}

// under a delegation grant, the user's use by a rule counts at the grant's exchange as by a grant (review of spec
// 042; spec 043: the user's, never the node's): the claims a generated value names are kept, the tokens it
// exchanges for are minted
func TestUseByTypeAtTheExchange(t *testing.T) {
	f := newFixture(t, "")
	node := f.idp.Service(t, "duckdb-secrets", "node", "nodes")
	f.do("PUT", "/v1/secrets/who", f.admin, claimSecret) // type http: a claim generator
	f.do("PUT", "/v1/secrets/echo", f.admin, `{"type":"http","provider":"config","params":{"bearer_token":"mint+exchange://echo-api"}}`)
	// a rule that names the node: nothing minted for its users at the exchange
	if r := f.do("PUT", "/admin/v1/types/http/grants/nodes", f.admin, `{"principal":"role:nodes","verbs":["use"]}`); r.status != 200 {
		t.Fatalf("the node's rule: %s", r.brief())
	}
	if g, r := f.grantFor(node, f.alice); g == "" || f.idp.Exchanges != 0 {
		t.Fatalf("the node's rule at the exchange: %s, %d exchanges", r.brief(), f.idp.Exchanges)
	}
	if r := f.do("PUT", "/admin/v1/types/http/grants/analysts", f.admin, `{"principal":"role:analysts","verbs":["use"]}`); r.status != 200 {
		t.Fatalf("the user's rule: %s", r.brief())
	}
	g, r := f.grantFor(node, f.alice)
	if g == "" {
		t.Fatalf("the exchange: %s", r.brief())
	}
	if f.idp.Exchanges != 1 {
		t.Fatalf("minted at the grant's exchange: %d exchanges", f.idp.Exchanges)
	}
	for _, name := range []string{"who", "echo"} {
		if r := f.do("GET", "/v1/secrets/"+name, node, "", "Delegation", g); r.status != 200 {
			t.Fatalf("%s under the grant: %s", name, r.brief())
		}
	}
}

// a store that fails the rules fails the request: no decision is made without them
func TestUseByTypeStoreFails(t *testing.T) {
	f := newFixture(t, "")
	f.do("PUT", "/v1/secrets/lake", f.admin, s3Secret)
	f.srv.store = failingTypes{f.srv.store}
	if r := f.do("GET", "/v1/secrets/lake", f.admin, ""); r.status != 503 {
		t.Fatalf("a read: %s", r.brief())
	}
	if r := f.do("GET", "/v1/whoami", f.admin, ""); r.status != 200 {
		t.Fatalf("whoami decides on no secret: %s", r.brief())
	}
}

type failingTypes struct{ state.Store }

func (s failingTypes) Types() state.Store { return failingList{s.Store.Types()} }

type failingList struct{ state.Store }

func (failingList) List(context.Context) ([]*state.Secret, error) {
	return nil, errors.New("the store is down")
}
