package api

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/hugr-lab/tresor-server/internal/testidp"
)

// grantFor exchanges `user`'s token for a grant held by the actor `actorToken`; the id, or "" on refusal.
func (f *fixture) grantFor(actorToken, userToken string) (string, reply) {
	f.t.Helper()
	r := f.do("POST", "/v1/delegations", actorToken, `{"subject_token":"`+userToken+`","ttl":3600}`)
	if r.status != 201 {
		return "", r
	}
	return r.json(f.t)["id"].(string), r
}

func TestDelegation(t *testing.T) {
	f := newFixture(t, "")
	node := f.idp.Service(t, "duckdb-secrets", "node", "nodes")
	other := f.idp.Service(t, "duckdb-secrets", "other-node")
	rogue := f.idp.Service(t, "duckdb-secrets", "rogue", "nodes")

	// an admin creates what the node serves, and grants it to the node's role; another only to analysts; one to
	// analysts and to the administrators
	f.do("PUT", "/v1/secrets/lake", f.etl, s3Secret)
	f.do("PUT", "/v1/secrets/lake/grants/nodes", f.etl, `{"principal":"role:nodes","verbs":["use"]}`)
	f.do("PUT", "/v1/secrets/analysts_only", f.etl, s3Secret)
	f.do("PUT", "/v1/secrets/analysts_only/grants/a", f.etl, `{"principal":"role:analysts","verbs":["use"]}`)
	f.do("PUT", "/v1/secrets/shared", f.etl, s3Secret)
	f.do("PUT", "/v1/secrets/shared/grants/a", f.etl, `{"principal":"role:analysts","verbs":["use"]}`)
	f.do("PUT", "/v1/secrets/shared/grants/s", f.etl, `{"principal":"role:secrets_admin","verbs":["use"]}`)

	// the node uses its own, as itself
	if r := f.do("GET", "/v1/secrets/lake", node, ""); r.status != 200 {
		t.Fatalf("the node's own: %d", r.status)
	}

	// the exchange: only a service the policy lets act for users
	if _, r := f.grantFor(f.alice, f.alice); r.status != 403 || r.problemType(t) != "actor_not_allowed" {
		t.Fatalf("a person as actor: %d", r.status)
	}
	if _, r := f.grantFor(rogue, f.alice); r.status != 403 || r.problemType(t) != "actor_not_allowed" {
		t.Fatalf("an actor not in the policy: %d", r.status)
	}
	if _, r := f.grantFor(node, "not-a-token"); r.status != 401 {
		t.Fatalf("a bad subject token: %d", r.status)
	}
	aliceGrant, r := f.grantFor(node, f.alice)
	if aliceGrant == "" {
		t.Fatalf("exchange: %d %s", r.status, r.body)
	}
	if r.json(t)["actor"] != "client:node" || r.json(t)["subject"] != "alice-id" {
		t.Fatalf("grant: %s", r.body)
	}
	carolGrant, _ := f.grantFor(node, f.carol)

	// under a grant the user's own use applies (tresor specs/059, spec 043): what alice was granted, as with her
	// own login
	if r := f.do("GET", "/v1/secrets/analysts_only", f.alice, ""); r.status != 200 {
		t.Fatalf("alice alone: %d", r.status)
	}
	if m := f.do("GET", "/v1/secrets/analysts_only", node, "", "Delegation", aliceGrant); m.status != 200 ||
		m.json(t)["params"] == nil {
		t.Fatalf("alice's own through the node: %d %s", m.status, m.body)
	}
	// ... and nothing granted to the node passes to its users; carol, with no roles, gets nothing
	for name, g := range map[string]string{"alice": aliceGrant, "carol": carolGrant} {
		if m := f.do("GET", "/v1/secrets/lake", node, "", "Delegation", g); m.status != 404 {
			t.Fatalf("the node's secret for %s through the node: %d %s", name, m.status, m.body)
		}
	}
	if m := f.do("GET", "/v1/secrets/analysts_only", node, "", "Delegation", carolGrant); m.status != 404 {
		t.Fatalf("alice's for carol through the node: %d", m.status)
	}
	// a grant presented by another actor is no grant
	if r := f.do("GET", "/v1/secrets/lake", other, "", "Delegation", aliceGrant); r.status != 401 {
		t.Fatalf("a stolen grant: %d", r.status)
	}

	// whoami and the listing under the grant: the user, with the actor named; the user's secrets, none of the node's
	w := f.do("GET", "/v1/whoami", node, "", "Delegation", aliceGrant).json(t)
	if w["subject"] != "alice-id" || w["actor"] != "client:node" || w["permissions"].(map[string]any)["create"] != false {
		t.Fatalf("whoami: %v", w)
	}
	var list []map[string]any
	_ = json.Unmarshal(f.do("GET", "/v1/secrets", node, "", "Delegation", aliceGrant).body, &list)
	if len(list) != 2 || list[0]["name"] != "analysts_only" || list[1]["name"] != "shared" ||
		list[0]["permissions"].([]any)[0] != "use" {
		t.Fatalf("listing: %v", list)
	}
	list = nil
	_ = json.Unmarshal(f.do("GET", "/v1/secrets", node, "", "Delegation", carolGrant).body, &list)
	if len(list) != 0 {
		t.Fatalf("carol's listing: %v", list)
	}

	// nothing is managed through a server that may not pass it on - not even for an admin: probed on a secret
	// both may use
	adminGrant, _ := f.grantFor(node, f.admin)
	for _, g := range []string{aliceGrant, adminGrant} {
		for _, probe := range [][3]string{
			{"PATCH", "/v1/secrets/shared", `{"comment":"x"}`},
			{"PUT", "/v1/secrets/shared", s3Secret},
			{"PUT", "/v1/secrets/new", s3Secret},
			{"PUT", "/v1/secrets/shared/grants/x", `{"principal":"role:x","verbs":["use"]}`},
			{"DELETE", "/v1/secrets/shared", ""},
		} {
			if r := f.do(probe[0], probe[1], node, probe[2], "Delegation", g); r.status != 403 ||
				r.problemType(t) != "actor_not_allowed" {
				t.Errorf("%s %s under a grant: %d %s", probe[0], probe[1], r.status, r.body)
			}
		}
	}
	// administration through a server that may pass it on (specs/009): only for a user who is an admin
	adminNode := f.idp.Service(t, "duckdb-secrets", "admin-node")
	viaAdmin, _ := f.grantFor(adminNode, f.admin)
	viaAlice, _ := f.grantFor(adminNode, f.alice)
	if w := f.do("GET", "/v1/whoami", adminNode, "", "Delegation", viaAdmin).json(t); w["permissions"].(map[string]any)["create"] != true {
		t.Fatalf("an admin through an admin node may create: %v", w)
	}
	if r := f.do("PUT", "/v1/secrets/made_via_node", adminNode, s3Secret, "Delegation", viaAdmin); r.status != 201 ||
		r.json(t)["owner"] != "subject:"+f.idp.URL+"|bob-id" {
		t.Fatalf("create through the node, owned by the admin: %d %s", r.status, r.body)
	}
	if r := f.do("PUT", "/v1/secrets/made_via_node/grants/n", adminNode, `{"principal":"role:nodes","verbs":["use"]}`,
		"Delegation", viaAdmin); r.status != 200 {
		t.Fatalf("grant through the node: %d %s", r.status, r.body)
	}
	if r := f.do("GET", "/v1/secrets/made_via_node", node, ""); r.status != 200 {
		t.Fatalf("the grant took: %d", r.status)
	}
	for _, probe := range [][3]string{
		{"PUT", "/v1/secrets/by_alice", s3Secret},
		{"PUT", "/v1/secrets/made_via_node/grants/x", `{"principal":"role:x","verbs":["use"]}`},
		{"DELETE", "/v1/secrets/made_via_node", ""},
	} {
		if r := f.do(probe[0], probe[1], adminNode, probe[2], "Delegation", viaAlice); r.status != 403 && r.status != 404 {
			t.Errorf("a user who is no admin, through an admin node, %s %s: %d %s", probe[0], probe[1], r.status, r.body)
		}
	}

	// the refusal under a grant (tresor specs/059): a verb the server passes on that the user does not hold is
	// no_verb, as without a grant; one it does not pass on is actor_not_allowed
	for what, c := range map[string]struct {
		method, path, body, grant, kind string
	}{
		"an admin's read, no use, through a server passing use": {"GET", "/v1/secrets/lake", "", viaAdmin, "no_verb"},
		"a user's create through a server passing create":       {"PUT", "/v1/secrets/by_alice", s3Secret, viaAlice, "no_verb"},
		"a user's update through a server passing update":       {"PUT", "/v1/secrets/shared", s3Secret, viaAlice, "no_verb"},
		"a user's delete through a server passing delete":       {"DELETE", "/v1/secrets/shared", "", viaAlice, "no_verb"},
		"a user's grant through a server passing grant":         {"PUT", "/v1/secrets/shared/grants/x", `{"principal":"role:x","verbs":["use"]}`, viaAlice, "no_verb"},
		"a user's annotate through a server not passing it":     {"PATCH", "/v1/secrets/shared", `{"comment":"x"}`, aliceGrant, "actor_not_allowed"},
		"an admin's create through a server not passing it":     {"PUT", "/v1/secrets/by_admin", s3Secret, adminGrant, "actor_not_allowed"},
	} {
		actor := adminNode
		if c.grant == aliceGrant || c.grant == adminGrant {
			actor = node
		}
		if r := f.do(c.method, c.path, actor, c.body, "Delegation", c.grant); r.status != 403 || r.problemType(t) != c.kind {
			t.Errorf("%s: %d %s, want %s", what, r.status, r.body, c.kind)
		}
	}

	// a grant cannot mint grants
	if r := f.do("POST", "/v1/delegations", node, `{"subject_token":"`+f.carol+`"}`, "Delegation", aliceGrant); r.status != 403 {
		t.Fatalf("an exchange under a grant: %d", r.status)
	}

	// revoke: by its actor; afterwards the grant is gone
	if r := f.do("DELETE", "/v1/delegations/"+aliceGrant, other, ""); r.status != 404 {
		t.Fatalf("revoke by another actor: %d", r.status)
	}
	if r := f.do("DELETE", "/v1/delegations/"+aliceGrant, node, ""); r.status != 204 {
		t.Fatalf("revoke: %d", r.status)
	}
	if r := f.do("GET", "/v1/whoami", node, "", "Delegation", aliceGrant); r.status != 401 {
		t.Fatalf("a revoked grant: %d", r.status)
	}
	if strings.Contains(f.logs.String(), aliceGrant) || strings.Contains(f.logs.String(), carolGrant) {
		t.Fatal("a grant id reached the log")
	}
}

// spec 031: one rule for every node group - a service whose token carries the role acts for users
func TestActorByRole(t *testing.T) {
	f := newFixture(t, "")
	groupA := f.idp.Service(t, "duckdb-secrets", "group-a", "query_node")
	groupB := f.idp.Service(t, "duckdb-secrets", "group-b", "query_node")
	f.do("PUT", "/v1/secrets/lake", f.etl, s3Secret)
	f.do("PUT", "/v1/secrets/lake/grants/n", f.etl, `{"principal":"role:query_node","verbs":["use"]}`)
	f.do("PUT", "/v1/secrets/files", f.etl, s3Secret)
	f.do("PUT", "/v1/secrets/files/grants/a", f.etl, `{"principal":"role:analysts","verbs":["use"]}`)
	for name, node := range map[string]string{"a": groupA, "b": groupB} {
		g, r := f.grantFor(node, f.alice)
		if g == "" || r.json(t)["actor"] != "client:group-"+name {
			t.Fatalf("group %s: %d %s", name, r.status, r.body)
		}
		// the user's own through the node the role lets act (spec 043); the nodes' own, not
		if m := f.do("GET", "/v1/secrets/files", node, "", "Delegation", g); m.status != 200 {
			t.Fatalf("group %s through its grant: %d", name, m.status)
		}
		if m := f.do("GET", "/v1/secrets/lake", node, "", "Delegation", g); m.status != 404 {
			t.Fatalf("the nodes' secret, group %s through its grant: %d", name, m.status)
		}
		if m := f.do("PUT", "/v1/secrets/new_"+name, node, s3Secret, "Delegation", g); m.status != 403 {
			t.Fatalf("group %s: the rule has no create: %d", name, m.status)
		}
	}
	// the role taken from the node: its grant no longer works
	g, _ := f.grantFor(groupA, f.alice)
	demoted := f.idp.Service(t, "duckdb-secrets", "group-a")
	if m := f.do("GET", "/v1/secrets/files", demoted, "", "Delegation", g); m.status == 200 {
		t.Fatalf("the grant without the role: %d", m.status)
	}
	// a person with the role is no actor
	person := f.idp.Person(t, "duckdb-secrets", "query_node")
	if _, r := f.grantFor(person, f.alice); r.status != 403 || r.problemType(t) != "actor_not_allowed" {
		t.Fatalf("a person with the role as actor: %d", r.status)
	}
}

// an application is a grant's subject as a person is (spec 054), whether its token still says it is one (Entra) or an
// exchange lost the mark (Keycloak): its own grants, never the node's; management where it is an administrator and the
// node may pass it
func TestServiceSubject(t *testing.T) {
	f := newFixture(t, "")
	for name, role := range map[string]string{"jobs_own": "jobs", "nodes_own": "nodes"} {
		f.do("PUT", "/v1/secrets/"+name, f.admin, s3Secret)
		f.do("PUT", "/v1/secrets/"+name+"/grants/g", f.admin, `{"principal":"role:`+role+`","verbs":["use"]}`)
	}
	node := f.idp.Service(t, "duckdb-secrets", "node", "nodes")
	for name, job := range map[string]string{
		"marked": f.idp.Service(t, "duckdb-secrets", "job", "jobs"),
		"the mark lost": f.idp.Token(t, testidp.Claims{"sub": "sa-job", "aud": "duckdb-secrets", "azp": "node",
			"realm_access": map[string]any{"roles": []any{"jobs"}}}),
	} {
		g, r := f.grantFor(node, job)
		if g == "" {
			t.Fatalf("%s: %d %s", name, r.status, r.body)
		}
		if r := f.do("GET", "/v1/secrets/jobs_own", node, "", "Delegation", g); r.status != 200 {
			t.Errorf("%s, its own secret: %d %s", name, r.status, r.body)
		}
		if r := f.do("GET", "/v1/secrets/nodes_own", node, "", "Delegation", g); r.status != 404 {
			t.Errorf("%s, the node's secret: %d", name, r.status)
		}
		if r := f.do("PUT", "/v1/secrets/by_job", node, s3Secret, "Delegation", g); r.status != 403 {
			t.Errorf("%s, a write by no administrator: %d", name, r.status)
		}
	}
	for actor, want := range map[string]int{node: 403, f.idp.Service(t, "duckdb-secrets", "admin-node"): 201} {
		g, r := f.grantFor(actor, f.etl)
		if g == "" {
			t.Fatalf("an administrator: %d %s", r.status, r.body)
		}
		if r := f.do("PUT", "/v1/secrets/by_etl", actor, s3Secret, "Delegation", g); r.status != want {
			t.Errorf("a write by an administrator: %d, want %d: %s", r.status, want, r.body)
		}
	}
}

func TestExchangeRefusals(t *testing.T) {
	f := newFixture(t, "")
	node := f.idp.Service(t, "duckdb-secrets", "node")
	pinned := f.idp.Service(t, "duckdb-secrets", "pinned")
	if _, r := f.grantFor(node, node); r.status != 422 {
		t.Fatalf("self-exchange: %d", r.status)
	}
	if _, r := f.grantFor(pinned, f.alice); r.status != 403 {
		t.Fatalf("an actor pinned to another issuer: %d", r.status)
	}
	// a huge ttl is capped, not wrapped into the past
	r := f.do("POST", "/v1/delegations", node, `{"subject_token":"`+f.alice+`","ttl":9223372036854775807}`)
	if r.status != 201 {
		t.Fatalf("huge ttl: %d", r.status)
	}
	expires, _ := time.Parse(time.RFC3339, r.json(t)["expires_at"].(string))
	if d := time.Until(expires); d < 7*time.Hour || d > 8*time.Hour+time.Minute {
		t.Fatalf("the cap: %v", d)
	}
}

func TestRevocation(t *testing.T) {
	f := newFixture(t, "")
	node := f.idp.Service(t, "duckdb-secrets", "node")
	a1, _ := f.grantFor(node, f.alice)
	a2, _ := f.grantFor(node, f.alice)
	c1, _ := f.grantFor(node, f.carol)
	// a user ends every grant a server holds for them
	r := f.do("DELETE", "/v1/delegations", f.alice, "")
	if r.status != 200 || r.json(t)["revoked"] != float64(2) {
		t.Fatalf("self revoke: %d %s", r.status, r.body)
	}
	for _, g := range []string{a1, a2} {
		if r := f.do("GET", "/v1/whoami", node, "", "Delegation", g); r.status != 401 {
			t.Fatalf("revoked grant: %d", r.status)
		}
	}
	if r := f.do("GET", "/v1/whoami", node, "", "Delegation", c1); r.status != 200 {
		t.Fatalf("carol's grant is untouched: %d", r.status)
	}
	// an admin cuts a node off; a filter is required
	if r := f.do("DELETE", "/v1/delegations", f.admin, ""); r.status != 422 {
		t.Fatalf("an unfiltered admin revoke: %d", r.status)
	}
	// ... the console's "revoke my sessions": an admin names their own subject (subject:<issuer>|<sub>, whoami's)
	mine, _ := f.grantFor(node, f.admin)
	w := f.do("GET", "/v1/whoami", f.admin, "").json(t)
	own := url.QueryEscape("subject:" + w["issuer"].(string) + "|" + w["subject"].(string))
	if r := f.do("DELETE", "/v1/delegations?subject="+own, f.admin, ""); r.status != 200 || r.json(t)["revoked"] != float64(1) {
		t.Fatalf("an admin's own sessions: %d %s", r.status, r.body)
	}
	if r := f.do("GET", "/v1/whoami", node, "", "Delegation", mine); r.status != 401 {
		t.Fatalf("the admin's own grant after the revoke: %d", r.status)
	}
	if r := f.do("DELETE", "/v1/delegations?actor=client:node", f.admin, ""); r.status != 200 || r.json(t)["revoked"] != float64(1) {
		t.Fatalf("admin by actor: %d %s", r.status, r.body)
	}
	if r := f.do("GET", "/v1/whoami", node, "", "Delegation", c1); r.status != 401 {
		t.Fatalf("after the admin's revoke: %d", r.status)
	}
}

func TestUnderAGrant(t *testing.T) {
	f := newFixture(t, "")
	node := f.idp.Service(t, "duckdb-secrets", "node", "nodes")
	f.do("PUT", "/v1/secrets/lent", f.etl, s3Secret)
	f.do("PUT", "/v1/secrets/lent/grants/n", f.etl, `{"principal":"role:nodes","verbs":["use"]}`)
	g, _ := f.grantFor(node, f.alice)
	var list []map[string]any
	_ = json.Unmarshal(f.do("GET", "/v1/secrets", node, "", "Delegation", g).body, &list)
	for _, d := range list {
		if d["permissions"] == nil {
			t.Fatalf("permissions null: %v", d)
		}
	}
	// expiry: move the server's clock past the grant
	f.srv.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if r := f.do("GET", "/v1/whoami", node, "", "Delegation", g); r.status != 401 {
		t.Fatalf("an expired grant: %d", r.status)
	}
}

func TestGrantExpiry(t *testing.T) {
	f := newFixture(t, "")
	node := f.idp.Service(t, "duckdb-secrets", "node")
	id, r := f.grantFor(node, f.alice)
	if id == "" {
		t.Fatalf("exchange: %d", r.status)
	}
	// the ttl is capped at 8 hours
	big := f.do("POST", "/v1/delegations", node, `{"subject_token":"`+f.alice+`","ttl":999999}`).json(t)
	if !strings.HasPrefix(big["expires_at"].(string), "20") {
		t.Fatalf("expires: %v", big)
	}
}
