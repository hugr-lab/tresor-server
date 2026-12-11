package seed

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	dynfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/hugr-lab/tresor-server/internal/api"
	"github.com/hugr-lab/tresor-server/internal/auth"
	"github.com/hugr-lab/tresor-server/internal/config"
	"github.com/hugr-lab/tresor-server/internal/state/memory"
	"github.com/hugr-lab/tresor-server/internal/testidp"
)

// the values a test hands over: none may reach a log
const (
	bearerValue = "hunter2-bearer-value"
	headerValue = "Basic aHVudGVyMi1oZWFkZXI="
)

type stand struct {
	t       *testing.T
	idp     *testidp.IdP
	url     string
	seeder  string // client:seeder, an administrator of every secret
	writer  string // client:writer, an administrator of http secrets only
	admin   string // role:secrets_admin
	reader  string // role:extension_sources
	logs    *bytes.Buffer
	handler http.Handler
	before  func(w http.ResponseWriter, r *http.Request) bool // a test's interception: true answers the request
}

func newStand(t *testing.T) *stand {
	t.Helper()
	idp := testidp.New(t)
	st := &stand{t: t, idp: idp, logs: &bytes.Buffer{}}
	server := httptest.NewUnstartedServer(nil)
	st.url = "http://" + server.Listener.Addr().String()
	cfg, err := config.Parse([]byte(`
listen: 127.0.0.1:0
public_url: ` + st.url + `
state: {kind: memory}
issuers:
  - issuer: ` + idp.URL + `
    audience: duckdb-secrets
    client_id: duckdb
    roles_claim: realm_access.roles
    service: {claim: client_id}
policy:
  admins:
    - role:secrets_admin
    - client:seeder
    - {principal: client:writer, issuer: ` + idp.URL + `, types: [http]}
`))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := api.New(context.Background(), cfg, auth.NewVerifier(cfg.Issuers), memory.New(),
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	st.handler = srv.Handler()
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if st.before != nil && st.before(w, r) {
			return
		}
		st.handler.ServeHTTP(w, r)
	})
	server.Start()
	t.Cleanup(server.Close)
	st.seeder = idp.Service(t, "duckdb-secrets", "seeder")
	st.writer = idp.Service(t, "duckdb-secrets", "writer")
	st.admin = idp.Token(t, testidp.Claims{"sub": "bob-id", "aud": "duckdb-secrets",
		"realm_access": map[string]any{"roles": []any{"secrets_admin"}}})
	st.reader = idp.Person(t, "duckdb-secrets", "extension_sources")
	return st
}

func (st *stand) client(token string) *Client {
	return &Client{Base: st.url, Token: func() (string, error) { return token, nil }, HTTP: http.DefaultClient,
		Log: slog.New(slog.NewTextHandler(st.logs, nil)), Wait: 5 * time.Second}
}

func (st *stand) call(method, path, token string, body any) (int, map[string]any) {
	st.t.Helper()
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, st.url+path, rd)
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		st.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

func (st *stand) grants(name string) map[string]string {
	st.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, st.url+"/v1/secrets/"+name+"/grants", nil)
	req.Header.Set("Authorization", "Bearer "+st.admin)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		st.t.Fatal(err)
	}
	defer resp.Body.Close()
	var list []struct{ ID, Principal string }
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		st.t.Fatal(err)
	}
	out := map[string]string{}
	for _, g := range list {
		out[g.ID] = g.Principal
	}
	return out
}

func (st *stand) noValueLogged() {
	st.t.Helper()
	for _, v := range []string{bearerValue, headerValue, "aHVudGVy"} {
		if strings.Contains(st.logs.String(), v) {
			st.t.Fatalf("a hand-off's value reached the log:\n%s", st.logs)
		}
	}
}

// handoffs is a map of hand-offs, its drops counted.
type handoffs struct {
	mu      sync.Mutex
	data    map[string]map[string][]byte
	dropped []string
}

func (h *handoffs) Get(_ context.Context, name string) (map[string][]byte, bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	d, ok := h.data[name]
	return d, ok, nil
}

func (h *handoffs) Delete(_ context.Context, name string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.data, name)
	h.dropped = append(h.dropped, name)
	return nil
}

func mustParse(t *testing.T, text string) *File {
	t.Helper()
	f, err := Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

const sourceFile = `
secrets:
  - name: ext_source
    type: http
    scope: ["https://ext.example/"]
    params: {http_proxy: "proxy.example:3128"}
    handoff: ext-source
    types: {extra_http_headers: "MAP(VARCHAR, VARCHAR)"}
    grants: [role:extension_sources]
`

// TestSeed: created from the file and its hand-off, the hand-off's keys redacted, the grant giving use, the
// hand-off dropped; a second run with the hand-off gone keeps the secret and puts the grants again.
func TestSeed(t *testing.T) {
	st := newStand(t)
	h := &handoffs{data: map[string]map[string][]byte{"ext-source": {
		"bearer_token":       []byte(bearerValue),
		"extra_http_headers": []byte(`{"Authorization": "` + headerValue + `"}`),
	}}}
	if err := st.client(st.seeder).Run(context.Background(), mustParse(t, sourceFile), h, true); err != nil {
		t.Fatal(err)
	}
	status, got := st.call(http.MethodGet, "/v1/secrets/ext_source", st.reader, nil)
	if status != http.StatusOK {
		t.Fatalf("the grant's role reads: %d %v", status, got)
	}
	params, _ := got["params"].(map[string]any)
	typed, _ := params["extra_http_headers"].(map[string]any)
	headers, _ := typed["value"].(map[string]any)
	if typed["type"] != "MAP(VARCHAR, VARCHAR)" {
		t.Fatalf("the typed parameter: %v", typed)
	}
	if params["bearer_token"] != bearerValue || headers["Authorization"] != headerValue ||
		params["http_proxy"] != "proxy.example:3128" {
		t.Fatalf("the material: %v", params)
	}
	var redact []string
	for _, k := range got["redact_keys"].([]any) {
		redact = append(redact, k.(string))
	}
	if !slices.Equal(redact, []string{"bearer_token", "extra_http_headers"}) {
		t.Fatalf("redact_keys: %v", redact)
	}
	if !slices.Equal(h.dropped, []string{"ext-source"}) {
		t.Fatalf("the hand-off is dropped once written: %v", h.dropped)
	}
	if g := st.grants("ext_source"); len(g) != 1 || g["seed:role:extension_sources"] != "role:extension_sources" {
		t.Fatalf("grants: %v", g)
	}

	// a grant made by hand, the seed's own grant removed by hand: the next run puts its own back, keeps the other
	if s, _ := st.call(http.MethodPut, "/v1/secrets/ext_source/grants/by-hand", st.admin,
		map[string]any{"principal": "group:auditors", "verbs": []string{"use"}}); s != http.StatusOK {
		t.Fatal(s)
	}
	if s, _ := st.call(http.MethodDelete, "/v1/secrets/ext_source/grants/seed:role:extension_sources", st.admin,
		nil); s != http.StatusNoContent {
		t.Fatal(s)
	}
	if err := st.client(st.seeder).Run(context.Background(), mustParse(t, sourceFile), h, true); err != nil {
		t.Fatal(err)
	}
	if g := st.grants("ext_source"); len(g) != 2 || g["seed:role:extension_sources"] == "" || g["by-hand"] == "" {
		t.Fatalf("grants after the second run: %v", g)
	}
	if len(h.dropped) != 1 {
		t.Fatalf("an absent hand-off is not dropped again: %v", h.dropped)
	}
	st.noValueLogged()
}

// TestSeedNeverOverwrites: a hand-off given again with other values leaves the secret as it is (rotation is
// tresor's); the hand-off is still dropped, since the secret exists.
func TestSeedNeverOverwrites(t *testing.T) {
	st := newStand(t)
	h := &handoffs{data: map[string]map[string][]byte{"ext-source": {"bearer_token": []byte(bearerValue)}}}
	f := mustParse(t, sourceFile)
	if err := st.client(st.seeder).Run(context.Background(), f, h, false); err != nil {
		t.Fatal(err)
	}
	h.data["ext-source"] = map[string][]byte{"bearer_token": []byte("another-value")}
	if err := st.client(st.seeder).Run(context.Background(), f, h, true); err != nil {
		t.Fatal(err)
	}
	_, got := st.call(http.MethodGet, "/v1/secrets/ext_source", st.reader, nil)
	if p := got["params"].(map[string]any); p["bearer_token"] != bearerValue {
		t.Fatal("a seeded secret that exists is overwritten")
	}
	if !strings.Contains(st.logs.String(), "exists, left as it is") || strings.Contains(st.logs.String(), "another-value") {
		t.Fatalf("log:\n%s", st.logs)
	}
	if !slices.Equal(h.dropped, []string{"ext-source"}) {
		t.Fatalf("dropped: %v", h.dropped)
	}
}

// TestSeedGrantsFollowTheFile: a grant the file no longer lists is dropped - the seed's own only.
func TestSeedGrantsFollowTheFile(t *testing.T) {
	st := newStand(t)
	h := &handoffs{data: map[string]map[string][]byte{"ext-source": {"bearer_token": []byte(bearerValue)}}}
	if err := st.client(st.seeder).Run(context.Background(), mustParse(t, sourceFile), h, false); err != nil {
		t.Fatal(err)
	}
	if s, _ := st.call(http.MethodPut, "/v1/secrets/ext_source/grants/by-hand", st.admin,
		map[string]any{"principal": "role:extension_sources", "verbs": []string{"use"}}); s != http.StatusOK {
		t.Fatal(s)
	}
	changed := strings.Replace(sourceFile, "grants: [role:extension_sources]", "grants: [group:platform]", 1)
	if err := st.client(st.seeder).Run(context.Background(), mustParse(t, changed), h, false); err != nil {
		t.Fatal(err)
	}
	g := st.grants("ext_source")
	if len(g) != 2 || g["seed:group:platform"] != "group:platform" || g["by-hand"] != "role:extension_sources" {
		t.Fatalf("grants: %v", g)
	}
}

// TestSeedHandoffNotGiven: no hand-off and no secret is a skip, not a failure; the next secret is seeded.
func TestSeedHandoffNotGiven(t *testing.T) {
	st := newStand(t)
	f := mustParse(t, sourceFile+`
  - name: plain_one
    type: http
    params: {http_proxy: "proxy.example:3128"}
    grants: [group:platform]
`)
	h := &handoffs{data: map[string]map[string][]byte{}}
	if err := st.client(st.seeder).Run(context.Background(), f, h, true); err != nil {
		t.Fatal(err)
	}
	if s, _ := st.call(http.MethodGet, "/v1/secrets/ext_source/grants", st.admin, nil); s != http.StatusNotFound {
		t.Fatalf("a secret without its hand-off is not made: %d", s)
	}
	if g := st.grants("plain_one"); g["seed:group:platform"] != "group:platform" {
		t.Fatalf("a secret of plain parameters is seeded: %v", g)
	}
	if !strings.Contains(st.logs.String(), "not given yet") || len(h.dropped) != 0 {
		t.Fatalf("log:\n%s\ndropped: %v", st.logs, h.dropped)
	}
}

// TestSeedFailures: each is named by its secret, the others still seeded; no value in the error.
func TestSeedFailures(t *testing.T) {
	st := newStand(t)
	f := mustParse(t, `
secrets:
  - name: both
    type: http
    params: {bearer_token: plain}
    handoff: both
  - name: not_json
    type: http
    handoff: not-json
    types: {extra_http_headers: "MAP(VARCHAR, VARCHAR)"}
  - name: fine
    type: http
    handoff: fine
`)
	h := &handoffs{data: map[string]map[string][]byte{
		"both":     {"bearer_token": []byte(bearerValue)},
		"not-json": {"extra_http_headers": []byte(headerValue)},
		"fine":     {"bearer_token": []byte(bearerValue)},
	}}
	err := st.client(st.seeder).Run(context.Background(), f, h, true)
	if err == nil {
		t.Fatal("no error")
	}
	for _, want := range []string{`secret "both": parameter "bearer_token" is given in the seed file and in the hand-off`,
		`secret "not_json": hand-off key "extra_http_headers" is typed MAP(VARCHAR, VARCHAR) and its value is not JSON`} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("%q not in %v", want, err)
		}
	}
	if strings.Contains(err.Error(), bearerValue) || strings.Contains(err.Error(), headerValue) {
		t.Fatal("a value in the error")
	}
	if s, _ := st.call(http.MethodGet, "/v1/secrets/fine/grants", st.admin, nil); s != http.StatusOK {
		t.Fatalf("the others are seeded: %d", s)
	}
	if !slices.Equal(h.dropped, []string{"fine"}) {
		t.Fatalf("a failed secret's hand-off is kept: %v", h.dropped)
	}
	st.noValueLogged()
}

// TestSeedNeedsAnAdministratorOfEverySecret: a type's administrator grants nothing; a stranger is refused.
func TestSeedNeedsAnAdministratorOfEverySecret(t *testing.T) {
	st := newStand(t)
	h := &handoffs{data: map[string]map[string][]byte{"ext-source": {"bearer_token": []byte(bearerValue)}}}
	pollEvery = 20 * time.Millisecond
	t.Cleanup(func() { pollEvery = 2 * time.Second })
	for name, token := range map[string]string{"writer": st.writer, "reader": st.reader} {
		c := st.client(token)
		c.Wait = 200 * time.Millisecond // asked again until the wait is over: a policy may be rolling out
		err := c.Run(context.Background(), mustParse(t, sourceFile), h, true)
		if err == nil || !strings.Contains(err.Error(), "not an administrator of every secret") {
			t.Fatalf("%s: %v", name, err)
		}
	}
	other := testidp.New(t).Service(t, "duckdb-secrets", "seeder")
	if err := st.client(other).Run(context.Background(), mustParse(t, sourceFile), h, true); err == nil ||
		!strings.Contains(err.Error(), "401") {
		t.Fatalf("an unknown issuer: %v", err)
	}
	if len(h.dropped) != 0 {
		t.Fatal("dropped")
	}
}

// TestSeedWaits: a service still starting (503) is waited for; one that never answers is an error.
func TestSeedWaits(t *testing.T) {
	pollEvery = 50 * time.Millisecond
	t.Cleanup(func() { pollEvery = 2 * time.Second })
	st := newStand(t)
	var refused atomic.Int32
	st.before = func(w http.ResponseWriter, r *http.Request) bool {
		if refused.Add(1) <= 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return true
		}
		return false
	}
	h := &handoffs{data: map[string]map[string][]byte{"ext-source": {"bearer_token": []byte(bearerValue)}}}
	if err := st.client(st.seeder).Run(context.Background(), mustParse(t, sourceFile), h, false); err != nil {
		t.Fatal(err)
	}
	st.before = func(w http.ResponseWriter, r *http.Request) bool {
		w.WriteHeader(http.StatusServiceUnavailable)
		return true
	}
	c := st.client(st.seeder)
	c.Wait = time.Second
	if err := c.Run(context.Background(), mustParse(t, sourceFile), h, false); err == nil ||
		!strings.Contains(err.Error(), "did not answer") {
		t.Fatalf("%v", err)
	}
}

func TestParse(t *testing.T) {
	for text, want := range map[string]string{
		"secrets: [{name: a, type: http, grants: [user:alice]}]":  `grant "user:alice" names neither`,
		"secrets: [{name: a, type: http, grants: [client:node]}]": `grant "client:node" names neither`,
		"secrets: [{name: a, type: http, grants: [\"role:\"]}]":   `grant "role:" names neither`,
		"secrets: [{name: a, type: http}, {name: a, type: http}]": "listed twice",
		"secrets: [{name: a}]":                                              "type is empty",
		"secrets: [{type: http}]":                                           "name is empty",
		"secrets: [{name: a, type: http, types: {x: INTEGER}}]":             "there is no handoff",
		"secrets: [{name: a, type: http, handoff: h, types: {x: \"\"}}]":    `types gives key "x" no type`,
		"secrets: [{name: a, type: http, handoff: ../etc}]":                 "is not a Kubernetes Secret's name",
		"secrets: [{name: a, type: http, handoff: Upper}]":                  "is not a Kubernetes Secret's name",
		"secrets: [{name: a, type: http, redact_keys: [x]}]":                "field redact_keys not found",
		"secrets: [{name: a, type: http, handoff: x, grants: [role:r]}]\nx": "the seed file",
	} {
		_, err := Parse([]byte(text))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", text, err, want)
		}
	}
	if f, err := Parse(nil); err != nil || len(f.Secrets) != 0 {
		t.Fatalf("an empty file: %v %v", f, err)
	}
}

// TestDir: a mounted Secret's layout - keys as links into ..data, hidden entries skipped; absent is not an error.
func TestDir(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "ext-source")
	data := filepath.Join(dir, "..2026_12_11")
	if err := os.MkdirAll(data, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(data, "bearer_token"), []byte(bearerValue), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("..2026_12_11", filepath.Join(dir, "..data")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("..data/bearer_token", filepath.Join(dir, "bearer_token")); err != nil {
		t.Fatal(err)
	}
	d := Dir(root)
	got, ok, err := d.Get(context.Background(), "ext-source")
	if err != nil || !ok || len(got) != 1 || string(got["bearer_token"]) != bearerValue {
		t.Fatalf("%v %v %v", got, ok, err)
	}
	if _, ok, err := d.Get(context.Background(), "absent"); ok || err != nil {
		t.Fatalf("absent: %v %v", ok, err)
	}
	if err := d.Delete(context.Background(), "ext-source"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := d.Get(context.Background(), "ext-source"); ok {
		t.Fatal("not dropped")
	}
}

// TestKube: a Secret of the namespace read and dropped; another namespace's is not seen; absent is not an error.
func TestKube(t *testing.T) {
	secret := func(ns, name string) *unstructured.Unstructured {
		return &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "v1", "kind": "Secret",
			"metadata": map[string]any{"name": name, "namespace": ns},
			"data":     map[string]any{"bearer_token": "aHVudGVyMi1iZWFyZXItdmFsdWU="}, // bearerValue
		}}
	}
	dyn := dynfake.NewSimpleDynamicClient(runtime.NewScheme(), secret("tresor", "ext-source"), secret("other", "far"))
	k := NewKube(dyn, "tresor")
	got, ok, err := k.Get(context.Background(), "ext-source")
	if err != nil || !ok || string(got["bearer_token"]) != bearerValue {
		t.Fatalf("%v %v %v", got, ok, err)
	}
	if _, ok, err := k.Get(context.Background(), "far"); ok || err != nil {
		t.Fatalf("another namespace's: %v %v", ok, err)
	}
	if err := k.Delete(context.Background(), "ext-source"); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := k.Get(context.Background(), "ext-source"); ok || err != nil {
		t.Fatalf("after the drop: %v %v", ok, err)
	}
	if err := k.Delete(context.Background(), "ext-source"); err != nil {
		t.Fatalf("a drop of one gone: %v", err)
	}
}

// TestSeedSharedHandoff: two secrets of one hand-off both read it before it goes; one failing keeps it for the
// next run.
func TestSeedSharedHandoff(t *testing.T) {
	st := newStand(t)
	two := `
secrets:
  - {name: first, type: http, handoff: shared, grants: [group:platform]}
  - {name: second, type: http, handoff: shared, grants: [group:platform]}
`
	h := &handoffs{data: map[string]map[string][]byte{"shared": {"bearer_token": []byte(bearerValue)}}}
	if err := st.client(st.seeder).Run(context.Background(), mustParse(t, two), h, true); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"first", "second"} {
		if g := st.grants(name); g["seed:group:platform"] == "" {
			t.Fatalf("%s is not seeded: %v", name, g)
		}
	}
	if !slices.Equal(h.dropped, []string{"shared"}) {
		t.Fatalf("dropped once, after both: %v", h.dropped)
	}

	// the second refused by the service (a parameter twice under case folding): the hand-off stays
	failing := `
secrets:
  - {name: third, type: http, handoff: again}
  - {name: fourth, type: http, handoff: again, params: {Bearer_Token: plain}}
`
	h = &handoffs{data: map[string]map[string][]byte{"again": {"bearer_token": []byte(bearerValue)}}}
	err := st.client(st.seeder).Run(context.Background(), mustParse(t, failing), h, true)
	if err == nil || !strings.Contains(err.Error(), `secret "fourth": create: 422 invalid_secret`) {
		t.Fatalf("%v", err)
	}
	if len(h.dropped) != 0 || h.data["again"] == nil {
		t.Fatalf("a hand-off a failed secret names is kept: %v", h.dropped)
	}
	if strings.Contains(err.Error(), bearerValue) {
		t.Fatal("a value in the error")
	}
	st.noValueLogged()
}

// TestSeedEmptyHandoff: a hand-off with no key is one not given yet - no secret of nothing, nor a drop.
func TestSeedEmptyHandoff(t *testing.T) {
	st := newStand(t)
	h := &handoffs{data: map[string]map[string][]byte{"ext-source": {}}}
	if err := st.client(st.seeder).Run(context.Background(), mustParse(t, sourceFile), h, true); err != nil {
		t.Fatal(err)
	}
	if s, _ := st.call(http.MethodGet, "/v1/secrets/ext_source/grants", st.admin, nil); s != http.StatusNotFound {
		t.Fatalf("a secret made from an empty hand-off: %d", s)
	}
	if len(h.dropped) != 0 || !strings.Contains(st.logs.String(), "holds no key") {
		t.Fatalf("dropped %v\n%s", h.dropped, st.logs)
	}
}

// TestSeedTypedKeyAbsent: a typed key one hand-off holds and another not is said, never fatal.
func TestSeedTypedKeyAbsent(t *testing.T) {
	st := newStand(t)
	h := &handoffs{data: map[string]map[string][]byte{"ext-source": {"bearer_token": []byte(bearerValue)}}}
	if err := st.client(st.seeder).Run(context.Background(), mustParse(t, sourceFile), h, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(st.logs.String(), "types names a key the hand-off does not hold") ||
		!strings.Contains(st.logs.String(), "key=extra_http_headers") {
		t.Fatalf("log:\n%s", st.logs)
	}
}

// TestSeedTokenFirst: a token that does not read fails at once, not after the wait.
func TestSeedTokenFirst(t *testing.T) {
	st := newStand(t)
	c := st.client(st.seeder)
	c.Token = TokenFile(filepath.Join(t.TempDir(), "absent"))
	c.Wait = time.Hour
	begun := time.Now()
	err := c.Run(context.Background(), mustParse(t, sourceFile), &handoffs{}, false)
	if err == nil || !strings.Contains(err.Error(), "the token file") || time.Since(begun) > 5*time.Second {
		t.Fatalf("%v after %s", err, time.Since(begun))
	}
}

// TestParseQuotesNoValue: a YAML error does not quote the value it could not take.
func TestParseQuotesNoValue(t *testing.T) {
	_, err := Parse([]byte("secrets: [{name: a, type: http, scope: s3cr3tvalue}]"))
	if err == nil || strings.Contains(err.Error(), "s3cr3t") {
		t.Fatalf("%v", err)
	}
	if _, err := Parse([]byte(`secrets: [{name: a, type: http, handoff: h, params: {x: 1}, types: {x: INTEGER}}]`)); err == nil ||
		!strings.Contains(err.Error(), `types names "x", a parameter of the file`) {
		t.Fatalf("%v", err)
	}
	for _, name := range []string{"trailing-", "trailing.", "-lead", "a..b", "UPPER", "under_score"} {
		if _, err := Parse([]byte("secrets: [{name: a, type: http, handoff: " + name + "}]")); err == nil {
			t.Errorf("handoff %q accepted", name)
		}
	}
}

// TestKubeErrorsHoldNoData: an API error is its status and reason, never its message (which may quote data).
func TestKubeErrorsHoldNoData(t *testing.T) {
	dyn := dynfake.NewSimpleDynamicClient(runtime.NewScheme())
	dyn.PrependReactor("get", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewInternalError(errors.New("data: " + bearerValue))
	})
	_, _, err := NewKube(dyn, "tresor").Get(context.Background(), "ext-source")
	if err == nil || strings.Contains(err.Error(), bearerValue) || !strings.Contains(err.Error(), "500") {
		t.Fatalf("%v", err)
	}
}

// TestKubeDropsWhatItRead: the drop carries the read Secret's uid and resourceVersion.
func TestKubeDropsWhatItRead(t *testing.T) {
	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1", "kind": "Secret",
		"metadata": map[string]any{"name": "ext-source", "namespace": "tresor", "uid": "u-1", "resourceVersion": "7"},
		"data":     map[string]any{"bearer_token": "eA=="},
	}}
	dyn := dynfake.NewSimpleDynamicClient(runtime.NewScheme(), obj)
	var got *metav1.Preconditions
	dyn.PrependReactor("delete", "secrets", func(a k8stesting.Action) (bool, runtime.Object, error) {
		got = a.(k8stesting.DeleteActionImpl).DeleteOptions.Preconditions
		return false, nil, nil
	})
	k := NewKube(dyn, "tresor")
	if _, ok, err := k.Get(context.Background(), "ext-source"); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if err := k.Delete(context.Background(), "ext-source"); err != nil {
		t.Fatal(err)
	}
	if got == nil || got.UID == nil || string(*got.UID) != "u-1" || got.ResourceVersion == nil || *got.ResourceVersion != "7" {
		t.Fatalf("preconditions: %+v", got)
	}
}
