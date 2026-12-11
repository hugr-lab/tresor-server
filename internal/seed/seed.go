// Package seed writes the secrets an installer seeds at a deploy (spec 044). It is a client of the service's own
// API, as DuckDB or the console are: it holds no KEK and opens no state, so every write passes the policy and
// lands in the audit as the identity it runs with.
//
// For each secret of the file, in order:
//   - the hand-off (a Kubernetes Secret, or a directory of files) gives its secret parameters; one that is absent
//     is skipped, and the run goes on;
//   - PUT with If-None-Match: * creates the secret, and 412 leaves one that exists as it is: rotation is tresor's;
//   - once the secret exists, its grants with a seed: id are what the file lists - put again, and dropped when the
//     file no longer lists them; grants made by hand are not touched;
//   - with deleteHandoffs, the hand-off is dropped once the secret exists.
//
// Nothing here logs or returns a parameter's value: errors name the secret, the key and the status.
package seed

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// GrantPrefix marks the grants a seed owns: the ones it puts, and the only ones it drops.
const GrantPrefix = "seed:"

// pollEvery is how often a service still starting is asked again.
var pollEvery = 2 * time.Second

// File is what an installer seeds: the chart renders it from its values (seed.secrets).
type File struct {
	Secrets []Secret `yaml:"secrets"`
}

// Secret is one seeded secret. Its plain parameters are the file's; its secret ones, the hand-off's.
type Secret struct {
	Name     string         `yaml:"name"`
	Type     string         `yaml:"type"`
	Provider string         `yaml:"provider"`
	Scope    []string       `yaml:"scope"`
	Params   map[string]any `yaml:"params"`
	Comment  *string        `yaml:"comment"`
	// Handoff names where the secret parameters are: a Kubernetes Secret, or a directory, whose keys are
	// parameters. Empty: the secret has plain parameters only.
	Handoff string `yaml:"handoff"`
	// Types gives a hand-off key's DuckDB type (MAP(VARCHAR, VARCHAR), INTEGER, ...): its value is then that
	// type's JSON, sent as the protocol's {type, value}. A key without one is text, a VARCHAR.
	Types map[string]string `yaml:"types"`
	// RedactKeys are redacted besides every key of the hand-off.
	RedactKeys []string `yaml:"redactKeys"`
	// Grants are the roles and groups given use: role:<name> or group:<name>.
	Grants []string `yaml:"grants"`
}

// Parse reads a seed file and checks it before any request: a seed that would fail halfway fails first.
func Parse(raw []byte) (*File, error) {
	var f File
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("the seed file: %w", err)
	}
	seen := map[string]bool{}
	for i, s := range f.Secrets {
		where := fmt.Sprintf("secrets[%d]", i)
		if s.Name == "" {
			return nil, fmt.Errorf("%s: name is empty", where)
		}
		where = fmt.Sprintf("secret %q", s.Name)
		if seen[s.Name] {
			return nil, fmt.Errorf("%s: listed twice", where)
		}
		seen[s.Name] = true
		if s.Type == "" {
			return nil, fmt.Errorf("%s: type is empty", where)
		}
		if s.Handoff != "" && !validHandoff(s.Handoff) {
			return nil, fmt.Errorf("%s: handoff %q is not a Kubernetes Secret's name", where, s.Handoff)
		}
		if s.Handoff == "" && len(s.Types) > 0 {
			return nil, fmt.Errorf("%s: types names hand-off keys, and there is no handoff", where)
		}
		for k, t := range s.Types {
			if strings.TrimSpace(t) == "" {
				return nil, fmt.Errorf("%s: types gives key %q no type", where, k)
			}
		}
		for _, g := range s.Grants {
			// a grant gives use to a role or a group (tresor specs/009): the service refuses anything else
			role, isRole := strings.CutPrefix(g, "role:")
			group, isGroup := strings.CutPrefix(g, "group:")
			if !(isRole && role != "") && !(isGroup && group != "") {
				return nil, fmt.Errorf("%s: grant %q names neither a role: nor a group:", where, g)
			}
		}
	}
	return &f, nil
}

// validHandoff: a Kubernetes Secret's name (a DNS subdomain), which is a safe directory name too.
func validHandoff(name string) bool {
	if len(name) > 253 || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "-") {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.') {
			return false
		}
	}
	return !strings.Contains(name, "..")
}

// Handoffs is where the secret parameters are handed over.
type Handoffs interface {
	// Get gives a hand-off's keys; ok is false when it is absent.
	Get(ctx context.Context, name string) (data map[string][]byte, ok bool, err error)
	// Delete drops a hand-off; one already gone is no error.
	Delete(ctx context.Context, name string) error
}

// Client is the seed's side of the service's API.
type Client struct {
	// Base is the service's URL, with its base path.
	Base string
	// Token gives the bearer token, read at each request: a projected token is renewed on disk.
	Token func() (string, error)
	HTTP  *http.Client
	Log   *slog.Logger
	// Wait is how long the service may take to answer at the start (it may still be starting).
	Wait time.Duration
}

// TokenFile reads a bearer token from a file at each call.
func TokenFile(path string) func() (string, error) {
	return func() (string, error) {
		raw, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("the token file: %w", err)
		}
		token := strings.TrimSpace(string(raw))
		if token == "" {
			return "", errors.New("the token file is empty")
		}
		return token, nil
	}
}

// HTTPClient trusts caFile's certificates besides the system's when caFile is set.
func HTTPClient(caFile string) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("the CA file: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("the CA file holds no PEM certificate")
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &http.Client{Transport: transport, Timeout: 30 * time.Second}, nil
}

// Run seeds every secret of f. A failed secret does not stop the others; the errors are returned together.
func (c *Client) Run(ctx context.Context, f *File, handoffs Handoffs, deleteHandoffs bool) error {
	if err := c.ready(ctx); err != nil {
		return err
	}
	var errs []error
	for _, s := range f.Secrets {
		if err := c.seed(ctx, s, handoffs, deleteHandoffs); err != nil {
			errs = append(errs, fmt.Errorf("secret %q: %w", s.Name, err))
		}
	}
	return errors.Join(errs...)
}

// ready waits for the service to answer whoami, and checks the seed is an administrator of every secret: only
// one grants.
func (c *Client) ready(ctx context.Context) error {
	deadline := time.Now().Add(c.Wait)
	for {
		status, body, err := c.do(ctx, http.MethodGet, "/v1/whoami", nil, nil)
		switch {
		case err == nil && status == http.StatusOK:
			var who struct {
				Permissions struct {
					Create any `json:"create"`
				} `json:"permissions"`
			}
			if err := json.Unmarshal(body, &who); err != nil {
				return fmt.Errorf("whoami: %w", err)
			}
			if who.Permissions.Create != true {
				return errors.New("the seed's identity is not an administrator of every secret (policy.admins): " +
					"only one creates any type and grants")
			}
			return nil
		case err == nil && !retryable(status):
			return fmt.Errorf("whoami: %s", problemOf(status, body))
		}
		if time.Now().After(deadline) {
			if err != nil {
				return fmt.Errorf("the service did not answer in %s: %w", c.Wait, err)
			}
			return fmt.Errorf("the service did not answer in %s: %s", c.Wait, problemOf(status, body))
		}
		c.Log.Info("seed: waiting for the service")
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(pollEvery):
		}
	}
}

func retryable(status int) bool {
	return status == http.StatusBadGateway || status == http.StatusServiceUnavailable ||
		status == http.StatusGatewayTimeout || status == http.StatusTooManyRequests
}

func (c *Client) seed(ctx context.Context, s Secret, handoffs Handoffs, deleteHandoffs bool) error {
	path := "/v1/secrets/" + url.PathEscape(s.Name)
	given, handedOver := true, false
	var data map[string][]byte
	if s.Handoff != "" {
		var err error
		if data, given, err = handoffs.Get(ctx, s.Handoff); err != nil {
			return fmt.Errorf("hand-off %q: %w", s.Handoff, err)
		}
		handedOver = given
	}
	if given {
		body, err := secretBody(s, data)
		if err != nil {
			return err
		}
		status, reply, err := c.do(ctx, http.MethodPut, path, body, map[string]string{"If-None-Match": "*"})
		switch {
		case err != nil:
			return err
		case status == http.StatusCreated:
			c.Log.Info("seed: created", "secret", s.Name)
		case status == http.StatusPreconditionFailed:
			c.Log.Info("seed: exists, left as it is", "secret", s.Name)
		default:
			return fmt.Errorf("create: %s", problemOf(status, reply))
		}
	}
	// the grants, once the secret exists: created now, or before (a hand-off dropped after its first seed)
	status, reply, err := c.do(ctx, http.MethodGet, path+"/grants", nil, nil)
	switch {
	case err != nil:
		return err
	case status == http.StatusNotFound && !given:
		c.Log.Info("seed: its hand-off is not given yet: skipped", "secret", s.Name, "handoff", s.Handoff)
		return nil
	case status != http.StatusOK:
		return fmt.Errorf("grants: %s", problemOf(status, reply))
	}
	var grants []struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(reply, &grants); err != nil {
		return fmt.Errorf("grants: %w", err)
	}
	want := map[string]string{}
	for _, principal := range s.Grants {
		want[GrantPrefix+principal] = principal
	}
	for _, g := range grants {
		if _, keep := want[g.ID]; keep || !strings.HasPrefix(g.ID, GrantPrefix) {
			continue
		}
		status, reply, err := c.do(ctx, http.MethodDelete, path+"/grants/"+url.PathEscape(g.ID), nil, nil)
		if err != nil {
			return err
		}
		if status != http.StatusNoContent && status != http.StatusNotFound {
			return fmt.Errorf("drop grant %q: %s", g.ID, problemOf(status, reply))
		}
		c.Log.Info("seed: grant dropped", "secret", s.Name, "grant", g.ID)
	}
	for _, principal := range s.Grants {
		id := GrantPrefix + principal
		body, _ := json.Marshal(map[string]any{"principal": principal, "verbs": []string{"use"}})
		status, reply, err := c.do(ctx, http.MethodPut, path+"/grants/"+url.PathEscape(id), body, nil)
		if err != nil {
			return err
		}
		if status != http.StatusOK && status != http.StatusCreated {
			return fmt.Errorf("grant %q: %s", id, problemOf(status, reply))
		}
	}
	if len(s.Grants) > 0 {
		c.Log.Info("seed: grants applied", "secret", s.Name, "grants", len(s.Grants))
	}
	if deleteHandoffs && handedOver {
		if err := handoffs.Delete(ctx, s.Handoff); err != nil {
			return fmt.Errorf("drop hand-off %q: %w", s.Handoff, err)
		}
		c.Log.Info("seed: hand-off dropped", "secret", s.Name, "handoff", s.Handoff)
	}
	return nil
}

// secretBody is the PUT's {type, provider, scope, params, redact_keys, comment}: the file's parameters (the
// protocol's form: text, or {type, value}) and the hand-off's, each of the latter redacted. A key in both is an
// error, never a silent choice.
func secretBody(s Secret, data map[string][]byte) ([]byte, error) {
	params := make(map[string]any, len(s.Params)+len(data))
	for k, v := range s.Params {
		params[k] = v
	}
	redact := slices.Clone(s.RedactKeys)
	for k, v := range data {
		if _, both := params[k]; both {
			return nil, fmt.Errorf("parameter %q is given in the seed file and in the hand-off", k)
		}
		if t, typed := s.Types[k]; typed {
			if !json.Valid(v) {
				return nil, fmt.Errorf("hand-off key %q is typed %s and its value is not JSON", k, t)
			}
			params[k] = map[string]any{"type": t, "value": json.RawMessage(v)}
		} else {
			if !utf8.Valid(v) {
				return nil, fmt.Errorf("hand-off key %q is not UTF-8 text", k)
			}
			params[k] = string(v)
		}
		if !slices.Contains(redact, k) {
			redact = append(redact, k)
		}
	}
	slices.Sort(redact)
	body := map[string]any{"type": s.Type, "params": params}
	if s.Provider != "" {
		body["provider"] = s.Provider
	}
	if len(s.Scope) > 0 {
		body["scope"] = s.Scope
	}
	if len(redact) > 0 {
		body["redact_keys"] = redact
	}
	if s.Comment != nil {
		body["comment"] = *s.Comment
	}
	return json.Marshal(body)
}

// do sends one request with the bearer token, and reads the answer (at most 1 MiB).
func (c *Client) do(ctx context.Context, method, path string, body []byte, header map[string]string) (int, []byte, error) {
	token, err := c.Token()
	if err != nil {
		return 0, nil, err
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(c.Base, "/")+path, rd)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	reply, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, nil, fmt.Errorf("%s %s: %w", method, path, err)
	}
	return resp.StatusCode, reply, nil
}

// problemOf names a refusal by its status and the problem's type and detail (the service's details never hold a
// value).
func problemOf(status int, body []byte) string {
	var p struct {
		Type   string `json:"type"`
		Detail string `json:"detail"`
	}
	_ = json.Unmarshal(body, &p)
	out := fmt.Sprintf("%d", status)
	if p.Type != "" {
		out += " " + p.Type
	}
	if p.Detail != "" {
		out += ": " + p.Detail
	}
	return out
}
