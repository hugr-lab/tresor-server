package main

import (
	"context"
	"testing"

	"github.com/hugr-lab/tresor-server/internal/api"
	"github.com/hugr-lab/tresor-server/internal/config"
	"github.com/hugr-lab/tresor-server/internal/mint"
)

// spec 050: a login and a readiness check per client - the issuer's own and its sessions audience's
func TestExchangeAuthPerClient(t *testing.T) {
	file := func(id string) *config.ExchangeClient {
		return &config.ExchangeClient{ClientID: id, ClientAuth: "file", AssertionFile: "/nowhere/token"}
	}
	cfg := &config.Config{Issuers: []config.Issuer{
		{Issuer: "https://a.example", Exchange: file("own"), Sessions: &config.Sessions{Audience: "nodes", Exchange: file("nodes")}},
		{Issuer: "https://b.example", Sessions: &config.Sessions{Audience: "nodes", Exchange: file("nodes")}},
		{Issuer: "https://c.example", Sessions: &config.Sessions{Audience: "nodes"}},
	}}
	auths, checks, err := exchangeAuth(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range map[api.ExchangeKey]string{
		{Issuer: config.IssuerKey("https://a.example")}:                 "own",
		{Issuer: config.IssuerKey("https://a.example"), Sessions: true}: "nodes",
		{Issuer: config.IssuerKey("https://b.example"), Sessions: true}: "nodes",
	} {
		if a, ok := auths[k].(mint.AssertionAuth); !ok || a.ID != want {
			t.Errorf("%+v logs in as %q, not %q", k, a.ID, want)
		}
	}
	names := map[string]bool{}
	for _, c := range checks {
		names[c.Name] = true
		if !c.Soft() || c.Run(context.Background()) == nil {
			t.Errorf("%s: degraded when its assertion cannot be made", c.Name)
		}
	}
	if len(auths) != 3 || len(checks) != 3 || !names["exchange https://a.example"] || !names["sessions exchange https://a.example"] ||
		!names["sessions exchange https://b.example"] {
		t.Fatalf("%d logins, checks %v", len(auths), names)
	}
}
