package config

import (
	"slices"
	"strings"
	"testing"
)

// the keys an unwrap may use (spec 039): allow[].keys of an azkv source, prefixes of a key's name; another kind's
// source has none; "key" names no source (the key record's, mint+unwrap://key/); the service's own keys listed, never
// an unwrap's
func TestUnwrapKeys(t *testing.T) {
	base := strings.Replace(good, "state: {kind: memory}", "state: {kind: sqlite, path: /data/t.db}", 1) +
		"keys: {kind: azurekeyvault, key: 'https://corp-kv.vault.azure.net/keys/tresor-kek'}\n" +
		"azure: {identity: managed}\n"
	doc := base + "material:\n  azkv: {allow: [{vault: corp-kv, prefixes: [lake-], keys: [sql-backup]}]}\n" +
		"  sources: [{name: partner, kind: azkv, allow: [{vault: partner-kv, keys: [restore-]}]}]\n"
	cfg, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Material.AzKV.Allow[0].Keys[0] != "sql-backup" {
		t.Fatalf("keys: %+v", cfg.Material.AzKV.Allow)
	}
	if s, _ := cfg.Source("partner"); len(s.AzKV.Allow) != 1 || s.AzKV.Allow[0].Keys[0] != "restore-" {
		t.Fatalf("a named source's keys: %+v", s.AzKV)
	}
	if keys := cfg.ServiceKeys(); !slices.Equal(keys, []string{"https://corp-kv.vault.azure.net/keys/tresor-kek"}) {
		t.Fatalf("the service's own keys: %v", keys)
	}
	for name, d := range map[string]string{
		"a key prefix with a slash": strings.Replace(doc, "keys: [sql-backup]", "keys: ['sql/backup']", 1),
		"an empty key prefix":       strings.Replace(doc, "keys: [sql-backup]", "keys: ['']", 1),
		"keys in a vault source": base + "vault: {address: 'https://bao.example', auth: {method: kubernetes, role: t}}\n" +
			"material: {sources: [{name: bao2, kind: vault, allow: [{mount: kv, keys: [x]}]}]}\n",
		"a source named key": base + "material: {sources: [{name: key, kind: azkv, allow: [{vault: kv1, keys: [x]}]}]}\n",
	} {
		if _, err := Parse([]byte(d)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
