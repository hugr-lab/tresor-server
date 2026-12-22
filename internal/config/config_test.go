package config

import (
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

const good = `
listen: 127.0.0.1:8443
public_url: http://127.0.0.1:8443
state: {kind: memory}
issuers:
  - issuer: http://127.0.0.1:18080/realms/tresor/
    audience: duckdb-secrets
policy:
  admins: [role:secrets_admin]
  actors:
    - {principal: client:node, verbs: [use]}
`

func TestGood(t *testing.T) {
	cfg, err := Parse([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Issuers[0].Issuer != "http://127.0.0.1:18080/realms/tresor/" || IssuerKey(cfg.Issuers[0].Issuer) != "http://127.0.0.1:18080/realms/tresor" {
		t.Fatal("the issuer is kept verbatim (RFC 8414 compares exactly); only its lookup key is normalised")
	}
	// spec 031: an actor by role, from one of the issuers
	if _, err := Parse([]byte(strings.Replace(good, "{principal: client:node, verbs: [use]}",
		"{principal: role:query_node, issuer: http://127.0.0.1:18080/realms/tresor, verbs: [use]}", 1))); err != nil {
		t.Fatalf("an actor by role: %v", err)
	}
	if len(cfg.Issuers[0].Algorithms) != 2 {
		t.Fatal("algorithms default to RS256, ES256")
	}
}

func TestRefused(t *testing.T) {
	cases := map[string]string{
		"plain http off loopback": strings.Replace(good, "listen: 127.0.0.1:8443", "listen: 0.0.0.0:8443", 1),
		"public http off loopback": strings.Replace(good, "public_url: http://127.0.0.1:8443",
			"public_url: http://secrets.corp", 1),
		"an unknown key": good + "\nextra: 1\n",
		"a symmetric algorithm": strings.Replace(good, "audience: duckdb-secrets",
			"audience: duckdb-secrets\n    algorithms: [HS256]", 1),
		"no audience":                  strings.Replace(good, "    audience: duckdb-secrets\n", "", 1),
		"a bad principal":              strings.Replace(good, "role:secrets_admin", "secrets_admin", 1),
		"the reference server's store": good + "store: {path: x.enc}\n",
		"an empty store":               good + "store:\n",
		"no state":                     strings.Replace(good, "state: {kind: memory}\n", "", 1),
		"an unknown state kind":        strings.Replace(good, "kind: memory", "kind: etcd", 1),
		"an actor with no verbs":       strings.Replace(good, "verbs: [use]", "verbs: []", 1),
		"an actor's unknown verb":      strings.Replace(good, "verbs: [use]", "verbs: [use, fly]", 1),
		"the old create policy":        good + "  create:\n    - {principal: role:analysts, names: [\"*\"]}\n",
		"a group as an actor":          strings.Replace(good, "client:node", "group:nodes", 1),
		"an actor by role, no issuer":  strings.Replace(good, "client:node", "role:query_node", 1),
		"an actor by role, an unknown issuer": strings.Replace(good, "{principal: client:node, verbs: [use]}",
			"{principal: role:query_node, issuer: https://elsewhere.example, verbs: [use]}", 1),
		"a role rule with a bad pattern": strings.Replace(good, "audience: duckdb-secrets", "audience: duckdb-secrets\n    role_rules: [{subject: '[', roles: [nodes]}]", 1),
		"a role rule with no roles":      strings.Replace(good, "audience: duckdb-secrets", "audience: duckdb-secrets\n    role_rules: [{subject: 'spiffe://corp/*', roles: []}]", 1),
		"a role rule's prefixed role":    strings.Replace(good, "audience: duckdb-secrets", "audience: duckdb-secrets\n    role_rules: [{subject: 'spiffe://corp/*', roles: ['role:nodes']}]", 1),
		"no issuers":                     "listen: 127.0.0.1:1\npublic_url: http://127.0.0.1:1\nstate: {kind: memory}\n",
	}
	for name, doc := range cases {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCreateGone(t *testing.T) {
	_, err := Parse([]byte(good + "  create:\n    - {principal: role:analysts, names: [\"*\"]}\n"))
	if err == nil || !strings.Contains(err.Error(), "policy.create is gone") {
		t.Fatalf("a config with policy.create: %v", err)
	}
}

func TestExchangeClient(t *testing.T) {
	with := strings.Replace(good, "audience: duckdb-secrets",
		"audience: duckdb-secrets\n    exchange: {client_id: duckdb-secrets, client_secret_env: TRESOR_TEST_EX}", 1)
	t.Setenv("TRESOR_TEST_EX", "")
	if _, err := Parse([]byte(with)); err == nil || !strings.Contains(err.Error(), "TRESOR_TEST_EX is empty") {
		t.Fatalf("an empty secret env: %v", err)
	}
	t.Setenv("TRESOR_TEST_EX", "s3cr3t")
	cfg, err := Parse([]byte(with))
	if err != nil || cfg.Issuers[0].Exchange.ClientSecret != "s3cr3t" {
		t.Fatalf("the secret from the env: %v", err)
	}
	if _, err := Parse([]byte(strings.Replace(with, "client_id: duckdb-secrets, ", "", 1))); err == nil {
		t.Fatal("an exchange without client_id")
	}
	if _, err := Parse([]byte(strings.Replace(with, "client_secret_env: TRESOR_TEST_EX", "client_secret: x", 1))); err == nil {
		t.Fatal("a client secret in the file")
	}
}

// a store on disk needs a KEK: material is sealed at rest (spec 002)
func TestStateAndKeys(t *testing.T) {
	sqlite := strings.Replace(good, "state: {kind: memory}", "state: {kind: sqlite, path: /data/tresor.db}", 1)
	withKeys := sqlite + "keys: {kind: local, key_env: TRESOR_TEST_KEK, data_key_max_age: 720h, cache_ttl: 1m}\n"
	cfg, err := Parse([]byte(withKeys))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Keys.DataKeyMaxAge != 720*time.Hour || cfg.Keys.CacheTTL != time.Minute {
		t.Fatalf("durations: %+v", cfg.Keys)
	}
	for name, doc := range map[string]string{
		"sqlite without keys":     sqlite,
		"sqlite without a path":   strings.Replace(withKeys, ", path: /data/tresor.db", "", 1),
		"a key from env and file": strings.Replace(withKeys, "key_env: TRESOR_TEST_KEK", "key_env: A, key_file: /k", 1),
		"no key source":           strings.Replace(withKeys, "key_env: TRESOR_TEST_KEK, ", "", 1),
		"an unknown key kind":     strings.Replace(withKeys, "kind: local", "kind: hsm", 1),
		"a KEK in a setting's variable": strings.Replace(withKeys, "key_env: TRESOR_TEST_KEK",
			"key_env: TRESOR_LISTEN", 1),
		"a negative duration": strings.Replace(withKeys, "cache_ttl: 1m", "cache_ttl: -1m", 1),
		"a vault key with no identity": strings.Replace(withKeys, "keys: {kind: local, key_env: TRESOR_TEST_KEK,",
			"keys: {kind: azurekeyvault, key: 'https://kv.vault.azure.net/keys/k',", 1),
		"a vault key and a key_env": strings.Replace(withKeys, "keys: {kind: local,", "azure: {identity: default}\nkeys: {kind: azurekeyvault, key: 'https://kv.vault.azure.net/keys/k',", 1),
		"a vault key over http": strings.Replace(withKeys, "keys: {kind: local, key_env: TRESOR_TEST_KEK,",
			"azure: {identity: default}\nkeys: {kind: azurekeyvault, key: 'http://kv/keys/k',", 1),
		"a client id for the default credential": strings.Replace(withKeys, "keys: {kind: local, key_env: TRESOR_TEST_KEK,",
			"azure: {identity: default, client_id: x}\nkeys: {kind: azurekeyvault, key: 'https://kv.vault.azure.net/keys/k',", 1),
		"an unknown identity": withKeys + "azure: {identity: secret}\n",
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestKeyVaultConfig(t *testing.T) {
	doc := strings.Replace(good, "state: {kind: memory}", "state: {kind: sqlite, path: /data/t.db}", 1) +
		"keys: {kind: azurekeyvault, key: 'https://corp-kv.vault.azure.net/keys/tresor-kek'}\n" +
		"azure: {identity: managed, client_id: 00000000-0000-0000-0000-000000000001}\n"
	cfg, err := Parse([]byte(doc))
	if err != nil || cfg.Keys.Key != "https://corp-kv.vault.azure.net/keys/tresor-kek" || cfg.Azure.Identity != "managed" {
		t.Fatalf("%v %+v", err, cfg)
	}
}

func TestDatabaseServer(t *testing.T) {
	base := strings.Replace(good, "state: {kind: memory}", "state: {kind: postgres, dsn: 'host=db user=tresor dbname=tresor', auth: password, password_env: TRESOR_TEST_DB_PW}", 1) +
		"keys: {kind: local, key_env: TRESOR_TEST_KEK}\n"
	if _, err := Parse([]byte(base)); err != nil {
		t.Fatal(err)
	}
	entra := strings.Replace(base, "auth: password, password_env: TRESOR_TEST_DB_PW", "auth: entra", 1) + "azure: {identity: managed}\n"
	if _, err := Parse([]byte(entra)); err != nil {
		t.Fatal(err)
	}
	if _, err := Parse([]byte(strings.Replace(base, "password_env: TRESOR_TEST_DB_PW", "password_ref: 'ref+k8s://db/pg/password'", 1) +
		"material: {k8s: {allow: [{namespace: db, prefixes: [duckdb-]}, {namespace: data}]}}\n")); err != nil {
		t.Fatalf("a password from a Kubernetes Secret, outside the allowlist: %v", err)
	}
	for name, doc := range map[string]string{
		"no dsn":                  strings.Replace(base, "dsn: 'host=db user=tresor dbname=tresor', ", "", 1),
		"a password in the dsn":   strings.Replace(base, "dbname=tresor'", "dbname=tresor password=x'", 1),
		"no auth":                 strings.Replace(base, "auth: password, password_env: TRESOR_TEST_DB_PW", "", 1),
		"entra with no identity":  strings.Replace(base, "auth: password, password_env: TRESOR_TEST_DB_PW", "auth: entra", 1),
		"a password from nowhere": strings.Replace(base, ", password_env: TRESOR_TEST_DB_PW", "", 1),
		"a password in a setting's variable": strings.Replace(base, "password_env: TRESOR_TEST_DB_PW",
			"password_env: TRESOR_LISTEN", 1),
		"a dsn for sqlite": strings.Replace(good, "state: {kind: memory}", "state: {kind: sqlite, path: /t.db, dsn: x}", 1) +
			"keys: {kind: local, key_env: TRESOR_TEST_KEK}\n",
		"no KEK": strings.Replace(base, "keys: {kind: local, key_env: TRESOR_TEST_KEK}\n", "", 1),
		"a password from two places": strings.Replace(base, "password_env: TRESOR_TEST_DB_PW",
			"password_env: TRESOR_TEST_DB_PW, password_ref: 'ref+k8s://db/pg/password'", 1),
		"a password_ref not a reference": strings.Replace(base, "password_env: TRESOR_TEST_DB_PW", "password_ref: hunter2", 1),
		"a password_ref of Key Vault with no identity": strings.Replace(base, "password_env: TRESOR_TEST_DB_PW",
			"password_ref: 'ref+azkv://kv/pg-password'", 1),
		"a password_ref an administrator could read": strings.Replace(base, "password_env: TRESOR_TEST_DB_PW",
			"password_ref: 'ref+k8s://db/duckdb-pg/password'", 1) + "material: {k8s: {allow: [{namespace: db, prefixes: [duckdb-]}]}}\n",
		"a password_ref in an allowed vault": strings.Replace(base, "password_env: TRESOR_TEST_DB_PW",
			"password_ref: 'ref+azkv://KV1/PG-password'", 1) + "azure: {identity: managed}\nmaterial: {azkv: {allow: [{vault: kv1}]}}\n",
		"entra and a password_ref": strings.Replace(entra, "auth: entra", "auth: entra, password_ref: 'ref+k8s://db/pg/password'", 1),
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDSNHasPassword(t *testing.T) {
	for dsn, want := range map[string]bool{
		"postgres://u:secret@h/db":                      true,
		"postgres://u@h/db?password=secret":             true,
		"host=h user=u password=secret dbname=db":       true,
		"host=h user=u password = secret":               true,
		"sqlserver://h?database=db;Pwd=x":               true,
		"postgres://u@h/passwords_db?sslmode=disable":   false,
		"host=h user=password_reader dbname=passwords":  false,
		"host=h user=u dbname=db sslmode=verify-full":   false,
		"sqlserver://h?database=password_vault&fedauth": false,
	} {
		if got := DSNHasPassword(dsn); got != want {
			t.Errorf("%s: %v", dsn, got)
		}
	}
}

func TestMaterialConfig(t *testing.T) {
	base := good + "azure: {identity: default}\nmaterial: {azkv: {allow: [{vault: corp-vault, prefixes: [lake-]}]}}\n"
	if _, err := Parse([]byte(base)); err != nil {
		t.Fatal(err)
	}
	for name, doc := range map[string]string{
		"a suffix to another host": strings.Replace(base, "allow:", "dns_suffix: '.vault.azure.net@evil.example', allow:", 1),
		"a suffix with no dot":     strings.Replace(base, "allow:", "dns_suffix: vault.azure.net, allow:", 1),
		"a cache over 5 minutes":   strings.Replace(base, "allow:", "cache_ttl: 10m, allow:", 1),
		"a vault's name":           strings.Replace(base, "vault: corp-vault", "vault: corp.vault.azure.net", 1),
		"no identity":              strings.Replace(base, "azure: {identity: default}\n", "", 1),
		"no vault listed":          strings.Replace(base, "allow: [{vault: corp-vault, prefixes: [lake-]}]", "cache_ttl: 1m", 1),
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Parse([]byte(strings.Replace(base, "allow:", "dns_suffix: .vault.usgovcloudapi.net, cache_ttl: 5m, allow:", 1))); err != nil {
		t.Fatalf("a sovereign cloud's suffix, a 5-minute cache: %v", err)
	}
}

// TLS ending at the platform's ingress (Container Apps): plain http on any address, public_url https
func TestTLSOffload(t *testing.T) {
	doc := strings.Replace(strings.Replace(good, "listen: 127.0.0.1:8443", "listen: 0.0.0.0:8080", 1),
		"public_url: http://127.0.0.1:8443", "public_url: https://secrets.corp.example", 1) + "tls: {offload: true}\n"
	if _, err := Parse([]byte(doc)); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]string{
		"no offload":           strings.Replace(doc, "tls: {offload: true}\n", "", 1),
		"http behind it":       strings.Replace(doc, "https://secrets.corp.example", "http://secrets.corp.example", 1),
		"a cert and offloaded": strings.Replace(doc, "tls: {offload: true}", "tls: {offload: true, cert: c, key: k}", 1),
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestKubernetesState(t *testing.T) {
	keys := "keys: {kind: local, key_file: /run/secrets/kek}\n"
	kube := strings.Replace(good, "state: {kind: memory}", "state: {kind: kubernetes, namespace: tresor, instance: prod}", 1) + keys
	cfg, err := Parse([]byte(kube))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.State.Namespace != "tresor" || cfg.State.Instance != "prod" {
		t.Fatalf("state: %+v", cfg.State)
	}
	if _, err := Parse([]byte(strings.Replace(kube, ", namespace: tresor, instance: prod", "", 1))); err != nil {
		t.Fatalf("in a pod, the namespace is the pod's: %v", err)
	}
	for name, doc := range map[string]string{
		"no keys":               strings.Replace(kube, keys, "", 1),
		"a namespace no label":  strings.Replace(kube, "namespace: tresor", "namespace: Tresor_1", 1),
		"a namespace on sqlite": strings.Replace(good, "state: {kind: memory}", "state: {kind: sqlite, path: /d, namespace: x}", 1) + keys,
		"a dsn":                 strings.Replace(kube, "instance: prod", "dsn: 'postgres://u@h/d'", 1),
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestMaterialK8s(t *testing.T) {
	doc := good + "material: {k8s: {allow: [{namespace: data-team, prefixes: [duckdb-]}, {namespace: open}]}}\n"
	cfg, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if a := cfg.Material.K8s.Allow; len(a) != 2 || a[0].Namespace != "data-team" || a[0].Prefixes[0] != "duckdb-" {
		t.Fatalf("material.k8s: %+v", cfg.Material.K8s)
	}
	if _, err := Parse([]byte(strings.Replace(doc, "namespace: data-team", "namespace: Data_Team", 1))); err == nil {
		t.Fatal("a namespace that is no DNS label")
	}
}

func TestWorkloadIdentity(t *testing.T) {
	doc := strings.Replace(good, "state: {kind: memory}", "state: {kind: kubernetes}", 1) +
		"keys: {kind: azurekeyvault, key: 'https://kv.vault.azure.net/keys/k'}\nazure: {identity: workload}\n"
	if _, err := Parse([]byte(doc)); err != nil {
		t.Fatal(err)
	}
	if _, err := Parse([]byte(strings.Replace(doc, "identity: workload", "identity: workload, client_id: x", 1))); err != nil {
		t.Fatalf("workload with a client id: %v", err)
	}
}

func TestExchangeClientAuth(t *testing.T) {
	issuer := func(exchange string) string {
		return strings.Replace(good, "audience: duckdb-secrets\n", "audience: duckdb-secrets\n    exchange: "+exchange+"\n", 1)
	}
	bao := "vault: {address: 'https://bao.example:8200', auth: {method: kubernetes, role: tresor}}\n"
	for name, doc := range map[string]string{
		"azure (managed)":    issuer("{client_id: app, client_auth: azure}") + "azure: {identity: managed}\n",
		"file":               issuer("{client_id: app, client_auth: file, assertion_file: /var/run/secrets/tokens/idp}"),
		"key_file (ZITADEL)": issuer("{client_auth: key_file, key_file: /etc/tresor/zitadel.json}"),
		"key_file, PEM":      issuer("{client_id: app, client_auth: key_file, key_file: /k.pem, kid: k1, assertion_audience: token_endpoint}"),
		"keyvault":           issuer("{client_id: app, client_auth: keyvault, key: 'https://kv.vault.azure.net/keys/sign', kid: x5t}") + "azure: {identity: workload}\n",
		"vault":              issuer("{client_id: app, client_auth: vault, key: transit/zitadel, kid: '2861'}") + bao,
	} {
		if _, err := Parse([]byte(doc)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, doc := range map[string]string{
		"an unknown kind":              issuer("{client_id: app, client_auth: magic}"),
		"azure with no identity":       issuer("{client_id: app, client_auth: azure}"),
		"azure with default":           issuer("{client_id: app, client_auth: azure}") + "azure: {identity: default}\n",
		"file with no file":            issuer("{client_id: app, client_auth: file}"),
		"a secret beside an assertion": issuer("{client_id: app, client_auth: file, assertion_file: /t, client_secret_env: X}"),
		"keyvault with no kid":         issuer("{client_id: app, client_auth: keyvault, key: 'https://kv.vault.azure.net/keys/sign'}") + "azure: {identity: managed}\n",
		"a key for key_file":           issuer("{client_id: app, client_auth: key_file, key_file: /k, key: 'https://kv/keys/x'}"),
		"an odd audience":              issuer("{client_id: app, client_auth: key_file, key_file: /k, assertion_audience: everyone}"),
		"secret with no variable":      issuer("{client_id: app}"),
		"no client_id for file":        issuer("{client_auth: file, assertion_file: /t}"),
		"vault with no vault":          issuer("{client_id: app, client_auth: vault, key: transit/zitadel, kid: k}"),
		"vault with no kid":            issuer("{client_id: app, client_auth: vault, key: transit/zitadel}") + bao,
		"vault with no mount":          issuer("{client_id: app, client_auth: vault, key: zitadel, kid: k}") + bao,
		"vault with a dot key":         issuer("{client_id: app, client_auth: vault, key: transit/.., kid: k}") + bao,
		"vault with a nested mount":    issuer("{client_id: app, client_auth: vault, key: team/transit/k, kid: k}") + bao,
		"vault with a deep key":        issuer("{client_id: app, client_auth: vault, key: transit/a/b, kid: k}") + bao,
		"vault with a key_file":        issuer("{client_id: app, client_auth: vault, key: transit/z, kid: k, key_file: /k}") + bao,
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestVaultConfig(t *testing.T) {
	base := strings.Replace(good, "state: {kind: memory}", "state: {kind: sqlite, path: /d/t.db}", 1)
	vaultKEK := base + "keys: {kind: vault, key: tresor-kek}\nvault: {address: 'https://bao.example:8200', auth: {method: kubernetes, role: tresor}}\n"
	cfg, err := Parse([]byte(vaultKEK))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Keys.Mount != "transit" || cfg.Vault.Auth.Role != "tresor" {
		t.Fatalf("%+v %+v", cfg.Keys, cfg.Vault)
	}
	for name, doc := range map[string]string{
		"jwt":        strings.Replace(vaultKEK, "method: kubernetes, role: tresor", "method: jwt, role: tresor, jwt_file: /var/run/tresor/vault-token/token", 1),
		"token_file": strings.Replace(vaultKEK, "method: kubernetes, role: tresor", "method: token_file, token_file: /vault/secrets/token", 1),
	} {
		if _, err := Parse([]byte(doc)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, doc := range map[string]string{
		"a vault KEK with no vault":  base + "keys: {kind: vault, key: k}\n",
		"a key with a slash":         strings.Replace(vaultKEK, "key: tresor-kek", "key: transit/tresor-kek", 1),
		"jwt with no file":           strings.Replace(vaultKEK, "method: kubernetes", "method: jwt", 1),
		"approle":                    strings.Replace(vaultKEK, "method: kubernetes", "method: approle", 1),
		"token_file with a role":     strings.Replace(vaultKEK, "method: kubernetes, role: tresor", "method: token_file, token_file: /t, role: x", 1),
		"a mount for a local KEK":    base + "keys: {kind: local, key_env: TRESOR_TEST_KEK, mount: transit}\n",
		"vault settings, no address": base + "keys: {kind: local, key_env: TRESOR_TEST_KEK}\nvault: {namespace: x}\n",
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestMaterialVault(t *testing.T) {
	vaultCfg := "vault: {address: 'https://bao.example', auth: {method: kubernetes, role: tresor}}\n"
	doc := good + vaultCfg + "material: {vault: {allow: [{mount: secret, prefixes: [duckdb/]}], cache_ttl: 1m}}\n"
	if _, err := Parse([]byte(doc)); err != nil {
		t.Fatal(err)
	}
	pg := strings.Replace(good, "state: {kind: memory}", "state: {kind: postgres, dsn: 'host=db user=t dbname=t', auth: password, password_ref: 'ref+vault://secret/tresor/db#password'}", 1) +
		"keys: {kind: local, key_env: TRESOR_TEST_KEK}\n" + vaultCfg
	if _, err := Parse([]byte(pg + "material: {vault: {allow: [{mount: secret, prefixes: [duckdb/]}]}}\n")); err != nil {
		t.Fatalf("a password outside the allowlist: %v", err)
	}
	for name, d := range map[string]string{
		"no vault":              good + "material: {vault: {allow: [{mount: secret}]}}\n",
		"a nested mount":        good + vaultCfg + "material: {vault: {allow: [{mount: team/kv}]}}\n",
		"a long cache":          good + vaultCfg + "material: {vault: {allow: [{mount: secret}], cache_ttl: 1h}}\n",
		"the password readable": pg + "material: {vault: {allow: [{mount: secret, prefixes: [tresor/]}]}}\n",
		"a password, no vault":  strings.Replace(pg, vaultCfg, "", 1),
	} {
		if _, err := Parse([]byte(d)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// named sources (spec 008): a name of their own, a kind, a connection of their own or the top-level one, an
// allowlist; state.password_ref through one, outside its allowlist
func TestNamedSources(t *testing.T) {
	top := "vault: {address: 'https://bao.example', auth: {method: kubernetes, role: tresor}}\nazure: {identity: workload}\n"
	us := "{name: vault-us, kind: vault, vault: {address: 'https://bao.us.example', auth: {method: jwt, role: t, jwt_file: /t}}, allow: [{mount: secret, prefixes: [duckdb/]}], cache_ttl: 1m}"
	partner := "{name: partner, kind: azkv, azure: {identity: workload, client_id: app, tenant_id: other}, allow: [{vault: partner-kv, prefixes: [duckdb-]}]}"
	inherit := "{name: bao2, kind: vault, allow: [{mount: kv}]}"
	doc := good + top + "material:\n  vault: {allow: [{mount: secret}]}\n  sources: [" + us + ", " + partner + ", " + inherit + "]\n"
	cfg, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if s, ok := cfg.Source("vault-us"); !ok || s.Vault.Address != "https://bao.us.example" || s.Kind != "vault" ||
		s.VaultAllow.CacheTTL != time.Minute || s.VaultAllow.Allow[0].Mount != "secret" {
		t.Fatalf("vault-us: %+v", s)
	}
	if s, _ := cfg.Source("bao2"); s.Vault != cfg.Vault {
		t.Fatal("a source with no vault: is not the top-level one's")
	}
	if s, _ := cfg.Source("partner"); s.Azure.TenantID != "other" || s.AzKV.Allow[0].Vault != "partner-kv" {
		t.Fatalf("partner: %+v", s)
	}
	if _, ok := cfg.Source("nope"); ok {
		t.Fatal("a name no source has")
	}
	var names []string
	for _, s := range cfg.Sources() {
		names = append(names, s.Name)
	}
	if strings.Join(names, ",") != "vault,vault-us,partner,bao2" {
		t.Fatalf("sources: %v", names)
	}

	// a password through a named source: outside its allowlist, with its connection
	pg := strings.Replace(good, "state: {kind: memory}", "state: {kind: postgres, dsn: 'host=db user=t dbname=t', auth: password, password_ref: 'REF'}", 1) +
		"keys: {kind: local, key_env: TRESOR_TEST_KEK}\n" + top + "material: {sources: [" + us + "]}\n"
	if _, err := Parse([]byte(strings.Replace(pg, "REF", "ref+vault-us://secret/tresor/db#password", 1))); err != nil {
		t.Fatalf("a password outside a named source's allowlist: %v", err)
	}
	for name, ref := range map[string]string{
		"within its allowlist": "ref+vault-us://secret/duckdb/db#password",
		"a name no source has": "ref+nope://secret/tresor/db#password",
	} {
		if _, err := Parse([]byte(strings.Replace(pg, "REF", ref, 1))); err == nil {
			t.Errorf("a password %s: accepted", name)
		}
	}

	src := func(s string) string {
		return good + top + "material:\n  vault: {allow: [{mount: secret}]}\n  sources: [" + s + "]\n"
	}
	for name, d := range map[string]string{
		"a built-in section's name":       src("{name: vault, kind: vault, allow: [{mount: kv}]}"),
		"a name twice":                    src(inherit + ", " + inherit),
		"an upper-case name":              src("{name: Bao, kind: vault, allow: [{mount: kv}]}"),
		"a name from a digit":             src("{name: 2bao, kind: vault, allow: [{mount: kv}]}"),
		"a long name":                     src("{name: abcdefghijklmnopq, kind: vault, allow: [{mount: kv}]}"),
		"a k8s source":                    src("{name: other, kind: k8s, allow: [{mount: kv}]}"),
		"an unknown kind":                 src("{name: other, kind: aws, allow: [{mount: kv}]}"),
		"no allowlist":                    src("{name: bao2, kind: vault}"),
		"a vault entry in a vault source": src("{name: bao2, kind: vault, allow: [{vault: kv}]}"),
		"a mount in an azkv source":       src("{name: kv2, kind: azkv, allow: [{mount: kv}]}"),
		"azure in a vault source":         src("{name: bao2, kind: vault, azure: {identity: managed}, allow: [{mount: kv}]}"),
		"vault in an azkv source":         src("{name: kv2, kind: azkv, vault: {address: 'https://b'}, allow: [{vault: kv2}]}"),
		"its vault with no address":       src("{name: bao2, kind: vault, vault: {namespace: x}, allow: [{mount: kv}]}"),
		"its vault with no auth":          src("{name: bao2, kind: vault, vault: {address: 'https://b'}, allow: [{mount: kv}]}"),
		"sys":                             src("{name: bao2, kind: vault, allow: [{mount: sys}]}"),
		"a tenant with managed":           src("{name: kv2, kind: azkv, azure: {identity: managed, tenant_id: t}, allow: [{vault: kv2}]}"),
		"a long cache":                    src("{name: bao2, kind: vault, allow: [{mount: kv}], cache_ttl: 1h}"),
		"no top-level vault":              good + "material: {sources: [" + inherit + "]}\n",
		"no Azure identity":               good + "material: {sources: [{name: kv2, kind: azkv, allow: [{vault: kv2}]}]}\n",
		"a tenant at the top":             good + "azure: {identity: workload, tenant_id: t}\n",
	} {
		if _, err := Parse([]byte(d)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// a kind's own name is never a named source's, configured or not: a password or a reference written to
	// it would move to another server
	for _, name := range []string{"vault", "k8s", "azkv", "aws", "gcp"} {
		if _, err := Parse([]byte(good + top + "material: {sources: [{name: " + name + ", kind: vault, allow: [{mount: kv}]}]}\n")); err == nil {
			t.Errorf("a source named %s: accepted", name)
		}
	}
}

// the database's password is outside every source of its kind (spec 008): another may admit the same place, on
// the same server or vault
func TestPasswordOutsideEverySource(t *testing.T) {
	top := "vault: {address: 'https://bao.example', auth: {method: kubernetes, role: tresor}}\nazure: {identity: workload}\n"
	pg := func(ref, material string) string {
		return strings.Replace(good, "state: {kind: memory}", "state: {kind: postgres, dsn: 'host=db user=t dbname=t', auth: password, password_ref: '"+ref+"'}", 1) +
			"keys: {kind: local, key_env: TRESOR_TEST_KEK}\n" + top + "material: " + material + "\n"
	}
	bao2 := "{name: bao2, kind: vault, allow: [{mount: kv}]}"
	own := func(name string) string {
		return "{name: " + name + ", kind: vault, vault: {address: 'https://bao.us.example', auth: {method: kubernetes, role: t}}, allow: [{mount: kv}]}"
	}
	for name, doc := range map[string]string{
		"through a named source, admitted by the built-in":           pg("ref+bao2://secret/tresor/db#password", "{vault: {allow: [{mount: secret}]}, sources: ["+bao2+"]}"),
		"through the built-in, admitted by a named source":           pg("ref+vault://kv/tresor/db#password", "{vault: {allow: [{mount: secret}]}, sources: ["+bao2+"]}"),
		"through one named source, admitted by another":              pg("ref+us1://secret/db#password", "{sources: ["+own("us1")+", "+strings.Replace(own("us2"), "mount: kv", "mount: secret", 1)+"]}"),
		"Key Vault through the built-in, admitted by a named source": pg("ref+azkv://kv2/db", "{azkv: {allow: [{vault: kv1}]}, sources: [{name: p, kind: azkv, azure: {identity: workload, client_id: c}, allow: [{vault: kv2}]}]}"),
	} {
		if _, err := Parse([]byte(doc)); err == nil || !strings.Contains(err.Error(), "allowlist") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Parse([]byte(pg("ref+bao2://other/tresor/db#password", "{vault: {allow: [{mount: secret}]}, sources: ["+bao2+"]}"))); err != nil {
		t.Fatalf("outside every allowlist: %v", err)
	}
	// a source's own identity names its client id: none is the system-assigned or the webhook's, likely the
	// top-level one
	for _, id := range []string{"{identity: managed}", "{identity: workload, tenant_id: t}"} {
		if _, err := Parse([]byte(good + top + "material: {sources: [{name: p, kind: azkv, azure: " + id + ", allow: [{vault: kv2}]}]}\n")); err == nil {
			t.Errorf("%s: accepted", id)
		}
	}
}

// the console (spec 010): on by default, origins as a browser sends them
func TestUI(t *testing.T) {
	cfg, err := Parse([]byte(good))
	if err != nil || !cfg.UI.On() || cfg.UI.Environment != "" {
		t.Fatalf("defaults: %+v %v", cfg.UI, err)
	}
	ok := good + "ui: {environment: prod, allowed_origins: ['https://platform.corp.example', 'http://localhost:5173', 'http://[::1]:8080'], frame_ancestors: ['https://platform.corp.example:8443'], connect_src: ['https://oauth2.googleapis.com']}\n"
	if cfg, err := Parse([]byte(ok)); err != nil || cfg.UI.Environment != "prod" {
		t.Fatalf("%v", err)
	}
	if cfg, _ := Parse([]byte(good + "ui: {enabled: false}\n")); cfg.UI.On() {
		t.Fatal("enabled: false")
	}
	for _, d := range []string{
		"ui: {allowed_origins: ['https://platform.corp.example/']}",
		"ui: {allowed_origins: ['https://platform.corp.example/ui']}",
		"ui: {allowed_origins: ['http://platform.corp.example']}",
		"ui: {allowed_origins: ['*']}",
		"ui: {allowed_origins: ['https://Platform.corp.example']}",
		"ui: {frame_ancestors: ['https://a.example?x=1']}",
		"ui: {environment: '<b>prod</b>'}",
		"ui: {frame_ancestors: ['https://a.example;script-src']}",
		"ui: {frame_ancestors: ['https://a.example,b.example']}",
		"ui: {allowed_origins: ['https://*.example']}",
		"ui: {allowed_origins: ['https://a.example:443']}",
		"ui: {allowed_origins: ['https://a.example:']}",
		"ui: {allowed_origins: ['https://a.example:99999']}",
		"ui: {allowed_origins: ['https://a.example?']}",
		"ui: {connect_src: ['https://oauth2.googleapis.com/token']}",
		"ui: {environment: 'a very long environment label, more than 32'}",
	} {
		if _, err := Parse([]byte(good + d + "\n")); err == nil {
			t.Errorf("%s: accepted", d)
		}
	}
}

// keys.previous (spec 011): read-only KEKs, validated as keys; never the current one, never repeated
func TestPreviousKEKs(t *testing.T) {
	base := strings.Replace(good, "state: {kind: memory}", "state: {kind: sqlite, path: /data/tresor.db}", 1)
	doc := base + "vault: {address: 'https://bao:8200', auth: {method: token_file, token_file: /t}}\n" +
		"keys: {kind: vault, key: tresor, previous: [{kind: local, key_file: /old}, {kind: vault, key: old}]}\n"
	cfg, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Keys.Previous) != 2 || cfg.Keys.Previous[1].Mount != "transit" || cfg.Keys.Mount != "transit" {
		t.Fatalf("previous: %+v", cfg.Keys)
	}
	if got := cfg.Keys.Kinds(); strings.Join(got, ",") != "vault,local" {
		t.Fatalf("kinds: %v", got)
	}
	local := base + "keys: {kind: local, key_file: /new, previous: [{kind: local, key_file: /old}]}\n"
	for name, d := range map[string]string{
		"the current one again":   strings.Replace(local, "key_file: /old", "key_file: /new", 1),
		"repeated":                strings.Replace(local, "[{kind: local, key_file: /old}]", "[{kind: local, key_file: /old}, {kind: local, key_file: /old}]", 1),
		"no key source":           strings.Replace(local, "{kind: local, key_file: /old}", "{kind: local}", 1),
		"an unknown kind":         strings.Replace(local, "{kind: local, key_file: /old}", "{kind: hsm, key: x}", 1),
		"a store setting":         strings.Replace(local, "{kind: local, key_file: /old}", "{kind: local, key_file: /old, cache_ttl: 1m}", 1),
		"azurekeyvault, no azure": strings.Replace(local, "{kind: local, key_file: /old}", "{kind: azurekeyvault, key: 'https://kv.vault.azure.net/keys/k'}", 1),
		"vault, no vault":         strings.Replace(local, "{kind: local, key_file: /old}", "{kind: vault, key: old}", 1),
		"previous with no keys":   good + "keys: {previous: [{kind: local, key_file: /old}]}\n",
	} {
		if _, err := Parse([]byte(d)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// from the environment: a YAML list, as every list
	t.Setenv("TRESOR_KEYS__PREVIOUS", "[{kind: local, key_env: TRESOR_OLD_KEK}]")
	path := t.TempDir() + "/server.yaml"
	if err := os.WriteFile(path, []byte(base+"keys: {kind: local, key_file: /new}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err = Load(path)
	if err != nil || len(cfg.Keys.Previous) != 1 || cfg.Keys.Previous[0].KeyEnv != "TRESOR_OLD_KEK" {
		t.Fatalf("from the environment: %v %+v", err, cfg)
	}
}

// AWS (spec 012): the identity, the awskms KEK's two keys, Secrets Manager's allowlist, named aws sources,
// RDS IAM authentication, signing with a KMS key
func TestAWSConfig(t *testing.T) {
	const enc, mac = "arn:aws:kms:eu-central-1:123456789012:key/1111aaaa", "arn:aws:kms:eu-central-1:123456789012:key/2222bbbb"
	base := strings.Replace(good, "state: {kind: memory}", "state: {kind: sqlite, path: /data/tresor.db}", 1)
	ok := base + "aws: {region: eu-central-1}\nkeys: {kind: awskms, key: '" + enc + "', mac_key: '" + mac + "'}\n" +
		"material:\n  aws: {allow: [{prefixes: [duckdb/]}], cache_ttl: 1m}\n" +
		"  sources: [{name: aws-us, kind: aws, aws: {region: us-east-1, role_arn: 'arn:aws:iam::210987654321:role/tresor-reader'}, allow: [{prefixes: [lake-]}]}]\n"
	cfg, err := Parse([]byte(ok))
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := cfg.Source("aws-us"); s.Kind != "aws" || s.AWS.Region != "us-east-1" || !s.OwnConnection {
		t.Fatalf("a named aws source: %+v", s)
	}
	if p, all := cfg.Material.AWS.Prefixes(); all || len(p) != 1 {
		t.Fatalf("prefixes: %v %v", p, all)
	}
	pg := strings.Replace(good, "state: {kind: memory}", "state: {kind: postgres, dsn: 'host=db.example user=tresor dbname=t sslmode=verify-full', auth: aws}", 1)
	if _, err := Parse([]byte(pg + "aws: {region: eu-central-1}\nkeys: {kind: awskms, key: '" + enc + "', mac_key: '" + mac + "'}\n")); err != nil {
		t.Fatalf("RDS IAM: %v", err)
	}
	for name, doc := range map[string]string{
		"awskms with no region":     strings.Replace(ok, "aws: {region: eu-central-1}\n", "", 1),
		"one key for both":          strings.Replace(ok, "mac_key: '"+mac+"'", "mac_key: '"+enc+"'", 1),
		"an alias":                  strings.Replace(ok, "key: '"+enc+"'", "key: 'alias/tresor'", 1),
		"no mac key":                strings.Replace(ok, ", mac_key: '"+mac+"'", "", 1),
		"a mac key on another kind": base + "keys: {kind: local, key_file: /k, mac_key: '" + mac + "'}\n",
		"a bad region":              strings.Replace(ok, "region: eu-central-1}", "region: Europe}", 1),
		"static keys, anything":     strings.Replace(ok, "region: eu-central-1}", "region: eu-central-1, static_credentials: yes}", 1),
		"an endpoint with a path":   strings.Replace(ok, "region: eu-central-1}", "region: eu-central-1, endpoint_url: 'http://x/y'}", 1),
		"an ARN prefix":             strings.Replace(ok, "prefixes: [duckdb/]", "prefixes: ['arn:aws:secretsmanager:x']", 1),
		"a bad role":                strings.Replace(ok, "role_arn: 'arn:aws:iam::210987654321:role/tresor-reader'", "role_arn: 'tresor-reader'", 1),
		"a mount in an aws source":  strings.Replace(ok, "allow: [{prefixes: [lake-]}]", "allow: [{mount: secret}]", 1),
		"aws on a vault source":     base + "vault: {address: 'https://b:8200', auth: {method: token_file, token_file: /t}}\nkeys: {kind: local, key_file: /k}\nmaterial: {sources: [{name: v2, kind: vault, aws: {region: eu-central-1}, allow: [{mount: secret}]}]}\n",
		"RDS IAM with no region":    pg + "keys: {kind: local, key_file: /k}\n",
		"RDS IAM on SQL Server":     strings.Replace(pg, "kind: postgres", "kind: sqlserver", 1) + "aws: {region: eu-central-1}\nkeys: {kind: local, key_file: /k}\n",
		"a key in another region":   strings.Replace(ok, "aws: {region: eu-central-1}", "aws: {region: eu-west-1}", 1),
		"a password inside the allowlist": strings.Replace(pg, "auth: aws", "auth: password, password_ref: 'ref+aws://duckdb/pg#password'", 1) +
			"aws: {region: eu-central-1}\nkeys: {kind: local, key_file: /k}\nmaterial: {aws: {allow: [{prefixes: [duckdb/]}]}}\n",
		"a password from aws with no region": strings.Replace(pg, "auth: aws", "auth: password, password_ref: 'ref+aws://db/pg#password'", 1) +
			"keys: {kind: local, key_file: /k}\n",
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	ex := strings.Replace(good, "audience: duckdb-secrets", "audience: duckdb-secrets\n    exchange: {client_id: c, client_auth: awskms, key: '"+enc+"', kid: k}", 1)
	if _, err := Parse([]byte(ex + "aws: {region: eu-central-1}\n")); err != nil {
		t.Fatalf("client_auth: awskms: %v", err)
	}
	if _, err := Parse([]byte(ex)); err == nil {
		t.Error("client_auth: awskms with no region: accepted")
	}
	if _, err := Parse([]byte(ex + "aws: {region: us-east-1}\n")); err == nil {
		t.Error("client_auth: awskms with a key in another region: accepted")
	}
	outside := strings.Replace(pg, "auth: aws", "auth: password, password_ref: 'ref+aws://db/pg#password'", 1) +
		"aws: {region: eu-central-1}\nkeys: {kind: local, key_file: /k}\nmaterial: {aws: {allow: [{prefixes: [duckdb/]}]}}\n"
	if _, err := Parse([]byte(outside)); err != nil {
		t.Errorf("a password outside the allowlist: %v", err)
	}
}

// GCP (spec 012): the gcpkms KEK's key and MAC version, Secret Manager's allowlist, named gcp sources, Cloud SQL
// IAM authentication, signing with a KMS key version
func TestGCPConfig(t *testing.T) {
	const ring = "projects/corp-data/locations/europe-west3/keyRings/tresor/cryptoKeys/"
	base := strings.Replace(good, "state: {kind: memory}", "state: {kind: sqlite, path: /data/tresor.db}", 1)
	ok := base + "keys: {kind: gcpkms, key: '" + ring + "kek', mac_key: '" + ring + "root/cryptoKeyVersions/1'}\n" +
		"material:\n  gcp: {allow: [{project: corp-data, prefixes: [duckdb-]}], cache_ttl: 1m}\n" +
		"  sources: [{name: gcp-ml, kind: gcp, allow: [{project: ml-team, prefixes: [lake-]}]}]\n"
	cfg, err := Parse([]byte(ok))
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := cfg.Source("gcp-ml"); s.Kind != "gcp" || len(s.GCPAllow.Allow) != 1 || s.GCPAllow.Allow[0].Project != "ml-team" {
		t.Fatalf("a named gcp source: %+v", s)
	}
	pg := strings.Replace(good, "state: {kind: memory}", "state: {kind: postgres, dsn: 'host=db.example user=tresor@corp-data.iam dbname=t sslmode=verify-full', auth: gcp}", 1)
	if _, err := Parse([]byte(pg + "keys: {kind: local, key_file: /k}\n")); err != nil {
		t.Fatalf("Cloud SQL IAM: %v", err)
	}
	for name, doc := range map[string]string{
		"a mac key without a version": strings.Replace(ok, "root/cryptoKeyVersions/1", "root", 1),
		"a version as the key":        strings.Replace(ok, "key: '"+ring+"kek'", "key: '"+ring+"kek/cryptoKeyVersions/1'", 1),
		"the key's own version":       strings.Replace(ok, "root/cryptoKeyVersions/1", "kek/cryptoKeyVersions/1", 1),
		"no mac key":                  strings.Replace(ok, ", mac_key: '"+ring+"root/cryptoKeyVersions/1'", "", 1),
		"a bad project":               strings.Replace(ok, "project: corp-data", "project: Corp", 1),
		"a gcp source with a mount":   strings.Replace(ok, "allow: [{project: ml-team, prefixes: [lake-]}]", "allow: [{mount: secret}]", 1),
		"a gcp source with aws":       strings.Replace(ok, "kind: gcp, allow", "kind: gcp, aws: {region: eu-central-1}, allow", 1),
		"static credentials, maybe":   ok + "gcp: {static_credentials: maybe}\n",
		"Cloud SQL IAM on SQL Server": strings.Replace(pg, "kind: postgres", "kind: sqlserver", 1) + "keys: {kind: local, key_file: /k}\n",
		"a password inside the allowlist": strings.Replace(pg, "auth: gcp", "auth: password, password_ref: 'ref+gcp://corp-data/duckdb-pg'", 1) +
			"keys: {kind: local, key_file: /k}\nmaterial: {gcp: {allow: [{project: corp-data}]}}\n",
		"a project by its number": strings.Replace(ok, "project: corp-data", "project: '123456789012'", 1),
		"an empty prefix":         strings.Replace(ok, "prefixes: [duckdb-]", "prefixes: ['']", 1),
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	ex := strings.Replace(good, "audience: duckdb-secrets", "audience: duckdb-secrets\n    exchange: {client_id: c, client_auth: gcpkms, key: '"+ring+"idp/cryptoKeyVersions/2', kid: k}", 1)
	if _, err := Parse([]byte(ex)); err != nil {
		t.Fatalf("client_auth: gcpkms: %v", err)
	}
	if _, err := Parse([]byte(strings.Replace(ex, "idp/cryptoKeyVersions/2", "idp", 1))); err == nil {
		t.Error("client_auth: gcpkms with a key, not a version: accepted")
	}
}

// omit_client_id is file's only: Entra and the signed assertions name the client by client_id
func TestOmitClientID(t *testing.T) {
	ok := strings.Replace(good, "audience: duckdb-secrets", "audience: duckdb-secrets\n    exchange: {client_id: c, client_auth: file, assertion_file: /t, omit_client_id: true}", 1)
	if _, err := Parse([]byte(ok)); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TRESOR_TEST_EXCHANGE_SECRET", "s")
	for name, ex := range map[string]string{
		"secret": "{client_id: c, client_secret_env: TRESOR_TEST_EXCHANGE_SECRET, omit_client_id: true}",
		"azure":  "{client_id: c, client_auth: azure, omit_client_id: true}",
	} {
		doc := strings.Replace(good, "audience: duckdb-secrets", "audience: duckdb-secrets\n    exchange: "+ex, 1) + "azure: {identity: managed}\n"
		if _, err := Parse([]byte(doc)); err == nil || !strings.Contains(err.Error(), "omit_client_id") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// exchange.grant (spec 013): token_exchange by default, on_behalf_of for Entra, nothing else
func TestExchangeGrant(t *testing.T) {
	t.Setenv("TRESOR_TEST_EXCHANGE_SECRET", "s")
	doc := func(grant string) string {
		return strings.Replace(good, "audience: duckdb-secrets", "audience: duckdb-secrets\n    exchange: {client_id: c, client_secret_env: TRESOR_TEST_EXCHANGE_SECRET"+grant+"}", 1)
	}
	for grant, want := range map[string]string{"": "token_exchange", ", grant: token_exchange": "token_exchange", ", grant: on_behalf_of": "on_behalf_of"} {
		cfg, err := Parse([]byte(doc(grant)))
		if err != nil || cfg.Issuers[0].Exchange.Grant != want {
			t.Errorf("%q: %v", grant, err)
		}
	}
	if _, err := Parse([]byte(doc(", grant: jwt-bearer"))); err == nil {
		t.Error("another grant: accepted")
	}
	v1 := strings.Replace(doc(", grant: on_behalf_of"), "http://127.0.0.1:18080/realms/tresor/", "https://sts.windows.net/00000000-0000-0000-0000-000000000000/", 1)
	if _, err := Parse([]byte(v1)); err == nil || !strings.Contains(err.Error(), "v2 issuer") {
		t.Errorf("OBO on a v1 issuer: %v", err)
	}
	file := strings.Replace(good, "audience: duckdb-secrets", "audience: duckdb-secrets\n    exchange: {client_id: c, client_auth: file, assertion_file: /t, omit_client_id: true, grant: on_behalf_of}", 1)
	if _, err := Parse([]byte(file)); err == nil {
		t.Error("OBO with omit_client_id: accepted")
	}
}

// state.mac (spec 014) is the SQL stores'
func TestStateMAC(t *testing.T) {
	sqlite := strings.Replace(good, "state: {kind: memory}", "state: {kind: sqlite, path: /data/tresor.db, mac: true}", 1) +
		"keys: {kind: local, key_file: /k}\n"
	if cfg, err := Parse([]byte(sqlite)); err != nil || !cfg.State.MACOn() {
		t.Fatalf("sqlite: %v", err)
	}
	// on by default (spec 022), off when said; never for the stores that have none to check
	plain := strings.Replace(good, "state: {kind: memory}", "state: {kind: sqlite, path: /data/tresor.db}", 1) + "keys: {kind: local, key_file: /k}\n"
	if cfg, err := Parse([]byte(plain)); err != nil || !cfg.State.MACOn() {
		t.Fatalf("sqlite by default: %v", err)
	}
	off := strings.Replace(plain, "path: /data/tresor.db}", "path: /data/tresor.db, mac: false}", 1)
	if cfg, err := Parse([]byte(off)); err != nil || cfg.State.MACOn() {
		t.Fatalf("sqlite, mac: false: %v", err)
	}
	if cfg, err := Parse([]byte(good)); err != nil || cfg.State.MACOn() {
		t.Fatalf("memory: no MAC to check: %v", err)
	}
	for _, kind := range []string{"memory", "kubernetes, namespace: tresor"} {
		doc := strings.Replace(good, "state: {kind: memory}", "state: {kind: "+kind+", mac: true}", 1) + "keys: {kind: local, key_file: /k}\n"
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s with mac: accepted", kind)
		}
	}
}

// dynamic.identities (spec 023): each bounded to what it may be asked for
func TestDynamicIdentities(t *testing.T) {
	ok := map[string]string{
		"azure":     "azure: {identity: managed}\ndynamic: {identities: [{name: sql, kind: azure, scopes: [https://database.windows.net/.default], destinations: ['mssql://sql.example']}]}\n",
		"gcp":       "dynamic: {identities: [{name: cs, kind: gcp, service_account: a@p.iam.gserviceaccount.com, scopes: [https://www.googleapis.com/auth/sqlservice.login], destinations: ['postgres://cs']}]}\n",
		"aws_rds":   "aws: {region: eu-west-1}\ndynamic: {identities: [{name: rds, kind: aws_rds, endpoints: ['db:5432'], users: [catalog], destinations: ['postgres://db:5432']}]}\n",
		"aws_sts":   "aws: {region: eu-west-1}\ndynamic: {identities: [{name: lake, kind: aws_sts, role_arn: 'arn:aws:iam::1:role/r', destinations: ['s3://lake']}]}\n",
		"hosts":     "dynamic: {login_hosts: [crm.example, '*.corp.example']}\n",
		"snowflake": "dynamic: {identities: [{name: sf, kind: snowflake, account: myorg-acct, user: TRESOR_SVC, public_key_fp: 'SHA256:3cKufoNoj868or8W/Uc5jnMy+wZOzm83s5rO0sTeQAY=', client: {client_auth: key_file, key_file: /k.p8}, token_urls: ['https://myorg-acct.snowflakecomputing.com/polaris/api/catalog/v1/oauth/tokens']}]}\n",
	}
	for name, extra := range ok {
		if _, err := Parse([]byte(good + extra)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	bad := map[string]string{
		"azure, no scopes":              "azure: {identity: managed}\ndynamic: {identities: [{name: sql, kind: azure}]}\n",
		"azure, no identity":            "dynamic: {identities: [{name: sql, kind: azure, scopes: [x]}]}\n",
		"a name twice":                  "dynamic: {identities: [{name: a, kind: gcp, scopes: [x]}, {name: a, kind: gcp, scopes: [y]}]}\n",
		"an unknown kind":               "dynamic: {identities: [{name: a, kind: magic}]}\n",
		"a field of another":            "dynamic: {identities: [{name: a, kind: gcp, scopes: [x], role_arn: r}]}\n",
		"rds, no users":                 "aws: {region: eu-west-1}\ndynamic: {identities: [{name: rds, kind: aws_rds, endpoints: ['db:5432']}]}\n",
		"sts, no role":                  "aws: {region: eu-west-1}\ndynamic: {identities: [{name: s, kind: aws_sts}]}\n",
		"sts, too long":                 "aws: {region: eu-west-1}\ndynamic: {identities: [{name: s, kind: aws_sts, role_arn: r, duration: 24h}]}\n",
		"jwt, a secret client":          "dynamic: {identities: [{name: j, kind: jwt, client: {client_id: a, client_auth: secret, client_secret_env: X}}]}\n",
		"a host with a path":            "dynamic: {login_hosts: [crm.example/x]}\n",
		"a margin over an hour":         "dynamic: {margin: 2h}\n",
		"no destinations":               "aws: {region: eu-west-1}\ndynamic: {identities: [{name: s, kind: aws_sts, role_arn: r}]}\n",
		"own identity, KEK":             "azure: {identity: managed}\ndynamic: {identities: [{name: v, kind: azure, scopes: [https://vault.azure.net/.default], destinations: [x://y]}]}\n",
		"own gcp, cloud-platform":       "dynamic: {identities: [{name: g, kind: gcp, scopes: [https://www.googleapis.com/auth/cloud-platform], destinations: [x://y]}]}\n",
		"snowflake, no fingerprint":     strings.Replace("dynamic: {identities: [{name: sf, kind: snowflake, account: myorg-acct, user: TRESOR_SVC, public_key_fp: 'SHA256:3cKufoNoj868or8W/Uc5jnMy+wZOzm83s5rO0sTeQAY=', client: {client_auth: key_file, key_file: /k.p8}, token_urls: ['https://myorg-acct.snowflakecomputing.com/polaris/api/catalog/v1/oauth/tokens']}]}\n", "public_key_fp: 'SHA256:3cKufoNoj868or8W/Uc5jnMy+wZOzm83s5rO0sTeQAY='", "public_key_fp: abc", 1),
		"snowflake, a client id":        strings.Replace("dynamic: {identities: [{name: sf, kind: snowflake, account: myorg-acct, user: TRESOR_SVC, public_key_fp: 'SHA256:3cKufoNoj868or8W/Uc5jnMy+wZOzm83s5rO0sTeQAY=', client: {client_auth: key_file, key_file: /k.p8}, token_urls: ['https://myorg-acct.snowflakecomputing.com/polaris/api/catalog/v1/oauth/tokens']}]}\n", "client_auth: key_file", "client_id: x, client_auth: key_file", 1),
		"snowflake, a secret":           strings.Replace("dynamic: {identities: [{name: sf, kind: snowflake, account: myorg-acct, user: TRESOR_SVC, public_key_fp: 'SHA256:3cKufoNoj868or8W/Uc5jnMy+wZOzm83s5rO0sTeQAY=', client: {client_auth: key_file, key_file: /k.p8}, token_urls: ['https://myorg-acct.snowflakecomputing.com/polaris/api/catalog/v1/oauth/tokens']}]}\n", "client_auth: key_file, key_file: /k.p8", "client_auth: secret", 1),
		"snowflake, no token_urls":      strings.Replace("dynamic: {identities: [{name: sf, kind: snowflake, account: myorg-acct, user: TRESOR_SVC, public_key_fp: 'SHA256:3cKufoNoj868or8W/Uc5jnMy+wZOzm83s5rO0sTeQAY=', client: {client_auth: key_file, key_file: /k.p8}, token_urls: ['https://myorg-acct.snowflakecomputing.com/polaris/api/catalog/v1/oauth/tokens']}]}\n", "token_urls", "audience", 1),
		"snowflake, a locator's region": strings.Replace("dynamic: {identities: [{name: sf, kind: snowflake, account: myorg-acct, user: TRESOR_SVC, public_key_fp: 'SHA256:3cKufoNoj868or8W/Uc5jnMy+wZOzm83s5rO0sTeQAY=', client: {client_auth: key_file, key_file: /k.p8}, token_urls: ['https://myorg-acct.snowflakecomputing.com/polaris/api/catalog/v1/oauth/tokens']}]}\n", "account: myorg-acct", "account: xy12345.us-east-1", 1),
		"snowflake, no user":            strings.Replace("dynamic: {identities: [{name: sf, kind: snowflake, account: myorg-acct, user: TRESOR_SVC, public_key_fp: 'SHA256:3cKufoNoj868or8W/Uc5jnMy+wZOzm83s5rO0sTeQAY=', client: {client_auth: key_file, key_file: /k.p8}, token_urls: ['https://myorg-acct.snowflakecomputing.com/polaris/api/catalog/v1/oauth/tokens']}]}\n", "user: TRESOR_SVC, ", "", 1),
		"jwt, no token_urls":            "dynamic: {identities: [{name: j, kind: jwt, client: {client_id: a, client_auth: key_file, key_file: /k}}]}\n",
	}
	for name, extra := range bad {
		if _, err := Parse([]byte(good + extra)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// an issuer's discovery token goes only where the cluster's CA vouches (spec 026)
func TestIssuerDiscoveryToken(t *testing.T) {
	base := strings.Replace(good, "audience: duckdb-secrets", "audience: duckdb-secrets\n    ca_file: /ca.crt\n    discovery_token_file: /token", 1)
	base = strings.Replace(base, "issuer: http://127.0.0.1:18080/realms/tresor/", "issuer: https://kubernetes.default.svc.cluster.local", 1)
	if base == good {
		t.Skip("the fixture has no audience line to extend")
	}
	if _, err := Parse([]byte(base)); err != nil {
		t.Fatalf("with ca_file: %v", err)
	}
	if _, err := Parse([]byte(strings.Replace(base, "\n    ca_file: /ca.crt", "", 1))); err == nil {
		t.Fatal("a token without ca_file: accepted")
	}
	if _, err := Parse([]byte(strings.Replace(base, "discovery_token_file: /token", "discovery_token_file: token", 1))); err == nil {
		t.Fatal("a relative path: accepted")
	}
}

// state.auth: vault (spec 027): a role of a database secrets engine, through a vault connection
func TestStateVaultAuth(t *testing.T) {
	pg := strings.Replace(good, "state: {kind: memory}", "state: {kind: postgres, dsn: 'host=db dbname=tresor sslmode=verify-full', auth: vault, vault: {mount: database, role: tresor, set_role: tresor_owner}}", 1) +
		"keys: {kind: local, key_file: /k}\n"
	withVault := pg + "vault: {address: https://bao.example:8200, auth: {method: kubernetes, role: tresor}}\n"
	if _, err := Parse([]byte(withVault)); err != nil {
		t.Fatalf("auth vault: %v", err)
	}
	for name, doc := range map[string]string{
		"no vault connection": pg,
		"no role":             strings.Replace(withVault, " role: tresor,", "", 1),
		"no set_role":         strings.Replace(withVault, ", set_role: tresor_owner", "", 1),
		"a bad set_role":      strings.Replace(withVault, "set_role: tresor_owner", "set_role: 'a; drop'", 1),
		"a password too":      strings.Replace(withVault, "auth: vault,", "auth: vault, password_env: PGPASS,", 1),
		"a missing source":    strings.Replace(withVault, "set_role: tresor_owner}}", "set_role: tresor_owner, source: nope}}", 1),
		"vault without auth":  strings.Replace(withVault, "auth: vault,", "auth: password, password_env: PGPASS,", 1),
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// an issuer's ignore_roles are glob patterns (spec 030)
func TestIgnoreRolesPatterns(t *testing.T) {
	ok := strings.Replace(good, "audience: duckdb-secrets", "audience: duckdb-secrets\n    ignore_roles: [offline_access, 'default-roles-*']", 1)
	if _, err := Parse([]byte(ok)); err != nil {
		t.Fatalf("patterns: %v", err)
	}
	if _, err := Parse([]byte(strings.Replace(ok, "'default-roles-*'", "'[bad'", 1))); err == nil {
		t.Fatal("a bad pattern: accepted")
	}
}

// spec 039: mint's bounds and their defaults; no public params - the service knows no type (the owner, 2026-11-28)
func TestMint(t *testing.T) {
	cfg, err := Parse([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Mint.BurstOr() != 64 || cfg.Mint.PerSecondOr() != 8 || cfg.Mint.CacheTTLOr() != 5*time.Minute {
		t.Fatalf("the defaults: %+v", cfg.Mint)
	}
	cfg, err = Parse([]byte(good + "mint: {burst: 4, per_second: 1, cache_ttl: 0s}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Mint.BurstOr() != 4 || cfg.Mint.PerSecondOr() != 1 || cfg.Mint.CacheTTLOr() != 0 {
		t.Fatalf("set: %+v", cfg.Mint)
	}
	for name, doc := range map[string]string{
		"a negative burst":     "mint: {burst: -1}\n",
		"a huge rate":          "mint: {per_second: 100000}\n",
		"a negative cache_ttl": "mint: {cache_ttl: -1s}\n",
		"a long cache_ttl":     "mint: {cache_ttl: 2h}\n",
		"public params":        "public_params: {mssql_backup_key: [thumbprints]}\n",
	} {
		if _, err := Parse([]byte(good + doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	t.Setenv("TRESOR_MINT__CACHE_TTL", "30s")
	t.Setenv("TRESOR_CONFIG", good)
	if cfg, _, err := Load(""); err != nil || cfg.Mint.CacheTTLOr() != 30*time.Second {
		t.Fatalf("from the environment: %v", err)
	}
}

// spec 042: policy.admins takes an administrator of every secret (a text, or a mapping pinned to its issuer) or of
// some types (a mapping with types)
func TestTypeScopedAdmins(t *testing.T) {
	const issuer = "http://127.0.0.1:18080/realms/tresor"
	withAdmins := func(entries string) string {
		return strings.Replace(good, "  admins: [role:secrets_admin]\n", "  admins:\n"+entries, 1)
	}
	cfg, err := Parse([]byte(withAdmins(`    - role:secrets_admin
    - {principal: group:ops, issuer: ` + issuer + `}
    - {principal: client:writer, issuer: ` + issuer + `/, types: [user_hash, http]}
    - {principal: subject:` + issuer + `|alice, types: [s3]}
`)))
	if err != nil {
		t.Fatal(err)
	}
	want := []Admin{{Principal: "role:secrets_admin"}, {Principal: "group:ops", Issuer: issuer},
		{Principal: "client:writer", Issuer: issuer + "/", Types: []string{"user_hash", "http"}},
		{Principal: "subject:" + issuer + "|alice", Types: []string{"s3"}}}
	if !reflect.DeepEqual(cfg.Policy.Admins, want) {
		t.Fatalf("the admins: %+v", cfg.Policy.Admins)
	}
	if cfg.Policy.Admins[0].Scoped() || cfg.Policy.Admins[1].Scoped() || !cfg.Policy.Admins[2].Scoped() {
		t.Fatal("scoped: the entries with types only")
	}
	shown, _ := json.Marshal(cfg.Policy.Admins)
	if string(shown) != `["role:secrets_admin",{"issuer":"`+issuer+`","principal":"group:ops"},`+
		`{"issuer":"`+issuer+`/","principal":"client:writer","types":["user_hash","http"]},`+
		`{"principal":"subject:`+issuer+`|alice","types":["s3"]}]` {
		t.Fatalf("as the console shows them: %s", shown)
	}

	refused := map[string]string{
		"no issuer":                `    - {principal: client:writer, types: [user_hash]}` + "\n",
		"an unknown issuer":        `    - {principal: client:writer, issuer: https://elsewhere.example, types: [user_hash]}` + "\n",
		"no types":                 `    - {principal: client:writer, issuer: ` + issuer + `, types: []}` + "\n",
		"an upper-case type":       `    - {principal: client:writer, issuer: ` + issuer + `, types: [User_Hash]}` + "\n",
		"a type with a space":      `    - {principal: client:writer, issuer: ` + issuer + `, types: ["user hash"]}` + "\n",
		"an empty type":            `    - {principal: client:writer, issuer: ` + issuer + `, types: [""]}` + "\n",
		"a service login":          `    - {principal: client:writer, issuer: ` + issuer + `, types: [tresor_service_login]}` + "\n",
		"a key record":             `    - {principal: client:writer, issuer: ` + issuer + `, types: [tresor_unwrap_key]}` + "\n",
		"a type twice":             `    - {principal: client:writer, issuer: ` + issuer + `, types: [http, http]}` + "\n",
		"a bad principal":          `    - {principal: writer, issuer: ` + issuer + `, types: [http]}` + "\n",
		"an unknown key":           `    - {principal: client:writer, issuer: ` + issuer + `, types: [http], names: [x]}` + "\n",
		"an administrator already": "    - client:writer\n" + `    - {principal: client:writer, issuer: ` + issuer + `, types: [http]}` + "\n",
		"listed twice":             `    - {principal: client:writer, issuer: ` + issuer + `, types: [http]}` + "\n" + `    - {principal: client:writer, issuer: ` + issuer + `/, types: [s3]}` + "\n",
		"a list":                   "    - [client:writer]\n",
		// null types is no list: never an administrator of every secret (review of spec 042)
		"null types":            `    - {principal: client:writer, issuer: ` + issuer + `, types: ~}` + "\n",
		"null types, spelled":   `    - {principal: client:writer, issuer: ` + issuer + `, types: null}` + "\n",
		"types with no value":   "    - principal: client:writer\n      issuer: " + issuer + "\n      types:\n",
		"null types, no issuer": "    - {principal: client:writer, types: ~}\n",
		"types as a text":       `    - {principal: client:writer, issuer: ` + issuer + `, types: ''}` + "\n",
	}
	for name, entries := range refused {
		if _, err := Parse([]byte(withAdmins(entries))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// spec 046: an allowlist entry of keys only admits keys, never every secret; the keys' syntax
func TestSignKeyAllowlists(t *testing.T) {
	a := AWSAllow{Allow: []AWSPrefixes{{SignKeys: []string{"alias/release-"}}}}
	if prefixes, all := a.Prefixes(); all || len(prefixes) != 0 {
		t.Fatalf("a keys-only entry admits secrets: %v %v", prefixes, all)
	}
	if got := a.SignKeyPrefixes(); len(got) != 1 || got[0] != "alias/release-" {
		t.Fatalf("%v", got)
	}
	if (AWSAllow{Allow: []AWSPrefixes{{}}}).validate("material.aws") != nil {
		t.Fatal("an empty entry (every secret) refused")
	}
	for _, bad := range []string{"", "../x", "key/x"} {
		if (AWSAllow{Allow: []AWSPrefixes{{SignKeys: []string{bad}}}}).validate("material.aws") == nil {
			t.Errorf("aws key %q accepted", bad)
		}
	}
	for _, bad := range []string{"", "/x", "a/b/c/d", "x/../y"} {
		if (GCPAllow{Allow: []GCPProject{{Project: "corp-keys", SignKeys: []string{bad}}}}).validate("material.gcp") == nil {
			t.Errorf("gcp key %q accepted", bad)
		}
	}
	// unwrap's keys are not sign's: a 0.11.0 azkv entry of keys admits no sign key
	kv := AzKV{Allow: []AzKVAllow{{Vault: "corp-kv", Keys: []string{"unwrap-"}, SignKeys: []string{"release-"}}}}
	if err := kv.validate("material.azkv"); err != nil {
		t.Fatal(err)
	}
	if (AzKV{Allow: []AzKVAllow{{Vault: "corp-kv", SignKeys: []string{"bad/x"}}}}).validate("material.azkv") == nil {
		t.Error("a sign key's start with a slash accepted")
	}
	// sign_keys on a named source: aws, gcp, azkv - not vault, and not a source named as sign's own schemes
	for name, src := range map[string]NamedSource{
		"vault":    {Name: "corp", Kind: "vault", Allow: []SourceAllow{{Mount: "kv", SignKeys: []string{"x"}}}},
		"transit":  {Name: "transit", Kind: "aws", Allow: []SourceAllow{{SignKeys: []string{"alias/x"}}}},
		"generate": {Name: "generate", Kind: "aws", Allow: []SourceAllow{{SignKeys: []string{"alias/x"}}}},
	} {
		c := &Config{Material: Material{Sources: []NamedSource{src}}}
		if c.validateSources() == nil {
			t.Errorf("sign_keys on %s accepted", name)
		}
	}
	c := &Config{AWS: AWS{Region: "eu-central-1"}, Material: Material{Sources: []NamedSource{{Name: "corp-aws", Kind: "aws", Allow: []SourceAllow{{SignKeys: []string{"alias/release-"}}}}}}}
	if err := c.validateSources(); err != nil {
		t.Fatal(err)
	}
	if s, _ := c.Source("corp-aws"); len(s.AWSAllow.SignKeyPrefixes()) != 1 {
		t.Fatal("a named aws source's sign_keys dropped")
	}
	// a named source called transit keeps working for references (0.11.0)
	c = &Config{AWS: AWS{Region: "eu-central-1"}, Material: Material{Sources: []NamedSource{{Name: "transit", Kind: "aws", Allow: []SourceAllow{{Prefixes: []string{"x"}}}}}}}
	if err := c.validateSources(); err != nil {
		t.Fatalf("a source named transit: %v", err)
	}
}

// sign's stores: AWS needs its own region and takes a tag of the deployment's; Cloud KMS a project's id, not number
func TestSignStores(t *testing.T) {
	for name, s := range map[string]Sign{
		"aws without a region": {Keys: SignKeysAWS},
		"a bad tag":            {Keys: SignKeysAWS, AWS: SignAWS{Region: "eu-central-1", Tag: "a,b"}},
		"a project number":     {Keys: SignKeysGCP, GCP: SignGCP{Project: "123456789012", Location: "europe-west1", KeyRing: "r"}},
		"no key ring":          {Keys: SignKeysGCP, GCP: SignGCP{Project: "corp", Location: "europe-west1"}},
	} {
		c := &Config{Sign: s}
		if c.validateSign() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for name, s := range map[string]Sign{
		"aws":           {Keys: SignKeysAWS, AWS: SignAWS{Region: "eu-central-1", Tag: "prod-eu"}},
		"gcp":           {Keys: SignKeysGCP, GCP: SignGCP{Project: "corp-keys", Location: "europe-west1", KeyRing: "tresor-sign"}},
		"gcp kept, aws": {Keys: SignKeysAWS, AWS: SignAWS{Region: "eu-central-1"}, GCP: SignGCP{Project: "corp-keys", Location: "europe-west1", KeyRing: "r"}},
	} {
		c := &Config{Sign: s}
		if err := c.validateSign(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if (SignAWS{}).TagOr() != "true" {
		t.Fatal("the default tag")
	}
}

// spec 050: a second audience for a delegation's subject tokens, with a client of its own
func TestSessions(t *testing.T) {
	issuer := func(sessions string) string {
		return strings.Replace(good, "audience: duckdb-secrets\n", "audience: duckdb-secrets\n    sessions: "+sessions+"\n", 1)
	}
	azure := "azure: {identity: managed}\n"
	cfg, err := Parse([]byte(issuer("{audience: nodes, exchange: {client_id: nodes, client_auth: azure, grant: on_behalf_of}}") + azure))
	if err != nil || cfg.Issuers[0].Sessions.Exchange.Grant != "on_behalf_of" || cfg.Issuers[0].Exchange != nil {
		t.Fatalf("sessions: %v", err)
	}
	if cfg.OwnAudience("nodes") || !cfg.OwnAudience("duckdb-secrets/") || cfg.OwnAudience("other") ||
		!cfg.SessionsAudience("nodes/") || cfg.SessionsAudience("duckdb-secrets") || cfg.SessionsAudience("other") {
		t.Fatal("the service's own audience, and its sessions audience")
	}
	if _, err := Parse([]byte(issuer("{audience: nodes}"))); err != nil {
		t.Fatalf("with no exchange: %v", err)
	}
	t.Setenv("TRESOR_TEST_SESSIONS", "s3cr3t")
	cfg, err = Parse([]byte(issuer("{audience: nodes, exchange: {client_id: nodes, client_secret_env: TRESOR_TEST_SESSIONS}}")))
	if err != nil || cfg.Issuers[0].Sessions.Exchange.ClientSecret != "s3cr3t" {
		t.Fatalf("its secret from the env: %v", err)
	}
	// its key is the service's own: no unwrap and no sign may use it
	key := "https://kv.vault.azure.net/keys/nodes"
	cfg, err = Parse([]byte(issuer("{audience: nodes, exchange: {client_id: nodes, client_auth: keyvault, key: '"+key+"', kid: k}}") + azure))
	if err != nil || !slices.Contains(cfg.ServiceKeys(), key) {
		t.Fatalf("a service key: %v", err)
	}
	arn := "arn:aws:kms:eu-central-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
	awskms := issuer("{audience: nodes, exchange: {client_id: nodes, client_auth: awskms, key: '" + arn + "', kid: k}}")
	cfg, err = Parse([]byte(awskms + "aws: {region: eu-central-1}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if keys, _ := cfg.ServiceKMSKeys(); !slices.Contains(keys, arn) {
		t.Fatal("a service key in KMS")
	}

	second := func(audience string) string {
		return strings.Replace(issuer("{audience: nodes}"), "issuers:\n",
			"issuers:\n  - {issuer: 'https://second.example', audience: "+audience+"}\n", 1)
	}
	if _, err := Parse([]byte(second("other"))); err != nil {
		t.Fatalf("a second issuer: %v", err)
	}
	for name, c := range map[string]struct{ doc, want string }{
		"no audience":               {issuer("{exchange: {client_id: nodes, client_auth: azure}}") + azure, "sessions.audience is required"},
		"the issuer's own":          {issuer("{audience: duckdb-secrets}"), "is another than the service's own"},
		"the issuer's own, a slash": {issuer("{audience: duckdb-secrets/}"), "is another than the service's own"},
		"another issuer's":          {second("nodes"), "is another than the service's own"},
		"a bad client":              {issuer("{audience: nodes, exchange: {client_id: nodes, client_auth: magic}}"), "sessions: exchange.client_auth"},
		"azure with no identity":    {issuer("{audience: nodes, exchange: {client_id: nodes, client_auth: azure}}"), "sessions: exchange.client_auth"},
		"another region's key":      {awskms + "aws: {region: us-east-1}\n", "sessions: exchange.key"},
		"an unknown setting":        {issuer("{audience: nodes, client_id: x}"), "client_id"},
	} {
		if _, err := Parse([]byte(c.doc)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	v1 := strings.Replace(issuer("{audience: nodes, exchange: {client_id: nodes, client_auth: azure, grant: on_behalf_of}}")+azure,
		cfg.Issuers[0].Issuer, "https://sts.windows.net/t/", 1)
	if _, err := Parse([]byte(v1)); err == nil || !strings.Contains(err.Error(), "v2 issuer") {
		t.Errorf("a v1 issuer: %v", err)
	}
}
