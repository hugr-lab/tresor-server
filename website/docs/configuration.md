---
title: Configuration
---

# Configuration

The configuration is YAML. It is read from three sources, each over the last:

1. **A file**: `tresor-server -config server.yaml`. Optional.
2. **`TRESOR_CONFIG`**: a whole YAML document in one environment variable.
3. **One variable per setting**: `TRESOR_` and the setting's path in capitals, `__` between the levels.

Unknown keys are errors, in a file and in the environment alike.

## From the environment

In a container, on Kubernetes or Container Apps, every setting can be an environment variable:

```bash
TRESOR_LISTEN=0.0.0.0:8080
TRESOR_PUBLIC_URL=https://secrets.corp.example
TRESOR_TLS__OFFLOAD=true
TRESOR_STATE__KIND=postgres
TRESOR_STATE__DSN='host=db.corp.example user=tresor dbname=tresor sslmode=verify-full'
TRESOR_STATE__AUTH=entra
TRESOR_KEYS__KIND=azurekeyvault
TRESOR_KEYS__KEY=https://corp-kv.vault.azure.net/keys/tresor-kek
TRESOR_AZURE__IDENTITY=managed
TRESOR_ISSUERS="[{issuer: 'https://login.microsoftonline.com/<tenant>/v2.0', audience: '<api client id>'}]"
TRESOR_POLICY__ADMINS='[role:secrets_admin]'
```

The rules:

- **Text** settings take the value as it is: a URL with `#`, a DSN, `null`.
- **Lists and sections** are read as YAML, so they fit in one variable (`TRESOR_ISSUERS`,
  `TRESOR_POLICY__ADMINS`).
- **A list is given whole.** Its items cannot be set one by one: `TRESOR_ISSUERS__0__ISSUER` is an error.
- **A section is set by its keys** (`TRESOR_STATE__KIND`); a whole document goes in `TRESOR_CONFIG`.
- **Typos are errors.** A `TRESOR_` variable shaped like a setting that names none (`TRESOR_STATE_KIND`,
  `TRESOR_POLICIES__ADMINS`) stops the service. Names are in capitals.
- **No weak typing.** A number where a text belongs is an error: `audience: 0123` must be quoted.
- **An empty variable** is an empty text: it clears what the file set.
- **Other `TRESOR_` variables are left alone**: the ones a `*_env` setting names, and tresor's test
  variables.
- **The log names the variables used**, never their values. No configuration error quotes a value.

Secrets are never in the configuration itself. A setting names where a secret is: `key_env`,
`password_env`, `client_secret_env`. Such a variable must not be a setting's own name.

## Settings

### `listen`, `public_url`, `tls`

| Setting | |
| --- | --- |
| `listen` | `host:port` to listen on. |
| `public_url` | The URL clients reach the service at; the discovery's `api`. It may have a path. |
| `tls.cert`, `tls.key` | The certificate to serve HTTPS with - read again when the files change (every 30 s; spec 029): a certificate renewed in place (cert-manager's Secret) is served without a restart. A new pair serves once it checks whole (the key the certificate's, the certificate in date); a bad one leaves the old pair serving, logs an error and makes readiness's `tls` degraded. |
| `tls.offload` | TLS ends at the platform's ingress (Container Apps, an ingress controller). |

Plain http is allowed only on a loopback address, unless `tls.offload` is set. With it:

- the service listens with plain http on any address;
- `public_url` must be `https`;
- the port must be reachable **only** through the ingress.

### `issuers`, `policy`

These are the reference server's, unchanged. tresor documents them:

- [`issuers`](https://hugr-lab.github.io/tresor/reference-server/): the identity providers - issuer,
  audience, the public client, the flows, the roles and groups claims, how a service's token is told apart
  from a person's, and the client the service mints tokens for callers with (`exchange`).
- [`policy`](https://hugr-lab.github.io/tresor/reference-server/): `admins` (who manages secrets and grants
  their use) and `actors` (the servers allowed to act for users, and with which verbs).

An actor is a service: `client:<id>`, optionally pinned to its `issuer`; or, in this service (spec 031), a role,
`role:<name>`, with its `issuer` required and one of `issuers` - every service whose token from that issuer carries the role acts
for users with the rule's verbs: one rule for every node group of a platform, not one per client.

```yaml
policy:
  actors:
    - {principal: role:query_node, issuer: https://idp.example/realms/lake, verbs: [use]}
```

Only a service's token counts (a person given the role is no actor), and a rule naming the client wins over a
role's. A role is broader than a client id: whoever can give the role in the identity provider - to any of its
clients - lets that client act for every user. Give such a role to service accounts only, and keep the verbs to
`use` unless the nodes manage secrets for their users. A role rule is only as strong as the issuer's `service`
rule: name the claim's value (`equals`) where people's tokens could carry the claim too. A token with roles of
two rules gets the first rule's verbs, in the order listed. A grant stops working once its node's token no
longer carries the role; revoking by actor is per client.

**What `use` passes on** (spec 043, tresor specs/059). Under a delegation grant `use` is the user's own: their
grants and the use-by-type rules that name them, as with their own login. Their roles and groups are those of the
token exchanged for the grant: a role taken from the user at the identity provider counts until the grant ends. To
cut a user off at once, revoke their grants: `DELETE /v1/delegations?subject=subject:…`. Nothing granted to the server passes to
its users. An actor rule's `use` lets the server pass that on, and without it nothing is used through the server. A grant
lets its server use, until it ends, what its user may use. Name only servers you trust with that. A grant lives
8 hours at most (1 by default), and a node revokes it when the session ends. Under a grant, a verb the actor
rule does not list is refused as `actor_not_allowed`. A verb it lists that the user does not hold is `no_verb`,
as without a grant.

For Microsoft Entra ID, see tresor's [Entra guide](https://hugr-lab.github.io/tresor/entra/).

### Administrators of some types

An entry of `policy.admins` (spec 042) is a principal, or a mapping:

```yaml
policy:
  admins:
    - role:secrets_admin                                         # every secret, from any issuer
    - {principal: group:ops, issuer: https://idp.example/realms/lake}  # every secret, this issuer's group only
    - principal: client:ingest                                   # the secrets of these types only
      issuer: https://idp.example/realms/lake
      types: [user_hash, http]
```

**Entry forms:**

- A text is an administrator of every secret, from any issuer, as before.
- A mapping names its `issuer`, one of `issuers`. A `subject:` names its own, so it needs none.
- A mapping without `types` is an administrator of every secret, from that issuer only.
- A principal is listed once per issuer.

**Rights of an entry with `types`:**

- **Its secrets.** On secrets of those types it creates, replaces, annotates and drops. Write types in lower
  case, as clients send them; they are compared exactly. The service's own types (`tresor_service_login`,
  `tresor_unwrap_key`, `tresor_signing_key`) cannot be listed.
- **Plain material only.** It cannot write a reference (`ref+`), a generated value or a computed one (`mint+`,
  `${…}`), or `token_exchange`. Such a write is `403 no_verb` whatever its syntax. The service resolves and makes
  those with its own identity, so writing them would reach past the entry's types. A secret of its type that an
  administrator of every secret wrote with such material is not its to manage.
- **A replace stays within its types.**
- **No grants.** It grants nothing and does not take `use` from being an administrator. Who reads what it writes
  is set by a [use-by-type rule](#use-by-type) or by a grant.
- **Nothing else.** It gets no variables, no console, no `/admin/v1`, no central revocation. Through a server
  acting for a user, its verbs pass as the actor rule lists them, as for any administrator.
- **`whoami`.** `permissions.create` is `{"types": [...]}`.

From the environment, `TRESOR_POLICY__ADMINS` takes the same list as YAML.

### Use by type

A **use-by-type rule** gives `use` on every secret of a type, existing ones and new, to a role or a group.

- **It is policy, not configuration.** It is kept in the state store as grants are, and every replica reads it
  on every request.
- **Who sets it.** Administrators of every secret, in the console (**Access**, `type:<name>`) or through the
  API:

  ```bash
  curl -X PUT "$TRESOR/admin/v1/types/user_hash/grants/readers" -H "Authorization: Bearer $ADMIN_TOKEN" \
    -d '{"principal": "group:readers", "verbs": ["use"]}'
  curl "$TRESOR/admin/v1/types" -H "Authorization: Bearer $ADMIN_TOKEN"              # the rules
  curl -X DELETE "$TRESOR/admin/v1/types/user_hash/grants/readers" -H "Authorization: Bearer $ADMIN_TOKEN"
  ```

- **Shape.** A rule names `role:` or `group:` principals and gives `use` only. Its type is in lower case and is
  never one of the service's own.
- **Where its `use` shows.** In a secret's descriptor (`permissions`), not among the secret's grants. The
  console shows it on the secret's page as "By its type".
- **Through a server.** Under a delegation grant the rules that name the user count, never those that name the
  server (spec 043).
- **Removal.** Taking a rule back ends that `use` at once.
- **A type is given whole.** An administrator of a type manages every plain secret of it, including those an
  administrator of every secret wrote and granted. It decides their material and scope, and so what their readers'
  queries use: DuckDB picks a secret by its scope. Give a type, and a rule on it, as you would give every secret
  of that type.
- **With the console off.** The rules' routes are served with the console or without it (`ui.enabled: false`).

Four settings of an issuer are this service's own (specs 026, 030, 038):

| Setting | |
| --- | --- |
| `ignore_roles` | Roles of the roles claim never taken as principals - glob patterns: an identity provider's own, Keycloak's `offline_access`, `uma_authorization`, `default-roles-*`. They grant nothing anyway unless a grant or `policy.admins` names them; this keeps them out of `whoami` and the console. |
| `role_rules` | Roles by the token's subject, from this configuration: `[{subject: 'spiffe://corp/query/node/*', roles: [nodes]}]` - `subject` a glob (`path.Match`: `*` stops only at `/`), `roles` names as a roles claim has them. For an issuer whose tokens carry no roles - SPIRE's JWT-SVIDs ([SPIFFE](spiffe.md)). Match only subjects the issuer controls and keeps unique: outside `spiffe://` paths use exact subjects - on a Kubernetes issuer `system:serviceaccount:*:hugr` matches a `hugr` account in any namespace. |
| `ca_file` | PEM certificates trusted for the issuer's discovery and keys, besides the system's - a cluster's own CA. |
| `discovery_token_file` | A bearer token sent (to the issuer's host, and its keys' host) to read its discovery and keys, read at each request - a Kubernetes API server serves them to authenticated accounts only. https issuers only. |

A cluster's own ServiceAccounts then log in with their projected tokens: [Kubernetes](kubernetes.md#the-clusters-own-accounts).

### `state`

Where the service keeps secrets, grants and delegation grants. See [State stores](state.md).

| Setting | |
| --- | --- |
| `state.kind` | `memory`, `sqlite`, `postgres`, `sqlserver` or `kubernetes`. Required. |
| `state.path` | SQLite: the database's file. |
| `state.dsn` | PostgreSQL, SQL Server: the server, the database, the user. Never a password. |
| `state.auth` | `entra` (the service's Azure token), `aws` (an RDS IAM token; [AWS](aws.md#the-database-rds-iam-authentication)) and `gcp` (Cloud SQL IAM; [GCP](gcp.md#the-database-cloud-sql-iam-database-authentication)) - PostgreSQL only -, `vault` (a database secrets engine's lease; [OpenBao and Vault](vault.md#the-databases-credentials)) or `password`. |
| `state.password_env`, `state.password_file`, `state.password_ref` | `auth: password`: where the password is - one of them. `password_ref` is `ref+k8s://…`, `ref+azkv://…`, `ref+vault://…`, `ref+aws://…`, `ref+gcp://…` or a named source's, outside every `material` allowlist (every source of its kind). |
| `state.vault` | `auth: vault`: `{mount, role, source, set_role}` - the engine's mount and role (`<mount>/creds/<role>`), a named vault source's connection (empty: `vault:`), and `set_role`, the group role every lease's user is granted: required on PostgreSQL, refused on SQL Server. |
| `state.max_open_conns` | The connection pool; default 10. |
| `state.mac` | SQL stores: check every row's MAC - who may use what cannot change without the KEK (spec 014). On by default since 0.4 (spec 022); `false` turns the checks off. See [State](state.md#the-sql-stores-mac-statemac). |
| `state.namespace` | Kubernetes: where the resources are. The pod's own by default; required outside a pod. |
| `state.instance` | Kubernetes: the installation's id, in every MAC. The namespace by default; keep it stable. |

### `keys`

The key-encryption key the material is sealed under. See [Encryption](encryption.md). Required for every
store but `memory`.

| Setting | |
| --- | --- |
| `keys.kind` | `local`, `azurekeyvault`, `vault`, `awskms` or `gcpkms`. |
| `keys.key_env`, `keys.key_file` | `local`: a 32-byte key, base64. |
| `keys.key` | `azurekeyvault`: `https://<vault>/keys/<name>`, with no version; `vault`: the Transit key's name. |
| `keys.mount` | `vault`: the Transit mount; default `transit`. |
| `keys.key`, `keys.mac_key` | `awskms`: two KMS keys' ARNs, a symmetric encryption key and an HMAC key. See [AWS](aws.md#the-kek-two-keys). `gcpkms`: a crypto key and a MAC key's version; see [GCP](gcp.md#the-kek-a-key-and-a-mac-version). |
| `keys.data_key_max_age` | A data key older than this is replaced for new values; default `720h`. |
| `keys.cache_ttl` | How long an unwrapped data key stays in memory; default `5m`. |
| `keys.previous` | KEKs data keys may still be under, read only, during a [move to another KEK](encryption.md#moving-to-another-kek): a list of `{kind, key_env, key_file, key, mount, mac_key}`. |

### `material`

Where references may read. See [References](references.md).

| Setting | |
| --- | --- |
| `material.azkv.allow` | `[{vault: corp-vault, prefixes: [lake-, duckdb-], keys: [sql-backup]}]`: the vaults, the secret-name prefixes (none: all), and the prefixes of the keys an unwrap may use (`mint+unwrap://azkv/`, spec 039; none: no key). `sign_keys`: the prefixes of the keys a sign secret may reference (spec 046). |
| `material.azkv.cache_ttl` | Keep a value read for this long; default `0` (none), at most `5m`. |
| `material.azkv.dns_suffix` | Another cloud's Key Vault suffix; default `.vault.azure.net`. |
| `material.k8s.allow` | `[{namespace: data-team, prefixes: [duckdb-]}]`: the namespaces, and the Secret-name prefixes (none: all). |
| `material.vault.allow` | `[{mount: secret, prefixes: [duckdb/]}]`: the KV v2 mounts, and the path prefixes (none: all). Needs `vault:`. |
| `material.vault.cache_ttl` | Keep a value read for this long; default `0`, at most `5m`. |
| `material.aws.allow` | `[{prefixes: [duckdb/]}]`: Secrets Manager names' prefixes (an entry with none: all). Needs `aws.region`. `sign_keys`: the KMS keys a sign secret may reference (spec 046); an entry of `sign_keys` only admits no secret. |
| `material.aws.cache_ttl` | Keep a value read for this long; default `0`, at most `5m`. |
| `material.gcp.allow` | `[{project: corp-data, prefixes: [duckdb-]}]`: the projects (their ids, never numbers), and the secret-name prefixes (none: all). `sign_keys`: starts of `<location>/<keyring>/<key>` a sign secret may reference (spec 046); an entry of `sign_keys` only admits no secret. |
| `material.gcp.cache_ttl` | Keep a value read for this long; default `0`, at most `5m`. |
| `material.sources` | Named sources (spec 008): `[{name, kind: vault \| azkv \| aws \| gcp, vault: {…}, azure: {identity, client_id, tenant_id}, aws: {region, role_arn}, allow, cache_ttl, dns_suffix}]`. `ref+<name>://`. See [Named sources](references.md#named-sources). |

### `azure`

The service's own identity on Azure: for Key Vault, and for a database login by Entra token.

| Setting | |
| --- | --- |
| `azure.identity` | `managed` (a managed identity), `workload` (AKS workload identity: the pod's federated ServiceAccount token) or `default` (`DefaultAzureCredential`: the az CLI's login, for development). |
| `azure.client_id` | `managed`: a user-assigned identity's client id. `workload`: overrides the webhook's `AZURE_CLIENT_ID` - that identity needs a federated credential for this ServiceAccount (`system:serviceaccount:<ns>:<sa>`) and the cluster's issuer. |

`default` is for development. Its chain also takes a client secret from the environment
(`AZURE_CLIENT_SECRET`), which is a static secret. Production runs `managed` (Container Apps) or `workload` (AKS).

### `aws`

The service's own identity on AWS (spec 012): for KMS, Secrets Manager, RDS. See [AWS](aws.md).

| Setting | |
| --- | --- |
| `aws.region` | The region the service calls. Required when `aws` is used. |
| `aws.endpoint_url` | Another endpoint for every AWS API (a VPC endpoint, an emulator). |
| `aws.static_credentials` | `allow`: keys from the environment are admitted (development, tests); refused otherwise. |
| `aws.role_arn` | A role assumed with the service's identity (in a named source: another account). |

### `gcp`

The service's own identity on GCP (spec 012): Application Default Credentials. See [GCP](gcp.md).

| Setting | |
| --- | --- |
| `gcp.static_credentials` | `allow`: a service account key or a person's login is admitted (development, tests); refused otherwise. |

### `exchange` (per issuer)

The service's client at the issuer, for tokens minted for callers (`mint+exchange://`, `token_exchange` secrets). See
[Token exchange](token-exchange.md).

| Setting | |
| --- | --- |
| `client_id` | The service's client. With `key_file`, read from ZITADEL's key file when unset. |
| `client_auth` | `secret` (default), `azure`, `file`, `keyvault`, `key_file`, `vault`, `awskms` or `gcpkms`. |
| `client_secret_env` | `secret`: the variable holding the client secret. |
| `assertion_file` | `file`: a token read at each request (a projected ServiceAccount token). |
| `key`, `key_file` | `keyvault`: a Key Vault key URL. `vault`: a Transit key, `<mount>/<key>` (needs `vault`). `key_file`: ZITADEL's key file or a PEM key. `awskms`: an asymmetric KMS key's ARN (needs `aws`). `gcpkms`: an asymmetric key's version. |
| `kid`, `x5t` | What the JWT's header names the key by (`kid`; `x5t` for Entra's certificates). |
| `assertion_audience` | `issuer` (default) or `token_endpoint` (Entra). |
| `grant` | `token_exchange` (default; RFC 8693: Keycloak, ZITADEL) or `on_behalf_of` (Entra). See [Token exchange](token-exchange.md#entra-on-behalf-of-a-federated-credential). |
| `omit_client_id` | `file` only: leave `client_id` out of the request - Keycloak's federated client authentication refuses a `client_id` that is not the assertion's `sub`. `client_id` then names the client in the console only. |

### `sessions` (per issuer)

A second audience whose tokens are taken **only as a delegation's subject token** (spec 050): the API people present
their tokens to, when a server that acts for them brings that token as it is. As a bearer such a token is `401` on
every route. See [Token exchange](token-exchange.md#entra-a-users-token-brought-by-a-server-sessions).

| Setting | |
| --- | --- |
| `sessions.audience` | Required: that API's audience, as its tokens' `aud` has it. Another than the `audience` of any issuer listed. |
| `sessions.exchange` | The client that exchanges those tokens - that API's own - with the settings of [`exchange`](#exchange-per-issuer). Without it a grant is made from such a token, and nothing is minted under it. |

**Roles from an object**: a `roles_claim` or `groups_claim` that is an object gives its keys (ZITADEL's
`urn:zitadel:iam:org:project:roles`). An issuer whose claim points at an object used to get nothing, and now
gets the keys: check the claim it names.

**Roles from a string**: a `roles_claim` or `groups_claim` that is a plain string is one role or group, whole: it is
never split at spaces or commas (spec 053). Check here too that the setting names the claim you mean.

**Keycloak's groups**: put `multivalued: "true"` in the config of the group membership mapper. Without it, simultaneous
first logins may now and then get the groups as a string, or no groups at all (seen on Keycloak 26.6.4). The service
reads the string; for a claim that is absent it can do nothing, and that person has no groups until the next token.

### `vault`

OpenBao or HashiCorp Vault (spec 007): the KEK in Transit (`keys.kind: vault`), `ref+vault`, `client_auth: vault`. See
[OpenBao and Vault](vault.md).

| Setting | |
| --- | --- |
| `vault.address` | `https://…` (http only to this machine). |
| `vault.namespace` | A namespace, when one is used. |
| `vault.ca_file` | A private CA; the system's roots otherwise. |
| `vault.auth.method` | `kubernetes`, `jwt` or `token_file`. |
| `vault.auth.mount`, `vault.auth.role` | The auth method's mount (default: the method's name), and the role. |
| `vault.auth.jwt_file` | `jwt`: the token to log in with. `kubernetes`: the pod's own by default. The chart's `vaultToken` sets it. |
| `vault.auth.token_file` | `token_file`: the token a Vault Agent writes, read again when it changes. |
| `keys.kind: vault`, `keys.key`, `keys.mount` | The Transit key, and its mount (default `transit`). |

### `ui`

The management console (spec 010) at `/ui/`, and its API at `/admin/v1`: administrators only. See
[Console](console.md).

| Setting | |
| --- | --- |
| `ui.enabled` | `true` (default: an upgrade serves the console with no change of configuration). `false`: no `/ui/`, no `/admin/v1`. |
| `ui.environment` | A label for the console's badge (`prod`, `staging`); unset, none. |
| `ui.allowed_origins` | The hosts that mount the console as a microfrontend (`https://platform.example`): CORS on `/ui/mfe/`, `/v1` and `/admin/v1`, for them only. |
| `ui.frame_ancestors` | Pages that may frame `/ui/`; none by default. |
| `ui.connect_src` | More origins the sign-in calls, for an IdP whose token or user-info endpoint is on another host than its issuer (Google: `https://oauth2.googleapis.com`; Entra: `https://graph.microsoft.com`). |

Origins are written as a browser sends them: `https://host[:port]`, no path, no default port, no wildcard.

People sign in with the issuers that have a `client_id`: register `<public_url>/ui/callback` as a redirect
URI of that client.

### `cors`

Web pages that run tresor in DuckDB-wasm call the service from the browser, across origins (tresor's protocol,
*Browsers*; spec 022).

| Setting | |
| --- | --- |
| `cors.allowed_origins` | The pages' origins (`https://notebook.example`): CORS on discovery (`/.well-known/duckdb-secrets`) and `/v1`, for them only. |

- The preflight allows the protocol's methods and the headers `Authorization`, `Content-Type`, `Accept`,
  `Delegation`, `If-Match`, `If-None-Match`, `traceparent`; answers expose `ETag` and `X-Request-Id`. No credentials: no cookie is
  sent or honoured, the bearer token is the only one.
- Separate from `ui.allowed_origins` (the console's hosts): neither list implies the other.
- An origin as a browser sends it: `https://host[:port]` (http only to this machine), no path, no wildcard.
- The page's sign-in is the IdP's: register the page's origin there too (a SPA client, CORS on its token endpoint).

### `dynamic`

[Generated parameters](generated.md) (spec 023).

| Setting | |
| --- | --- |
| `dynamic.login_hosts` | The hosts a [service login](generated.md#service-logins) may call: a name, or `*.domain`. Empty: no login calls out. |
| `dynamic.identities` | The workload identities and client keys a [rule or a `jwt_assertion`](generated.md#a-key-a-workload-identity-jwt_assertion-and-rules) may use: `name` (once each) and `kind`, and per kind: `azure` - `client_id`, `scopes`, `destinations`; `gcp` - `service_account`, `scopes`, `destinations`; `aws_rds` - `role_arn`, `endpoints`, `users`, `destinations`; `aws_sts` - `role_arn` (required), `duration` (15m-12h, default 1h), `destinations`; `jwt` - `client` (as `exchange`: `client_auth` `keyvault`, `vault`, `awskms`, `gcpkms` or `key_file`), `audience`, `token_urls`; `snowflake` - `account` (no `.`), `user`, `public_key_fp`, `client` (`client_auth` and `key` or `key_file` only), `token_urls`. Another kind's field is refused; every kind but `jwt` and `snowflake` lists its `destinations`. |
| `dynamic.margin` | `expires_at` is this long before what was generated expires, at most half of what is left: up to `1h`; unset (or `0`), `10m`. |

### `mint`

[SQL Server backup keys](backup-keys.md) (spec 039): the mint. The keys themselves are secrets
(`tresor_unwrap_key`, or `ref+` references): nothing to configure but their sources' allowlists.

| Setting | |
| --- | --- |
| `mint.burst` | The mints one caller may make at once on one secret (a token bucket per caller and secret): 1-10000; unset, `64` - a striped backup's files. |
| `mint.per_second` | The bucket's refill per second: 1-10000; unset, `8`. Past it a mint is `429 rate_limited` with `Retry-After`. The same bounds apply to each key's bucket (per key and certificate); under a delegation grant the caller is the server. Per replica. |
| `mint.cache_ttl` | The `cache_ttl` a mint answers - how long tresor may reuse the value, in memory, for the same caller, secret version, input and context: up to `1h`; `0`, none (every use a request); unset, `5m`. |

### `sign`

[Signing keys](signing.md) (spec 045): where the service makes the keys of secrets that sign
(`mint+sign://generate`), and the Transit keys made outside that a secret may reference.

| Setting | |
| --- | --- |
| `sign.keys` | Where new keys are made. `sealed` (the default): the service's own store, each key sealed in its secret's row under the KEK. `transit`: Vault/OpenBao Transit, through the `vault:` connection. `azkv`, `aws`, `gcp`: Azure Key Vault, AWS KMS, Google Cloud KMS (spec 046). |
| `sign.azkv` | `vault` (a name, or its URL) given whole to the keys the service makes; `hsm`: the `-HSM` kinds. The top-level `azure:` identity. |
| `sign.aws` | `region`: where its keys are made, required with `sign.keys: aws`. Keep it set while keys made there remain. `tag`: the value of their tag `tresor-sign` (default `true`), one of the deployment's own. The top-level `aws:` identity. |
| `sign.gcp` | `project` (its id, not its number), `location`, `keyring`: the key ring given whole; `hsm`: protection level HSM. The service's GCP identity. |
| `sign.transit.mount` | The Transit mount the service makes keys in: unset, `transit`. |
| `sign.transit.prefix` | The start of their names, which the service's Vault policy grants: unset, `tresor-sign-`. A reference never names one of these. |
| `sign.transit.allow` | Transit keys made outside a secret may reference (`mint+sign://transit/<mount>/<key>`): `[{mount, prefixes}]`, no prefixes meaning every key of the mount. |

The rate limit and `cache_ttl` are the mint's (`mint:` above). Keys made outside in a cloud store are admitted by
the references' allowlists (`sign_keys` in `material.azkv`, `material.aws`, `material.gcp` and named sources of those kinds):
[Signing keys](signing.md#keys-made-outside).

### `audit`, `telemetry`

See [Observability](observability.md).

| Setting | |
| --- | --- |
| `audit.level` | `all` (default), `changes` (no successful read, inspection, list or whoami; a reveal is kept), or `off` (nothing). |
| `telemetry.traces` | `true` (default): spans under tresor's trace. `false`: the audit's `trace_id` only. |

OpenTelemetry's export uses its standard variables: `OTEL_EXPORTER_OTLP_ENDPOINT` (nothing is exported
without one), `OTEL_SERVICE_NAME`, `OTEL_RESOURCE_ATTRIBUTES`, `OTEL_SDK_DISABLED`.
