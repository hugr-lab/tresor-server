---
title: Upgrading
---

# Upgrading

**When**: a new version of the service, or of the chart.

**Who**: the platform operator.

## What happens at start

- **Migrations run at start**, one replica at a time (a lock in the database). The Kubernetes store has none: its
  CRDs are the chart's.
- **An older binary refuses a database migrated by a newer one**, never writes it. Going back is a restore.
- A command run with a newer image than the service's migrates the database too: run the service's own version
  ([Running a command](commands.md)).

## Steps

1. **Read the release notes** ([GitHub releases](https://github.com/hugr-lab/tresor-server/releases)) of every version between the running one and the new one: a step of its own, a
   CRD changed, a setting renamed.
2. **Back up** the database, or the namespace's `tresor` resources ([Backup and restore](backup-restore.md)).
3. **The CRDs** (Kubernetes store): Helm installs `crds/` on the first install only, and never upgrades them. An
   upgrade that changes them says so: apply them first.

   ```sh
   helm pull oci://ghcr.io/hugr-lab/charts/tresor-server --version <chart version> --untar
   kubectl apply --server-side -f tresor-server/crds/
   ```

   Variables (spec 004) brought `TresorVariable`, the use-by-type rules (spec 042) `TresorSecretType`: an install
   from before needs them, or the service does not start.
4. **The image**, in an upgrade of its own - not with a configuration change:
   - **Kubernetes**: `helm upgrade` with the new chart version (its `appVersion`) or `image.tag`. The
     `refsBeforeUpgrade` hook does not run when the image changes.
   - **Container Apps**: the recipe again with `-p image=ghcr.io/hugr-lab/tresor-server:v<version>`. A release
     tag, never a `sha-*` test build.
   - **ECS**: `terraform apply -var image=ghcr.io/hugr-lab/tresor-server:v<version>` (the recipe's `image`).
   - **Cloud Run**: `terraform apply -var image_tag=v<version>` (`image` only for an image of your own registry).
   - **Docker, a VM**: the new image or binary, one replica at a time.
5. **The version's own steps**, once every replica runs it (below).

## Steps a version asks for

### Authenticated data keys (spec 003)

Data keys made before carry no tag, and every value sealed under them is refused (`500`) until they are tagged.
Once, with the new version:

1. **Key Vault**: give the KEK the `sign` operation (`az keyvault key set-attributes --vault-name <vault> --name
   <key> --ops wrapKey unwrapKey sign`, or rotate it with those operations), and the service's identity the
   custom role (get, wrap, unwrap, sign) on the key ([Encryption](../encryption.md#the-root)).
2. **`rewrap -tag-untagged`**: it tags the data keys that have none - you vouch for the store as it is - and logs
   each one. No job runs it: on Kubernetes, a job rendered from `<fullname>-rewrap` with its arguments changed
   ([Running a command](commands.md#kubernetes-the-chart)); on Container Apps, not supported by the recipe; a VM:

   ```sh
   tresor-server rewrap -tag-untagged -config server.yaml
   ```

### The SQL stores' MAC (spec 014; on by default since 0.4)

From 0.4 the checks are on unless `state.mac: false`. A database whose rows were all written by 0.2 or later
needs nothing. One with rows from before 0.2 (no MAC) makes the start stop, naming how many:

1. `mac` (`<fullname>-mac`, `<prefix>-mac`; on SQLite with the service stopped) with the new version. Rows with no
   MAC, or a stale one, get one: you vouch for the database. A row that cannot be given one (its data key gone) is
   named, and the command exits `1`.
2. Start the service. To start first and fill later: `state.mac: false` for now
   ([Changing the configuration](configuration.md)), then remove it after `mac`.

- The refused start has already migrated the database (the MAC's columns come with it): going back to a version
  before 0.2 means restoring the backup.
- `rewrap` and `reseal` open the store as the service does: on such a database they stop with the same message -
  `mac` first, or `TRESOR_STATE__MAC=false` for that run.

### Upgrading to 0.4 (spec 022)

- **`state.mac` on by default** on the SQL stores (above): a database with rows from before 0.2 needs `mac` once,
  or the start stops and says so. See [State](../state.md#the-sql-stores-mac-statemac).
- **A row whose MAC does not verify is refused** (a read fails, a list leaves it out), where before, with the
  setting unset, it was served and logged: before the upgrade, 0.3's log warns `a row's MAC does not verify`
  for each; after, `tresor.state.left_out` counts them. `mac` gives them a MAC again, if you vouch for them.
- **`cors.allowed_origins`, new**: web pages running tresor in DuckDB-wasm, apart from the console's
  `ui.allowed_origins` ([Configuration](../configuration.md#cors)). Nothing changes until it is set.
- **Signed artifacts**: the image and the chart can be verified before an upgrade
  ([Security](../security.md#verifying-the-artifacts)).

Nothing else: no migration of the Kubernetes store, no CRD changed, no setting renamed.

### Upgrading to 0.5 (spec 023)

- **Kubernetes store: apply the CRDs first** (step 3: the 0.5 chart's `crds/`): `TresorSecret` and
  `TresorVariable` have a new field, `dynamic`. With the old CRDs the API server drops it, and a secret with
  generated parameters is refused (its MAC no longer verifies).
- **The SQL stores** migrate at start (a column, `dynamic`): nothing to do.
- **Roll out every replica before writing a generated parameter**: a replica still on 0.4 serves `mint+…` as the
  text it is.
- **`provider: token_exchange` is served as `config`**, the consumer's provider: nothing reads the old name. Its
  `expires_at` is now the token's expiry less `dynamic.margin` (at most half of what is left), not the expiry
  itself: a client fetches a new token sooner.
- **Secrets written before**: not dynamic, so a `mint+…` or `${…}` stored in one is served as it is, until the
  secret is written again. Only an escape changes: `$${` is served as `${`, `mint++` as `mint+`.
- **New, off until set**: service logins call nothing until `dynamic.login_hosts` lists a host; rules and
  `jwt_assertion` use nothing until `dynamic.identities` lists an identity
  ([Generated parameters](../generated.md#service-logins)). A secret of type `tresor_service_login` is never served.
- **ZITADEL key files**: a machine user's key (`userId`, no `clientId`) is now read as that user's client - an
  `exchange.key_file` of such a key names its client by it.

### Upgrading to 0.5.1

- **Nothing to do**: tresor's extension at a newer commit (the docs); no migration, no setting.

### Upgrading to 0.6 (spec 024)

- **Nothing to migrate**: no column, no CRD change (variables' `dynamic` came with 0.5).
- **Variables take generated values** (`mint+exchange://`, `mint+claim://`, `mint+login://`, `${…}`), served
  `sensitive` with an `expires_at` (tresor spec 037). Roll out every replica before writing one: a replica on 0.5
  serves it as the text it is.
- **A variable written before** is served as written, but for its escapes (`mint++`, `$${`); written again, a text
  that is not a valid generator is refused - write it escaped.
- **A login's scope** begins with the base URL it calls, then base URLs or `variable://<name>` only (a rule's: any
  scheme, within its identity's destinations).
- **A sandboxed DuckDB** (tresor spec 036) stops tresor's own requests: name the service's and the issuers' URLs in
  `allowed_directories` ([Security](../security.md#a-sandboxed-duckdb)).

### Upgrading to 0.7 (spec 026)

- **Nothing to migrate**: no column, no CRD change.
- **New, off until set**: `namespaceOverride` and `clusterIssuer` in the chart; an issuer's `ca_file` and
  `discovery_token_file` ([Kubernetes](../kubernetes.md#the-clusters-own-accounts)). `discovery_token_file` needs
  `ca_file`.
- **The chart's objects now name their namespace** (`metadata.namespace`): the same one as before unless
  `namespaceOverride` is set.

### Upgrading to 0.7.1

- **Nothing to do**: Go 1.27.3, a security release, in the binary and the image.

### Upgrading to 0.7.2 (specs 027, 028)

- **Nothing to migrate**: no column, no CRD change; nothing changes until set.
- **`state.auth: vault`** (spec 027): the state's database credentials from a Vault/OpenBao database secrets
  engine, a user per lease; on PostgreSQL `state.vault.set_role` names the group role that owns the tables
  ([OpenBao and Vault](../vault.md#the-databases-credentials)). A database already in use moves to it once its
  tables belong to that group role (`ALTER TABLE … OWNER TO tresor_owner`, or `REASSIGN OWNED BY`).
- **`configTemplate`** (spec 028, the chart): `config` rendered through `tpl` - off by default, the render
  unchanged.

### Upgrading to 0.7.3 (spec 029)

- **Nothing to migrate**; the chart and the configuration are unchanged.
- **The TLS certificate is read again when it changes** (every 30 s): a renewal in place needs no restart. A bad
  new pair leaves the old one serving, and readiness's `tls` check says so (degraded).

### Upgrading to 0.7.4 (spec 030)

- **Nothing to migrate**; nothing changes until set.
- **`whoami` names the person** (`name`), for people to read; a delegation grant made before 0.7.4 has none (a
  new session carries it).
- **An issuer's `ignore_roles`**: roles never taken as principals - before adding one, check no grant or
  `policy.admins` names those roles.

### Upgrading to 0.7.5 (spec 031)

- **Nothing to migrate**; nothing changes until set.
- **An actor by role** (`policy.actors`, `role:<name>` with its `issuer`): before adding one, check who can give
  the role in the identity provider - every client given it acts for users.
- **A delegation grant is presented by a service token of its own client**: a grant used with another kind of
  token of the same identity stops working.

### Upgrading to 0.8.0 (specs 032-034)

- **Nothing to migrate**; nothing new changes until set.
- **A client secret without a client id is sent in the form**: an `oauth2_password` or `oauth2_refresh` login
  with a `client_secret` and no `client_id` sent HTTP Basic with an empty user before - check such a login
  still logs in, or give it its `client_id`.
- **New**: Snowflake through Horizon ([Generated parameters](../generated.md#snowflake-iceberg-through-horizon):
  a PAT with no `client_id`, the `snowflake` identity kind, per user by `mint+exchange`); the Docker recipe
  ([Docker](../docker.md)).
- **The recipes' defaults** (Terraform, Compose) are v0.8.0: `terraform apply` with no `image` moves to it.

### Upgrading to 0.8.1

- **Nothing to migrate**, no change in the service: the docs install tresor from DuckDB's community extensions;
  tresor's conformance suite runs at tresor v0.1.1; the recipes' defaults are v0.8.1.

### Upgrading to 0.8.2 (specs 035-037)

- **Nothing to migrate**; no setting changes.
- **A security fix**: go-jose v4.1.6 (CVE-2026-116587, a DoS when parsing JWKs with RSA keys - the service parses
  its issuers' keys). Upgrade.
- **The console**: the secret editor on a narrow window; a variable made per caller is no longer called a reference.
- **The docs**: versioned (the latest release at the root, `/next/` for main), a [Quickstart](../quickstart.md), and
  [Using the console](../console-guide.md) with screenshots. The recipes' defaults are v0.8.2.

### Upgrading to 0.8.3

- **Nothing to migrate**; no setting changes. **Upgrade**: go-jose v4.1.7 fixes five advisories that affect
  v4.1.6 - denials of service on JWS/JWE JSON serialization and on verifying certificates, unprotected JWE headers
  overriding empty protected ones, panics on an RSA key's thumbprint and on claim matching. The recipes' defaults are
  v0.8.3.

### Upgrading to 0.8.4

- **Nothing to migrate**; no setting changes. **Upgrade**: Go 1.27.4 (GO-2026-6859 / CVE-2026-97054, an HTTP/1
  server crash in `net/http`) and golang.org/x/net v0.62.0 (CVE-2026-78661, a denial of service in `x/net/html`), in
  the binary and the image. The recipes' defaults are v0.8.4.

### Upgrading to 0.8.5 (spec 038)

- **Nothing to migrate**; nothing changes until set. **New**: an issuer's `role_rules` (roles by the token's
  subject) - SPIFFE workloads, SPIRE as an issuer ([SPIFFE workloads](../spiffe.md)).
- **An issuer's keys are read again when they change**: a key an issuer stops publishing stops verifying within a
  readiness check (30 s), not at the next restart. The recipes' defaults are v0.8.5.

### Upgrading to 0.9.0 (spec 039)

- **Nothing to migrate**; nothing changes until set. **New**: SQL Server backup keys whose private key never
  reaches a DuckDB ([SQL Server backup keys](../backup-keys.md)) - tresor's computed parameters (its specs/048 and
  050): `POST /v1/secrets/{name}/mint` (`{param, operation, input, context}`), `capabilities.mint`; a param of any name
  holding a `mint+unwrap://` reference is served as stored, and computed by the service. It needs **tresor 0.2.0**. The key is a secret like any,
  written by an administrator: a key record of the service's own type `tresor_unwrap_key`
  (`mint+unwrap://key/<name>`, never served, as a service login), a secret in a vault
  (`mint+unwrap://ref+<source>://…`), or a key in Azure Key Vault (`mint+unwrap://azkv/<vault>/<key>`, OAEP only).
  SQL Server 2017-2022's PKCS#1 v1.5 and 1024-bit keys are served for the first two, and EKM keys (SQL Server
  Connector's, by their thumbprints) in Key Vault. Settings: `mint` (its rate limits and `cache_ttl`), with
  defaults ([Configuration](../configuration.md)).
- **A replace that changes a secret's type into or out of `tresor_service_login` or `tresor_unwrap_key` is now
  refused** (`422`): delete the secret and write it anew instead.
- **One check before you start**: a named reference source called `key` is now refused (the name is reserved for
  `mint+unwrap://key/…`): rename it, and the references that use it.
- **For a key in Key Vault**: `material.azkv.allow[].keys` (or a named azkv source's `allow[].keys`) - the key-name
  prefixes an unwrap may use. An entry without `keys` admits no key: an allowlist written for `ref+azkv://` secrets
  does not open its vault's keys to an unwrap. The service's own KEK and signing keys are never admitted.
- **A security fix**: go.opentelemetry.io/otel 1.47.0 (GO-2026-6974). Upgrade.
- tresor's conformance suite now runs at tresor `86406d3` (its main with specs/050, released as tresor 0.2.0),
  with `mint.test` and `mint_v15.test` on every store. The recipes' defaults are v0.9.0.
- **The service refuses to start under `GODEBUG=fips140=only`**: the unwrap needs PKCS#1 v1.5, RSA keys under 2048
  bits and RSA-OAEP with SHA-1, which FIPS 140-3 mode refuses ([SQL Server backup keys](../backup-keys.md#security)).

### Upgrading to 0.9.1

- **Nothing to migrate**; no setting changes. The unwrap's `PLAINTEXTKEYBLOB` check runs in constant time
  (`crypto/subtle`): its time tells nothing of a decrypted plaintext. [SQL Server backup keys](../backup-keys.md)'
  examples give the secret's scope as mssql matches it, the backups' path prefix (`az://backups/sales/`). The
  recipes' defaults are v0.9.1.

### Upgrading to 0.10.0 (specs 040, 042)

- **Kubernetes store: apply the CRDs first.** This version brings `TresorSecretType`, which holds the use-by-type
  rules. Apply the new chart's `crds/` before the image (step 3 above), or the service does not start, naming the
  CRD. The chart's Role takes the new resource with the upgrade.
- **SQL stores: a migration.** `0008_secret_types` adds two tables, `secret_types` and `secret_type_grants`, at
  the first start. Back up first: an older binary refuses the database afterwards, so going back means a restore.
- **New, all optional:**
  - **Administrators of some types** ([Configuration](../configuration.md#administrators-of-some-types)). An entry
    of `policy.admins` may be a mapping `{principal, issuer, types}`:
    - such an administrator creates, replaces, annotates and drops secrets of its types;
    - it writes plain material only and grants nothing;
    - `whoami` gives it `permissions.create: {"types": [...]}` (tresor specs/057).
    A mapping without `types` is an administrator of every secret, from that issuer only. Lists of texts work as
    before.
  - **Use-by-type rules** ([Configuration](../configuration.md#use-by-type)). Administrators of every secret set
    them through `/admin/v1/types` or the console's Access screen (`type:<name>`):
    - a rule gives `use` on every secret of a type, existing ones included;
    - every replica reads the rules on each request;
    - the `/admin/v1/types` routes are served with the console turned off too.
  - **A statement's correlation id** ([Observability](../observability.md)). A client may send
    `X-Correlation-Id`, and the audit and the request log keep it as `correlation_id` (tresor specs/055).
- **Nothing else changes.** Admins listed as texts, grants and actors work as before. tresor's conformance suite
  now runs at tresor `0c8fe89` (its main after specs/057), with `scoped_admin.test` and `scoped_admin_limits.test`
  on every store. The recipes' defaults are v0.10.0.

### Upgrading to 0.10.1 (spec 043)

- **A fix: under a delegation grant, `use` is the user's own** (tresor specs/059,
  [Configuration](../configuration.md#issuers-policy)). Up to 0.10.0 a server reading for a user also passed on
  what was granted to the server itself. Now a user gets through a server only what they could use with their own
  login: their grants, and the use-by-type rules that name their principals. The server's actor rule must still
  list `use`.
- **Check before the upgrade: who is granted what.** A secret granted only to a server (a node, `role:query_node`)
  and read under a grant now answers `404` there. Grant the users or their roles instead, or name their roles in a
  use-by-type rule. The same holds for variables, `/mint` and per-user logins. Outside a grant, a server reads as
  itself, as before.
- **The exchanged token must carry the user's roles and groups.** They are taken at the exchange and kept for the
  grant (1 hour by default, 8 at most). A token exchange that drops them leaves the user `subject:` alone, which no
  grant names. To cut a user off at once, revoke their grants (`DELETE /v1/delegations?subject=subject:…`).
- **Refusals under a grant.** A verb the actor rule does not list is `403 actor_not_allowed`. A verb it lists that
  the user lacks is `403 no_verb`.
- **Nothing to migrate**; no setting changes. tresor's conformance suite runs at tresor `4175293` (its main after
  specs/059). The recipes' defaults are v0.10.1.

### Upgrading to 0.11.0 (specs 044, 045)

- **Nothing to migrate.** No migration and no CRD change. A key the service makes lives in its secret's own row,
  with the other params.
- **New, both optional:**
  - **Seeded secrets in the chart** ([Kubernetes](../kubernetes.md#seeded-secrets), spec 044):
    - `seed.*` values run `tresor-server seed`, a client of the API, as a post-install and post-upgrade hook;
    - the hook runs as its own ServiceAccount through the cluster's issuer (`seed.issuer`), which the chart makes an
      administrator of every secret by its subject;
    - a secret is created if absent and never overwritten; its grants follow the values;
    - a hand-off not given yet is skipped.

    Docker and VMs run the command by hand ([Running a command](commands.md#seed)).
  - **Signing** ([Signing keys](../signing.md), spec 045, tresor specs/060):
    - a secret signs with `mint+sign://…` through `POST /v1/secrets/{name}/mint` (operation `sign`);
    - with `mint+sign://generate`, the service makes the key: sealed in its own store (`sign.keys: sealed`, the
      default) or in Vault/OpenBao Transit (`sign.keys: transit`);
    - `public_keys` is computed on each read;
    - the console has a read-only **Signing keys** view.
- **For `sign.keys: transit`, extend the service's Vault policy.** Give it its prefix only: `create`, `read`,
  `update` and `delete` on `transit/keys/tresor-sign-*`, `update` on its `/config` and on `transit/sign/tresor-sign-*`
  ([OpenBao and Vault](../vault.md#the-policy)).
- **Refused now: a control character in a parameter's name** (`422`). Such names are kept for the service's own
  params. No DuckDB secret has one.
- **`tresor_signing_key` is one of the service's own types.** It cannot be listed in an administrator's `types`
  and no use-by-type rule names it.
- **Back up the state store.** It is the only copy of keys the service made in its sealed store. Restoring a backup
  restores them.
- **Versions.** tresor's conformance suite runs at tresor `55300ea` (its main after specs/060). The suite is the same
  as at specs/057; tresor's reference server does not serve `sign`. The recipes' defaults are v0.11.0.

### Upgrading to 0.11.1 (specs 046, 047, 048, 049)

- **Nothing to migrate.** No migration, no CRD change, no setting renamed. Every 0.11.0 secret and setting keeps
  its meaning.
- **New, optional: signing keys in the cloud key stores** ([Signing keys](../signing.md#where-the-keys-are),
  spec 046):
  - `sign.keys: azkv`, `aws` or `gcp`: the service makes its keys in a vault given to it whole (`sign.azkv.vault`),
    in a region with its own tag (`sign.aws.region`, `sign.aws.tag`), or in a key ring given to it whole
    (`sign.gcp`). Each store needs its role or policy, as the page says;
  - keys an operator made are attached as `mint+sign://<source>/…`, within the new `sign_keys` of the references'
    allowlists (`material.azkv`, `material.aws`, `material.gcp`, and named sources of those kinds). An Azure
    entry's `keys` stay the keys an unwrap may use, never sign's.
- **A link to the console's create form** may fill in the type and the name: `create/secret?type=…&name=…`
  ([Console](../console.md), spec 047). It fills in a form, nothing more.
- **More audit events at `audit.level: all`** ([The audit](../observability.md#the-audit), spec 048): a list of
  secrets or variables is `list`, with how many entries were served (`count`), and `whoami` is `whoami`, each
  with the caller's principal and roles. A DuckDB attaching lists, the console lists and asks whoami. `changes`
  leaves out the ones that succeeded.
- **Images from release tags only** (spec 049). `:edge` is no longer pushed, and the one in ghcr is stale: a
  deployment on `:edge` moves to a release tag. The Container Apps recipe's default image was `:edge`; it is
  v0.11.1 now, as the chart's `appVersion`. A `:sha-<short>` image is a test build, never for running
  ([Verifying the artifacts](../security.md#verifying-the-artifacts)).
- **Versions.** tresor's conformance suite runs at tresor `55300ea`, as in 0.11.0. The recipes' defaults are
  v0.11.1.

### Upgrading to 0.11.2 (specs 050, 051)

- **Nothing to migrate.** No migration, no CRD change, no setting renamed. Without `sessions` every 0.11.1 setting
  keeps its meaning.
- **New, optional: `issuers[].sessions`** (spec 050): a second audience, that of the servers' own API, taken only as
  the subject token of a delegation, with its own exchange client. On Entra a server cannot exchange a user's token
  for one this service exchanges again; with `sessions` it brings the user's token as it is
  ([Token exchange](../token-exchange.md#entra-a-users-token-brought-by-a-server-sessions)). A server that runs tresor
  needs `EXCHANGE 'none'` (tresor's specs/063, after 0.3.1).
  - **Set it once every replica runs 0.11.2.** An older version does not know the setting.
  - **The `service` rule must tell applications from people** in that audience's tokens too: in Entra add the
    optional claim `idtyp` to the servers' app registration as well as the service's.
- **A minted token's audience** is compared with one trailing `/` ignored: `https://storage.azure.com/` asked,
  `https://storage.azure.com` minted. A secret or a generator that names this service's own audience with a `/` more
  or less is refused now.
- **A renewed token for the wrong audience is `403 mint_refused`** with the reason; it was `503` (spec 051). It is
  the identity provider's configuration ([Incidents](incidents.md#minted-tokens-refused)); an alert on `503` no longer
  sees it.
- **Going back to 0.11.1**: first remove `sessions` and revoke the grants made through those servers. The older
  version would exchange their tokens with the wrong client, and keep the refusal in the grant.
- **Versions.** tresor's conformance suite runs at tresor `823ef84` (its main after specs/063). The recipes' defaults
  are v0.11.2.

### Upgrading to 0.11.3 (spec 052)

- **Nothing to migrate.** No migration, no CRD change, no setting added or renamed. Without `sessions` nothing changes.
- **With `sessions`, a secret may mint for that audience again**: the one people sign in to the servers with. 0.11.2
  refused to write it (`422`) or serve it (`403`). It is served to who reads it directly, with their own token; under a
  delegation grant it stays `403 mint_refused`. Keep its scope to those servers' addresses
  ([Token exchange](../token-exchange.md#entra-a-users-token-brought-by-a-server-sessions)).
- **On AKS use `client_auth: file`**, not `azure`: Entra refuses a workload identity's token as another application's
  assertion (`AADSTS700231`). The page said otherwise until now
  ([On AKS](../token-exchange.md#on-aks-the-pods-own-token)). The log of a refused client now says so (`hint`).
- **Going back to 0.11.2**: a secret for the `sessions` audience stays stored, and every read of it is refused.
- **Versions.** tresor's conformance suite runs at tresor `823ef84`, as in 0.11.2. The recipes' defaults are v0.11.3.

### Upgrading to 0.11.4 (specs 053, 054)

- **Nothing to migrate.** No migration, no CRD change, no setting added or renamed.
- **An application gets a delegation grant for its session on a server, as a person does** (an ETL job; spec 054). It was
  `422` where its token says it is an application's, as in Entra. What it reads there is what its roles and groups are
  granted. Only the server's own token is still refused. A server that brings its own token to another one is such an
  application too: that one can use what it is granted, for the session.
- **Entra's On-Behalf-Of for an application** is `403 mint_refused` with the reason (`AADSTS7000114`); it was `503`, as if
  the service's own client were refused ([Incidents](incidents.md#minted-tokens-refused)).
- **On Keycloak set `client_claim`**: `service: {claim: client_id, client_claim: client_id}`. By the default, `azp`, an
  application behind a server can be taken for that server's client
  ([Token exchange](../token-exchange.md#entra-a-users-token-brought-by-a-server-sessions)).
- **A `roles_claim` or `groups_claim` that is a plain string** is now one role or group, whole; it gave nothing (spec
  053). Check that these settings name the claims you mean: one that names `email` or `scope` now gives that text as a
  role or a group ([Configuration](../configuration.md)).
- **Going back to 0.11.3**: applications get no new grants where their token says what they are; those made live on until
  they expire.
- **Versions.** tresor's conformance suite runs at tresor `21558e0` (its specs/065). The recipes' defaults are v0.11.4.

## Check

- Every replica ready, on the new version: the console's Service screen names it.
- A secret written before the upgrade reads.
- `refs` exits `0` (`<fullname>-refs`, `<prefix>-refs`).
- No `500` in the log for a data key or a row.

## Back

- **Before a migration**: the old image.
- **After one**: the old binary refuses the database. Roll forward, or restore the backup from step 2 with the
  old image - writes made since are lost.
- **The MAC checks**: `state.mac: false` and deploy; the MACs stay written.
