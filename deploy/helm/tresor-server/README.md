# tresor-server Helm chart

The `duckdb-secrets/1` service behind [tresor](https://github.com/hugr-lab/tresor), on any state store:
Kubernetes (custom resources, no database), PostgreSQL, SQL Server, SQLite. See
[the docs](https://hugr-lab.github.io/tresor-server/) and spec 003.

```bash
helm install tresor oci://ghcr.io/hugr-lab/charts/tresor-server -n tresor --create-namespace -f values.yaml
```

Kubernetes 1.30 or later.

## Values

- `config` is the service's own configuration (its `server.yaml`), as documented on the site. The chart sets
  `listen`, and when unset `tls` (offload), `keys` (local, from `localKEK`) and with SQLite `state.path`. A
  render that the service would refuse fails: no issuer, no KEK, a path off the volume. It derives the rest
  from `config`:
  - `state.kind: kubernetes` brings in the CRDs, a Role on them, and the admission policy;
  - `material.k8s.allow` gets a Role per namespace (`get` on Secrets);
  - `state.password_ref: ref+k8s://…` gets a Role on that one Secret, by name.
- `config.ui`: the management console at `/ui/` (on by default), served through the same Service and ingress;
  `ui.allowed_origins` for a platform mounting it as a microfrontend. See
  [Console](https://hugr-lab.github.io/tresor-server/console/).
- `localKEK.secretName`: a local KEK from a Secret (32 bytes, base64), mounted for `keys.key_file`.
- `localKEK.previousSecretName`: during a move to another KEK (spec 011), the old local KEK from its Secret,
  mounted and listed in `keys.previous` (read only) until `tresor-server rewrap` has moved every data key.
- `workloadIdentity`: AKS workload identity (`azure.identity: workload`), with the pod's label and the
  ServiceAccount's annotation.
- `tlsSecret`: TLS in the pod itself. Otherwise `tls.offload`, with TLS at the ingress.
- `env`, `extraVolumes`: a client secret (`exchange.client_secret_env`), a private CA (`SSL_CERT_DIR`, which
  adds to the system's roots; `SSL_CERT_FILE` would replace them, and Key Vault's TLS with them). Not
  `TRESOR_*` settings: the RBAC and the volumes are derived from `config`, which they would override.
- `replicas`: 2 by default. SQLite and memory always run one; SQLite on a PersistentVolumeClaim, with
  `strategy: Recreate`. Give SQLite block storage: a WAL on Azure Files or NFS is not safe.
- `exchangeToken`: a projected ServiceAccount token, with the audience the identity provider expects. It is for
  an issuer's `exchange.client_auth: file`, at `/var/run/tresor/idp-token/token` (Keycloak's federated client
  authentication). ZITADEL's key file (`client_auth: key_file`) is mounted from a Secret with
  `extraVolumes`.
- `vaultToken`: a projected ServiceAccount token for the Vault login (`vault.auth.method` `kubernetes` or `jwt`),
  bound to the Vault role's audience, at `/var/run/tresor/vault-token/token`; `vault.auth.jwt_file` is set to it,
  and so is a named source's (`material.sources[].vault.auth.jwt_file`, spec 008).
  Vault's private CA goes in with `extraVolumes`, named by `vault.ca_file`. See
  [OpenBao and Vault](https://hugr-lab.github.io/tresor-server/vault/).
- `configTemplate: true`: `config` is rendered through `tpl` with the chart's context first - an umbrella chart's
  `global` values (a database host, an issuer, a namespace) in tresor's settings:
  `dsn: "host={{ .Values.global.database.host }} dbname=tresor sslmode=verify-full"`. Off by default; on, a literal
  `{{` in `config` is written `{{ "{{" }}`. The RBAC and checks the chart derives from `config` see the rendered one.
- `namespaceOverride`: every object in this namespace instead of the release's (an umbrella chart installs the
  service beside others). It must exist: Helm creates only the release's.
- `clusterIssuer`: the service's projected token and the cluster's CA at `/var/run/tresor/cluster/`, for an issuer
  of the cluster's own ServiceAccounts (its `ca_file`, `discovery_token_file`; spec 026). See
  [Kubernetes](https://hugr-lab.github.io/tresor-server/kubernetes/#the-clusters-own-accounts).
- `seed`: secrets seeded at a deploy (spec 044). A post-install and post-upgrade hook Job runs `tresor-server seed`,
  a client of the service's API, as its own ServiceAccount through the cluster's issuer (`seed.issuer`, one of
  `config.issuers`); the chart makes that account an administrator of every secret, by its subject. Each secret is
  created if absent, never overwritten; its grants are put again at every deploy; a hand-off (a Secret here) not
  given yet is skipped; `deleteHandoffs` drops one once its secret exists. See
  [Kubernetes](https://hugr-lab.github.io/tresor-server/kubernetes/#seeded-secrets).
- `rbac.secrets: false`: the Roles on Secrets (`material.k8s.allow`, `state.password_ref`) are yours to make.
- `networkPolicy`: with `tls.offload` the pod serves plain HTTP - bearer tokens on the pod network. Let only
  the ingress controller reach it (`networkPolicy.from`).

## On the Kubernetes store

- **The CRDs** are in `crds/`. Helm installs them on every first install, whatever the store, and never
  upgrades or deletes them. On another store, or without cluster rights, install with `--skip-crds`. An
  upgrade that changes them says so: apply the new chart's first -
  `helm pull oci://ghcr.io/hugr-lab/charts/tresor-server --version <version> --untar && kubectl apply --server-side -f tresor-server/crds/`. Variables (spec 004)
  brought `TresorVariable`, the use-by-type rules (spec 042) `TresorSecretType`: an install from before needs them
  applied, or the service does not start.
- **The admission policy** is cluster-scoped, so installing it needs cluster rights. It lets only the
  service's ServiceAccount write the resources. The garbage collector may delete minted tokens (the one
  kind with an owner); the namespace controller may delete only while the namespace is being deleted.
  - `admissionPolicy.enabled: false` turns it off, for an older cluster or an install without cluster rights.
  - Without it, a hand edit is still refused by the MAC, but a rollback is not.
- **One installation per namespace.** A second release's policy admits only its own ServiceAccount: the two
  would lock each other out. Keep `config.state.instance` stable (the namespace by default), so a backup
  restored with the same KEK verifies.
- **A restore** (Velero) writes the resources as another account: remove the policy's binding for its
  duration.

## The namespace

- Whoever can create pods in the service's namespace, create a token for its ServiceAccount
  (`serviceaccounts/token`) or impersonate it can act as the service: read its resources and its Secrets,
  and write past the policy. Keep these rights to the platform's operators.
- `material.k8s.allow` may not name this namespace: the service's own credentials are there.
