# Specs

One **lightweight spec per change**: a short, honest document so decisions are written down and
reviewable. Same process as tresor's (`tresor/specs/README.md`).

1. Before (or alongside) a change, create `specs/NNN-slug/spec.md` from `TEMPLATE.md`.
2. A protocol change is specced in tresor first (`website/docs/protocol.md` is normative there), then here.
3. Keep the spec current; `Status: implemented` when it lands; reference it in the commit/PR.
4. Supersede, don't rewrite.

Research lives in the local, gitignored `design/` folder.

## Index

| Spec | Title | Status |
| --- | --- | --- |
| [001](001-architecture/spec.md) | tresor-server - state stores, KEK, material by reference, deployment, phases | implemented |
| [002](002-phase1-azure-mvp/spec.md) | phase 1 - the Azure MVP | implemented |
| [003](003-kubernetes/spec.md) | phase 3 - Kubernetes: the CRD store, ref+k8s, workload identity, the Helm chart | implemented |
| [004](004-variables/spec.md) | variables (tresor spec 018): a second namespace on every store, sealed | implemented |
| [005](005-observability/spec.md) | observability: the audit (stdout, OTLP), spans under tresor's trace, metrics | implemented |
| [006](006-exchange-without-secret/spec.md) | token exchange without a client secret; ZITADEL, for a stack with no Azure | implemented |
| [007](007-vault/spec.md) | OpenBao and HashiCorp Vault: the KEK in Transit, ref+vault, signing, no static secret | implemented |
| [008](008-named-sources/spec.md) | named material sources: ref+<name>://, more instances of a kind, each its own connection | implemented |
| [009](009-refs-command/spec.md) | `tresor-server refs`: the stored references the configuration would not resolve | implemented |
| [010](010-console/spec.md) | the management console: /ui/, /admin/v1, a microfrontend for the hugr platform | implemented |
| [011](011-kek-migration/spec.md) | moving to another KEK: `keys.previous` (read only), then `rewrap` | implemented |
| [012](012-aws-gcp/spec.md) | phase 4 - AWS and GCP: KMS as the KEK, Secrets Manager and Secret Manager as sources, no static secret | implemented |
| [013](013-entra-on-behalf-of/spec.md) | Entra On-Behalf-Of for `token_exchange` secrets: `exchange.grant: on_behalf_of` | implemented |
| [014](014-sql-mac/spec.md) | a MAC on the SQL stores: `state.mac`, who may use what authenticated | implemented |
| [015](015-policy-package/spec.md) | `internal/policy`: the permission model in a package of its own (a refactor) | implemented |
| [016](016-platform-contract/spec.md) | the console in the hugr platform: the microfrontend's contract, version 1 | implemented |
| [017](017-service-client-refused/spec.md) | the service's own client refused by the IdP: `503`, never stored in a grant | implemented |
| [018](018-reseal/spec.md) | `tresor-server reseal`: every row moved to the active data key, old data keys retired | implemented |
| [019](019-administration/spec.md) | administration: the commands as jobs, the runbooks, the data keys in view | implemented |
| [020](020-gcp-cloud-run/spec.md) | a GCP recipe: Cloud Run, Cloud SQL by Private Service Connect, in Terraform | implemented |
| [021](021-aws-ecs/spec.md) | an AWS recipe: ECS on Fargate, RDS by IAM in private subnets, in Terraform | implemented |
| [022](022-release-0.4/spec.md) | release 0.4.0: tresor's browsers (CORS), the MAC on by default, signed artifacts | implemented |
| [023](023-dynamic-params/spec.md) | dynamic parameters: any type, a value made on each read; service logins | implemented |
| [024](024-generated-variables/spec.md) | generated values in variables, as in secrets | implemented |
| [025](025-docs-ionos/spec.md) | the docs on hugr-lab.com too (IONOS), legal links on both | implemented |
| [026](026-cluster-install/spec.md) | an unattended install: the cluster's own accounts, namespaceOverride | implemented |
| [027](027-vault-database/spec.md) | the state's database credentials from a Vault database secrets engine | implemented |
| [028](028-chart-config-tpl/spec.md) | the chart's config through tpl (configTemplate) | implemented |
| [029](029-tls-reload/spec.md) | the TLS certificate read again when it changes | implemented |
| [030](030-whoami-name/spec.md) | whoami names the person; an IdP's own roles left out | implemented |
| [031](031-actor-role/spec.md) | a delegation actor by role | implemented |
| [032](032-snowflake/spec.md) | Snowflake: Iceberg through Horizon with generated tokens | implemented |
| [033](033-docker-compose/spec.md) | a Docker recipe: to try it (with Keycloak), on one host (behind Caddy) | implemented |
| [034](034-docs-pre-release/spec.md) | the docs before a release: what was stale, missing settings and checks | implemented |
| [035](035-docs-versions/spec.md) | versioned docs: the latest release at the root, Next under /next/, only the latest indexed | implemented |
| [036](036-quickstart/spec.md) | a quickstart (the demo, your own IdP) and a README that says what it is | implemented |
| [037](037-console-guide/spec.md) | the console in the docs, with screenshots | implemented |
| [038](038-spire-issuer/spec.md) | SPIFFE workloads: SPIRE as an issuer, roles by the SPIFFE ID (role_rules) | implemented |
| [039](039-mint-unwrap/spec.md) | SQL Server backup keys unwrapped by a mint: the key by reference (a tresor_unwrap_key, a vault, Key Vault), never in a DuckDB | implemented |
| [040](040-correlation-id/spec.md) | a statement's correlation id (`X-Correlation-Id`, tresor specs/055) in the audit and the request log | implemented |
| [041](041-scoped-admins/spec.md) | scoped administrators in the configuration: some secrets by name, plain material, `use` to listed principals | withdrawn (superseded by 042) |
| [042](042-type-scoped-admins/spec.md) | administrators of some secret types (plain material, no grant), and use-by-type rules in the state | implemented |
| [043](043-delegated-use-user/spec.md) | under a delegation grant, `use` is the user's own - never the server's (tresor specs/059) | implemented |
| [044](044-seeded-secrets/spec.md) | seeded secrets in the deployment recipes: a Job creates them if absent through the API, with their grants | implemented |
| [045](045-sign/spec.md) | `sign`: signatures by keys the service holds, and keys it makes (sealed or Transit; tresor specs/060) | implemented |
| [046](046-sign-cloud-kms/spec.md) | `sign` with keys in Azure Key Vault, AWS KMS and Google Cloud KMS: attached, or made by the service | implemented |
| [047](047-create-prefill/spec.md) | a link to the console's create form fills in the type and the name (`?type=…&name=…`) | implemented |
| [048](048-audit-lists/spec.md) | lists and whoami in the audit: the caller's principals, how many entries were served | implemented |
| [049](049-images-on-tags/spec.md) | images from release tags and from manual runs (`:sha-<short>`, for tests); none from main, no `:edge` | implemented |
| [050](050-sessions-audience/spec.md) | a user's own token, brought by a node: `sessions`, a second audience for a delegation's subject token, with its own exchange client (Entra) | implemented |
| [051](051-renewed-token-refused/spec.md) | a renewed token for the wrong audience: `403 mint_refused` with the reason, not `503`; the grant renews once the IdP is put right | implemented |
| [052](052-doors-secret/spec.md) | a token for the `sessions` audience is minted at a direct read (the secret people sign in to the nodes with), never under a grant; on AKS `client_auth: file` | implemented |
| [053](053-claim-as-a-string/spec.md) | a roles or groups claim that is a plain string is one name, whole | accepted |
| [054](054-grants-for-services/spec.md) | a delegation grant for a service's session, as for a person's; never for a subject that may itself act for users, told by its role too | draft |
