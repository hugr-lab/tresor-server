# Spec 044: seeded secrets in the deployment recipes

- **Status**: implemented (#133; released in 0.11.0)
- **Date**: 2026-12-11
- **Author**: tresor-server
- **Asked by**: hugr-platform spec 021 (draft): a protected extension source's credentials, as an `http` secret its
  orchestrator uses. The owner, 2026-12-11: tresor-server runs without a platform too, and a large installation
  shares one tresor-server between platforms. Seeding belongs in tresor-server's own deployment recipes, and the
  service's logic does not change.

## Summary

An installer can say, in the recipe's configuration, which secrets exist when the service is deployed:
- each secret's material, taken from a hand-off it provides;
- which roles and groups may `use` the secret.

A Job of the recipe writes the secrets through the service's public API, like any administrator would.
- A secret that already exists is never overwritten; rotation happens in tresor.
- The grants are applied again on every deploy.
- Secret material that is not given yet is skipped, so the deploy does not fail.
- The hand-off can be dropped once its secret is written.

Nothing changes in the service: no route, no policy, no state, and no protocol change. Nothing names a
consumer.

## Problem

An installation that needs a secret from day one has two options today:
- a person writes it after the install, by hand;
- the installer's own Job logs in as an administrator and calls the API.

Every installer that does the second rewrites the same steps:
- create if absent;
- grant by a fixed id;
- skip a missing hand-off;
- delete it after.

## Design

### The command: a client of the service's own API

`tresor-server seed -url <the service> -token-file <a bearer token> -file <seed.yaml>` ships in the same signed image
and binary.
- It holds no KEK and opens no state. It only makes HTTP requests to the service, as DuckDB or the console do.
- Every write passes through the policy and lands in the audit as the Job's identity.
- For each secret of the file, in order:
  1. **Material.** It reads the hand-off.
     - On Kubernetes, the hand-off is a Secret in the service's namespace, read through the Kubernetes API
       (`-handoffs kubernetes`).
     - Elsewhere, it is a directory of files, `<dir>/<handoff>/<key>`: a mounted Secret's layout.
     - A hand-off that is absent skips the create. The grants still follow once the secret exists, which is the
       usual case after a hand-off was dropped. A secret with neither is skipped: the log line names the secret,
       never a value. The run goes on and exits `0` for it.
  2. **Create if absent.** `PUT /v1/secrets/{name}` with `If-None-Match: *`.
     - `201` means created.
     - `412` means it exists and is left as it is: rotation happens in tresor. The hand-off is not compared.
  3. **Grants.** Once the secret exists (created now or before), `PUT /v1/secrets/{name}/grants/seed:<principal>`
     for each principal listed, with `{principal, verbs: [use]}`.
     - A grant with a `seed:` id that the file no longer lists is deleted.
     - Grants an administrator made by hand are not touched.
     - The service refuses anything but `role:` and `group:` (specs/009), so the command checks this before its
       first request.
  4. **Drop the hand-off** (opt-in), after every secret: a hand-off goes once every secret naming it exists and
     seeded without an error, so one shared by two secrets is read by both, and one a failed secret names is kept.
     The Kubernetes Secret is deleted with the uid and resourceVersion read (one changed since is kept), or the
     directory is removed. A hand-off given for a secret that exists is not used: the log says so, and it is
     dropped all the same.
- **A hand-off with no key** (a placeholder, an optional mount of a Secret not made) is one not given yet: never a
  secret made from nothing, nor dropped.
- **A typed key the hand-off does not hold** is logged, not fatal: hand-offs of one shape may hold a token or a
  header.
- **Failures.**
  - Before its first write, the command waits until the service answers `whoami` as an administrator of every
    secret, until a deadline: the service may be starting, or still serving the policy from before the seed's
    account was added. A token that does not read fails at once.
  - Any other answer (`401`, `403`, `422`, `5xx`) or a malformed file is an error, named by the secret and the
    status. The run exits non-zero, so the deploy shows it.
- **Parameters.**
  - The recipe's configuration gives the plain ones: `type`, `scope`, `params`.
  - The hand-off gives the secret ones: each key is a parameter. A key is text (a `VARCHAR`) unless `types` gives
    its DuckDB type. Then its value is that type's JSON, sent as the protocol's `{type, value}`, for example
    `types: {extra_http_headers: "MAP(VARCHAR, VARCHAR)"}`. The service refuses a bare JSON value.
  - Every parameter from the hand-off is put in `redact_keys`, with any listed in `redactKeys` beside them.
  - A key given both in the file and in the hand-off is an error, never a silent choice.

### The chart

```yaml
seed:
  enabled: false
  issuer: ""                       # the cluster's ServiceAccount issuer, as config.issuers names it
  url: ""                          # default: the Service's, with public_url's path
  ca: {configMap: "", key: ca.crt} # a private CA for an https url
  deleteHandoffs: false            # drop a hand-off Secret once its secret exists in tresor
  wait: 5m
  activeDeadlineSeconds: 600
  secrets:
    - name: ext_source_corp
      type: http
      scope: ["https://ext.corp.example/"]
      handoff: ext-source-corp     # a Secret in the service's namespace: its keys are the secret's parameters
      types: {extra_http_headers: "MAP(VARCHAR, VARCHAR)"}
      grants: [role:extension-sources]
```

- **When it runs.** A Job runs as a `post-install` and `post-upgrade` hook (Argo CD: `PostSync`), with the
  service's image and the command. Its file is a ConfigMap rendered from `seed.secrets`.
- **Identity.** It logs in with a projected ServiceAccount token from its own account, `<fullname>-seed`, through
  the cluster's issuer (spec 026). The audience is the issuer's, and the token lasts 10 minutes. There is no
  static token.
  - `seed.issuer` names the cluster's ServiceAccount issuer as `config.issuers` has it. A private one needs
    `clusterIssuer` (spec 026); the public ones of AKS, EKS and GKE need nothing more. The render fails when it is
    none of `config.issuers`.
  - The chart adds the account to `policy.admins` by its subject form, pinned to the cluster's issuer:
    `subject:<issuer>|system:serviceaccount:<ns>:<fullname>-seed`.
  - The account is in the service's own namespace, where the service's credentials already are.
- **Its Role.** `get` (and `delete`, with `deleteHandoffs`) on the listed Secrets only, through `resourceNames`.
  It has nothing else. The Kubernetes API token is mounted only when a secret names a hand-off.
- **The URL.** It defaults to the Service's: plain http with `tls.offload` (the `networkPolicy` admits the seed's
  pods), and https with `tlsSecret`, whose certificate must then name the Service. Otherwise set `seed.url`.
- **The render refuses** a seed with no issuer or one not in `config.issuers`, a name listed twice, a hand-off
  that is not a Secret's name or is one of the chart's own Secrets (a KEK, the TLS pair, the store's password), a
  grant that is not `role:` or `group:`, and a `wait` without its unit.
- **`seed.issuer` must be the cluster's.** On another issuer, whoever holds the seed account's subject there would
  be an administrator; the render can check only that it is listed.
- **Variables** are not in scope; the same shape could seed them later.

### Other recipes

- **Docker, a VM.** The command runs by hand or in an init step, with a token the operator obtains from their
  identity provider (`-token-file`). The hand-offs are files.
- **Container Apps, ECS, Cloud Run.** These follow once a recipe has an identity the service trusts for the Job
  (a follow-up). Until then, the documented step is the command run by hand.

## Enforcement & security

- **The same rules as any administrator.** The policy, the protocol, the audit and the `redact_keys` checks all
  apply, because the command uses the API. It cannot write what the service would refuse.
- **Never a value.** Logs and errors name the secret, the hand-off and the status, never a parameter's value.
- **Never an overwrite.** `If-None-Match: *` only. A changed hand-off does not reach a secret that exists: rotate
  in tresor.
- **The seed account is an administrator.** Whoever can run a pod as `<fullname>-seed` in the service's
  namespace acts as one. That namespace already holds the service's credentials. The account is pinned to the
  cluster's issuer, so another issuer's client of the same name does not pass for it.
- **A deleted hand-off is gone.** With `deleteHandoffs`, the material lives in tresor only.

## Testing

- **The command** (`internal/seed`), against an in-process `api.Server` with the test identity provider:
  - it creates; the grant's role reads the material, typed and redacted; the hand-off is dropped;
  - a second run, its hand-off gone, puts back a seed grant removed by hand and keeps one made by hand;
  - a hand-off given again with other values leaves the secret as it is;
  - a grant the file no longer lists is dropped, the seed's own only;
  - no hand-off and no secret is a skip, and the next secret is seeded;
  - a key in both the file and the hand-off, or a typed key that is not JSON, fails that secret only; its hand-off
    is kept;
  - a type's administrator, a reader and another issuer's token are refused before any write;
  - a service still starting (`503`) is waited for, and one that never answers is an error;
  - no value appears in the log or in an error;
  - the file's checks (a `user:` or `client:` grant, a name listed twice, a bad hand-off name, unknown fields);
  - a hand-off two secrets share is read by both and dropped once; one a failed secret names is kept;
  - a hand-off with no key makes no secret and is not dropped; a typed key a hand-off lacks is logged;
  - a token that does not read fails at once; a YAML error quotes no value;
  - the hand-offs: a directory in a mounted Secret's layout, and Secrets through a fake dynamic client - an API
    error holds no message, and a drop carries the uid and resourceVersion read.
- **The command line** (`cmd/tresor-server`): its flags, every `tresor-server seed` line the docs show, and the
  refusals before any request (a hand-off without `-handoffs`, a hand-off directory that is not there).
- **The chart**: `helm lint` and kubeconform with a seed in the CI values; the render's refusals in the chart
  workflow.
- **kind** (CI), on the release that trusts the cluster's issuer (spec 026):
  - an upgrade with a seed: the secret is created, its grant put, its hand-off deleted, and a secret whose
    hand-off is not given yet leaves the deploy green;
  - the next upgrade, with that hand-off given and the grants changed: the late secret is created, and the
    seed's grants follow the values;
  - nothing is left in the release's namespace.

## Alternatives considered

- **Write the state directly, as `rewrap` does.** Rejected: it changes the service's logic, needs the KEK in the
  Job, and bypasses the policy and the audit.
- **A `curl` script in the hook.** Rejected: it brings another image, JSON quoting in shell, and values in a
  shell's reach.
- **Use-by-type rules for the seeded secrets.** A rule on a type gives every secret of the type, which is too
  broad for one source's credentials. Grants are per secret. A rule can still be made in the console.
- **References (`ref+k8s://`).** These already work without seeding: the material stays in the Kubernetes
  Secret and is resolved at use. That suits an installer who keeps the Secret. Seeding is for one who would
  rather not.

## Follow-ups

- Container Apps, ECS and Cloud Run: an identity for the Job.
- Seeding variables.
