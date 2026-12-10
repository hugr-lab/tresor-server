# Spec 042: administrators of some secret types, and use by type

- **Status**: implemented (#128; released in 0.10.0)
- **Date**: 2026-12-10
- **Author**: tresor-server

## Summary

Two general features, decided by the owner on 2026-12-09 and 2026-12-10. They replace spec 041, which was
withdrawn.

1. **An administrator of some secret types.** A `policy.admins` entry may name the secret types its principal
   administers. On secrets of those types it creates, replaces, annotates and drops; it writes plain material
   only, and it grants nothing.
2. **A use-by-type rule.** A rule gives `use` on every secret of a type, existing ones included, to roles and
   groups. Rules are kept in the state, like grants. Administrators of every secret set them through
   `/admin/v1/types` and the console's Access screen.

Neither feature names a consumer. Together they let a service write secrets of its own type as itself, while
administrators decide who reads them.

## Problem

Today a principal that must write some secrets has two options, both wrong:

- **Be an administrator of every secret.** It then has every secret, every reference, every grant, and the
  console.
- **Not write at all.**

Who may read what such a principal writes is a separate question, and today it needs a grant on each secret.

Spec 041 answered both questions with a second kind of administrator in the configuration. It matched secrets by
name pattern and carried a list of principals its holder could grant to. The owner rejected it:

- tresor-server knows no consumer;
- a secret's name means nothing to the service;
- who may use a secret is a policy, and policies are kept in the state, not in the configuration.

The configuration keeps only the root of trust.

## Design

### Administrators of some types (configuration)

```yaml
policy:
  admins:
    - role:secrets_admin                                # every secret, from any issuer (as before)
    - {principal: group:ops, issuer: https://idp.example} # every secret, this issuer's group only
    - principal: client:writer                          # the secrets of these types only
      issuer: https://idp.example
      types: [user_hash, http]
```

- **Entry forms.** An entry is either a text or a mapping of `principal`, `issuer` and `types`, with no other key.
  - A text is an administrator of every secret, from any issuer, as before.
  - A mapping names its issuer, except for a `subject:` principal, which names its own. The issuer must be one of
    `issuers`.
  - A mapping without `types` is an administrator of every secret, pinned to that issuer.
- **`types`.** Secret types in lower case, compared exactly, since clients send a type in lower case (tresor
  does). Each type appears once; none may be one of the service's own types (`tresor_service_login`,
  `tresor_unwrap_key`). An empty list is refused.
- **One entry per principal and issuer.** A principal is listed once per issuer. An unpinned entry counts for
  every issuer.
- **From the environment.** `TRESOR_POLICY__ADMINS` takes the same list as YAML.

What such an administrator may do:

- **Its verbs.** On a secret of one of its types: `update`, `delete` and `annotate`, plus `create` for those
  types. It never gets `grant`, and never `use` by being an administrator.
- **Plain material only.** It may not write:
  - a reference (`ref+`);
  - a `mint+` value: an operation, a generated value, an escape;
  - a `${…}` that the service makes or unescapes;
  - `token_exchange`;
  - a dynamic secret;
  - one of the service's own types.

  These checks look at every string in a parameter, including strings nested in typed values. A refused write
  gets `403 no_verb` before any of the value's syntax is read, whatever the reference (tresor specs/057).
- **It manages only plain secrets.** A secret of its type that is not plain is none of its business. Nor is a
  secret whose params do not open: a store hands a write such an entry without params. What the scoped
  administrator writes itself always opens, with `{}` at least.
- **It manages only secrets nobody granted.** A grant is an act of an administrator of every secret, because a
  type's administrator grants nothing. So a secret with a grant of its own, whoever wrote it, belongs to the
  administrators of every secret (found in review).
  - Without this rule, a replace would hand that grant's readers material, a scope and an endpoint chosen by the
    type's administrator.
  - The readers of an ungranted secret come only from its type's rule, which those administrators set for the
    type.
  - A list or a descriptor opens no params, so the verbs it shows may overstate (tresor specs/057). The write
    then decides.
- **A replace stays within its types.** A `PUT` over a secret of another type is refused, and so is one that would
  change a secret's type out of its types: `403 no_verb`.
- **Through a server.** The same rule as for administrators of every secret applies: under a delegation grant,
  a user's verbs on its types pass only when the actor rule lists them, `create` included.
- **Nothing else.** It gets no variables (they have no type), no console, no `/admin/v1`, no central revocation.
- **`whoami`.** Its `permissions.create` is `{"types": [...]}` (tresor specs/057), or `false` through a server that
  does not pass `create` on.

### Use by type (the state)

- **The namespace.** A third namespace, `Types()`, on every store, with the secrets' shape: one entry per secret
  type, named by the type, with no params and with grants. Its rows are MACed and resealed as secrets' rows are.
  - SQLite, PostgreSQL, SQL Server: migration `0008_secret_types` adds `secret_types` and `secret_type_grants`.
  - Kubernetes: a new kind, `TresorSecretType`, with its CRD, the store's Role, and the store's start check.
- **Its effect.** A rule's grants give `use` on every secret of the type, existing ones included, to the roles
  and groups they name. Only `use`, only `role:` and `group:`. The rule is not among the secret's grants: the
  secret's grants list does not show it, and `use` from a rule shows in the descriptor's `permissions` only.
- **Read on every request.** Every request that decides on secrets reads the rules as they are now: `/v1/secrets…`
  and `/admin/v1/secrets…`. Every replica therefore honours a change at once. A store that fails here fails the
  request (`503`): no decision is made without the rules.
- **Through a server.** Under a delegation grant the actor's `use` comes from its grants and from the rules that
  name its principals (tresor specs/057). This holds at the grant's exchange too: there the service mints, and
  keeps the claims for, the generated values of every secret the actor may use (found in review).
- **Who sets rules.** Administrators of every secret, calling directly:
  - `GET /admin/v1/types` lists the rules;
  - `PUT /admin/v1/types/{type}/grants/{id}` takes `{principal, verbs: ["use"]}`;
  - `DELETE /admin/v1/types/{type}/grants/{id}` removes a grant; a type's entry goes with its last grant.

  A rule's type is in lower case and is never one of the service's own. The routes are served with or without the
  console. They are audited as `grant` and `revoke` with `entry: type`. The console's grants overview lists
  rules beside grants.
- **The console.**
  - The Access screen grants and revokes `type:<name>`.
  - A secret's page shows its type's rule next to its own grants.
  - The Service screen shows each administrator with its issuer and types.

### The protocol

tresor specs/057 (tresor#111) adds three things:

- the scoped administrator: create, update, delete and annotate on its types, no `grant`, no variables, and a
  replace that stays within its types;
- the MAY limit on material: `ref+`, `mint+`, the service's own types, checked before syntax;
- the service's rules for `use`.

It also adds `permissions.create: {"types": [...]}`. The conformance tests are `scoped_admin.test` and
`scoped_admin_limits.test`, each gated by its own environment variables.

## Enforcement & security

- **The configuration stays the root of trust.** Who administers, in whole or by type, is deployment
  configuration. Who may use what is the state's policy, set by administrators of every secret.
- **Why plain material only.** The service resolves a reference, makes a generated value and mints a token with
  its own identity. A type's administrator who could write a reference could point a secret of its type at
  another team's vault path, and a rule or a grant would let its readers fetch that path. So a type's
  administrator writes material as written. Per-entry reference prefixes are a possible follow-up.
- **No `grant`.** A type's administrator cannot widen who reads what it writes. Only a rule or a grant does that,
  and only administrators set those. It cannot reach readers that an administrator chose for one secret either: a
  granted secret is not its to replace or drop.
- **A rule and a type's administrator together.** Every secret of the type, whoever writes it, reaches the rule's
  readers. DuckDB picks a secret by its scope, so a type's administrator can steer what those readers' queries
  use. Give a type to an administrator, with a rule on it, only for secrets that are that administrator's own
  records, such as a service's users. Do not do it for credentials that people's queries pick by scope.
- **A null `types` is refused.** `types:`, `types: ~` or `null` would otherwise read as "no types", which means
  every secret. Both the file's decoder and the environment's refuse it (found in review).
- **Fail closed.** If the store fails to read the rules, the request fails. A rule whose row does not verify is
  left out of the list, as a secret's is, so it grants nothing.
- **Names are not reserved.** A type's administrator may take a free name with a secret of its type before an
  administrator of every secret does. It never touches a secret of another type, and an administrator of every
  secret can drop the one it made.
- **Kubernetes.** An install from before needs `TresorSecretType` applied (`kubectl apply --server-side -f crds/`)
  before the service starts. Without it the start check refuses, naming the CRD.

## Testing

- `internal/config`:
  - the entry forms and the JSON the console shows;
  - each refusal: no issuer, an unknown issuer, no types, upper case, whitespace, empty, an own type, a type
    twice, a bad principal, an unknown key, a principal listed twice for one issuer, a list, a null `types`
    (with an issuer or without), `types` as a text;
  - the environment form, and from it the refusals of an unknown key, a null `types`, `types` as a text, a key in
    capitals, a type that is not a text.
- `internal/policy`:
  - verbs by type and by issuer;
  - variables untouched;
  - create types, directly and through servers that pass `create` on or do not;
  - a rule's `use`, directly and as the actor's under a grant;
  - a rule never gives `use` to a client, or for a verb other than `use`.
- `internal/api` (`types_test.go`):
  - **Writes.** A scoped administrator creates its types; is refused another type, upper case and variables; is
    refused, with `403` before syntax, a reference, an unknown source, a typed or nested reference, an operation,
    a generated value, an unknown login, an embedded value, a broken one, the escapes, `token_exchange`, and a
    replace with a reference.
  - **What it may not do.** It holds no `grant` and no `use`. A replace is refused when it would leave its types.
    An administrator's secret of another type stays out of its reach. A secret of its type that is not plain,
    or whose params do not open, is neither managed nor dropped. A bare secret it wrote stays its own. A secret
    of its type that an administrator granted, or one of its own once granted, is not its to replace, drop or
    annotate.
  - **Through servers.** It works through a server that passes the verbs on and is refused through one that
    does not.
  - **Rules.** A rule gives `use` on existing and new secrets and under a delegation grant, at the grant's
    exchange too: its claims are kept and its tokens minted. It is listed, shown in
    the overview, and refused in each wrong form or for a caller who is not an administrator. Revoking it ends
    `use` at once.
  - **Store failure.** A store that fails the rules gives `503`.
- **The state suite.** On every store: the types namespace runs the whole suite, plus isolation from the secrets
  and the variables, and the reseal.
- **The console.** Unit tests for the policy texts, and an end-to-end test for a rule granted and taken back on
  Access.
- **tresor's conformance suite.** `scoped_admin.test` and `scoped_admin_limits.test` run against this service
  on every store once tresor#111 is merged and pinned.

## Alternatives considered

- **Spec 041, scoped by names in the configuration.** Withdrawn: names mean nothing to the service, it was
  shaped around one consumer, and its grantees list was a policy kept in the configuration.
- **A grant written onto each new secret at creation.**
  - Weakness: a `CREATE OR REPLACE` would bring back a grant that an administrator had revoked.
  - Weakness: a rule would never reach existing secrets.
  - The owner chose a standing rule instead.
- **A type's administrator with `grant` to listed principals.** Rejected by the owner: `use` comes from
  administrators' rules.
- **Scoped administrators in the state.** The owner decided: who administers is configuration, written once at
  install; who uses what is the state.

## Follow-ups

- References for a type's administrator within an allowed prefix per entry (for example `vault://kv/team-a/*`),
  if one is ever needed.
- Variables by type: variables have no type today.
