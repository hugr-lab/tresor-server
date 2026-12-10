# Spec 041: scoped administrators - some secrets, plain material, grants to listed principals

- **Status**: withdrawn (2026-12-09, before any release); superseded by 042
- **Date**: 2026-12-09
- **Author**: tresor-server

## Withdrawn

Reverted before any release (the owner, 2026-12-09). tresor-server is a secrets service of its own: it knows
nothing about duckdb-acl's or hugr's nodes, and grows no feature for one consumer. And the right to manage some
secrets is a grant, as `use` is: it belongs in the state, written by administrators, not in the service's
configuration, which keeps only the root of trust (`policy.admins`, `policy.actors`). Spec 042 is what came
of it: administrators of some secret types in the configuration, and use-by-type rules in the state.

The design below is kept as it was, for the record.

## Summary

A scoped administrator (`policy.scoped_admins`) administers the secrets whose names its rule matches - plain
material only - and gives `use` on them to the principals the rule lists. It exists for duckdb-acl's cluster
nodes, which write native users (`acl_user_<login>`) into tresor as themselves and grant them to the nodes'
group (duckdb-acl spec 192's addendum, hugr-lab/duckdb-acl#366). Today that needs `policy.admins`: an
administrator of every secret, every reference, every grant.

## Problem

A node writes and grants with its own token: no delegation grant, no actor. The only right that lets it is
`policy.admins`. A node so configured may write a reference to any vault secret the allowlist admits into a
secret, grant itself `use`, and read the resolved value; it may grant any secret to anyone, and open the
console. The platform's demo gives its nodes `use` only, so native users cannot be written there at all.

## Design

Configuration (no protocol change):

```yaml
policy:
  scoped_admins:
    - principal: group:hugr-nodes                 # role:, group:, client: or subject:
      issuer: https://idp.example/realms/lake     # required, but for a subject:
      names: [acl_user_*]                         # exact names, or a prefix ending in *
      grants: [group:hugr-nodes]                  # role:/group: principals it may give use to
```

- **Who.** A caller holding the rule's principal, its token from the rule's issuer, calling directly. Never
  through a delegation grant: there `IsAdmin` stays the user's own role (specs/009) and no scoped rule applies -
  neither the user's principals nor the server's.
- **What.** On a **secret** (never a variable) whose name a pattern matches: `create`, and `update`, `delete`,
  `annotate`, `grant` on a **plain** one. A pattern is an exact name or a prefix ending in `*` that matches
  every name it begins, a `/` included; `*` alone is refused (that is `policy.admins`).
- **Plain.** A secret's material as written, nothing the service resolves, makes or mints for it: no string
  anywhere in a parameter (a string, a typed one's value, inside a MAP, a STRUCT or a LIST) beginning with `ref+`
  or `mint+`, case ignored - a reference, an operation (spec 039), a generated value, an escaped literal (a
  nested one is never resolved nor made; it is refused all the same); not dynamic (`${…}` generators: the row's
  marker); not `token_exchange`; not the service's own types (`tresor_service_login`, `tresor_unwrap_key`).
  - A **write** that is not plain is `403 no_verb`, refused before a reference or an operation is looked up.
  - A **stored** secret of its names that is not plain - an administrator wrote it - gives it no verb: an
    annotation, a drop, a grant is `404`, as for one it cannot see (`403` where a grant gives it `use`); a replace
    is `403`, as a create it may not make. Every write decides on the secret as stored, params and all (the
    store's `Update` hands it whole).
  - A stored secret whose params **do not open** (`keys.ErrSealed`) reaches a write without them - a store lets
    a delete of it through, for an administrator. To a scoped administrator it is never plain: no verb, `404`
    (a replace `403`). A secret it writes is stored with params, `{}` at least, so its own always open as such;
    one an administrator wrote with no params at all is the administrator's.
  - A **list** or a descriptor opens no material (state's `Describe`): it can tell the service's own types,
    `token_exchange` and a dynamic row, not a reference or an operation. It may show the management verbs on
    such a secret; the write is refused all the same. Listing a secret's grants reads it whole and decides
    again.
- **Grants.** It gives `use` - and takes it back - only for a principal its rule lists (a rule that matches the
  name); anyone else's grant on the same secret is `403 no_verb` to it, to revoke and to replace by its id. A
  grant gives `use` only, as ever.
- **Use.** Never from the rule: a node reads a native user only through a grant, as anyone.
- **Nothing else.** It is no administrator for the console (`/admin/v1`), central revocation of delegation
  grants, an entry that does not verify (the `500` an administrator gets is a `404` to it), or variables.
- **whoami.** `permissions.create` is the list of its rules' patterns - the protocol's "list of name patterns"
  (tresor shows it as is, and decides nothing by it); an administrator's stays `true`. The patterns are for
  secrets: a variable of those names is refused (the docs say so).
- **The console.** The service view lists the scoped administrators (principal, issuer, names, grants).
- **The audit.** Unchanged: the event's principal and roles name who decided.

Code: `config.ScopedAdmin` and its check; `policy.ScopedAdmin`, `ScopedGrant`, `CreatePatterns`,
`NameMatches`; in the API, `Server.verbs` (the policy's verbs, and a scoped administrator's on a plain secret)
in place of `policy.Verbs` for the secret routes, `mayCreate`, `plain`, the write's and the grants' checks.

## Enforcement & security

- The rule widens nothing for anyone who is not its principal; an administrator's rights are unchanged.
- A scoped administrator can never make the service resolve, generate or mint anything it could then read
  (references, operations, generated values, token exchange, logins, key records), nor take hold of a secret
  that does, nor hand any secret of its names to a principal outside its list. "Secrets with references and
  mint+ are written and changed by administrators only" (the owner, 2026-11-29) holds.
- The principal is pinned to its issuer: a same-named group from another configured issuer is not it.
- What remains: whoever the identity provider gives the principal may write and read the secrets of those
  names. That is the rule's purpose; the docs say to give it to the nodes' service accounts only.
- Across a version mismatch: an older service refuses the configuration (`scoped_admins` is an unknown key).

## Testing

- `internal/config`: a rule accepted; refused - no issuer, an unknown issuer, a bad principal, an
  administrator already, no names, `*`, a `*` inside, an empty name, edge whitespace, a grant to a `client:` or
  a `subject:`, an unknown key.
- `internal/policy`: names matched (prefix, exact, `/`, case), grants per matching rule, the create patterns,
  another issuer's same group, under a delegation grant, no admin rights from the rule itself.
- `internal/api` (`scoped_test.go`): a node creates, replaces, annotates and drops `acl_user_*`, grants and
  revokes its group's `use` and reads through it; refused - another name, a variable, a reference, a typed and
  upper-case one, an operation, a generated and an embedded generated value, an escape, `token_exchange`, a
  service login, a grant to another role, taking back an administrator's grant, the console. An
  administrator's reference, generated value and stored operation of its names: no grant, no grants list, no
  annotation, no drop, no replace; a dynamic one not listed.
- `internal/api`, after the review: an administrator's grant not replaced by its id; nested escapes and
  references refused; a secret of its names that does not open (a store wrapper handing the write no params, as
  the SQL and Kubernetes stores do) neither dropped, annotated, granted, listed nor replaced; a bare secret it
  wrote still its own; where a grant gives it `use` on a secret that is not plain, it reads it and manages
  nothing (`403`).
- tresor's conformance suite on every store: unchanged (no protocol change).

## Alternatives considered

- **Nodes in `policy.admins`.** Every secret, every reference, the console: far more than writing native users.
- **Name scopes on actor rules.** The node writes as itself, not for a user; actor rules decide what a server
  passes on for users.
- **Grants to any principal.** A node could hand a user's ticket key to people; duckdb-acl needs only the nodes'
  group. The owner chose listed principals only (2026-12-09).
- **A marker for references on the row** (so a list tells them): a schema change on every store for a list's
  cosmetics; every write decides on the stored secret anyway.

## Follow-ups

- Variables by name, if a consumer needs them.
