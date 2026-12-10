# Spec 043: under a delegation grant, `use` is the user's own

- **Status**: implemented (#130; released in 0.10.1)
- **Date**: 2026-12-10
- **Author**: tresor-server
- **Asked by**: tresor specs/059 (hugr-lab/tresor#115), which changes protocol.md's *Delegation*. The owner chose
  it after the hugr-demo run of an `acl_user_call` (duckdb-acl spec 207).
- **Amends**: spec 031 (an actor by role: its rule now passes the user's `use` on, never its own), spec 042
  (under a grant, the rules that name the user count, not those that name the server).

## Summary

Under a delegation grant the service applies the **user's** `use`: the grants to their roles and groups, and the
use-by-type rules that name their principals, as with their own login. Nothing granted to the server passes to its
users. The actor rule still decides whether a server may act for users at all, and with which verbs. Its `use`
passes the user's `use` on, and without it nothing is used through the server. Management through a server is
unchanged: only for a user who is an administrator, and only the verbs the actor rule lists.

## Problem

On hugr-demo two secrets have one scope:
- `acl_files_node`, granted to `group:hugr-nodes`;
- `acl_files_analyst_a`, granted to `role:analyst_a`.

An `acl_user_call` in analyst_a's context goes through the node's delegation grant. tresor-server 0.10.0 judged
the read by the node's principals, and the audit's `roles` were the node's. It served the node's secret, never
the user's. That was protocol.md's rule then ("`use` is the server's own"). acl's user context (tresor specs/056)
was meant to serve the user's own secrets, so the user's secret was reachable from their own login only.

## Design

- **The decision** (`policy.verbs` under a grant): `use` when the actor rule lists `use` and a grant of the secret,
  or the rule of its type, names one of the **user's** principals. It checked the actor's principals before.
  `Caller.ActorPrincipals` stays, for the actor rule alone (spec 031: an actor by role).
- **Everything that asks `use` follows**:
  - a read;
  - the listing under a grant (what the user may use, plus what an administrator manages through it);
  - a variable's `use`;
  - a mint's permission (`/mint`);
  - a per-user login's lookup;
  - the generated values a grant's exchange mints and the claims it keeps (`grantGenerators`, over the user's
    principals; still only when the actor rule lists `use`).
- **The audit**: `roles` are the principals that decided, the user's under a grant too. `principal` is the user,
  and `actor` the server, as before.
- **The refusal under a grant** (protocol.md *Actors*, tresor specs/059). A verb the actor rule does not
  list is `403 actor_not_allowed`. A verb it lists that the user does not hold is `403 no_verb`, as without a
  grant. Examples: an administrator's read through a server that passes `use`, or a create by someone who is no
  administrator through a server that passes `create`. Before, every refusal under a grant was `actor_not_allowed`.
  A write to a name the caller cannot see keeps the answer of a create, so it never tells that the name exists.
- **Unchanged**:
  - management through a server;
  - `create` through a server;
  - who may act at all (the actor rule, pinned to its issuer);
  - a grant's binding to its actor;
  - its lifetime (1 hour by default, 8 at most);
  - the mint's rate bucket, which stays the server's, shared by the users it acts for.
- **The protocol**: tresor specs/059 (#115, merged as 4175293) changes protocol.md first. The version stays 1.
  The conformance pin moves to 4175293. Its suite is the same as at 0c8fe89 and does not exercise delegation.

## Enforcement & security

- **A grant lets its server use what its user may, until the grant ends.** The server sees the user's exchanged
  token at the exchange anyway, so the old rule ("nothing beyond the server's") limited only an honest server. The
  actor rule is the gate: name only servers trusted with that. A grant lives 1 hour by default and 8 at most, and a
  node revokes it when the session ends.
- **The user's roles are the exchange's.** The grant keeps the principals of the token exchanged for it (protocol:
  "a new exchange picks up changed roles"). A role taken from the user, or an account disabled, at the identity
  provider still counts through a live grant, now for `use` too (before this change only for an administrator's
  management). Revoke the user's grants to cut them off at once (`DELETE /v1/delegations?subject=…`).
  configuration.md says so. Capping a grant at the user's token would end every session within minutes, and the
  protocol lets a grant outlive the token.
- **No fallback to the server.** A user whose roles hold nothing gets nothing through the server: a person
  with no roles in the exchanged token, or a role given only to the server. On a duckdb-acl node, tresor reads as the
  node outside acl's user context (tresor specs/056), with no grant.
- **The exchanged token must carry the user's roles and groups.** A token exchange that drops them (an IdP client
  scope without the roles mapper) leaves the user `subject:` alone, which no grant names.
- **An upgrade changes behaviour.** A platform that granted the node and relied on it under a grant now gets `404`
  there. It grants the users (or a rule names their roles) instead. "Upgrading to" for the release says so.
- **A fix, released as a patch** (the owner, 2026-12-10): passing the server's own grants to its users was wrong,
  so 0.10.1, not 0.11.0.

## Testing

- `internal/policy`:
  - under a grant the user's role gives `use`, and the node's does not;
  - a user with no roles gets nothing;
  - a server whose actor rule lacks `use` passes nothing on;
  - an actor by role passes the user's `use`, not its own;
  - a use-by-type rule naming the user counts, and one naming the node does not.
- `internal/api`:
  - `TestDelegation` covers the demo's case: the node's secret is `404` through a grant, and the user's is served;
    carol, with no roles, gets nothing; the listing under the grant is the user's; management probes on a secret
    both may use are `403 actor_not_allowed`; a verb the server passes on that the user does not hold is
    `no_verb` (an administrator's read, a create, an update, a delete and a grant by someone who is no
    administrator).
  - A minted secret granted to the user's role only: minted at the exchange (one IdP exchange), and renewed on
    another replica six minutes later (`TestGrantsAcrossReplicas`).
  - `TestExchangeMintsWhatTheUserMayUse`: nothing is minted at the exchange for a secret granted to the node only,
    or through a server whose actor rule has no `use` (`client:manager-node`, update only).
  - A per-user login granted to the node only gives the user none through it (`403 mint_refused`). A key's
    secret granted to the node is `404` at `/mint` through a grant of a user with no roles. The variables'
    listing under a grant is the user's.
  - `TestActorByRole`, the variables, a mint's rate bucket (two users of one server, each by their own grant), the
    audit's `roles`, the use-by-type rules at a read and at the exchange (a rule naming the node mints nothing for
    its users).
- tresor's conformance suite against every store, unchanged.

## Alternatives considered

- **The user's intersected with the server's**: every secret read through a server would be granted twice in the
  service, and once more in acl. The owner refused this in tresor specs/059.
- **Unchanged**: a secret granted to a user would never be reachable through a server.
