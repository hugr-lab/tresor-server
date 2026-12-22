# Spec 054: delegation grants for a service's session

- **Status**: draft (for the design review; the code follows tresor's `protocol.md`)
- **Date**: 2026-12-22
- **Author**: the owner (asked for 2026-12-22)
- **Asked by**: the duckdb-acl session, from hugr-platform spec 034, live on AKS with Entra and v0.11.3

## Summary

A service (an ETL job) that opens a session on a node gets a delegation grant for it, as a person does. What stays
refused is a subject that may itself act for users, and the actor's own token. That is decided by what the subject may
do here, not by whether its token looks like a service's.

## Problem

- **On Entra a service gets no grant.** dbt signs in to a node as the application `load-etl`. The node asks for a grant
  with that token and gets `422`, "the subject token must be a person's". A secret granted to `role:load_etl` cannot be
  read on the node, and every run fails.
- **On Keycloak it already gets one**, by accident. The node exchanges the session's token with its own client, and the
  exchanged token has lost the claim that marks a service. Measured on Keycloak 26.6.4 and 26.8.1, clients set up as
  hugr-platform's demo (`service: {claim: client_id}`):

  | Token | `azp` | `client_id` | `sub`, realm roles |
  | --- | --- | --- | --- |
  | the service's own | the service | the service | the service's |
  | exchanged by the node | **the node** | **absent** | the service's |

- **So the rule that matters fails there too.** Another node's token, exchanged the same way, also counts as a
  person's: a node that is given one gets a grant for that node, and uses what is granted to it.

## Design

### Who may be the subject

`POST /v1/delegations`, in this order:

1. The caller is an actor by the policy, else `403 actor_not_allowed`. As today.
2. The subject token verifies, else `401`. As today.
3. The subject is not the actor itself (the same issuer and `sub`).
4. **The subject may not itself act for users**: no `policy.actors` rule matches it, by its `client:` principal when its
   token has one, or **by a role its token carries, with or without a `client:` principal**.

3 and 4 answer `403 subject_not_allowed`, a new problem type. Everything else is a subject like any other: a person, or
a service. Whether it is a service is not asked.

Today a rule by role matches only a caller with a `client:` principal. It stays so for the actor (1): a person who holds
the role never acts for users. Only the question about the subject (4) drops that condition.

A rule's `issuer` is matched against the issuer of the **subject's** token, never the actor's: a role is only what its
own issuer says it is. A node may sign in here by one issuer (the cluster's) and be the subject by another (the IdP's).
Then 3 does not match, and 4 refuses it only if a rule names it, or its role, at the subject token's issuer.

### What the grant gives

As for a person: the subject's own principals, `use` where the actor rule passes it, management only where the subject is
an administrator and the actor rule passes the verb. Nothing of the server's. The same `ttl`, cap and revocation.

### Minting

Nothing new. The service asks the identity provider, which decides:
- a refused exchange never refuses the grant; the read of that secret is `403 mint_refused` with the reason;
- Entra's On-Behalf-Of takes no application's token. Secrets with a fixed value work, and so do those made by a login of
  the service's own or of an identity (`mint+login`, `mint+rule`, spec 023), which exchange nothing.

The service does not refuse by its own `service` rule before asking: that rule is what proved unreliable here.

### The protocol (tresor's `protocol.md`, first)

- *The subject token* is the access token of **a person or a service**; never the actor's own, nor that of a
  subject the service itself lets act for users, as far as the token tells it (see what it cannot close, below).
- A new type, `subject_not_allowed`, `403`: no grant is made for this subject. A client that does not know it acts on
  the status, a refusal.
- tresor's reference server and conformance suite follow. The reference server's actor rules name a `client:` only, so
  the suite may check the refusal of another actor only with a token that still has its mark; the role is then tested
  here.

### The extension

Sessions work with it unchanged, but its audit misleads: an unknown `403` type is recorded as an `error` with the code
`no_verb`. It learns the type and records `denied`; tresor makes that change with the protocol's.

### The docs

- `policy.actors`: on an IdP whose exchanged tokens lose the service's mark (Keycloak), **name the servers by a role**
  that only they hold, not by `client:`. hugr-platform does (`hugr_node`). Where servers have tokens of two issuers, a
  rule for each.
- Upgrading: grants are now made for services; see below for who loses one.

No setting or schema changes.

## Enforcement & security

- **What it opens.** A node uses a service's secrets while its session's grant lives (8 hours at most), as it does a
  person's. A service that is an administrator manages through a node whose rule passes those verbs. Both need the
  service to have brought its token to that node, and an operator who lets that node act.
- **What it closes.** A node's grant for another node on Keycloak, where the servers are named by a role.
- **What it cannot close.** A server named only by `client:`, whose exchanged token lost the mark: nothing in the token
  says it is a server. The docs say to use a role. Not guessed from `preferred_username` (`service-account-…`): that is
  a name, not a right.
- **Who loses a grant.** A person who holds a role an actor rule names got one, and no longer does. Such a role is for
  servers only (spec 031).
- **A node's session on another platform's node** (federation, hugr-platform spec 014), where both use this service and
  the nodes hold the actor role: on Keycloak it gets a grant today, and no longer will. The node it opens a session on
  must not use its secrets. The session itself is expected to open, with no secrets of its own; to be checked live.
- **Versions.** An older service answers `422` as before. An older extension reads `403` as a refusal.

## Testing

- A service's token, marked (Entra) and with the mark lost (Keycloak's shape above): a grant, its own secrets read,
  another role's not, the server's not.
- Refused with `subject_not_allowed`: the actor's own token; another actor's, by `client:`, by role, and by role with the
  mark lost. The same with the `sessions` audience.
- Actor and subject under different issuers, the same node: refused by a rule at the subject's issuer; a role of the
  same name from an issuer no rule names is not an actor's.
- A person and a service with no actor role still get theirs; a caller who may not act is still `actor_not_allowed`.
- A refused exchange leaves the grant and the fixed secrets usable.
- On a real Keycloak, tokens exchanged by the node: a service's gets a grant, another node's is refused by its role.
- tresor's conformance suite.
- Live, by the duckdb-acl session: a federated session whose grant is refused. On Entra: `load-etl` reads its secret through a node; what Entra answers to an
  On-Behalf-Of with an application's token, and that it comes out as `mint_refused`, not `503`.

## Alternatives considered

- **Allow services, keep the rest**: Keycloak would still give a node another node's grant.
- **Mark services better** (another claim that survives the exchange): each IdP needs its own, and the question that
  matters is what the subject may do, not what it is.
- **A setting that allows it**: Keycloak already gives such grants; one behaviour on both is simpler.
- **Keep `422 invalid_secret`**: nothing is wrong with a secret, and a client cannot tell this refusal from a malformed
  request.

## Open questions

- Should a service that is an administrator manage through a node? Proposed: yes, as a person does; the actor rule
  already bounds it. The duckdb-acl session agrees; the owner decides.
