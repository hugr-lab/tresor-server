# Spec 054: delegation grants for a service's session

- **Status**: draft (the code follows tresor's `protocol.md`)
- **Date**: 2026-12-22
- **Author**: the owner (asked for 2026-12-22; cut to the simplest form the same day)
- **Asked by**: the duckdb-acl session, from hugr-platform spec 034, live on AKS with Entra and v0.11.3

## Summary

A service (an ETL job) that opens a session on a node gets a delegation grant for it, as a person does.

## Problem

On Entra dbt signs in to a node as the application `load-etl`. The node asks for a grant with that token and gets `422`,
"the subject token must be a person's", so a secret granted to `role:load_etl` cannot be read on the node. On Keycloak
such a service gets its grant already: the token the node exchanges has lost `client_id`, the claim that marks a service
(measured on 26.6.4 and 26.8.1; `sub` and the roles stay).

## Design

- `POST /v1/delegations` no longer refuses a subject for being a service.
- Still refused, `422 invalid_secret` as today: the actor's own token, and the token of another server the policy lets act
  for users (`policy.actors`, by the check the actor itself passes).
- The grant is a person's in every way: the subject's own rights, through the actor rule. A service that is an
  administrator manages through a node where the rule passes the verb (the owner, 2026-12-22).
- Minting does not change: the IdP decides. Entra's On-Behalf-Of takes no application's token, so such a secret is
  refused at its read; the grant and the other secrets work.
- **The protocol**, first: the subject token is a person's or a service's, never the actor's own nor another acting
  server's.

No setting, route, schema or problem type changes.

## Enforcement & security

- A node uses a service's secrets while the session's grant lives (8 hours at most), as it does a person's.
- **Not changed**: on Keycloak another node's exchanged token is not recognised as a server's, and gets a grant, as
  today. It takes a node that brings its token to the other one.

## Testing

- A service's token gets a grant: its own secrets are read, another role's and the server's are not. The same with the
  `sessions` audience.
- Refused: the actor's own token, another actor's. A refused exchange leaves the grant usable.
- Live on Entra, by the duckdb-acl session: `load-etl` reads its secret through a node; an On-Behalf-Of secret comes out
  as `mint_refused`, not `503`.

## Alternatives considered

- **A type of its own for the refusal, and telling another server by its role after an exchange**: more protocol, a change
  in the extension and rules per issuer, for a case nobody has met. Dropped by the owner's wish to keep it simple.
