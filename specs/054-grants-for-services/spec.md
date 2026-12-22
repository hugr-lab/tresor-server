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

- `POST /v1/delegations` takes a person's token and an application's alike: the service does not ask which it is.
- Refused as before: the actor's own token (`422 invalid_secret`).
- The grant is a person's in every way: the subject's own rights, through the actor rule. A service that is an
  administrator manages through a node where the rule passes the verb (the owner, 2026-12-22).
- The IdP decides what is minted. Entra's On-Behalf-Of takes no application's token (`unauthorized_client`,
  `AADSTS7000114`): that is `403 mint_refused` at the secret's read, no longer `503` as if the service's own client were
  refused. The grant and the other secrets work.
- **The protocol**, first (tresor #131, its spec 065): the subject token is a person's or a service's, never the actor's
  own.

- **Keycloak's recipes and docs** set `client_claim: client_id`. With *use refresh tokens for client credentials* on, an
  exchanged token keeps `client_id` while `azp` names the node (seen on 26.6.4): by the default, `azp`, the application
  would carry the node's `client:` principal. Found by the review of tresor #131.
- Keycloak refuses a refresh token at such an exchange. The service then asks for an access token only, as it does
  already, and mints again while the subject token lives.

No setting, route, schema or problem type changes.

## Enforcement & security

- A node uses a service's secrets while the session's grant lives (8 hours at most), as it does a person's.
- **Another node is a subject as well**: a node that brings its own token to a second one lets it use what it is granted,
  for that session. On Keycloak it is so today; on Entra it is new.

## Testing

- An application's token, marked as one or with the mark lost in an exchange, gets a grant: its own secrets are read, the
  node's are not, and it writes only as an administrator through a node that may. The same with the `sessions` audience.
- Refused: the actor's own token.
- Live on AKS with Entra, by the duckdb-acl session (6e2197b): dbt as `load-etl` through a node, 14 runs of 14 (0 of 43 on
  0.11.3); its own Azure container read as itself, by a rule. An On-Behalf-Of secret came out as `503`: fixed after.

## Alternatives considered

- **Refuse a token of another server that acts for users**: dropped by the owner ("for tresor it makes no difference
  whose token it is, a person's or an application's"); after Keycloak's exchange it would not hold anyway.
