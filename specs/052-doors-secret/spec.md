# Spec 052: the secret people sign in to the nodes with, beside `sessions`

- **Status**: implemented (#146; released in 0.11.3)
- **Date**: 2026-12-22
- **Author**: the owner (accepted 2026-12-22)
- **Asked by**: hugr-platform #104, found live on AKS with 0.11.2: with `sessions` the platform does not install

## Summary

A secret may mint a token for `sessions.audience` again. It is served to who reads it directly, with their own token,
and refused under a delegation grant. The service's own audience stays refused everywhere. The docs say to use
`client_auth: file` on AKS, and the log hints at it.

## Problem

- **The nodes' API is both ends.** People get a token for it from a secret (hugr-platform's `hugr_door`, its spec 009:
  their DuckDB signs in to a node with it), and nodes bring such tokens back as subject tokens (`sessions`, spec 050).
  Spec 050 refused to mint for that audience at all, so setting `sessions` refused that secret, `422` at the write.
- **`client_auth: azure` fails on AKS.** Entra answers `AADSTS700231`: a token got by a federated credential is not
  another application's assertion. The docs said it works there.

## Design

| The audience asked | Read directly | Under a delegation grant |
| --- | --- | --- |
| the service's own (any issuer's `audience`) | refused, as before | refused, as before |
| `sessions.audience` | minted, by the issuer's `exchange` from the caller's token | `403 mint_refused` |

- **The write** refuses the service's own audience only.
- **At a grant's exchange** nothing is minted for it, and a token a grant holds from before the audience became the
  sessions one is not served. A held token is checked at every read as at its mint: one that also names the service or a
  sessions audience is renewed or refused.
- **A minted token** that names a sessions audience nobody asked for is refused, as one that names the service.
- **The log** of a refused client carries a `hint` for `AADSTS700231` (use `client_auth: file`) and `AADSTS700211` (no
  credential for the issuer, or one still spreading). Both come as `invalid_client`: `503`, nothing kept.
- **The docs**: AKS uses `file` with the chart's `exchangeToken`; services in front of the nodes need no setting here;
  one `sessions` audience per issuer.

No setting, route or schema changes.

## Enforcement & security

- **Directly**, a person gets a token in their own name for an API they may sign in to anyway. 0.11.1 did the same.
- **Under a grant**, a server would get itself new tokens to sign in as the user, renewed for the grant's life. Refused.
  A server that holds a user's token for this service (Keycloak's flow) can still read as that user without the grant,
  while that token lives: the service cannot tell it from the user.
- **Audiences are compared as written**: another name of the nodes' API is not recognised, and an opaque token is not
  checked. As before; the docs say it.
- **What it opens**: a secret of this kind with too wide a scope sends the person's token for the nodes to another
  server. It is so for every `token_exchange` secret; administrators write the scope. The docs say it.

## Testing

- Both forms of the secret: written, read directly (the user's, by the issuer's own client), refused under a grant from
  either audience with no request to the IdP; the service's own audience refused; an unasked sessions audience in a
  minted token refused; a grant's older token not served.
- The hint in the log, not in the answer; the grant mints once the client is put right.
- Live, by the duckdb-acl session on AKS (0.11.2): `client_auth: file` works, `azure` gives `AADSTS700231`.

## Alternatives considered

- **A setting that allows it**: one more thing to know, for a case that is the platform's normal one.
- **Another audience for the doors' secret**: a second app registration for the same nodes.

## Follow-ups

- Several `sessions` audiences per issuer, when an installation needs it.
