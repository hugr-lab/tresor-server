# Spec 051: a renewed token for the wrong audience is a refusal, not an outage

- **Status**: implemented (#144; released in 0.11.2)
- **Date**: 2026-12-22
- **Author**: the owner (accepted 2026-12-22)

## Summary

Under a delegation grant, a renewal that gives a token for another audience, or for this service itself, answers
`403 mint_refused` with the reason. It answered `503`, "the identity provider did not renew the token".

## Problem

The service checks every minted token's audience and drops one that is not for the audience asked, or that is for the
service itself. At a first mint that is `403 mint_refused` with the reason. At a renewal the same check gave
`503 service_unavailable`: "try later", for a configuration that stays wrong until someone changes it, with the reason
in the log only. Seen on Keycloak in spec 050's end-to-end check: its client carried this service's audience, and
Keycloak drops the narrowed audience at a refresh.

The protocol has both answers already: `mint_refused` for a lasting refusal, `service_unavailable` for an outage.

## Design

- **The answer**: `403 mint_refused`, "renewing the user's token was refused: the identity provider minted a token
  meant for this service" (or "not meant for `<audience>`"). No token in it.
- **Nothing is refused for good.** The refusal is not kept in the grant: once the IdP is put right, the next read
  renews, with no new session. Until then each read asks the IdP again, as before.
- **A rotated refresh token is kept.** The renewal may have spent the one before. The new one is stored
  (compare-and-set) beside the old, expired token; the wrong token is not stored.
- The check's failure is an error of its own type; it was recognised by its text.

Unchanged: the first mint, directly and under a grant; the IdP's own refusals; its client refused (spec 017) and its
outages, `503`; the audit's outcome of a wrong token, `error`.

## Enforcement & security

The token for the wrong audience is neither served, stored nor logged.

## Testing

- Both wrong audiences, with refresh tokens that rotate and that do not: `403` with the reason, again at the next read
  and on another replica; the grant renews once the IdP answers rightly.

## Alternatives considered

- **Keeping the refusal in the grant**, as the IdP's own refusals are: every open session would have to be renewed
  after the operator's fix.

## Follow-ups

None.
