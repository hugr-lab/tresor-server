# Spec 050: a user's own token, brought by a node (Entra)

- **Status**: implemented (#143; accepted by the owner 2026-12-22; released in 0.11.2)
- **Date**: 2026-12-22
- **Author**: hugr lab
- **Asked by**: users' access to Azure storage from duckdb-acl's user context (`read_parquet('abfss://…')` under a grant
  `AS USER`), as it works with Keycloak. The owner, 2026-12-22: the mint starts from the user's token, not the
  platform's.
- **Goes with**: tresor spec 063 (the node sends the token as it is), hugr-platform spec 033 (configuration, docs)

## Summary

An issuer may name a second audience: the nodes' API, whose tokens users present to the nodes. `POST /v1/delegations`
takes a token of that audience as the subject token, from a server the actor policy allows, and what the grant mints is
exchanged from that token, by the application it was issued for. With Entra this is one On-Behalf-Of from the user's
token to the token for the storage, and no node holds a client that can exchange tokens.

## Problem

With Keycloak the node exchanges the user's token for one meant for this service, and the service exchanges that one
for the storage's. Entra's On-Behalf-Of takes an assertion only from the application it was issued **for**. The user's
token is the nodes' API's, so:

- the node would have to log in as that application. Every node group is a managed identity of its own, an application
  holds at most 20 federated credentials, and a node would then hold a user's token for this service, with whatever
  that person may do here;
- the service cannot do it: it refuses a token of any audience but its own, and exchanges as its own client only.

So a grant is never made for a user of an Entra platform whose nodes log in as managed identities, and nothing is
minted for them.

## Design

### Configuration

```yaml
issuers:
  - issuer: https://login.microsoftonline.com/<tenant>/v2.0
    audience: <this service's app>
    service: {claim: idtyp, equals: app, client_claim: azp}
    exchange: {client_id: <this service's app>, client_auth: azure, grant: on_behalf_of}   # as today, optional
    sessions:
      audience: <the nodes' API app>
      exchange: {client_id: <the nodes' API app>, client_auth: azure, grant: on_behalf_of}
```

- `sessions.audience` is required, and is another audience than the issuer's own (of any issuer listed).
- `sessions.exchange` is an `ExchangeClient`, checked as `exchange` is, every `client_auth` allowed. It is optional:
  without it a grant is made from such a token and nothing is minted under it.
- Nothing is Entra's by name: any IdP whose exchange takes a token only from its audience is configured the same way.

### The subject token

`exchange` (delegation.go) verifies the subject token by a verifier of its own, `VerifySubject`: the token's issuer,
signature, algorithms and lifetime as for any token; its `aud` holds the issuer's audience **or** `sessions.audience`.
A token holding both is the service's own. The caller it gives is marked with the audience it came by
(`Caller.Sessions`), kept in the grant's user (`User` JSON: no schema change; a grant made before reads as unmarked).

Everything else stays: the actor rule first, a person's token only (the `service` rule), never the actor's own, the
ttl, the limits. `Verify`, which every other route uses, does not know `sessions.audience`: such a token as a bearer is
401 on every route, and a user cannot reach this service with it, nor can a node do so in the user's name without its
own token.

### Minting

`mintClient` takes the grant's caller rather than an issuer: a marked one exchanges by `sessions.exchange`, an unmarked
one by `exchange`. That holds for the exchange at the grant, the lazy one from the kept subject token, and the
renewals. The assertion source and the readiness check are made per client (`exchangeAuth` is keyed by the issuer and
which of the two).

The audience of what is minted (`checkMinted`, and the check at a secret's write) is neither the service's own nor any
`sessions.audience`: a token for the nodes' doors must not end up in a secret. (Changed by spec 052: minted for who
reads directly.)
A secret written before its audience became `sessions.audience` is refused at the read (`403 mint_refused`), whatever a
grant or the cache still holds for it.

The asked audience is compared with the minted token's `aud` with one trailing `/` ignored on both. Entra answered
`https://storage.azure.com` for `https://storage.azure.com/.default`; `generated.md`'s example names the audience with
the slash, which the exact comparison would refuse. The example is corrected too.

### Principals

The roles and groups are read from the user's token by the issuer's claims, as today, so a person needs their roles on
the nodes' API only. Two things follow, and the docs say them:

- Entra's `sub` is per application: the same person through a node and logged in here directly is two subjects. Grant
  secrets to roles and groups, not to a `subject:`.
- a role of the nodes' API named as an administrator's role here makes its holder an administrator through a node, for
  the verbs the node's actor rule passes on. That is what one role list means with Keycloak too.

### Admin

`GET /admin/v1/service` shows `sessions` (audience, exchange client id, client_auth, grant) beside `exchange`, and the
`token_exchange` capability is reported when either is set. Discovery (`/.well-known`) does not change: a client never
asks for a token of this audience for the service.

## Enforcement & security

- **What the service now holds**: a user's token for the nodes' doors, sealed in the grant until its `exp`, never
  served, logged or sent anywhere but to the issuer's token endpoint. Whoever controls this service could present it to
  a node as that user. This service already mints for that user, so it is trusted with as much; with Keycloak it held a
  token for itself.
- **Who may bring one**: only a server the actor policy names, with its own token.
- **Whose rights**: the user's. The exchange proves the application (its identity's federated credential) and carries
  the user's token: with no user's token nothing is minted, and an app-only token is refused by Entra (seen: `unauthorized_client`, AADSTS700011).
- **Fails closed**: with no `sessions` the behaviour is today's: 401 for such a subject token.

## Testing

- Config: `sessions` with no audience, with an audience of an issuer in the list, with a bad exchange client - refused.
- API (testidp): a grant from a token of the sessions audience; the mint's assertion is that token and its client the
  sessions one; a renewal by the same client; a grant from the service's own audience still exchanges by `exchange`;
  the same token as a bearer: 401 on every route; a service's token, the actor's own, an actor not in the policy: as
  today; a minted token for the sessions audience refused; a secret whose generator names it refused at the write.
- A replica reading a grant made by another; a grant stored by the version before.
- Live, on Entra (below).

### Live check of the scheme, before the implementation

2026-12-22, a temporary application, managed identity and ADLS Gen2 account in an Azure tenant, deleted after the run.
The application held no secret: its credential was the managed identity's. The user was a person signed in with the
Azure CLI, consent given for that person only.

| Step | Result |
| --- | --- |
| the user's token for the application, exchanged On-Behalf-Of by the managed identity | an access token and a refresh token |
| the storage token | `aud` `https://storage.azure.com`, `scp` `user_impersonation`, about an hour |
| its refresh, the scope named again | a new access token, the refresh token rotated |
| the identity's own (app-only) token as the assertion | refused |
| duckdb 2.0.1, `PROVIDER access_token`, `abfss://` and `az://` | the file the user's ACL allows is read; the one it does not is 403 |

Not covered: this service itself, tresor, a node, a role in the token, Conditional Access. The identity's own token for
the application, taken from the instance metadata endpoint minutes after the application was made, was a v1 token with
no `idtyp`. A node takes its token from Entra's v2 endpoint with its ServiceAccount token instead, so it is not the
same path, but **that a node's token carries `idtyp: app` is still to be checked live** before the `service` rule above
is recommended.

## Alternatives considered

- The node exchanges as the nodes' API application (a federated credential per node group): 20 at most, a client able
  to exchange users' tokens on every node, and a user's token for this service in the node's hands.
- One application for the nodes and this service: no change here, and every token a user presents to a node is then a
  login to this service.
- Accepting the sessions audience everywhere: the same.

## Follow-ups

- Conditional Access: a policy on the storage that asks for more than the user's login had answers
  `interaction_required`. The refusal says so (Entra's code); no way to ask the user from a node.
