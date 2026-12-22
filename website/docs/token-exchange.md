---
title: Token exchange
---

# Token exchange

A token for the caller - `mint+exchange://<audience>` in any parameter ([Generated parameters](generated.md)), or
the older `provider: token_exchange` secret (tresor specs/010) - is minted at the caller's identity provider
(RFC 8693, or Entra On-Behalf-Of). The service logs in to the IdP as a confidential client, and is configured per
issuer:

```yaml
issuers:
  - issuer: https://idp.example/realms/corp
    audience: duckdb-secrets
    exchange:
      client_id: duckdb-secrets
      client_auth: secret          # secret | azure | file | keyvault | key_file | vault | awskms | gcpkms
      client_secret_env: TRESOR_EXCHANGE_SECRET
```

Every way but `secret` needs no secret of the service's own (spec 006).

| `client_auth` | What the service sends | For |
| --- | --- | --- |
| `secret` (default) | the client secret from `client_secret_env` | any IdP |
| `azure` | a token of its Azure identity (`azure.identity: managed`), for a federated credential | Entra, on Container Apps; not on AKS ([below](#on-aks-the-pods-own-token)) |
| `file` | the token in `assertion_file`, read at each request: a projected ServiceAccount token | Keycloak, any IdP trusting the cluster's issuer |
| `keyvault` | a JWT it signs with `key` in Key Vault (RS256 or ES256), as `kid` | any IdP with `private_key_jwt`, on Azure |
| `key_file` | a JWT it signs with `key_file`: ZITADEL's key file, or a PEM key with `kid` | ZITADEL; any IdP with `private_key_jwt`, with no KMS |
| `vault` | a JWT it signs with `key` (`<mount>/<key>`) in Transit, OpenBao's or Vault's (RS256 or ES256), as `kid` or `x5t` | ZITADEL's key imported; any IdP with `private_key_jwt`, with OpenBao or Vault |
| `awskms` | a JWT it signs with `key`, an asymmetric KMS key's ARN (RS256 or ES256), as `kid` or `x5t` | any IdP with `private_key_jwt`, on AWS ([AWS](aws.md#token-exchange-the-assertion-signed-in-kms)) |
| `gcpkms` | a JWT it signs with `key`, an asymmetric Cloud KMS key's version (RS256 or ES256), as `kid` or `x5t` | any IdP with `private_key_jwt`, on GCP ([GCP](gcp.md#token-exchange-the-assertion-signed-in-cloud-kms)) |

- **Signed JWTs**: `iss` and `sub` are the client id, plus a fresh `jti`, valid for one minute. The header
  names the key by `kid`, and by `x5t` (a certificate's thumbprint) when it is set.
  - `aud` is the issuer by default; `assertion_audience: token_endpoint` makes it the token endpoint, which
    Entra wants.
  - A new one is made for each request: an IdP may refuse a `jti` it has seen.
- **No assertion, no request**: if the service cannot make one, the mint fails (`503`). It never falls back
  to a secret or to no authentication.
- **The client refused**: when the IdP refuses the service's own client (`invalid_client`,
  `unauthorized_client`: a secret wrong or expired, a federated credential that does not match, an app not found
  or not allowed to exchange), the read answers `503`, and the log has an error with the IdP's code and
  description. Nothing is kept in a delegation grant: once the configuration is fixed, the next read mints -
  for a grant made meanwhile, while its user's token lives (spec 017). A refusal for one audience
  (Keycloak's `access_denied` "Client not allowed to exchange", `invalid_request` "Requested audience not
  available") is a refusal of that secret: `403`.
- **Readiness** has a check `exchange <issuer>` (`sessions exchange <issuer>` for `sessions.exchange`) per issuer with a `client_auth` other than `secret`: it makes an
  assertion. A failure there is *degraded*, not unready: only what mints at that issuer depends on it - every
  `mint+exchange://` in a secret or a variable (since 0.5), and `token_exchange` secrets.

## Entra: On-Behalf-Of, a federated credential

Entra does not take RFC 8693's token exchange; its equivalent is On-Behalf-Of (spec 013). The service's app
registration trusts the service's own Azure identity, with no client secret.

```yaml
issuers:
  - issuer: https://login.microsoftonline.com/<tenant>/v2.0
    audience: <the service's API client id>
    exchange: {client_id: <the app registration's client id>, client_auth: azure, grant: on_behalf_of}
azure: {identity: managed}         # Container Apps; on AKS client_auth: file, below
```

- **The request**: the caller's token as a JWT bearer assertion, `requested_token_use=on_behalf_of`, and a scope:
  the secret's `scope`, or `<audience>/.default`. A delegation grant adds `offline_access` for a refresh token.
- **The issuer is Entra's v2** (`https://login.microsoftonline.com/<tenant>/v2.0`): the service's app issues v2
  tokens (`requestedAccessTokenVersion: 2` in its manifest). A v1 issuer (`sts.windows.net`) is refused with
  `on_behalf_of`: its token endpoint takes no scope.
- **The secret's `audience`** is the downstream API's client id (a GUID): a v2 token's `aud` is always that, and
  `<audience>/.default` asks for it. An application ID URI works only for a v1 API, with a secret's own `scope`
  naming the same URI. The service refuses a minted token whose `aud` is not the audience; one trailing `/` is
  ignored on both. Azure Storage's is `https://storage.azure.com`, with the scope
  `https://storage.azure.com/.default`.
- **Renewal**: under a delegation grant the refresh names the same scope again: an Entra refresh token covers
  every resource consented.
- **Consent**: the service's app is granted the downstream API's delegated permission, with admin consent;
  otherwise Entra refuses (`AADSTS65001`, kept in the refusal's description - the rest of Entra's message is
  not).
- **The caller** is a person: OBO mints a token for a user, and Entra refuses an app's token.

1. On the app registration, add a federated credential of the kind *Managed identity*, naming the service's
   user-assigned identity: the assertion is the identity's Entra token. This is for Container Apps, not AKS.
2. The service asks its identity for a token with the audience `api://AzureADTokenExchange`, and sends it as
   the client assertion.

- **Sovereign clouds** use another audience. This build sends the public cloud's.

### On AKS: the pod's own token

`client_auth: azure` does not work with AKS workload identity. The identity's token is itself got by a federated
credential, and Entra refuses such a token as another application's assertion (`AADSTS700231`; seen live with
`sessions.exchange`, and `exchange` sends the same assertion). The application trusts the cluster instead, and the
service sends the pod's projected token:

```yaml
exchangeToken: {enabled: true, audience: api://AzureADTokenExchange}   # the chart
config:
  issuers:
    - issuer: https://login.microsoftonline.com/<tenant>/v2.0
      audience: <the service's API client id>
      exchange:
        client_id: <the app registration's client id>
        client_auth: file
        assertion_file: /var/run/tresor/idp-token/token
        grant: on_behalf_of
```

- **The federated credential** on the app registration: the issuer is the cluster's OIDC issuer, the subject
  `system:serviceaccount:<namespace>:<serviceAccount>`, the audience `api://AzureADTokenExchange`.
- **A new credential takes minutes to work.** Until then some exchanges are refused (`AADSTS700211`): the reads answer
  `503`, nothing is kept in a grant, and later reads succeed.

### Entra: a user's token brought by a server (`sessions`)

On-Behalf-Of takes a token only from the application it was issued **for**. A server that acts for people (a query
node) holds their tokens for its own API, which the service's app cannot exchange. `sessions` names that API as a
second audience, with its own client (spec 050):

```yaml
issuers:
  - issuer: https://login.microsoftonline.com/<tenant>/v2.0
    audience: <the service's API client id>
    service: {claim: <what marks an application's token>, client_claim: azp}   # see below
    sessions:
      audience: <the nodes' API client id>
      exchange:                                  # on AKS; on Container Apps client_auth: azure
        client_id: <the nodes' API client id>
        client_auth: file
        assertion_file: /var/run/tresor/idp-token/token
        grant: on_behalf_of
```

- **The server** sends the user's token as it is, as the subject token of `POST /v1/delegations`, with its own token
  for the service. The actor policy decides who may, as for any grant.
- **What the grant mints** starts from that user's token, exchanged by `sessions.exchange`: at the grant, later while
  the token lives, and at every renewal. A grant from a token of the service's own audience uses `exchange`. Neither
  client ever stands in for the other.
- **In Entra**: the nodes' app registration gets the federated credential that trusts the service, and the downstream
  API's delegated permission with consent (the steps above, on that app). The nodes themselves need no credential
  there: they exchange nothing.
- **Services in front of the nodes** (an MCP server, a REST service) need nothing here. Each has its own app
  registration, exchanges its users' tokens for the nodes' API, and runs their statements with those: whatever
  service it came through, the token a node brings is for the one `sessions.audience`. (Checked live on Entra,
  from the service in front to the storage.)
- **One `sessions` audience per issuer.** Two platforms on one service and one tenant share the nodes' API
  registration, or each has a service of its own.
- **The `service` rule must tell applications from people in both audiences' tokens.** It is how a node is known as a
  server: without it, `403 actor_not_allowed`. In Entra the marker `idtyp` is an optional claim, set per app registration: add it to the nodes' app as well as the
  service's, and look at a real token of each before relying on it. A claim that people's tokens carry too (`azp`)
  is no marker.
- **An application may open a session too** (an ETL job; spec 054): its token is a subject token as a person's is, and
  the node reads what the application's roles are granted. On-Behalf-Of takes no application's token in Entra: a secret
  that exchanges the caller's token is refused for it. Give it a secret with a fixed value, or one made by a
  [rule](generated.md#a-key-a-workload-identity-jwt_assertion-and-rules).
- **On Keycloak, an application behind a node**: set `service: {claim: client_id, client_claim: client_id}`. The default
  `client_claim`, `azp`, names the node in a token the node exchanged, and some of those keep `client_id`: the
  application would then be taken for the node's client. Most lose `client_id`, so an application that is an
  administrator is named by a role in `policy.admins`, not by `client:`.
- **Only a subject token**: as a bearer, a token of this audience is `401` on every route.
- **A secret may mint for this audience** (since 0.11.3): the one people sign in to the nodes with. It is served to who
  reads it directly, with their own token for this service; under a delegation grant it is `403 mint_refused`.
  - The direct read exchanges by the issuer's `exchange`, not by `sessions.exchange`: set both. In Entra the service's
    app registration then needs the nodes' API's delegated permission, with consent.
  - So a server that brings `sessions` tokens cannot get itself new ones to sign in as its users. One that holds a
    user's token for **this service** (it exchanged one itself, as on Keycloak) can read as that user, this secret
    included, while the token lives.
  - Keep such a secret's scope to the nodes' own addresses: whoever receives the token can use it at the nodes as that
    person.
  - Audiences are compared as written, one trailing `/` aside. Where the nodes accept another name of their API too (an
    application ID URI beside the client id), a secret for that name is not recognised as one for them; and an opaque
    token's audience cannot be checked. Administrators write such secrets: do not.
- **What the service then holds**: a user's token for the nodes, sealed in the grant until it expires, sent only to
  the issuer's token endpoint. Whoever controls the service could present it to a node.
- **Roles come from that token**: people need their app roles on the nodes' API. A role of that API that is also an
  administrator's in `policy.admins` makes its holder an administrator through a server, for the verbs its actor rule
  passes on.
- **Grant to roles and groups, not to a `subject:`**: Entra's `sub` differs per application, so a person through a
  node and the same person logged in here are two subjects.
- **Revoking a person's grants**: for the same reason `DELETE /v1/delegations` by that person, or by an administrator
  with the subject of their direct login, does not reach the grants made through a node (`revoked: 0`). Take the
  subject from the audit of the grant's exchange, or revoke by `actor`.
- **Turning it on, and going back**: set `sessions` once every replica runs a version that has it. Before going back
  to an older version, remove `sessions` and revoke the nodes' grants: the older version would exchange their tokens
  with `exchange`, and keep the refusal in the grant.
- **On Keycloak**, the client of `sessions.exchange` must not itself carry this service's audience (an audience mapper,
  as the nodes' login client has): use a client of its own. Keycloak drops the narrowed audience at a refresh, the
  renewed token is then for this service too, and it is refused: the mint at the grant works, and later reads answer
  `403 mint_refused` with the reason ("… minted a token meant for this service"). Once the client is put right, the
  same grant renews again.
- **Conditional Access** that asks for more than the user's login had is a refusal: a node cannot ask the user. (Not
  checked live.)

### Entra with a certificate (`keyvault`)

```yaml
issuers:
  - issuer: https://login.microsoftonline.com/<tenant>/v2.0
    exchange:
      client_id: <the app registration's client id>
      client_auth: keyvault
      key: https://corp-kv.vault.azure.net/keys/tresor-exchange
      x5t: <the certificate's SHA-1 thumbprint, base64url>
      assertion_audience: token_endpoint
```

- Entra's app certificates are RSA.
- The JWT names the certificate by `x5t`, and its `aud` is the token endpoint.

## Keycloak: a ServiceAccount token

Keycloak's federated client authentication trusts the cluster's service-account issuer.

```yaml
exchangeToken: {enabled: true, audience: https://keycloak.example/realms/corp}   # the chart
config:
  issuers:
    - issuer: https://keycloak.example/realms/corp
      exchange:
        client_id: duckdb-secrets
        client_auth: file
        assertion_file: /var/run/tresor/idp-token/token
        omit_client_id: true    # Keycloak refuses a client_id that is not the assertion's sub
```

The chart mounts a projected ServiceAccount token with the audience the IdP expects. The kubelet rotates it,
and the service reads it at each request.

On Keycloak's side: Keycloak 26.6 or later, where federated client authentication with Kubernetes service
accounts is supported (it was a preview before). CI runs this on kind with Keycloak 26.6.

- **An identity provider** of type `kubernetes` whose `issuer` is the cluster's service-account issuer
  (`https://kubernetes.default.svc.cluster.local` by default). Keycloak reads its discovery document and keys
  with its own ServiceAccount token when it runs in the cluster: bind its ServiceAccount to the ClusterRole
  `system:service-account-issuer-discovery`, and give Keycloak the cluster's CA
  (`--truststore-paths=/var/run/secrets/kubernetes.io/serviceaccount/ca.crt`). Outside the cluster, Keycloak
  reads the issuer's discovery document and keys with no token: a managed cluster's public issuer (AKS, EKS,
  GKE publish one), or a self-managed API server whose discovery is open to anonymous reads.
- **The `duckdb-secrets` client** with the authenticator *Signed JWT - Federated* (`federated-jwt`), the
  attributes `jwt.credential.issuer` (the identity provider's alias) and `jwt.credential.sub`
  (`system:serviceaccount:<namespace>:<serviceAccount>`), and standard token exchange enabled. No secret.
- **The token's audience** is the realm's issuer URL (`exchangeToken.audience`); keep it short-lived
  (`exchangeToken.expirationSeconds`, 600 at least by Kubernetes).

## ZITADEL, on a stack with no Azure

ZITADEL suits a stack with no Azure at all: a European sovereign cloud (Hetzner, say), Kubernetes with no cloud
identity and no KMS.

**As the issuer of callers.** In the ZITADEL app:
- set the access token type to **JWT**: the default is opaque, and the service verifies JWTs only;
- enable *User roles inside Access Token*.

```yaml
issuers:
  - issuer: https://acme.zitadel.cloud
    audience: "<the project's id>"                                  # a token's aud is the project
    roles_claim: "urn:zitadel:iam:org:project:<the project's id>:roles"   # an object: its keys are the roles
```

- The caller asks for the project's audience and its roles with the scopes
  `urn:zitadel:iam:org:project:id:<project>:aud` and `urn:zitadel:iam:org:projects:roles`.
- ZITADEL names the roles in a claim of the project's own. `urn:zitadel:iam:org:project:roles` is there
  only for some flows, so use the project's.

**For token exchange** (ZITADEL 4.11 or later):
- The service's client is an OIDC app with the grant type *Token Exchange*. Use *Private Key JWT* and
  download the key file.
- The key file goes in a Kubernetes Secret, mounted for the service. Its `keyId` and `clientId` are read from
  it:

  ```yaml
  exchange: {client_auth: key_file, key_file: /etc/tresor-zitadel/key.json}
  ```

- **The audience can only be narrowed.** A downstream project must already be in the caller's token. The
  caller's login asks for it with the scope `urn:zitadel:iam:org:project:id:<project>:aud`: add it to the
  issuer's `scopes`, which tresor sends.
- **No refresh token by exchange.** ZITADEL answers `Errors.TokenExchange.Token.TypeNotSupported`. The
  service then asks for an access token only, and exchanges again when it expires, as long as the delegation
  grant's subject token lives.
- **The key file is a static key**:
  - It is asymmetric, never sent, and revoked and replaced in ZITADEL. Rotate it there.
  - ZITADEL generates it, so a key of your own cannot be registered.
  - Where there is OpenBao or Vault, import it into Transit and use `vault` (below): no key file remains.
  - Where there is Azure after all, import it into Key Vault and use `keyvault`.
- **The chart** mounts the key file from a Secret through `extraVolumes` and `extraVolumeMounts`.
- **The service reads the key file at start.** After a rotation, update the Secret and restart the pods.

### A stack with no Azure

The chart on any Kubernetes (Hetzner, say). It has the Kubernetes store, a local KEK from a Secret, ZITADEL as
the issuer and ZITADEL's key file for the exchange: nothing of a cloud identity, no KMS.

```yaml
localKEK: {secretName: tresor-kek}                 # 32 random bytes, base64
extraVolumes: [{name: zitadel, secret: {secretName: tresor-zitadel-key}}]
extraVolumeMounts: [{name: zitadel, mountPath: /etc/tresor-zitadel, readOnly: true}]
config:
  public_url: https://tresor.example.eu
  state: {kind: kubernetes}
  issuers:
    - issuer: https://auth.example.eu
      audience: "<project id>"
      client_id: "<the login app's client id>"     # people log in with it (tresor's human flows)
      scopes: [openid, "urn:zitadel:iam:org:project:id:<project id>:aud",
               "urn:zitadel:iam:org:project:id:<downstream project id>:aud", "urn:zitadel:iam:org:projects:roles"]
      roles_claim: "urn:zitadel:iam:org:project:<project id>:roles"
      exchange: {client_auth: key_file, key_file: /etc/tresor-zitadel/key.json}
  policy: {admins: [role:secrets_admin]}
```

- The `scopes` are what tresor asks for at a login: the project's audience, every downstream project a
  `token_exchange` secret names, and the roles. Without them a caller's token has neither the audience nor
  the roles.
- The key file's Secret: `kubectl create secret generic tresor-zitadel-key --from-file=key.json=<the file>`.

`scripts/ci/zitadel.sh` checks this in CI, against ZITADEL in docker:
- roles from ZITADEL's object;
- a token minted by exchange, with the service logged in by the key file;
- ZITADEL's refusal of a refresh, read as such.

### ZITADEL's key in Transit

Where OpenBao or HashiCorp Vault runs, ZITADEL's key goes into Transit (BYOK) and the file is destroyed. The
service then signs in Vault with no key of its own.

1. Import the key (the key file's `key` field, PKCS#1 PEM, as PKCS#8 DER in base64):

   ```sh
   jq -r .key key.json | openssl pkcs8 -topk8 -nocrypt -outform DER | base64 | tr -d '\n' > key.b64
   bao transit import transit/keys/zitadel-app @key.b64 type=rsa-2048   # vault transit import, the same
   rm -P key.json key.b64     # shred -u on Linux
   ```

   The importer needs `read` on `transit/wrapping_key` and `update` on `transit/keys/zitadel-app/import`.

2. Let the service's Vault policy sign with it:

   ```hcl
   path "transit/keys/zitadel-app"          { capabilities = ["read"] }
   path "transit/sign/zitadel-app/sha2-256" { capabilities = ["update"] }
   ```

3. Configure the exchange with the key file's `clientId` and `keyId`:

   ```yaml
   vault: {address: https://bao.example.eu:8200, auth: {method: kubernetes, role: tresor}}
   issuers:
     - issuer: https://auth.example.eu
       exchange: {client_id: "<clientId>", client_auth: vault, key: transit/zitadel-app, kid: "<keyId>"}
   ```

- An imported key is not exportable, and cannot be rotated in Transit (unless imported with
  `allow_rotation`). Rotate it in ZITADEL: a new key, imported under a new name, then `key` and `kid` changed.
- See [`vault` in the configuration](configuration.md#vault) for the login.

## Keys in Transit

- `vault` signs an RSA key with PKCS#1 v1.5 (RS256), an ECDSA P-256 key in JWS form (ES256). Other types are
  refused at start.
- **The version is pinned at start**: the key's latest then. A rotation in Transit takes effect at the next
  restart, never before:
  1. rotate the key;
  2. register its new public key at the IdP (`bao read transit/keys/<key>`);
  3. change `kid`, and restart.
  - Do not set `auto_rotate_period` on the key: a restart would then change the key before the IdP knows it.
- **At start** the service reads the key and signs once. A Vault that does not answer, a missing right to sign
  or a key that cannot sign (a public key imported alone) stops the start, as for the KEK.
- Readiness signs a test assertion every 30 seconds per replica.
- `<mount>` and `<key>` are each one path segment: a nested mount is not supported.

## Keys in Key Vault

- `keyvault` signs with the key's **current version**. Rotating it changes the key the IdP must know: register
  the new one first.
- The service reads the key's type at start. A vault that does not answer then stops the start, as for the
  KEK.
- Readiness signs a test assertion every 30 seconds per replica.
