# Spec 039: a key that never reaches a DuckDB - SQL Server backup keys unwrapped by a mint

- **Status**: implemented in 0.9.0 - keys by reference (a tresor_unwrap_key record, a vault, Azure Key Vault and
  EKM), PKCS#1 v1.5 and RSA 1024 (tresor specs/050); the acceptance with mssql passed 2026-11-29 (SQL Server
  2019/2022/2025, 6 modes x 301 reads, EKM 9/9, the negatives). To come: AWS KMS, GCP Cloud KMS, OpenBao / Vault
  Transit as KMS keys; SQL Server 2017's fixtures
- **Date**: 2026-11-28
- **Author**: hugr lab
- **With**: tresor specs/048 (the protocol: `capabilities.mint`, `POST /v1/secrets/{name}/mint`, operations) and
  specs/050 (every SQL Server version: v1.5, 1024, where the key lives, no public params); mssql-extension spec 087

## Summary

An `mssql_backup_key` used to carry the certificate's private key and its password to every DuckDB that restores a
backup. With this spec the private key stays out of DuckDB: mssql sends the backup's wrapped content key (at most
512 bytes), the service unwraps it with the certificate's RSA key - one it reads, or one a KMS holds and never lets
out - and answers the 44-byte PLAINTEXTKEYBLOB. Use is checked, rate-limited and audited on every mint.

## The owner's decision (2026-11-28)

The first design sealed the key in a record of the service's own, made by an admin command (`tresor-server
unwrap-key import`), an admin API (`/admin/v1/unwrap-keys`) and a console screen (Backup keys), with PVK/PFX parsers.
The owner refused it:

> не нужна своя админская команда в tresor server под конкретный тип секрета! Это универсальный сервер секретов. Я
> против!

> tresor-server вообще не знает ничего про типы секретов… он только хранит и обеспечивает доступ

So the command, the admin API, the console screen, the PVK/PFX parsers (and go-pkcs12), and the sealed record's
store code are gone, and so are the material's `operations` list and the `computed` marker's refusal: the operation
is served as stored. The key is a secret like any, written with the ordinary `PUT`, and referenced. For the key
record the owner chose the service-login pattern ("да, как с логинами"): a type of the service's own, never served.
Public params (`public`, `public_params`) are removed too: a consumer chooses by scope and checks the thumbprint in
the material it fetches. And the service validates the values of its own types only (`tresor_service_login`,
`tresor_unwrap_key`): "a service stores what it is given" (tresor's protocol.md, 050). A consumer's secret is
checked at a write for what its references require, never by its values.

## Design

### Who may write a reference (the owner's choice)

**Who may write a reference.** A secret holding a reference (`ref+…`) or a `mint+…` value is written only by an
administrator: create, update, delete and grant are administrators' verbs, and a grant gives only `use`. So an
administrator of this service is trusted with whatever the service may read from its sources. Keep the allowlists
and the rights of the service's identity in each vault narrow. The owner chose this over "unwrap-only" paths of their own:
no such configuration.

### The protocol after specs/050

- A computed param has **any name** (a backup key: `private_key = 'mint+unwrap://key/<name>'`); its value, a string
  or a typed `VARCHAR`, is the reference to its operation. The material serves it as stored, whatever its name.
- The mint is `{param, operation, input, context}`: the param's stored value must be `mint+<operation>://…` for an
  operation this version serves (`unwrap`), else `404`; no `operation` is the one `422`.
- An operation is lower case (`[a-z0-9_-]+`); another spelling is another operation: the request's `operation` is
  compared as written with the stored `mint+<operation>://`, and "is computed" is a case-sensitive prefix
  (`mint+Unwrap://` is no reference). The request's `param` matches in any case (DuckDB's keys are
  case-insensitive), audited by the secret's own name.
- The reserved form: a `VARCHAR` served beginning `mint+<operation>://` is a computed param. A write checks every
  param holding a `mint+unwrap://` value (a string or a typed `VARCHAR`) as a reference, and refuses (`422
  invalid_secret`, naming the param, never the value) a `VARCHAR` that would be served so without being one: an
  escaped literal of any operation (`mint++unwrap://…`, `mint++claim://…`, a typed `VARCHAR` too - our generators
  read both), or `mint+<operation>://…` for an operation neither served nor a generator's kind. A generator
  (`mint+claim://…`) is resolved at a read, never served as written; a string in a list or a map is no `VARCHAR`
  a client takes so, and is stored as given.
- **Case-duplicate params refused**: two params whose names are equal under case folding (`strings.EqualFold`:
  `Private_Key` and `private_key`, `k` and `K` the Kelvin sign) are `422 invalid_secret` at a `PUT` and the
  console's params edit, naming both. protocol.md says nothing of it; tresor's reference server refuses so
  (`validParams`, 86406d3), since a mint finds its param in any case and DuckDB's secret keys are case-insensitive.
- A read and a mint judge the record as read with its material: written anew as a key record, or without the
  caller's `use`, between the descriptor's read and the material's, it is not served.
- A key record's type at a reference's write is read from its descriptor, never unsealed.
- An EKM mint takes a token of the key's bucket for every vault call.
- The audit names the context's keys; values only for `thumbprint` and `padding`.
- The service refuses to start under `GODEBUG=fips140=only` (v1.5, keys under 2048 bits, OAEP with SHA-1).
- A `ref+` key cannot name the service's own secrets: they are outside every allowlist (the configuration refuses
  a `state.password_ref` an allowlist admits), and its signing keys are files or KMS keys `azkv/` refuses.

### Where the key is: the reference

A computed param, of any name (a backup key's `private_key`), holds `mint+unwrap://<where>`: the reference to
the operation that computes it (tresor specs/050). The material serves it as stored (the reference, never a key; no
`operations` list, no marker), and a mint naming another param or operation is `404`:

| Reference | The key | Decrypted |
| --- | --- | --- |
| `mint+unwrap://key/<name>` | a key record `tresor_unwrap_key` of this service | here: OAEP, then v1.5 |
| `mint+unwrap://ref+<scheme>://…` | a reference source's value (Key Vault secret, OpenBao, AWS, GCP, Kubernetes) | here: OAEP, then v1.5 |
| `mint+unwrap://azkv/<vault>/<key>` (or `<named azkv source>/…`) | a key in Azure Key Vault, every version | in Key Vault: OAEP only |

`aws/…`, `gcp/…` and `vault/…` (phases 3-5) parse and are refused ("not served by this version"). The source names
`key` (the key record's) and the kinds' are reserved: no named source takes them.

### The key record: `tresor_unwrap_key`

- **Like a service login** (spec 023): never listed, its material `404`, a mint on it `404`, a grant on it refused
  (`422`, "granted to no one"). A replace that changes a secret's type into or out of `tresor_unwrap_key` or
  `tresor_service_login` is `422` (tresor specs/050): a granted secret never becomes a key that keeps its grants, nor
  a key a servable type. It is updated, annotated and deleted as any secret; the console's shape names its
  params and never shows a redacted one. The console does not list it (as it lists no login): it is opened by name.
- **One param, `keys`**: a `VARCHAR` or a `VARCHAR[]`, each value a PEM (PKCS#8 `PRIVATE KEY` or PKCS#1 `RSA
  PRIVATE KEY`, unencrypted, blocks one after the other) or base64 of a PKCS#8 or PKCS#1 DER, or a `ref+` reference
  to one. `keys` is redacted whatever the write says (as a login's inputs).
- **Its write is checked** (the service's own type): `keys` only, no operation, no other param; every inline value
  parses, RSA of 1024-4096 bits (`422 invalid_secret`, naming the key by its place, never a byte); a `ref+` value
  within its source's allowlist - read, and so checked, at each mint (tresor specs/050: a key behind a reference is
  checked at the first mint, `500 service_error` with the reason in the log).
- Written by an administrator with `PUT`, `CREATE PERSISTENT SECRET … IN corp (TYPE tresor_unwrap_key, KEYS [...])`
  or the console's editor: writes are admins' (specs/009).

### A consumer's secret: what a write checks

Only what its references require (no value by its content, no key read, no vault called):
- `key/<name>`: a `tresor_unwrap_key` of that name (none, or another type: `422`; the store not answering `503`),
  and the **writer holds `update`** on it (tresor specs/050: who may create may not compute with a key it cannot
  manage). Under a delegation grant, the verbs the policy lets the server pass on: a server with `create` and no
  `update` is refused (`422`, naming the record and the verb).
- `ref+…`: a source configured for its scheme, within its allowlist.
- `azkv/…`: the source configured and unwrapping, the key within `allow[].keys`, no version, never the service's own
  key (KEK, signing keys).
- An operation in a service login or a key record is refused.

Everything else is stored as given: certificates no key holds, thumbprints, `"computed"` in any param - a string
like any (the owner: no marker rule).

### The mint

`POST /v1/secrets/{name}/mint` `{"param": "private_key", "operation": "unwrap", "input": "<base64>", "context":
{"thumbprint": "<hex>", "padding": "oaep-sha256" | "pkcs1v15"}}`:

1. **Who**: the caller holds `use` on the secret (under a delegation grant, the server's grants, both identities
   audited); invisible `404`, no `use` `403 no_verb` (`actor_not_allowed` under a grant), a param that is no operation
   `404`. The key record needs no grant: the service reads it.
2. **The context**: `thumbprint` (40 hex, any case), `padding` (optional, `oaep-sha256` | `pkcs1v15`); any other
   value of either is the one `422`. Unknown keys are ignored.
3. **Rate**: a token bucket per (caller, secret) - under a delegation grant the server's - then one per key and
   certificate (`key\x00<reference>\x00<thumbprint>`, `kms\x00<reference>\x00<thumbprint>`), every caller's;
   `mint: {burst, per_second}`, 64 and 8/s by default; `429 rate_limited` with `Retry-After`; in each replica's
   memory, bounded.
4. **The certificates**: the secret's (`certificates`, `certificate`) are the allow-list. The thumbprint's one, or,
   with none, every one in turn (tresor specs/050) - those whose key has the input's size. No certificate, none that
   reads, none of the input's size, an unknown thumbprint: the one `422`, before any key is read.
5. **The key** (held): read now - the record from the store (its `ref+` values resolved), or the reference's value -
   parsed (the parse kept a minute in memory, by the reference and the value's hash), each certificate's key chosen
   by its public key. A certificate no key holds is no key to try: none, the one `422`. A record gone or not a key
   record, a value that is no key or outside 1024-4096 bits: `500 service_error`; the store or a source not
   answering `503`.
6. **Unwrap** (held): base64 (standard, padded) → at most 512 bytes → reversed (CryptoAPI little-endian) → RSA-OAEP,
   SHA-256 and MGF1-SHA-256, no label; when that gives no PLAINTEXTKEYBLOB, always PKCS#1 v1.5 too, with implicit
   rejection: `rsa.DecryptPKCS1v15SessionKey` into a fresh 44-byte decoy from `crypto/rand` (SQL Server's blob is
   always 44 bytes, 2019-2025), which a bad padding leaves as it is, so the blob check fails the same way. Every
   failing path costs both paddings for every key tried; a success may end early. `padding` restricts to one step.
   The blob: `bType 0x08`, `bVersion 0x02`, reserved 0, `aiKeyAlg` AES-128/192/256 (`0x660E/0x660F/0x6610`) or
   3DES (`0x6603`), `dwKeySize` the algorithm's, the bytes after the key zeros up to 44; answered as decrypted.
7. **Unwrap** (Azure Key Vault): OAEP only - `padding: pkcs1v15` is the one `422` with no vault call. Per
   certificate in turn: its version by the public key (the cached list, read again on a miss), one `unwrapKey` (or
   `decrypt`) RSA-OAEP-256 of the reversed input, the blob checked as above. No version for the certificate, the
   vault's `400 BadParameter`: the next certificate, then the one `422`. The vault's other answers as phase 2 below.
8. **One error**: every failure of the computation is the same `422 invalid_input` with a fixed detail; the step is
   in the log, never a byte.
9. **Answer**: `200 {"value": "<base64 PLAINTEXTKEYBLOB>", "cache_ttl": <s>}`, `Cache-Control: no-store`.
10. **Audit** (kind `mint`): the secret, the caller (both identities under a grant), the param (the secret's own
    name), the request's `operation` (as sent when spelled as one, else `(not an operation)`), the certificate's
    thumbprint, the key's `bits`, the `padding` that served, sha256(input), the context, the outcome (`ok`,
    `invalid_input`, `rate_limited`, `denied`, `refused`, `not_found`, `error`) - every exit of the mint has one, by
    its answer (`404` `not_found`, `401`/`403` `denied`, `500`/`503` `error`) unless the handler names it
    (`refused`); `tresor.mint.operations` counts them all; never the key, the input or the value.

### EKM: an asymmetric key in Key Vault (tresor specs/050)

Measured by mssql on SQL Server 2022 with SQL Server Connector: a backup `WITH ENCRYPTION (… SERVER ASYMMETRIC KEY =
k)`, or a TDE protector that is such a key, has its key wrapped by the Connector's key in Key Vault - RSA-OAEP with
SHA-1 (Key Vault's `RSA-OAEP`), the blob **not reversed**, the same 44-byte PLAINTEXTKEYBLOB. Its thumbprint (as
`sys.asymmetric_keys` shows it) is not derived from the public key.

- An EKM secret has `mint+unwrap://azkv/<vault>/<key>` and `thumbprints` (or `thumbprint`), and **no
  certificates**. With certificates the secret is a certificate key's, as above.
- The mint: the context's thumbprint among the secret's (any case), or its one; several and none in the context, an
  unknown one, any `padding`: the one `422`, with no vault call. Then the bucket (`kms`, the key, the thumbprint),
  the key's enabled versions of the input's size, the one that answered last for the thumbprint first (kept in
  memory per key and thumbprint), then the newest (`created`), at most five; each `unwrapKey` (or `decrypt`) with
  `RSA-OAEP` of the input as given; the vault's `400 BadParameter` or a blob that does not check: the next. None: the
  one `422`. Audited with the bits and `oaep-sha1`.
- Live: `TestLiveMintEKM` (`-tags live`; `TRESOR_LIVE_EKM_VAULT`, `TRESOR_LIVE_EKM_VECTORS`: mssql's vectors, no
  plaintext - a mint passes when it answers a well-formed PLAINTEXTKEYBLOB).

### Phase 2: Azure Key Vault

- **The reference**: `mint+unwrap://azkv/<vault>/<key>` - no version: all the key's versions (a version segment is
  refused at the write). Its parse and credential are the `ref+azkv` source's (`internal/material/azurekeyvault`,
  `keys.go`); `material.KeySource` is the source side (`ParseKey`, `KeyVersions`, `Decrypt`), so phases 3-5 plug in
  the same way.
- **Key separation**: `allow[].keys`, prefixes of the keys' names; an entry without `keys` admits no key. The
  service's own keys (KEKs, assertion-signing keys) are refused whatever the allowlist (`config.ServiceKeys`), at
  the write and at every use.
- **The versions**: listed and read at a mint (never at a write): enabled RSA or RSA-HSM, `unwrapKey` or `decrypt`,
  their dates checked at each use; cached per key for 5 minutes; a miss reads again at most once every 30 s per key,
  a failed read answered so for 5 s, one read per key at a time.
- **The vault's answers**: `400 BadParameter` the one `422`; another `400` `500`; `401`/`403` and a credential
  refused `403 mint_refused`, audited `refused`; `403 KeyDisabled` and `404` `500`; `429`, `5xx` or no answer within
  15 s `503` with its `Retry-After`.
- **The role**: `Microsoft.KeyVault/vaults/keys/read`, `…/keys/unwrap/action`, `…/keys/decrypt/action`. No rotation
  policy on such a key.

### The references check

`tresor-server refs` and the console's check report every `mint+unwrap://` that would not serve: a reference this
version does not serve, no key record, a reference or a KMS key outside the configuration; with `-resolve`, a key
that does not read, a certificate no key (no enabled version) holds, and a key record's `ref+` value that does not
read or parse.

### Caching

The client caches: the service answers `cache_ttl` = `mint.cache_ttl` (default 5m; 0: none); tresor keeps the value
in memory only, per caller's view, keyed by (secret, version, param, SHA-256 of the input, the context).

## Enforcement & security

- The mint is a decryption oracle for whoever holds `use`: grant the secret to the narrow role that restores
  backups; the rate limit and the audit bound and record it.
- v1.5 only with implicit rejection and the uniform cost, and only where the service performs the RSA operation;
  a KMS's keys stay OAEP only. One error; nothing decrypted echoed.
- A key record is never served nor granted, and only a writer who holds `update` on it can reference it; its keys
  are sealed under the KEK at rest. A key in Key Vault never leaves it.
- A 1024-bit key is accepted (refusing it protects nothing: the backup is already wrapped under it); the audit
  carries the key's size.
- Fail closed: a key that does not read is an error, never a fallback; a source that does not answer `503`.

## Testing

- Go (`internal/unwrap`, `internal/api`, `cmd/tresor-server`): mssql's vectors in `testdata/mint` (test-only; see its
  README): 12 synthetic and 5 SQL Server 2025 samples (OAEP), 10 SQL Server 2019/2022 (v1.5, `v15/`). Every OAEP
  vector unwraps with both steps and OAEP only, never v1.5 only; every v1.5 vector through a key record and through
  a `ref+` reference (a test source), with no thumbprint (the keys in turn), v1.5 only, never OAEP only; a tampered
  v1.5 input the one `422`; a 1024-bit key; the key parse (PKCS#8/PKCS#1, PEM/DER, several blocks; encrypted,
  certificate, EC, 512 and 4160 bits refused); the key record (never served, grants refused, its keys checked and
  redacted, a `ref+` value not read at the write, the console's shape and edit); the writer's `update` (a server
  with `create` only refused, one with `update` passes); a replace changing the type into or out of the service's own
  refused, both ways; a consumer's values stored as given and a certificate no key holds the mint's `422`; EKM with
  the fake vault (RSA-OAEP SHA-1, not reversed, newest first, the remembered version, at most five); a reference's source down (`503`) or value no key (`500`); Key Vault with `pkcs1v15`
  refused with no call, no vault call at a write; the audit's bits and padding, never a key, input or value; the
  rate limit; the references check.
- tresor's conformance: `test_keycloak.sh` seeds `conformance_backup_keys` (a `tresor_unwrap_key`, the PEMs of
  `test/data/mint` and `v15`) with the ordinary `PUT`, then the backup secrets (`TRESOR_CONFORMANCE_MINT_REF` =
  `mint+unwrap://key/conformance_backup_keys`); `TRESOR_CONFORMANCE_MINT=1`, `TRESOR_CONFORMANCE_MINT_V15=1` on every
  store, memory included. `scripts/ci/conformance.sh` sets them once the pinned tresor's script seeds that secret.
- mssql end to end: the acceptance of tresor specs/050 (SQL Server 2017-2025, mode A and B) before a release.
- Phases 2-5 live: each KMS with an imported test key (`scripts/dev/akv_unwrap_live.sh` for Key Vault).

## Phases

1. The mint, the operation served as stored, `capabilities.mint`, the rate limit, the `cache_ttl`, the audit; the keys the
   service reads (`key/`, `ref+`), OAEP and v1.5, RSA 1024-4096. (The sealed record, its command and console screen
   of the first design are removed.)
2. Azure Key Vault - **done**; its live check is `scripts/dev/akv_unwrap_live.sh`.
3. AWS KMS. 4. GCP Cloud KMS. 5. OpenBao / Vault Transit (verified live first). Each with a live check: two
   certificates, an old and a new backup both read; the KMS's rotation leaves the old readable.
