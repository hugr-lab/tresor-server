# Spec 039: a key that never leaves the service - SQL Server backup keys unwrapped by a mint

- **Status**: in progress - phases 1 (sealed keys) and 2 (Azure Key Vault) in main, unreleased; PKCS#1 v1.5 (SQL
  Server 2017-2022, tresor specs/050) and the end-to-end acceptance with mssql before a release; phases 3-5 (AWS
  KMS, GCP Cloud KMS, OpenBao / Vault Transit) to come (accepted by the owner, 2026-11-28)
- **Date**: 2026-11-28
- **Author**: hugr lab
- **With**: tresor specs/048 (the protocol: `capabilities.mint`, `POST /v1/secrets/{name}/mint`, `operations`,
  `public`); mssql-extension spec 087 (R1-R8)

## Summary

An `mssql_backup_key` today carries the certificate's private key and its password to every DuckDB that restores a
backup. With this spec the private key stays in the service: mssql sends the backup's wrapped content key (at most
512 bytes), the service unwraps it with the certificate's RSA key - sealed here, or in a KMS that never lets it out -
and answers the 44-byte PLAINTEXTKEYBLOB. Use is checked, rate-limited and audited on every mint.

## Design

### The key: where it is held

`"unwrap": "mint+unwrap://<where>"` names the key - **with no version**: the secret's certificates choose the
versions that may serve it (below). Two kinds:

- **Sealed in the service** (phase 1): `mint+unwrap://key/<name>` - a record of type **`tresor_unwrap_key`**, never
  served (not listed, `404` on a read, refused on `PUT /v1/secrets`: as `tresor_service_login`, but not writable over
  the protocol at all - no replace, delete, annotate, grant or shape). It holds **versions** -
  `{version (1..n, the service's), certificate (DER), thumbprint, bits, private key (PKCS#8), created_at}` - in one
  param, sealed and redacted. It is made only by an administrator, on the service's host or in the console, so the
  key and its password never pass through a DuckDB:

  ```
  tresor-server unwrap-key import -config … -name backup-2026 -certificate backup.cer -key backup.pvk -password-file pw
  tresor-server unwrap-key list -config …      # names, versions, thumbprints, sizes, created - never a key
  tresor-server unwrap-key delete-version -config … -name backup-2026 -version 1
  tresor-server unwrap-key delete -config … -name backup-2026
  ```

  The import opens the container - PVK (its header, the key blob RC4-encrypted with SHA1(salt || password)[:16]),
  PFX (SHA-1 or SHA-256 MAC, SQL Server 2025's too: software.sslmate.com/src/go-pkcs12), or PEM
  (PKCS#1/PKCS#8) - refuses what does not open, a key whose modulus is not the certificate's, RSA outside 1024-4096 (1024: older certificates - a backup wrapped under one stays readable);
  computes the thumbprint (upper-case hex SHA-1 of the DER); stores the certificate, the thumbprint and the key
  normalised (PKCS#8 DER) sealed under the KEK, a write compare-and-set as every other; never the container or the
  password. An existing name gets the certificate as a **new version**; a certificate already a version is refused.
  `delete-version` removes one (never the last), `delete` the record - each refused while a secret's certificates
  still name it, unless forced. Version numbers are monotonic (the record keeps `next_version`). Each change, and
  each refusal by its reason, is audited (the OS user as `host:<user>`, the thumbprint).
  - The in-use refusal is **best-effort**: it cannot hold off an administrator's concurrent write of a secret that
    names the key (two records, no transaction across them). After a delete the service looks again; a secret that
    now names the key is a warning and in the delete's audit, and the references check (`tresor-server refs`, the
    console's) reports every `mint+unwrap://` that does not serve - no such key, a certificate no version holds.
- **In a KMS** (phases 2-5): the reference names a key in a configured reference source - the same sources,
  credentials and allowlists as `ref+` ([References](../../website/docs/references.md)); `ref+` reads a value,
  `mint+unwrap` calls the source's decrypt and reads nothing:

  | Source | Reference | Operation |
  | --- | --- | --- |
  | Azure Key Vault | `mint+unwrap://azkv/<vault>/<key>` | `unwrapKey`, RSA-OAEP-256 |
  | AWS KMS | `mint+unwrap://aws/<key ARN>` | `Decrypt`, `RSAES_OAEP_SHA_256` (asymmetric keys do not rotate) |
  | GCP Cloud KMS | `mint+unwrap://gcp/projects/…/cryptoKeys/<key>` | `asymmetricDecrypt` (OAEP SHA-256) |
  | OpenBao / Vault Transit | `mint+unwrap://vault/<mount>/<key>` | `decrypt` of `vault:v<n>:<base64>` - to verify live: OAEP SHA-256 for hash and MGF1 |

  The versions that serve a secret are those whose public key is one of its certificates' - matched by the public
  keys (getKey / GetPublicKey / getPublicKey / transit read), never "the latest"; an Azure Key Vault Certificate
  object gives its versions' certificates directly. The key is imported into the KMS with its own tools,
  non-exportable. Phase 1 parses these references and refuses them at write ("not served by this version");
  phase 2 serves Azure Key Vault's ([below](#phase-2-azure-key-vault)), the others are still refused.

#### Phase 2: Azure Key Vault

- **The reference**: `mint+unwrap://azkv/<vault>/<key>` - no version: all the key's versions. A version segment is
  refused at write ("a key, all its versions: no version in the reference"). The scheme is a configured source of
  kind `azkv` (the built-in `material.azkv`, or a named one: `mint+unwrap://<name>/<vault>/<key>`; the name `key`
  is reserved, the sealed key's); its parse and its credential are the `ref+azkv` ones
  (`internal/material/azurekeyvault`, `keys.go`). `material.KeySource` is the source side (`ParseKey`,
  `KeyVersions`, `Decrypt`), so phases 3-5 plug in the same way.
- **Key separation** (the review): an allowlist of keys of its own - `allow[].keys`, prefixes of the keys' names;
  an entry without `keys` admits no key (reading a vault's secrets never implies decrypting with its keys). The
  service's own keys - its KEKs (`keys.key`, `keys.previous`) and its assertion-signing keys (`client_auth:
  keyvault`), any version - are refused whatever the allowlist (`config.ServiceKeys`). Both are checked at write
  and again at every use.
- **The versions**: `GET /keys/{name}/versions` (paged), then `GET /keys/{name}/{version}` for each enabled one:
  RSA or RSA-HSM, `key_ops` with `unwrapKey` or `decrypt` - its public key (n, e) and its dates (not before,
  expires), checked at each use. Cached per (vault, key), normalised, for 5 minutes. A certificate of the secret
  no cached version holds reads them again (a version imported since) - **at most once every 30 s per key**,
  whoever mints; a failed read is answered as failed for 5 s (to the mints); one read per key at a time (a
  singleflight, each waiter within its own ctx, the read under its own timeout). A version serves only when its
  public key is one of the secret's certificates' (the allow-list of versions, tresor specs/048).
- **At write**: the versions are read now (never the cache, nor a cached failure): every certificate an enabled
  version's public key within its dates, else `422 invalid_secret` naming the certificate's thumbprint; a vault
  that does not answer `503 service_unavailable` (the write fails closed); a vault that refuses the service, or no
  such key, `422` naming its status. The console's params edit reads the vault once, before the store's
  compare-and-set (the result kept by the param, its reference and the certificates across the retries): the store
  holds no lock across a call to the vault.
- **The mint**: the certificate chosen by `context.thumbprint` (any case) among the secret's - or its one
  certificate; none for several, an unknown one, or an input not the certificate's modulus size: the one `422`
  before the vault is called. Then the version's rate bucket - `kms`, the reference in lower case, the
  certificate's thumbprint - **before** the lookup, so a read for a miss is a mint the limit counts; its version
  by the public key (a miss reads again; still none: `500`); then `POST /keys/{name}/{version}/unwrapkey` (or
  `/decrypt` for a version allowed only that) with `RSA-OAEP-256` and the input reversed; the result checked as the
  PLAINTEXTKEYBLOB by phase 1's validator (`unwrap.UnwrapWith`). The vault's `400 BadParameter` is the one `422
  invalid_input`; another `400` `500 service_error` (status and code logged); `401`/`403` (its permission) and a
  credential refused or unavailable `403 mint_refused`, audited `refused`, the reason logged; `403 KeyDisabled` (a
  version disabled since the read: so Key Vault answers, checked live) and `404` `500 service_error`; after a `401`/`403`/`404` the key's cached versions are dropped;
  `429`, `5xx` or no answer within 15 s (two short retries; a `Retry-After` over 2 s is not waited for) `503
  service_unavailable` with the vault's `Retry-After`.
- **Certificates in Key Vault**: a Certificate object's backing key has its name; the reference to that key works
  as any, its versions the certificate's.
- **The references check** (`tresor-server refs`, the console's): a key outside the source or its allowlist, or
  the service's own; with `-resolve`, a certificate no enabled version holds, or a vault that refuses or does not
  answer - each key read once a run.
- **The role**: the data actions `Microsoft.KeyVault/vaults/keys/read`, `…/keys/unwrap/action`,
  `…/keys/decrypt/action` - a custom role of these three; the built-in Key Vault Crypto User has them and more
  (encrypt, wrap, sign, verify). No rotation policy on such a key; rotation retires a version only after its
  certificate is removed from the secret (docs: backup-keys.md, "In Azure Key Vault").
- **Tests**: a fake Key Vault over HTTPS (`internal/material/azurekeyvault/kvtest`: the challenge, the versions
  paged, a version's JWK and dates, unwrapKey and decrypt with RSA-OAEP-256, failures by request kind), reached by
  the azkeys client as the service builds it - the mint by each thumbprint, the reversed bytes sent, a
  one-certificate secret, a version imported after the cache, a version disabled, expired or not yet valid, a
  version allowed decrypt only, a named source, the keys' allowlist and the service's own key, a persistent miss
  (one listing for many mints), waiters sharing a read, a cancelled wait, a failed read cached, the vault's
  403/401/400 (BadParameter and another, on a decryption, a listing, a version's read)/404/429/500 and no answer, a
  credential unavailable, the write refusals, the console's edit (one read, outside the compare-and-set). Live:
  `scripts/dev/akv_unwrap_live.sh up|check|down` (the samples' two certificates as two versions, then a rotation;
  the group tagged, `down` refusing an untagged one; the run uses Key Vault Crypto Officer, not the minimal role).

#### The console

The import, the list and the deletes are in the console too (Administration › Backup keys), through its own API,
administrators only as the rest of `/admin/v1`, every request audited:

- `GET /admin/v1/unwrap-keys` - `[{name, owner, created_at, versions: [{version, thumbprint, bits, created_at,
  referenced_by}], referenced_by}]`, never a key;
- `POST /admin/v1/unwrap-keys` `{name, certificate (base64 DER or PEM), key (base64 of the file), password}` →
  `201 {name, version, created, thumbprint, bits}`; the same checks as the command, `422` naming what was refused,
  `409` for a certificate already a version (or a name a secret holds); at most 64 KiB;
- `DELETE /admin/v1/unwrap-keys/{name}` and `…/versions/{version}` → `204`; `409` naming the secrets that use it
  unless `?force=true`, and for the last version.

The screen reads the files in the browser and sends them once over TLS; the password and the files are cleared when
the request ends. The service keeps only the normalised key, sealed.

### Rotation

A SQL Server certificate's key never changes: rotating is a new certificate, which wraps new backups while the old
still need the old key. The new certificate is **a new version** of the key (an import under the same name) and is
**added to the secret's certificates**; mssql picks the version by the backup's thumbprint. In a KMS, its own
rotation makes new material no certificate holds - such a version serves no secret until its certificate is listed
(Azure: no rotation policy on such a key; GCP: no automatic rotation; Transit: `min_decryption_version` kept at or
below the oldest version still read). An old version is deleted by the administrator once no kept backup needs it -
the mints' audit, by thumbprint, shows which are still read.

### The secret: `mssql_backup_key`

- `certificates` (`VARCHAR[]`, base64 DER) and `thumbprints` (`VARCHAR[]`, upper-case hex, in the same order) -
  **public** (tresor specs/048 `public`: in the descriptor of a caller who holds `use`, so mssql picks the key -
  longest scope, then thumbprint - with no material fetched); one `certificate` / `thumbprint` stays accepted, and is
  public the same. The certificates are the **allow-list** of the key's versions: only a version whose certificate
  is one of them serves the secret.
- `unwrap: "mint+unwrap://…"` - an **operation** (in `operations`, never in `params` nor `redact_keys`). At write
  the service refuses: a key not held, a certificate that is no version of it, a thumbprint not its certificate's
  (in order), no certificate; a KMS's reference in phase 1; the client's `computed` marker written back.
- Public params: only the operator's, `public_params: {<type>: [..]}` in the configuration (for SQL Server backup
  keys: `mssql_backup_key: [certificates, thumbprints, certificate, thumbprint]`) - the service knows no secret type
  (the owner, 2026-11-28: it only stores and gives access); the marker `computed` is refused in the protocol's
  operation param (`unwrap`) only. A public param is
  never a generated value, a reference, an operation or in `redact_keys` (the redaction taken from the same read).
  A list holds no params (spec 002): for the secrets with public params - and only those - a list opens their
  material to show them, to a caller who holds `use`.

### The mint

`POST /v1/secrets/{name}/mint` `{"param": "unwrap", "input": "<base64>", "context": {"thumbprint": "<hex>"}}`:

1. **Who**: the caller holds `use` on the secret (under a delegation grant, the server's grants, both identities
   audited); a secret it cannot see `404`, seen with no `use` `403 no_verb` (`actor_not_allowed` under a grant), a
   param not in `operations` `404`. The key itself is granted nothing: only an administrator writes a secret that
   references it (admins manage), and a sealed record is made only by an administrator.
2. **Rate**: a token bucket per (caller, secret) - under a delegation grant the caller is the server (its
   `ActorIssuer|Actor`), so the users it acts for share one bucket - and one per key version (name and version),
   every caller's together; each `mint: {burst, per_second}`, by default a striped backup's size (64) and 8/s;
   `429 rate_limited` with `Retry-After`. In each replica's memory (a limit per replica), bounded: idle buckets swept
   once a minute, past 4096 a new key shares an overflow bucket.
3. **The version**: `context.thumbprint` (an object of strings; unknown keys ignored; compared in any case) chooses
   it among the secret's certificates; without one, a secret of one certificate uses it, one of several is refused
   (`invalid_input`) - versions are never tried in turn, so a bad input costs one decryption.
4. **Unwrap**: base64 (standard, padded) → at most 512 bytes → reversed (CryptoAPI little-endian) → RSA-OAEP,
   SHA-256 and MGF1-SHA-256, no label (Go's `rsa.DecryptOAEP`; or the KMS) → a PLAINTEXTKEYBLOB checked: `bType
   0x08`, `bVersion 0x02`, reserved 0, `aiKeyAlg` (u32 LE) one of AES-128/192/256 (`0x660E/0x660F/0x6610`) or 3DES
   (`0x6603`), `dwKeySize` (u32 LE) the algorithm's; the blob 12 + the key's length up to 44 bytes, the bytes
   after the key zeros (SQL Server pads to 44); answered as decrypted. **Never PKCS#1 v1.5** (a Bleichenbacher oracle).
5. **One error**: any failure of the computation - base64, size, an unknown thumbprint, decryption, the blob's
   shape, the KMS's answer - is the same `422 invalid_input` with a fixed detail; the service never says which step
   failed nor echoes a decrypted byte. **Timing**: the causes the caller already knows from its own request - the
   base64, the size, a thumbprint none of the secret's certificates, no thumbprint for a secret of several - are
   refused before any decryption, and so are faster; those that need the key (the decryption, the blob's shape)
   take one decryption each. No dummy decryption is made: nothing the caller does not know is told by the time. A
   key that does not open, a key gone, the thumbprint of one of the secret's certificates whose version is gone -
   `500 service_error` (an operator's); a KMS that refuses the service `403 mint_refused`, one that does not answer
   `503` (later phases).
6. **Answer**: `200 {"value": "<base64 PLAINTEXTKEYBLOB>", "cache_ttl": <s>}`.
7. **Audit** (kind `mint`): the secret, the caller (both identities under a grant), the param, the version's
   thumbprint, sha256(input), the context, the outcome (`ok`, `invalid_input`, `rate_limited`, `denied`,
   `refused`); never the input or the value.

### Caching

The owner: the client caches. The service answers `cache_ttl` = `mint.cache_ttl` (default 5m; 0: none); tresor keeps
the value in memory only, per caller's view, keyed by (secret, version, param, SHA-256 of the input, the context) - tresor
specs/048. A revoked grant then takes effect within `cache_ttl`.

## Enforcement & security

- The mint is a decryption oracle for whoever holds `use`: grant the secret to the narrow role that restores
  backups; the rate limit and the audit bound and record it. OAEP only; one error; nothing decrypted echoed.
- The private key never leaves the service (sealed) or the KMS; the password is never stored.
- Fail closed: a key record that does not open is `500 service_error`, a KMS that does not answer `503` - never a
  fallback; the reason in the service's log (never a value).

## Testing

- Go: mssql's vectors (in testdata/mint, test-only): 12 synthetic (RSA 2048/3072/4096 × AES-128/192/256/3DES) and 5 real
  (SQL Server 2025 samples: a backup key, TDE DEKs) - the PVK opened with its test password, the blob unwrapped to the
  expected PLAINTEXTKEYBLOB; the import's refusals (a wrong password, a modulus not the certificate's, a small key);
  the one error for every failure (tampered blob, wrong size, bad base64, PKCS#1 v1.5); the rate limit; revocation;
  under a delegation grant; the audit; two versions in one record and a secret with both certificates (a mint by each
  thumbprint, an unknown one refused, none with two certificates refused); the console's API (administrators only,
  the 409s, a forced delete).
- tresor's conformance with `TRESOR_CONFORMANCE_MINT`; mssql end to end (a restore of the samples through tresor).
- Phases 2-4 live: each KMS with an imported test key.

## Phases

1. The sealed key (versions) and its command, the console's import, the mint, public params, operations in material,
   `capabilities.mint`, the rate limit, the cache_ttl, the audit, the docs.
2. Azure Key Vault - **done** ([above](#phase-2-azure-key-vault)); its live check is
   `scripts/dev/akv_unwrap_live.sh`. 3. AWS KMS. 4. GCP Cloud KMS. 5. OpenBao / Vault Transit (verified live
   first). Each with a live check: two certificates, an old and a new backup both read; the KMS's rotation leaves
   the old readable.
