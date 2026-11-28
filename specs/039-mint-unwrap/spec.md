# Spec 039: a key that never leaves the service - SQL Server backup keys unwrapped by a mint

- **Status**: accepted (the owner, 2026-11-28: "задачу принимаем"; "получи последнюю согласованную версию и давай")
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

`"unwrap": "mint+unwrap://<where>"` names the key; the version is always fixed, never "the latest". Two kinds:

- **Sealed in the service** (phase 1): `mint+unwrap://key/<name>` - a record of type **`tresor_unwrap_key`**, never
  served (not listed, `404` on a read, refused on `PUT /v1/secrets`: as `tresor_service_login`, but not writable over
  the protocol at all). It is made only by the administrator's command on the service's host, so the key and its
  password never pass through a DuckDB:

  ```
  tresor-server unwrap-key import -config … -name backup-2026 -certificate backup.cer -key backup.pvk -password-file pw
  tresor-server unwrap-key list -config …      # names, thumbprints, sizes, created - never a key
  tresor-server unwrap-key delete -config … -name backup-2026
  ```

  The command opens the container - PVK (its header, the key blob RC4-encrypted with SHA1(salt || password)[:16]),
  PFX, or PEM (PKCS#1/PKCS#8) - refuses what does not open, a key whose modulus is not the certificate's, RSA outside
  2048-4096; computes the thumbprint (upper-case hex SHA-1 of the DER); stores the certificate, the thumbprint and the
  key normalised (PKCS#8 DER) sealed under the KEK, a write compare-and-set as every other; never the container or the
  password.
- **In a KMS** (phases 2-5): the reference names a key **version** in a configured reference source - the same sources,
  credentials and allowlists as `ref+` ([References](../../website/docs/references.md)); `ref+` reads a value,
  `mint+unwrap` calls the source's decrypt and reads nothing:

  | Source | Reference | Operation |
  | --- | --- | --- |
  | Azure Key Vault | `mint+unwrap://azkv/<vault>/<key>/<version>` | `unwrapKey`, RSA-OAEP-256 |
  | AWS KMS | `mint+unwrap://aws/<key ARN>` | `Decrypt`, `RSAES_OAEP_SHA_256` (asymmetric keys do not rotate) |
  | GCP Cloud KMS | `mint+unwrap://gcp/projects/…/cryptoKeyVersions/<n>` | `asymmetricDecrypt` (OAEP SHA-256) |
  | OpenBao / Vault Transit | `mint+unwrap://vault/<mount>/<key>?version=<n>` | `decrypt` of `vault:v<n>:<base64>` - to verify live: OAEP SHA-256 for hash and MGF1 |

  A reference without its version is refused at write. The key is imported into the KMS with its own tools,
  non-exportable; the service reads the version's public key at write (getKey / GetPublicKey / getPublicKey / transit
  read) and refuses a modulus not the secret's certificate's. Changing the service's KMS credentials never needs a key
  imported again.

### Rotation

A SQL Server certificate's key never changes: rotating is a new certificate, which wraps new backups while the old
still need the old key. Each certificate is an `mssql_backup_key` of its own (the same scope allowed), chosen by the
backup's thumbprint; a KMS's own rotation makes new material no certificate holds, so a reference fixes its version and
the KMS's automatic rotation must not change it (Azure: no rotation policy on such a key; GCP: no automatic rotation on
the key ring's key; Transit: `min_decryption_version` kept at or below the oldest version still read). An old key is
deleted by the administrator once no kept backup needs it - the mints' audit, by thumbprint, shows which are still
read.

### The secret: `mssql_backup_key`

- `certificate` and `thumbprint` - **public** (tresor specs/048 `public`: in the descriptor, so mssql picks the key -
  longest scope, then thumbprint - with no material fetched); `unwrap: "mint+unwrap://…"` - an **operation** (in
  `operations`, never in `params`). At write the service computes the thumbprint from the certificate (and refuses a
  `thumbprint` that differs) and refuses a key whose certificate - a sealed record's, or a KMS version's public key -
  is not the secret's.
- Public params: built in for `mssql_backup_key` (`certificate`, `thumbprint`), and `public_params: {<type>: [..]}`
  in the configuration for other types. A public param is never a generated value, a reference or in `redact_keys`.

### The mint

`POST /v1/secrets/{name}/mint` `{"param": "unwrap", "input": "<base64>"}`:

1. **Who**: the caller holds `use` on the secret (under a delegation grant, the server's grants, the user audited);
   else `404`. The key itself is granted nothing: only an administrator writes a secret that references it (admins
   manage), and a sealed record is made only on the service's host.
2. **Rate**: a token bucket per (caller, secret) - `mint: {burst, per_second}`, by default a striped backup's size
   (64) and 8/s; `429 rate_limited` with `Retry-After`.
3. **Unwrap**: base64 → at most 512 bytes → reversed (CryptoAPI little-endian) → RSA-OAEP, SHA-256 and MGF1-SHA-256
   (Go's `rsa.DecryptOAEP`; or the KMS) → a PLAINTEXTKEYBLOB checked: `bType 0x08`, `bVersion 0x02`, `aiKeyAlg` one
   of AES-128/192/256 (`0x660E/0x660F/0x6610`) or 3DES (`0x6603`), the length the algorithm's, 44 bytes. **Never
   PKCS#1 v1.5** (a Bleichenbacher oracle).
4. **One error**: any failure - base64, size, decryption, the blob's shape, the KMS's answer - is the same
   `422 invalid_input` with a fixed detail; the service never says which step failed nor echoes a decrypted byte.
5. **Answer**: `200 {"value": "<base64 PLAINTEXTKEYBLOB>", "cache_ttl": <s>}`.
6. **Audit** (kind `mint`): the secret, the caller (both identities under a grant), the param, the thumbprint,
   sha256(input), the outcome (`ok`, `invalid_input`, `rate_limited`, `denied`); never the value.

### Caching

The owner: the client caches. The service answers `cache_ttl` = `mint.cache_ttl` (default 5m; 0: none); tresor keeps
the value in memory only, per caller's view, keyed by (secret, version, param, SHA-256 of the input) - tresor
specs/048. A revoked grant then takes effect within `cache_ttl`.

## Enforcement & security

- The mint is a decryption oracle for whoever holds `use`: grant the secret to the narrow role that restores
  backups; the rate limit and the audit bound and record it. OAEP only; one error; nothing decrypted echoed.
- The private key never leaves the service (sealed) or the KMS; the password is never stored.
- Fail closed: a key record that does not open, a KMS that does not answer - the same `422` to the caller, the reason
  in the service's log (never a value).

## Testing

- Go: mssql's vectors (in testdata, test-only): 12 synthetic (RSA 2048/3072/4096 × AES-128/192/256/3DES) and 5 real
  (SQL Server 2025 samples: a backup key, TDE DEKs) - the PVK opened with its test password, the blob unwrapped to the
  expected PLAINTEXTKEYBLOB; the import's refusals (a wrong password, a modulus not the certificate's, a small key);
  the one error for every failure (tampered blob, wrong size, bad base64, PKCS#1 v1.5); the rate limit; revocation;
  under a delegation grant; the audit.
- tresor's conformance with `TRESOR_CONFORMANCE_MINT`; mssql end to end (a restore of the samples through tresor).
- Phases 2-4 live: each KMS with an imported test key.

## Phases

1. The sealed key and its command, the mint, public params, operations in material, `capabilities.mint`, the rate
   limit, the cache_ttl, the audit, the docs.
2. Azure Key Vault. 3. AWS KMS. 4. GCP Cloud KMS. 5. OpenBao / Vault Transit (verified live first). Each with a live
   check: two certificates, an old and a new backup both read; the KMS's rotation leaves the old readable.
