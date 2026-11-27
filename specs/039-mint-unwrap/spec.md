# Spec 039: a key that never leaves the service - SQL Server backup keys unwrapped by a mint

- **Status**: draft (the owner, 2026-11-28: "задачу принимаем"; client caching to settle)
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

### The key: a record never served

- Type **`tresor_unwrap_key`**, written by an administrator with the ordinary `PUT /v1/secrets` (from DuckDB
  `CREATE SECRET … IN corp`, or the console); never served - not listed, `404` on a read (as `tresor_service_login`).
- **Phase 1, sealed**: params `certificate` (base64 DER) and `private_key` (base64 PVK, PFX or PEM) with its
  `password`. At write the service:
  - opens the container (PVK: header, RC4 with SHA1(salt || password)[:16]; PFX; PEM), refusing what does not open;
  - refuses a key whose modulus is not the certificate's; RSA 2048-4096 only;
  - computes the `thumbprint` (upper-case hex SHA-1 of the DER);
  - stores the key **normalised** (PKCS#8 DER) sealed under the KEK, and drops the container and the password.
- **Phases 2-4, a KMS** that keeps the key: Azure Key Vault (`unwrapKey`, RSA-OAEP-256), AWS KMS (`Decrypt`,
  `RSAES_OAEP_SHA_256`), GCP Cloud KMS (`asymmetricDecrypt`, OAEP SHA-256). The record names the KMS key (`key:
  <url | arn | version>`) and the certificate; the administrator imports the RSA key into the KMS non-exportable (the
  docs give each cloud's import). The service checks at write that the KMS key's public key is the certificate's.

### The secret: `mssql_backup_key`

- `certificate` and `thumbprint` - **public** (tresor specs/048 `public`: in the descriptor, so mssql picks the key -
  longest scope, then thumbprint - with no material fetched); `unwrap: "mint+unwrap://<key record>"` - an
  **operation** (in `operations`, never in `params`). The thumbprint must be the key record's; checked at write.
- Public params: built in for `mssql_backup_key` (`certificate`, `thumbprint`), and `public_params: {<type>: [..]}`
  in the configuration for other types. A public param is never a generated value, a reference or in `redact_keys`.

### The mint

`POST /v1/secrets/{name}/mint` `{"param": "unwrap", "input": "<base64>"}`:

1. **Who**: the caller holds `use` on the secret (under a delegation grant, the server's grants, the user audited),
   and on the key record (as a generated value needs `use` on its login - spec 032's open question, kept as is here).
   Else `404`.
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

### Caching - to settle (the owner: "the client should cache")

- **Option 1** (proposed): `cache_ttl` from the service (`mint.cache_ttl`, default 5m; 0 = none); the client keeps
  the value in memory only, keyed by (service, secret, version, sha256(input)), dropped at DETACH. A revoked grant
  takes effect within `cache_ttl`, not at the next statement (mssql's R7 relaxed to that).
- **Option 2**: the client caches the value but checks the secret still usable (a cheap descriptor read) before each
  use: revocation at the next statement, the expensive step (RSA, KMS) once per backup.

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

1. Sealed key, the mint, public params, the rate limit, the audit, the docs.
2. Azure Key Vault. 3. AWS KMS. 4. GCP Cloud KMS.
