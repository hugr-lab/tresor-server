---
title: SQL Server backup keys
---

# SQL Server backup keys

A SQL Server backup written `WITH ENCRYPTION`, or a backup of a TDE database, is read by mssql (the DuckDB
extension) with the certificate's private key. With this service the **private key never leaves it**: mssql
sends the backup's wrapped content key (at most 512 bytes), the service unwraps it with the certificate's RSA key
it holds sealed, and answers the 44-byte `PLAINTEXTKEYBLOB` - the key of that one backup. Every unwrap needs `use`
on the secret, is rate-limited and audited (spec 039; the protocol's side is tresor's spec 048, `capabilities.mint`).

```
DuckDB (mssql) --- POST /v1/secrets/restore/mint {param: unwrap, input: <wrapped key>, context: {thumbprint}} ---> tresor-server
               <-- {value: <PLAINTEXTKEYBLOB>, cache_ttl} --------------------------------------------------------- (the RSA key: sealed here)
```

## The key: imported by an administrator

A key is a record of its own, a **sealed key**, never served: not listed, `404` on a read, refused on `PUT
/v1/secrets` and on every other write of the protocol. An administrator imports it, on the service's host or in
the console; neither passes it through a DuckDB.

### On the service's host

```
tresor-server unwrap-key import -config server.yaml -name backup-2026 \
  -certificate backup.cer -key backup.pvk -password-file pw
tresor-server unwrap-key list -config server.yaml           # name, version, thumbprint, bits, created - never a key
tresor-server unwrap-key delete-version -config server.yaml -name backup-2026 -version 1
tresor-server unwrap-key delete -config server.yaml -name backup-2026
```

- `-certificate`: the certificate, DER (`.cer`, as `BACKUP CERTIFICATE … TO FILE` writes it) or PEM.
- `-key`: its private key - a **PVK** (`BACKUP CERTIFICATE … WITH PRIVATE KEY (FILE = …, ENCRYPTION BY PASSWORD =
  …)`), a **PFX** (one with a SHA-1 MAC; SQL Server 2025's PFX, with a SHA-256 MAC, is refused by name: give its
  PVK) or a **PEM** (PKCS#1 or PKCS#8, unencrypted, or a legacy encrypted PKCS#1).
- `-password-file`: the key's password, from a file (its one trailing newline dropped) - never on the command line.
  None for an unencrypted key.
- The command refuses a key that does not open ("the key does not open with that password"), one whose modulus is
  not the certificate's, a key that is not RSA or outside 2048-4096 bits. It computes the thumbprint (the upper-case
  hex SHA-1 of the certificate's DER, as SQL Server shows it) and stores the certificate, the thumbprint and the key
  normalised (PKCS#8) sealed under the KEK, compare-and-set as every write. The container and the password are never
  stored.
- **Versions.** Importing another certificate under an existing name adds a **version** (1, 2, …); a certificate
  already there is refused. `delete-version` removes one (never the last: `delete` the key), `delete` the key -
  each refused while a secret's certificates still name it, unless `-force`.
- It runs next to the service, on its store (every change compare-and-set); on SQLite with the service stopped. Each
  change, and each refusal with its reason (`invalid_key`, `exists`, `not_a_key`, `not_found`, `no_version`,
  `in_use`, `last_version`), is audited on stdout (kind `write` or `delete`, entry `unwrap_key`, `principal`
  `host:<the OS user>`, the thumbprint) - never a key or a password.
- The in-use refusal is **best-effort**: an administrator writing a secret that names the key while it is deleted
  is not held off. The delete then says so - a warning in the log and `(meanwhile used by …)` in its audit - and
  `tresor-server refs` (or the console's references check) lists every secret whose `mint+unwrap://` no longer
  serves: no such key, or a certificate no version holds.

### In the console

**Administration › Backup keys** lists each key with its versions (thumbprint, bits, created, the secrets that use
it), imports one - the name, the certificate's file, the key's file and its password; an existing name gets a new
version - and deletes a key or a version by its typed name (refused while a secret uses it, unless forced). The
console's API is `/admin/v1/unwrap-keys` (administrators only, as the rest of `/admin/v1`):

| Route | |
| --- | --- |
| `GET /admin/v1/unwrap-keys` | `[{name, owner, created_at, versions: [{version, thumbprint, bits, created_at, referenced_by}], referenced_by}]` |
| `POST /admin/v1/unwrap-keys` | `{name, certificate (base64 DER or PEM text), key (base64 of the file), password}` → `201 {name, version, created, thumbprint, bits}`; `422` for a key refused (the same reasons as the command's), `409` for a certificate already a version or a name held by a secret; at most 64 KiB |
| `DELETE /admin/v1/unwrap-keys/{name}` | `204`; `409` naming the secrets that use it, unless `?force=true` |
| `DELETE /admin/v1/unwrap-keys/{name}/versions/{version}` | `204`; `409` while a secret's certificates name it (unless `?force=true`) or for the last version |

The files go from the administrator's browser to the service over TLS, once; the service keeps only the normalised
key, sealed - never the file as sent, never the password - and the console clears them when the request ends.

:::warning
The import's request body holds the key's file and its password. A proxy, an ingress or a WAF that terminates TLS
in front of the service and **logs request bodies** would capture both: exclude `POST /admin/v1/unwrap-keys` from
body logging there, or import on the host with `tresor-server unwrap-key import`.
:::

## The secret: `mssql_backup_key`

An administrator writes the secret that mssql reads, naming the key and the certificates it may unwrap with:

```sql
CREATE PERSISTENT SECRET restore_sales IN corp (
  TYPE mssql_backup_key,
  SCOPE 'mssql_backup://backups/sales',
  unwrap 'mint+unwrap://key/backup-2026',
  certificates ['MIIDazCCAlOgAwIBAgI…', 'MIIEbjCCAtagAwIBAgI…'],   -- base64 DER, each a version of the key
  thumbprints ['9C82C6069FDE173E437E9EDD304DC6F4111246EF', '0F77E08D6880342520D92875966594232846F9B6']
);
GRANT … -- use, to the narrow role that restores backups
```

- `unwrap` - `mint+unwrap://key/<name>`: an **operation**, served by a mint only. The material names it in
  `operations` and never carries it in `params` (nor in `redact_keys`); tresor shows it as `computed`. A KMS's
  reference (`mint+unwrap://azkv/…`, `aws/…`, `gcp/…`, `vault/…`) is refused by this version ("not served by this
  version"). Writing back the client's `computed` marker is refused.
- `certificates` (`VARCHAR[]` of base64 DER) - or one `certificate` - is the **allow-list**: only the key's versions
  whose certificate is one of them serve the secret. At the write each must be a version of the key.
- `thumbprints` (`VARCHAR[]`, upper-case hex) - or one `thumbprint` - in the same order as the certificates; each
  checked against its certificate.
- **Public.** `certificates`, `thumbprints` (and `certificate`, `thumbprint`) are in the descriptor's `public` for
  a caller who holds `use`, so mssql chooses a secret - its longest scope, then the backup's thumbprint - with no
  material fetched. Other types' public params: [`public_params`](configuration.md#mint-public_params).

## The mint

`POST /v1/secrets/{name}/mint` `{"param": "unwrap", "input": "<base64>", "context": {"thumbprint": "9C82…"}}`:

1. **Who.** The caller holds `use` on the secret, as for a read - under a delegation grant, the server's own grants
   (both identities audited). A secret it cannot see is `404`; one it sees with no `use` `403 no_verb` (under a
   grant `actor_not_allowed`); a param that is not in `operations` `404`.
2. **Rate.** A token bucket per caller and secret - under a delegation grant **the server's**, which all the users
   it acts for share (K users are not K bursts) - and one per key version, every caller's mints together: each
   [`mint.burst`, `mint.per_second`](configuration.md#mint-public_params) (64 and 8/s by default: a striped
   backup's files at once). Past either: `429 rate_limited` with `Retry-After`. The buckets are in each replica's
   memory: the limits are **per replica**.
3. **The version.** `context.thumbprint` (any case) chooses the key's version, among the secret's certificates;
   with no thumbprint, a secret of one certificate uses it - with several, the input is refused (versions are never
   tried in turn: a bad input costs one decryption).
4. **The unwrap.** The input - the wrapped key as the backup stores it, CryptoAPI's little-endian - base64
   (standard, padded) at most 512 bytes, reversed, decrypted with RSA-OAEP (SHA-256 for the hash and MGF1, no
   label), and checked as a `PLAINTEXTKEYBLOB`: `bType 0x08`, `bVersion 0x02`, `aiKeyAlg` AES-128/192/256
   (`0x660E/0x660F/0x6610`) or 3DES (`0x6603`), `dwKeySize` the algorithm's, zero-padded to 44 bytes. **Never
   PKCS#1 v1.5.**
5. **One error.** Whatever does not compute - base64, the size, an unknown thumbprint, the decryption, the blob's
   shape - is the same `422 invalid_input` with one fixed detail; the step is in the service's log only, never a
   byte. A key that does not open, a key gone, or the thumbprint of one of the secret's own certificates whose
   version was deleted is `500 service_error` (an operator's to look at).
6. **The answer.** `200 {"value": "<base64 PLAINTEXTKEYBLOB>", "cache_ttl": 300}` - `Cache-Control: no-store`.
   tresor keeps the value in memory for at most [`mint.cache_ttl`](configuration.md#mint-public_params) (5 minutes
   by default; `0`: none), for the same caller, secret version, input and context; a revoked grant takes effect
   within it.

### The audit

Each mint is an event of kind `mint`: the secret, the caller (`principal`, and `actor` under a grant), `param`,
`thumbprint` (the version used), `input` (`sha256:<hex>` of the input), `context`, and the `outcome` - `ok`,
`invalid_input`, `rate_limited`, `denied`. Never the input or the value. The thumbprints show which certificates
are still read; `tresor.mint.operations` counts the mints by outcome.

## Rotation

A SQL Server certificate's key never changes: rotating is a **new certificate**, which encrypts new backups while
the old ones still need the old key. So:

1. Import the new certificate and its key under the same name: a new version.
2. Add the new certificate (and its thumbprint) to the secret's `certificates` (and `thumbprints`).
3. Once no backup you keep needs the old certificate - the mints' audit, by thumbprint, shows which are still read
   - remove it from the secret and `delete-version` it.

A different scope or team may as well get a secret, and a key, of its own.

## Security

- The mint is a **decryption oracle** for whoever holds `use`: grant the secret to the narrow role that restores
  backups only. The rate limit and the audit bound and record it.
- OAEP only - PKCS#1 v1.5 is never tried (a Bleichenbacher oracle); one error for every failure, nothing decrypted
  echoed.
- The private key never leaves the service; its password is never stored. The sealed key is the KEK's like every
  value at rest ([Encryption](encryption.md)); a backup of the store holds it sealed.
- Admins manage, roles use: only an administrator imports a key or writes a secret that names one; the key itself
  is granted to no one.
- Fail closed: a key that does not open, a version no certificate names - an error, never a fallback.
