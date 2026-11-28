---
title: SQL Server backup keys
---

# SQL Server backup keys

A SQL Server backup written `WITH ENCRYPTION`, or a backup of a TDE database, is read by mssql (the DuckDB
extension) with the certificate's private key. With this service the **private key never leaves it**: mssql
sends the backup's wrapped content key (at most 512 bytes), the service unwraps it with the certificate's RSA key
it holds sealed - or has [Azure Key Vault](#in-azure-key-vault) unwrap it, the key never leaving the vault - and
answers the 44-byte `PLAINTEXTKEYBLOB`: the key of that one backup. Every unwrap needs `use`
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
  …)`), a **PFX** (`FORMAT = 'PFX'`, SQL Server 2025's with a SHA-256 MAC as well as older ones) or a **PEM** (PKCS#1 or PKCS#8, unencrypted, or a legacy encrypted PKCS#1).
- `-password-file`: the key's password, from a file (its one trailing newline dropped) - never on the command line.
  None for an unencrypted key.
- The command refuses a key that does not open ("the key does not open with that password"), one whose modulus is
  not the certificate's, a key that is not RSA or outside 1024-4096 bits. It computes the thumbprint (the upper-case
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

## In Azure Key Vault

The key may instead stay in **Azure Key Vault**, where it never leaves the vault: the service calls the vault's
`unwrapKey` (RSA-OAEP-256) for each mint, with its own identity, and reads nothing but the key's public parts.

```sql
CREATE PERSISTENT SECRET restore_sales IN corp (
  TYPE mssql_backup_key,
  SCOPE 'mssql_backup://backups/sales',
  unwrap 'mint+unwrap://azkv/corp-vault/sql-backup',   -- the key, every version of it: no version here
  certificates ['MIIDazCCAlOgAwIBAgI…', 'MIIEbjCCAtagAwIBAgI…'],
  thumbprints ['9C82C6069FDE173E437E9EDD304DC6F4111246EF', '0F77E08D6880342520D92875966594232846F9B6']
);
```

- **The reference** is `mint+unwrap://azkv/<vault>/<key>` - the key **with no version**: the secret's
  certificates choose the versions that serve it. A reference with a version (`…/<key>/<32 hex>`) is refused at the
  write ("a key, all its versions: no version in the reference").
- **Where it may point**: the vault and the key are checked against the same source as
  [`ref+azkv://`](references.md#key-vault-the-allowlist) - `material.azkv.allow`, the same `azure.identity` - but
  against a list of their own: an entry's **`keys`**, the prefixes of the keys an unwrap may use. An entry without
  `keys` admits **no** key: reading a vault's secrets never implies decrypting with its keys.

  ```yaml
  material:
    azkv:
      allow:
        - vault: corp-vault
          prefixes: [lake-]        # ref+azkv:// secrets
          keys: [sql-backup]       # mint+unwrap://azkv/ keys
  ```

  A [named source](references.md#named-sources) of kind `azkv` serves `mint+unwrap://<its name>/<vault>/<key>`
  with its own credential, its `allow[].keys` the same. Outside the allowlist: refused at the write, and never
  called at a mint.
- **Never the service's own key**: a reference to its KEK (`keys.key`, and every `keys.previous`) or to a key it
  signs its client assertions with (`client_auth: keyvault`) is refused at the write and at every use, whatever
  the allowlist says - any version of it. Keep the backup keys apart from the service's anyway: another vault, or
  at least other names.
- **The versions.** The service lists the key's versions and reads each enabled one's public key (an RSA or
  RSA-HSM key allowed `unwrapKey` or `decrypt`); a version serves the secret only when its public key is one of the
  secret's certificates' - never "the latest" - and only within its dates (not before, expires: checked at each
  use). The list is kept for 5 minutes; a certificate with no version in it reads it again (a version imported
  since) - at most once every 30 seconds per key, whatever the mints, one read at a time; a read that failed is
  answered so for 5 seconds.
- **At the write**, the vault is read now (the console's edit reads it once, before its compare-and-set): every
  certificate must be an enabled version's public key, within its dates, or the write is
  `422 invalid_secret` naming the certificate by its thumbprint. A vault that does not answer is `503
  service_unavailable` - the write fails closed; one that refuses the service is `422`, naming the vault's status.

### Importing the key

Import the certificate's private key into Key Vault with its own tools, **not exportable**, allowed `unwrapKey` (and
`decrypt`):

```sh
# a PEM (PKCS#8 or PKCS#1, from the PVK or PFX with your own tools), or a BYOK file from an HSM
az keyvault key import --vault-name corp-vault -n sql-backup --pem-file backup.key.pem --ops unwrapKey decrypt
az keyvault key import --vault-name corp-vault -n sql-backup --byok-file backup.byok --ops unwrapKey decrypt

# or the PFX as a Key Vault certificate: its backing key, of the same name, is the key to reference
az keyvault certificate import --vault-name corp-vault -n sql-backup -f backup.pfx --password "$(cat pw)"
```

- **The key's name**: not `backup` - Key Vault refuses it (a word of its own API); `sql-backup` is fine.
- A **Key Vault certificate** has a backing key of the same name; `mint+unwrap://azkv/corp-vault/sql-backup` is
  that key, its versions the certificate's versions. Import it with a policy whose key is not exportable
  (`exportable: false`); the certificate's secret (the PFX) is then not readable either.
- The `.pem` is the key in the clear for as long as it is on disk: make it on a trusted host, import it, delete it.
- **The service's identity** needs, on the key (or the vault), the data actions
  `Microsoft.KeyVault/vaults/keys/read` (list the versions, read their public keys),
  `Microsoft.KeyVault/vaults/keys/unwrap/action` and `Microsoft.KeyVault/vaults/keys/decrypt/action` (for a
  version allowed `decrypt` only). The built-in **Key Vault Crypto User** has them - and more: encrypt, wrap,
  sign, verify. A **custom role** with exactly these three is the narrow one:

  ```sh
  az role definition create --role-definition '{"Name": "tresor unwrap", "Actions": [],
    "DataActions": ["Microsoft.KeyVault/vaults/keys/read", "Microsoft.KeyVault/vaults/keys/unwrap/action",
                    "Microsoft.KeyVault/vaults/keys/decrypt/action"],
    "AssignableScopes": ["/subscriptions/<subscription>"]}'
  ```

  It needs no access to secrets or certificates.
- **No rotation policy** on such a key: Key Vault's rotation makes new key material no certificate holds - a
  version that would serve no secret. Rotation is SQL Server's: [below](#rotation).

### The mint's answers

As a sealed key's, with the vault's own: the certificate is chosen by the thumbprint before the vault is called - an
unknown thumbprint, no thumbprint for several certificates, an input not the certificate's key size are refused
at once, with no call; then the version's rate bucket, its version found (the cached list, or one read on a miss),
and one `unwrapKey` of it, whose answer is checked as a `PLAINTEXTKEYBLOB` exactly as a sealed key's.

| The vault | The mint |
| --- | --- |
| `400 BadParameter` - the input does not decrypt with the version | the one `422 invalid_input` |
| another `400` - a request it cannot take | `500 service_error`; the status and code in the log |
| `401` / `403` - it refuses the service (its role); a credential refused or not usable here | `403 mint_refused`, audited `refused`; the reason in the log; the key's list read again at the next mint |
| `403 KeyDisabled` - a version disabled since the list was read; `404` - the key or the version is gone | `500 service_error` (an operator's); the list read again at the next mint |
| `429`, `5xx`, no answer in 15 s | `503 service_unavailable`, with the vault's `Retry-After` when it gave one |

The rate limit's second bucket is the version's - the key (its source, vault and name, in any case) and the
certificate's thumbprint - every caller's mints together, taken before the version is looked up: a mint that
reads the vault again counts. A version disabled in the vault is `500 service_error`, whether the list still
holds it (the vault's `403 KeyDisabled`, checked live) or was read again (no version holds the certificate); a
version past its expiry is `500` at once.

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

- `unwrap` - `mint+unwrap://key/<name>`, or `mint+unwrap://azkv/<vault>/<key>` ([in Key Vault](#in-azure-key-vault)):
  an **operation**, served by a mint only. The material names it in `operations` and never carries it in `params`
  (nor in `redact_keys`); tresor shows it as `computed`. Another KMS's reference (`mint+unwrap://aws/…`, `gcp/…`,
  `vault/…`) is refused by this version ("not served by this version"). Writing back the client's `computed`
  marker into `unwrap` is refused.
- `certificates` (`VARCHAR[]` of base64 DER) - or one `certificate` - is the **allow-list**: only the key's versions
  whose certificate is one of them serve the secret. At the write each must be a version of the key.
- `thumbprints` (`VARCHAR[]`, upper-case hex) - or one `thumbprint` - in the same order as the certificates; each
  checked against its certificate.
- **Public.** mssql chooses a secret - its longest scope, then the backup's thumbprint - with no material fetched,
  from the descriptor's `public` (shown to a caller who holds `use`). The service knows no type: name the params in
  the configuration ([`public_params`](configuration.md#mint-public_params)):

  ```yaml
  public_params:
    mssql_backup_key: [certificates, thumbprints, certificate, thumbprint]
  ```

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
   version was deleted is `500 service_error` (an operator's to look at). A key in Key Vault adds the vault's
   answers: `403 mint_refused` when it refuses the service, `503` when it does not answer
   ([its table](#the-mints-answers)).
6. **The answer.** `200 {"value": "<base64 PLAINTEXTKEYBLOB>", "cache_ttl": 300}` - `Cache-Control: no-store`.
   tresor keeps the value in memory for at most [`mint.cache_ttl`](configuration.md#mint-public_params) (5 minutes
   by default; `0`: none), for the same caller, secret version, input and context; a revoked grant takes effect
   within it.

### The audit

Each mint is an event of kind `mint`: the secret, the caller (`principal`, and `actor` under a grant), `param`,
`thumbprint` (the version used), `input` (`sha256:<hex>` of the input), `context`, and the `outcome` - `ok`,
`invalid_input`, `rate_limited`, `denied`, `refused` (Key Vault refused the service). Never the input or the value. The thumbprints show which certificates
are still read; `tresor.mint.operations` counts the mints by outcome.

## Rotation

A SQL Server certificate's key never changes: rotating is a **new certificate**, which encrypts new backups while
the old ones still need the old key. So:

1. Import the new certificate and its key under the same name: a new version.
2. Add the new certificate (and its thumbprint) to the secret's `certificates` (and `thumbprints`).
3. Once no backup you keep needs the old certificate - the mints' audit, by thumbprint, shows which are still read
   - remove it from the secret and `delete-version` it.

In Key Vault the same: import the new certificate's key as **a new version of the same key** (`az keyvault key
import` under the same name, or the new PFX as a new version of the certificate) and add the certificate to the
secret - its version is read at the write. To retire the old one: **first remove its certificate from the secret**
(no mint asks for it then), and only then disable or delete its version in the vault - the other order leaves the
secret naming a certificate no version holds (`500` for its backups, and a finding of `tresor-server refs`). Never a
rotation policy on the key: it makes versions no certificate holds.

A different scope or team may as well get a secret, and a key, of its own.

## Security

- The mint is a **decryption oracle** for whoever holds `use`: grant the secret to the narrow role that restores
  backups only. The rate limit and the audit bound and record it.
- OAEP only - PKCS#1 v1.5 is never tried (a Bleichenbacher oracle); one error for every failure, nothing decrypted
  echoed.
- The private key never leaves the service - or Key Vault, where the service only calls `unwrapKey`; its password
  is never stored. The sealed key is the KEK's like every
  value at rest ([Encryption](encryption.md)); a backup of the store holds it sealed.
- Admins manage, roles use: only an administrator imports a key or writes a secret that names one; the key itself
  is granted to no one.
- Fail closed: a key that does not open, a version no certificate names - an error, never a fallback.
