# Spec 045: sign - signatures by keys the service holds, and keys it makes

- **Status**: implemented (#135; released in 0.11.0)
- **Date**: 2026-12-11
- **Author**: tresor-server
- **With**: tresor specs/060 (#118, main 7a3c263; the RSA size in the name, #119, main 55300ea): protocol.md
  `#### sign` and `#### Signing keys`. Follows spec 039 (`unwrap`) for the mint and the key records.
- **Asked by**: hugr-platform spec 021 signs DuckDB extensions with the platform's key. The owner made it a
  universal operation (2026-12-11): any caller, any purpose, post-quantum included. The secret defines the
  algorithm and the key type. Keys are made by tresor at the secret's creation, in Vault when one is configured
  and in tresor's own sealed store otherwise. Rotation is Vault's own; without Vault, a new secret.

## Summary

A param holding `mint+sign://…` signs, through `POST /v1/secrets/{name}/mint` (operation `sign`), with a private
key that never leaves the service. Those keys either:
- were made outside: written by an administrator, or kept in Vault/OpenBao Transit by its operator;
- or are **made by the service** when the secret is created (`mint+sign://generate`): in Transit when the
  configuration names one, in the service's own sealed store otherwise.

For keys the service made, `public_keys` is computed on each read from where they live. Nothing here names a
consumer or a secret type of one.

## Problem

A key that signs releases, documents or tokens is the key everything downstream trusts. Today such a key sits in a
file, in a CI secret or in a person's hands, and every one of those is a copy. A platform installing itself has
no vault and no person who should hold it.

## Design

### The operation

`POST /v1/secrets/{name}/mint` `{param, operation: "sign", input, context: {key}}`, as specs/060 defines it:
- `use` is required (under a grant, the grant's user's), and the route's rate limit and audit apply as for
  `unwrap`.
- The input is a digest for a prehashed algorithm, or the message (up to 64 KiB) for a pure one.
- `key` picks the key by its fingerprint. It is required when more than one key is live.
- **Fail closed.** Every signature is verified with the chosen public half before the answer; a mismatch is
  `500 service_error`.
- One `invalid_input` for anything the input or the key choice gets wrong.
- The audit adds the key's fingerprint and the algorithm, never the input (its SHA-256 only, as every mint).

### Where keys are, by reference (the service's own syntax)

| Reference | The key | `public_keys` |
| --- | --- | --- |
| `mint+sign://generate` | made by the service at the write, in the configured store (below) | computed on each read |
| `mint+sign://key/<name>` | a key record `tresor_signing_key` an administrator wrote, as `tresor_unwrap_key` | written by the administrator |
| `mint+sign://transit/<mount>/<key>` | a Transit key the operator made, within the allowlist | written by the administrator |

- **A key record** (`tresor_signing_key`) holds `keys`: one or more PEM or base64 PKCS#8 private keys, redacted.
  It is never served, never listed and never granted, as a service login or an unwrap key. A write that
  references one needs `update` on it (`422 invalid_secret`).
- **A key the service made** is kept apart from every reference: no `mint+sign://key/…` or `…/transit/…` names it.
  It serves only its secret.

### Keys the service makes (`mint+sign://generate`)

The configuration says where:

```yaml
sign:
  keys: sealed                    # sealed (the default): the service's own store, under the KEK
  # keys: transit                 # Vault/OpenBao Transit, through the vault: connection
  # transit: {mount: transit, prefix: tresor-sign-}
```

- **Sealed store.** The service generates the key in memory (Go's `crypto/rand`) and keeps it in **the secret's own
  row**, as a hidden param (a name beginning with a control character, which no write may give), sealed with the
  other params in the same compare-and-set. `state.Hiding` moves hidden params out of `Params` on every read, so no
  path that serves params can serve it. No migration: every store keeps it as a param.
  - One key per secret: rotation is a new secret, retirement is deleting the old one, as specs/060 says.
  - `rotation_period` is refused here (`422`): this store does not rotate.
- **Transit.** The service creates `<prefix><random>` with `exportable=false` and
  `allow_plaintext_backup=false`, and with `auto_rotate_period` from `rotation_period` when it is given. It
  records the key's name in its own record.
  - `public_keys` is every version Transit still signs with (at or above `min_encryption_version` and
    `min_decryption_version`).
  - A rotation or retirement done in Vault shows at once, within the cache.
  - A replace that changes or drops `rotation_period` sets the key's config in Vault first.
  - The operator grants the service the prefix only:

    ```hcl
    path "transit/keys/tresor-sign-*"         { capabilities = ["create", "read", "update", "delete"] }
    path "transit/keys/tresor-sign-*/config"  { capabilities = ["update"] }
    path "transit/sign/tresor-sign-*"         { capabilities = ["update"] }
    ```
- **The write.**
  1. The key is made before the secret is stored. A write that is then not stored (`412`, `403`, `422`, a lost
     compare-and-set) destroys it.
  2. A create that finds the secret (`If-None-Match: *` → `412`) makes none, so a seed run again (spec 044)
     makes no second key.
- **Delete.** Deleting the secret deletes its key: the sealed record, or the Transit key (its config set to
  `deletion_allowed` first).
  - The secret goes first, then the key, so a live secret never loses its key.
  - A Transit key that could not be deleted (the store unreachable, the service stopped between the two) is logged
    as an error naming it, for the operator to delete. A sweep of such keys is a follow-up.
- **Replace keeps the key.** The protocol's `422`s apply: `public_keys` given, another algorithm, the reference
  changed, a move between made and outside keys.
- **Dynamic.** `public_keys` is a generated param: it is in `redact_keys`, the material carries `expires_at`, and
  the cache is a minute. A store that cannot be reached is `503`, one that refuses the service `403 mint_refused`,
  a missing key `500`. The list is never empty.

### Algorithms served (the registry is specs/060's; a service serves what it can and refuses the rest at write)

| `algorithm` | Sealed store (Go 1.27) | Transit (community Vault, OpenBao) |
| --- | --- | --- |
| `rsa-{2048,3072,4096}-pkcs1v15-sha256/384/512`, `rsa-{2048,3072,4096}-pss-sha256/384/512` | yes | yes: `rsa-2048/3072/4096`, prehashed; PSS with `salt_length=hash` |
| `ecdsa-p256-sha256`, `ecdsa-p384-sha384` | yes (ASN.1 DER) | yes: `ecdsa-p256/p384`, `marshaling_algorithm=asn1` |
| `ed25519` | yes | yes: `ed25519` (pure) |
| `ml-dsa-44/65/87` | yes: `crypto/mldsa`, with `signature_context` | Vault Enterprise only (`type: ml-dsa`, `parameter_set: 44/65/87`; checked 2026-12-11: community Vault 2.1.1 answers "only available in enterprise", OpenBao 2.4.1 "unknown key type"): their refusal is `422` at the write. A `signature_context` with Transit is `422` until checked against Enterprise |
| `hash-ml-dsa-*`, `slh-dsa-*`, `hash-slh-dsa-*` | no (the owner: no SLH-DSA of our own in Go; neither is in Go's standard library) | no |

"No" is `422 invalid_secret` at the write, as specs/060 allows. Keys made outside follow the same table: a key
record is the sealed store's, a Transit reference Transit's.

### The console

**Signing keys** (`GET /admin/v1/signing`), read-only, for administrators. For every `sign` secret it shows:
- the algorithm;
- the live public keys with their fingerprints and dates;
- where the key lives (sealed, Transit with its key's name, a key record);
- whether the store rotates it (`rotation_period`).

No buttons: rotation is Vault's, or a new secret.

## Enforcement & security

- **Authorized first.** A write whose checks read other entries or a key store (a key record, a Transit key, a key
  to make) is authorized before them: a caller who may not write it learns nothing of them and spends nothing of the
  stores (the same 403 for a name it cannot see as for a missing one). The compare-and-set decides again.
- **The stores follow what was stored.** A key is made, and a changed `rotation_period` applied, before the secret
  is stored; after the write the secret is read again, and a Transit key it does not hold is deleted, a rotation it
  does not hold set back. A secret that does not read then keeps both, logged - a write may have committed and failed
  to say so. A rotation change is checked against the secret (its algorithm, its reference, `If-Match`) first.
- **Within the configuration at every use.** A Transit key made outside is used only within `sign.transit.allow` as
  configured now; a made key only in `sign.transit`'s mount and prefix. Without the Vault connection: 500, never a
  panic.

- **Never a private half out**: no route serves one, and no log or error names a key's bytes, an input or a
  signature. Keys made in Transit are non-exportable.
- **Verify before answering**, always (protocol); the sealed store's private key is checked against its public
  half when it is opened.
- **`use` speaks for the key** to every verifier: the docs say to grant it only to the signer's role, give it by
  no rule, and use one key for one purpose (specs/060).
- **A backup holds the sealed keys** (they are rows); restoring it restores them. It is the only copy.
- **FIPS** (`GODEBUG=fips140=only`): RSA, ECDSA, Ed25519 and ML-DSA are FIPS algorithms in Go's module (to be
  checked against Go 1.27's module version at implementation).

## Testing

- `internal/sign` (to come):
  - every algorithm of the table: sign, then verify with the standard library;
  - a wrong key, a wrong size, a missing or unknown `key`, a stale version;
  - the verification before the answer refusing a key that is not the public half's.
- The API:
  - generate: a create, a create-if-absent that finds the secret, a write that is not stored (no key left);
  - replace rules; delete destroys the key;
  - `public_keys` dynamic: cached, and failing closed (`503` / `403` / `500`);
  - grants and delegation as every mint; rate limit; audit.
- **Transit**, against OpenBao and Vault in CI (as specs 007/039):
  - generate and sign every Transit algorithm;
  - `rotation_period` set and changed, and a rotation done in Vault showing at once;
  - a version raised past `min_*` leaving the list; delete.
- The sealed store on every state store (the StateStore suite), and the console's view.

## Alternatives considered

- **Rotate and retire routes** (`/keys`): dropped by the owner. Vault rotates; without Vault a new secret.
- **The service rotating on its own** (a schedule, or a sign request with a singleflight): dropped by the owner.
  Only a store that rotates by itself does.
- **A per-algorithm store** (PQ to the sealed store, the rest to Transit): possible later. The configuration
  names one store for now.

## Decisions (the owner, 2026-12-11)

- **The RSA key size is in the algorithm's name**, so the name alone is the key type (as `ecdsa-p256-sha256`,
  `ml-dsa-65`): `rsa-{2048,3072,4096}-{pkcs1v15,pss}-{sha256,sha384,sha512}`. This is asked of tresor as an
  amendment to specs/060's registry. A generated key has the name's size; a key made outside must have it exactly.
- **No SLH-DSA of our own in Go.** The sealed store serves what Go's standard library signs. SLH-DSA, and with it
  the `hash-` forms, are refused at write.
- **Phase 1**: the sealed store and Transit - **OpenBao and HashiCorp Vault** alike (one API; CI runs both, as
  spec 007), as in the table. Azure Key Vault, Google Cloud KMS and AWS KMS follow.

## Follow-ups

- A sweep of Transit keys under the prefix that no secret holds (after a crash between a delete and its key's).

- **Next, the owner (2026-12-11): Azure Key Vault, Google Cloud KMS and AWS KMS keys** - generated there and
  referenced, each a spec of its own after this one. What each signs, rotates and makes non-exportable is checked
  against its docs then.
- ML-DSA in Transit (Vault Enterprise), and SLH-DSA where a store signs it.
- Azure Key Vault keys.
- DuckDB's `secret_compute` 512-byte cap (tresor's).
