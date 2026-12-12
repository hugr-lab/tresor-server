# Spec 046: sign with keys in the cloud key stores - Azure Key Vault, AWS KMS, Google Cloud KMS

- **Status**: accepted (the owner, 2026-12-12: Azure first; then AWS and Google, made keys found by a tag in AWS,
  their deletion delays documented)
- **Date**: 2026-12-12
- **Author**: tresor-server
- **With**: spec 045 (`sign`, released in 0.11.0) and tresor specs/060 (protocol.md `#### sign`, `#### Signing
  keys`). No protocol change: where keys live is the service's own business.
- **Asked by**: the owner (2026-12-12): the next patch release, 0.11.1, carries every cloud vault tresor already
  supports. Every 0.11.0 secret and setting keeps working: extend only compatibly.

## Summary

A sign secret's key may live in a cloud key store, where it never leaves:
- **Attached**: a key an operator made, referenced as `mint+sign://<source>/<where>`. The source is a configured
  source of that kind (`azkv`, `aws`, `gcp`, or a named one), with its identity and its allowlist, as unwrap's keys
  are (spec 039).
- **Made by the service**: `mint+sign://generate` with `sign.keys: azkv | aws | gcp`, in a place the deployment
  gives the service whole: a vault, a key ring, or keys tagged as its own.

As in 045:
- the service signs with exactly the key or version named;
- it verifies every signature before it answers;
- `public_keys` is computed for keys it made and written by an administrator for keys attached.

Nothing of 0.11.0 changes. `sealed` (the default) and `transit` keep their references and settings.

## Common design

- **References**: `mint+sign://<source>/<where>`, where `<source>` is the kind's source or a named source of that
  kind (`material.sources`). `mint+sign://transit/…` keeps its 0.11.0 meaning, so `transit` is reserved as a
  source name.
- **The allowlists for attached keys** are the references' own: `material.azkv.allow[].keys` (as unwrap's), and new
  `keys` entries for `material.aws` and `material.gcp`, in each source's syntax. They are checked at the write and
  at every use. A source's place for made keys (below) is never admitted for an attachment.
- **Made keys** are kept as 045 keeps a Transit key: their location sits in the secret's row, hidden, and is served
  as `mint+sign://generate`.
  - The service makes them non-exportable.
  - Deleting the secret destroys the key as far as the store allows (below).
  - A key made for a write that is not stored is destroyed.
  - After every write the secret is read again, and the stores follow it.
  - Every write is authorized before any store call.
- **Rotation**: `rotation_period` only where the store rotates asymmetric keys by itself (Key Vault). AWS and Google
  rotate none, so there it is `422` and rotating means a new secret, as with the sealed store.
- **Context and size limits**:
  - `signature_context` (ML-DSA) only where a store takes one, and none of the three is known to: it is `422` with
    them, while the sealed store signs it.
  - A pure algorithm's message above a store's own limit is the one `invalid_input`.
- **Failures** follow unwrap's KMS classes:
  - the store refusing the service is `403 mint_refused`;
  - unreachable or throttled is `503`, with `Retry-After`;
  - a key or version gone is `500`;
  - a signature that does not verify is `500`.
- **Identity**: each source's identity, so there are no static secrets: Azure's managed or workload identity, AWS's
  role (IRSA, Pod Identity, a task role), GCP's service account.

## Azure Key Vault (accepted, the owner 2026-12-12)

- **Attached**: `mint+sign://azkv/<vault>/<key>` (or `<source>/<vault>/<key>`), within `allow[].keys`. The versions
  used are enabled, not expired, and past `nbf`.
- **Made**: `sign.keys: azkv`, `sign.azkv: {vault, hsm}`.
  - **A vault given to the service whole.** Key Vault's RBAC scopes a vault or one key, never a name prefix, so
    there is no prefix. Keys get random names.
  - With `hsm`, the kinds are RSA-HSM or EC-HSM (a Premium vault). It is a deployment setting.
  - Its role on that vault: `keys/create/action`, `keys/read`, `keys/sign/action`, `keys/delete`,
    `keys/purge/action`, `keys/rotationpolicy/read` and `keys/rotationpolicy/write`.
- **`rotation_period`** becomes the key's rotation policy (`timeAfterCreate: P<n>D`). Key Vault rotates at most every
  28 days, so a shorter period, or one in hours or minutes, is `422`.
- **Delete**: delete, then purge. Under purge protection the purge is refused; the key stays recoverable until its
  retention ends, and the service logs that, naming it.
- **Algorithms**:
  - RSA 2048, 3072 and 4096 with PKCS#1 v1.5 (`RS*`) and PSS (`PS*`, salt as long as the hash);
  - ECDSA P-256 and P-384 (`ES256`, `ES384`). Key Vault answers `r‖s`, which the service encodes as DER.

  Ed25519 and ML-DSA: Key Vault has none, so `422`.

## AWS KMS (accepted, the owner 2026-12-12)

- **Attached**: `mint+sign://aws/<key>` (or `<source>/<key>`), where `<key>` is a key id, `alias/<name>` or an
  ARN, within `material.aws.allow[].keys` (key ARNs and alias prefixes).
  - A KMS asymmetric key has one key pair and no versions, so `public_keys` lists one key.
  - The key must be `Enabled`: one pending deletion or disabled is gone (`500`).
- **Made**: `sign.keys: aws`, `sign.aws: {region}`.
  - The service creates a `SIGN_VERIFY` key of the algorithm's spec and tags it `tresor-sign: <secret's id>`.
  - The service's IAM policy allows `kms:CreateKey` with that tag on request, and `Sign`, `GetPublicKey`,
    `DescribeKey` and `ScheduleKeyDeletion` only on keys carrying it (`aws:ResourceTag`). No names involved.
- **Delete**: `ScheduleKeyDeletion` with the shortest window, 7 days. KMS keeps the key pending for that long, unusable;
  it cannot be erased at once (specs/060's "also in a store that keeps deleted keys for a while"). The docs say so.
- **Algorithms**:
  - `RSASSA_PKCS1_V1_5_*` and `RSASSA_PSS_*` (salt as long as the hash) for RSA 2048, 3072 and 4096 with SHA-256,
    384 and 512: the digest, `MessageType: DIGEST`;
  - `ECDSA_SHA_256` and `ECDSA_SHA_384` for P-256 and P-384, signatures in DER;
  - `ED25519_SHA_512` for Ed25519: the message, `RAW`, at most 4096 bytes;
  - `ML_DSA_SHAKE_256` for ML-DSA-44, 65 and 87: the message as `RAW` up to 4096 bytes, a longer one as its
    `EXTERNAL_MU`, which the service computes from the public key and the message (FIPS 204), up to 64 KiB.

## Google Cloud KMS (accepted, the owner 2026-12-12)

- **Attached**: `mint+sign://gcp/<project>/<location>/<keyring>/<key>` (or `<source>/…`), within
  `material.gcp.allow[].keys` (key rings or key name prefixes in a project).
  - Every version that is `ENABLED` is listed and chosen by its public half.
  - The key's algorithm must be the secret's.
- **Made**: `sign.keys: gcp`, `sign.gcp: {project, location, keyring, hsm}`.
  - **A key ring given to the service whole.** IAM on that key ring: `roles/cloudkms.signerVerifier`,
    `roles/cloudkms.publicKeyViewer`, `cloudkms.cryptoKeys.create` and `cloudkms.cryptoKeyVersions.destroy`, as a
    custom role or the matching built-in ones.
  - Keys get random names, with `hsm` as the protection level.
- **Delete**: every version's destruction is scheduled. The key ring's destroy schedule applies, at least 24 hours,
  and the key's name stays (Cloud KMS never deletes keys). The docs say so.
- **Algorithms**:
  - RSA PKCS#1 v1.5 and PSS only as Cloud KMS has them: 2048, 3072 and 4096 with SHA-256, and 4096 with SHA-512.
    Every other RSA name is `422` here.
  - ECDSA P-256 and P-384 (DER);
  - Ed25519 (the message);
  - ML-DSA-44, 65 and 87 (the message; long ones through the `-external-mu` key kinds where needed).

  SLH-DSA is `422`: the service cannot verify it before answering.

## Compatibility

- `sign.keys` gains `azkv`, `aws` and `gcp`. `sealed` stays the default, and `transit` is unchanged.
- New reference forms are added; a 0.11.0 write refused them all, so no stored secret holds one. No migration.

## Testing

- **Fakes for each store**, at their REST/SDK boundary (Key Vault's `kvtest`, extended; AWS's and GCP's in the style
  of the existing Secret Manager tests): create, public keys, sign, delete, and the store's refusals. Every
  algorithm in each table is signed, and the result is verified with Go's standard library. This covers the `r‖s`
  conversion, PSS's salt and the ML-DSA external μ.
- **The API, per store**: attached keys within and outside the allowlist; made keys created, signed with and
  destroyed; a write not stored leaving no key; rotation where it applies and `422` where it does not; the
  failures.
- **Live runs** against a real Key Vault, AWS KMS and Cloud KMS come last. Each needs the owner's go to create
  resources (see the memory notes on cloud runs).

## Decisions (the owner, 2026-12-12)

- Azure: a vault given whole, no prefix; `hsm` a deployment setting.
- AWS: the service's keys found by a tag (`tresor-sign`), the IAM policy conditioned on it.
- AWS and Google erase no key at once (7 days pending, a destroy schedule of 24 hours at least): documented as the
  stores' behaviour.
- The rights to attached keys are the references' own allowlists (`material.*`).
- One patch release, 0.11.1, with all three.
