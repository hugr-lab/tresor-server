# Spec 046: sign with keys in the cloud key stores - Azure Key Vault, AWS KMS, Google Cloud KMS

- **Status**: implemented (#137; released in 0.11.1). Accepted by the owner, 2026-12-12: Azure first; then AWS and
  Google, made keys found by a tag in AWS, their deletion delays documented.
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
  kind (`material.sources`). `mint+sign://transit/…` keeps its 0.11.0 meaning, so a source named `transit` (or
  `generate`) holds no sign keys.
- **The allowlists for attached keys** are the references' sources, with a field of sign's own: `sign_keys` in
  `material.azkv`, `material.aws` and `material.gcp` entries, in each source's syntax (first drafted as unwrap's
  `keys`; changed after the review, so a 0.11.0 `keys` keeps meaning unwrap's only). They are checked at the write and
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

- **Attached**: `mint+sign://azkv/<vault>/<key>` (or `<source>/<vault>/<key>`), within `allow[].sign_keys`. The versions
  used are enabled, not expired, and past `nbf`.
- **Made**: `sign.keys: azkv`, `sign.azkv: {vault, hsm}`.
  - **A vault given to the service whole.** Key Vault's RBAC scopes a vault or one key, never a name prefix, so
    there is no prefix. Keys get random names.
  - With `hsm`, the kinds are RSA-HSM or EC-HSM (a Premium vault). It is a deployment setting.
  - Its role on that vault: `keys/create/action`, `keys/read`, `keys/sign/action`, `keys/delete`,
    `keys/purge/action`, `keys/rotationpolicy/read` and `keys/rotationpolicy/write`.
- **`rotation_period`** becomes the key's rotation policy (`timeAfterCreate: P<n>D`). Key Vault rotates at most every
  7 days, so a shorter period, or one in hours or minutes, is `422`.
- **Delete**: delete, then purge. Under purge protection the purge is refused; the key stays recoverable until its
  retention ends, and the service logs that, naming it.
- **Algorithms**:
  - RSA 2048, 3072 and 4096 with PKCS#1 v1.5 (`RS*`) and PSS (`PS*`, salt as long as the hash);
  - ECDSA P-256 and P-384 (`ES256`, `ES384`). Key Vault answers `r‖s`, which the service encodes as DER.

  Ed25519 and ML-DSA: Key Vault has none, so `422`.

## AWS KMS (accepted, the owner 2026-12-12)

- **Attached**: `mint+sign://aws/<key>` (or `<source>/<key>`), where `<key>` is a key id, `alias/<name>` or an
  ARN, within `material.aws.allow[].sign_keys` (key ARNs and alias prefixes).
  - A KMS asymmetric key has one key pair and no versions, so `public_keys` lists one key.
  - The key must be `Enabled`: one pending deletion or disabled is gone (`500`).
- **Made**: `sign.keys: aws`, `sign.aws: {region}`.
  - The service creates a `SIGN_VERIFY` key of the algorithm's spec and tags it `tresor-sign: <sign.aws.tag>`.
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
  `material.gcp.allow[].sign_keys` (key rings or key name prefixes in a project).
  - Every version that is `ENABLED` is listed and chosen by its public half.
  - The key's algorithm must be the secret's.
- **Made**: `sign.keys: gcp`, `sign.gcp: {project, location, keyring, hsm}`.
  - **A key ring given to the service whole.** IAM on that key ring: `roles/cloudkms.signerVerifier`,
    `roles/cloudkms.publicKeyViewer`, `cloudkms.cryptoKeys.create` and `cloudkms.cryptoKeyVersions.destroy`, as a
    custom role or the matching built-in ones.
  - Keys get random names, with `hsm` as the protection level.
- **Delete**: every version's destruction is scheduled. The key's destroy schedule applies (corrected after the
  release: a key's own, set at its creation and never changed; the service sets none, so Cloud KMS's default, 30
  days; 24 hours is the least a key may be given), and the key's name stays (Cloud KMS never deletes keys). The docs
  say so.
- **Algorithms**:
  - RSA PKCS#1 v1.5 and PSS only as Cloud KMS has them: 2048, 3072 and 4096 with SHA-256, and 4096 with SHA-512.
    Every other RSA name is `422` here.
  - ECDSA P-256 and P-384 (DER);
  - Ed25519 (the message);
  - ML-DSA-44, 65 and 87 (the message; long ones through the `-external-mu` key kinds where needed).

  SLH-DSA is `422`: the service cannot verify it before answering.

## As built

- **One interface for all stores** (`internal/sign`):
  - `Store` lists versions with their public halves and signs by version;
  - `Maker` adds make, set rotation and destroy;
  - `Source` adds the allowlist's parse.

  Transit is one implementation, Key Vault, AWS KMS and Cloud KMS are the others. The API keeps a made key's place
  as `{store, …}` in the hidden param; a 0.11.0 Transit key keeps its `{store: transit, mount, name}`.
- **The service's own keys are never a reference's**: its KEK, its MAC key, its `client_auth` assertion keys, in
  Key Vault (as unwrap's), AWS KMS and Cloud KMS. A secret signing with an assertion key would speak for the service
  to its identity provider. AWS keys are compared by the ARN KMS answers, so no alias or id passes.
- **An allowlist entry of `keys` only** admits keys, never every secret: in AWS's and GCP's secret allowlists an
  entry without prefixes admits every secret, and an entry with keys does not.
- **ML-DSA in AWS KMS** past RAW's 4096 bytes is signed by its external μ (FIPS 204 6.2: SHAKE256(SHAKE256(pk, 64)
  ‖ 0 ‖ 0 ‖ M, 64)), computed by the service. A test proves it against Go's own verification. Ed25519 past 4096
  bytes is the one `invalid_input`.
- **Cloud KMS**:
  - a made key's first version generates behind the call, so the service waits for it to be ENABLED (60 s at most);
  - an ML-DSA public key comes as NIST's raw bytes, and the service serves it as a SubjectPublicKeyInfo;
  - a signature's `InvalidArgument` is the one `invalid_input` (the key and its algorithm are the store's).
- **Key Vault**:
  - ECDSA's `r‖s` is encoded as DER;
  - a purge refused under purge protection is logged, and the deletion counts;
  - a purge is asked again while the deletion completes.

### After the review

- **Sign's own allowlist field, `sign_keys`**: an Azure entry's `keys` stay unwrap's (a 0.11.0 setting keeps its
  meaning), and AWS and GCP take the same name. Named aws, gcp and azkv sources hold them; a source named
  `transit` or `generate` does not (sign's own schemes), and keeps working for references.
- **AWS**:
  - a key is resolved by DescribeKey first: its ARN is what the tag check, the reserved compare and the account
    are judged by, so no alias passes;
  - a reference is checked at the write and at every use; a check that cannot be answered refuses;
  - the tag value is `sign.aws.tag` (default `true`), so two deployments in one account never take each other's
    keys;
  - only keys in the made keys' account are asked for tags (ListResourceTags is not cross-account);
  - `sign.aws.region` is required with `sign.keys: aws`, and the maker is wired whenever it is set;
  - a quota at CreateKey is 503;
  - `KMSInvalidStateException` at deletion counts only when the key is pending deletion.
- **The key list cache** is keyed by store kind (`made/` or `ref/`) and by algorithm, so a reference never reads a
  made key's list, and one algorithm's checks never serve another's.
- **Store checks at a replace** (algorithm, rotation, `signature_context`) are those of the store the kept key is in,
  not of `sign.keys` now.
- **Key Vault**:
  - rotation at least every 7 days (Key Vault's minimum rotation time);
  - the deletion is waited for (`GetDeletedKey`), then the key is purged;
  - a refused purge is logged, also when the write made the key and did not store it.
- **Cloud KMS**:
  - `sign.gcp.project` is a project's id;
  - the made ring and the service's own keys are compared past the project, so another spelling of it passes no
    reference;
  - a made key named outside the ring is refused;
  - a key that will not be the secret's (a timeout, a failure while waiting) has its destruction scheduled.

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
- **Live runs** (`scripts/dev/sign_live.sh`, build tag `live`), each with the owner's go to create resources:
  - Key Vault: 2026-12-12, before the release, with the documented custom role only - made keys (ECDSA, RSA-PSS,
    RSA), the rotation policy, attached keys within and outside `sign_keys`, delete and purge;
  - AWS KMS: 2026-12-14, after the release (the owner's call), with the documented policy and a run's IAM user -
    made keys (ECDSA P-256, RSA-PSS, Ed25519, ML-DSA-44, ML-DSA-65 past RAW's 4096 bytes by its external μ), each
    tagged, Ed25519 past 4096 bytes the one `invalid_input`, `rotation_period` refused, a key attached by an alias, a
    made key refused by its ARN and by an alias of it, the deletions pending;
  - Cloud KMS: not run.

## Decisions (the owner, 2026-12-12)

- Azure: a vault given whole, no prefix; `hsm` a deployment setting.
- AWS: the service's keys found by a tag (`tresor-sign`), the IAM policy conditioned on it.
- AWS and Google erase no key at once (7 days pending; Cloud KMS's destroy schedule, 30 days by default for the keys
  the service makes, corrected after the release - the owner, 2026-12-14: the docs only, no change in the service):
  documented as the stores' behaviour.
- The rights to attached keys are the references' own allowlists (`material.*`).
- One patch release, 0.11.1, with all three.
