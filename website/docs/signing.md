---
title: Signing keys
---

# Signing keys

A secret can **sign** with a key the service holds: a release, a document, a token, for any verifier of the key's
public half. The private key never leaves the service. No person, installer or job holds it. The secret names the
algorithm, and the caller sends what to sign (spec 045; the protocol's side is tresor's specs/060, `#### sign` and
`#### Signing keys`).

```
caller --- POST /v1/secrets/release/mint {param: sign, operation: sign, input: <digest>, context: {key}} ---> tresor-server
       <-- {value: <signature>} ------------------------------------------------------------------------- (the key: sealed here, or in Transit)
```

The service knows no secret type. Any secret signs when a parameter holds `mint+sign://…`, and its parameters
define the signature.

## A secret that signs

```sh
curl -X PUT https://tresor.example.com/v1/secrets/release -H "Authorization: Bearer $ADMIN" \
  -H 'If-None-Match: *' -H 'Content-Type: application/json' -d '{
    "type": "release_signing",
    "params": {"algorithm": "rsa-2048-pkcs1v15-sha256", "sign": "mint+sign://generate"}
  }'
curl -X PUT https://tresor.example.com/v1/secrets/release/grants/signer -H "Authorization: Bearer $ADMIN" \
  -H 'Content-Type: application/json' -d '{"principal": "role:release-signer", "verbs": ["use"]}'
```

- **`algorithm`** (required): the signature, and with it the key's type and size (below).
- **`mint+sign://generate`**: the service makes the key when the secret is created, where its configuration keeps
  keys (`sign.keys`). The reference is served as stored.
- **`public_keys`** is computed on each read: every key the secret signs with, as base64 DER
  SubjectPublicKeyInfo. The secret is dynamic. Its material carries an `expires_at` about a minute ahead, so a
  verifier reads it again after that.
- **`signature_context`** (ML-DSA): the FIPS 204 context string, at most 255 bytes. It is the secret's, never the
  caller's.
- **`rotation_period`** (beside `mint+sign://generate`, in Transit or Key Vault): for example `90d`. The store rotates
  the key by itself (below). Key Vault takes whole days, 7 at least. The other stores rotate no signing key, and a
  key made outside is rotated by whoever made it: `422`.
- **`use` speaks for the key** to every verifier that trusts it. Grant it to the role that signs and nobody else.
  Give it by no rule, and keep one key for one purpose.

To sign, the caller sends the digest for a prehashed algorithm, or the message (at most 64 KiB) for a pure one.
It names the key by its fingerprint, the SHA-256 of its DER in hex (`sha256:` optional). The name is required when
the secret has more than one key. The service verifies every signature with that key's public half before it
answers.

```sh
curl -X POST https://tresor.example.com/v1/secrets/release/mint -H "Authorization: Bearer $SIGNER" \
  -H 'Content-Type: application/json' \
  -d '{"param": "sign", "operation": "sign", "input": "<base64 SHA-256>", "context": {"key": "sha256:<fingerprint>"}}'
```

## Algorithms

| `algorithm` | Input | Own store | Transit | Key Vault | AWS KMS | Cloud KMS |
| --- | --- | --- | --- | --- | --- | --- |
| `rsa-{2048,3072,4096}-pkcs1v15-{sha256,sha384,sha512}` | the digest | yes | yes | yes | yes | 2048/3072/4096 with SHA-256, 4096 with SHA-512 |
| `rsa-{2048,3072,4096}-pss-{sha256,sha384,sha512}` (salt as long as the hash) | the digest | yes | yes | yes | yes | the same as PKCS#1 |
| `ecdsa-p256-sha256`, `ecdsa-p384-sha384` (ASN.1 DER) | the digest | yes | yes | yes | yes | yes |
| `ed25519` | the message | yes | yes | no | yes, up to 4096 bytes | yes |
| `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87` | the message | yes, with `signature_context` | Vault Enterprise only | no | yes | yes |

- The RSA key's size is part of the name. A key made outside must be exactly that size.
- SLH-DSA and the `hash-` forms of the registry are not served. A secret that names one is refused at the write
  (`422`): the service verifies every signature before it answers, and has no SLH-DSA to verify with.
- A "no" is `422` at the write. A store's own bound on the input (AWS KMS: an Ed25519 message of 4096 bytes) is the
  mint's `422 invalid_input`.
- `signature_context` is signed with by the service's own store only. With a key in any other store, it is `422`.
- ML-DSA in AWS KMS signs a message past 4096 bytes by its external μ (FIPS 204), which the service computes.

## Where the keys are

```yaml
sign:
  keys: sealed                    # the default: the service's own store, sealed under the KEK
  # keys: transit                 # Vault/OpenBao Transit, through the vault: connection
  # keys: azkv                    # Azure Key Vault (spec 046)
  # keys: aws                     # AWS KMS
  # keys: gcp                     # Google Cloud KMS
  # transit:
  #   mount: transit
  #   prefix: tresor-sign-        # the keys the service makes there
  #   allow:                      # Transit keys made outside that a secret may reference
  #     - {mount: transit, prefixes: [release-]}
  # azkv: {vault: tresor-sign-kv, hsm: false}             # a vault given whole to the keys the service makes
  # aws: {region: eu-central-1, tag: prod-eu}              # its keys tagged tresor-sign: <tag> (default true)
  # gcp: {project: p, location: europe-west1, keyring: tresor-sign, hsm: false}   # a key ring given whole
```

**Neither the writer nor the secret names the store.** The same secret works with any. `sign.keys` decides where
new keys go. A key made earlier in another configured store keeps signing.

### The service's own store (`sealed`)

- The key is generated in the service and sealed in the secret's own row, with its other parameters. It is never
  served and never exported.
- **One key per secret.** To rotate, create a new signing secret, and verifiers trust both while they move. To
  retire a key, delete its secret, which destroys the key.
- `rotation_period` is refused: this store does not rotate.
- A backup of the state store is the only copy of these keys. Restoring it restores them.

### Transit (OpenBao and HashiCorp Vault)

- The service creates the key as `<prefix><random>`, non-exportable (`exportable` and `allow_plaintext_backup`
  false), with `auto_rotate_period` from the secret's `rotation_period`.
- `public_keys` lists every version Transit still signs with. A rotation there, by the period or by its operator,
  shows within a minute. So does a version retired by raising `min_decryption_version`.
- **A rotation only adds a key.** Callers name the key they sign with, and move to a new one once every verifier
  trusts it.
- A replace that changes or drops `rotation_period` sets the key's config in Transit first.
- Deleting the secret deletes its key in Transit.

The service's Vault policy names only its prefix:

```hcl
path "transit/keys/tresor-sign-*"         { capabilities = ["create", "read", "update", "delete"] }
path "transit/keys/tresor-sign-*/config"  { capabilities = ["update"] }
path "transit/sign/tresor-sign-*"         { capabilities = ["update"] }
```

The KEK in Transit (`keys.kind: vault`) stays the operator's to rotate ([Encryption](encryption.md)).

### Azure Key Vault

- **Made**: in the vault `sign.azkv.vault`, which the deployment gives the service whole. Key Vault's RBAC scopes a
  vault or one key, never a name.
  - Each key gets a random name, non-exportable (no release policy), `RSA` or `EC`, or the `-HSM` kinds with
    `hsm` (a Premium vault).
  - The service's identity is the top-level `azure:`.
- **`rotation_period`** becomes the key's rotation policy (`timeAfterCreate`). Key Vault rotates at most every 7
  days, so a shorter period, or one in hours or minutes, is `422`.
- `public_keys` lists every version Key Vault signs with: enabled, past `nbf`, not expired.
- **Deleting the secret** deletes the key, waits for the deletion to complete, then purges it. If Key Vault refuses
  the purge (purge protection, or a role without the purge), the key stays recoverable until its retention ends, and
  the service logs that.
- **Its role on that vault** (a custom role): these data actions under `Microsoft.KeyVault/vaults/`:
  `keys/create/action`, `keys/read`, `keys/sign/action`, `keys/delete`, `keys/purge/action`,
  `keyrotationpolicies/read` and `keyrotationpolicies/write`.

  ```json
  {"Name": "tresor-sign", "Actions": [], "AssignableScopes": ["/subscriptions/<id>/resourceGroups/<group>"],
   "DataActions": ["Microsoft.KeyVault/vaults/keys/create/action", "Microsoft.KeyVault/vaults/keys/read",
     "Microsoft.KeyVault/vaults/keys/sign/action", "Microsoft.KeyVault/vaults/keys/delete",
     "Microsoft.KeyVault/vaults/keys/purge/action", "Microsoft.KeyVault/vaults/keyrotationpolicies/read",
     "Microsoft.KeyVault/vaults/keyrotationpolicies/write"]}
  ```

  Assign it to the service's identity on the vault itself.
- **A key attached from another vault** needs `keys/read` and `keys/sign/action` on it (Key Vault Crypto User).

### AWS KMS

- **Made**: in `sign.aws.region`, with the service's AWS identity. Keep the region set while keys made there
  remain: they sign through it whatever `sign.keys` names.
  - Each key is a `SIGN_VERIFY` key of the algorithm's spec, generated in KMS, never exportable.
  - Each is tagged `tresor-sign: <sign.aws.tag>` (default `true`). The account gives no folder for keys, so the tag
    marks the service's. Give each deployment in one account a tag of its own: a key with another deployment's
    tag is not this one's.
- **The service's IAM policy**: `kms:CreateKey` and `kms:TagResource` with the tag on the request; the rest only on
  keys that carry it (here with the default tag).

  ```json
  {"Effect": "Allow", "Action": ["kms:CreateKey", "kms:TagResource"], "Resource": "*",
   "Condition": {"StringEquals": {"aws:RequestTag/tresor-sign": "true"}}},
  {"Effect": "Allow", "Action": ["kms:DescribeKey", "kms:GetPublicKey", "kms:Sign", "kms:ScheduleKeyDeletion",
   "kms:ListResourceTags"], "Resource": "*", "Condition": {"StringEquals": {"aws:ResourceTag/tresor-sign": "true"}}}
  ```
- **No rotation**: KMS rotates no asymmetric key, so `rotation_period` is `422`. A new key is a new secret.
- `public_keys` lists the key's one key pair.
- **Deleting the secret** schedules the key's deletion with KMS's shortest window, **7 days**. It stays pending,
  unusable, for that long: KMS erases no key at once.

### Google Cloud KMS

- **Made**: in the key ring `sign.gcp` (project, location, key ring), which the deployment gives the service whole.
  - Each key is `ASYMMETRIC_SIGN` of the algorithm, `SOFTWARE`, or `HSM` with `hsm`.
  - The service waits while its first version generates.
- **Its IAM on that key ring**: `roles/cloudkms.signerVerifier`, `roles/cloudkms.publicKeyViewer`,
  `cloudkms.cryptoKeys.create` and `cloudkms.cryptoKeyVersions.destroy` (or a custom role of them).
- **No rotation**: Cloud KMS rotates no asymmetric key, so `rotation_period` is `422`. A version an administrator
  adds is listed, and signed with when named.
- `public_keys` lists every `ENABLED` version. An ML-DSA key's public key is read as NIST's raw bytes and served as
  a SubjectPublicKeyInfo.
- **Deleting the secret** schedules every version's destruction. The key's own destroy schedule applies: the service
  sets none when it makes a key, so it is Cloud KMS's default, **30 days**. The versions stay scheduled, unusable, for
  that long, and the key's name stays: Cloud KMS deletes no key.

### Keys made outside

**A key record.** `tresor_signing_key` holds `keys`, one or more PEM or base64 PKCS#8 private keys.
- It is written with a `PUT` and redacted. It is never served or listed, and granted to no one.
- The signing secret references it as `mint+sign://key/<name>` and writes `public_keys` itself.
- Writing that reference needs `update` on the record.

**A Transit key an operator made.** The secret references it as `mint+sign://transit/<mount>/<key>`, within
`sign.transit.allow`, with its `public_keys` written.

**A key in a cloud store** is referenced through a configured [source](references.md#named-sources) of its kind:
its identity and its allowlist's `sign_keys`.

| Reference | The allowlist |
| --- | --- |
| `mint+sign://azkv/<vault>/<key>` | `material.azkv.allow[].sign_keys`: name starts, per vault |
| `mint+sign://aws/<key id, alias/<name>, or an ARN>` | `material.aws.allow[].sign_keys`: starts of the key as written (an ARN's, `alias/`) |
| `mint+sign://gcp/<project>/<location>/<keyring>/<key>` | `material.gcp.allow[].sign_keys`: starts of `<location>/<keyring>/<key>`, per project |

```yaml
material:
  azkv:
    allow:
      - {vault: corp-kv, prefixes: [duckdb-], keys: [unwrap-], sign_keys: [release-]}
  aws:
    allow:
      - {sign_keys: ["alias/release-", "arn:aws:kms:eu-central-1:123456789012:key/"]}
```

- `sign_keys` are sign's own. An Azure entry's `keys` stay the keys an unwrap may use (spec 039), never sign's.
- A named source of the kind is the scheme: `mint+sign://<source>/…`. A source named `transit` or `generate` holds
  no `sign_keys`: those schemes are sign's own.
- An allowlist entry with `sign_keys` and no `prefixes` admits keys only, no secret.
- **AWS**: an alias, or an alias's ARN, is resolved to its key's ARN before anything is compared. The service's
  identity (or the source's) needs `kms:DescribeKey`, `kms:GetPublicKey` and `kms:Sign` on the key. For a key in
  the account of the service's made keys, it also needs `kms:ListResourceTags`: the service checks that the key
  carries no tag of its own. A key that cannot be checked is refused at the write.
- **Never referenced**:
  - the place of the service's made keys (its vault, its key ring — in any project of that location and name), and
    in AWS any key carrying its tag;
  - the service's own keys: its KEK, its MAC key, its `client_auth` assertion keys. A secret signing with one would
    speak for the service to its identity provider. AWS keys are compared by the ARN KMS answers, so no alias or id
    passes.

Keys made outside only sign: the service neither makes nor rotates them, and `public_keys` is written by an
administrator.

## A replace

- **A replace keeps the key.** It is refused (`422`) if it:
  - changes the algorithm;
  - drops or changes `mint+sign://generate`;
  - gives `public_keys`;
  - moves a secret between keys the service made and keys made outside.
- **The material cannot be written back as is,** because its `public_keys` is generated.
- **A create that finds the secret** (`If-None-Match: *` → `412`) makes no key, so a seed run again makes none
  ([Kubernetes](kubernetes.md#seeded-secrets)).

## Failures

| Answer | When |
| --- | --- |
| `422 invalid_input` | a digest of the wrong size, input that is not base64, no key named where there are several, a key the secret does not list |
| `403 mint_refused` | the key's store refuses the service: Transit's policy, Key Vault's role, AWS's IAM policy, Cloud KMS's IAM |
| `503 service_unavailable` | the key's store does not answer, or throttles the service |
| `500 service_error` | the key does not serve: the store no longer has it (deleted, or pending deletion), a signature that does not verify with the chosen key, a key record without the private half of a listed key |
| `429 rate_limited` | the caller signs too often (`mint.burst`, `mint.per_second`) |

Every signature is an audit event. It carries the key's fingerprint (`key`) and the `algorithm`, and the input's
SHA-256, never the input or the signature.

## In the console

**Signing keys** (administrators) lists every secret that signs. For each it shows:
- the algorithm;
- where its keys are;
- `rotation_period`;
- each key's fingerprint, version and public half.

The view is read-only: Transit rotates its keys, and without Transit a new key is a new secret.
