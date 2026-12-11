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
- **`rotation_period`** (with Transit only): for example `90d`. Transit rotates the key by itself (below).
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

| `algorithm` | Input | The service's own store | Transit |
| --- | --- | --- | --- |
| `rsa-{2048,3072,4096}-pkcs1v15-{sha256,sha384,sha512}` | the digest | yes | yes |
| `rsa-{2048,3072,4096}-pss-{sha256,sha384,sha512}` (salt as long as the hash) | the digest | yes | yes |
| `ecdsa-p256-sha256`, `ecdsa-p384-sha384` (ASN.1 DER) | the digest | yes | yes |
| `ed25519` | the message | yes | yes |
| `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87` (with `signature_context`) | the message | yes | Vault Enterprise only |

- The RSA key's size is part of the name. A key made outside must be exactly that size.
- SLH-DSA and the `hash-` forms of the registry are not served. A secret that names one is refused at the write
  (`422`).

## Where the keys are

```yaml
sign:
  keys: sealed                    # the default: the service's own store, sealed under the KEK
  # keys: transit                 # Vault/OpenBao Transit, through the vault: connection
  # transit:
  #   mount: transit
  #   prefix: tresor-sign-        # the keys the service makes there
  #   allow:                      # Transit keys made outside that a secret may reference
  #     - {mount: transit, prefixes: [release-]}
```

**Neither the writer nor the secret names the store.** The same secret works with either.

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

### Keys made outside

**A key record.** `tresor_signing_key` holds `keys`, one or more PEM or base64 PKCS#8 private keys.
- It is written with a `PUT` and redacted. It is never served or listed, and granted to no one.
- The signing secret references it as `mint+sign://key/<name>` and writes `public_keys` itself.
- Writing that reference needs `update` on the record.

**A Transit key an operator made.** The secret references it as `mint+sign://transit/<mount>/<key>`, within
`sign.transit.allow`, with its `public_keys` written.

Keys made outside only sign: the service neither makes nor rotates them.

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
| `403 mint_refused` | Transit refuses the service (its policy) |
| `503 service_unavailable` | Transit does not answer |
| `500 service_error` | the key does not serve: a signature that does not verify with the chosen key, a key record without the private half of a listed key |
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
