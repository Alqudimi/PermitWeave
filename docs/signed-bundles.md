# Signed Policy Bundles

## Threat model

A policy file can be modified after review, copied from an untrusted workspace, or replaced during deployment. A signed bundle does not make the policy safe by itself; it provides provenance and integrity for the policy artifact before the decision engine compiles it.

PermitWeave uses Ed25519 signatures over a canonical JSON payload. The payload includes the schema version, key ID, issuer, timestamps, embedded policy, policy digest, and optional contract-suite digest. The signature is not over formatted YAML or filesystem metadata, so equivalent policy representations produce the same digest.

## Trust model

The verifier receives a public-key trust root explicitly from the operator. It does not fetch keys, resolve issuer URLs, or use a remote key-discovery service. This keeps the core offline and makes key rotation an deployment concern rather than an implicit network dependency.

A production deployment should store private signing keys in a dedicated secret manager or hardware-backed key service. The repository examples intentionally generate keys into `.permitweave/`, which is ignored by Git, and the README treats those keys as local development material only.

## Lifecycle

1. A maintainer validates the policy and runs its contract suite.
2. The maintainer signs the canonical policy with an Ed25519 private key and assigns a key ID and expiry.
3. The bundle is distributed with the deployment and the verifier is configured with the trusted public key.
4. `verify-bundle` checks timestamps, policy digest, and signature.
5. `decide-bundle` refuses to compile or evaluate a bundle that fails verification.
6. Key rotation publishes a new public key and signs new bundles with a new key ID; old keys can remain available only for their explicit overlap window.

## Failure codes

| Code | Meaning |
|---|---|
| `BUNDLE_FILE_NOT_FOUND` | The bundle path does not exist. |
| `BUNDLE_INVALID` | JSON/schema validation failed. |
| `BUNDLE_NOT_YET_VALID` | The current time precedes `created_at`. |
| `BUNDLE_EXPIRED` | The current time is at or after `expires_at`. |
| `POLICY_DIGEST_MISMATCH` | Embedded policy differs from its signed digest. |
| `SIGNATURE_INVALID` | The signature cannot be verified with the supplied public key. |
| `PUBLIC_KEY_INVALID` | The configured public key is malformed or unsupported. |

The verifier intentionally fails closed. It does not fall back to the unsigned policy when a signed bundle is selected.
