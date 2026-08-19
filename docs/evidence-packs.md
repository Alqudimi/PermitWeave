# Decision Evidence Packs

## Purpose

A Decision Evidence Pack is a portable, deterministic JSON artifact for change review and incident reconstruction. It connects four existing facts without introducing a database or hosted service: a verified signed policy bundle, its policy digest and signer metadata, the policy contract-test result, and the receipt-chain verification result.

## Contents

| Field | Meaning |
|---|---|
| `bundle_digest` | Canonical digest of the signed policy artifact. |
| `policy_digest` | Digest used by the production policy compiler. |
| `signer_key_id` / `issuer` | Provenance metadata from the verified bundle. |
| `bundle_expires_at` | Expiry carried by the signed bundle. |
| `contract_*` | Suite identity, result counts, status, and report digest when provided. |
| `receipt_chain_*` | Whether the supplied receipt chain verified and its stable reason. |
| `decision_summaries` | Receipt ID, receipt digest, request ID, effect, reason code, and policy digest only. |
| `pack_digest` | SHA-256 over the canonical pack payload excluding `pack_digest`. |

Request arguments are deliberately excluded from decision summaries. The existing receipt chain remains the source of redacted request details when an authorized reviewer needs them.

## Reproducibility

Use `--generated-at` to make the generated timestamp explicit. Given the same verified bundle, contract report, receipts, and timestamp, the pack output and `pack_digest` are deterministic. This makes the artifact suitable for CI artifacts, pull-request evidence, or offline incident packages.

## Verification boundary

`evidence` verifies the signed bundle before producing the pack. `verify-evidence` verifies the pack digest without executing a tool, contacting a network service, or trusting the pack merely because it parses. A tampered pack fails with `PACK_DIGEST_MISMATCH`.

The pack is not a compliance certification, legal record, remote attestation, or proof that the policy is substantively safe. It is a compact integrity and provenance artifact that makes the deterministic outputs of PermitWeave easier to review.
