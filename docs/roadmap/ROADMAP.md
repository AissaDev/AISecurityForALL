# Roadmap

## Milestone 0 — Foundation
- [x] Project principles and README
- [x] Architecture and initial threat model
- [x] License, security policy and CI
- [x] AES-GCM educational primitive and tests

## Milestone 1 — Access-request prototype
- Pre-enrolled synthetic identity registry
- Anonymous, non-enumerating access request
- Single-use context-bound challenge
- WebAuthn integration
- Policy decision/enforcement interfaces
- Session issuance, expiry and revocation
- Negative tests: unknown identity, replay, expiry, wrong audience/device

## Milestone 2 — Isolated data services
- Synthetic bank data service
- Per-resource authorization and tenant tests
- Data encryption adapter and KMS abstraction
- Audit event contract

## Milestone 3 — Data defense
- Field/record encryption and envelope metadata
- Signed export manifests
- Synthetic honeytokens and alert pipeline
- Export limits, egress monitoring and masked vendor data

## Milestone 4 — AI boundary
- Separate workload identities and allow-listed tools
- Per-tool/resource authorization; no inherited user permissions
- Approval for high-impact actions
- Prompt-injection and tool-abuse tests

## Milestone 5 — Assurance
- Segmented reference deployment
- SBOM, dependency and secret scanning
- External threat-model review, penetration tests and incident exercises

No milestone implies production readiness or regulatory compliance without independent assessment.