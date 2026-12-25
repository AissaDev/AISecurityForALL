# Roadmap

## Milestone 0 — Foundation
- [x] Project principles and illustrated README
- [x] Architecture and initial threat model
- [x] License, security policy and CI
- [x] AES-GCM educational primitive and tests

## Milestone 1 — Access-request prototype
- [x] Pre-enrolled synthetic identity registry port
- [x] Generic/non-enumerating public access-request receipt
- [x] Single-use, expiring, context-bound challenge
- [x] Atomic challenge consumption and replay rejection
- [x] Short-lived grant bound to session, device, audience, resource and action
- [x] Resource-level authorization helper
- [ ] Production WebAuthn verifier and enrollment ceremony
- [ ] Secure push notification adapter
- [ ] Persistent distributed challenge/grant storage
- [ ] Rate limiting, abuse controls and protected audit integration
- [ ] API/controller integration and end-to-end security tests

## Milestone 2 — Isolated data services
- Synthetic bank data service
- Per-resource authorization and tenant-isolation tests
- Data encryption adapter and KMS/HSM abstraction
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
