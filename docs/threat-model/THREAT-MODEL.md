# Threat Model — Initial Release

## Scope and assets

Fictional bank demonstrator only: public site, access broker, business services, private data services, encrypted database, chatbot/AI boundary, KMS/HSM abstraction and audit pipeline.

Assets: identity/enrollment state; account, balance, transaction and beneficiary records; encryption keys; challenges/grants/sessions; device and workload identities; audit/export evidence; backups; availability and integrity of workflows.

## Threat actors

External attacker; phisher/credential-stuffing operator; malicious or compromised insider; compromised vendor/supply chain; compromised public service; compromised business workload; malicious/prompt-injected AI agent; ransomware/exfiltration operator.

## Attack paths

| Attack | Controls | Residual risk |
|---|---|---|
| Public site compromise | DMZ, no data route, least-privilege identity, egress filtering | Public disruption/request abuse |
| Challenge theft | Non-authenticating link, single-use challenge, WebAuthn, binding, short TTL | Endpoint compromise/social engineering |
| API object-ID tampering | Per-object authorization at every PEP, tenant isolation, negative tests | Logic defects |
| Vendor compromise | Vendor workload identity, narrow scopes, short TTL, restricted routes, data minimization | Permitted scope may be exposed |
| Database theft | AEAD, separate KMS/HSM, key separation, encrypted backups | Metadata leakage; compromised decryption path |
| KMS/control-plane compromise | Separation of duties, HSM policy, quorum for critical operations, isolated admin plane | High-impact residual risk |
| AI prompt injection/tool abuse | No inherited user rights, allow-listed tools, per-action authorization, approvals | Integration defects |
| Bulk exfiltration | Egress controls, anomaly detection, export approvals, watermarking, honeytokens | Slow/low-volume exfiltration |
| Audit tampering | Remote append-only collection, signing, independent retention/admin roles | Logging trust-chain compromise |
| Insider misuse | Just-in-time privilege, dual control, lawful session controls, anomaly alerts | Collusion/authorized misuse |

## Assumptions

Cryptographic libraries are maintained; key policy is independent of database administration; enrollment is separately verified; devices may be compromised; network location never grants trust; no token, link, service identity or administrator role grants unrestricted data access.

## Out of scope

Production banking/payment operations, real customer onboarding, certification claims, covert tracking or executable payloads in data, and claims that encryption prevents all exfiltration or watermarking always identifies a leaker.

Before real-world deployment: threat-model review, cryptographic review, abuse-case/API authorization tests, dependency scanning, penetration tests and recovery exercises.