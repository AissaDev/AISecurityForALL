# Production Readiness Gaps

AISecurityForALL V1 is a localhost-only demonstrator, not a production banking or RGPD-compliance solution.

Before use with real data or deployment outside localhost, the following work is mandatory.

## Identity and access

- Integrate a production identity proofing and enrollment process.
- Replace the in-memory identity/credential store with durable, protected storage.
- Replace the trusted-device simulator with a real mobile application and end-to-end protected push channel.
- Add recovery, device revocation, session revocation and account suspension flows.
- Threat-model enrollment and recovery separately.

## Cryptography and data

- Replace the ephemeral in-process DEK with an external KMS/HSM-backed envelope-encryption design.
- Persist only authenticated ciphertext and key-version metadata.
- Design KEK/DEK rotation, revocation, backup, restoration and crypto-erasure.
- Protect caches, queues, exports, replicas, backups, logs and memory dumps.
- Conduct independent cryptographic review.

## Infrastructure and operations

- Deploy separated public, business, security, data and security-operations zones.
- Enforce deny-by-default network policy, mTLS and workload identity.
- Use durable and distributed stores for challenges, grants and audit events.
- Replace the per-process rate limiter with distributed edge throttling and abuse detection.
- Configure HTTPS, Secure cookies, a strict nonce-based Content Security Policy, WAF/API gateway and secrets management.
- Add monitoring, alerting, incident response, immutable backups and recovery exercises.

## Assurance and legal

- Run independent penetration tests and secure-code review.
- Complete data mapping, DPIA where required, retention policy, processor contracts and access governance.
- Assess applicable RGPD obligations with the data controller and legal/security teams.
- Do not claim certification or regulatory compliance based on this prototype.
