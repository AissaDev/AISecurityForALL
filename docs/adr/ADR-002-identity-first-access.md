# ADR-002 — Identity-First Access

- Status: Accepted
- Date: 2026-12-25

Only an identity pre-enrolled through a separate trusted process can request private access. The access-request flow is not enrollment.

Requirements: separate high-assurance enrollment and recovery; avoid account-existence disclosure; check account state and device registration; use phishing-resistant proof of possession; bind challenges to request, audience, initiating session, requested resource/action and expiry; consume challenges atomically; reject replay; support risk-based step-up and revocation.

Unknown users cannot obtain a private session through the request flow. Enrollment remains a separate attack surface requiring its own threat model.