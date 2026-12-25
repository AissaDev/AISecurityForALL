# ADR-021 — Explicit Production Boundary for the Demonstrator

- Status: Accepted
- Date: 2026-12-25

V1 runs on 127.0.0.1 only and uses synthetic data. The local bootstrap token is generated per shell session. In-memory identity, credentials, challenges, grants, audit events and an ephemeral DEK are intentionally limited to the demonstration.

No deployment outside localhost or connection to real banking/customer systems is supported until the gaps in docs/security/PRODUCTION-READINESS-GAPS.md are addressed and independently reviewed.
