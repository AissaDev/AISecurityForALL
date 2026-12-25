# ADR-006 — Zero-Trust Inter-Zone Communication

- Status: Accepted
- Date: 2026-12-25

All inter-zone communication is denied by default. Approved flows require workload identity, mutual TLS, least-privilege authorization, constrained egress, auditable policy and revocation. Network position is not proof of identity or authorization.