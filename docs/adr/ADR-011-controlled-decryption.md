# ADR-011 — Controlled Decryption and Access Auditing

- Status: Accepted
- Date: 2026-12-25

Decryption is a separately authorized operation. Data services request key use only after validating identity, workload, resource, action, purpose and context. Plaintext is exposed only within the smallest approved boundary for the shortest feasible duration. Every sensitive read and key-use decision emits a protected audit event. Key material is never returned to browsers, chatbots or general services.