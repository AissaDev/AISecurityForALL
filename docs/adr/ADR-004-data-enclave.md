# ADR-004 — Dedicated Sensitive-Data Enclave

- Status: Accepted
- Date: 2026-12-25

Sensitive records, replicas, exports and backups are hosted in a restricted data enclave. Public and business workloads do not receive direct database credentials. Data access occurs through narrowly scoped services with independent policy enforcement. The enclave has no general Internet ingress. Administrative paths, backup paths and key-management paths are separately controlled and audited.