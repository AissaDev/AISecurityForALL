# ADR-014 — Resource-Level Grant Enforcement

- Status: Accepted
- Date: 2026-12-25

Every data-facing API is a policy enforcement point. A grant is valid only for its intended audience, resource, action, initiating session, enrolled credential and expiry. It cannot be reused for another customer, account, API audience or operation.

High-risk operations such as transfers require a separate transaction-specific authorization and approval. A read grant must never authorize a write operation. Services fail closed when authorization cannot be verified.
