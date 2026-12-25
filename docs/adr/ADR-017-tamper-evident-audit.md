# ADR-017 — Tamper-Evident Access Audit

- Status: Accepted
- Date: 2026-12-25

The demo records access-request initiation, device approval and banking-data read outcomes in an ordered SHA-256 hash chain. Events contain references and policy outcomes, never passkey assertions, challenge tokens, grant tokens, plaintext account values or user secrets.

The local implementation is in-memory and detects inconsistency in the current chain; it does not prevent deletion, server compromise or loss on restart. Production audit evidence must be exported to independent append-only storage with separate administrative controls, retention and alerting.
