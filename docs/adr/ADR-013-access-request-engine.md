# ADR-013 — Pre-Enrolled Identity and Access-Request Engine

- Status: Accepted
- Date: 2026-12-25

## Decision

A public application initiates a private-access request instead of exposing a conventional login page. Only pre-enrolled active identities with a registered authenticator may cause a trusted-device notification to be queued. The public response is generic and does not disclose identity existence or state.

The challenge is cryptographically random, single-use, short-lived, bound to the initiating browser/session, registered credential, audience, resource and action. Only a trusted-device approval can progress the flow. The challenge itself is never an authentication factor and must never be embedded in a URL.

## Enforcement

The challenge is consumed atomically after proof verification and policy evaluation. The resulting opaque access grant is short-lived and bound to the initiating session, device credential, audience, resource and action. Every private API must enforce this grant independently.

## Implementation boundary

The current Java module is a domain prototype. The WebAuthn verifier and notification delivery are ports; production adapters must implement full WebAuthn verification, secure asynchronous push delivery, rate limits, abuse prevention, distributed persistent storage and protected audit events. The included in-memory adapter is for local demonstration only.

## Consequences

Unknown, suspended and blocked identities cannot obtain grants through this flow. Public responses must remain indistinguishable. Enrollment and recovery remain separate high-assurance workflows and require their own threat models.
