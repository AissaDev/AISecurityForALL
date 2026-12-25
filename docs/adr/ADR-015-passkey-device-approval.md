# ADR-015 — WebAuthn Approval on a Pre-Enrolled Trusted Device

- Status: Accepted
- Date: 2026-12-25

## Decision

The demonstrator uses the Yubico Java WebAuthn server library to verify passkey assertions. The user identity is pre-enrolled separately; the local bootstrap flow may add a credential to that existing identity but never creates a new identity.

A private-access request creates a random request handle bound to the initiating browser session and a separate random challenge bound to the registered device credential, audience, resource, action and expiry. A trusted device approves with WebAuthn user verification. The browser grant is stored against the original request and can only be polled by the original session. The approving device does not receive the grant token.

## Local demonstrator boundary

A local HTML page simulates push delivery and is protected by a local bootstrap token. Production deployments must replace this with an authenticated, end-to-end protected mobile push channel and durable state storage.

## Consequences

The WebAuthn library validates origin, RP ID, challenge and credential signature. This is still only one component: identity lifecycle, session binding, per-resource policy, key protection, operational hardening and independent assurance remain necessary.
