# ADR-001 — No Public Login Page

- Status: Accepted
- Date: 2026-12-25

Public applications do not expose a conventional login form. They expose a request-private-access action. The request initiates a broker-mediated flow; it does not authenticate the user.

Requirements:
- Identity is enrolled and verified separately.
- Unknown identities receive no access and cannot self-enroll through this flow.
- Responses do not disclose whether an identity exists.
- Request handles are non-authenticating.
- Challenges are cryptographically random, single-use, short-lived and context-bound.
- User approval uses a previously enrolled phishing-resistant authenticator such as WebAuthn.
- Every private API enforces authorization independently.
- Email/SMS links or codes alone never grant private access.

This reduces exposure of a conventional login endpoint but does not eliminate API, device, identity-provider, recovery, session or social-engineering risks.