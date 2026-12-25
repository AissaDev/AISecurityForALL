# ADR-022 — Explicit Browser Grant Revocation

- Status: Accepted
- Date: 2026-12-25

The original browser can revoke its own short-lived grant before its natural expiry. The server verifies the grant against the browser-binding cookie and the exact banking API audience, resource and action before invalidating it. A different browser context cannot revoke another session's grant.

The response clears the HttpOnly grant cookie using the same path and cookie attributes. Revocation is recorded in the demo audit chain. Production deployments must also propagate revocation to distributed caches and all API enforcement points.
