# ADR-020 — Access Request Rate Limiting and HTTP Cache Controls

- Status: Accepted
- Date: 2026-12-25

The local demonstrator limits access-request initiation to five requests per source address per one-minute window. A per-process random salt is used to hash source addresses before they are stored in the in-memory limiter. Throttling is independent of the requested identity to avoid exposing account-existence information through rate-limit behavior.

The demo sends baseline security headers and disables caching for pages and API responses. Production requires distributed rate limiting at the edge, trusted proxy configuration, monitoring, and a reviewed Content Security Policy.
