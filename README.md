# AISecurityForALL

**Open-source, data-centric cybersecurity architecture.**

> Even when stolen, data must remain protected. Even when accessed, it must leave a trace. Even when authorized, its use must remain limited.

This repository builds a reference architecture and demonstrator for data-centric protection: no public login page, identity-first access requests, short-lived context-bound challenges, resource-level authorization, isolated infrastructure zones, envelope encryption, controlled decryption, synthetic non-production data, export provenance, honeytokens and exfiltration detection.

The initial demonstrator uses a fictional bank only. Never connect it to real banking systems or use real personal or financial data.

## Security zones

- **A — Public:** public website and access-request initiation; no direct data-plane route.
- **B — Business:** agency/staff workflows; no general database credentials.
- **C — Data:** encrypted records, object storage and backups; restricted ingress, no direct Internet access.
- **D — Security:** pre-enrolled identity registry, access broker, policy decision, challenges and sessions.
- **E — Security operations:** independent audit, alerting and incident response.

## Build

Requires Java 21 and Maven 3.9+.

```bash
mvn -B verify
```

## Status

Foundation/prototype only; not production-ready or certified. No complete access broker, identity provider, banking API or production HSM integration is implemented yet.

See `docs/` for the reference architecture, threat model, ADRs and roadmap. Licensed under Apache-2.0.