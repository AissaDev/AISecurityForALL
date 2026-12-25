# Reference Architecture

## Zones

- **A — Public:** Internet-facing content and access-request initiation only. No sensitive records and no direct route to the data enclave.
- **B — Business:** agency, staff and workflow services. Workload identities; narrowly scoped calls to data services; no general database credentials.
- **C — Data:** encrypted databases, object storage, backups and data services. Allow-listed, mutually authenticated, policy-checked ingress. No general Internet access.
- **D — Security/control:** pre-enrolled identity registry, access broker, policy decision point, token/session lifecycle, service identity registry and key orchestration. Separate duties; not a universal data administrator.
- **E — Security operations:** independent audit collection, alerting, incident response and forensic evidence. Audit write paths separated from application administrators.

## Authorization

Use policy decision points (PDPs) and policy enforcement points (PEPs). The broker establishes identity and proof of user presence; every data-facing API remains a PEP and checks subject, workload, action, resource, purpose, context, expiry and revocation. Never trust a browser-supplied user ID or caller-provided role.

Tokens are audience-restricted, short-lived, narrowly scoped, signed, and bound to the client or proof-of-possession context where feasible. Recovery is a separate high-risk process.

## Data protection

Use envelope encryption with authenticated encryption. Bind immutable record/tenant/schema metadata through AEAD associated data. KEKs remain in a KMS/HSM. Avoid one key for the whole database. Plan rotation, revocation, backup recovery and crypto-erasure.

Encryption at rest does not protect data while decrypted in a compromised process. Keep plaintext exposure short, avoid sensitive logs/traces, restrict memory dumps, and evaluate confidential computing for higher-risk workloads.

## Analytics and third parties

Development and test use synthetic datasets. Analytics use aggregation, suppression and, where appropriate, differential privacy. Pseudonymization is not anonymization. Vendors receive minimum necessary masked/synthetic data, time-bounded workload identities and monitored export channels.

## Traceability

Record access decisions and export manifests in append-only/tamper-evident storage. Use keyed hashes or signed manifests for integrity. Apply watermarking where appropriate. Honeytokens are synthetic and alert on access. These controls aid investigation but cannot guarantee recovery or attribution.

## Operations

Enforce segmentation with network policy, workload identity, mutual TLS, separate cloud accounts/projects or clusters where useful, distinct administrative roles, protected secrets, independent backups and tested restoration. Sensitive reads fail closed if policy/key services are unavailable, except controlled emergency access with dual control and post-event review.