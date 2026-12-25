# ADR-003 — Isolated Infrastructure Zones

- Status: Accepted
- Date: 2026-12-25

Separate public, business, security/control, sensitive-data and security-operations workloads into distinct security zones. Use separate physical infrastructure where risk warrants it; otherwise enforce equivalent isolation with independently governed cloud accounts/projects, clusters, network segments and administrative roles.

No zone has implicit connectivity to another. All inter-zone flows are explicit, mutually authenticated, authorized, monitored and minimal. Physical separation is defense in depth, not a substitute for policy enforcement.