# ADR-005 — Independent Security and Access-Control Plane

- Status: Accepted
- Date: 2026-12-25

Identity enrollment, access brokerage, challenge lifecycle and policy decisions reside in a separately governed control plane. Separate duties prevent this plane becoming a universal data administrator. Data services remain enforcement points and validate authorization independently. A control-plane outage fails closed for sensitive reads and operations, with a separately governed emergency process.