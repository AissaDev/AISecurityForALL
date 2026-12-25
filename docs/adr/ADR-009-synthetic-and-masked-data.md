# ADR-009 — Synthetic and Masked Non-Production Data

- Status: Accepted
- Date: 2026-12-25

Development and test environments use synthetic data by default. Analytics use aggregation, suppression and privacy-preserving techniques where appropriate. Vendors receive only the minimum masked or synthetic dataset needed. Pseudonymized data remains personal data if re-identification is possible; it is not automatically anonymous.