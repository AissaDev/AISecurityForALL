# ADR-012 — Data Exfiltration Detection

- Status: Accepted
- Date: 2026-12-25

Use egress controls, volume/rate anomaly detection, export approval where appropriate, signed export manifests, and synthetic honeytokens. Detection is designed to generate actionable alerts without embedding covert executable tracking code in user data. Alerts are signals for investigation, not proof of attribution.