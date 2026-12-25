# ADR-010 — Data Provenance and Honeytokens

- Status: Accepted
- Date: 2026-12-25

Use signed export manifests, carefully designed watermarks and synthetic honeytokens to support detection and incident investigation. Do not embed executable or covert tracking code in user data.

Watermarks must not alter business meaning or expose additional personal data. Export provenance is stored in protected audit storage. Honeytokens contain synthetic values, never real customer records or working credentials. Access to decoys generates an alert. Detection signals are evidence requiring investigation, not automatic proof of attribution.

These techniques can help detect or trace some unauthorized use, but copied data may be transformed, stripped or never interact with a decoy. They cannot guarantee tracking or recovery.