# ADR-016 — Encrypted Synthetic Banking Data

- Status: Accepted
- Date: 2026-12-25

The fictional bank demo stores its account record as AES-GCM ciphertext and decrypts it only after the banking service validates a short-lived, resource/action/session/device-bound grant.

The demo DEK is generated in memory and held in the same process solely for local demonstration. This is not a production key-management pattern. Production requires envelope encryption with an external KMS/HSM, durable encrypted storage, key separation, rotation, backup and recovery controls.
