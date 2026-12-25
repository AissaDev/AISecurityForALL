# ADR-008 — Envelope Encryption and Key/Data Separation

- Status: Accepted
- Date: 2026-12-25

Sensitive data is protected with authenticated encryption. Data-encryption keys (DEKs) are wrapped by key-encryption keys managed by an independently controlled KMS/HSM. Keys are not stored alongside ciphertext in recoverable plaintext form.

Requirements: use reviewed libraries and modes such as AES-256-GCM; ensure nonce uniqueness per key; bind immutable record/tenant/schema metadata as AEAD associated data; store key identifiers and versions with ciphertext, never keys; authorize before unwrap/decrypt; minimize plaintext lifetime and boundary; cover queues, caches, exports, logs, replicas and backups; design rotation, recovery and crypto-erasure.

Database theft without keys should not reveal plaintext. Compromise of a service at decryption time, KMS policy or endpoint can still expose plaintext.