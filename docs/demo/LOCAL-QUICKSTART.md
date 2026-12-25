# Local bank demonstrator

This is a fictional, localhost-only demonstration. It uses synthetic identity/account data and in-memory stores. It is not suitable for real customer data or deployment.

## Requirements

- Java 21
- Maven 3.9+
- A browser supporting WebAuthn/passkeys (Windows Hello, platform authenticator or security key)

## Start

From the repository root, run one of the scripts below.

PowerShell:

    .\scripts\run-demo.ps1

Linux / macOS:

    bash scripts/run-demo.sh

The script generates a temporary local bootstrap token and prints it in the terminal. Keep it private for the local demo and paste it into the enrollment page and trusted-device simulator when requested.

Open http://localhost:8080. The service binds to 127.0.0.1 only. WebAuthn is supported on localhost as a secure-context exception.

## First use

1. The public page calls the server to create a random browser-binding cookie. It is HttpOnly, SameSite=Strict and grants no data access by itself.
2. On the public demonstration page, use the bootstrap token to add a passkey to the already pre-enrolled synthetic identity DEMO-CUSTOMER-001. This step does not create an identity.
3. Keep the device credential identifier displayed by the page.
4. Choose "Demander l'accès". The browser receives a generic receipt and polls with a random request handle. JavaScript never reads or sends the browser-binding cookie.
5. Open "Appareil de confiance" in a second tab of the same local browser. Enter the bootstrap token and load pending requests. This page simulates local push delivery; it is not a real second-device service.
6. Verify the origin/resource/action and approve the request using the enrolled passkey.
7. The server delivers the short-lived grant in a second HttpOnly, SameSite=Strict cookie scoped only to /api/banking. The poll response contains only the approval status and never returns the grant token.
8. The original browser can now read the synthetic balance. The API validates the grant against the HttpOnly browser binding, exact resource, action and expiry. Use "Révoquer mon accès" to invalidate the grant immediately; otherwise it expires automatically after two minutes.

## What this demonstrates

- No public login form or /login API.
- One pre-enrolled identity; unknown identities receive the same public request message.
- WebAuthn assertion verification through Yubico's Java server library.
- The approving device does not receive the browser's grant token.
- The original browser polls using a random request handle; the server validates the HttpOnly browser-binding cookie.
- The bank API enforces the grant again for the exact resource/action.
- Balance data is encrypted with AES-GCM before storage in the demo process.
- Access outcomes are recorded in an in-memory SHA-256 hash-chain audit trail.
- Access-request initiation is rate-limited per source address (five requests per minute in this demo).

## Limitations

- Identity, challenges, credentials, notifications, grants, audit events and encryption keys are held in memory and disappear on restart.
- The trusted-device page simulates push delivery inside the same browser; replace it with a protected mobile application and authenticated push channel before production.
- The synthetic account DEK is ephemeral and in-process; this is not KMS/HSM-backed envelope encryption.
- The audit chain is in-memory and not independently administered; it is not immutable evidence storage.
- The limiter is per-process, not distributed.
- The local bootstrap token is a development control, not a production identity-proofing or enrollment process.
- This prototype makes no claim of RGPD compliance or production security assurance.
