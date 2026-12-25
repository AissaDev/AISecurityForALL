# Local bank demonstrator

This is a fictional, localhost-only demonstration. It uses synthetic identity/account data and in-memory stores. It is not suitable for real customer data or deployment.

## Requirements

- Java 21
- Maven 3.9+
- A browser supporting WebAuthn/passkeys (Windows Hello, platform authenticator or security key)

## Start

PowerShell:

    $bytes = New-Object byte[] 32
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
    $env:AISF_DEMO_BOOTSTRAP_TOKEN = [Convert]::ToBase64String($bytes)
    mvn -pl demo-app -am spring-boot:run

Bash:

    export AISF_DEMO_BOOTSTRAP_TOKEN="$(openssl rand -base64 32)"
    mvn -pl demo-app -am spring-boot:run

Open http://localhost:8080. The service binds to 127.0.0.1 only. WebAuthn is supported on localhost as a secure-context exception.

## First use

1. On the public demonstration page, use the local bootstrap section to add a passkey to the already pre-enrolled synthetic identity DEMO-CUSTOMER-001. This step does not create an identity and is protected by the local bootstrap token.
2. Keep the device credential identifier displayed by the page.
3. The browser first receives a server-generated HttpOnly, SameSite=Strict session-binding cookie. Choose "Demander l'accès"; the browser receives a generic receipt and polls with a random request handle. JavaScript never reads or sends the session binding.
4. Open "Appareil de confiance" in a second tab. Enter the local bootstrap token and load pending requests.
5. Verify the origin/resource/action and approve the request using the enrolled passkey.
6. After approval, the server sets the short-lived grant in a second HttpOnly, SameSite=Strict cookie scoped only to /api/banking. The poll response contains only the approval status. The original browser can then call the balance API without exposing the grant to JavaScript.

## What this demonstrates

- No public login form or /login API.
- One pre-enrolled identity; unknown identities receive the same public request message.
- WebAuthn assertion verification through Yubico's Java server library.
- The approving device does not receive the browser's grant token.
- The original browser polls using a random request handle; the server validates the HttpOnly browser-binding cookie.
- The bank API enforces the grant again for the exact resource/action.
- Balance data is synthetic.

## Limitations

- Identity, challenges, credentials, notifications and grants are stored in memory and disappear on restart.
- The trusted-device page simulates push delivery. Replace it with a protected mobile application/push adapter before any real deployment.
- The synthetic account record is encrypted with AES-GCM using an ephemeral in-memory DEK. This demonstrates ciphertext-at-rest only; it is not a KMS/HSM integration.
- Data reads are added to an in-memory SHA-256 hash-chain audit trail. It detects modification within the live chain but is not durable or independently administered.
- No TLS termination, distributed storage, KMS/HSM integration, rate limiting or risk engine is included yet.
- The demo bootstrap token is a local development control, not a production enrollment ceremony.
- This prototype makes no claim of RGPD compliance or production security assurance.
