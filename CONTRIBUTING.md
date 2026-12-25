# Contributing

Thank you for helping improve AISecurityForALL.

- Keep changes aligned with least privilege, data minimization and explicit trust boundaries.
- Never commit real personal, financial, production or customer data.
- Never commit credentials, private keys, tokens or local configuration secrets.
- Use synthetic fixtures only.
- Add tests for security-relevant behavior and failure paths.
- Document changed trust assumptions and update relevant ADRs.
- Do not claim production readiness or regulatory compliance without independent evidence.

## Development

Requirements: Java 21, Maven 3.9+.

```bash
mvn verify
```

Pull requests must explain the threat addressed, trust boundaries affected, test coverage, operational impact and limitations.