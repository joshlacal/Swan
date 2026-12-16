# Security Policy (`Swan`)

## Reporting a Vulnerability

**Do not open a public GitHub issue or pull request for security vulnerabilities.**

1. **GitHub Private Vulnerability Reporting (Preferred):** Report privately at `https://github.com/joshlacal/Swan/security/advisories/new`.
2. **Email Fallback:** Email **`security@catbird.blue`** with the repository name, commit SHA, affected invariant (`I1`–`I16`, `CB-44`–`CB-48`), and minimal reproduction steps.

## Coordinated Disclosure Policy

- **Acknowledgement:** Within 48 hours.
- **Triage:** Within 5 business days.
- **Coordinated Embargo:** Up to 90 days for cryptographic (`MLS 0x0010 ML-KEM-768+X25519`, `Partridge LBYS v2 Hawk HPKE / DNDK-GCM / CPace+ML-KEM-768`, `I13` receipts, `atproto-spaces` LtHash16 / RFC 9421 / HPKE Export MACs, OAuth 2.1 `DPoP` / `DPoP-Nonce`), client-storage (`SQLCipher` / `sqlite3mc` OPFS), or federation/migration vulnerabilities so client app-store updates and self-hosted server operators can upgrade safely before proof-of-concept details are published.

## Licensing

Dual-licensed under `MIT OR Apache-2.0` ([`LICENSE-MIT`](LICENSE-MIT) and [`LICENSE-APACHE`](LICENSE-APACHE)), at your option.
