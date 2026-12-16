# Swan

Swan is a Swift-native AT Protocol Personal Data Server (PDS) and AT Protocol Spaces (`#atproto_spaces`) host. Built on Swift 6.1 and Hummingbird 2, it provides an AT Protocol repository server, an OAuth 2.1 authorization server with mandatory DPoP and proactive `DPoP-Nonce` rotation headers, multi-factor authentication (TOTP and WebAuthn passkeys), a SvelteKit account portal, invite-gated inbound PDS migration, multi-plane SQLite storage, an XRPC proxy, and protocol interoperability harnesses.

The active protocol profile is `permissioned-data-0016-2026-11-12` (canonical `at:space/{spaceDid}/{spaceType}/{skey}` URIs, STAR v0.2 repository snapshots, and Partridge `blue.catbird.partridge.*` Spaces wire support from `#18`). Upstream pins and SHA-256 digests live in `Profiles/`.

The [November 12 migration notes](docs/migrations/2026-11-12-spaces.md) record the pinned revisions, wire cutover, and upgrade constraints. The [October 29 notes](docs/migrations/2026-10-29-spaces.md) cover the previous profile.

## Scope and trust boundaries

Swan is developed for protocol interoperability testing and self-hosted environments; it does not claim to be a general-purpose public production PDS on the open federation today.

The November 12 profile and Partridge namespace cutover (`#18`, `blue.catbird.partridge.*`, retiring `blue.catbird.labyrinth.*`) are breaking wire cutovers: deploy Swan, syncers, managing apps, and repository hosts together. Old procedure names, legacy notification registration, pre-STAR framing, and legacy response-MAC headers are unsupported. Account and repository data are retained, while syncers register through `com.atproto.space.authorizeSpaceSync`.

Permissioned data in Swan provides capability-enforced access control rather than server-blind encryption by itself: a hosting PDS remains inside the access-control boundary for unencrypted Spaces, while Catbird clients layer end-to-end ciphertext on top inside `blue.catbird.partridge.*` and `blue.catbird.circle*` Spaces.

## Architecture

Swan is organized around the following subsystems:

- **HTTP runtime:** Built on Hummingbird 2 and SwiftNIO with Swift 6 structured concurrency, bounded pre-auth body admission, and native `linux/amd64` provenance-attested container builds (`#10`).
- **Multi-plane SQLite storage:**
  - `control.sqlite`: Account records, identity bindings, MFA factors, web portal sessions, OAuth grants, pending inbound migration markers, and write notification outboxes.
  - `<did>.sqlite` (`actors/<prefix>/<sha256(did)>.sqlite`): Per-account databases isolating public records, Merkle Search Tree (MST) blocks, signed commits, and private Space records/oplogs.
  - `firehose.sqlite`: Monotonic public event sequencing, event frames, and diff CAR slices for `/xrpc/com.atproto.sync.subscribeRepos`.
  - All SQLite databases run in WAL mode with `PRAGMA foreign_keys = ON` and `0700`/`0600` owner-only POSIX confinement.
- **AT Protocol Spaces hosting (`#atproto_spaces`, `#17`, `#18`):** Hosts `com.atproto.space.*`, `com.atproto.memberspace.*`, `com.atproto.managedspace.*`, and `com.atproto.personalspace.*` repositories (including `blue.catbird.partridge.*` and `blue.catbird.circle*` Spaces) with LtHash16 commitments, HPKE `Export` RFC 9421 response MACs, cached remote service DID documents, and immediate notification-worker wakeups on write enqueue (`#17`).
- **Blob and key storage:** Content-addressed public and Space blobs reside in `blobs/`; AES-GCM encrypted key envelopes protected by an owner-only Key Encryption Key (KEK) reside in `keys/`.
- **OAuth 2.1, DPoP-Nonce & MFA (`#7`, `#9`, `#11`):** Pushed Authorization Requests (PAR), PKCE, ES256 DPoP with proactive `DPoP-Nonce` header emission on every proof-bearing OAuth and `/xrpc/*` resource response (`#9`, exposed via `Access-Control-Expose-Headers`), expanded `16 KiB` / `32 KiB` post-expansion grant budgets (`#11`), scoped app passwords, Argon2id password hashing, TOTP + WebAuthn MFA, and MFA step-up account password changes (`#7`).
- **Account portal & invite-gated inbound PDS migration (`#13`):** SvelteKit frontend in `web/` served at `/account`, plus `--enable-inbound-migration` supporting PDS MOOver-compatible inbound `did:plc` migration (service-auth verified `createAccount`, strict pending-cutover `.deactivated` isolation until `activateAccount`, custom handle verification, preserved adopted PLC rotation history, `com.atproto.space.importSpaceMeta` / `importRepo` Spaces import, and clean account-deletion teardown).
- **XRPC proxy:** Prefix-based routing for `app.bsky.*`, `chat.bsky.*`, `tools.ozone.*`, and moderation/label queries, with `atproto-proxy` destination dispatch while keeping `com.atproto.space.*` and `blue.catbird.*` strictly local.

## Build and run

### Prerequisites

- Swift 6.1 or later (`Package.swift` `swift-tools-version: 6.1`)
- macOS 15 or later, or Linux (`ubuntu-24.04` `x86_64` in CI)
- `libsodium` via `pkg-config` (`brew install libsodium` or `apt install libsodium-dev`)

### Local instance setup

1. Build the project:
   ```sh
   swift build
   ```

2. Verify the offline protocol profile (`permissioned-data-0016-2026-11-12`):
   ```sh
   swift run swan verify
   ```

3. Create a disposable data directory and an OAuth server key, then start the loopback listener:
   ```sh
   swan_demo="$(mktemp -d)"
   (umask 077 && openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n' > "$swan_demo/oauth-key")
   swift run swan serve --host 127.0.0.1 --port 3000 \
     --data-directory "$swan_demo/data" --oauth-server-key-file "$swan_demo/oauth-key" \
     --disable-appview-proxy
   ```

   In a second terminal, run `curl -fsS http://127.0.0.1:3000/health`. To provision an account with an operator secret and an account key-encryption key, follow the [local account procedure](docs/operational-runbook.md#installing-a-local-account-swan-account-install-local).

## Documentation

- [Documentation index](docs/README.md): Complete index of technical documentation and specifications.
- [Modular architecture](docs/architecture.md): Runtime model, multi-plane SQLite storage, OAuth/DPoP-Nonce engine, Spaces engine, and inbound migration.
- [Deployment guide](docs/deployment-guide.md): Production deployment with Docker and systemd, secrets management, and reverse proxy configuration.
- [Operational runbook](docs/operational-runbook.md): Health checks, encrypted backup and restore, key rotation, and SQLite maintenance.
- [API reference](docs/api-reference.md): XRPC method catalog, inbound migration routes, Spaces plane, OAuth 2.1 endpoints, and account portal REST APIs.
- [Server surfaces](docs/server-surfaces.md): `DPoP-Nonce` emission, Spaces hosting (`#atproto_spaces` / `blue.catbird.partridge.*`), inbound migration fencing, foreign handle resolution, OAuth browser CSP, and XRPC proxy routing.
- [Interoperability laboratory](docs/interop-lab.md): Offline semantic testing, live network harnesses, and Docker Compose testbed.
- [Forum test vehicle](docs/forum-lab.md): Minimal multi-writer forum vehicle, subcommands, and thread merge ordering rules.
- [Threat boundaries](docs/threat-boundaries.md): Security model, cryptographic accumulators, and PLC resolution caching.
- [OAuth scope limits](docs/oauth-scope-limits.md): Raw vs. expanded scope budgets, Partridge collection-scoped write admission, and upstream divergences.

## License

Dual-licensed under either the [MIT license](LICENSE-MIT) or the [Apache License 2.0](LICENSE-APACHE), at your option.
