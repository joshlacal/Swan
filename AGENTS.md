# Swan agent guidelines

Swan is a Swift-native AT Protocol Personal Data Server (PDS), AT Protocol Spaces (`#atproto_spaces`) host, and interoperability laboratory implementing repository storage, permissioned Space records (`permissioned-data-0016-2026-11-12` and `blue.catbird.partridge.*`), OAuth 2.1 + DPoP authorization, invite-gated inbound PDS migration, public firehose relaying, and account management.

## Version control & confidentiality safety

The Jujutsu (`jj`) tool owns every colocated working copy in this repository. Git is for read-only inspection only:
- A detached Git `HEAD` is expected. Never attempt to attach it to a branch.
- Never run mutating Git commands (`git commit`, `git checkout`, `git stash`, `git reset`, `git merge`, `git pull`, `git push`).
- Leave all modified files directly in the working copy for `jj` tracking, and follow commits with `jj new`.
- **Confidentiality gate (`D10_CONFIDENTIALITY`):** Never write internal review-tracker IDs in documentation, code comments, or test names; use public identifiers (`CB-44`–`CB-48`, `I1`–`I16`, `D-1`–`D-10`, `O1`–`O13`).

## Target architecture and module layout

Swan is organized into 15 Swift Package Manager targets defined in `Package.swift` (using sibling `../Petrel` automatically when present unless `SWAN_LOCAL_INTEGRATION=0`, else pinned `Petrel @ d3d352a9`), plus a SvelteKit frontend in `web/`:

| Target | Location | Purpose and ownership |
|---|---|---|
| `CLibsodium` | `Sources/CLibsodium` | System library module map binding `libsodium` (`pkg-config`) for Argon2id password hashing. |
| `CATHandleDNS` | `Sources/CATHandleDNS` | C library providing DNS TXT resolution via `resolv` for AT Protocol handle verification. |
| `CBLAKE3` | `Sources/CBLAKE3` | Portable C implementation of the BLAKE3 cryptographic hash function (used by LtHash16). |
| `SwanCore` | `Sources/SwanCore` | Base models, identifiers (`DID`, `TID`, `NSID`, `ATProtocolDate`), OAuth scope syntax/permission-set resolvers (`OAuthScopes/`), public-address SSRF policy, and logging primitives. |
| `SwanSpacesWire` | `Sources/SwanSpacesWire` | Generated Space wire descriptors and permissioned-data method registry (`Scripts/generate-space-descriptors.py`). |
| `SwanPublicWire` | `Sources/SwanPublicWire` | Public AT Protocol lexicon wire models and request/response structures (`Generated/`). |
| `SwanSpaces` | `Sources/SwanSpaces` | Space semantics (`at:space/` URIs, including `blue.catbird.partridge.*` `#18`), authorization, STAR v0.2 commit codec, LtHash16 accumulator, HPKE `Export` RFC 9421 response-MAC verification, and Space policies. |
| `SwanStorage` | `Sources/SwanStorage` | Core storage abstractions, repository traits, and credential/replay persistence contracts. |
| `SwanSQLite` | `Sources/SwanSQLite` | SQLiteNIO backend managing the three isolated storage planes (`control.sqlite`, `<did>.sqlite`, `firehose.sqlite`) with WAL mode and `0700`/`0600` confinement. |
| `SwanDurableStore` | `Sources/SwanDurableStore` | Durable WAL shipping (`WALShipper.swift`) and vault client primitives (`VaultClient.swift`). |
| `SwanAccounts` | `Sources/SwanAccounts` | Account lifecycle, DID/PLC/handle verification, invite-gated inbound PDS migration service-auth & PLC history adoption (`InboundMigrationServiceAuthVerifier.swift`, `#13`), `#atproto_kem` key provisioning, MFA (TOTP + WebAuthn), and Argon2id credentials. |
| `SwanOAuth` | `Sources/SwanOAuth` | OAuth 2.1 authorization server (PAR, PKCE, `private_key_jwt`), DPoP verification, expanded grant budget enforcement (`#11`), and bounded-TTL PLC/service DID public-key caching (`#17`). |
| `SwanAccountExport` | `Sources/SwanAccountExport` | Portable CAR/blob account export, operator backup, and disaster-recovery restore. |
| `SwanHTTP` | `Sources/SwanHTTP` | Hummingbird 2 HTTP/WebSocket runtime, proactive `DPoP-Nonce` header emission (`SwanDPoPNonce.swift`, `#9`), inbound migration XRPC fence (`SwanInboundMigrationXRPC.swift`, `#13`), wake-on-enqueue Space notification workers (`#17`), XRPC proxy routing, and `/account/api/**` portal handlers (`#7`). |
| `SwanInterop` | `Sources/SwanInterop` | Interoperability test harnesses, reference PDS overlay bindings, and conformance runners. |
| `swan` | `Sources/swan` | CLI executable (`ArgumentParser`) declaring 8 subcommands (`serve`, `account`, `export`, `backup`, `restore`, `verify`, `lab`, `firehose`). |
| Account portal | `web/` | Svelte 5 / SvelteKit 2 / Vite 7 single-page application for `/account`, served under hash-pinned CSP. |

## Build and test commands

Full compilation (`swift build`) compiles multiple cryptographic and networking targets (~68 seconds cold).

### Backend commands

```bash
# Build all targets
swift build

# Run full test suite
swift test

# Run targeted suites
swift test --filter SwanSQLiteTests
swift test --filter SwanHTTPTests/RemoteOAuthAuthorizationServerHTTPTests

# Run offline protocol profile verification (default subcommand)
swift run swan verify
```

### Account portal commands (`web/`)

```bash
cd web
npm run check          # TypeScript + Svelte check
npm test               # Vitest unit/integration tests
npm run test:browser   # Playwright browser suite
npm run build          # Static SPA bundle for /account
```

## Storage planes and per-account isolation

Swan separates persistent state into three distinct SQLite planes in the data directory:

1. **Control plane (`control.sqlite`)**: Accounts, identity bindings, pending inbound-migration markers, invite ledgers, MFA factors, portal sessions, OAuth tokens, notification outboxes, actor preferences, crawler announcements, and the resolved-lexicon cache.
2. **Account repository plane (`<did>.sqlite`)**: One dedicated database per account under `actors/<digest-prefix-2>/<digest>.sqlite` (`digest = hex(SHA256(did))`). Holds public repository records, MST blocks, signed commits, and private Space records/oplogs.
3. **Firehose plane (`firehose.sqlite`)**: Public event sequencing, frame logs, and diff CAR archives.

Blobs are content-addressed under `blobs/`, and KEK-encrypted account key envelopes reside in `keys/`.

### Isolation rules

- Per-account repository data must remain strictly inside `<did>.sqlite`; repository records never flow into `control.sqlite`.
- SQLite connections enforce `PRAGMA busy_timeout = 5000`, `PRAGMA journal_mode = WAL`, and `PRAGMA foreign_keys = ON`.
- `SQLiteProtectedPaths` enforces `0700` directories and `0600` files owned by the process EUID using retained directory file descriptors.

## Protocol profiles & Partridge cutover (`#18`)

- The active profile is `permissioned-data-0016-2026-11-12` (`Profiles/permissioned-data-0016-2026-11-12.json`), verified offline via `.lexicons.sha256` and `.generated-wire.sha256`.
- Canonical Space URIs use `at:space/{spaceDid}/{spaceType}/{skey}` (`#6`).
- Catbird encrypted history backup Spaces and wire/test fixtures use `blue.catbird.partridge.*` (`#18`, replacing `blue.catbird.labyrinth.*`). Neither `com.atproto.space.*` nor `blue.catbird.*` may ever be forwarded through the upstream XRPC pipethrough proxy.
- `Scripts/generate-space-descriptors.py` regenerates `Sources/SwanSpacesWire/SwanSpacesWire.swift`; `Sources/SwanPublicWire/Generated` is verified in CI by `Scripts/verify-public-wire-generation.sh` and must never be hand-edited.

## Security invariants

1. **Exposure prevention**: Permissioned records and private Space data must never leak to public repositories, public blob namespaces, firehose frames, server logs, error messages, or test fixtures.
2. **Read-only Space credentials**: `atproto-space-credential+jwt` tokens are strictly read-only and `cnf.kid`-bound (RFC 9421 PoP). Repository writes require an OAuth grant explicitly naming the write actions and target `collection`s on the authenticated account's `(space, repo)` pair (`docs/oauth-scope-limits.md`).
3. **Proactive `DPoP-Nonce` rotation (`#9`)**: Every response to a DPoP proof-bearing request across `/oauth/par`, `/oauth/token`, `/oauth/revoke`, localhost OAuth routes, and authenticated OAuth `/xrpc/*` resource handlers must emit a fresh `DPoP-Nonce` header (and expose `DPoP-Nonce` in CORS `Access-Control-Expose-Headers`), not solely `400`/`401` `use_dpop_nonce` challenge responses.
4. **Inbound migration quarantine (`#13`)**: Accounts created via `--enable-inbound-migration` start `.deactivated` with a pending-migration marker; public reads, public record mutations, `getServiceAuth`, app passwords, and OAuth must remain blocked until `activateAccount` completes, and operator-deactivated accounts must never self-reactivate through migration endpoints. Deleting an account must also clean up any retained migration state.
5. **Explicit authorization contexts**: Every storage and handler boundary takes a typed `AuthorizationContext` — never a raw boolean flag.
6. **File-mounted secrets & constant-time diagnostics**: Master keys, OAuth keys, invite HMAC secrets, and operator secrets are read only from owner-only (`0600`) files, never environment variables. Auth failure paths use constant-time comparisons and fixed diagnostic stage tokens.
7. **Bounded DID/PLC key caches (`#17`)**: Delegation JWTs resolve only against local or pinned `#atproto` keys (never arbitrary network fetches for unknown issuers), while PLC Space-credential key caches (60 s default, active eviction on failed refresh) and Space notification service DID caches bound staleness without amplification.
