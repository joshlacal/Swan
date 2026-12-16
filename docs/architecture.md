# Swan architecture

Swan is a Swift-native AT Protocol Personal Data Server (PDS) and AT Protocol Spaces (`#atproto_spaces`) host built with Swift 6.1 structured concurrency on Hummingbird 2 and SwiftNIO.

```mermaid
flowchart TB
    subgraph Ingress ["Network ingress"]
        Client["Client / AppView / Relay / Browser"]
        Proxy["Reverse proxy (Caddy / Nginx)"]
        Client -->|TLS 1.3 / HTTPS / WSS| Proxy
    end

    subgraph SwanHTTPRuntime ["Swan runtime (Port 3000)"]
        Router["Hummingbird 2 router"]
        CORS["SwanCORSMiddleware (exposes DPoP-Nonce)"]
        Admission["Body admission limiter"]
        
        Proxy -->|HTTP/1.1 / WS| Router
        Router --> CORS
        CORS --> Admission
        
        subgraph Subsystems ["Service subsystems"]
            OAuthSubsys["OAuth 2.1, DPoP & DPoP-Nonce engine"]
            RepoSubsys["Public repository & inbound migration engine"]
            FirehoseSubsys["Public firehose sequencer"]
            SpaceSubsys["Permissioned Spaces engine (#atproto_spaces)"]
            PortalSubsys["Account portal & MFA step-up engine"]
            ProxySubsys["AppView & atproto-proxy router"]
        end
        
        Admission --> Subsystems
    end

    subgraph StorageLayer ["SQLite storage planes"]
        ControlDB[("control.sqlite\nControl plane")]
        AccountDB[("<did>.sqlite\nPer-account data plane")]
        FirehoseDB[("firehose.sqlite\nFirehose sequencer plane")]
        Blobs[("blobs/\nContent-addressed blobs")]
        KeysDir[("keys/ (0700)\nEncrypted key envelopes")]
    end

    Subsystems --> StorageLayer
```

## Library target structure

Swan's `Package.swift` divides the server into 15 modular targets:

- `CLibsodium` / `CATHandleDNS` / `CBLAKE3`: System `libsodium` binding (Argon2id), C DNS TXT resolver (`resolv`), and portable C BLAKE3 implementation (backing LtHash16).
- `SwanCore`: Core cryptographic primitives (SHA-256, BLAKE3, K-256, P-256), identifiers, SSRF public-address policy, error types, and the AT Protocol OAuth scope parser and permission-set expander (`OAuthScopes/`).
- `SwanSpacesWire`: Typed wire descriptors and method registry for permissioned Spaces (`com.atproto.space.*`, `com.atproto.memberspace.*`, `com.atproto.managedspace.*`, `com.atproto.personalspace.*`).
- `SwanPublicWire`: Generated wire models, query decoders, and response serializers for public AT Protocol repository and sync methods.
- `SwanSpaces`: Permissioned Spaces engine (`at:space/` URIs, including Catbird Partridge `blue.catbird.partridge.*` `#18` and `blue.catbird.circle*` Spaces), LtHash16 cryptographic accumulator, capability delegations, Space oplogs, STAR v0.2 snapshots, and HPKE `Export` RFC 9421 response-MAC generation/verification.
- `SwanStorage`: Abstract storage protocols for repositories, Spaces, credentials, replay guards, WebAuthn challenges, and audit logs.
- `SwanSQLite`: SQLiteNIO backend managing WAL mode, foreign keys, `0700`/`0600` path confinement, and compare-and-swap (CAS) transactions across the three database planes.
- `SwanDurableStore`: Durable WAL shipping (`WALShipper`) and vault client primitives (`VaultClient`).
- `SwanAccounts`: Account lifecycle, Argon2id/bcrypt password hashing, `did:plc` and `did:web` identity resolution, `#atproto_kem` key provisioning, invite-gated inbound PDS migration verification & adopted PLC history preservation (`#13`), and MFA (TOTP, WebAuthn/FIDO2 passkeys, recovery codes, step-up tokens, and redacted audit events).
- `SwanAccountExport`: Portable CAR/blob account export, operator backup, and restore bundles.
- `SwanOAuth`: OAuth 2.1 authorization server implementing PAR (RFC 9126), PKCE (RFC 7636), DPoP (RFC 9449), `private_key_jwt` (RFC 7523), expanded scope-grant budgets (`#11`), and bounded-staleness PLC/service DID key caches (`#17`).
- `SwanHTTP`: Hummingbird 2 HTTP/WebSocket runtime, router assembly, CORS middleware, proactive `DPoP-Nonce` emission (`SwanDPoPNonce.swift`, `#9`), request body limiters, XRPC handlers, inbound migration route quarantine (`SwanInboundMigrationXRPC.swift`, `#13`), wake-on-enqueue Space notification workers (`#17`), `/account` portal endpoints (`#7`), and AppView proxying.
- `SwanInterop`: Conformance matrix, reference PDS overlay harnesses, and cross-host fault tests.
- `swan`: Command-line executable providing eight subcommands: `serve`, `account`, `export`, `backup`, `restore`, `verify`, `lab`, and `firehose`.

## Hummingbird 2 runtime

- **Immutable router assembly:** Routes and middleware stacks are assembled once during startup in `SwanHTTP.buildRouter()`.
- **CORS middleware & header exposure:** `SwanCORSMiddleware` runs first so `OPTIONS` preflights succeed on every route and browser clients can read `DPoP-Nonce` via `Access-Control-Expose-Headers` (`#9`).
- **Bounded request body admission:** `SwanRequestBodyAdmissionConfiguration` enforces pre-handler size limits (16 KiB default JSON cap, 2 MiB public blobs, dedicated CAR/Space import limits) before buffering payloads.
- **Graceful service lifecycle:** Firehose sequencers, retention reapers, KEM backfill workers, and Space notification outbox workers integrate with Swift Service Lifecycle to drain cleanly on `SIGTERM` / `SIGINT`.

## Storage planes

```mermaid
graph LR
    subgraph ControlPlane ["Control plane (Shared)"]
        CDB[("control.sqlite\n- accounts & migration_state\n- identity_bindings & invites\n- mfa_factors\n- portal_sessions\n- oauth_tokens\n- outbox_deliveries")]
    end
    
    subgraph DataPlane ["Data plane (Per-account)"]
        ADB1[("actors/<p>/<sha256(did1)>.sqlite\n- public_records\n- repo_mst_blocks\n- repo_commits\n- space_records\n- space_oplog")]
        ADB2[("actors/<p>/<sha256(did2)>.sqlite\n- public_records\n- repo_mst_blocks\n- repo_commits\n- space_records\n- space_oplog")]
    end
    
    subgraph FirehosePlane ["Firehose plane"]
        FDB[("firehose.sqlite\n- public_firehose_events\n- public_firehose_frames\n- public_firehose_diff_cars")]
    end
```

- **`control.sqlite` (Control plane):** Global server state — accounts, handles, pending inbound-migration markers, offline-minted invite ledgers, Argon2id/bcrypt hashes, MFA factors, OAuth client metadata and token grants, portal sessions, and Space notification outboxes.
- **`<did>.sqlite` (Per-account data plane):** Stored under `actors/<digest-prefix-2>/<sha256(did)>.sqlite`, isolating each account's public records, MST blocks, signed K-256 commits, private Space records, and Space oplogs.
- **`firehose.sqlite` (Firehose sequencer plane):** Monotonic 64-bit public event sequence (`#commit`, `#sync`, `#identity`, `#account`, `#info`), event frames, and diff CAR slices.
- **`blobs/` & `keys/`:** Content-addressed public and private Space blobs under `blobs/`, and `0700`-confined KEK-encrypted account signing/KEM/TOTP key envelopes under `keys/`.

All SQLite planes run in WAL mode (`PRAGMA synchronous = NORMAL`, `PRAGMA foreign_keys = ON`, `PRAGMA busy_timeout = 5000`) with zero network I/O inside SQLite transactions.

## OAuth 2.1, DPoP, and proactive `DPoP-Nonce` emission (`#9`, `#11`)

Swan implements an OAuth 2.1 authorization and resource server with mandatory sender-constrained DPoP tokens (RFC 9449):

- **Pushed Authorization Requests (PAR, RFC 9126):** Authorization parameters must be POSTed to `/oauth/par`; unpushed query parameters at `/oauth/authorize` are rejected.
- **Sender-constrained DPoP proofs & proactive `DPoP-Nonce` headers (`#9`):** Access and refresh tokens bind to the client's ES256 DPoP key. In addition to `400`/`401` `use_dpop_nonce` challenge responses, `SwanDPoPNonce.swift` emits the current `DPoP-Nonce` header (and exposes it via `Access-Control-Expose-Headers`) on **every** response to a DPoP proof-bearing request across `/oauth/par`, `/oauth/token`, `/oauth/revoke`, localhost OAuth development endpoints, and authenticated OAuth `/xrpc/*` resource handlers (including `getSession`, `getServiceAuth`, `getPreferences`/`putPreferences`, email XRPC, Spaces routes, and XRPC pipethrough). Clients keep their cached nonce fresh continuously without extra `401` retry round-trips when server nonces rotate.
- **Confidential & public clients:** Supports `private_key_jwt` client assertions (RFC 7523, e.g., `nest` CAB) alongside public PKCE clients, fetching client metadata over SSRF-hardened HTTPS.
- **Two-tier scope budgets (`#11`):** Enforces tight wire-input limits (`1024` B/scope, `64` scopes, `8192` B total) separately from post-expansion grant limits (`16384` B/scope, `256` scopes, `32768` B total) so `include:*` permission sets plus explicit `space:blue.catbird.partridge.*` collection grants fit cleanly (see [OAuth scope limits](oauth-scope-limits.md)).

## Public repository, firehose, and invite-gated inbound PDS migration (`#13`)

- **Deterministic MST & `ES256K` commits:** Public records are stored in a deterministic CBOR Merkle Search Tree signed by the account's K-256 repository key, emitting minimal diff CAR frames to `/xrpc/com.atproto.sync.subscribeRepos` (75% API / 25% firehose connection admission split).
- **Invite-gated inbound PDS migration (`--enable-inbound-migration`, `#13`):** Enables existing `did:plc` accounts to migrate onto Swan using standard AT Protocol migration tools (such as PDS MOOver) while requiring a valid offline-minted invite code (`swan account create-invite`) even when `--signup-policy closed`:
  1. Verifies the caller's service-auth Bearer JWT (`iss == did`, `aud == <swan DID>`, `lxm == "com.atproto.server.createAccount"`, single-use `jti`) against the account's live `#atproto` key and verifies custom domain handles.
  2. Provisions the account in `.deactivated` state with an explicit **pending-inbound-migration** marker, fresh signing/rotation/`#atproto_kem` keys, and preserved adopted PLC rotation history.
  3. Quarantines the account strictly to migration import endpoints (`createSession`, `refreshSession`, `getSession`, `checkAccountStatus`, `importRepo`, `listMissingBlobs`, `uploadBlob`, `putPreferences`, `getPreferences`, `getRecommendedDidCredentials`, `submitPlcOperation`, `activateAccount`, plus `com.atproto.space.importSpaceMeta` and `com.atproto.space.importRepo` for Spaces Public Beta migration) while denying all public reads, public record writes, `getServiceAuth`, app passwords, and OAuth until `activateAccount` clears the marker. Operator-deactivated accounts cannot enter migration routes, and permanent account deletion cleans up migration state alongside all planes.

## Multi-factor authentication and account portal (`#7`)

- **WebAuthn/FIDO2 passkeys, TOTP (RFC 6238), and recovery codes:** Atomic SQLite verification with constant-time TOTP checks, monotonic WebAuthn signature counters, and salted recovery-code digests.
- **MFA step-up ceremonies (`#7`):** High-risk account portal actions — including `POST /account/api/password` password changes (`#7`), factor removal, app-password creation, recovery-code rotation, export, and permanent deletion — require fresh second-factor step-up when MFA is enrolled. Password changes automatically revoke other management sessions and report if any session could not be revoked.

## AT Protocol Spaces engine (`#atproto_spaces`, `#17`, `#18`)

Swan hosts permissioned multi-party Spaces under profile `permissioned-data-0016-2026-11-12` (`at:space/{spaceDid}/{spaceType}/{skey}` URIs) without publishing private records to the public firehose:

- **Partridge & Circles Spaces (`#18`):** Supports Catbird encrypted chat history backup Spaces under `blue.catbird.partridge.*` (`blue.catbird.partridge.mailbox` and `blue.catbird.partridge.conversation`, cut over from `blue.catbird.labyrinth.*` in `#18`) alongside `blue.catbird.circle*` Spaces and generic `personalspace` / `memberspace` / `managedspace` policies.
- **LtHash16 commitments & HPKE `Export` MACs:** Maintains incremental 2,048-byte BLAKE3-XOF LtHash16 repository commitments, exports STAR v0.2 (`application/vnd.dasl.star`) snapshots, and authenticates protected reads with per-request RFC 9180 DHKEM(P-256, HKDF-SHA256) `Export` + RFC 9421 HMAC-SHA256 signatures against `#atproto_kem`.
- **Low-latency notification delivery (`#17`):** Caches resolved remote service DID documents and wakes peer-pinned notification outbox workers immediately when writes are enqueued (rather than waiting for polling intervals), delivering `notifyRepoUpdate` and `notifySpaceUpdate` callbacks with minimal latency.

## AppView proxying and external surfaces

- Scoped app passwords (`com.atproto.server.createSession`) support legacy non-OAuth clients (denied on Space listing/deletion routes that require explicit `space:` OAuth grants).
- Upstream XRPC pipethrough routes `app.bsky.*`, `chat.bsky.*`, `tools.ozone.*`, `com.atproto.moderation.createReport`, and `com.atproto.label.queryLabels` (via `--appview-url` or `atproto-proxy`), while refusing to proxy `com.atproto.space.*`, `blue.catbird.*`, or local preference routes. See [Server surfaces](server-surfaces.md).
