# Server operation and exposed surfaces

This document describes Swan's server-side operational surfaces: proactive `DPoP-Nonce` emission, AT Protocol Spaces hosting (`#atproto_spaces` and Partridge `blue.catbird.partridge.*`), invite-gated inbound PDS migration, foreign handle resolution, OAuth browser interfaces, the SvelteKit Account Portal, XRPC proxy routing, and operator diagnostic logging.

## Proactive `DPoP-Nonce` emission and CORS exposure (`#9`)

Swan rotates server-issued DPoP nonces (RFC 9449) across both its OAuth 2.1 authorization server and its XRPC protected resource endpoints (`Sources/SwanHTTP/SwanDPoPNonce.swift`):

- Every response to a request carrying a `DPoP` proof header — across `/oauth/par`, `/oauth/token`, `/oauth/revoke`, localhost OAuth development bridge routes, and authenticated OAuth `/xrpc/*` resource handlers (`getSession`, `getServiceAuth`, `getPreferences`/`putPreferences`, account email XRPC, permissioned Space reads/writes, and XRPC pipethrough) — includes a current `DPoP-Nonce` header on `2xx` and error responses alike, not solely on `400`/`401` `use_dpop_nonce` challenges.
- `SwanCORSMiddleware` includes `DPoP-Nonce` in `Access-Control-Expose-Headers` so browser-based AT Protocol OAuth clients (such as `catmos-web`) can cache rotated nonces directly from ordinary API responses without extra challenge-retry round-trips.
- Missing, malformed, or expired nonces still trigger a `use_dpop_nonce` challenge with a fresh `DPoP-Nonce` header; authorization-server token exchanges do not implicitly refresh a separate cached resource-plane nonce if no resource request was made.

## AT Protocol Spaces hosting (`#atproto_spaces`, `#17`, `#18`)

Swan hosts permissioned Spaces locally under profile `permissioned-data-0016-2026-11-12`:

- **Canonical Space URIs & Partridge namespace (`#18`):** All Space endpoints require canonical `at:space/{spaceDid}/{spaceType}/{skey}` URIs (rejecting `at://{spaceDid}/space/...` alpha URIs and handle authorities with `400 InvalidRequest`). Catbird encrypted chat history backup Spaces and conformance vectors use `blue.catbird.partridge.*` (`blue.catbird.partridge.mailbox`, `blue.catbird.partridge.conversation`, and their `blue.catbird.partridge.*` record collections), replacing the retired `blue.catbird.labyrinth.*` namespace (`#18`).
- **Low-latency Space notifications (`#17`):** Outbound `notifyRepoUpdate` and `notifySpaceUpdate` delivery caches resolved remote service DID documents (within bounded staleness) and wakes peer-pinned notification workers immediately upon outbox enqueue rather than waiting for background poll ticks.
- **Strict local ownership:** `com.atproto.space.*`, `com.atproto.memberspace.*`, `com.atproto.managedspace.*`, `com.atproto.personalspace.*`, and `blue.catbird.*` are never forwarded through the XRPC pipethrough proxy.

## Invite-gated inbound PDS migration (`--enable-inbound-migration`, `#13`)

Passing `--enable-inbound-migration` to `swan serve` (alongside `--enable-legacy-sessions`, `--enable-public-repository-mutations`, an invite HMAC secret, and an account KEK) exposes the standard AT Protocol inbound migration surface compatible with PDS MOOver (`Sources/SwanHTTP/SwanInboundMigrationXRPC.swift`):

- **Invite + service-auth admission:** `com.atproto.server.createAccount` with an existing `did:plc:` DID requires a valid offline-minted invite code (`swan account create-invite`, even when `--signup-policy closed`) and a single-use Bearer service-auth JWT signed by the migrating DID's current `#atproto` key. Custom domain handles are verified before cutover, and adopted PLC operation history is preserved.
- **Pending-cutover quarantine:** Imported accounts remain `.deactivated` with a dedicated pending-inbound-migration flag until `com.atproto.server.activateAccount` succeeds. While pending cutover, public reads, public mutations, `getServiceAuth`, app passwords, and OAuth are denied; password Bearer sessions are admitted exclusively on the migration import allowlist (including `com.atproto.space.importSpaceMeta` and `com.atproto.space.importRepo` for migrating Spaces Public Beta repositories). Accounts deactivated by an operator cannot invoke migration endpoints to self-activate, and permanent account deletion purges any residual migration state.

## Foreign handle resolution

By default, Swan's `com.atproto.identity.resolveHandle` endpoint answers only for accounts provisioned locally in `control.sqlite`; unmanaged handles fail immediately with `InvalidRequest`.

To allow external resolution across DNS TXT (`_atproto.<handle>`) and HTTPS (`https://<handle>/.well-known/atproto-did` with `did:web` claim verification), pass `--enable-foreign-handle-resolution` to `swan serve`. Reserved TLDs and non-public/loopback IPs are blocked against SSRF; hits cache for 5 minutes, misses cache for 30 seconds, and concurrent lookups share single-flight deduplication.

## OAuth browser surfaces and stylesheet maintenance

Interactive OAuth login, consent, and MFA second-factor pages live in `Sources/SwanHTTP/SwanBrowserPages.swift` (shared between remote OAuth and the localhost development bridge):

- Stylesheets are inlined and protected by runtime SHA-256 CSP hashing (`SwanBrowserPages.browserStyleCSPSource` -> `default-src 'none'; style-src 'sha256-<hash>'`, zero `'unsafe-inline'`, zero external origins, automatic `prefers-color-scheme` dark/light adaptation).
- After adding or modifying CSS classes in `SwanBrowserPages.swift` or `ScopeDescription.swift`, regenerate `Sources/SwanHTTP/SwanBrowserStyleSheet.swift` via:

  ```sh
  ./Scripts/build-browser-css.sh
  ```

## Account portal (`/account`, `#7`)

The account management SPA at `/account` is built from `web/` (Svelte 5 / SvelteKit 2 / daisyUI) into `/usr/local/share/swan/account` (`--account-portal-directory` override on `swan serve`) and talks to `/account/api/*` using `__Host-swan-session` cookies and `X-Swan-CSRF` headers.

`POST /account/api/password` (`#7`) supports in-portal password changes: accounts with enrolled MFA must present a fresh second-factor step-up receipt, and Swan revokes all other management sessions after rotating the Argon2id hash (explicitly reporting if any sibling session could not be revoked).

## XRPC proxy routing and destination dispatch

Swan proxies non-local XRPC calls by namespace prefix so newly added upstream Bluesky methods do not 404 behind local lexicon pins:

- **Admitted prefixes:** `app.bsky.*`, `chat.bsky.*`, `tools.ozone.*`.
- **Admitted exact NSIDs:** `com.atproto.moderation.createReport`, `com.atproto.label.queryLabels`.
- **Dispatch rules:**
  - `chat.bsky.*` and `tools.ozone.*` require an explicit `atproto-proxy: <did>#<service-id>` header (404 if omitted).
  - `app.bsky.*` forwards to `--appview-url` / `--appview-did` when no `atproto-proxy` header is supplied (except `app.bsky.actor.getPreferences` and `app.bsky.actor.putPreferences`, which are always served locally).
  - **Denied namespaces:** `com.atproto.space.*` (and `memberspace` / `managedspace` / `personalspace`) and `blue.catbird.*` are strictly local / unproxied.

## Operator diagnostics and failure logs

Structured diagnostic logs never emit passwords, factor codes, or service-auth tokens:

- `legacy createSession rejected`: Fixed `stage=` enum (`identifier_unresolved`, `no_credential_matched`, `auth_factor_token_required`, `rate_limited`, `malformed_request`, `token_rejected`, `unavailable`) plus `factorToken=absent|empty|present`.
- `xrpc pipethrough upstream failed`: `nsid=`, `host=`, and transport `reason=`.
