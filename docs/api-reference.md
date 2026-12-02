# Swan API and protocol reference

Swan exposes four distinct HTTP surfaces across two network listeners:

1. **Public XRPC Surface**: Mounted under `/xrpc/` on the public listener (default port `3000`). Serves standard AT Protocol XRPC methods, local permissioned space extensions, and transparent AppView proxying.
2. **OAuth 2.1 Authorization Server**: Mounted under `/.well-known/` and `/oauth/` on the public listener (default port `3000`). Implements RFC 8414 discovery, RFC 9126 Pushed Authorization Requests (PAR), interactive authorization, DPoP-constrained token exchange, and RFC 7009 token revocation.
3. **Account Portal REST API**: Mounted under `/account/api/` on the public listener (default port `3000`). Drives the self-service web portal for credential management, multi-factor authentication (MFA/WebAuthn), scoped app passwords, `did:web` bindings, and data export.
4. **Loopback Management REST API**: Mounted under `/v1/` on a dedicated loopback-only listener (default `127.0.0.1:3001`). Provides administrative controls for account lifecycle state, PLC genesis provisioning, and manual firehose synchronisation.

---

## Public XRPC surface

All XRPC endpoints are mounted under `/xrpc/`. Responses use JSON encoding with `Cache-Control: no-store` unless explicitly noted as binary CAR, STAR or blob streams.

### Server discovery and metadata

#### `com.atproto.server.describeServer`
- **Method**: `GET`
- **Authentication**: None
- **Parameters**: None
- **Returns**: JSON object containing `did` (service DID, e.g. `did:web:example.com`), `availableUserDomains` (array of supported domain suffixes configured via `--available-user-domains`), `inviteCodeRequired` (boolean; `true` when signup policy is `inviteRequired` or when `--enable-inbound-migration` is enabled), and `swanProfile` (active permissioned profile ID, e.g. `permissioned-data-0016-2026-10-22`).

#### `community.lexicon.service.describe`
- **Method**: `GET`
- **Authentication**: None
- **Parameters**: None
- **Returns**: JSON object containing `roles: ["pds"]` and `methods: [ { "$type": "community.lexicon.service.describe#nsid", "value": "<nsid>" } ]`. Enumerates all XRPC method NSIDs served locally by the active configuration.

#### `com.atproto.identity.resolveHandle`
- **Method**: `GET`
- **Authentication**: None
- **Parameters**: Query parameter `handle` (string, required).
- **Returns**: JSON object `{ "did": "did:..." }`. Resolves local account handles against `control.sqlite`.

---

### Public repository reads

Public read endpoints enforce bounded concurrency and memory admission via `SwanRequestBodyAdmissionConfiguration`.

#### `com.atproto.repo.describeRepo`
- **Method**: `GET`
- **Authentication**: None
- **Parameters**: Query parameter `repo` (DID or handle, required).
- **Returns**: JSON object containing `handle`, `did`, `didDoc`, `collections` (array of NSIDs present in repository), and `handleIsCorrect` (boolean).

#### `com.atproto.repo.getRecord`
- **Method**: `GET`
- **Authentication**: None
- **Parameters**: Query parameters `repo` (DID or handle, required), `collection` (NSID, required), `rkey` (record key string, required), `cid` (CID string, optional).
- **Returns**: JSON object `{ "uri": "at://...", "cid": "...", "value": { ... } }`.

#### `com.atproto.repo.listRecords`
- **Method**: `GET`
- **Authentication**: None
- **Parameters**: Query parameters `repo` (DID or handle, required), `collection` (NSID, required), `limit` (integer 1–100, default 50), `cursor` (string, optional), `reverse` (boolean, default `false`).
- **Returns**: JSON object `{ "records": [ { "uri": "...", "cid": "...", "value": { ... } } ], "cursor": "..." }`.

---

### Public repository mutations

All mutation endpoints require authentication and enforce granular scope authorization matching AT Protocol repository action semantics.

#### `com.atproto.repo.createRecord`
- **Method**: `POST`
- **Authentication**: OAuth 2.1 DPoP token or Legacy Bearer JWT (requires scope for `create` action on target collection).
- **Request Body**: JSON object `{ "repo": "did:...", "collection": "nsid", "record": { ... }, "rkey": "...", "validate": true, "swapCommit": "cid" }`.
- **Returns**: JSON object `{ "uri": "at://...", "cid": "...", "commit": { "cid": "...", "rev": "..." }, "validationStatus": "valid" }`.

#### `com.atproto.repo.putRecord`
- **Method**: `POST`
- **Authentication**: OAuth 2.1 DPoP token or Legacy Bearer JWT (requires scope for both `create` and `update` actions on target collection).
- **Request Body**: JSON object `{ "repo": "did:...", "collection": "nsid", "rkey": "...", "record": { ... }, "validate": true, "swapRecord": "cid", "swapCommit": "cid" }`.
- **Returns**: JSON object `{ "uri": "at://...", "cid": "...", "commit": { "cid": "...", "rev": "..." }, "validationStatus": "valid" }`.

#### `com.atproto.repo.deleteRecord`
- **Method**: `POST`
- **Authentication**: OAuth 2.1 DPoP token or Legacy Bearer JWT (requires scope for `delete` action on target collection).
- **Request Body**: JSON object `{ "repo": "did:...", "collection": "nsid", "rkey": "...", "swapRecord": "cid", "swapCommit": "cid" }`.
- **Returns**: JSON object `{ "commit": { "cid": "...", "rev": "..." } }`.

#### `com.atproto.repo.applyWrites`
- **Method**: `POST`
- **Authentication**: OAuth 2.1 DPoP token or Legacy Bearer JWT (requires matching scopes for each create, update, or delete operation in the batch).
- **Request Body**: JSON object `{ "repo": "did:...", "writes": [ ... ], "validate": true, "swapCommit": "cid" }`.
- **Returns**: JSON object `{ "commit": { "cid": "...", "rev": "..." }, "results": [ ... ] }`.

#### `com.atproto.repo.uploadBlob`
- **Method**: `POST`
- **Authentication**: OAuth 2.1 DPoP token or Legacy Bearer JWT (requires blob upload permission).
- **Request Body**: Raw binary octets (`*/*`) with `Content-Type` header (max default size 2 MiB, admitted through streaming spool).
- **Returns**: JSON object `{ "blob": { "$type": "blob", "ref": { "$link": "<cid>" }, "mimeType": "...", "size": 12345 } }`.

---

### Synchronization and firehose

#### `com.atproto.sync.subscribeRepos`
- **Method**: `GET` (HTTP/1.1 WebSocket Upgrade)
- **Authentication**: None
- **Parameters**: Query parameter `cursor` (integer sequence number, optional).
- **Returns**: WebSocket binary stream of CBOR-encoded frame objects (`#commit`, `#identity`, `#account`, `#sync`, `#tombstone`). Uses auto-ping liveness with a 4 KiB inbound frame limit.

#### `com.atproto.sync.getLatestCommit`
- **Method**: `GET`
- **Authentication**: None
- **Parameters**: Query parameter `did` (DID string, required).
- **Returns**: JSON object `{ "cid": "...", "rev": "..." }`.

#### `com.atproto.sync.getRepoStatus`
- **Method**: `GET`
- **Authentication**: None
- **Parameters**: Query parameter `did` (DID string, required).
- **Returns**: JSON object `{ "did": "did:...", "active": true, "status": "active", "rev": "..." }`.

#### `com.atproto.sync.getRepo`
- **Method**: `GET`
- **Authentication**: None
- **Parameters**: Query parameter `did` (DID string, required). Parameter `since` is not supported and is rejected with `400 InvalidRequest`.
- **Returns**: Complete repository export as a verified CAR v1 binary stream (`application/vnd.ipld.car`).

#### `com.atproto.sync.getRecord`
- **Method**: `GET`
- **Authentication**: None
- **Parameters**: Query parameters `did` (DID string, required; a handle is rejected), `collection` (NSID, required), `rkey` (record key, required). The deprecated `commit` parameter is accepted and ignored. Malformed or unknown parameters return `400 InvalidRequest`.
- **Returns**: Record proof as a CAR v1 body (`application/vnd.ipld.car`) whose root is the current signed commit. The blocks are that commit, the MST nodes on the search path for `<collection>/<rkey>`, and the record block when the record exists. A missing record still returns `200`: the same path blocks prove that the key is absent from the commit. The body is bounded at 8 MiB and is not streamed from the `getRepo` spool.
- **Errors**: `400 RepoNotFound`, `400 RepoTakendown`, `400 RepoSuspended` and `400 RepoDeactivated`, with the same mapping as `com.atproto.sync.getRepo`.
- **Operational Note**: No public profile artifact declares this method, so it is served under every `--public-profile` selection, like `com.atproto.identity.resolveHandle`.

#### `com.atproto.sync.getBlob`
- **Method**: `GET`
- **Authentication**: None
- **Parameters**: Query parameters `did` (DID string, required), `cid` (CID string, required).
- **Returns**: Raw content-addressed binary bytes with original MIME `Content-Type`.

---

### Legacy session and app password management

Legacy session management implements password and app password authentication for clients that do not support OAuth 2.1.
The read-only `getSession` and `getServiceAuth` routes also accept OAuth DPoP access tokens. These requests require a matching DPoP proof; a nonce challenge returns `401 use_dpop_nonce` with a `DPoP-Nonce` header.
Missing, invalid, or expired resource nonces receive a fresh challenge. Clients retry with the returned nonce and a newly signed DPoP proof; successful token exchange or re-login does not renew a cached resource nonce.

#### `com.atproto.server.createSession`
- **Method**: `POST`
- **Authentication**: Password or App Password in request body.
- **Request Body**: JSON object `{ "identifier": "<handle-or-email>", "password": "<password>", "authFactorToken": "<totp-code-optional>" }`.
- **Returns**: JSON object containing `did`, `handle`, `email`, `emailConfirmed`, `accessJwt`, `refreshJwt`, `active`, and `status`.

#### `com.atproto.server.refreshSession`
- **Method**: `POST`
- **Authentication**: `Authorization: Bearer <refreshJwt>`.
- **Request Body**: Empty.
- **Returns**: JSON object with rotated `accessJwt` and `refreshJwt`.

#### `com.atproto.server.getSession`
- **Method**: `GET`
- **Authentication**: OAuth DPoP access token and proof, or `Authorization: Bearer <accessJwt>`.
- **Parameters**: None.
- **Returns**: JSON object containing account status and metadata (`did`, `handle`, `email`, `emailConfirmed`, `active`).

#### `com.atproto.server.getServiceAuth`
- **Method**: `GET`
- **Authentication**: OAuth DPoP access token and proof, or `Authorization: Bearer <accessJwt>`. The grant must permit the exact downstream `aud` and `lxm`.
- **Parameters**: Query parameters `aud` (service DID or DID service reference, required), `exp` (bounded integer expiry timestamp, optional), `lxm` (lexicon method NSID, required).
- **Returns**: JSON object `{ "token": "<signed-inter-service-jwt>" }`.

#### `com.atproto.server.deleteSession`
- **Method**: `POST`
- **Authentication**: `Authorization: Bearer <refreshJwt>`.
- **Request Body**: Empty.
- **Returns**: 200 OK empty response. Revokes the session.

App password management is deliberately **not** available over XRPC. All three
methods below are registered so that they fail closed with a stable
`403 request_not_allowed` for both `GET` and `POST`, rather than falling
through to a bare bearer check or to the upstream proxy.

Each method requires an authenticated management session cookie plus a fresh
step-up receipt. XRPC never carries management cookies, so no XRPC request can
satisfy that requirement. Manage app passwords through the account portal
instead; see the account portal REST API section.

#### `com.atproto.server.createAppPassword`
- **Method**: `POST`, `GET`
- **Authentication**: Not satisfiable over XRPC.
- **Returns**: `403` with body `{ "error": "request_not_allowed" }`.

#### `com.atproto.server.listAppPasswords`
- **Method**: `POST`, `GET`
- **Authentication**: Not satisfiable over XRPC.
- **Returns**: `403` with body `{ "error": "request_not_allowed" }`.

#### `com.atproto.server.revokeAppPassword`
- **Method**: `POST`, `GET`
- **Authentication**: Not satisfiable over XRPC.
- **Returns**: `403` with body `{ "error": "request_not_allowed" }`.

---

### Account email and password management

#### `com.atproto.server.createAccount`
- **Method**: `POST`
- **Authentication**: None for standard signup (governed by signup policy: `closed`, `inviteRequired`, or `openProtected`), or `Authorization: Bearer <service-auth-jwt>` for **inbound PDS migration** when `--enable-inbound-migration` is enabled.
- **Request Body**: JSON object `{ "handle": "...", "password": "...", "email": "...", "inviteCode": "...", "did": "did:...", "turnstileToken": "..." }`.
- **Standard Signup Returns**: JSON object `{ "did": "did:...", "handle": "...", "accessJwt": "", "refreshJwt": "" }`.
- **Inbound Migration (`did` + Bearer service-auth JWT)**: Requires `--enable-inbound-migration` and a valid invite code (even when `--signup-policy closed`). Accepts existing `did:plc:` accounts (non-`did:plc:` DIDs are rejected with `400 InvalidRequest` before provisioning or consuming an invite), cryptographically verifies the caller's service-auth JWT (`iss == did`, `aud == <server DID>`, `lxm == "com.atproto.server.createAccount"`, single-use `jti`) against the existing DID's resolved `#atproto` verification method, creates the account in `.deactivated` state, provisions fresh Swan signing, rotation, and `#atproto_kem` keys, and returns `{ "did": "did:...", "handle": "...", "accessJwt": "...", "refreshJwt": "..." }`.

---

### Inbound PDS migration (`--enable-inbound-migration`)

When `swan serve` is started with `--enable-inbound-migration` (which requires `--enable-legacy-sessions`, `--enable-public-repository-mutations`, an invite HMAC secret, and an account KEK), Swan mounts the exact AT Protocol inbound migration XRPC surface used by tools such as PDS MOOver (`pdsmoover.com/moover`), while keeping all other routes closed unless explicitly enabled.

Swan marks newly imported accounts as pending inbound migration while they are in `.deactivated` state. Activation clears the marker. Accounts deactivated through the operator lifecycle cannot use migration endpoints to reactivate themselves. Public reads (`getRecord`, `describeRepo`, `sync.getRepo`, `sync.getBlob`), public write mutations (`createRecord`, `putRecord`, `deleteRecord`, `applyWrites`), `getServiceAuth`, app passwords, and OAuth remain denied until `activateAccount` succeeds. During migration, full-access account-password Bearer sessions for accounts marked as pending inbound migration are admitted only on `createSession`, `refreshSession`, `getSession`, `checkAccountStatus`, `importRepo`, `listMissingBlobs`, `uploadBlob`, `putPreferences`, `getPreferences`, `getRecommendedDidCredentials`, `submitPlcOperation`, `activateAccount`, `com.atproto.space.importSpaceMeta`, and `com.atproto.space.importRepo`.

Operators mint single-use or multi-use invite codes offline with `swan account create-invite` (and inspect them with `swan account list-invites`).

#### `com.atproto.server.checkAccountStatus`
- **Method**: `GET`
- **Authentication**: Full-access Legacy Bearer JWT (`Authorization: Bearer <accessJwt>`).
- **Returns**: JSON object `{ "activated": bool, "validDid": bool, "repoCommit": "<cid>", "repoRev": "<tid>", "repoBlocks": int, "indexedRecords": int, "privateStateValues": int, "expectedBlobs": int, "importedBlobs": int }`.

#### `com.atproto.repo.importRepo`
- **Method**: `POST`
- **Authentication**: Full-access Legacy Bearer JWT (account may be `.deactivated`).
- **Request Body**: CAR v1 binary stream (`Content-Type: application/vnd.ipld.car`, bounded at 256 MiB / 500,000 blocks). Verifies the source commit DID and MST integrity, rejects source revisions more than five minutes ahead of the server clock, extracts modern and legacy blob references, re-signs a fresh monotonic commit with Swan's provisioned P-256 signing key, and commits atomically to the migrating account's isolated SQLite database without emitting firehose events.
- **Returns**: 200 OK empty response.

#### `com.atproto.repo.listMissingBlobs`
- **Method**: `GET`
- **Authentication**: Full-access Legacy Bearer JWT (account may be `.deactivated`).
- **Parameters**: `limit` (integer 1–1000, default 500), `cursor` (optional exclusive CID cursor).
- **Returns**: JSON object `{ "blobs": [ { "cid": "<cid>", "recordUri": "at://..." } ], "cursor": "<cid>" }` (omits `cursor` when no further missing blobs exist).

#### `com.atproto.identity.getRecommendedDidCredentials`
- **Method**: `GET`
- **Authentication**: Full-access Legacy Bearer JWT (account may be `.deactivated`).
- **Returns**: JSON object `{ "rotationKeys": ["did:key:..."], "alsoKnownAs": ["at://<handle>"], "verificationMethods": { "atproto": "did:key:...", "atproto_kem": "did:key:..." }, "services": { "atproto_pds": { "type": "AtprotoPersonalDataServer", "endpoint": "https://..." } } }`.

#### `com.atproto.identity.submitPlcOperation`
- **Method**: `POST`
- **Authentication**: Full-access Legacy Bearer JWT (account may be `.deactivated`).
- **Request Body**: JSON object `{ "operation": { ... } }` containing a signed `plc_operation` for the authenticated `did:plc:` account.
- **Behavior**: Fetches and verifies the account's current live PLC audit log, validates that the submitted operation is properly chained (`prev`), validly signed by a current rotation key, includes Swan's rotation key, sets `verificationMethods.atproto` and `verificationMethods.atproto_kem` to Swan's provisioned keys, sets `services.atproto_pds.endpoint` to Swan's public origin, and sets `alsoKnownAs[0]` to `at://<handle>`, then forwards the signed operation to the configured PLC directory.
- **Returns**: 200 OK empty response.

#### `com.atproto.server.activateAccount`
- **Method**: `POST`
- **Authentication**: Full-access Legacy Bearer JWT (account may be `.deactivated` or already `.active` for idempotent retry).
- **Behavior**: Verifies that the `did:plc:` account's live PLC audit log points `#atproto_pds` to Swan's public origin and matches Swan's provisioned `#atproto` signing key (and `#atproto_kem` when provisioned), and that the imported public repository is readable. Persists the verified migrated PLC audit chain, promotes the account from `.deactivated` to `.active`, installs its public-read projection, and emits `#identity`, `#account` (`active: true`), and `#sync` firehose events (idempotently resuming emission on retry if a prior attempt interrupted after transitioning to `.active`).
- **Returns**: 200 OK empty response.

#### `com.atproto.server.requestPasswordReset`
- **Method**: `POST`
- **Authentication**: None
- **Request Body**: JSON object `{ "email": "user@example.com" }`.
- **Returns**: 200 OK empty response (timing-equalized to prevent email enumeration). Emits recovery email token to transactional outbox.

#### `com.atproto.server.resetPassword`
- **Method**: `POST`
- **Authentication**: Reset token from email.
- **Request Body**: JSON object `{ "token": "<recovery-token>", "password": "<new-password>" }`.
- **Returns**: 200 OK empty response.

#### `com.atproto.server.requestEmailConfirmation`
- **Method**: `POST`
- **Authentication**: OAuth 2.1 DPoP token or Legacy Bearer JWT.
- **Request Body**: Empty.
- **Returns**: 200 OK empty response. Dispatches confirmation email token.

#### `com.atproto.server.confirmEmail`
- **Method**: `POST`
- **Authentication**: OAuth 2.1 DPoP token or Legacy Bearer JWT.
- **Request Body**: JSON object `{ "email": "user@example.com", "token": "<confirmation-token>" }`.
- **Returns**: 200 OK empty response.

#### `com.atproto.server.requestEmailUpdate` and `com.atproto.server.updateEmail`
- **Method**: `POST`
- **Authentication**: OAuth 2.1 DPoP token or Legacy Bearer JWT.
- **Returns**: `403 Forbidden` (`accountEmailError(.forbidden)`).
- **Operational Note**: Swan intentionally refuses email mutation over public XRPC. All email modifications must be performed via the authenticated Account Portal with step-up verification.

---

### Actor preferences

Actor preferences are managed as local PDS state and are explicitly denied from AppView proxy forwarding.

#### `app.bsky.actor.getPreferences`
- **Method**: `GET`
- **Authentication**: OAuth 2.1 DPoP token or Legacy Bearer JWT.
- **Parameters**: None.
- **Returns**: JSON object `{ "preferences": [ { "$type": "...", ... } ] }`.

#### `app.bsky.actor.putPreferences`
- **Method**: `POST`
- **Authentication**: OAuth 2.1 DPoP token or Legacy Bearer JWT.
- **Request Body**: JSON object `{ "preferences": [ ... ] }`.
- **Returns**: 200 OK empty response.

---

### Deliberately unserved or divergent XRPC endpoints

Swan intentionally closes or does not implement several reference PDS XRPC endpoints. Requests to these endpoints return structured `404 Not Found` (`public_endpoint_unavailable`) or `400 Bad Request`:

| NSID | Expected method | Public status | Canonical alternative in Swan |
|---|---|---|---|
| `com.atproto.server.deleteAccount` | `POST` | `404 Not Found` | Loopback management API (`POST /v1/accounts/delete`) or Account Portal (`POST /account/api/lifecycle/delete`). |
| `com.atproto.server.createInviteCode` | `POST` | `404 Not Found` | Not served over public XRPC. Mint invite codes offline with `swan account create-invite`. |
| `com.atproto.server.getAccountInviteCodes` | `GET` | `404 Not Found` | Not served over public XRPC. Inspect invite codes offline with `swan account list-invites`. |
| `com.atproto.server.reserveSigningKey` | `POST` | `404 Not Found` | Loopback management API (`POST /v1/accounts/plc/prepare`) or Account Portal. |
| `com.atproto.identity.updateHandle` | `POST` | `404 Not Found` | Account Portal (`POST /account/api/identity/*`) or Loopback management API. |
| `com.atproto.repo.listMissingBlobs` | `GET` | `404 Not Found` (default) | Served when `swan serve --enable-inbound-migration` is enabled; `404 Not Found` otherwise. |
| `com.atproto.sync.getBlocks` | `GET` | `404 Not Found` | Use `com.atproto.sync.getRepo` for complete CAR exports. |
| `com.atproto.sync.listBlobs` | `GET` | `404 Not Found` | Public sync listBlobs is not served; permissioned space sync provides `com.atproto.space.listBlobs`. |
| `com.atproto.sync.listRepoOps` | `GET` | `404 Not Found` | Public sync listRepoOps is not served; permissioned space sync provides `com.atproto.space.listRepoOps`. |
| `com.atproto.sync.getHostStatus` | `GET` | `404 Not Found` | Use `/health` or `describeServer`. |
| `com.atproto.sync.getBlobLimit` | `GET` | `404 Not Found` | Not implemented. |
| `com.atproto.simplespace.*` | any | `404 Not Found` | Retired October 29; use `com.atproto.space.*`, `com.atproto.memberspace.*` and `com.atproto.managedspace.*`. |

---

## XRPC proxy routing and admission rules

When an inbound request under `/xrpc/**` matches no exact local route, Swan evaluates it through `SwanXRPCProxyRouter` (`Sources/SwanHTTP/SwanXRPCProxyRouting.swift`).

### Routing admission logic

1. **Deny-list check**: Prefixes `com.atproto.space.`, `com.atproto.memberspace.`, `com.atproto.managedspace.`, `com.atproto.personalspace.`, `com.atproto.simplespace.` and `blue.catbird.` and exact NSIDs `app.bsky.actor.getPreferences` and `app.bsky.actor.putPreferences` are always denied with `403/404` and never leave the host.
2. **Proxy header presence (`atproto-proxy`)**:
   - If an `atproto-proxy: <did>#<service-id>` header is present, the NSID must match the proxyable namespace allow-list:
     - Namespaces: `app.bsky.*`, `chat.bsky.*`, `tools.ozone.*`
     - Exact NSIDs: `com.atproto.moderation.createReport`, `com.atproto.label.queryLabels`
   - If the header targets the configured AppView DID and fragment, the request is forwarded directly to the configured endpoint. Otherwise, the destination DID document is resolved via HTTPS.
3. **No proxy header (default route)**:
   - Only requests with the `app.bsky.*` prefix are forwarded to the configured AppView (`appViewDID`). All other namespaces return `404 Not Found`.

---

## Permissioned spaces plane

Swan implements the `permissioned-data-0016-2026-10-29` profile for access-controlled collaborative data spaces. All endpoints are mounted under `/xrpc/`. Space references are `at:space/{spaceDid}/{spaceType}/{skey}` URIs (records in a space: `at:space/{spaceDid}/{spaceType}/{skey}/{authorDid}/{collection}/{rkey}`), not bare DIDs; the spaces alpha form `at://{spaceDid}/space/...` and handle authorities are rejected with `400 InvalidRequest`. A space has exactly one policy, a tagged object whose `$type` is `com.atproto.personalspace.policy`, `com.atproto.memberspace.policy` or `com.atproto.managedspace.policy`. The retired `com.atproto.simplespace.*` routes answer `404 Not Found` and are never proxied.

### Space lifecycle (`com.atproto.space.*`)

#### `com.atproto.space.createSpace`
- **Method**: `POST`
- **Authentication**: Account OAuth DPoP (`manage=create` or the base `atproto` scope).
- **Request Body**: `{ "spaceType": "<NSID>", "skey": "<record key, optional>", "policy": <policy> }`. `spaceType` and `policy` are required. The authenticated account is the authority. An unknown policy `$type` is 400 `UnsupportedPolicy`; a malformed known policy (a non-boolean flag, a `managingApp` that is not a DID with an optional fragment) is 400 `InvalidRequest`.
- **Returns**: `{ "uri": "<space-ref>" }`. Re-creating a live space is 400 `SpaceAlreadyExists`; re-creating a deleted one is a fresh create with the supplied policy.

#### `com.atproto.space.getSpace`
- **Method**: `GET`
- **Authentication**: The authority's own OAuth with `read_self` (or the base `atproto` scope). A space credential is refused; members read a published `com.atproto.space.policy` record instead.
- **Parameters**: `space` (required).
- **Returns**: `{ "uri": "...", "policy": <policy> }`. Any other caller, and an absent or deleted space, is 400 `SpaceNotFound`.

#### `com.atproto.space.updateSpace`
- **Method**: `POST`
- **Authentication**: Space owner (`manage=update`).
- **Request Body**: `{ "space": "<space-ref>", "policy": <policy> }`, both required.
- **Behaviour**: Replaces the policy wholesale; omitted fields take their defaults. Changing the policy `$type` discards the previous policy's state (a memberspace member list). Published `com.atproto.space.policy` and `com.atproto.memberspace.member` records are created, updated or withdrawn in the same transaction.

#### `com.atproto.space.deleteSpace`
- **Method**: `POST`
- **Authentication**: Space owner (`manage=delete`).
- **Request Body**: `{ "space": "<space-ref>" }`. Idempotent.

#### `com.atproto.space.removeWriter`
- **Method**: `POST`
- **Authentication**: Space owner (`manage=update`).
- **Request Body**: `{ "space": "<space-ref>", "did": "<writer DID>" }`. Drops the account from the space's writer set. Idempotent; the account is tracked again after its next authorized write.

#### `com.atproto.space.clearRecords`
- **Method**: `POST`; **Authentication**: the repo's own account (OAuth), with a `delete` grant for every collection being cleared.
- **Request Body**: `{ "space": "<space-ref>", "repo": "<caller DID>" }`. Deletes every record of the caller's repo in the space at a new `rev`; the authority's published `com.atproto.space.policy` and `com.atproto.memberspace.member` records are kept and need no grant. A no-op when there is nothing to delete. Responds `{}`.

#### `com.atproto.space.importRepo`
- **Method**: `POST`, `Content-Type: application/octet-stream`, body up to 64 MiB; **Authentication**: the repo's own account (OAuth), with a `create` grant for every imported collection.
- **Request Body**: a `getRepo` STAR archive whose commit names the caller. The records and the `data` digest are verified, then the repo is replaced at a new `rev`. Importing into the caller's own space before `importSpaceMeta` is 400 `SpaceNotFound`.

#### `com.atproto.space.exportSpaceMeta`
- **Method**: `GET`, `?space=<space-ref>`; **Authentication**: space owner (`read_self`). `NotSpaceOwner` when the space is not the caller's.
- **Response**: an `atproto-space-meta` STAR archive (policy, members, writer set with space revisions).

#### `com.atproto.space.importSpaceMeta`
- **Method**: `POST`, `Content-Type: application/octet-stream`; **Authentication**: space owner (`manage=create` and `manage=update`).
- **Request Body**: an `exportSpaceMeta` archive. Replaces the space's policy, members and writer set. Publishes nothing; the authority's published records arrive with its `importRepo`. `UnsupportedPolicy` for an unknown policy type.

### Memberspace members (`com.atproto.memberspace.*`)

These answer 400 `PolicyMismatch` when the space's policy is not a memberspace policy.

#### `com.atproto.memberspace.putMember`
- **Method**: `POST`; **Authentication**: space owner (`manage=update`).
- **Request Body**: `{ "space", "did", "read", "write" }`, all required; both flags are replaced. `write: false` also drops the account from the writer set.

#### `com.atproto.memberspace.removeMember`
- **Method**: `POST`; **Authentication**: space owner (`manage=update`).
- **Request Body**: `{ "space", "did" }`. Also drops the account from the writer set. Removing the authority itself is 400 `InvalidRequest`.

#### `com.atproto.memberspace.listMembers`
- **Method**: `GET`; **Authentication**: the authority's OAuth with `read_self`. A space credential is not sufficient.
- **Parameters**: `space` (required), `cursor`, `limit` (1–1000; default 100).
- **Returns**: `{ "members": [ { "did", "read", "write" } ], "cursor" }`. Swan lists the authority itself as a read/write member (an intentional divergence recorded in the profile).

### Managedspace (`com.atproto.managedspace.*`)

A managedspace defers every user decision to `managingApp`. On a credential request (read, with the attested `clientId`) and on a write notification (write, without `clientId`) Swan calls the managing app's `com.atproto.managedspace.checkUserAccess` with service auth (`lxm=com.atproto.managedspace.checkUserAccess`, `aud=managingApp`). The endpoint is the named service in the app's DID document, or `#atproto_pds` for a bare DID. Any failure — unresolvable app, transport error, non-200 status, or a body other than `{ "authorized": true }` — denies. No network request is made inside a database transaction and no answer is cached. Without a configured resolver and transport, every non-authority user of a managedspace is refused.

#### `com.atproto.managedspace.checkUserAccess` (served)
- **Method**: `GET`; **Authentication**: service JWT.
- **Parameters**: `space`, `user`, `access` (`read`|`write`), `clientId` (optional; must be omitted for `access=write`).
- **Returns**: `{ "authorized": false }`. Swan does not act as a managing app.

---

### Space delegation and credentials (`com.atproto.space.*`)

#### `com.atproto.space.listSpaces`
- **Method**: `GET`
- **Authentication**: Account Auth.
- **Parameters**: Optional query parameters `spaceType` (space-type NSID filter), `did` (authority DID filter), `limit` (integer, 1–100; default 50), and `cursor` (the previous page's last space reference). An unfiltered listing needs a wildcard space grant; a filtered one needs a grant covering the filter. The pre-October-1 filter name `type` is rejected with 400 `InvalidRequest`.
- **Returns**: JSON object `{ "spaces": [ { "uri": "<space-ref>" } ], "cursor": "<space-ref>" }`.

#### `com.atproto.space.getDelegationToken`
- **Method**: `GET`
- **Authentication**: Account Auth.
- **Parameters**: Query parameter `space` (space reference, required). A covering account OAuth `read` grant is required; `read_self` does not permit delegation.
- **Returns**: JSON object `{ "token": "<delegation-token-jwt>" }`.

#### `com.atproto.space.getSpaceCredential`
- **Method**: `POST`
- **Authentication**: The JSON body supplies any required delegation and client attestation; exchange Authorization and HTTP signature headers are unnecessary. Omitting `delegationToken` selects anonymous public-read policy. A private Space remains hidden as 404 `SpaceNotFound` without an authorized delegation.
- **Request Body**: JSON object `{ "space": "<space-ref>", "credentialKid": "<P-256 did:key>", "delegationToken": "<optional-delegation-jwt>", "clientAttestation": "<optional-attestation-jwt>" }`. `space` and `credentialKid` are required. User-gated policy requires delegation; app-gated policy requires attestation. A supplied delegation is single-use and must bind the exact Space, its issuer and the authority's `#atproto_pds` audience. Ordinary `#atproto` keys sign these JWTs.
- **Returns**: JSON object `{ "credential": "<space-read-credential>" }`; the JWT binds `credentialKid` as `cnf.kid` and has no `aud`. Swan issues 300-second credentials (the protocol ceiling is 3600 s).
- **Errors**: 400 `InvalidRequest` for an invalid binding key or body, 400 `InvalidDelegationToken`, 400 `InvalidClientAttestation`, 400 `SpaceDeleted` after authorized lookup, 404 `SpaceNotFound`, or a policy-specific authorization error.

Present the credential with `Authorization: Atproto-Space-Credential <credential>`, an `Atproto-Space-Audience` header, and a P-256 HTTP message signature from the `cnf.kid` key. Both the signature label and its required `tag` are `atproto-space-credential`; the signature covers exactly `("authorization" "atproto-space-audience")`:

```
Authorization: Atproto-Space-Credential <credential>
Atproto-Space-Audience: <audience DID>
Signature-Input: atproto-space-credential=("authorization" "atproto-space-audience");tag="atproto-space-credential"
Signature: atproto-space-credential=:<base64 64-byte r||s>:
```

The audience is the repo owner's DID for repo reads (`getRecord`, `listRecords`, `listBlobs`, `getBlob`, `getRepo`, `getLatestCommit`, `listRepoOps`) and the authority's bare DID for space-host operations (`listRepos`, `registerNotify`, `unregisterNotify`, `simplespace.getSpace`). This signature binds the credential and audience, so it may be reused for that pair. `alg` is optional (`ecdsa-p256-sha256`); `keyid` is optional and must equal `cnf.kid`. Errors include 401 `BadSpaceSignature`, 401 `BadSpaceAudience`, and 401 `CredentialRevoked`. A revoked credential must be replaced through a still-authorized session. The retired `Atproto-Space` scheme and credential presentations under `Bearer` or `DPoP` are rejected. Credentials provide repository reads; writes require the owner's account OAuth grant.

Credential-authenticated `getRecord`, `getLatestCommit`, `listRepoOps` and `getRepo` also require a fresh response-MAC exchange on every request, page and retry. Resolve the repository author's dedicated `#atproto_kem` P-256 key, encapsulate with a new ephemeral key, and send one Structured Field header:

```
Atproto-Space-Want-Mac: type="atproto-space-repo", ver=1, key_share="did:key:<ephemeral P-256 key>"
Atproto-Space-Mac: type="atproto-space-repo", ver=1, mac=:<base64 32-byte MAC>:
```

The second line is the response header. Use `atproto-space-record` for `getRecord`; the other three endpoints use `atproto-space-repo`. Owner OAuth reads may opt in. Validate the response MAC against the requested repository/Space and returned commit, or the exact record URI and CID; also recompute the record CID from canonical bytes. A nonterminal `listRepoOps` page has no commit or response MAC. Missing, duplicated, malformed or wrong-type request headers return 400 `BadSpaceMac`. Responses vary on `Atproto-Space-Want-Mac` and expose `Atproto-Space-Mac` through CORS. A MAC failure permits one refreshed KEM lookup and retry with a new ephemeral key. JSON commits contain stable `{ver, repo, space, rev, data}` fields; per-reader IKM and embedded signatures are retired. OAuth DPoP nonce rules remain independent.

---

### Space records and repository operations (`com.atproto.space.*`)

#### `com.atproto.space.getRecord`
- **Method**: `GET`
- **Authentication**: Space Credential or owner Account OAuth, when that capability is enabled.
- **Parameters**: Query parameters `space` (required), `repo` (required), `collection` (required), `rkey` (required).
- **Returns**: JSON object `{ "uri": "at://...", "cid": "...", "value": { ... } }`.

#### `com.atproto.space.listRecords`
- **Method**: `GET`
- **Authentication**: Space Credential or owner Account OAuth, when that capability is enabled.
- **Parameters**: Query parameters `space` (required), `repo` (required), `collection` (optional), `limit` (optional), `cursor` (optional), `reverse` (optional), and `excludeValues` (optional boolean).
- **Returns**: JSON object `{ "records": [ ... ], "cursor": "..." }`.

#### `com.atproto.space.createRecord`
- **Method**: `POST`
- **Authentication**: Owner Account OAuth with the matching write grant.
- **Request Body**: JSON object `{ "space": "<space-ref>", "repo": "did:...", "collection": "nsid", "record": { ... } }`.
- **Returns**: JSON object `{ "uri": "at://...", "cid": "...", "commit": { ... } }`.

#### `com.atproto.space.putRecord`
- **Method**: `POST`
- **Authentication**: Owner Account OAuth with the matching write grant.
- **Request Body**: JSON object `{ "space": "<space-ref>", "repo": "did:...", "collection": "nsid", "rkey": "...", "record": { ... } }`.
- **Returns**: JSON object `{ "uri": "at://...", "cid": "...", "commit": { ... } }`.

#### `com.atproto.space.deleteRecord`
- **Method**: `POST`
- **Authentication**: Owner Account OAuth with the matching write grant.
- **Request Body**: JSON object `{ "space": "<space-ref>", "repo": "did:...", "collection": "nsid", "rkey": "..." }`.
- **Returns**: JSON object `{ "commit": { ... } }`.

#### `com.atproto.space.applyWrites`
- **Method**: `POST`
- **Authentication**: Owner Account OAuth with the matching write grant.
- **Request Body**: JSON object `{ "space": "<space-ref>", "repo": "did:...", "writes": [ ... ] }`.
- **Returns**: JSON object `{ "commit": { ... }, "results": [ ... ] }`.

---

### Space blobs, sync, and notifications (`com.atproto.space.*`)

#### `com.atproto.space.getBlob`
- **Method**: `GET`
- **Authentication**: Space Credential or owner Account OAuth, when that capability is enabled.
- **Parameters**: Query parameters `space` (required), `repo` (required), `cid` (required).
- **Returns**: Private blob binary bytes.

#### `com.atproto.space.listBlobs`
- **Method**: `GET`
- **Authentication**: Space Credential or owner Account OAuth, when that capability is enabled.
- **Parameters**: Query parameters `space` (required), `repo` (required), `since` (optional TID), `cursor` (optional), and `limit` (1–1000; default 500).
- **Returns**: JSON object `{ "cids": [ "<cid>" ], "cursor": "..." }`.

#### `com.atproto.space.getLatestCommit`
- **Method**: `GET` (also served under alias `com.atproto.space.getRepoState`)
- **Authentication**: Space Credential or owner Account OAuth, when that capability is enabled.
- **Parameters**: Query parameters `space` (required), `repo` (required).
- **Returns**: JSON object `{ "commit": { "ver": 1, "repo": "<did>", "space": "<space-ref>", "rev": "<tid>", "data": { "$bytes": "<base64 LtHash commitment>" } } }`. The response MAC authenticates these exact commit fields.

#### `com.atproto.space.listRepoOps`
- **Method**: `GET`
- **Authentication**: Space Credential or owner Account OAuth, when that capability is enabled.
- **Parameters**: Query parameters `space` (required), `repo` (required), `since` (optional TID), `cursor` (optional `rev/index`, preferred over `since`), `limit` (1–1000; default 100), and `excludeValues` (boolean; default false).
- **Returns**: JSON object `{ "ops": [ ... ], "commit": { ... }, "cursor": "<rev/index>" }`, with `commit` present only on a terminal page and `cursor` only on a nonterminal page. Operations contain `rev`, `collection`, `rkey`, nullable `cid`/`prev`, and an optional current `value`. An atomic revision can extend a page past its requested limit. Nonterminal pages require eventual authenticated completion before publication.
- **Recovery**: A retained-history gap returns 409 `full_repo_recovery_required` in Swan; recover with a complete `getRepo` snapshot. The oplog is a transport optimization, not retained history.

#### `com.atproto.space.getRepo`
- **Method**: `GET`
- **Authentication**: Space Credential or owner Account OAuth, when that capability is enabled.
- **Parameters**: Query parameters `space` (required) and `repo` (required). `since` and `excludeValues` are rejected.
- **Returns**: Complete STAR archive as `application/octet-stream`. The metadata contains the native commit; its response MAC, canonical framing, strictly bytewise-ordered unique record paths, canonical record bytes and complete LtHash commitment must all verify before replacing visible state. The standard receiver bounds are 256 MiB per archive, 100,000 records, 64 KiB metadata and 1 MiB per record. Public `com.atproto.sync.getRepo` continues to use CAR.

#### `com.atproto.space.listRepos`
- **Method**: `GET`
- **Authentication**: Space Credential, signed for the authority's bare DID.
- **Parameters**: Query parameters `space` (required), `limit` (integer, 1–1000; default 100), `cursor` (optional). The cursor is an exclusive space-revision checkpoint: pass a previous response's `cursor` or a `spaceRev` you have already processed, unchanged. It is a plain string and is not TID-validated. A cursor beginning with `did:` (the form this endpoint returned before October 1, 2026) cannot name a space revision and lists from the start.
- **Returns**: JSON object `{ "repos": [ { "did": "...", "repoRev": "<tid>", "data": { "$bytes": "..." }, "spaceRev": "<tid>" } ], "cursor": "<tid>" }`. Entries are each writer's latest state in ascending `spaceRev` order, so a repo updated while you paginate can appear again; process entries idempotently. A nonempty page always returns its last `spaceRev` as `cursor`, even when the page is short. Continue until an empty page, which omits `cursor`; keep your previous checkpoint in that case.
- **Errors**: 404 `SpaceNotFound`.

#### `com.atproto.space.registerNotify`
- **Method**: `POST`
- **Authentication**: Space Credential signed for the authority, plus `Atproto-Service-Auth` proving the subscriber identity in the default hardened posture. Open interop permits the credential-only upstream form.
- **Request Body**: JSON object `{ "space": "<space-ref>", "service": "<subscriber DID with optional service fragment>" }`. The destination is resolved from the subscriber identity.
- **Returns**: JSON object `{ "expiresAt": "<datetime>" }`. Renew before this expiry.

#### `com.atproto.space.unregisterNotify`
- **Method**: `POST`
- **Authentication**: Space Credential signed for the authority, plus `Atproto-Service-Auth` proving the subscriber identity in the default hardened posture. Open interop permits the credential-only upstream form.
- **Request Body**: JSON object `{ "space": "<space-ref>", "service": "<registered service identifier>" }`.
- **Returns**: 200 OK empty response; withdrawing an absent registration is idempotent.

#### `com.atproto.space.notifyWrite`
- **Method**: `POST`
- **Authentication**: Service auth (`Authorization: Bearer <service-jwt>`) from the writer: `iss` = `repo`, `lxm` = `com.atproto.space.notifyWrite`, `aud` = `<authority>#atproto_pds` or the bare authority DID. By default the JWT must also carry a `req` claim binding the body; under `--enable-spaces-open-interop` an unbound upstream token is accepted once (at most 60 s lifetime, single-use `jti`).
- **Request Body**: JSON object `{ "space": "<space-ref>", "repo": "<did>", "repoRev": "<tid>", "data": { "$bytes": "<sha256 of the LtHash state>" } }`. Only the space host assigns space revisions, so a repo host never sends `spaceRev`.
- **Behavior**: The writer must be allowed by the space's write policy. A `repoRev` equal to or older than the one already recorded for that repo is ignored (an equal one with a different `data` is refused as equivocation). An accepted update records the writer's state and allocates the next `spaceRev` (a TID, strictly increasing across all writers in the space) in one transaction, and queues a forward to each registered service: `{ space, repo, repoRev, data, spaceRev, prevSpaceRev }`, signed by the authority for the registered service identifier, with `prevSpaceRev` omitted on the space's first update. Forwards are retried with backoff; subscribers that see a `prevSpaceRev` gap recover with `listRepos`.
- **Returns**: 200 OK empty response.
- **Errors**: 400 `FutureRev` (`repoRev` more than 5 minutes ahead of the server clock), 404 `SpaceNotFound` (unknown or deleted space, or an authority this server does not host), 401 (authentication, writer not permitted, or equivocation).
- **Sending**: After each local write to a space, Swan's outbox notifies the space's authority automatically, without registration, and retries until the receiver accepts or permanently refuses (4xx other than retryable 408 and 429). The body carries the repo's latest state. With `--enable-spaces-open-interop`, the destination is the authority's exact `#atproto_pds` HTTPS endpoint and the audience is `<authority>#atproto_pds`. The retired space-host fragment is not a fallback.

#### `com.atproto.space.notifySpaceDeleted`
- **Method**: `POST`
- **Authentication**: Authority-signed service JWT with `iss` equal to the Space authority, `aud` naming a configured recipient service/account, and `lxm` equal to this method. A matching body-digest claim is required by default; open interop permits short-lived unbound tokens with durable single-use event identity.
- **Request Body**: JSON object `{ "space": "<space-ref>" }`.
- **Returns**: 200 OK empty response.

#### `com.atproto.space.notifyCredentialRevoked`
- **Method**: `POST`
- **Authentication**: Service auth (`Authorization: Bearer <service-jwt>`) with `iss` = the space authority, `aud` = the bare DID of an account Swan stores, and `lxm` = `com.atproto.space.notifyCredentialRevoked`. By default the JWT must also carry a `req` claim binding the body; under `--enable-spaces-open-interop` an unbound upstream token is accepted once (at most 60 s lifetime, single-use `jti`).
- **Request Body**: JSON object `{ "space": "<space-ref>", "credentials": ["<jti>", ...] }` with 1 to 100 nonempty JWT IDs (not JWTs).
- **Returns**: 200 OK empty response. Recording is idempotent. Each `(space, jti)` is retained for 3905 s from receipt (the 3600 s lifetime ceiling plus 5 s of `iat` lead and up to 300 s of expiry skew), and a presentation of a matching credential is refused with 401 `CredentialRevoked`.

---

## OAuth 2.1 and authorization server endpoints

Swan acts as an OAuth 2.1 Authorization Server and Protected Resource Server. Every response to a DPoP proof-bearing request on `/oauth/par`, `/oauth/token`, `/oauth/revoke`, and authenticated OAuth `/xrpc/*` routes emits a current `DPoP-Nonce` header (exposed via `Access-Control-Expose-Headers`) in addition to `use_dpop_nonce` challenge responses.

| Path | Method | Standard | Description |
|---|---|---|---|
| `/.well-known/did.json` | `GET` | W3C DID Core | Publishes service DID document (`did:web:<host>`, service entry `#atproto_pds`). |
| `/.well-known/oauth-protected-resource` | `GET` | RFC 8414 | Resource server metadata declaring issuer, resource URI, and supported scopes. |
| `/.well-known/oauth-authorization-server` | `GET` | RFC 8414 | Authorization server metadata (endpoints, response types, DPoP signing algorithms). |
| `/oauth/par` | `POST` | RFC 9126 (PAR) | Pushed Authorization Request endpoint. Requires `DPoP` header. Returns `{"request_uri": "urn:ietf:params:oauth:request_uri:...", "expires_in": 300}`. |
| `/oauth/authorize` | `GET` | OAuth 2.1 | Renders the browser authentication and authorization challenge UI. |
| `/oauth/authorize` | `POST` | OAuth 2.1 | Consumes primary account credentials submitted via browser. |
| `/oauth/authorize/mfa` | `POST` | FIDO2 / TOTP | Consumes MFA response (TOTP or WebAuthn assertion) during OAuth flow. |
| `/oauth/authorize/consent` | `POST` | OAuth 2.1 | Submits user consent decision (`approve` or `deny`) for requested scopes. |
| `/oauth/token` | `POST` | OAuth 2.1 / DPoP | Exchanges authorization code or refresh token for sender-constrained DPoP access tokens. |
| `/oauth/revoke` | `POST` | RFC 7009 | Revokes an access token or refresh token. |
| `/health` | `GET` | Health Check | Returns plain text `OK` when the HTTP listener is operational. |

---

## Account portal REST API

The account portal backend is mounted under `/account/api/`. Browser clients must maintain an authenticated cookie (`__Host-swan-session` or pre-auth session) and transmit the corresponding anti-CSRF token in the `X-Swan-CSRF` header on all mutating requests (`POST`, `DELETE`).

### Bootstrap and authentication

- `GET /account/api/signup/policy`: Returns current registration mode (`{"policy": "closed" | "inviteRequired" | "openProtected"}`).
- `GET /account/api/bootstrap`: Issues a pre-auth session cookie and CSRF token for unauthenticated portal pages.
- `POST /account/api/login`: Submits `handle` and `password`. Returns authenticated session or factor challenge.
- `POST /account/api/login/factor-challenge`: Requests WebAuthn or TOTP challenge options.
- `POST /account/api/login/factor`: Completes login using WebAuthn assertion or TOTP code.
- `POST /account/api/signup/email/request`: Requests email confirmation code during portal registration.
- `POST /account/api/signup/authorize`: Validates registration tokens and challenge solutions.
- `POST /account/api/signup`: Creates account, provisions repository, and issues session cookie.
- `POST /account/api/logout`: Revokes active browser session and clears session cookies.

### Account snapshots and projections

- `GET /account/api/portal`: Returns full sanitized account snapshot (DID, handle, email, sessions, MFA factors, app passwords, connected apps).
- `GET /account/api/session`, `/sessions`, `/profile`, `/identity`, `/app-passwords`, `/scope-presets`, `/factors`, `/connected-apps`, `/export`, `/migration`: Section-specific projections of account state.

### Multi-factor authentication and security factors

- `POST /account/api/factors/totp`: Generates TOTP secret key and QR code URI for enrollment.
- `POST /account/api/factors/totp/verify`: Submits TOTP code to confirm enrollment.
- `DELETE /account/api/factors/totp`: Removes enrolled TOTP factor.
- `POST /account/api/factors/passkeys/options`: Generates WebAuthn registration options.
- `POST /account/api/factors/passkeys`: Completes WebAuthn passkey enrollment with signed attestation.
- `DELETE /account/api/factors/passkeys` and `DELETE /account/api/factors/passkeys/*`: Deletes an enrolled passkey.
- `POST /account/api/factors/recovery-codes/rotate`: Rotates emergency backup recovery codes (requires step-up receipt).
- `POST /account/api/step-up` and `POST /account/api/step-up/password`: Initiates re-authentication step-up for high-risk actions.

### App passwords and connected apps

- `POST /account/api/app-passwords`: Creates a scoped app password (returns plaintext once).
- `DELETE /account/api/app-passwords` and `DELETE /account/api/app-passwords/*`: Revokes app passwords.
- `DELETE /account/api/connected-apps`: Revokes authorized third-party OAuth client grants.
- `DELETE /account/api/sessions` and `DELETE /account/api/sessions/*`: Revokes specific browser sessions.
- `POST /account/api/sessions/revoke-others`: Revokes all sessions except the caller's current session.

### `did:web` identity binding endpoints

- `GET /.well-known/swan/did-web-claim/*`: Public endpoint serving the unauthenticated cryptographic claim nonce for external domain verification.
- `POST /account/api/identity/reserve`: Reserves a `did:web` signing key and claim nonce.
- `POST /account/api/identity/claim`: Validates claim nonce on external domain and binds `did:web`.
- `POST /account/api/identity/rotate`: Rotates `did:web` signing key.
- `POST /account/api/identity/remove`: Removes `did:web` binding.
- `POST /account/api/identity/reverify`: Re-validates DID document against the external host.
- `POST /account/api/identity/admission`: Configures write and token admission policy for the identity.

### Data export and erasure

- `POST /account/api/export/request`: Requests generation of a portable CAR and blob archive.
- `POST /account/api/migration/request`: Initiates account migration export package.
- `POST /account/api/lifecycle/delete`: Submits permanent account deletion and erasure request.

---

## Loopback management REST API

The management server runs on a dedicated HTTP listener bound strictly to `127.0.0.1` (default port `3001`). All requests require the `Authorization: Bearer <operator-secret>` header.

### `GET /v1/accounts`
- **Method**: `GET`
- **Authentication**: Operator secret bearer token.
- **Parameters**: Query parameter `did` (DID string) or `handle` (handle string).
- **Returns**: JSON object containing account record metadata: `did`, `handle`, `email`, `lifecycleStatus` (`active`, `deactivated`, `tombstoned`), `factorsCount`, `activeSessionsCount`, `keyIDs`, and creation timestamp.

### `POST /v1/accounts/deactivate`
- **Method**: `POST`
- **Authentication**: Operator secret bearer token.
- **Request Body**: JSON object `{ "did": "did:..." }`.
- **Returns**: JSON object with updated account view showing `lifecycleStatus: "deactivated"`. Suspends login, firehose emission, and write mutations.

### `POST /v1/accounts/reactivate`
- **Method**: `POST`
- **Authentication**: Operator secret bearer token.
- **Request Body**: JSON object `{ "did": "did:..." }`.
- **Returns**: JSON object with updated account view showing `lifecycleStatus: "active"`. Restores full account operations.

### `POST /v1/accounts/delete`
- **Method**: `POST`
- **Authentication**: Operator secret bearer token.
- **Request Body**: JSON object `{ "did": "did:...", "tombstoneReason": "<reason>", "exportReference": "<ref-optional>" }`.
- **Returns**: JSON object with tombstone confirmation. Executes irreversible erasure of account database `<did>.sqlite`, purges control records, and emits PLC tombstone operation.

### `POST /v1/accounts/plc/prepare`
- **Method**: `POST`
- **Authentication**: Operator secret bearer token.
- **Request Body**: JSON object `{ "handle": "user.example.com", "signingKey": "did:key:..." }`.
- **Returns**: JSON object containing unsigned PLC genesis operation and generated rotation credentials.

### `POST /v1/accounts/plc/activate`
- **Method**: `POST`
- **Authentication**: Operator secret bearer token.
- **Request Body**: JSON object `{ "did": "did:plc:...", "handleProof": "<proof>" }`.
- **Returns**: JSON object confirming PLC activation and directory publication.

### `POST /v1/firehose/sync`
- **Method**: `POST`
- **Authentication**: Operator secret bearer token.
- **Request Body**: JSON object `{ "did": "did:..." }`.
- **Returns**: JSON object confirming immediate firehose sequencer synchronization for the account.
