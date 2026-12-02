import Crypto
import Foundation
import HTTPTypes
import Hummingbird
import NIOConcurrencyHelpers
import NIOCore
import Petrel
import PetrelCrypto
import PetrelPLC
import PetrelRepo
import SwanAccounts
import SwanCore
import SwanOAuth
import SwanSQLite
import SwanStorage

/// Bridges Hummingbird's async request body into PetrelRepo's streaming
/// `PublicRepositoryCARByteSource` while enforcing an absolute byte ceiling
/// even when `Content-Length` is absent.
///
/// `PublicRepositoryCAR.parseIncrementally` consumes one chunk at a time
/// sequentially; `inFlight` enforces single-consumer access at runtime.
private final class RequestBodyCARByteSource: PublicRepositoryCARByteSource, @unchecked Sendable {
    private let inFlight = NIOLockedValueBox(false)
    private var iterator: RequestBody.AsyncIterator
    private var buffered = Data()
    private var totalRead = 0
    private let maximumBytes: Int
    private var finished = false

    init(body: RequestBody, maximumBytes: Int) {
        self.iterator = body.makeAsyncIterator()
        self.maximumBytes = maximumBytes
    }

    func read(maximumBytes requestMaximum: Int) async throws -> Data? {
        guard requestMaximum > 0 else { return Data() }
        let acquired = inFlight.withLockedValue { active -> Bool in
            if active { return false }
            active = true
            return true
        }
        guard acquired else {
            throw PublicRepositoryCARError.malformedFrame
        }
        defer {
            inFlight.withLockedValue { $0 = false }
        }
        while buffered.isEmpty && !finished {
            try Task.checkCancellation()
            guard let next = try await iterator.next() else {
                finished = true
                break
            }
            var buffer = next
            let count = buffer.readableBytes
            guard count > 0, let bytes = buffer.readBytes(length: count) else {
                continue
            }
            guard count <= maximumBytes - totalRead else {
                throw PublicRepositoryCARError.byteLimitExceeded
            }
            totalRead += count
            buffered.append(contentsOf: bytes)
        }
        if buffered.isEmpty {
            return nil
        }
        if buffered.count <= requestMaximum {
            let result = buffered
            buffered.removeAll(keepingCapacity: true)
            return result
        }
        let chunk = Data(buffered.prefix(requestMaximum))
        buffered.removeFirst(requestMaximum)
        return chunk
    }
}

/// Complete inbound AT Protocol account-migration server supporting PDS MOOver
/// (`pdsmoover.com/moover`, including Spaces beta) while preserving Swan's
/// strict invite-gating, cryptographic service-auth verification, deactivated
/// account isolation, and PLC audit verification invariants.
public struct SwanInboundMigrationXRPCServer: Sendable {
    public static let maximumCreateAccountJSONBytes = 16 * 1_024
    public static let maximumSubmitPLCOperationJSONBytes = 64 * 1_024
    public static let maximumPasswordBytes = 256

    public static let methodNSIDs: Set<String> = [
        "com.atproto.server.createAccount",
        "com.atproto.server.checkAccountStatus",
        "com.atproto.server.activateAccount",
        "com.atproto.repo.importRepo",
        "com.atproto.repo.listMissingBlobs",
        "com.atproto.identity.getRecommendedDidCredentials",
        "com.atproto.identity.submitPlcOperation",
    ]

    public let serviceDID: String
    public let publicURL: URL
    public let availableUserDomains: [String]
    public let dataDirectory: URL
    public let controlStore: SQLiteControlDatabase
    public let accountDirectory: SQLitePreMigratedAccountDirectory
    public let keyStore: any AccountKeyStore
    public let keyProvisioner: AccountKeyProvisioner
    public let passwordHasher: any PasswordHasher
    public let sessions: DurableLegacySessionService
    public let inviteService: SignupInviteService
    public let plcClient: any PLCClient
    private let customHandleVerifier: (any PLCHandleVerifying)?
    public let didWebFetcher: (any SwanDidWebDocumentFetching)?
    public let lifecycleEmitter: (any PublicLifecycleEventEmitting)?
    public let loginClientIdentityPolicy: SwanLoginClientIdentityPolicy
    public let inviteRateAdmission: SignupInviteRateAdmission
    public let serviceAuthVerifier: InboundMigrationServiceAuthVerifier
    public let importLimits: PublicRepositoryLimits
    public let oauthAuthorizer: SwanOAuthResourceAuthorizer?

    public init(
        serviceDID: String,
        publicURL: URL,
        availableUserDomains: [String],
        dataDirectory: URL,
        controlStore: SQLiteControlDatabase,
        accountDirectory: SQLitePreMigratedAccountDirectory,
        keyStore: any AccountKeyStore,
        keyProvisioner: AccountKeyProvisioner,
        passwordHasher: any PasswordHasher,
        sessions: DurableLegacySessionService,
        inviteService: SignupInviteService,
        plcClient: any PLCClient,
        customHandleVerifier: (any PLCHandleVerifying)? = nil,
        didWebFetcher: (any SwanDidWebDocumentFetching)? = nil,
        lifecycleEmitter: (any PublicLifecycleEventEmitting)? = nil,
        loginClientIdentityPolicy: SwanLoginClientIdentityPolicy = .direct,
        inviteRateAdmission: SignupInviteRateAdmission? = nil,
        importLimits: PublicRepositoryLimits = .standard,
        oauthAuthorizer: SwanOAuthResourceAuthorizer? = nil
    ) throws {
        self.serviceDID = serviceDID
        self.publicURL = publicURL
        self.availableUserDomains = availableUserDomains
        self.dataDirectory = dataDirectory
        self.controlStore = controlStore
        self.accountDirectory = accountDirectory
        self.keyStore = keyStore
        self.keyProvisioner = keyProvisioner
        self.passwordHasher = passwordHasher
        self.sessions = sessions
        self.inviteService = inviteService
        self.plcClient = plcClient
        self.customHandleVerifier = customHandleVerifier
        self.didWebFetcher = didWebFetcher
        self.lifecycleEmitter = lifecycleEmitter
        self.loginClientIdentityPolicy = loginClientIdentityPolicy
        self.inviteRateAdmission = try inviteRateAdmission ?? SignupInviteRateAdmission()
        self.serviceAuthVerifier = InboundMigrationServiceAuthVerifier(
            expectedAudience: serviceDID,
            plcClient: plcClient,
            didWebFetcher: didWebFetcher,
            replayStore: controlStore
        )
        self.importLimits = importLimits
        self.oauthAuthorizer = oauthAuthorizer
    }

    /// Registers the exact migration routes ahead of `registerUnknownPublicEndpointGuards`.
    /// Note: `com.atproto.server.createAccount` is registered by `SwanHTTPServer`
    /// so it can cleanly dispatch between inbound migration (`did` + Bearer)
    /// and existing portal signup (`accountLifecycleXRPC`).
    func register(
        on router: Router<SwanHTTPRequestContext>,
        requestBodyAdmission: SwanRequestBodyAdmissionConfiguration
    ) {
        router.get("/xrpc/com.atproto.server.checkAccountStatus") { request, context async -> Response in
            await checkAccountStatus(request, context: context)
        }
        router.post("/xrpc/com.atproto.server.activateAccount") { request, context async -> Response in
            await activateAccount(request, context: context, requestBodyAdmission: requestBodyAdmission)
        }
        router.post("/xrpc/com.atproto.repo.importRepo") { request, context async -> Response in
            await importRepo(request, context: context)
        }
        router.get("/xrpc/com.atproto.repo.listMissingBlobs") { request, context async -> Response in
            await listMissingBlobs(request, context: context)
        }
        router.get("/xrpc/com.atproto.identity.getRecommendedDidCredentials") { request, context async -> Response in
            await getRecommendedDidCredentials(request, context: context)
        }
        router.post("/xrpc/com.atproto.identity.submitPlcOperation") { request, context async -> Response in
            await submitPlcOperation(request, context: context, requestBodyAdmission: requestBodyAdmission)
        }
    }

    // MARK: - com.atproto.server.createAccount (inbound migration)

    func createAccount(
        _ request: Request,
        context: SwanHTTPRequestContext,
        precollectedBody: Data? = nil,
        requestBodyAdmission: SwanRequestBodyAdmissionConfiguration
    ) async -> Response {
        let now = Date()
        do {
            guard request.uri.query?.isEmpty ?? true else {
                return xrpcError(.badRequest, error: "InvalidRequest", message: "Unexpected query parameters")
            }
            guard let serviceJWT = extractBearerToken(from: request) else {
                return xrpcError(.unauthorized, error: "AuthenticationRequired", message: "Missing service authorization token")
            }

            let rawBody: Data
            if let precollectedBody {
                rawBody = precollectedBody
            } else {
                rawBody = try await collectJSONBody(
                    request,
                    context: context,
                    maximumBytes: Self.maximumCreateAccountJSONBytes,
                    requestBodyAdmission: requestBodyAdmission
                )
            }
            guard let input = try? JSONDecoder().decode(InboundCreateAccountInput.self, from: rawBody) else {
                return xrpcError(.badRequest, error: "InvalidRequest", message: "Malformed createAccount request body")
            }
            guard input.plcOp == nil else {
                return xrpcError(.badRequest, error: "InvalidRequest", message: "Unsupported input: plcOp")
            }
            guard let rawDID = input.did?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !rawDID.isEmpty,
                  let did = try? AccountIdentifiers.validateDID(rawDID),
                  did.hasPrefix("did:plc:") else {
                return xrpcError(.badRequest, error: "InvalidRequest", message: "Inbound migration requires a valid existing did:plc DID")
            }

            // Rate-limit inbound createAccount attempts per client IP before
            // doing remote DID resolution or Argon2id password hashing.
            let clientIP = (try? loginClientIdentityPolicy.clientIPAddress(
                directPeer: context.remoteAddress?.ipAddress,
                headers: request.headers
            )) ?? "unknown"
            let peerBucket = Data(SHA256.hash(data: Data("swan.inbound-migration.peer.v1\0\(clientIP)".utf8)))
            let allowed = (try? await inviteRateAdmission.permits(bucket: peerBucket, now: now)) ?? false
            guard allowed else {
                return xrpcError(.tooManyRequests, error: "RateLimitExceeded", message: "Too many migration attempts")
            }

            // 1. Cryptographically verify the service-auth JWT FIRST so no
            //    unauthenticated caller can probe DID existence, handle
            //    availability, or invite codes.
            do {
                _ = try await serviceAuthVerifier.verifyCreateAccountToken(
                    serviceJWT,
                    expectedDID: did,
                    now: now
                )
            } catch let error as InboundMigrationServiceAuthError {
                switch error {
                case .unresolvableDID:
                    return xrpcError(.badRequest, error: "UnresolvableDid", message: "Unable to resolve DID verification key")
                case .unavailable:
                    return xrpcError(.serviceUnavailable, error: "TemporarilyUnavailable", message: "Identity verification is temporarily unavailable")
                case .expiredToken:
                    return xrpcError(.unauthorized, error: "ExpiredToken", message: "Service authorization token has expired")
                case .invalidToken, .audienceMismatch, .methodMismatch, .issuerMismatch, .replayedToken:
                    return xrpcError(.unauthorized, error: "AuthenticationRequired", message: "Invalid service authorization token")
                }
            }

            // 2. Validate handle, email, password, and required invite code.
            let rawHandle = input.handle.trimmingCharacters(in: .whitespacesAndNewlines)
            guard let canonicalHandle = try? AccountIdentifiers.canonicalHandle(rawHandle) else {
                return xrpcError(.badRequest, error: "InvalidHandle", message: "Invalid handle")
            }
            if !validateInboundHandle(canonicalHandle) {
                return xrpcError(.badRequest, error: "UnsupportedDomain", message: "Unsupported handle domain")
            }

            guard let rawEmail = input.email?.trimmingCharacters(in: .whitespacesAndNewlines),
                  let email = try? AccountEmailAddress(rawEmail) else {
                return xrpcError(.badRequest, error: "InvalidRequest", message: "A valid email address is required")
            }

            guard let password = input.password,
                  !password.isEmpty,
                  password.utf8.count <= Self.maximumPasswordBytes else {
                return xrpcError(.badRequest, error: "InvalidPassword", message: "Password is missing or exceeds maximum length")
            }

            guard let rawInvite = input.inviteCode?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !rawInvite.isEmpty,
                  let inviteDigest = try? inviteService.digest(code: rawInvite) else {
                return xrpcError(.badRequest, error: "InvalidInviteCode", message: "A valid invite code is required")
            }

            // 3. Pre-check DID, handle, and invite before writing key envelopes
            //    or creating a per-account SQLite file. The atomic control
            //    transaction below re-verifies every constraint under a write lock.
            if (try await controlStore.account(did: did)) != nil {
                return xrpcError(.badRequest, error: "AlreadyExists", message: "Account already exists")
            }
            if (try await controlStore.account(canonicalHandle: canonicalHandle)) != nil {
                return xrpcError(.badRequest, error: "HandleNotAvailable", message: "Handle already taken")
            }
            let inviteAvailable = try await controlStore.hasAvailableSignupInvite(
                digest: inviteDigest,
                now: now
            )
            guard inviteAvailable else {
                return xrpcError(.badRequest, error: "InvalidInviteCode", message: "Invite code is invalid, expired, or already used")
            }

            // 4. Provision generation-1 signing + rotation + KEM keys.
            let provisionedKeys = try await keyProvisioner.provisionInitial(accountDID: did)
            let signingRaw = try await keyStore.key(for: provisionedKeys.signingReference)
            let signingKey = try P256.Signing.PrivateKey(rawRepresentation: signingRaw)
            let signingControlRef = try AccountControlKeyReference(
                purpose: .signing,
                generation: provisionedKeys.signingReference.generation
            )
            let rotationControlRef = try AccountControlKeyReference(
                purpose: .rotation,
                generation: provisionedKeys.rotationReference.generation
            )

            // 5. Create per-account SQLite database with a signed empty initial
            //    public repository under Swan's newly provisioned signing key.
            let accountDB = try await SQLiteAccountDatabase(
                dataDirectory: dataDirectory,
                did: did
            )
            let genesisCommitCID: String
            do {
                if let existingGenesis = try await accountDB.loadPublicRepositoryGenesis(
                    did: did,
                    signingPublicKey: signingKey.publicKey
                ) {
                    genesisCommitCID = existingGenesis.genesis.commitCID.string
                } else {
                    let initialRevision = await TIDGenerator.next()
                    let emptyGenesis = try PublicRepositoryGenesisCodec.create(
                        did: did,
                        revision: initialRevision,
                        signingKey: signingKey
                    )
                    let installed = try await accountDB.installPublicRepositoryGenesis(
                        emptyGenesis,
                        signingPublicKey: signingKey.publicKey,
                        installedAt: now
                    )
                    genesisCommitCID = installed.persisted.genesis.commitCID.string
                }
            } catch {
                try? await accountDB.close()
                throw error
            }

            // 6. Hash password & atomically create the deactivated account row,
            //    email binding, and invite redemption in `control.sqlite`.
            let passwordVerifier = try passwordHasher.hash(password)
            let accountRegistration = try AccountControlRegistration(
                did: did,
                canonicalHandle: canonicalHandle,
                passwordVerifier: passwordVerifier,
                signingKey: signingControlRef,
                rotationKey: rotationControlRef,
                publicGenesisCommitCID: genesisCommitCID,
                createdAt: now
            )
            let migrationInput = try InboundMigrationAccountRegistration(
                registration: accountRegistration,
                email: email,
                inviteDigest: inviteDigest
            )
            let createdAccount: AccountControlAccount
            do {
                createdAccount = try await controlStore.createMigratingAccount(migrationInput, now: now)
            } catch let error as InboundMigrationControlError {
                try? await accountDB.close()
                switch error {
                case .duplicateDID:
                    return xrpcError(.badRequest, error: "AlreadyExists", message: "Account already exists")
                case .duplicateHandle:
                    return xrpcError(.badRequest, error: "HandleNotAvailable", message: "Handle already taken")
                case .duplicateEmail:
                    return xrpcError(.badRequest, error: "InvalidRequest", message: "Email already taken")
                case .invalidInviteCode:
                    return xrpcError(.badRequest, error: "InvalidInviteCode", message: "Invite code is invalid, expired, or already used")
                case .invalidInput:
                    return xrpcError(.badRequest, error: "InvalidRequest", message: "Invalid account registration input")
                case .unavailable:
                    return xrpcError(.serviceUnavailable, error: "TemporarilyUnavailable", message: "Account creation is temporarily unavailable")
                }
            } catch {
                try? await accountDB.close()
                throw error
            }

            // 7. Register the deactivated DB in the isolated `migratingDatabases`
            //    map and issue a full-access legacy session for Step 4 calls.
            try await accountDirectory.registerMigratingAccount(
                did: createdAccount.did,
                database: accountDB
            )
            let tokens = try await sessions.issueForMigration(
                did: createdAccount.did,
                now: now
            )
            return jsonResponseWithStatus(
                .ok,
                body: InboundCreateAccountOutput(
                    accessJwt: tokens.accessJWT,
                    refreshJwt: tokens.refreshJWT,
                    handle: createdAccount.canonicalHandle,
                    did: createdAccount.did
                )
            )
        } catch let failure as SwanRequestBodyCollectionFailure {
            return bodyCollectionErrorResponse(failure)
        } catch {
            return xrpcError(.serviceUnavailable, error: "TemporarilyUnavailable", message: "Inbound account creation is temporarily unavailable")
        }
    }

    // MARK: - com.atproto.server.checkAccountStatus

    private func checkAccountStatus(
        _ request: Request,
        context _: SwanHTTPRequestContext
    ) async -> Response {
        do {
            guard request.uri.query?.isEmpty ?? true else {
                return xrpcError(.badRequest, error: "InvalidRequest", message: "Unexpected query parameters")
            }
            let principal = try await authorizeMigrationRequest(
                request,
                method: "GET",
                path: "/xrpc/com.atproto.server.checkAccountStatus",
                requireFullAccess: false
            )
            guard let account = try await controlStore.account(did: principal.did),
                  let database = try await accountDirectory.migrationAccountDatabase(did: principal.did) else {
                return xrpcError(.badRequest, error: "AccountNotFound", message: "Account not found")
            }
            let stats = try await database.publicRepositoryMigrationStats()
            let validDid = await isLiveDIDDocumentValidForSwan(account: account)
            return jsonResponseWithStatus(
                .ok,
                body: CheckAccountStatusOutput(
                    activated: account.status == .active,
                    validDid: validDid,
                    repoCommit: stats.commitCID.string,
                    repoRev: stats.revision,
                    repoBlocks: stats.blockCount,
                    indexedRecords: stats.indexedRecordCount,
                    privateStateValues: 0,
                    expectedBlobs: stats.expectedBlobCount,
                    importedBlobs: stats.importedBlobCount
                )
            )
        } catch let failure as MigrationAuthFailure {
            return migrationAuthFailureResponse(failure)
        } catch {
            return xrpcError(.serviceUnavailable, error: "TemporarilyUnavailable", message: "Account status is temporarily unavailable")
        }
    }

    // MARK: - com.atproto.repo.importRepo

    private func importRepo(
        _ request: Request,
        context _: SwanHTTPRequestContext
    ) async -> Response {
        do {
            guard request.uri.query?.isEmpty ?? true else {
                return xrpcError(.badRequest, error: "InvalidRequest", message: "Unexpected query parameters")
            }
            let principal = try await authorizeMigrationRequest(
                request,
                method: "POST",
                path: "/xrpc/com.atproto.repo.importRepo",
                requireFullAccess: true
            )
            let contentTypes = request.headers[values: .contentType]
            guard contentTypes.count == 1,
                  contentTypes[0]
                    .split(separator: ";", maxSplits: 1)
                    .first?
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                    .lowercased() == "application/vnd.ipld.car" else {
                return xrpcError(.badRequest, error: "InvalidRequest", message: "Content-Type must be application/vnd.ipld.car")
            }
            let lengths = request.headers[values: .contentLength]
            guard lengths.count <= 1 else {
                return xrpcError(.badRequest, error: "InvalidRequest", message: "Duplicate Content-Length header")
            }
            if let rawLength = lengths.first {
                guard let parsedLength = Int(rawLength),
                      parsedLength > 0,
                      parsedLength <= importLimits.maximumCARBytes else {
                    return xrpcError(.badRequest, error: "InvalidRequest", message: "Invalid or oversized CAR Content-Length")
                }
            }

            guard let account = try await controlStore.account(did: principal.did),
                  let signingKeyRef = account.signingKey,
                  let database = try await accountDirectory.migrationAccountDatabase(did: principal.did) else {
                return xrpcError(.badRequest, error: "AccountNotFound", message: "Account repository is unavailable")
            }
            let signingKey = try await loadSigningPrivateKey(
                accountDID: principal.did,
                generation: signingKeyRef.generation
            )
            let source = RequestBodyCARByteSource(
                body: request.body,
                maximumBytes: importLimits.maximumCARBytes
            )
            let installedState = try await database.installInboundMigratedRepository(
                from: source,
                signingKey: signingKey,
                limits: importLimits,
                now: Date()
            )
            // When importing into an already-active account, refresh the live
            // public read generation AND publish a durable `#sync` head event
            // so firehose subscribers learn about the replacement commit/rev
            // before any subsequent normal commit references it.
            let postImportAccount = try await controlStore.account(did: principal.did)
            if postImportAccount?.status == .active {
                await accountDirectory.refreshPublicReadGenerationAfterMigration(did: principal.did)
                if let lifecycleEmitter {
                    let requestUUID = "import-repo:\(installedState.revision):\(installedState.commitCID.string)"
                    try await lifecycleEmitter.emitManualSync(
                        did: principal.did,
                        requestUUID: requestUUID,
                        now: Date()
                    )
                }
            }
            return Response(status: .ok, headers: [.cacheControl: "no-store"])
        } catch let failure as MigrationAuthFailure {
            return migrationAuthFailureResponse(failure)
        } catch let error as InboundMigrationRepositoryImportError {
            switch error {
            case .invalidCAR, .didMismatch:
                return xrpcError(.badRequest, error: "InvalidRequest", message: "Invalid repository CAR archive")
            case .concurrentHeadChange:
                return xrpcError(.conflict, error: "InvalidSwap", message: "Repository head changed concurrently during import")
            case .resourceLimitExceeded:
                return xrpcError(.contentTooLarge, error: "PayloadTooLarge", message: "Repository CAR exceeds import limits")
            case .repositoryNotInstalled, .signingFailed, .storageFailure:
                return xrpcError(.serviceUnavailable, error: "TemporarilyUnavailable", message: "Repository import is temporarily unavailable")
            }
        } catch {
            return xrpcError(.serviceUnavailable, error: "TemporarilyUnavailable", message: "Repository import is temporarily unavailable")
        }
    }

    // MARK: - com.atproto.repo.listMissingBlobs

    private func listMissingBlobs(
        _ request: Request,
        context _: SwanHTTPRequestContext
    ) async -> Response {
        do {
            let principal = try await authorizeMigrationRequest(
                request,
                method: "GET",
                path: "/xrpc/com.atproto.repo.listMissingBlobs",
                requireFullAccess: false
            )
            let params = try parseListMissingBlobsQuery(request)
            guard let database = try await accountDirectory.migrationAccountDatabase(did: principal.did) else {
                return xrpcError(.badRequest, error: "AccountNotFound", message: "Account repository is unavailable")
            }
            let missing = try await database.listMissingPublicBlobs(
                limit: params.limit,
                cursor: params.cursor
            )
            let nextCursor = missing.count == params.limit ? missing.last?.cid : nil
            return jsonResponseWithStatus(
                .ok,
                body: ListMissingBlobsOutput(
                    cursor: nextCursor,
                    blobs: missing.map { ListMissingBlobsOutput.RecordBlob(cid: $0.cid, recordUri: $0.recordURI) }
                )
            )
        } catch let failure as MigrationAuthFailure {
            return migrationAuthFailureResponse(failure)
        } catch let error as MigrationQueryError {
            return xrpcError(.badRequest, error: "InvalidRequest", message: error.message)
        } catch {
            return xrpcError(.serviceUnavailable, error: "TemporarilyUnavailable", message: "Missing blob lookup is temporarily unavailable")
        }
    }

    // MARK: - com.atproto.identity.getRecommendedDidCredentials

    private func getRecommendedDidCredentials(
        _ request: Request,
        context _: SwanHTTPRequestContext
    ) async -> Response {
        do {
            guard request.uri.query?.isEmpty ?? true else {
                return xrpcError(.badRequest, error: "InvalidRequest", message: "Unexpected query parameters")
            }
            let principal = try await authorizeMigrationRequest(
                request,
                method: "GET",
                path: "/xrpc/com.atproto.identity.getRecommendedDidCredentials",
                requireFullAccess: true
            )
            guard let account = try await controlStore.account(did: principal.did) else {
                return xrpcError(.badRequest, error: "AccountNotFound", message: "Account not found")
            }
            let expected = try await expectedCredentials(for: account)
            var verificationMethods: [String: String] = [
                "atproto": expected.signingDIDKey,
            ]
            if let kemDIDKey = expected.kemDIDKey {
                verificationMethods["atproto_kem"] = kemDIDKey
            }
            return jsonResponseWithStatus(
                .ok,
                body: RecommendedDidCredentialsOutput(
                    rotationKeys: [expected.rotationDIDKey],
                    alsoKnownAs: ["at://\(account.canonicalHandle)"],
                    verificationMethods: verificationMethods,
                    services: [
                        "atproto_pds": .init(
                            type: "AtprotoPersonalDataServer",
                            endpoint: expected.pdsOrigin
                        ),
                    ]
                )
            )
        } catch let failure as MigrationAuthFailure {
            return migrationAuthFailureResponse(failure)
        } catch {
            return xrpcError(.serviceUnavailable, error: "TemporarilyUnavailable", message: "Unable to resolve recommended DID credentials")
        }
    }

    // MARK: - com.atproto.identity.submitPlcOperation

    private func submitPlcOperation(
        _ request: Request,
        context: SwanHTTPRequestContext,
        requestBodyAdmission: SwanRequestBodyAdmissionConfiguration
    ) async -> Response {
        do {
            guard request.uri.query?.isEmpty ?? true else {
                return xrpcError(.badRequest, error: "InvalidRequest", message: "Unexpected query parameters")
            }
            let principal = try await authorizeMigrationRequest(
                request,
                method: "POST",
                path: "/xrpc/com.atproto.identity.submitPlcOperation",
                requireFullAccess: true
            )
            guard principal.did.hasPrefix("did:plc:") else {
                return xrpcError(.badRequest, error: "InvalidRequest", message: "submitPlcOperation requires a did:plc account")
            }
            let bodyData = try await collectJSONBody(
                request,
                context: context,
                maximumBytes: Self.maximumSubmitPLCOperationJSONBytes,
                requestBodyAdmission: requestBodyAdmission
            )
            guard let envelope = try? JSONSerialization.jsonObject(with: bodyData) as? [String: Any],
                  let operationObject = envelope["operation"],
                  JSONSerialization.isValidJSONObject(operationObject),
                  let operationData = try? JSONSerialization.data(withJSONObject: operationObject) else {
                return xrpcError(.badRequest, error: "InvalidRequest", message: "Missing PLC operation payload")
            }
            let operation: PLCSignedOperation
            do {
                operation = try PLCOperationCodec.decodeSignedJSON(operationData)
            } catch {
                return xrpcError(.badRequest, error: "InvalidRequest", message: "Invalid signed PLC operation")
            }
            guard let regular = operation.regular, operation.prev != nil else {
                return xrpcError(.badRequest, error: "InvalidRequest", message: "PLC operation must be a regular non-genesis update")
            }

            guard let account = try await controlStore.account(did: principal.did),
                  let database = try await accountDirectory.migrationAccountDatabase(did: principal.did) else {
                return xrpcError(.badRequest, error: "AccountNotFound", message: "Account not found")
            }
            let expected = try await expectedCredentials(for: account)

            // Validate every required PLC field against Swan's keys, handle, and origin.
            guard (1 ... 5).contains(regular.rotationKeys.count),
                  regular.rotationKeys.allSatisfy(PLCDIDKeyCodec.isCanonical),
                  regular.rotationKeys.contains(expected.rotationDIDKey) else {
                return xrpcError(.badRequest, error: "InvalidRequest", message: "Rotation keys do not include server's rotation key")
            }
            guard let pdsService = regular.services["atproto_pds"],
                  pdsService.type == "AtprotoPersonalDataServer",
                  let endpointURL = URL(string: pdsService.endpoint),
                  let canonicalEndpoint = try? canonicalPDSOrigin(endpointURL),
                  canonicalEndpoint == expected.pdsOrigin else {
                return xrpcError(.badRequest, error: "InvalidRequest", message: "Incorrect atproto_pds service endpoint")
            }
            guard regular.verificationMethods["atproto"] == expected.signingDIDKey else {
                return xrpcError(.badRequest, error: "InvalidRequest", message: "Incorrect signing key in verificationMethods.atproto")
            }
            if let expectedKEM = expected.kemDIDKey {
                guard regular.verificationMethods["atproto_kem"] == expectedKEM else {
                    return xrpcError(.badRequest, error: "InvalidRequest", message: "Incorrect KEM key in verificationMethods.atproto_kem")
                }
            }
            guard regular.alsoKnownAs.first == "at://\(account.canonicalHandle)" else {
                return xrpcError(.badRequest, error: "InvalidRequest", message: "Incorrect handle in alsoKnownAs")
            }

            // Cryptographically verify the operation against the live verified PLC chain.
            let currentAudit: [PLCAuditEntry]
            let verifiedAudit: PLCVerifiedAuditLog
            do {
                currentAudit = try await plcClient.fetchAudit(did: principal.did)
                verifiedAudit = try PLCAuditLogVerifier.verify(currentAudit, did: principal.did)
                try verifiedAudit.verifyNextOperation(operation)
            } catch {
                return xrpcError(.badRequest, error: "InvalidRequest", message: "PLC operation signature or chain parent is invalid")
            }

            // Submit the verified signed operation to the PLC directory.
            do {
                try await plcClient.submit(did: principal.did, operation: operation)
            } catch let error as PetrelPLCError {
                switch error {
                case let .rejected(_, message):
                    return xrpcError(.badRequest, error: "InvalidRequest", message: "PLC directory rejected operation: \(message)")
                default:
                    return xrpcError(.serviceUnavailable, error: "TemporarilyUnavailable", message: "PLC directory submission failed")
                }
            }

            // Persist the freshly confirmed PLC audit chain locally so a crash
            // before `activateAccount` or a later restart still sees it.
            _ = try? await fetchVerifyAndPersistMigratedPLCIdentity(
                account: account,
                expected: expected,
                database: database
            )
            return Response(status: .ok, headers: [.cacheControl: "no-store"])
        } catch let failure as MigrationAuthFailure {
            return migrationAuthFailureResponse(failure)
        } catch let failure as SwanRequestBodyCollectionFailure {
            return bodyCollectionErrorResponse(failure)
        } catch {
            return xrpcError(.serviceUnavailable, error: "TemporarilyUnavailable", message: "PLC operation submission is temporarily unavailable")
        }
    }

    // MARK: - com.atproto.server.activateAccount

    private func activateAccount(
        _ request: Request,
        context _: SwanHTTPRequestContext,
        requestBodyAdmission _: SwanRequestBodyAdmissionConfiguration
    ) async -> Response {
        let now = Date()
        do {
            guard request.uri.query?.isEmpty ?? true else {
                return xrpcError(.badRequest, error: "InvalidRequest", message: "Unexpected query parameters")
            }
            let principal = try await authorizeMigrationRequest(
                request,
                method: "POST",
                path: "/xrpc/com.atproto.server.activateAccount",
                requireFullAccess: true
            )
            guard let account = try await controlStore.account(did: principal.did) else {
                return xrpcError(.badRequest, error: "AccountNotFound", message: "Account not found")
            }

            // Idempotent when already active: still ensure the DB is promoted
            // into the live read directory AND resume incomplete lifecycle
            // event emission (`#identity` + `#account(active:true)` + `#sync`)
            // in case an earlier activation crashed or failed after persisting
            // `.active` but before emission completed.
            if account.status == .active {
                try await accountDirectory.promoteMigratingAccountToActive(did: account.did)
                if let lifecycleEmitter,
                   let database = try await accountDirectory.migrationAccountDatabase(did: account.did),
                   let metadata = try await database.migratedPLCActivationMetadata() {
                    let operationID = "inbound-activate:\(account.did):\(metadata.terminalOperationCID)"
                    let alreadyEmitted = try await database.hasRecordedActivationSyncEvent(
                        did: account.did,
                        operationID: operationID
                    )
                    if !alreadyEmitted {
                        try await lifecycleEmitter.emitActivation(
                            did: account.did,
                            operationID: operationID,
                            plcOperationCID: metadata.terminalOperationCID,
                            handle: metadata.canonicalHandle,
                            materialTime: metadata.materialTime,
                            now: now
                        )
                    }
                }
                return Response(status: .ok, headers: [.cacheControl: "no-store"])
            }
            guard account.status == .deactivated else {
                return xrpcError(.badRequest, error: "InvalidRequest", message: "Account is not eligible for activation")
            }
            guard account.did.hasPrefix("did:plc:") else {
                return xrpcError(.badRequest, error: "InvalidRequest", message: "Inbound migration activation requires a did:plc account")
            }
            guard let database = try await accountDirectory.migrationAccountDatabase(did: account.did) else {
                return xrpcError(.serviceUnavailable, error: "TemporarilyUnavailable", message: "Account database is unavailable")
            }

            // Verify local repository state and MST projection before activating.
            guard let repoState = try await database.loadPublicRepositoryState(),
                  repoState.did == account.did else {
                return xrpcError(.badRequest, error: "InvalidRequest", message: "Repository is not installed")
            }
            do {
                try await database.verifyPublicRepositoryProjection()
            } catch {
                return xrpcError(.badRequest, error: "InvalidRequest", message: "Repository state is invalid")
            }

            let expected = try await expectedCredentials(for: account)
            let activationMetadata: MigratedPLCActivationMetadata
            do {
                activationMetadata = try await fetchVerifyAndPersistMigratedPLCIdentity(
                    account: account,
                    expected: expected,
                    database: database
                )
            } catch {
                return xrpcError(.badRequest, error: "InvalidRequest", message: "DID document, account keys, or handle ownership could not be verified")
            }

            // Flip durable status `.deactivated -> .active`, promote DB into
            // live `databases` (which runs full `admitPublicRepositoryGeneration`),
            // and emit `#identity` + `#account(active: true)` + `#sync`.
            _ = try await controlStore.transitionStatus(
                did: account.did,
                to: .active,
                declaration: .init(),
                emitting: nil,
                now: now
            )
            try await accountDirectory.promoteMigratingAccountToActive(did: account.did)

            if let lifecycleEmitter {
                let operationID = "inbound-activate:\(account.did):\(activationMetadata.terminalOperationCID)"
                try await lifecycleEmitter.emitActivation(
                    did: account.did,
                    operationID: operationID,
                    plcOperationCID: activationMetadata.terminalOperationCID,
                    handle: activationMetadata.canonicalHandle,
                    materialTime: activationMetadata.materialTime,
                    now: now
                )
            }
            return Response(status: .ok, headers: [.cacheControl: "no-store"])
        } catch let failure as MigrationAuthFailure {
            return migrationAuthFailureResponse(failure)
        } catch {
            return xrpcError(.serviceUnavailable, error: "TemporarilyUnavailable", message: "Account activation failed")
        }
    }

    // MARK: - Helpers

    private struct ExpectedSwanCredentials {
        let signingDIDKey: String
        let rotationDIDKey: String
        let kemDIDKey: String?
        let pdsOrigin: String
    }

    private func expectedCredentials(for account: AccountControlAccount) async throws -> ExpectedSwanCredentials {
        guard let signingRef = account.signingKey,
              let rotationRef = account.rotationKey else {
            throw SwanError.unavailable("account key references are missing")
        }
        let signingKey = try await loadSigningPrivateKey(
            accountDID: account.did,
            generation: signingRef.generation
        )
        let rotationKey = try await loadRotationPrivateKey(
            accountDID: account.did,
            generation: rotationRef.generation
        )
        let signingDIDKey = ATProtoPublicKey(signingKey.publicKey).didKey
        let rotationDIDKey = ATProtoPublicKey(rotationKey.publicKey).didKey
        let kemDIDKey: String?
        if let kemKey = try? await AccountKEMKeyProvider(keyStore: keyStore).privateKey(accountDID: account.did) {
            kemDIDKey = try AccountKEMKeyProvider.didKey(kemKey.publicKey)
        } else {
            kemDIDKey = nil
        }
        let pdsOrigin = try canonicalPDSOrigin(publicURL)
        return ExpectedSwanCredentials(
            signingDIDKey: signingDIDKey,
            rotationDIDKey: rotationDIDKey,
            kemDIDKey: kemDIDKey,
            pdsOrigin: pdsOrigin
        )
    }

    private func fetchVerifyAndPersistMigratedPLCIdentity(
        account: AccountControlAccount,
        expected: ExpectedSwanCredentials,
        database: SQLiteAccountDatabase
    ) async throws -> MigratedPLCActivationMetadata {
        guard let publicGenesisCommitCID = account.publicGenesisCommitCID else {
            throw SwanError.unavailable("missing public genesis commit CID")
        }
        let audit = try await plcClient.fetchAudit(did: account.did)
        let verified = try PLCAuditLogVerifier.verify(audit, did: account.did)
        guard !verified.isTombstoned,
              let doc = verified.documentData,
              let endpoint = doc.pdsEndpoint,
              let endpointURL = URL(string: endpoint),
              try canonicalPDSOrigin(endpointURL) == expected.pdsOrigin,
              doc.atprotoSigningKey == expected.signingDIDKey,
              doc.rotationKeys.contains(expected.rotationDIDKey),
              doc.handle == account.canonicalHandle else {
            throw SwanError.unauthorized("PLC document does not match Swan credentials")
        }
        if let expectedKEM = expected.kemDIDKey {
            guard doc.verificationMethods["atproto_kem"] == expectedKEM else {
                throw SwanError.unauthorized("PLC document #atproto_kem does not match Swan KEM key")
            }
        }

        if !availableUserDomains.contains(where: { domain in
            let suffix = domain.hasPrefix(".") ? domain : ".\(domain)"
            return account.canonicalHandle.hasSuffix(suffix)
        }) {
            guard let customHandleVerifier else {
                throw SwanError.unavailable("custom handle verification is unavailable")
            }
            _ = try await customHandleVerifier.verify(
                plcState: doc,
                expectedDID: account.did,
                handle: account.canonicalHandle,
                pdsOrigin: expected.pdsOrigin
            )
        }

        let activeEntries = verified.activeEntries
        guard !activeEntries.isEmpty else {
            throw SwanError.unauthorized("PLC active audit chain is empty")
        }

        if let journal = try await database.migratedPLCIdentityJournal() {
            let history = try await database.publicPLCOperationHistory()
            let terminal = try SwanPublicPLCGenesisVerifier().verifyMigratedIdentityHistory(
                history,
                adoptedSequence: journal.adoptedSequence,
                expectedDID: account.did
            )
            guard history.map(\.cid) == activeEntries.map(\.cid),
                  terminal.genesisOperationCID == journal.genesisOperationCID,
                  terminal.keyGeneration == account.signingKey?.generation,
                  terminal.keyGeneration == account.rotationKey?.generation,
                  terminal.signingDIDKey == expected.signingDIDKey,
                  terminal.canonicalHandle == account.canonicalHandle,
                  terminal.pdsOrigin == expected.pdsOrigin else {
                throw SwanError.unauthorized("persisted PLC identity does not match the active account")
            }
            return try await finishMigratedPLCIdentity(
                journal: journal,
                account: account,
                database: database
            )
        }

        guard account.signingKey?.generation == 1, account.rotationKey?.generation == 1 else {
            throw SwanError.unauthorized("initial migration requires generation-one keys")
        }

        let isoWithFrac = ISO8601DateFormatter()
        isoWithFrac.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let isoBasic = ISO8601DateFormatter()
        isoBasic.formatOptions = [.withInternetDateTime]

        var history: [PublicPLCOperationHistoryEntry] = []
        history.reserveCapacity(activeEntries.count)
        for entry in activeEntries {
            let parsedDate = isoWithFrac.date(from: entry.createdAt)
                ?? isoBasic.date(from: entry.createdAt)
                ?? Date(timeIntervalSince1970: 0)
            history.append(try PublicPLCOperationHistoryEntry(
                cid: entry.cid,
                previousCID: entry.operation.prev,
                canonicalJSON: try entry.operation.canonicalJSON,
                createdAt: parsedDate,
                signingKeyGeneration: 1,
                rotationKeyGeneration: 1
            ))
        }

        let adoptedSequence = history.count
        let requestID = "inbound-migration:\(account.did)"
        let signingRef = try AccountControlKeyReference(purpose: .signing, generation: 1)
        let rotationRef = try AccountControlKeyReference(purpose: .rotation, generation: 1)
        let journal = try PublicMigratedPLCIdentityJournal(
            requestID: requestID,
            genesisOperationCID: history[0].cid,
            adoptedSequence: adoptedSequence,
            canonicalHandle: account.canonicalHandle,
            pdsOrigin: expected.pdsOrigin,
            signingKey: signingRef,
            rotationKey: rotationRef,
            publicGenesisCommitCID: publicGenesisCommitCID,
            stage: .submitted
        )
        try await database.installMigratedPLCIdentity(journal: journal, activeChain: history)
        return try await finishMigratedPLCIdentity(journal: journal, account: account, database: database)
    }

    private func finishMigratedPLCIdentity(
        journal: PublicMigratedPLCIdentityJournal,
        account: AccountControlAccount,
        database: SQLiteAccountDatabase
    ) async throws -> MigratedPLCActivationMetadata {
        guard let repoState = try await database.loadPublicRepositoryState() else {
            throw SwanError.unavailable("repository state is missing")
        }
        let intent = try PLCAccountPreparationIntent(
            requestID: journal.requestID,
            did: account.did,
            canonicalHandle: journal.canonicalHandle,
            pdsOrigin: journal.pdsOrigin,
            repositoryRevision: repoState.revision,
            operationCID: journal.genesisOperationCID,
            stage: .submitted
        )
        try await controlStore.installMigratedPLCPreparationIntent(intent)
        guard let metadata = try await database.migratedPLCActivationMetadata() else {
            throw SwanError.unavailable("persisted migrated PLC identity metadata is missing")
        }
        return metadata
    }

    private func isLiveDIDDocumentValidForSwan(account: AccountControlAccount) async -> Bool {
        guard let expected = try? await expectedCredentials(for: account) else {
            return false
        }
        if account.did.hasPrefix("did:plc:") {
            guard let state = try? await plcClient.fetchState(did: account.did),
                  let endpoint = state.pdsEndpoint,
                  let endpointURL = URL(string: endpoint),
                  (try? canonicalPDSOrigin(endpointURL)) == expected.pdsOrigin,
                  state.atprotoSigningKey == expected.signingDIDKey else {
                return false
            }
            if let expectedKEM = expected.kemDIDKey {
                guard state.verificationMethods["atproto_kem"] == expectedKEM else {
                    return false
                }
            }
            return true
        }
        if account.did.hasPrefix("did:web:"), let didWebFetcher {
            guard let docBytes = try? await didWebFetcher.documentJSON(forDID: account.did),
                  let doc = try? JSONSerialization.jsonObject(with: docBytes) as? [String: Any],
                  doc["id"] as? String == account.did,
                  let services = doc["service"] as? [[String: Any]],
                  let methods = doc["verificationMethod"] as? [[String: Any]] else {
                return false
            }
            let pdsMatch = services.contains { service in
                guard let id = service["id"] as? String,
                      id == "#atproto_pds" || id == "\(account.did)#atproto_pds",
                      service["type"] as? String == "AtprotoPersonalDataServer",
                      let endpoint = service["serviceEndpoint"] as? String,
                      let url = URL(string: endpoint) else { return false }
                return (try? canonicalPDSOrigin(url)) == expected.pdsOrigin
            }
            let keyMatch = methods.contains { method in
                guard let id = method["id"] as? String,
                      id == "#atproto" || id == "\(account.did)#atproto",
                      let type = method["type"] as? String,
                      let multibase = method["publicKeyMultibase"] as? String,
                      let key = try? ATProtoPublicKey(verificationMethodType: type, publicKeyMultibase: multibase) else {
                    return false
                }
                return key.didKey == expected.signingDIDKey
            }
            return pdsMatch && keyMatch
        }
        return false
    }

    private func loadSigningPrivateKey(
        accountDID: String,
        generation: UInt64
    ) async throws -> P256.Signing.PrivateKey {
        let ref = try AccountKeyReference(
            accountDID: accountDID,
            purpose: .signing,
            generation: generation
        )
        let raw = try await keyStore.key(for: ref)
        return try P256.Signing.PrivateKey(rawRepresentation: raw)
    }

    private func loadRotationPrivateKey(
        accountDID: String,
        generation: UInt64
    ) async throws -> P256.Signing.PrivateKey {
        let ref = try AccountKeyReference(
            accountDID: accountDID,
            purpose: .rotation,
            generation: generation
        )
        let raw = try await keyStore.key(for: ref)
        return try P256.Signing.PrivateKey(rawRepresentation: raw)
    }

    private func validateInboundHandle(_ canonicalHandle: String) -> Bool {
        // When the requested handle falls under one of Swan's configured user
        // domains (e.g. `.swan.place`), require a valid single-label prefix
        // before the domain suffix. Custom domain handles outside our configured
        // suffixes are permitted for inbound migrations bringing an existing DID.
        for domain in availableUserDomains {
            let suffix = domain.hasPrefix(".") ? domain : ".\(domain)"
            if canonicalHandle == String(suffix.dropFirst()) {
                return false
            }
            if canonicalHandle.hasSuffix(suffix) {
                let prefix = String(canonicalHandle.dropLast(suffix.count))
                return !prefix.isEmpty && !prefix.contains(".")
            }
        }
        return true
    }

    private func canonicalPDSOrigin(_ url: URL) throws -> String {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let scheme = components.scheme?.lowercased(),
              let host = components.host?.lowercased(),
              !host.isEmpty else {
            throw SwanError.malformed("invalid PDS origin")
        }
        if scheme == "https" {
            return try PLCATProfile.canonicalPDSOrigin(url)
        }
        // Allow literal loopback HTTP in local laboratory/test fixtures.
        guard scheme == "http", host == "127.0.0.1" || host == "::1" else {
            throw SwanError.malformed("PDS origin must use HTTPS")
        }
        let hostPart = host.contains(":") ? "[\(host)]" : host
        if let port = components.port, port != 80 {
            return "http://\(hostPart):\(port)"
        }
        return "http://\(hostPart)"
    }

    private enum MigrationAuthFailure: Error {
        case missingOrInvalid
        case expired
        case forbidden
        case unavailable
    }

    private func authorizeMigrationRequest(
        _ request: Request,
        method: String,
        path: String,
        requireFullAccess: Bool
    ) async throws -> DurableLegacySessionService.MigrationSessionPrincipal {
        // 1. Bearer legacy session (supports both active AND deactivated accounts
        //    on the migration surface; deactivated accounts require full-access
        //    account-password sessions).
        if let bearer = extractBearerToken(from: request) {
            do {
                return try await sessions.authorizeForMigration(
                    accessJWT: bearer,
                    requireFullAccess: requireFullAccess,
                    now: Date()
                )
            } catch let error as SwanError {
                if case .unavailable = error {
                    throw MigrationAuthFailure.unavailable
                }
                throw MigrationAuthFailure.expired
            } catch {
                throw MigrationAuthFailure.unavailable
            }
        }
        // 2. Active-account OAuth DPoP session fallback for read-only migration
        //    endpoints (`checkAccountStatus`, `listMissingBlobs`) used by tools
        //    like PDS MOOver's post-migration `missing-blobs` page.
        if !requireFullAccess, let oauthAuthorizer {
            do {
                let context = try await oauthAuthorizer.authorize(
                    request: request,
                    method: method,
                    fixedPath: path
                )
                if case let .accountOAuth(subject, permissions) = context,
                   permissions.hasBaseATProtocolScope {
                    return DurableLegacySessionService.MigrationSessionPrincipal(
                        did: subject,
                        status: .active,
                        permissions: permissions
                    )
                }
                throw MigrationAuthFailure.forbidden
            } catch let failure as MigrationAuthFailure {
                throw failure
            } catch {
                throw MigrationAuthFailure.missingOrInvalid
            }
        }
        throw MigrationAuthFailure.missingOrInvalid
    }

    private func migrationAuthFailureResponse(_ failure: MigrationAuthFailure) -> Response {
        switch failure {
        case .missingOrInvalid:
            return xrpcError(.unauthorized, error: "AuthenticationRequired", message: "Authentication required")
        case .expired:
            return xrpcError(.badRequest, error: "ExpiredToken", message: "Token has expired or is invalid")
        case .forbidden:
            return xrpcError(.forbidden, error: "Forbidden", message: "Insufficient permissions")
        case .unavailable:
            return xrpcError(.serviceUnavailable, error: "TemporarilyUnavailable", message: "Authentication service is temporarily unavailable")
        }
    }

    private func extractBearerToken(from request: Request) -> String? {
        let headers = request.headers[values: .authorization]
        guard headers.count == 1 else { return nil }
        let parts = headers[0].split(separator: " ", maxSplits: 1, omittingEmptySubsequences: false)
        guard parts.count == 2,
              parts[0].lowercased() == "bearer",
              !parts[1].isEmpty,
              !parts[1].contains(" ") else {
            return nil
        }
        return String(parts[1])
    }

    private func collectJSONBody(
        _ request: Request,
        context: SwanHTTPRequestContext,
        maximumBytes: Int,
        requestBodyAdmission: SwanRequestBodyAdmissionConfiguration
    ) async throws -> Data {
        let admitted = try await collectAdmittedRequestBody(
            request,
            mediaType: .json,
            admission: requestBodyAdmission.admission,
            policy: requestBodyAdmission.policy,
            maximumBytes: maximumBytes,
            termination: context.jsonWriteBodyTermination
        )
        defer { admitted.release() }
        return Data(admitted.readableBytesView)
    }

    private struct MigrationQueryError: Error {
        let message: String
    }

    private func parseListMissingBlobsQuery(
        _ request: Request
    ) throws -> (limit: Int, cursor: String?) {
        guard let rawQuery = request.uri.query, !rawQuery.isEmpty else {
            return (limit: 500, cursor: nil)
        }
        guard rawQuery.utf8.count <= 4_096 else {
            throw MigrationQueryError(message: "Query string too long")
        }
        var limit = 500
        var cursor: String?
        var seenLimit = false
        var seenCursor = false
        for pair in rawQuery.split(separator: "&", omittingEmptySubsequences: false) {
            let parts = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard parts.count == 2 else {
                throw MigrationQueryError(message: "Malformed query parameter")
            }
            let key = String(parts[0])
            guard let decodedValue = String(parts[1]).removingPercentEncoding else {
                throw MigrationQueryError(message: "Malformed percent-encoding in query")
            }
            switch key {
            case "limit":
                guard !seenLimit, let parsed = Int(decodedValue), (1 ... 1_000).contains(parsed) else {
                    throw MigrationQueryError(message: "limit must be an integer between 1 and 1000")
                }
                limit = parsed
                seenLimit = true
            case "cursor":
                guard !seenCursor, decodedValue.utf8.count <= 256 else {
                    throw MigrationQueryError(message: "Invalid cursor parameter")
                }
                cursor = decodedValue.isEmpty ? nil : decodedValue
                seenCursor = true
            default:
                throw MigrationQueryError(message: "Unknown query parameter")
            }
        }
        return (limit: limit, cursor: cursor)
    }

    private func bodyCollectionErrorResponse(
        _ failure: SwanRequestBodyCollectionFailure
    ) -> Response {
        switch failure {
        case .payloadTooLarge:
            return xrpcError(.contentTooLarge, error: "PayloadTooLarge", message: "Request body too large")
        case .unavailable:
            return xrpcError(.serviceUnavailable, error: "TemporarilyUnavailable", message: "Request body admission unavailable")
        case .invalidRequest:
            return xrpcError(.badRequest, error: "InvalidRequest", message: "Malformed request body")
        }
    }

    private func xrpcError(
        _ status: HTTPResponse.Status,
        error: String,
        message: String
    ) -> Response {
        jsonResponseWithStatus(status, body: XRPCErrorBody(error: error, message: message))
    }
}

// MARK: - Wire DTOs

private struct XRPCErrorBody: Encodable {
    let error: String
    let message: String
}

private struct InboundCreateAccountInput: Decodable {
    let did: String?
    let handle: String
    let email: String?
    let password: String?
    let inviteCode: String?
    let recoveryKey: String?
    let verificationCode: String?
    let verificationPhone: String?
    let plcOp: AnyJSONSkip?
}

private struct AnyJSONSkip: Decodable {
    init(from decoder: any Decoder) throws {
        _ = try decoder.singleValueContainer()
    }
}

private struct InboundCreateAccountOutput: Encodable {
    let accessJwt: String
    let refreshJwt: String
    let handle: String
    let did: String
}

private struct CheckAccountStatusOutput: Encodable {
    let activated: Bool
    let validDid: Bool
    let repoCommit: String
    let repoRev: String
    let repoBlocks: Int
    let indexedRecords: Int
    let privateStateValues: Int
    let expectedBlobs: Int
    let importedBlobs: Int
}

private struct ListMissingBlobsOutput: Encodable {
    struct RecordBlob: Encodable {
        let cid: String
        let recordUri: String
    }

    let cursor: String?
    let blobs: [RecordBlob]
}

private struct RecommendedDidCredentialsOutput: Encodable {
    struct Service: Encodable {
        let type: String
        let endpoint: String
    }

    let rotationKeys: [String]
    let alsoKnownAs: [String]
    let verificationMethods: [String: String]
    let services: [String: Service]
}
