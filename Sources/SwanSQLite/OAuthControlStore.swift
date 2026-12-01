import Foundation
import SQLiteNIO
import SwanCore
import SwanStorage

actor ControlSQLiteConnectionGate {
    struct AdmissionSnapshot: Sendable, Equatable {
        let isHeld: Bool
        let queuedWaiters: Int
    }

    private struct Waiter {
        let id: UUID
        let continuation: CheckedContinuation<Void, Error>
    }

    private let maximumQueuedWaiters: Int
    private var isHeld = false
    private var waiters: [Waiter] = []
    private var waiterEnqueuedForTesting: (@Sendable () -> Void)?

    init(maximumQueuedWaiters: Int = 128) {
        precondition(maximumQueuedWaiters > 0)
        self.maximumQueuedWaiters = maximumQueuedWaiters
    }

    func acquire() async throws {
        try Task.checkCancellation()
        if !isHeld {
            isHeld = true
            return
        }
        guard waiters.count < maximumQueuedWaiters else {
            throw SwanError.unavailable(
                "control database admission capacity is exhausted"
            )
        }
        let id = UUID()
        try await withTaskCancellationHandler(
            operation: {
                try await self.enqueueWaiter(id: id)
            },
            onCancel: {
                Task { await self.cancelWaiter(id: id) }
            }
        )
        // Cancellation and `release()` can race after the waiter is removed
        // from the queue. A successful continuation means this task owns the
        // handed-off lease; if cancellation already won at the Task level,
        // release that ownership before propagating cancellation.
        do {
            try Task.checkCancellation()
        } catch {
            release()
            throw error
        }
    }

    func release() {
        if waiters.isEmpty {
            isHeld = false
        } else {
            waiters.removeFirst().continuation.resume()
        }
    }

    private func cancelWaiter(id: UUID) {
        guard let index = waiters.firstIndex(where: { $0.id == id }) else {
            return
        }
        waiters.remove(at: index).continuation.resume(
            throwing: CancellationError()
        )
    }

    private func enqueueWaiter(id: UUID) async throws {
        try await withCheckedThrowingContinuation {
            (continuation: CheckedContinuation<Void, Error>) in
            if Task.isCancelled {
                continuation.resume(throwing: CancellationError())
            } else {
                waiters.append(Waiter(
                    id: id,
                    continuation: continuation
                ))
                waiterEnqueuedForTesting?()
            }
        }
    }

    func setWaiterEnqueuedForTesting(
        _ hook: (@Sendable () -> Void)?
    ) {
        waiterEnqueuedForTesting = hook
    }

    func admissionSnapshotForTesting() -> AdmissionSnapshot {
        AdmissionSnapshot(isHeld: isHeld, queuedWaiters: waiters.count)
    }
}

struct OAuthControlStorageLimits: Sendable, Equatable {
    let clientMetadata: Int
    let clientMetadataFreshness: Int
    let pushedAuthorizationRequests: Int
    let pushedAuthorizationStateReplays: Int
    let dpopReplays: Int
    let clientAssertionReplays: Int
    let spaceDelegationReplays: Int
    let spaceClientAttestationReplays: Int
    let authorizationCodes: Int
    let tokenFamilies: Int
    let accessTokens: Int
    let refreshTokens: Int
    let spaceCredentialRevocations: Int

    static let production = OAuthControlStorageLimits(
        clientMetadata: 4_096,
        clientMetadataFreshness: 8_192,
        pushedAuthorizationRequests: 32_768,
        pushedAuthorizationStateReplays: 65_536,
        dpopReplays: 131_072,
        clientAssertionReplays: 65_536,
        spaceDelegationReplays: 65_536,
        spaceClientAttestationReplays: 65_536,
        authorizationCodes: 32_768,
        tokenFamilies: 65_536,
        accessTokens: 131_072,
        refreshTokens: 131_072,
        spaceCredentialRevocations: 65_536
    )

    init(
        clientMetadata: Int,
        clientMetadataFreshness: Int,
        pushedAuthorizationRequests: Int,
        pushedAuthorizationStateReplays: Int,
        dpopReplays: Int,
        clientAssertionReplays: Int,
        spaceDelegationReplays: Int,
        spaceClientAttestationReplays: Int,
        authorizationCodes: Int = 32_768,
        tokenFamilies: Int = 65_536,
        accessTokens: Int = 131_072,
        refreshTokens: Int = 131_072,
        spaceCredentialRevocations: Int = 65_536
    ) {
        let values = [
            clientMetadata,
            clientMetadataFreshness,
            pushedAuthorizationRequests,
            pushedAuthorizationStateReplays,
            dpopReplays,
            clientAssertionReplays,
            spaceDelegationReplays,
            spaceClientAttestationReplays,
            authorizationCodes,
            tokenFamilies,
            accessTokens,
            refreshTokens,
            spaceCredentialRevocations,
        ]
        precondition(values.allSatisfy { $0 > 0 })
        self.clientMetadata = clientMetadata
        self.clientMetadataFreshness = clientMetadataFreshness
        self.pushedAuthorizationRequests = pushedAuthorizationRequests
        self.pushedAuthorizationStateReplays =
            pushedAuthorizationStateReplays
        self.dpopReplays = dpopReplays
        self.clientAssertionReplays = clientAssertionReplays
        self.spaceDelegationReplays = spaceDelegationReplays
        self.spaceClientAttestationReplays =
            spaceClientAttestationReplays
        self.authorizationCodes = authorizationCodes
        self.tokenFamilies = tokenFamilies
        self.accessTokens = accessTokens
        self.refreshTokens = refreshTokens
        self.spaceCredentialRevocations = spaceCredentialRevocations
    }
}

public enum SQLiteControlDatabaseOpenMode: Sendable, Equatable {
    case managed
    case existingPortableExportSource
    @_spi(PortableRestore) case descriptorBackedOperatorRestore(rootDescriptor: Int32)
    @_spi(PortableRestore) case descriptorBackedOperatorRestoreSource(rootDescriptor: Int32)
}

/// Durable OAuth control-plane state backed by `control.sqlite`. Repository
/// records deliberately never flow through this type. The actor serializes one
/// process while `BEGIN IMMEDIATE` makes consume/rotate/revoke semantics hold
/// across independently reopened Swan processes as well.
public actor SQLiteControlDatabase: OAuthControlStore, OAuthAuthorizationGrantStore, AccountControlStore,
    AccountControlKeyRotationStore,
    SpaceDelegationReplayStore, SpaceClientAttestationReplayStore,
    SpaceCredentialRevocationStore
{
    private static let microsecondsPerSecond = 1_000_000.0
    /// Cold control connections can contend during WAL configuration or the
    /// idempotent migration transaction. SQLite can report that startup race
    /// as BUSY instead of waiting for `busy_timeout`, so retry the complete
    /// setup sequence with a bounded backoff.
    private static let migrationBusyRetryLimit = 12
    private static let migrationBusyInitialDelayNanoseconds: UInt64 = 5_000_000
    private static let migrationBusyMaximumDelayNanoseconds: UInt64 = 80_000_000
    private static let oauthCleanupBatchSize = 512
    /// Retention for a freshness row that has published at least once. It
    /// outlives the metadata cache entry on purpose: the watermark is what
    /// stops a delayed older fetch from republishing stale key material.
    private static let clientMetadataFreshnessRetention: TimeInterval = 3_600
    /// Retention for a row that only has a fetch outstanding. An unpublished
    /// ticket is capacity an unauthenticated caller claimed by naming a URL,
    /// so it is retained just long enough to cover the fetch that issued it —
    /// four bounded DNS resolutions plus two bounded HTTP requests, well
    /// under a minute at the policy maximums — and no longer. This is the
    /// backstop for a missed `abandonClientMetadataFetch`, not a replacement
    /// for it.
    private static let clientMetadataFetchTicketRetention: TimeInterval = 60
    /// Blind password-recovery admission is deliberately durable, so its
    /// account-free marker table needs an independent global bound. These are
    /// internal rather than configurable per request: callers must not be able
    /// to trade the enumeration-resistant write shape for unbounded storage.
    static let maximumPasswordRecoveryWorkMarkers = 4_096
    /// Unknown-address churn cannot consume this tail of the global marker
    /// budget. Active accounts with verified email may use it after the same
    /// indexed classification query is performed for every canonical request.
    static let passwordRecoveryKnownAccountReserve = 256
    /// One reserved partition (256 rows) plus the incoming request slot. This
    /// lets a full table of expired anonymous markers admit the request that
    /// performed cleanup while retaining a fixed transaction bound.
    static let passwordRecoveryWorkPurgeBatchSize = 257

    let connection: SQLiteConnection
    let connectionGate = ControlSQLiteConnectionGate()
    private var dataDirectoryDescriptor: Int32
    private var databaseFileDescriptor: Int32
    private let descriptorBackedRestore: Bool
    private var activeWriteTransactions = 0
    private var commitBarrier: SQLiteLayout.CommitBarrier?
    var beforeRotationCommitForTesting: (@Sendable () async throws -> Void)?
    private var oauthControlStorageLimits = OAuthControlStorageLimits.production

    public init(
        dataDirectory: URL,
        openMode: SQLiteControlDatabaseOpenMode = .managed
    ) async throws {
        let rootDescriptor = switch openMode {
        case .managed:
            try SQLiteProtectedPaths.openRoot(dataDirectory)
        case .existingPortableExportSource:
            try SQLiteProtectedPaths.openExistingRoot(dataDirectory)
        case let .descriptorBackedOperatorRestore(descriptor),
             let .descriptorBackedOperatorRestoreSource(descriptor):
            try SQLiteProtectedPaths.duplicateOwnerOnlyDirectory(descriptor)
        }
        let databasePath: String
        var heldDatabaseDescriptor: Int32 = -1
        do {
            let resolvedPath = SQLiteLayout.controlDatabase(in: dataDirectory)
                .standardizedFileURL.path
            switch openMode {
            case .managed:
                databasePath = try SQLiteProtectedPaths.openDatabaseFile(
                    parentDescriptor: rootDescriptor,
                    name: "control.sqlite",
                    resolvedPath: resolvedPath
                )
            case .existingPortableExportSource:
                databasePath = try SQLiteProtectedPaths.openExistingDatabaseFile(
                    parentDescriptor: rootDescriptor,
                    name: "control.sqlite",
                    resolvedPath: resolvedPath
                )
            case .descriptorBackedOperatorRestore:
                heldDatabaseDescriptor = try SQLiteProtectedPaths.openDatabaseFileDescriptor(
                    parentDescriptor: rootDescriptor,
                    name: "control.sqlite",
                    create: true
                )
                databasePath = try SQLiteProtectedPaths.databasePath(
                    for: heldDatabaseDescriptor
                )
            case .descriptorBackedOperatorRestoreSource:
                heldDatabaseDescriptor = try SQLiteProtectedPaths.openDatabaseFileDescriptor(
                    parentDescriptor: rootDescriptor,
                    name: "control.sqlite",
                    create: false
                )
                databasePath = try SQLiteProtectedPaths.databasePath(
                    for: heldDatabaseDescriptor
                )
            }
        } catch {
            SQLiteProtectedPaths.closeDirectory(heldDatabaseDescriptor)
            SQLiteProtectedPaths.closeDirectory(rootDescriptor)
            throw error
        }
        let readOnly: Bool
        let descriptorBacked: Bool
        switch openMode {
        case .managed:
            readOnly = false
            descriptorBacked = false
        case .existingPortableExportSource:
            readOnly = true
            descriptorBacked = false
        case .descriptorBackedOperatorRestore:
            readOnly = false
            descriptorBacked = true
        case .descriptorBackedOperatorRestoreSource:
            readOnly = true
            descriptorBacked = true
        }
        let openedConnection: SQLiteConnection
        do {
            let connectionPath = try readOnly
                ? SQLiteLayout.readOnlyURI(for: databasePath)
                : databasePath
            openedConnection = try await SQLiteConnection.open(
                storage: .file(path: connectionPath)
            )
        } catch {
            SQLiteProtectedPaths.closeDirectory(heldDatabaseDescriptor)
            SQLiteProtectedPaths.closeDirectory(rootDescriptor)
            throw error
        }
        connection = openedConnection
        dataDirectoryDescriptor = rootDescriptor
        databaseFileDescriptor = heldDatabaseDescriptor
        descriptorBackedRestore = descriptorBacked
        switch openMode {
        case .managed, .descriptorBackedOperatorRestore:
            do {
                try await migrateWithBusyRetry()
                if !descriptorBacked {
                    try SQLiteProtectedPaths.hardenSQLiteFiles(
                        parentDescriptor: rootDescriptor,
                        databaseName: "control.sqlite"
                    )
                }
            } catch {
                try? await openedConnection.close()
                SQLiteProtectedPaths.closeDirectory(heldDatabaseDescriptor)
                SQLiteProtectedPaths.closeDirectory(rootDescriptor)
                throw error
            }
        case .existingPortableExportSource, .descriptorBackedOperatorRestoreSource:
            do {
                _ = try await openedConnection.query("PRAGMA query_only=ON")
            } catch {
                try? await openedConnection.close()
                SQLiteProtectedPaths.closeDirectory(heldDatabaseDescriptor)
                SQLiteProtectedPaths.closeDirectory(rootDescriptor)
                throw error
            }
        }
    }

    /// Callers own lifecycle explicitly; the connection is not closed from
    /// `deinit` because doing so would escape actor isolation.
    public func close() async throws {
        try await withConnectionGate {
            let descriptor = dataDirectoryDescriptor
            let databaseDescriptor = databaseFileDescriptor
            dataDirectoryDescriptor = -1
            databaseFileDescriptor = -1
            defer {
                SQLiteProtectedPaths.closeDirectory(databaseDescriptor)
                SQLiteProtectedPaths.closeDirectory(descriptor)
            }
            try await connection.close()
        }
    }

    public func migrate() async throws {
        try await withConnectionGate {
            try await migrateWithBusyRetry()
        }
    }

    // MARK: Client metadata

    public func cacheClientMetadata(
        _ metadata: OAuthCachedClientMetadata,
        now: Date = Date()
    ) async throws {
        try validate(metadata: metadata, now: now)
        let expiry = try timestamp(metadata.expiresAt)
        try await withConnectionGate {
            try await transaction {
                try await purgeExpiredLocked(now: now)
                let ticket = try await issueClientMetadataFetchTicketLocked(
                    clientID: metadata.clientID,
                    now: now
                )
                try await requireInsertionCapacity(
                    table: "oauth_control_client_metadata",
                    keyColumn: "client_id",
                    key: .text(metadata.clientID),
                    maximumRows: oauthControlStorageLimits.clientMetadata
                )
                _ = try await connection.query(
                    """
                    INSERT INTO oauth_control_client_metadata(client_id, document, expires_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(client_id) DO UPDATE SET
                        document = excluded.document,
                        expires_at = excluded.expires_at
                    """,
                    [.text(metadata.clientID), blob(metadata.document), .integer(expiry)]
                )
                try await markClientMetadataFetchPublishedLocked(
                    ticket,
                    now: now
                )
            }
        }
    }

    public func beginClientMetadataFetch(
        clientID: String,
        now: Date = Date()
    ) async throws -> OAuthClientMetadataFetchTicket {
        guard validText(clientID) else {
            throw OAuthControlStoreError.invalidInput
        }
        _ = try timestamp(now)
        return try await withConnectionGate {
            try await transaction {
                try await purgeExpiredLocked(now: now)
                return try await issueClientMetadataFetchTicketLocked(
                    clientID: clientID,
                    now: now
                )
            }
        }
    }

    public func publishClientMetadata(
        _ metadata: OAuthCachedClientMetadata,
        using ticket: OAuthClientMetadataFetchTicket,
        now: Date = Date()
    ) async throws -> Bool {
        try validate(metadata: metadata, now: now)
        guard ticket.clientID == metadata.clientID,
              ticket.generation > 0,
              ticket.generation <= Int64(Int.max) else {
            throw OAuthControlStoreError.invalidInput
        }
        let expiry = try timestamp(metadata.expiresAt)
        return try await withConnectionGate {
            try await transaction {
                try await purgeExpiredLocked(now: now)
                let rows = try await connection.query(
                    """
                    SELECT latest_generation, published_generation
                    FROM oauth_control_client_metadata_freshness
                    WHERE client_id = ?
                    """,
                    [.text(ticket.clientID)]
                )
                guard let row = rows.first,
                      case let .integer(latestGeneration) =
                      row.column("latest_generation"),
                      case let .integer(publishedGeneration) =
                      row.column("published_generation"),
                      latestGeneration > 0,
                      publishedGeneration >= 0,
                      publishedGeneration <= latestGeneration else {
                    throw OAuthControlStoreError.malformedRecord
                }
                // A later fetch merely starting must not starve an earlier
                // valid response. Publication order, not ticket-allocation
                // order, is the authorization boundary: the highest
                // successfully published generation wins.
                guard ticket.generation <= Int64(latestGeneration),
                      ticket.generation > Int64(publishedGeneration) else {
                    return false
                }
                try await requireInsertionCapacity(
                    table: "oauth_control_client_metadata",
                    keyColumn: "client_id",
                    key: .text(metadata.clientID),
                    maximumRows: oauthControlStorageLimits.clientMetadata
                )
                _ = try await connection.query(
                    """
                    INSERT INTO oauth_control_client_metadata(client_id, document, expires_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(client_id) DO UPDATE SET
                        document = excluded.document,
                        expires_at = excluded.expires_at
                    """,
                    [
                        .text(metadata.clientID),
                        blob(metadata.document),
                        .integer(expiry),
                    ]
                )
                try await markClientMetadataFetchPublishedLocked(
                    ticket,
                    now: now
                )
                return true
            }
        }
    }

    /// Deletes the freshness row a never-published fetch allocated.
    ///
    /// The predicate is deliberately narrow. `latest_generation = ?` means a
    /// newer fetch for the same client has not started, so a delayed abandon
    /// cannot delete the row a live flight depends on.
    /// `published_generation = latest_generation - 1` is what "nothing has
    /// published since this ticket was issued" actually looks like in this
    /// schema: the ticket INSERT seeds `published_generation` to
    /// `generation - 1`, and the generation counter is global, so the equality
    /// can only hold while this ticket is the single outstanding one for its
    /// client. `NOT EXISTS` keeps the watermark for any client whose cached
    /// document is still serving.
    ///
    /// A row that no longer matches is left alone and this returns normally —
    /// the caller has already lost its race and has nothing to clean up.
    public func abandonClientMetadataFetch(
        ticket: OAuthClientMetadataFetchTicket,
        now: Date = Date()
    ) async throws {
        guard validText(ticket.clientID),
              ticket.generation > 0,
              ticket.generation <= Int64(Int.max) else {
            throw OAuthControlStoreError.invalidInput
        }
        _ = try timestamp(now)
        try await withConnectionGate {
            try await transaction {
                _ = try await connection.query(
                    """
                    DELETE FROM oauth_control_client_metadata_freshness
                    WHERE client_id = ?
                      AND latest_generation = ?
                      AND published_generation = latest_generation - 1
                      AND NOT EXISTS (
                          SELECT 1
                          FROM oauth_control_client_metadata
                          WHERE oauth_control_client_metadata.client_id = ?
                      )
                    """,
                    [
                        .text(ticket.clientID),
                        .integer(Int(ticket.generation)),
                        .text(ticket.clientID),
                    ]
                )
            }
        }
    }

    /// One index-free probe of the token-family table. The table is bounded
    /// at `tokenFamilies` rows and can only grow through a completed
    /// authorization, so it stays small on a single-account deployment; an
    /// anonymous caller cannot inflate it to make this scan expensive.
    public func clientHoldsLiveAuthorization(
        clientID: String,
        now: Date = Date()
    ) async throws -> Bool {
        guard validText(clientID) else {
            throw OAuthControlStoreError.invalidInput
        }
        let nowTimestamp = try timestamp(now)
        return try await withConnectionGate {
            let rows = try await connection.query(
                """
                SELECT 1
                FROM oauth_control_token_families
                WHERE client_id = ?
                  AND revoked_at IS NULL
                  AND expires_at > ?
                LIMIT 1
                """,
                [.text(clientID), .integer(nowTimestamp)]
            )
            return !rows.isEmpty
        }
    }

    public func cachedClientMetadata(
        clientID: String,
        now: Date = Date()
    ) async throws -> OAuthCachedClientMetadata? {
        guard validText(clientID) else { throw OAuthControlStoreError.invalidInput }
        return try await withConnectionGate {
            try await transaction {
                try await purgeExpiredLocked(now: now)
                let rows = try await connection.query(
                    """
                    SELECT document, expires_at
                    FROM oauth_control_client_metadata
                    WHERE client_id = ?
                    """,
                    [.text(clientID)]
                )
                guard let row = rows.first else { return nil }
                let expiresAt = try requiredDate(row, "expires_at")
                if expiresAt > now {
                    return OAuthCachedClientMetadata(
                        clientID: clientID,
                        document: try requiredBlob(row, "document"),
                        expiresAt: expiresAt
                    )
                }
                _ = try await connection.query(
                    """
                    DELETE FROM oauth_control_client_metadata
                    WHERE client_id = ? AND expires_at <= ?
                    """,
                    [.text(clientID), .integer(try timestamp(now))]
                )
                return nil
            }
        }
    }

    // MARK: PAR and authorization code state

    public func storePushedAuthorizationRequest(
        _ request: OAuthPushedAuthorizationRequest,
        now: Date = Date()
    ) async throws {
        try validate(request: request, now: now)
        let scopes = try encodeScopes(request.binding.scopes)
        try await withConnectionGate {
            try await transaction {
                try await purgeExpiredLocked(now: now)
                let stateRows = try await connection.query(
                    """
                    SELECT expires_at
                    FROM oauth_control_par_state_replays
                    WHERE state_digest = ?
                    """,
                    [blob(request.stateDigest)]
                )
                if let stateRow = stateRows.first {
                    if try requiredDate(stateRow, "expires_at") > now {
                        throw OAuthControlStoreError.replayDetected
                    }
                    _ = try await connection.query(
                        """
                        DELETE FROM oauth_control_par_state_replays
                        WHERE state_digest = ? AND expires_at <= ?
                        """,
                        [
                            blob(request.stateDigest),
                            .integer(try timestamp(now)),
                        ]
                    )
                }
                try await requireInsertionCapacity(
                    table: "oauth_control_par_requests",
                    keyColumn: "request_digest",
                    key: blob(request.requestDigest),
                    maximumRows:
                        oauthControlStorageLimits.pushedAuthorizationRequests
                )
                try await requireInsertionCapacity(
                    table: "oauth_control_par_state_replays",
                    keyColumn: "state_digest",
                    key: blob(request.stateDigest),
                    maximumRows:
                        oauthControlStorageLimits
                            .pushedAuthorizationStateReplays
                )
                _ = try await connection.query(
                    """
                    INSERT INTO oauth_control_par_requests(
                        request_digest, issuer, client_id, redirect_uri, scopes,
                        scope_provenance,
                        dpop_jkt, client_assertion_key_id, client_assertion_algorithm,
                        client_assertion_jkt, refresh_token_allowed, state, state_digest,
                        code_challenge_method, code_challenge_s256,
                        expires_at, consumed_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
                    """,
                    [
                        blob(request.requestDigest), .text(request.binding.issuer),
                        .text(request.binding.clientID), .text(request.binding.redirectURI),
                        blob(scopes),
                        try encodeProvenance(request.binding.scopeProvenance),
                        optionalText(request.binding.dpopJKT),
                        optionalText(request.binding.confidentialClientKey?.keyID),
                        optionalText(request.binding.confidentialClientKey?.algorithm),
                        optionalText(request.binding.confidentialClientKey?.keyThumbprint),
                        .integer(request.binding.refreshTokenAllowed ? 1 : 0),
                        .text(request.state), blob(request.stateDigest),
                        .text(request.codeChallengeMethod.rawValue),
                        .text(request.codeChallengeS256),
                        .integer(try timestamp(request.expiresAt)),
                    ]
                )
                _ = try await connection.query(
                    """
                    INSERT INTO oauth_control_par_state_replays(state_digest, expires_at)
                    VALUES (?, ?)
                    """,
                    [blob(request.stateDigest), .integer(try timestamp(request.expiresAt))]
                )
            }
        }
    }

    public func consumePushedAuthorizationRequest(
        requestDigest: Data,
        binding: OAuthClientBinding,
        now: Date = Date()
    ) async throws -> OAuthPushedAuthorizationRequest {
        try validateDigest(requestDigest)
        try validate(binding: binding)
        return try await withConnectionGate {
            try await transaction {
                try await purgeExpiredLocked(now: now)
                let rows = try await connection.query(
                    """
                    SELECT issuer, client_id, redirect_uri, scopes,
                           scope_provenance, dpop_jkt,
                           client_assertion_key_id, client_assertion_algorithm,
                           client_assertion_jkt, refresh_token_allowed, state, state_digest,
                           code_challenge_method, code_challenge_s256,
                           expires_at, consumed_at
                    FROM oauth_control_par_requests
                    WHERE request_digest = ?
                    """,
                    [blob(requestDigest)]
                )
                guard let row = rows.first else { throw OAuthControlStoreError.notFound }
                let request = try decodePAR(row, digest: requestDigest)
                // Identity, not whole-value equality: the caller may rebuild
                // this binding from a fresh session rather than round-trip it
                // through storage, and provenance is derived from the scope set
                // that is compared here anyway (SwanStorage `matchesIdentity`).
                guard request.binding.matchesIdentity(of: binding) else {
                    throw OAuthControlStoreError.bindingMismatch
                }
                guard request.expiresAt > now else { throw OAuthControlStoreError.expired }
                guard row.column("consumed_at")?.isNull != false else {
                    throw OAuthControlStoreError.alreadyConsumed
                }
                _ = try await connection.query(
                    """
                    UPDATE oauth_control_par_requests
                    SET consumed_at = ?
                    WHERE request_digest = ? AND consumed_at IS NULL
                    """,
                    [.integer(try timestamp(now)), blob(requestDigest)]
                )
                return request
            }
        }
    }

    public func activePushedAuthorizationRequest(
        requestDigest: Data,
        now: Date = Date()
    ) async throws -> OAuthPushedAuthorizationRequest? {
        try validateDigest(requestDigest)
        return try await withConnectionGate {
            try await transaction {
                try await purgeExpiredLocked(now: now)
                let rows = try await connection.query(
                    """
                    SELECT issuer, client_id, redirect_uri, scopes,
                           scope_provenance, dpop_jkt,
                           client_assertion_key_id, client_assertion_algorithm,
                           client_assertion_jkt, refresh_token_allowed, state, state_digest,
                           code_challenge_method, code_challenge_s256,
                           expires_at, consumed_at
                    FROM oauth_control_par_requests
                    WHERE request_digest = ?
                    """,
                    [blob(requestDigest)]
                )
                guard let row = rows.first else { return nil }
                let request = try decodePAR(row, digest: requestDigest)
                guard request.expiresAt > now,
                      row.column("consumed_at")?.isNull != false else {
                    return nil
                }
                return request
            }
        }
    }

    public func storeAuthorizationCode(
        _ code: OAuthAuthorizationCode,
        now: Date = Date()
    ) async throws {
        try await storeAuthorizationCode(
            code,
            activeSubjectRevisionMicroseconds: nil,
            now: now
        )
    }

    public func storeAuthorizationCode(
        _ code: OAuthAuthorizationCode,
        requiringActiveSubjectRevisionMicroseconds revision: Int64,
        now: Date = Date()
    ) async throws {
        guard revision >= 0, revision <= Int64(Int.max) else {
            throw OAuthControlStoreError.invalidInput
        }
        try await storeAuthorizationCode(
            code,
            activeSubjectRevisionMicroseconds: Int(revision),
            now: now
        )
    }

    /// Account-program authorization-code issuance consumes the signed
    /// browser grant inside the same SQLite transaction as the family/code
    /// insert. A factor revision change therefore invalidates the grant before
    /// any OAuth bearer material can be published.
    public func storeAuthorizationCode(
        _ code: OAuthAuthorizationCode,
        requiringActiveSubjectRevisionMicroseconds revision: Int64,
        authorizationGrantDigest: Data,
        authorizationContext: AccountAuthorizationContext,
        now: Date = Date()
    ) async throws {
        guard authorizationGrantDigest.count == 32 else {
            throw OAuthControlStoreError.invalidInput
        }
        guard revision >= 0, revision <= Int64(Int.max) else {
            throw OAuthControlStoreError.invalidInput
        }
        try await storeAuthorizationCode(
            code,
            activeSubjectRevisionMicroseconds: Int(revision),
            authorizationGrantDigest: authorizationGrantDigest,
            authorizationContext: authorizationContext,
            now: now)
    }

    private func storeAuthorizationCode(
        _ code: OAuthAuthorizationCode,
        activeSubjectRevisionMicroseconds: Int?,
        authorizationGrantDigest: Data? = nil,
        authorizationContext: AccountAuthorizationContext? = nil,
        now: Date
    ) async throws {
        try validate(code: code, now: now)
        let family = OAuthTokenFamily(
            familyID: code.familyID,
            subject: code.subject,
            binding: code.binding,
            expiresAt: code.familyExpiresAt
        )
        try await withConnectionGate {
            try await transaction {
                try await purgeExpiredLocked(now: now)
                // Account-program authorization grants are provisioned by the
                // additive MFA migration.  OAuth code issuance is also a
                // valid first touch for a current-main database, so make the
                // additive tables available inside the same connection gate
                // before consuming the grant.  The grant consume and code /
                // family inserts remain one transaction below.
                if authorizationGrantDigest != nil {
                    try await ensureTask7DurableTables()
                }
                if let activeSubjectRevisionMicroseconds {
                    let rows = try await connection.query(
                        """
                        SELECT 1
                        FROM accounts
                        WHERE did = ? AND status = 'active' AND updated_at = ?
                        """,
                        [
                            .text(code.subject),
                            .integer(activeSubjectRevisionMicroseconds),
                        ]
                    )
                    guard rows.count == 1 else {
                        throw OAuthControlStoreError.bindingMismatch
                    }
                }
                if let authorizationGrantDigest {
                    guard let authorizationContext else {
                        throw OAuthControlStoreError.bindingMismatch
                    }
                    _ = try await consumeAuthorizationGrantLocked(
                        grantDigest: authorizationGrantDigest,
                        accountDID: code.subject,
                        context: authorizationContext,
                        now: now)
                }
                try await insertFamily(family, now: now)
                try await requireInsertionCapacity(
                    table: "oauth_control_authorization_codes",
                    keyColumn: "code_digest",
                    key: blob(code.codeDigest),
                    maximumRows: oauthControlStorageLimits.authorizationCodes
                )
                _ = try await connection.query(
                    """
                    INSERT INTO oauth_control_authorization_codes(
                        code_digest, family_id, code_challenge_method,
                        code_challenge_s256, expires_at,
                        reuse_expires_at, consumed_at
                    ) VALUES (?, ?, ?, ?, ?, ?, NULL)
                    """,
                    [
                        blob(code.codeDigest), .text(code.familyID.uuidString),
                        .text(code.codeChallengeMethod.rawValue),
                        .text(code.codeChallengeS256), .integer(try timestamp(code.expiresAt)),
                        .integer(try timestamp(code.familyExpiresAt)),
                    ]
                )
            }
        }
    }

    public func authorizationCode(
        codeDigest: Data,
        now: Date = Date()
    ) async throws -> OAuthAuthorizationCode? {
        try validateDigest(codeDigest)
        return try await withConnectionGate {
            try await transaction {
                try await purgeExpiredLocked(now: now)
                let rows = try await connection.query(
                    codeSelectSQL,
                    [blob(codeDigest)]
                )
                guard let row = rows.first else { return nil }
                let code = try decodeCode(row, digest: codeDigest)
                // A used code is intentionally retained through family expiry
                // so a later verified replay can revoke the issued family.
                if code.consumedAt == nil, code.expiresAt <= now {
                    _ = try await connection.query(
                        "DELETE FROM oauth_control_authorization_codes WHERE code_digest = ?",
                        [blob(codeDigest)]
                    )
                    return nil
                }
                return code
            }
        }
    }

    public func redeemAuthorizationCode(
        codeDigest: Data,
        binding: OAuthClientBinding,
        issuedTokens: OAuthIssuedTokenDigests,
        requireActiveSubject: Bool,
        now: Date = Date()
    ) async throws {
        try validateDigest(codeDigest)
        try validate(binding: binding)
        let replayDetected = try await withConnectionGate {
            try await transaction {
                try await purgeExpiredLocked(now: now)
                let rows = try await connection.query(codeSelectSQL, [blob(codeDigest)])
                guard let row = rows.first else { throw OAuthControlStoreError.notFound }
                let code = try decodeCode(row, digest: codeDigest)
                guard code.binding == binding else {
                    throw OAuthControlStoreError.bindingMismatch
                }
                guard code.familyID == issuedTokens.familyID else {
                    throw OAuthControlStoreError.invalidInput
                }
                if code.consumedAt != nil {
                    try await revokeFamily(code.familyID, now: now)
                    return true
                }
                guard code.expiresAt > now else {
                    _ = try await connection.query(
                        "DELETE FROM oauth_control_authorization_codes WHERE code_digest = ?",
                        [blob(codeDigest)]
                    )
                    throw OAuthControlStoreError.expired
                }
                let family = try await loadFamily(code.familyID)
                guard family.subject == code.subject, family.binding == code.binding,
                      family.revokedAt == nil, family.expiresAt > now else {
                    throw OAuthControlStoreError.malformedRecord
                }
                if requireActiveSubject {
                    try await requireActiveAccount(family.subject)
                }
                try validate(tokens: issuedTokens, for: family, now: now)
                _ = try await connection.query(
                    """
                    UPDATE oauth_control_authorization_codes
                    SET consumed_at = ?
                    WHERE code_digest = ? AND consumed_at IS NULL
                    """,
                    [.integer(try timestamp(now)), blob(codeDigest)]
                )
                try await insertTokenPair(issuedTokens)
                return false
            }
        }
        if replayDetected { throw OAuthControlStoreError.replayDetected }
    }

    // MARK: Opaque access and refresh token state

    public func issueTokenPair(
        family: OAuthTokenFamily,
        tokens: OAuthIssuedTokenDigests,
        now: Date = Date()
    ) async throws {
        try validate(family: family, now: now)
        guard tokens.familyID == family.familyID, family.revokedAt == nil else {
            throw OAuthControlStoreError.invalidInput
        }
        try validate(tokens: tokens, for: family, now: now)
        try await withConnectionGate {
            try await transaction {
                try await purgeExpiredLocked(now: now)
                try await insertFamily(family, now: now)
                try await insertTokenPair(tokens)
            }
        }
    }

    public func validatedAccessToken(
        accessTokenDigest: Data,
        requireActiveSubject: Bool,
        now: Date = Date()
    ) async throws -> OAuthTokenFamily {
        try validateDigest(accessTokenDigest)
        return try await withConnectionGate {
            try await transaction {
                try await purgeExpiredLocked(now: now)
                let rows = try await connection.query(
                    """
                    SELECT f.family_id, f.subject, f.issuer, f.client_id,
                           f.redirect_uri, f.scopes, f.scopes_requested,
                           f.scope_provenance, f.scope_provenance_requested, f.dpop_jkt,
                           f.client_assertion_key_id, f.client_assertion_algorithm,
                           f.client_assertion_jkt, f.refresh_token_allowed, f.expires_at, f.revoked_at,
                           f.created_at,
                           a.expires_at AS token_expires_at
                    FROM oauth_control_access_tokens a
                    JOIN oauth_control_token_families f ON f.family_id = a.family_id
                    WHERE a.token_digest = ?
                    """,
                    [blob(accessTokenDigest)]
                )
                guard let row = rows.first else { throw OAuthControlStoreError.notFound }
                let family = try decodeFamily(row)
                guard family.revokedAt == nil, family.expiresAt > now,
                      try requiredDate(row, "token_expires_at") > now else {
                    throw OAuthControlStoreError.expired
                }
                if requireActiveSubject {
                    try await requireActiveAccount(family.subject)
                }
                return family
            }
        }
    }

    public func refreshTokenFamily(
        refreshTokenDigest: Data,
        now: Date = Date()
    ) async throws -> OAuthTokenFamily {
        try validateDigest(refreshTokenDigest)
        let result = try await withConnectionGate {
            try await transaction {
                try await purgeExpiredLocked(now: now)
                let rows = try await connection.query(refreshSelectSQL, [blob(refreshTokenDigest)])
                guard let row = rows.first else { throw OAuthControlStoreError.notFound }
                let family = try decodeFamily(row)
                guard family.revokedAt == nil, family.expiresAt > now,
                      try requiredDate(row, "token_expires_at") > now else {
                    throw OAuthControlStoreError.expired
                }
                if row.column("used_at")?.isNull == false {
                    // The preflight is also a replay boundary: a caller that
                    // races after a completed rotation must revoke the family
                    // rather than merely learn that the old token was used.
                    try await revokeFamily(family.familyID, now: now)
                    return (family, true)
                }
                return (family, false)
            }
        }
        if result.1 { throw OAuthControlStoreError.replayDetected }
        return result.0
    }

    public func tokenFamily(
        tokenDigest: Data,
        kind: OAuthOpaqueTokenKind,
        now: Date = Date()
    ) async throws -> OAuthTokenFamily? {
        try validateDigest(tokenDigest)
        let table: String
        switch kind {
        case .accessToken: table = "oauth_control_access_tokens"
        case .refreshToken: table = "oauth_control_refresh_tokens"
        }
        return try await withConnectionGate {
            try await transaction {
                try await purgeExpiredLocked(now: now)
                let rows = try await connection.query(
                    """
                    SELECT f.family_id, f.subject, f.issuer, f.client_id,
                           f.redirect_uri, f.scopes, f.scopes_requested,
                           f.scope_provenance, f.scope_provenance_requested, f.dpop_jkt,
                           f.client_assertion_key_id, f.client_assertion_algorithm,
                           f.client_assertion_jkt, f.refresh_token_allowed, f.expires_at, f.revoked_at,
                           f.created_at,
                           t.expires_at AS token_expires_at
                    FROM \(table) t
                    JOIN oauth_control_token_families f ON f.family_id = t.family_id
                    WHERE t.token_digest = ?
                    """,
                    [blob(tokenDigest)]
                )
                guard let row = rows.first else { return nil }
                let family = try decodeFamily(row)
                guard family.revokedAt == nil, family.expiresAt > now,
                      try requiredDate(row, "token_expires_at") > now else {
                    return nil
                }
                return family
            }
        }
    }

    public func redeemRefreshToken(
        refreshTokenDigest: Data,
        replacement: OAuthIssuedTokenDigests,
        rewrittenGrant: OAuthRefreshedGrant? = nil,
        requireActiveSubject: Bool,
        now: Date = Date()
    ) async throws {
        try validateDigest(refreshTokenDigest)
        let replayDetected = try await withConnectionGate {
            try await transaction {
                try await purgeExpiredLocked(now: now)
                let rows = try await connection.query(refreshSelectSQL, [blob(refreshTokenDigest)])
                guard let row = rows.first else { throw OAuthControlStoreError.notFound }
                let family = try decodeFamily(row)
                guard family.revokedAt == nil, family.expiresAt > now,
                      try requiredDate(row, "token_expires_at") > now else {
                    throw OAuthControlStoreError.expired
                }
                guard replacement.familyID == family.familyID else {
                    throw OAuthControlStoreError.invalidInput
                }
                if requireActiveSubject {
                    try await requireActiveAccount(family.subject)
                }
                if row.column("used_at")?.isNull == false {
                    try await revokeFamily(family.familyID, now: now)
                    return true
                }
                try validate(tokens: replacement, for: family, now: now)
                _ = try await connection.query(
                    """
                    UPDATE oauth_control_refresh_tokens
                    SET used_at = ?
                    WHERE token_digest = ? AND used_at IS NULL
                    """,
                    [.integer(try timestamp(now)), blob(refreshTokenDigest)]
                )
                try await insertTokenPair(replacement)
                try await rewriteGrant(rewrittenGrant, of: family)
                return false
            }
        }
        if replayDetected { throw OAuthControlStoreError.replayDetected }
    }

    public func revokeTokenFamily(
        refreshTokenDigest: Data,
        now: Date = Date()
    ) async throws -> Bool {
        try validateDigest(refreshTokenDigest)
        return try await withConnectionGate {
            try await transaction {
                try await purgeExpiredLocked(now: now)
                let rows = try await connection.query(
                    "SELECT family_id FROM oauth_control_refresh_tokens WHERE token_digest = ?",
                    [blob(refreshTokenDigest)]
                )
                guard let rawID = try optionalRowText(rows.first, "family_id"),
                      let familyID = UUID(uuidString: rawID) else {
                    return false
                }
                try await revokeFamily(familyID, now: now)
                return true
            }
        }
    }

    public func revokeTokenFamily(
        familyID: UUID,
        now: Date = Date()
    ) async throws {
        try await withConnectionGate {
            try await transaction {
                try await purgeExpiredLocked(now: now)
                try await revokeFamily(familyID, now: now)
            }
        }
    }

    public func revokeTokenFamily(
        familyID: UUID,
        subject: String,
        now: Date = Date()
    ) async throws {
        guard !subject.isEmpty else { throw OAuthControlStoreError.invalidInput }
        try await withConnectionGate {
            try await transaction {
                try await purgeExpiredLocked(now: now)
                _ = try await connection.query(
                    """
                    UPDATE oauth_control_token_families
                    SET revoked_at = COALESCE(revoked_at, ?)
                    WHERE family_id = ? AND subject = ?
                    """,
                    [.integer(try timestamp(now)), .text(familyID.uuidString), .text(subject)]
                )
            }
        }
    }

    public func tokenFamilies(subject: String, now: Date = Date()) async throws -> [OAuthTokenFamily] {
        guard !subject.isEmpty else { throw OAuthControlStoreError.invalidInput }
        let instant = try timestamp(now)
        return try await withConnectionGate {
            let rows = try await connection.query(
                """
                SELECT family_id, subject, issuer, client_id, redirect_uri, scopes,
                       scopes_requested, scope_provenance, scope_provenance_requested,
                       dpop_jkt, client_assertion_key_id, client_assertion_algorithm,
                       client_assertion_jkt, refresh_token_allowed, expires_at, revoked_at,
                       created_at
                FROM oauth_control_token_families
                WHERE subject = ?
                  AND revoked_at IS NULL
                  AND expires_at > ?
                ORDER BY created_at, family_id
                """,
                [.text(subject), .integer(instant)]
            )
            return try rows.map(decodeFamily)
        }
    }

    // MARK: Durable replay claims

    public func claimDPoPReplay(
        digest: Data,
        expiresAt: Date,
        now: Date = Date()
    ) async throws -> Bool {
        try await claimReplay(
            table: "oauth_control_dpop_replays",
            digest: digest,
            clientID: nil,
            expiresAt: expiresAt,
            now: now
        )
    }

    public func claimClientAssertion(
        digest: Data,
        clientID: String,
        expiresAt: Date,
        now: Date = Date()
    ) async throws -> Bool {
        guard validText(clientID) else { throw OAuthControlStoreError.invalidInput }
        return try await claimReplay(
            table: "oauth_control_client_assertion_replays",
            digest: digest,
            clientID: clientID,
            expiresAt: expiresAt,
            now: now
        )
    }

    /// Reserves a verified delegation in its own durable namespace. The
    /// digest is HMAC-protected by SwanOAuth before it reaches SQLite, and
    /// `claimReplay` performs the purge, uniqueness check, and insert inside
    /// one `BEGIN IMMEDIATE` transaction across reopened processes.
    public func claimSpaceDelegation(
        digest: Data,
        expiresAt: Date,
        now: Date = Date()
    ) async throws -> Bool {
        try validateDigest(digest)
        guard expiresAt > now else { throw OAuthControlStoreError.expired }
        return try await withConnectionGate {
            try await transaction {
                try await purgeExpiredLocked(now: now)
                let rows = try await connection.query(
                    "SELECT expires_at FROM permissioned_space_delegation_replays WHERE jti_digest = ?",
                    [blob(digest)]
                )
                if let row = rows.first {
                    if try requiredDate(row, "expires_at") > now {
                        return false
                    }
                    _ = try await connection.query(
                        """
                        DELETE FROM permissioned_space_delegation_replays
                        WHERE jti_digest = ? AND expires_at <= ?
                        """,
                        [blob(digest), .integer(try timestamp(now))]
                    )
                }
                try await requireInsertionCapacity(
                    table: "permissioned_space_delegation_replays",
                    keyColumn: "jti_digest",
                    key: blob(digest),
                    maximumRows:
                        oauthControlStorageLimits.spaceDelegationReplays
                )
                _ = try await connection.query(
                    """
                    INSERT INTO permissioned_space_delegation_replays(
                        jti_digest, expires_at
                    ) VALUES (?, ?)
                    """,
                    [blob(digest), .integer(try timestamp(expiresAt))]
                )
                return true
            }
        }
    }

    // MARK: Space credential revocations

    /// Control schema v9 (atproto#5567): the repo host's revocation list.
    /// Purely additive; already-applied migrations are untouched. A row is a
    /// 32-byte digest of `(space, jti)` and the instant (microseconds) until
    /// which it must be honoured.
    func migrateSpaceCredentialRevocationsV9() async throws {
        let marker = try await connection.query(
            "SELECT 1 FROM control_schema_migrations WHERE version = 9 LIMIT 1"
        )
        guard marker.isEmpty else { return }
        _ = try await connection.query(
            """
            CREATE TABLE IF NOT EXISTS permissioned_space_credential_revocations (
                revocation_digest BLOB PRIMARY KEY
                    CHECK(length(revocation_digest) = 32),
                retain_until INTEGER NOT NULL CHECK(retain_until >= 0)
            ) WITHOUT ROWID
            """
        )
        _ = try await connection.query(
            """
            CREATE INDEX IF NOT EXISTS permissioned_space_credential_revocation_cleanup
            ON permissioned_space_credential_revocations(retain_until, revocation_digest)
            """
        )
        _ = try await connection.query(
            "INSERT INTO control_schema_migrations(version, applied_at) VALUES (9, unixepoch())"
        )
    }

    /// Records a batch of revocations in one `BEGIN IMMEDIATE` transaction.
    /// Repeats are idempotent and only ever extend retention; a full table
    /// fails closed as unavailable so the authority retries later rather
    /// than the host silently dropping a revocation.
    public func recordSpaceCredentialRevocations(
        digests: [Data],
        retainUntil: Date,
        now: Date = Date()
    ) async throws {
        guard !digests.isEmpty, digests.count <= 100 else {
            throw OAuthControlStoreError.invalidInput
        }
        for digest in digests { try validateDigest(digest) }
        guard retainUntil > now else { throw OAuthControlStoreError.invalidInput }
        let retain = try timestamp(retainUntil)
        try await withConnectionGate {
            try await transaction {
                try await purgeExpiredLocked(now: now)
                for digest in Set(digests) {
                    try await requireInsertionCapacity(
                        table: "permissioned_space_credential_revocations",
                        keyColumn: "revocation_digest",
                        key: blob(digest),
                        maximumRows: oauthControlStorageLimits.spaceCredentialRevocations
                    )
                    _ = try await connection.query(
                        """
                        INSERT INTO permissioned_space_credential_revocations(
                            revocation_digest, retain_until
                        ) VALUES (?, ?)
                        ON CONFLICT(revocation_digest) DO UPDATE SET
                            retain_until = MAX(retain_until, excluded.retain_until)
                        """,
                        [blob(digest), .integer(retain)]
                    )
                }
            }
        }
    }

    public func isSpaceCredentialRevoked(digest: Data, now: Date = Date()) async throws -> Bool {
        try validateDigest(digest)
        let current = try timestamp(now)
        return try await withConnectionGate {
            let rows = try await connection.query(
                """
                SELECT 1 FROM permissioned_space_credential_revocations
                WHERE revocation_digest = ? AND retain_until > ?
                LIMIT 1
                """,
                [blob(digest), .integer(current)]
            )
            return !rows.isEmpty
        }
    }

    /// One attestation claim is one `BEGIN IMMEDIATE` transaction containing
    /// only bounded local SQLite work. Metadata/JWKS resolution and signature
    /// verification must already be complete before this method is invoked.
    public func claimSpaceClientAttestation(
        digest: Data,
        expiresAt: Date,
        now: Date = Date()
    ) async throws -> Bool {
        try validateDigest(digest)
        guard expiresAt > now else { throw OAuthControlStoreError.expired }
        return try await withConnectionGate {
            try await transaction {
                try await purgeExpiredLocked(now: now)
                let rows = try await connection.query(
                    """
                    SELECT expires_at
                    FROM permissioned_space_client_attestation_replays
                    WHERE replay_digest = ?
                    """,
                    [blob(digest)]
                )
                if let row = rows.first {
                    if try requiredDate(row, "expires_at") > now {
                        return false
                    }
                    _ = try await connection.query(
                        """
                        DELETE FROM
                            permissioned_space_client_attestation_replays
                        WHERE replay_digest = ? AND expires_at <= ?
                        """,
                        [blob(digest), .integer(try timestamp(now))]
                    )
                }
                try await requireInsertionCapacity(
                    table:
                        "permissioned_space_client_attestation_replays",
                    keyColumn: "replay_digest",
                    key: blob(digest),
                    maximumRows:
                        oauthControlStorageLimits
                            .spaceClientAttestationReplays
                )
                _ = try await connection.query(
                    """
                    INSERT INTO permissioned_space_client_attestation_replays(
                        replay_digest, expires_at
                    ) VALUES (?, ?)
                    """,
                    [blob(digest), .integer(try timestamp(expiresAt))]
                )
                return true
            }
        }
    }

    public func purgeExpiredOAuthControlState(now: Date = Date()) async throws {
        try await withConnectionGate {
            try await transaction {
                try await purgeExpiredLocked(now: now)
            }
        }
    }

    // MARK: Transactional helpers

    func requireInsertionCapacity(
        table: String,
        keyColumn: String,
        key: SQLiteData,
        maximumRows: Int
    ) async throws {
        precondition(maximumRows > 0)
        let existing = try await connection.query(
            "SELECT 1 FROM \(table) WHERE \(keyColumn) = ? LIMIT 1",
            [key]
        )
        guard existing.isEmpty else { return }
        let countRows = try await connection.query(
            "SELECT COUNT(*) AS row_count FROM \(table)"
        )
        guard countRows.count == 1,
              case let .integer(rowCount) =
              countRows[0].column("row_count"),
              rowCount >= 0 else {
            throw OAuthControlStoreError.malformedRecord
        }
        guard rowCount < maximumRows else {
            throw SwanError.unavailable(
                "OAuth control state capacity is exhausted"
            )
        }
    }

    private func issueClientMetadataFetchTicketLocked(
        clientID: String,
        now: Date
    ) async throws -> OAuthClientMetadataFetchTicket {
        try await requireInsertionCapacity(
            table: "oauth_control_client_metadata_freshness",
            keyColumn: "client_id",
            key: .text(clientID),
            maximumRows: oauthControlStorageLimits.clientMetadataFreshness
        )
        let retainUntil = try timestamp(
            now.addingTimeInterval(Self.clientMetadataFetchTicketRetention)
        )
        _ = try await connection.query(
            """
            UPDATE oauth_control_client_metadata_generation
            SET last_generation = last_generation + 1
            WHERE singleton = 1 AND last_generation < ?
            """,
            [.integer(Int.max)]
        )
        let changed = try await connection.query(
            "SELECT changes() AS changed_count"
        )
        guard changed.count == 1,
              changed[0].column("changed_count")?.integer == 1 else {
            throw OAuthControlStoreError.malformedRecord
        }
        let generationRows = try await connection.query(
            """
            SELECT last_generation
            FROM oauth_control_client_metadata_generation
            WHERE singleton = 1
            """
        )
        guard generationRows.count == 1,
              case let .integer(nextGeneration) =
              generationRows[0].column("last_generation"),
              nextGeneration > 0 else {
            throw OAuthControlStoreError.malformedRecord
        }
        // `MAX` is what makes the short ticket retention safe to compose:
        // starting a new fetch for an already published client can only ever
        // extend that client's hour-long retention, never shorten it to the
        // 60 s unpublished window.
        _ = try await connection.query(
            """
            INSERT INTO oauth_control_client_metadata_freshness(
                client_id, latest_generation, published_generation,
                retain_until
            ) VALUES (?, ?, ?, ?)
            ON CONFLICT(client_id) DO UPDATE SET
                latest_generation = excluded.latest_generation,
                retain_until = MAX(
                    oauth_control_client_metadata_freshness.retain_until,
                    excluded.retain_until
                )
            """,
            [
                .text(clientID),
                .integer(nextGeneration),
                .integer(nextGeneration - 1),
                .integer(retainUntil),
            ]
        )
        return OAuthClientMetadataFetchTicket(
            clientID: clientID,
            generation: Int64(nextGeneration)
        )
    }

    private func markClientMetadataFetchPublishedLocked(
        _ ticket: OAuthClientMetadataFetchTicket,
        now: Date
    ) async throws {
        guard ticket.generation > 0,
              ticket.generation <= Int64(Int.max) else {
            throw OAuthControlStoreError.invalidInput
        }
        // Publication is what earns the long retention. Extending it here
        // rather than at ticket issue means an unpublished row never holds a
        // slot in the bounded table for more than the fetch window.
        let retainUntil = try timestamp(
            now.addingTimeInterval(Self.clientMetadataFreshnessRetention)
        )
        _ = try await connection.query(
            """
            UPDATE oauth_control_client_metadata_freshness
            SET published_generation = ?,
                retain_until = MAX(retain_until, ?)
            WHERE client_id = ? AND latest_generation >= ?
              AND published_generation < ?
            """,
            [
                .integer(Int(ticket.generation)),
                .integer(retainUntil),
                .text(ticket.clientID),
                .integer(Int(ticket.generation)),
                .integer(Int(ticket.generation)),
            ]
        )
        let rows = try await connection.query(
            "SELECT changes() AS changed_count"
        )
        guard rows.count == 1,
              rows[0].column("changed_count")?.integer == 1 else {
            throw OAuthControlStoreError.malformedRecord
        }
    }

    private func migrateWithBusyRetry() async throws {
        var delay = Self.migrationBusyInitialDelayNanoseconds
        for attempt in 0 ..< Self.migrationBusyRetryLimit {
            do {
                try await migrateWithoutGate()
                return
            } catch {
                guard isRetryableMigrationLock(error),
                      attempt + 1 < Self.migrationBusyRetryLimit else {
                    throw error
                }
                try await Task.sleep(nanoseconds: delay)
                delay = min(delay * 2, Self.migrationBusyMaximumDelayNanoseconds)
            }
        }
        preconditionFailure("migration retry loop must either return or throw")
    }

    private func migrateWithoutGate() async throws {
        // These PRAGMAs configure this connection and must remain outside the
        // DDL transaction. All schema inspection, CREATE, ALTER, trigger, and
        // index work below is one `BEGIN IMMEDIATE` transaction so two Swan
        // processes cold-starting an old control DB cannot race an additive
        // column migration.
        let pragmas = descriptorBackedRestore
            ? ["PRAGMA busy_timeout=5000", "PRAGMA journal_mode=MEMORY", "PRAGMA foreign_keys=ON"]
            : SQLiteLayout.controlConnectionPragmas
        for statement in pragmas {
            _ = try await connection.query(statement)
        }
        try await transaction {
            for statement in SQLiteLayout.controlMigrations.dropFirst(
                SQLiteLayout.controlConnectionPragmas.count
            ) {
                _ = try await connection.query(statement)
            }
            // `CREATE TABLE IF NOT EXISTS` preserves already-deployed control
            // databases, so evolving a durable binding needs explicit additive
            // columns. Existing identifier-only rows are rejected on decode
            // rather than downgraded to public clients.
            try await addColumnIfMissing(
                table: "oauth_control_token_families",
                column: "client_assertion_algorithm",
                definition: "TEXT"
            )
            try await addColumnIfMissing(
                table: "oauth_control_token_families",
                column: "client_assertion_jkt",
                definition: "TEXT"
            )
            try await addColumnIfMissing(
                table: "oauth_control_par_requests",
                column: "client_assertion_algorithm",
                definition: "TEXT"
            )
            try await addColumnIfMissing(
                table: "oauth_control_par_requests",
                column: "client_assertion_jkt",
                definition: "TEXT"
            )
            try await addColumnIfMissing(
                table: "oauth_control_token_families",
                column: "refresh_token_allowed",
                definition: "INTEGER NOT NULL DEFAULT 1 CHECK(refresh_token_allowed IN (0, 1))"
            )
            try await addColumnIfMissing(
                table: "oauth_control_par_requests",
                column: "refresh_token_allowed",
                definition: "INTEGER NOT NULL DEFAULT 1 CHECK(refresh_token_allowed IN (0, 1))"
            )
            // Additive `created_at` for the portal connected-apps projection.
            // Existing families (NULL) fall back to their expiry; new inserts
            // always write the column.
            try await addColumnIfMissing(
                table: "oauth_control_token_families",
                column: "created_at",
                definition: "INTEGER"
            )
            _ = try await connection.query(
                "UPDATE oauth_control_token_families SET created_at = expires_at WHERE created_at IS NULL"
            )
            // Additive schema, but review it as an AUTHORIZATION change: unlike
            // `dpop_jkt` / `client_assertion_*`, which are inert until a binding
            // is presented, `scopes_requested` sits on the refresh path from the
            // moment the first resolved grant is written (spec §6.7). NULL means
            // "requested == scopes", never "unknown" — which is what makes
            // `family.scopesRequested ?? family.scopes` total for every
            // pre-migration row (§9-D20).
            try await addColumnIfMissing(
                table: "oauth_control_token_families",
                column: "scopes_requested",
                definition: "BLOB"
            )
            // Provenance is durable because a serialised scope string is a lossy
            // projection in both directions (§9-D23): resolving `self` invents
            // statedness, canonical serialisation destroys it.
            try await addColumnIfMissing(
                table: "oauth_control_token_families",
                column: "scope_provenance",
                definition: "BLOB"
            )
            try await addColumnIfMissing(
                table: "oauth_control_par_requests",
                column: "scope_provenance",
                definition: "BLOB"
            )
            // Additive, and on the same authorization path as `scopes_requested`
            // rather than beside it: refresh re-derives the grant from the
            // requested set, and this is the provenance that derivation carries
            // forward (§5.7.5). NULL beside a NON-NULL `scopes_requested` is the
            // one shape that means "written before this column existed", and
            // refresh reads it as "leave this family's grant frozen" — not as
            // "the client stated nothing", which would close both §9-D23 fences
            // on a live grant.
            try await addColumnIfMissing(
                table: "oauth_control_token_families",
                column: "scope_provenance_requested",
                definition: "BLOB"
            )
            try await addColumnIfMissing(
                table: "oauth_control_client_metadata_freshness",
                column: "published_generation",
                definition: "INTEGER NOT NULL DEFAULT 0 CHECK(published_generation >= 0)"
            )
            try await addColumnIfMissing(
                table: "oauth_control_client_metadata_freshness",
                column: "retain_until",
                definition: "INTEGER NOT NULL DEFAULT 0 CHECK(retain_until >= 0)"
            )
            _ = try await connection.query(
                """
                INSERT INTO oauth_control_client_metadata_generation(
                    singleton, last_generation
                )
                VALUES (
                    1,
                    COALESCE((
                        SELECT MAX(latest_generation)
                        FROM oauth_control_client_metadata_freshness
                    ), 0)
                )
                ON CONFLICT(singleton) DO UPDATE SET
                    last_generation = MAX(
                        oauth_control_client_metadata_generation.last_generation,
                        excluded.last_generation
                    )
                """
            )
            _ = try await connection.query(
                """
                CREATE INDEX IF NOT EXISTS
                    oauth_control_client_metadata_freshness_cleanup
                ON oauth_control_client_metadata_freshness(
                    retain_until, client_id
                )
                """
            )
            try await migrateAccountControlSchema()
            try await migratePublicLifecycleCompletionAnchorsIfNeeded()
        }
    }

    func addColumnIfMissing(table: String, column: String, definition: String) async throws {
        let columns = try await connection.query("PRAGMA table_info(\(table))")
        guard !columns.contains(where: { $0.column("name")?.string == column }) else { return }
        _ = try await connection.query("ALTER TABLE \(table) ADD COLUMN \(column) \(definition)")
    }

    func withConnectionGate<T: Sendable>(
        _ body: () async throws -> T
    ) async throws -> T {
        try await connectionGate.acquire()
        do {
            try Task.checkCancellation()
            let result = try await body()
            await connectionGate.release()
            return result
        } catch {
            await connectionGate.release()
            throw error
        }
    }

    func transaction<T: Sendable>(
        _ body: () async throws -> T
    ) async throws -> T {
        _ = try await connection.query("BEGIN IMMEDIATE")
        activeWriteTransactions += 1
        do {
            let result = try await body()
            _ = try await connection.query("COMMIT")
            activeWriteTransactions -= 1
            if let commitBarrier { try await commitBarrier() }
            return result
        } catch {
            _ = try? await connection.query("ROLLBACK")
            activeWriteTransactions -= 1
            throw error
        }
    }

    /// See `SQLiteAccountDatabase.installCommitBarrier(_:)`.
    public func installCommitBarrier(_ barrier: SQLiteLayout.CommitBarrier?) async throws {
        commitBarrier = barrier
        _ = try await connection.query(
            barrier == nil ? "PRAGMA wal_autocheckpoint=1000" : "PRAGMA wal_autocheckpoint=0"
        )
    }

    func hasActiveWriteTransactionForTesting() -> Bool {
        activeWriteTransactions > 0
    }

    @_spi(Testing)
    public func setBeforeRotationCommitForTesting(
        _ hook: (@Sendable () async throws -> Void)?
    ) {
        beforeRotationCommitForTesting = hook
    }

    @_spi(Testing)
    public func setConnectionGateWaiterEnqueuedForTesting(
        _ hook: (@Sendable () -> Void)?
    ) async {
        await connectionGate.setWaiterEnqueuedForTesting(hook)
    }

    func configureOAuthControlStorageLimitsForTesting(
        _ limits: OAuthControlStorageLimits
    ) {
        precondition(activeWriteTransactions == 0)
        oauthControlStorageLimits = limits
    }

    private func isRetryableMigrationLock(_ error: any Error) -> Bool {
        guard let sqliteError = error as? SQLiteError else { return false }
        switch sqliteError.reason {
        case .busy, .busyInRecovery, .busyInSnapshot, .busyTimeout,
             .locked, .lockedBySharedCache:
            return true
        default:
            return false
        }
    }

    private func purgeExpiredLocked(now: Date) async throws {
        let nowTimestamp = try timestamp(now)
        _ = try await connection.query(
            """
            DELETE FROM oauth_control_client_metadata
            WHERE client_id IN (
                SELECT client_id
                FROM oauth_control_client_metadata
                WHERE expires_at <= ?
                ORDER BY expires_at, client_id
                LIMIT ?
            )
            """,
            [
                .integer(nowTimestamp),
                .integer(Self.oauthCleanupBatchSize),
            ]
        )
        _ = try await connection.query(
            """
            DELETE FROM oauth_control_client_metadata_freshness
            WHERE client_id IN (
                SELECT freshness.client_id
                FROM oauth_control_client_metadata_freshness AS freshness
                LEFT JOIN oauth_control_client_metadata AS metadata
                    ON metadata.client_id = freshness.client_id
                WHERE freshness.retain_until <= ?
                  AND metadata.client_id IS NULL
                ORDER BY freshness.retain_until, freshness.client_id
                LIMIT ?
            )
            """,
            [
                .integer(nowTimestamp),
                .integer(Self.oauthCleanupBatchSize),
            ]
        )
        _ = try await connection.query(
            """
            DELETE FROM oauth_control_par_requests
            WHERE request_digest IN (
                SELECT request_digest
                FROM oauth_control_par_requests
                WHERE expires_at <= ?
                ORDER BY expires_at, request_digest
                LIMIT ?
            )
            """,
            [
                .integer(nowTimestamp),
                .integer(Self.oauthCleanupBatchSize),
            ]
        )
        _ = try await connection.query(
            """
            DELETE FROM oauth_control_par_state_replays
            WHERE state_digest IN (
                SELECT state_digest
                FROM oauth_control_par_state_replays
                WHERE expires_at <= ?
                ORDER BY expires_at, state_digest
                LIMIT ?
            )
            """,
            [
                .integer(nowTimestamp),
                .integer(Self.oauthCleanupBatchSize),
            ]
        )
        // Unredeemed codes have no sessions to protect. Redeemed codes remain
        // until family expiry so their replay sentinel survives code expiry.
        _ = try await connection.query(
            """
            DELETE FROM oauth_control_authorization_codes
            WHERE code_digest IN (
                SELECT code_digest
                FROM oauth_control_authorization_codes
                WHERE consumed_at IS NULL AND expires_at <= ?
                ORDER BY expires_at, code_digest
                LIMIT ?
            )
            """,
            [
                .integer(nowTimestamp),
                .integer(Self.oauthCleanupBatchSize),
            ]
        )
        _ = try await connection.query(
            """
            DELETE FROM oauth_control_authorization_codes
            WHERE code_digest IN (
                SELECT code_digest
                FROM oauth_control_authorization_codes
                WHERE consumed_at IS NOT NULL AND reuse_expires_at <= ?
                ORDER BY reuse_expires_at, code_digest
                LIMIT ?
            )
            """,
            [
                .integer(nowTimestamp),
                .integer(Self.oauthCleanupBatchSize),
            ]
        )
        _ = try await connection.query(
            """
            DELETE FROM oauth_control_access_tokens
            WHERE token_digest IN (
                SELECT token_digest
                FROM oauth_control_access_tokens
                WHERE expires_at <= ?
                ORDER BY expires_at, token_digest
                LIMIT ?
            )
            """,
            [
                .integer(nowTimestamp),
                .integer(Self.oauthCleanupBatchSize),
            ]
        )
        _ = try await connection.query(
            """
            DELETE FROM oauth_control_refresh_tokens
            WHERE token_digest IN (
                SELECT token_digest
                FROM oauth_control_refresh_tokens
                WHERE expires_at <= ?
                ORDER BY expires_at, token_digest
                LIMIT ?
            )
            """,
            [
                .integer(nowTimestamp),
                .integer(Self.oauthCleanupBatchSize),
            ]
        )
        _ = try await connection.query(
            """
            DELETE FROM oauth_control_dpop_replays
            WHERE jti_digest IN (
                SELECT jti_digest
                FROM oauth_control_dpop_replays
                WHERE expires_at <= ?
                ORDER BY expires_at, jti_digest
                LIMIT ?
            )
            """,
            [
                .integer(nowTimestamp),
                .integer(Self.oauthCleanupBatchSize),
            ]
        )
        _ = try await connection.query(
            """
            DELETE FROM oauth_control_client_assertion_replays
            WHERE jti_digest IN (
                SELECT jti_digest
                FROM oauth_control_client_assertion_replays
                WHERE expires_at <= ?
                ORDER BY expires_at, jti_digest
                LIMIT ?
            )
            """,
            [
                .integer(nowTimestamp),
                .integer(Self.oauthCleanupBatchSize),
            ]
        )
        _ = try await connection.query(
            """
            DELETE FROM permissioned_space_delegation_replays
            WHERE jti_digest IN (
                SELECT jti_digest
                FROM permissioned_space_delegation_replays
                WHERE expires_at <= ?
                ORDER BY expires_at, jti_digest
                LIMIT ?
            )
            """,
            [
                .integer(nowTimestamp),
                .integer(Self.oauthCleanupBatchSize),
            ]
        )
        // Only rows whose retention deadline has passed: a revocation must
        // stay visible for its whole window (see SpaceCredentialRevocationStore).
        _ = try await connection.query(
            """
            DELETE FROM permissioned_space_credential_revocations
            WHERE revocation_digest IN (
                SELECT revocation_digest
                FROM permissioned_space_credential_revocations
                WHERE retain_until <= ?
                ORDER BY retain_until, revocation_digest
                LIMIT ?
            )
            """,
            [
                .integer(nowTimestamp),
                .integer(Self.oauthCleanupBatchSize),
            ]
        )
        _ = try await connection.query(
            """
            DELETE FROM permissioned_space_client_attestation_replays
            WHERE replay_digest IN (
                SELECT replay_digest
                FROM permissioned_space_client_attestation_replays
                WHERE expires_at <= ?
                ORDER BY expires_at, replay_digest
                LIMIT ?
            )
            """,
            [
                .integer(nowTimestamp),
                .integer(Self.oauthCleanupBatchSize),
            ]
        )
        // Never let a family deletion cascade through an attacker-sized child
        // set. Expired children are paged out above; the family becomes
        // eligible only after every child namespace is empty.
        _ = try await connection.query(
            """
            DELETE FROM oauth_control_token_families
            WHERE family_id IN (
                SELECT family.family_id
                FROM oauth_control_token_families AS family
                WHERE family.expires_at <= ?
                  AND NOT EXISTS (
                        SELECT 1 FROM oauth_control_authorization_codes c
                        WHERE c.family_id = family.family_id
                    )
                  AND NOT EXISTS (
                        SELECT 1 FROM oauth_control_access_tokens a
                        WHERE a.family_id = family.family_id
                    )
                  AND NOT EXISTS (
                        SELECT 1 FROM oauth_control_refresh_tokens r
                        WHERE r.family_id = family.family_id
                    )
                ORDER BY family.expires_at, family.family_id
                LIMIT ?
            )
            """,
            [
                .integer(nowTimestamp),
                .integer(Self.oauthCleanupBatchSize),
            ]
        )
    }

    private func claimReplay(
        table: String,
        digest: Data,
        clientID: String?,
        expiresAt: Date,
        now: Date
    ) async throws -> Bool {
        try validateDigest(digest)
        guard expiresAt > now else { throw OAuthControlStoreError.expired }
        return try await withConnectionGate {
            try await transaction {
                try await purgeExpiredLocked(now: now)
                let rows = try await connection.query(
                    "SELECT expires_at FROM \(table) WHERE jti_digest = ?",
                    [blob(digest)]
                )
                if let row = rows.first {
                    if try requiredDate(row, "expires_at") > now {
                        return false
                    }
                    _ = try await connection.query(
                        """
                        DELETE FROM \(table)
                        WHERE jti_digest = ? AND expires_at <= ?
                        """,
                        [blob(digest), .integer(try timestamp(now))]
                    )
                }
                try await requireInsertionCapacity(
                    table: table,
                    keyColumn: "jti_digest",
                    key: blob(digest),
                    maximumRows: clientID == nil
                        ? oauthControlStorageLimits.dpopReplays
                        : oauthControlStorageLimits.clientAssertionReplays
                )
                if let clientID {
                    _ = try await connection.query(
                        """
                        INSERT INTO oauth_control_client_assertion_replays(
                            jti_digest, client_id, expires_at
                        ) VALUES (?, ?, ?)
                        """,
                        [blob(digest), .text(clientID), .integer(try timestamp(expiresAt))]
                    )
                } else {
                    _ = try await connection.query(
                        """
                        INSERT INTO oauth_control_dpop_replays(jti_digest, expires_at)
                        VALUES (?, ?)
                        """,
                        [blob(digest), .integer(try timestamp(expiresAt))]
                    )
                }
                return true
            }
        }
    }

    private func insertFamily(_ family: OAuthTokenFamily, now: Date) async throws {
        // Every caller of this is a MINT — `storeAuthorizationCode` and
        // `issueTokenPair` — so stage G's strict half belongs here. Rotation
        // now DOES rewrite a family row (`rewriteGrant`), and deliberately does
        // not repeat this gate: see that method for why re-parsing on a rewrite
        // would lock a live session out.
        try validateNewlyMintedScopes(family.binding.scopes)
        try await requireInsertionCapacity(
            table: "oauth_control_token_families",
            keyColumn: "family_id",
            key: .text(family.familyID.uuidString),
            maximumRows: oauthControlStorageLimits.tokenFamilies
        )
        _ = try await connection.query(
            """
            INSERT INTO oauth_control_token_families(
                family_id, subject, issuer, client_id, redirect_uri, scopes,
                scopes_requested, scope_provenance, scope_provenance_requested,
                dpop_jkt, client_assertion_key_id, client_assertion_algorithm,
                client_assertion_jkt, refresh_token_allowed, expires_at, revoked_at,
                created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                .text(family.familyID.uuidString), .text(family.subject),
                .text(family.binding.issuer), .text(family.binding.clientID),
                .text(family.binding.redirectURI), blob(try encodeScopes(family.binding.scopes)),
                try encodeOptionalScopes(family.binding.scopesRequested),
                try encodeProvenance(family.binding.scopeProvenance),
                // `encodePresentProvenance`, not `encodeProvenance`: an EMPTY
                // requested-side map is a real answer ("the client stated
                // nothing anywhere") and must not collapse to NULL, which on
                // this column means "written by an older binary" and freezes the
                // grant on every future refresh.
                try encodePresentProvenance(family.binding.scopeProvenanceRequested),
                optionalText(family.binding.dpopJKT),
                optionalText(family.binding.confidentialClientKey?.keyID),
                optionalText(family.binding.confidentialClientKey?.algorithm),
                optionalText(family.binding.confidentialClientKey?.keyThumbprint),
                .integer(family.binding.refreshTokenAllowed ? 1 : 0),
                .integer(try timestamp(family.expiresAt)),
                family.revokedAt.map { try? timestamp($0) }.flatMap { $0 }.map(SQLiteData.integer) ?? .null,
                .integer(try timestamp(family.createdAt ?? now)),
            ]
        )
    }

    /// Writes a refresh-time re-derived grant into its family row.
    ///
    /// **Called only from inside the rotation transaction**, after the `used_at`
    /// CAS has been won. That placement is the whole atomicity argument: a
    /// concurrent redemption of the same token either loses the CAS — in which
    /// case it revokes the family and never reaches here — or has not started,
    /// because `BEGIN IMMEDIATE` serialises the two. There is no interleaving in
    /// which one refresh's digests pair with another's scopes.
    ///
    /// `nil`, or a grant equal to the stored one, writes nothing at all. A
    /// resolver that keeps answering the same document is the common case, and
    /// re-writing an identical row on every rotation is pure churn.
    ///
    /// The scopes are validated as `validScope` (via `encodeScopes`) and for the
    /// base-scope floor, but **deliberately not re-parsed**. Stage G's strict
    /// half belongs to mint: a live family may legitimately hold a scope a newer
    /// grammar cannot parse, and rejecting one here would lock that session out
    /// permanently over a scope the client is not using (§9-D5, §7.5 item 4).
    /// The floor check is not optional in the same way — a set that fails it
    /// would decode as `malformedRecord` on the very next read, so refusing the
    /// rotation is strictly better than writing a row nothing can load.
    private func rewriteGrant(
        _ grant: OAuthRefreshedGrant?,
        of family: OAuthTokenFamily
    ) async throws {
        guard let grant,
              grant.scopes != family.binding.scopes
                  || grant.scopeProvenance != (family.binding.scopeProvenance ?? OAuthScopeProvenance())
        else { return }
        guard hasATProtocolResourceScope(grant.scopes) else {
            throw OAuthControlStoreError.invalidInput
        }
        _ = try await connection.query(
            """
            UPDATE oauth_control_token_families
            SET scopes = ?, scope_provenance = ?
            WHERE family_id = ?
            """,
            [
                blob(try encodeScopes(grant.scopes)),
                try encodeProvenance(grant.scopeProvenance.restricted(to: grant.scopes)),
                .text(family.familyID.uuidString),
            ]
        )
    }

    private func insertTokenPair(_ tokens: OAuthIssuedTokenDigests) async throws {
        try await requireInsertionCapacity(
            table: "oauth_control_access_tokens",
            keyColumn: "token_digest",
            key: blob(tokens.accessTokenDigest),
            maximumRows: oauthControlStorageLimits.accessTokens
        )
        _ = try await connection.query(
            """
            INSERT INTO oauth_control_access_tokens(token_digest, family_id, expires_at)
            VALUES (?, ?, ?)
            """,
            [
                blob(tokens.accessTokenDigest), .text(tokens.familyID.uuidString),
                .integer(try timestamp(tokens.accessExpiresAt)),
            ]
        )
        if let refreshTokenDigest = tokens.refreshTokenDigest,
           let refreshExpiresAt = tokens.refreshExpiresAt {
            try await requireInsertionCapacity(
                table: "oauth_control_refresh_tokens",
                keyColumn: "token_digest",
                key: blob(refreshTokenDigest),
                maximumRows: oauthControlStorageLimits.refreshTokens
            )
            _ = try await connection.query(
                """
                INSERT INTO oauth_control_refresh_tokens(token_digest, family_id, expires_at, used_at)
                VALUES (?, ?, ?, NULL)
                """,
                [
                    blob(refreshTokenDigest), .text(tokens.familyID.uuidString),
                    .integer(try timestamp(refreshExpiresAt)),
                ]
            )
        }
    }

    private func revokeFamily(_ familyID: UUID, now: Date) async throws {
        _ = try await connection.query(
            """
            UPDATE oauth_control_token_families
            SET revoked_at = COALESCE(revoked_at, ?)
            WHERE family_id = ?
            """,
            [.integer(try timestamp(now)), .text(familyID.uuidString)]
        )
    }

    /// Account lifecycle is authority state, not a cache hint.  This helper
    /// is invoked inside the same `BEGIN IMMEDIATE` transaction that consumes
    /// a code or rotates a refresh token, closing the consent-to-token race.
    private func requireActiveAccount(_ did: String) async throws {
        let rows = try await connection.query(
            "SELECT 1 FROM accounts WHERE did = ? AND status = 'active'",
            [.text(did)]
        )
        guard !rows.isEmpty else { throw OAuthControlStoreError.bindingMismatch }
    }

    private func loadFamily(_ familyID: UUID) async throws -> OAuthTokenFamily {
        let rows = try await connection.query(
            """
            SELECT family_id, subject, issuer, client_id, redirect_uri, scopes,
                   scopes_requested, scope_provenance, scope_provenance_requested,
                   dpop_jkt, client_assertion_key_id, client_assertion_algorithm,
                   client_assertion_jkt, refresh_token_allowed, expires_at, revoked_at,
                   created_at
            FROM oauth_control_token_families
            WHERE family_id = ?
            """,
            [.text(familyID.uuidString)]
        )
        guard let row = rows.first else { throw OAuthControlStoreError.notFound }
        return try decodeFamily(row)
    }

    private var codeSelectSQL: String {
        """
        SELECT c.family_id, c.code_challenge_method, c.code_challenge_s256, c.expires_at,
               c.reuse_expires_at, c.consumed_at,
               f.subject, f.issuer, f.client_id, f.redirect_uri, f.scopes,
               f.scopes_requested, f.scope_provenance, f.scope_provenance_requested,
               f.dpop_jkt, f.client_assertion_key_id, f.client_assertion_algorithm,
               f.client_assertion_jkt, f.refresh_token_allowed, f.expires_at AS family_expires_at,
               f.revoked_at, f.created_at
        FROM oauth_control_authorization_codes c
        JOIN oauth_control_token_families f ON f.family_id = c.family_id
        WHERE c.code_digest = ?
        """
    }

    private var refreshSelectSQL: String {
        """
        SELECT f.family_id, f.subject, f.issuer, f.client_id, f.redirect_uri,
               f.scopes, f.scopes_requested, f.scope_provenance,
               f.scope_provenance_requested,
               f.dpop_jkt, f.client_assertion_key_id,
               f.client_assertion_algorithm, f.client_assertion_jkt, f.refresh_token_allowed, f.expires_at,
               f.revoked_at, f.created_at, r.expires_at AS token_expires_at, r.used_at
        FROM oauth_control_refresh_tokens r
        JOIN oauth_control_token_families f ON f.family_id = r.family_id
        WHERE r.token_digest = ?
        """
    }

    // MARK: Strict decoding and validation

    private func decodePAR(
        _ row: SQLiteRow,
        digest: Data
    ) throws -> OAuthPushedAuthorizationRequest {
        OAuthPushedAuthorizationRequest(
            requestDigest: digest,
            binding: try decodeBinding(row),
            state: try requiredText(row, "state"),
            stateDigest: try requiredBlob(row, "state_digest"),
            codeChallengeMethod: try decodeChallengeMethod(row),
            codeChallengeS256: try requiredText(row, "code_challenge_s256"),
            expiresAt: try requiredDate(row, "expires_at")
        )
    }

    private func decodeCode(_ row: SQLiteRow, digest: Data) throws -> OAuthAuthorizationCode {
        guard let familyID = UUID(uuidString: try requiredText(row, "family_id")) else {
            throw OAuthControlStoreError.malformedRecord
        }
        let code = OAuthAuthorizationCode(
            codeDigest: digest,
            familyID: familyID,
            subject: try requiredText(row, "subject"),
            binding: try decodeBinding(row),
            codeChallengeMethod: try decodeChallengeMethod(row),
            codeChallengeS256: try requiredText(row, "code_challenge_s256"),
            expiresAt: try requiredDate(row, "expires_at"),
            familyExpiresAt: try requiredDate(row, "family_expires_at"),
            consumedAt: try optionalDate(row, "consumed_at")
        )
        do {
            try validate(code: code, now: Date.distantPast, permitExpired: true)
        } catch {
            // Rows crossed a durable trust boundary. Never reinterpret a
            // malformed binding as an ordinary request-validation failure.
            throw OAuthControlStoreError.malformedRecord
        }
        return code
    }

    private func decodeChallengeMethod(_ row: SQLiteRow) throws -> OAuthCodeChallengeMethod {
        guard let method = OAuthCodeChallengeMethod(
            rawValue: try requiredText(row, "code_challenge_method")
        ) else {
            throw OAuthControlStoreError.malformedRecord
        }
        return method
    }

    private func decodeFamily(_ row: SQLiteRow) throws -> OAuthTokenFamily {
        guard let familyID = UUID(uuidString: try requiredText(row, "family_id")) else {
            throw OAuthControlStoreError.malformedRecord
        }
        let family = OAuthTokenFamily(
            familyID: familyID,
            subject: try requiredText(row, "subject"),
            binding: try decodeBinding(row),
            expiresAt: try requiredDate(row, "expires_at"),
            revokedAt: try optionalDate(row, "revoked_at"),
            createdAt: try optionalDate(row, "created_at")
        )
        do {
            try validate(family: family, now: Date.distantPast, permitExpired: true)
        } catch {
            throw OAuthControlStoreError.malformedRecord
        }
        return family
    }

    private func decodeBinding(_ row: SQLiteRow) throws -> OAuthClientBinding {
        let keyID = try optionalText(row, "client_assertion_key_id")
        let algorithm = try optionalText(row, "client_assertion_algorithm")
        let keyThumbprint = try optionalText(row, "client_assertion_jkt")
        let confidentialClientKey: OAuthConfidentialClientKeyBinding?
        switch (keyID, algorithm, keyThumbprint) {
        case (nil, nil, nil):
            confidentialClientKey = nil
        case let (.some(keyID), .some(algorithm), .some(keyThumbprint)):
            confidentialClientKey = OAuthConfidentialClientKeyBinding(
                keyID: keyID,
                algorithm: algorithm,
                keyThumbprint: keyThumbprint
            )
        default:
            throw OAuthControlStoreError.malformedRecord
        }
        let binding = OAuthClientBinding(
            issuer: try requiredText(row, "issuer"),
            clientID: try requiredText(row, "client_id"),
            redirectURI: try requiredText(row, "redirect_uri"),
            scopes: try decodeScopes(try requiredBlob(row, "scopes")),
            dpopJKT: try optionalText(row, "dpop_jkt"),
            confidentialClientKey: confidentialClientKey,
            refreshTokenAllowed: try requiredBoolean(row, "refresh_token_allowed"),
            // Both are absent for a PAR row (which has no subject and so cannot
            // hold a resolved grant) and for any row written before the
            // migration. Absent is the correct answer in both cases, not an
            // error: NULL means "requested == scopes" (§6.7).
            scopesRequested: try decodeOptionalScopes(row, "scopes_requested"),
            scopeProvenance: try decodeProvenance(row, "scope_provenance"),
            // NULL here is load-bearing rather than tolerated: beside a non-NULL
            // `scopes_requested` it is the only signal that this row predates
            // refresh-time re-derivation, and `requestedBaseline()` refuses to
            // re-derive without it.
            scopeProvenanceRequested: try decodeProvenance(row, "scope_provenance_requested")
        )
        do {
            try validate(binding: binding)
        } catch {
            throw OAuthControlStoreError.malformedRecord
        }
        return binding
    }

    private func validate(metadata: OAuthCachedClientMetadata, now: Date) throws {
        guard validText(metadata.clientID), !metadata.document.isEmpty,
              metadata.document.count <= 1_048_576 else {
            throw OAuthControlStoreError.invalidInput
        }
        guard metadata.expiresAt > now else { throw OAuthControlStoreError.expired }
    }

    private func validate(request: OAuthPushedAuthorizationRequest, now: Date) throws {
        try validateDigest(request.requestDigest)
        try validateDigest(request.stateDigest)
        try validate(binding: request.binding)
        guard validState(request.state), request.codeChallengeMethod == .s256,
              validS256Challenge(request.codeChallengeS256) else {
            throw OAuthControlStoreError.invalidInput
        }
        guard request.expiresAt > now else { throw OAuthControlStoreError.expired }
    }

    private func validate(
        code: OAuthAuthorizationCode,
        now: Date,
        permitExpired: Bool = false
    ) throws {
        try validateDigest(code.codeDigest)
        try validate(binding: code.binding)
        guard validText(code.subject), code.codeChallengeMethod == .s256,
              validS256Challenge(code.codeChallengeS256),
              code.familyExpiresAt >= code.expiresAt else {
            throw OAuthControlStoreError.invalidInput
        }
        guard permitExpired || (code.expiresAt > now && code.familyExpiresAt > now) else {
            throw OAuthControlStoreError.expired
        }
    }

    private func validate(
        family: OAuthTokenFamily,
        now: Date,
        permitExpired: Bool = false
    ) throws {
        try validate(binding: family.binding)
        guard validText(family.subject) else { throw OAuthControlStoreError.invalidInput }
        guard permitExpired || family.expiresAt > now else {
            throw OAuthControlStoreError.expired
        }
        if let revokedAt = family.revokedAt, revokedAt > family.expiresAt {
            throw OAuthControlStoreError.invalidInput
        }
    }

    private func validate(
        tokens: OAuthIssuedTokenDigests,
        for family: OAuthTokenFamily,
        now: Date
    ) throws {
        try validateDigest(tokens.accessTokenDigest)
        guard tokens.accessExpiresAt > now,
              tokens.accessExpiresAt <= family.expiresAt else {
            throw OAuthControlStoreError.invalidInput
        }
        switch (tokens.refreshTokenDigest, tokens.refreshExpiresAt) {
        case (nil, nil):
            return
        case let (.some(refreshTokenDigest), .some(refreshExpiresAt)):
            try validateDigest(refreshTokenDigest)
            guard tokens.accessTokenDigest != refreshTokenDigest,
                  refreshExpiresAt > now,
                  refreshExpiresAt <= family.expiresAt else {
                throw OAuthControlStoreError.invalidInput
            }
        case (.some, nil), (nil, .some):
            throw OAuthControlStoreError.invalidInput
        }
    }

    private func validate(binding: OAuthClientBinding) throws {
        guard validText(binding.issuer), validText(binding.clientID),
              validText(binding.redirectURI),
              binding.scopes.allSatisfy(validScope),
              hasATProtocolResourceScope(binding.scopes),
              binding.dpopJKT.map(validDPoPJKT) ?? false,
              binding.confidentialClientKey.map(validConfidentialClientKey) ?? true else {
            throw OAuthControlStoreError.invalidInput
        }
    }

    private func validateDigest(_ digest: Data) throws {
        guard digest.count == 32 else { throw OAuthControlStoreError.invalidInput }
    }

    private func encodeScopes(_ scopes: Set<String>) throws -> Data {
        guard scopes.allSatisfy(validScope) else { throw OAuthControlStoreError.invalidInput }
        do {
            return try JSONEncoder().encode(scopes.sorted())
        } catch {
            throw OAuthControlStoreError.invalidInput
        }
    }

    /// `nil` in, `.null` out — writing an empty blob for "same as `scopes`"
    /// would make absent and "requested nothing" indistinguishable on reload
    /// and silently point the refresh baseline at the wrong operand (§6.7).
    private func encodeOptionalScopes(_ scopes: Set<String>?) throws -> SQLiteData {
        guard let scopes else { return .null }
        return blob(try encodeScopes(scopes))
    }

    private func decodeOptionalScopes(_ row: SQLiteRow, _ column: String) throws -> Set<String>? {
        guard let value = row.column(column), !value.isNull,
              let data = Data(sqliteData: value) else {
            // A missing column is a row written by an older schema, which is
            // exactly the NULL case: requested == stored.
            return nil
        }
        return try decodeScopes(data)
    }

    /// Provenance persists as `{ "<effective scope>": ["<stated key>", ...] }`,
    /// with both levels sorted so the blob is a deterministic function of the
    /// value.
    private func encodeProvenance(_ provenance: OAuthScopeProvenance?) throws -> SQLiteData {
        guard let provenance, !provenance.isEmpty else { return .null }
        let canonical = provenance.statedParameterKeys.mapValues { $0.sorted() }
        guard canonical.keys.allSatisfy(validScope) else {
            throw OAuthControlStoreError.invalidInput
        }
        do {
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys]
            return blob(try encoder.encode(canonical))
        } catch {
            throw OAuthControlStoreError.invalidInput
        }
    }

    /// `encodeProvenance` for a column where **absent and empty differ**.
    ///
    /// `scope_provenance` may collapse an empty map to NULL because both answer
    /// the same question there — nothing was stated, and the fences deny either
    /// way. `scope_provenance_requested` cannot: NULL is how a pre-migration row
    /// is recognised, so an empty map written as NULL would make every grant
    /// whose client stated no parameters at all look pre-migration and never
    /// re-derive on refresh. That is the common shape, not a corner case.
    private func encodePresentProvenance(
        _ provenance: OAuthScopeProvenance?
    ) throws -> SQLiteData {
        guard let provenance else { return .null }
        guard !provenance.isEmpty else { return blob(Data("{}".utf8)) }
        return try encodeProvenance(provenance)
    }

    private func decodeProvenance(
        _ row: SQLiteRow,
        _ column: String
    ) throws -> OAuthScopeProvenance? {
        guard let value = row.column(column), !value.isNull,
              let data = Data(sqliteData: value) else {
            return nil
        }
        do {
            let canonical = try JSONDecoder().decode([String: [String]].self, from: data)
            return OAuthScopeProvenance(canonical.mapValues(Set.init))
        } catch {
            throw OAuthControlStoreError.malformedRecord
        }
    }

    private func decodeScopes(_ data: Data) throws -> Set<String> {
        do {
            let values = try JSONDecoder().decode([String].self, from: data)
            let scopes = Set(values)
            guard scopes.count == values.count, scopes.allSatisfy(validScope) else {
                throw OAuthControlStoreError.malformedRecord
            }
            return scopes
        } catch let error as OAuthControlStoreError {
            throw error
        } catch {
            throw OAuthControlStoreError.malformedRecord
        }
    }

    private func timestamp(_ date: Date) throws -> Int {
        let seconds = date.timeIntervalSince1970
        guard seconds.isFinite, seconds >= 0 else {
            throw OAuthControlStoreError.invalidInput
        }
        let value = seconds * Self.microsecondsPerSecond
        guard value.isFinite, value <= Double(Int.max) else {
            throw OAuthControlStoreError.invalidInput
        }
        return Int(value.rounded(.down))
    }

    private func requiredDate(_ row: SQLiteRow?, _ column: String) throws -> Date {
        guard let row else { throw OAuthControlStoreError.malformedRecord }
        return try requiredDate(row, column)
    }

    private func requiredDate(_ row: SQLiteRow, _ column: String) throws -> Date {
        guard case let .integer(value) = row.column(column), value >= 0 else {
            throw OAuthControlStoreError.malformedRecord
        }
        let seconds = Double(value) / Self.microsecondsPerSecond
        guard seconds.isFinite else { throw OAuthControlStoreError.malformedRecord }
        return Date(timeIntervalSince1970: seconds)
    }

    private func requiredBoolean(_ row: SQLiteRow, _ column: String) throws -> Bool {
        guard case let .integer(value) = row.column(column), value == 0 || value == 1 else {
            throw OAuthControlStoreError.malformedRecord
        }
        return value == 1
    }

    private func optionalDate(_ row: SQLiteRow, _ column: String) throws -> Date? {
        guard let value = row.column(column) else {
            throw OAuthControlStoreError.malformedRecord
        }
        if value.isNull { return nil }
        guard case let .integer(raw) = value, raw >= 0 else {
            throw OAuthControlStoreError.malformedRecord
        }
        let seconds = Double(raw) / Self.microsecondsPerSecond
        guard seconds.isFinite else { throw OAuthControlStoreError.malformedRecord }
        return Date(timeIntervalSince1970: seconds)
    }

    private func requiredBlob(_ row: SQLiteRow, _ column: String) throws -> Data {
        guard let value = row.column(column), let data = Data(sqliteData: value) else {
            throw OAuthControlStoreError.malformedRecord
        }
        return data
    }

    private func optionalRowText(_ row: SQLiteRow?, _ column: String) throws -> String? {
        guard let row else { return nil }
        return try requiredText(row, column)
    }

    private func requiredText(_ row: SQLiteRow, _ column: String) throws -> String {
        guard case let .text(value) = row.column(column), validText(value) else {
            throw OAuthControlStoreError.malformedRecord
        }
        return value
    }

    private func optionalText(_ row: SQLiteRow, _ column: String) throws -> String? {
        guard let value = row.column(column) else {
            throw OAuthControlStoreError.malformedRecord
        }
        if value.isNull { return nil }
        guard case let .text(text) = value, validText(text) else {
            throw OAuthControlStoreError.malformedRecord
        }
        return text
    }

    private func optionalText(_ value: String?) -> SQLiteData {
        value.map(SQLiteData.text) ?? .null
    }

    private func blob(_ data: Data) -> SQLiteData {
        data.sqliteData!
    }

    private func validText(_ value: String) -> Bool {
        !value.isEmpty && value.utf8.count <= 4_096 && !value.utf8.contains(0)
    }

    /// Maximum UTF-8 byte length of a single persisted scope string, aligned
    /// with `OAuthScopeBudget.expandedGrant.bytesPerScope`.
    private static let maximumPersistedScopeBytes = 16_384

    /// Per-element persistence gate. Sized to match
    /// `OAuthScopeBudget.expandedGrant.bytesPerScope` (16,384 bytes) rather than
    /// the 1,024-byte raw-input wire cap (§9-D9, §9-D17): a single expanded
    /// permission-set entry such as `app.bsky.authFullApp`'s multi-`lxm` `rpc`
    /// scope (~4.3 KiB for 113+ methods) exceeds both 1,024 and `validText`'s
    /// 4,096-byte cap. Raw wire scopes remain bounded to 1,024 bytes by
    /// `OAuthScopeBudget.rawInput` at PAR and registration. Raising this gate is
    /// read-compatible — every existing row re-validates under the larger bound,
    /// so there is no data rewrite.
    private func validScope(_ value: String) -> Bool {
        !value.isEmpty && value.utf8.count <= Self.maximumPersistedScopeBytes &&
            !value.utf8.contains(0) &&
            value.unicodeScalars.allSatisfy {
                !$0.properties.isWhitespace && !CharacterSet.controlCharacters.contains($0)
            }
    }

    /// The third copy of the floor, routed through the same facade as the other
    /// two (§6.1) so the accept set cannot drift between layers. `subject: nil`
    /// and no provenance: this asks only `hasResourceScope` and never reaches a
    /// fence, and a persistence check has no request subject to resolve against.
    private func hasATProtocolResourceScope(_ scopes: Set<String>) -> Bool {
        SwanScopePermissions(rawScopes: scopes, subject: nil).hasResourceScope
    }

    /// Stage G, INSERT half (§6.3): a newly-minted grant must parse in full.
    ///
    /// This is deliberately not in `validate(binding:)`, which also runs on
    /// DECODE. The only per-element gate Swan ever had was `validScope`, and the
    /// resource-scope check beside it is an OR over the set, so a live family
    /// may legitimately hold an unparseable companion scope. Gating the read
    /// path on a full re-parse would fail `decodeFamily` and permanently lock
    /// that session out — the opposite of §9-D5, which rules that a *held*
    /// unparseable scope silently grants nothing.
    ///
    /// New tokens are entirely under the new grammar's control, so the tightening
    /// here has no back-compat surface.
    private func validateNewlyMintedScopes(_ scopes: Set<String>) throws {
        guard scopes.allSatisfy({ (try? AtprotoScope.parse($0)) != nil }) else {
            throw OAuthControlStoreError.invalidInput
        }
    }

    private func validState(_ value: String) -> Bool {
        validText(value) && value.utf8.count <= 4_096
    }

    private func validS256Challenge(_ value: String) -> Bool {
        value.utf8.count == 43 && value.utf8.allSatisfy { byte in
            (65 ... 90).contains(byte) || (97 ... 122).contains(byte) ||
                (48 ... 57).contains(byte) || byte == 45 || byte == 95
        }
    }

    /// A DPoP JKT is the base64url SHA-256 thumbprint defined by RFC 7638.
    /// OAuth families are sender constrained, so NULL, empty, or malformed
    /// values are always a corrupt/invalid control-plane state.
    private func validDPoPJKT(_ value: String) -> Bool {
        value.utf8.count == 43 && value.utf8.allSatisfy { byte in
            (65 ... 90).contains(byte) || (97 ... 122).contains(byte) ||
                (48 ... 57).contains(byte) || byte == 45 || byte == 95
        }
    }

    private func validConfidentialClientKey(_ key: OAuthConfidentialClientKeyBinding) -> Bool {
        validText(key.keyID) && key.algorithm == "ES256" && validDPoPJKT(key.keyThumbprint)
    }
}
