import Crypto
import Foundation
import Petrel
import PetrelCrypto
import PetrelFirehose
import PetrelRepo
import SQLiteNIO
import SwanCore
import SwanStorage

/// Bounded in-memory block collector for `com.atproto.repo.importRepo`.
/// Every block's CID is validated on receipt and total bytes/block counts are
/// capped by `PublicRepositoryLimits`.
private actor InboundMigrationCARBlockCollector: PublicRepositoryCARFrameSink {
    private let limits: PublicRepositoryLimits
    private var blocks: [CID: Data] = [:]
    private var totalBytes = 0
    private var rootCID: CID?

    init(limits: PublicRepositoryLimits) {
        self.limits = limits
    }

    func receiveHeader(rootCID: CID, receivedByteCount _: Int) async throws {
        guard self.rootCID == nil else {
            throw PublicRepositoryCARError.malformedHeader
        }
        self.rootCID = rootCID
    }

    func receiveBlock(
        _ block: PublicRepositoryBlock,
        receivedByteCount _: Int,
        frameCount: Int
    ) async throws {
        guard frameCount <= limits.maximumCARBlocks else {
            throw PublicRepositoryCARError.blockLimitExceeded
        }
        try PublicRepositoryCID.validate(block.cid, blockBytes: block.bytes)
        if let existing = blocks[block.cid] {
            guard existing == block.bytes else {
                throw PublicRepositoryImportStagingError.duplicateBlockConflict
            }
            return
        }
        guard blocks.count < limits.maximumCARBlocks else {
            throw PublicRepositoryCARError.blockLimitExceeded
        }
        guard block.bytes.count <= limits.maximumCARBytes - totalBytes else {
            throw PublicRepositoryCARError.byteLimitExceeded
        }
        blocks[block.cid] = block.bytes
        totalBytes += block.bytes.count
    }

    func snapshot() -> (rootCID: CID?, blocks: [CID: Data]) {
        (rootCID, blocks)
    }
}

/// Overlay block source: serves freshly imported CAR blocks first and falls
/// back to already-persisted `public_repository_blocks` so diff CARs (on
/// PDS MOOver retry) resolve unchanged blocks seamlessly while missing blocks
/// still fail closed.
private struct InboundMigrationOverlayBlockSource: PublicRepositoryBlockSource {
    let importedBlocks: [CID: Data]
    let database: SQLiteAccountDatabase

    func block(for cid: CID) async throws -> Data? {
        if let bytes = importedBlocks[cid] {
            return bytes
        }
        return try await database.block(for: cid)
    }
}

private actor InboundMigrationProjectionCollector: PublicRepositoryReachableProjectionSink {
    private var reachableBlocks: Set<CID> = []
    private var records: [(path: PublicRepositoryPath, recordCID: CID)] = []

    func recordReachableBlock(
        cid: CID,
        kind _: PublicRepositoryReachableBlockKind
    ) async throws {
        reachableBlocks.insert(cid)
    }

    func recordRepositoryIndex(
        path: PublicRepositoryPath,
        recordCID: CID
    ) async throws {
        records.append((path: path, recordCID: recordCID))
    }

    func snapshot() -> (reachableBlocks: Set<CID>, records: [(path: PublicRepositoryPath, recordCID: CID)]) {
        (reachableBlocks, records)
    }
}

public enum InboundMigrationRepositoryImportError: Error, Sendable, Equatable {
    case invalidCAR
    case didMismatch
    case repositoryNotInstalled
    case concurrentHeadChange
    case resourceLimitExceeded
    case signingFailed
    case storageFailure
}

/// Deterministic PLC activation metadata recovered from the durable
/// `plc_migrated_identity_journal` + `plc_identity_operations` rows so
/// `activateAccount` retries can idempotently resume incomplete firehose
/// lifecycle emission after a crash or transient emitter failure.
public struct MigratedPLCActivationMetadata: Sendable, Equatable {
    public let terminalOperationCID: String
    public let canonicalHandle: String
    public let materialTime: Date

    public init(
        terminalOperationCID: String,
        canonicalHandle: String,
        materialTime: Date
    ) {
        self.terminalOperationCID = terminalOperationCID
        self.canonicalHandle = canonicalHandle
        self.materialTime = materialTime
    }
}

extension SQLiteAccountDatabase {
    /// Parses, validates, re-signs under Swan's provisioned P-256 signing key,
    /// and atomically installs an inbound CAR archive received on
    /// `com.atproto.repo.importRepo`.
    public func installInboundMigratedRepository(
        from source: any PublicRepositoryCARByteSource,
        signingKey: P256.Signing.PrivateKey,
        limits: PublicRepositoryLimits = .standard,
        now: Date = Date()
    ) async throws -> PublicRepositoryState {
        try await installInboundMigratedRepository(
            from: source,
            signingKey: signingKey,
            limits: limits,
            now: now,
            beforeCommit: nil
        )
    }

    func installInboundMigratedRepository(
        from source: any PublicRepositoryCARByteSource,
        signingKey: P256.Signing.PrivateKey,
        limits: PublicRepositoryLimits = .standard,
        now: Date = Date(),
        beforeCommit: (@Sendable () async throws -> Void)?
    ) async throws -> PublicRepositoryState {
        let collector = InboundMigrationCARBlockCollector(limits: limits)
        let parsed: PublicRepositoryCARParseResult
        do {
            parsed = try await PublicRepositoryCAR.parseIncrementally(
                from: source,
                to: collector,
                limits: limits
            )
        } catch let error as PublicRepositoryCARError {
            switch error {
            case .byteLimitExceeded, .blockLimitExceeded, .blockBodyLimitExceeded:
                throw InboundMigrationRepositoryImportError.resourceLimitExceeded
            default:
                throw InboundMigrationRepositoryImportError.invalidCAR
            }
        } catch {
            throw InboundMigrationRepositoryImportError.invalidCAR
        }

        let collected = await collector.snapshot()
        guard let rootCID = collected.rootCID,
              rootCID == parsed.rootCID,
              let commitBytes = collected.blocks[rootCID] else {
            throw InboundMigrationRepositoryImportError.invalidCAR
        }

        let structural: StructurallyValidatedPublicRepositorySignedCommit
        do {
            structural = try PublicRepositoryCommitCodec.structurallyValidate(
                signedCommitBytes: commitBytes,
                expectedCommitCID: rootCID
            )
        } catch {
            throw InboundMigrationRepositoryImportError.invalidCAR
        }
        guard structural.descriptor.did == accountDID else {
            throw InboundMigrationRepositoryImportError.didMismatch
        }

        let overlay = InboundMigrationOverlayBlockSource(
            importedBlocks: collected.blocks,
            database: self
        )
        let projectionCollector = InboundMigrationProjectionCollector()
        let validatedProjection: ValidatedPublicRepositoryProjection
        do {
            validatedProjection = try await RepositoryMSTValidation.validateProjection(
                rootCID: structural.descriptor.dataCID,
                blocks: overlay,
                projection: projectionCollector,
                limits: limits
            )
        } catch let error as RepositoryMSTValidationError {
            switch error {
            case .recordBlockTooLarge,
                 .nodeLimitExceeded,
                 .entryLimitExceeded,
                 .recordLimitExceeded,
                 .cborDepthLimitExceeded,
                 .reachableRepositoryByteLimitExceeded:
                throw InboundMigrationRepositoryImportError.resourceLimitExceeded
            default:
                throw InboundMigrationRepositoryImportError.invalidCAR
            }
        } catch {
            throw InboundMigrationRepositoryImportError.invalidCAR
        }

        guard validatedProjection.recordCount <= limits.maximumRepositoryRecords else {
            throw InboundMigrationRepositoryImportError.resourceLimitExceeded
        }

        let projection = await projectionCollector.snapshot()
        var reachableBlocksByCID: [CID: Data] = [:]
        reachableBlocksByCID.reserveCapacity(projection.reachableBlocks.count + 1)
        for cid in projection.reachableBlocks {
            guard let bytes = try await overlay.block(for: cid) else {
                throw InboundMigrationRepositoryImportError.invalidCAR
            }
            try PublicRepositoryCID.validate(cid, blockBytes: bytes)
            reachableBlocksByCID[cid] = bytes
        }

        // Extract every expected public blob reference `(cid, at://did/col/rkey)`
        // before entering the SQLite write transaction.
        var blobReferences: [(cid: String, recordURI: String)] = []
        var seenBlobPairs = Set<String>()
        for entry in projection.records {
            guard let recordBytes = reachableBlocksByCID[entry.recordCID] else {
                throw InboundMigrationRepositoryImportError.invalidCAR
            }
            let decoded: ATProtocolValueContainer
            do {
                decoded = try RepositoryMSTValidation.decodeRecordBlock(
                    recordBytes,
                    for: entry.path,
                    limits: limits
                )
            } catch {
                throw InboundMigrationRepositoryImportError.invalidCAR
            }
            let recordURI = "at://\(accountDID)/\(entry.path.collection)/\(entry.path.recordKey)"
            let extractedCIDs = Self.inboundBlobCIDs(
                in: decoded,
                collection: entry.path.collection,
                limits: limits
            )
            for blobCID in extractedCIDs {
                let dedupeKey = "\(blobCID.string)\u{1F}\(recordURI)"
                if seenBlobPairs.insert(dedupeKey).inserted {
                    blobReferences.append((cid: blobCID.string, recordURI: recordURI))
                }
            }
        }

        // Compute strictly monotonic revision > max(currentRev, allocator, importedRev, wallClock)
        // and re-sign the imported MST root under Swan's provisioned P-256 key so
        // post-cutover public-read admission authenticates the head against Swan's key.
        let currentState = try await loadPublicRepositoryState()
        guard let currentState else {
            throw InboundMigrationRepositoryImportError.repositoryNotInstalled
        }
        let nextRevision = try await nextMonotonicInboundRevision(
            currentRevision: currentState.revision,
            importedRevision: structural.descriptor.revision.value,
            now: now
        )
        let resignedCommit: PreparedPublicRepositorySignedCommit
        do {
            resignedCommit = try await PublicRepositoryCommitCodec.prepare(
                did: accountDID,
                revision: nextRevision,
                dataCID: structural.descriptor.dataCID,
                currentRevision: currentState.revision,
                signer: P256Keypair(signingKey)
            )
        } catch {
            throw InboundMigrationRepositoryImportError.signingFailed
        }
        reachableBlocksByCID[resignedCommit.commitCID] = resignedCommit.signedCommitBytes

        let nextRevValue = try Self.decodeInboundRevisionValue(nextRevision)
        let newState = try PublicRepositoryState(
            did: accountDID,
            revision: nextRevision,
            commitCID: resignedCommit.commitCID,
            dataCID: structural.descriptor.dataCID
        )

        if let beforeCommit {
            try await beforeCommit()
        }

        try await withConnectionGate {
            try await transaction {
                guard let lockedCurrent = try await loadPublicRepositoryStateWithoutGate(),
                      lockedCurrent.did == accountDID else {
                    throw InboundMigrationRepositoryImportError.repositoryNotInstalled
                }
                // Fence replacement against the exact head snapshot and
                // monotonic revision allocator used when signing the commit so
                // concurrent imports or normal mutations can never move the
                // repository backwards or overwrite a newer head.
                guard lockedCurrent.commitCID == currentState.commitCID,
                      lockedCurrent.revision == currentState.revision,
                      lockedCurrent.dataCID == currentState.dataCID else {
                    throw InboundMigrationRepositoryImportError.concurrentHeadChange
                }
                let allocatorRows = try await connection.query(
                    "SELECT highest_value FROM public_repository_revision_allocator WHERE singleton = 1"
                )
                if let lockedHighest = allocatorRows.first?.column("highest_value")?.integer,
                   lockedHighest >= 0,
                   UInt64(lockedHighest) >= nextRevValue {
                    throw InboundMigrationRepositoryImportError.concurrentHeadChange
                }

                // Replace the public repository blocks with the exact reachable
                // set for the newly imported commit + MST + records.
                _ = try await connection.query("DELETE FROM public_repository_blocks")
                for (cid, bytes) in reachableBlocksByCID {
                    _ = try await connection.query(
                        "INSERT INTO public_repository_blocks(cid, bytes) VALUES (?, ?)",
                        [.text(cid.string), bytes.sqliteData!]
                    )
                }

                _ = try await connection.query("DELETE FROM public_repository_record_index")
                for entry in projection.records {
                    _ = try await connection.query(
                        """
                        INSERT INTO public_repository_record_index(collection, rkey, record_cid)
                        VALUES (?, ?, ?)
                        """,
                        [
                            .text(entry.path.collection),
                            .text(entry.path.recordKey),
                            .text(entry.recordCID.string),
                        ]
                    )
                }

                _ = try await connection.query("DELETE FROM public_repository_blob_refs")
                for ref in blobReferences {
                    _ = try await connection.query(
                        """
                        INSERT INTO public_repository_blob_refs(cid, record_uri)
                        VALUES (?, ?)
                        ON CONFLICT(cid, record_uri) DO NOTHING
                        """,
                        [.text(ref.cid), .text(ref.recordURI)]
                    )
                }

                _ = try await connection.query(
                    """
                    UPDATE public_repository_state
                    SET revision = ?, commit_cid = ?, data_cid = ?
                    WHERE singleton = 1 AND did = ?
                    """,
                    [
                        .text(newState.revision),
                        .text(newState.commitCID.string),
                        .text(newState.dataCID.string),
                        .text(accountDID),
                    ]
                )

                _ = try await connection.query(
                    """
                    INSERT INTO public_repository_revision_allocator(singleton, highest_value)
                    VALUES (1, ?)
                    ON CONFLICT(singleton) DO UPDATE
                    SET highest_value = MAX(highest_value, excluded.highest_value)
                    """,
                    [.integer(Int(nextRevValue))]
                )

                // Promote any already-staged blobs that are now referenced by
                // imported public repository records.
                let expectedCIDs = Set(blobReferences.map(\.cid)).sorted()
                for cid in expectedCIDs {
                    try await promoteStagedPublicBlobWithoutGate(cid: cid, now: now)
                }
            }
        }
        return newState
    }

    /// Promotes a newly staged blob into the `'public'` namespace when it is
    /// currently referenced by a live record in the public repository (and
    /// recorded in `public_repository_blob_refs` from an earlier
    /// `com.atproto.repo.importRepo`). Stale rows whose records were deleted or
    /// replaced by normal mutations are pruned without promoting the blob.
    func promoteImportedPublicBlobReferenceIfExpected(
        cid: String,
        now: Date = Date()
    ) async throws {
        try await withConnectionGate {
            try await transaction {
                let referencedRows = try await connection.query(
                    """
                    SELECT record_uri FROM public_repository_blob_refs
                    WHERE cid = ?
                    """,
                    [.text(cid)]
                )
                guard !referencedRows.isEmpty else { return }

                var stillReachable = false
                for row in referencedRows {
                    guard let recordURI = row.column("record_uri")?.string else {
                        continue
                    }
                    let liveMatch = try await livePublicRecordReferencesBlobWithoutGate(
                        recordURI: recordURI,
                        blobCID: cid
                    )
                    if liveMatch {
                        stillReachable = true
                    } else {
                        _ = try await connection.query(
                            """
                            DELETE FROM public_repository_blob_refs
                            WHERE cid = ? AND record_uri = ?
                            """,
                            [.text(cid), .text(recordURI)]
                        )
                    }
                }
                guard stillReachable else { return }
                try await promoteStagedPublicBlobWithoutGate(cid: cid, now: now)
            }
        }
    }

    private func livePublicRecordReferencesBlobWithoutGate(
        recordURI: String,
        blobCID: String
    ) async throws -> Bool {
        let prefix = "at://\(accountDID)/"
        guard recordURI.hasPrefix(prefix) else { return false }
        let remainder = recordURI.dropFirst(prefix.count)
        let components = remainder.split(separator: "/", omittingEmptySubsequences: false)
        guard components.count == 2 else { return false }
        let collection = String(components[0])
        let recordKey = String(components[1])
        guard let path = try? PublicRepositoryPath(collection: collection, recordKey: recordKey) else {
            return false
        }
        let indexRows = try await connection.query(
            """
            SELECT record_cid FROM public_repository_record_index
            WHERE collection = ? AND rkey = ?
            LIMIT 1
            """,
            [.text(collection), .text(recordKey)]
        )
        guard let recordCIDString = indexRows.first?.column("record_cid")?.string,
              let recordCID = try? CID.parse(recordCIDString) else {
            return false
        }
        let blockRows = try await connection.query(
            """
            SELECT bytes FROM public_repository_blocks
            WHERE cid = ?
            LIMIT 1
            """,
            [.text(recordCID.string)]
        )
        guard let blockBytes = blockRows.first?.column("bytes").flatMap(Data.init(sqliteData:)),
              let value = try? RepositoryMSTValidation.decodeRecordBlock(blockBytes, for: path) else {
            return false
        }
        return Self.inboundBlobCIDs(in: value, collection: collection).contains { $0.string == blobCID }
    }

    private func promoteStagedPublicBlobWithoutGate(
        cid: String,
        now: Date
    ) async throws {
        // Match `PublicRepositoryStore.promoteValidatedPublicBlobReferencesWithoutGate`:
        // only blobs with an explicit public or unattached staged edge may be
        // promoted into the public namespace. Private-only Space blobs must
        // remain missing until explicitly uploaded via `uploadBlob`.
        let rows = try await connection.query(
            """
            SELECT p.byte_count
            FROM blob_payloads AS p
            WHERE p.cid = ?
              AND p.storage_kind = 'cas-v1'
              AND EXISTS (
                  SELECT 1 FROM blob_namespace_references AS r
                  WHERE r.cid = p.cid
                    AND r.namespace_kind IN ('public', 'staged')
                    AND r.space_uri = ''
              )
            LIMIT 1
            """,
            [.text(cid)]
        )
        guard let row = rows.first,
              let byteCount = row.column("byte_count")?.integer,
              byteCount >= 0 else {
            return
        }
        _ = try await connection.query(
            """
            DELETE FROM blob_namespace_references
            WHERE cid = ? AND namespace_kind = 'staged' AND space_uri = ''
            """,
            [.text(cid)]
        )
        try await admitBlobQuotaWithoutGate(
            cid: cid,
            byteCount: byteCount,
            references: [(namespaceKind: "public", spaceURI: "")]
        )
        _ = try await connection.query(
            """
            INSERT INTO blob_namespace_references(
                cid, namespace_kind, space_uri, created_at
            ) VALUES (?, 'public', '', ?)
            ON CONFLICT(cid, namespace_kind, space_uri) DO NOTHING
            """,
            [.text(cid), .integer(Int(now.timeIntervalSince1970))]
        )
    }

    /// Returns paginated missing public blobs referenced by imported records
    /// (`com.atproto.repo.listMissingBlobs`).
    public func listMissingPublicBlobs(
        limit: Int,
        cursor: String?
    ) async throws -> [InboundMigrationMissingBlob] {
        guard (1 ... 1_000).contains(limit) else {
            throw SwanError.malformed("invalid listMissingBlobs limit")
        }
        return try await withReadConnectionGate {
            let rows: [SQLiteRow]
            if let cursor, !cursor.isEmpty {
                rows = try await readConnection.query(
                    """
                    SELECT r.cid AS cid, MIN(r.record_uri) AS record_uri
                    FROM public_repository_blob_refs AS r
                    WHERE r.cid > ?
                      AND NOT EXISTS (
                          SELECT 1 FROM blob_namespace_references AS b
                          WHERE b.cid = r.cid
                            AND b.namespace_kind = 'public'
                            AND b.space_uri = ''
                      )
                    GROUP BY r.cid
                    ORDER BY r.cid ASC
                    LIMIT ?
                    """,
                    [.text(cursor), .integer(limit)]
                )
            } else {
                rows = try await readConnection.query(
                    """
                    SELECT r.cid AS cid, MIN(r.record_uri) AS record_uri
                    FROM public_repository_blob_refs AS r
                    WHERE NOT EXISTS (
                        SELECT 1 FROM blob_namespace_references AS b
                        WHERE b.cid = r.cid
                          AND b.namespace_kind = 'public'
                          AND b.space_uri = ''
                    )
                    GROUP BY r.cid
                    ORDER BY r.cid ASC
                    LIMIT ?
                    """,
                    [.integer(limit)]
                )
            }
            return try rows.map { row in
                guard let cid = row.column("cid")?.string,
                      let uri = row.column("record_uri")?.string else {
                    throw SQLiteRepositoryError.corruptDatabase("invalid missing blob row")
                }
                return InboundMigrationMissingBlob(cid: cid, recordURI: uri)
            }
        }
    }

    /// Reads repository and blob counters for `com.atproto.server.checkAccountStatus`.
    public func publicRepositoryMigrationStats() async throws -> PublicRepositoryMigrationStats {
        try await withReadConnectionGate {
            try await readTransaction {
                guard let state = try await loadPublicRepositoryStateWithoutGate(connection: readConnection) else {
                    throw PublicRepositoryMutationStoreError.repositoryNotInstalled
                }
                let blockRows = try await readConnection.query(
                    "SELECT COUNT(*) AS count FROM public_repository_blocks"
                )
                let recordRows = try await readConnection.query(
                    "SELECT COUNT(*) AS count FROM public_repository_record_index"
                )
                let expectedBlobRows = try await readConnection.query(
                    "SELECT COUNT(DISTINCT cid) AS count FROM public_repository_blob_refs"
                )
                let importedBlobRows = try await readConnection.query(
                    """
                    SELECT COUNT(DISTINCT cid) AS count
                    FROM blob_namespace_references
                    WHERE namespace_kind = 'public' AND space_uri = ''
                    """
                )
                let blockCount = blockRows.first?.column("count")?.integer ?? 0
                let indexedRecordCount = recordRows.first?.column("count")?.integer ?? 0
                let expectedBlobCount = expectedBlobRows.first?.column("count")?.integer ?? 0
                let importedBlobCount = importedBlobRows.first?.column("count")?.integer ?? 0
                return PublicRepositoryMigrationStats(
                    commitCID: state.commitCID,
                    revision: state.revision,
                    blockCount: blockCount,
                    indexedRecordCount: indexedRecordCount,
                    expectedBlobCount: expectedBlobCount,
                    importedBlobCount: importedBlobCount
                )
            }
        }
    }

    /// Atomically installs (or idempotently refreshes) the verified active PLC
    /// chain and migrated-identity adoption journal for an inbound-migrated
    /// `did:plc:` account. Refuses if a Swan-created `plc_account_preparation_journal`
    /// already exists.
    public func installMigratedPLCIdentity(
        journal: PublicMigratedPLCIdentityJournal,
        activeChain: [PublicPLCOperationHistoryEntry]
    ) async throws {
        guard !activeChain.isEmpty,
              journal.adoptedSequence >= 1,
              journal.adoptedSequence <= activeChain.count,
              activeChain[0].cid == journal.genesisOperationCID else {
            throw PLCAccountPreparationStoreError.invalidInput
        }
        try await withConnectionGate {
            try await transaction {
                let swanPrepared = try await connection.query(
                    "SELECT 1 FROM plc_account_preparation_journal LIMIT 1"
                )
                guard swanPrepared.isEmpty else {
                    throw PLCAccountPreparationStoreError.conflict
                }

                // Replace the active PLC chain atomically with the verified
                // audit chain fetched from PLC.
                _ = try await connection.query("DELETE FROM plc_identity_operations")
                for (index, entry) in activeChain.enumerated() {
                    let micros = entry.createdAt.timeIntervalSince1970 * 1_000_000
                    guard micros.isFinite, micros >= 0, micros <= Double(Int.max),
                          entry.signingKeyGeneration > 0,
                          entry.signingKeyGeneration <= UInt64(Int.max),
                          entry.rotationKeyGeneration == entry.signingKeyGeneration else {
                        throw PLCAccountPreparationStoreError.invalidInput
                    }
                    _ = try await connection.query(
                        """
                        INSERT INTO plc_identity_operations(
                            sequence, cid, previous_cid, canonical_json, created_at,
                            signing_key_generation, rotation_key_generation
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        [
                            .integer(index + 1),
                            .text(entry.cid),
                            entry.previousCID.map(SQLiteData.text) ?? .null,
                            entry.canonicalJSON.sqliteData!,
                            .integer(Int(micros.rounded(.down))),
                            .integer(Int(entry.signingKeyGeneration)),
                            .integer(Int(entry.rotationKeyGeneration)),
                        ]
                    )
                }

                _ = try await connection.query(
                    """
                    INSERT INTO plc_migrated_identity_journal(
                        singleton, request_id, genesis_operation_cid, adopted_sequence,
                        canonical_handle, pds_origin, signing_key_reference,
                        rotation_key_reference, public_genesis_commit_cid, stage
                    ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(singleton) DO UPDATE SET
                        request_id = excluded.request_id,
                        genesis_operation_cid = excluded.genesis_operation_cid,
                        adopted_sequence = excluded.adopted_sequence,
                        canonical_handle = excluded.canonical_handle,
                        pds_origin = excluded.pds_origin,
                        signing_key_reference = excluded.signing_key_reference,
                        rotation_key_reference = excluded.rotation_key_reference,
                        public_genesis_commit_cid = excluded.public_genesis_commit_cid,
                        stage = excluded.stage
                    """,
                    [
                        .text(journal.requestID),
                        .text(journal.genesisOperationCID),
                        .integer(journal.adoptedSequence),
                        .text(journal.canonicalHandle),
                        .text(journal.pdsOrigin),
                        .text(journal.signingKey.reference),
                        .text(journal.rotationKey.reference),
                        .text(journal.publicGenesisCommitCID),
                        .integer(journal.stage.rawValue),
                    ]
                )
            }
        }
    }

    /// Returns the durable inbound-migration adoption journal when this account
    /// adopted an external `did:plc:` identity rather than creating its genesis
    /// operation on Swan.
    public func migratedPLCIdentityJournal() async throws -> PublicMigratedPLCIdentityJournal? {
        try await withReadConnectionGate {
            let rows = try await readConnection.query(
                """
                SELECT request_id, genesis_operation_cid, adopted_sequence,
                       canonical_handle, pds_origin,
                       signing_key_reference, rotation_key_reference,
                       public_genesis_commit_cid, stage
                FROM plc_migrated_identity_journal
                WHERE singleton = 1
                LIMIT 1
                """
            )
            guard let row = rows.first,
                  let requestID = row.column("request_id")?.string,
                  let genesisOperationCID = row.column("genesis_operation_cid")?.string,
                  let adoptedSequence = row.column("adopted_sequence")?.integer,
                  let canonicalHandle = row.column("canonical_handle")?.string,
                  let pdsOrigin = row.column("pds_origin")?.string,
                  let signingRefRaw = row.column("signing_key_reference")?.string,
                  let rotationRefRaw = row.column("rotation_key_reference")?.string,
                  let publicGenesisCommitCID = row.column("public_genesis_commit_cid")?.string,
                  let stageRaw = row.column("stage")?.integer,
                  let stage = PLCAccountPreparationStage(rawValue: stageRaw),
                  let signingParts = Self.parseKeyReference(signingRefRaw, expectedPurpose: .signing),
                  let rotationParts = Self.parseKeyReference(rotationRefRaw, expectedPurpose: .rotation) else {
                return nil
            }
            return try PublicMigratedPLCIdentityJournal(
                requestID: requestID,
                genesisOperationCID: genesisOperationCID,
                adoptedSequence: adoptedSequence,
                canonicalHandle: canonicalHandle,
                pdsOrigin: pdsOrigin,
                signingKey: signingParts,
                rotationKey: rotationParts,
                publicGenesisCommitCID: publicGenesisCommitCID,
                stage: stage
            )
        }
    }

    private static func parseKeyReference(
        _ raw: String,
        expectedPurpose: AccountControlKeyReference.Purpose
    ) -> AccountControlKeyReference? {
        let parts = raw.split(separator: ":", omittingEmptySubsequences: false)
        guard parts.count == 2,
              String(parts[0]) == expectedPurpose.rawValue,
              let generation = UInt64(parts[1]),
              generation > 0 else {
            return nil
        }
        return try? AccountControlKeyReference(purpose: expectedPurpose, generation: generation)
    }

    /// Returns deterministic activation metadata recorded in
    /// `plc_migrated_identity_journal` and its adopted `plc_identity_operations`
    /// row so `activateAccount` retries can idempotently resume firehose
    /// emission after a crash or transient emitter error.
    public func migratedPLCActivationMetadata() async throws -> MigratedPLCActivationMetadata? {
        try await withReadConnectionGate {
            let rows = try await readConnection.query(
                """
                SELECT j.canonical_handle, o.cid, o.created_at
                FROM plc_migrated_identity_journal AS j
                JOIN plc_identity_operations AS o
                  ON o.sequence = j.adopted_sequence
                WHERE j.singleton = 1
                LIMIT 1
                """
            )
            guard let row = rows.first,
                  let handle = row.column("canonical_handle")?.string,
                  let cid = row.column("cid")?.string,
                  let createdAtMicros = row.column("created_at")?.integer,
                  createdAtMicros >= 0 else {
                return nil
            }
            return MigratedPLCActivationMetadata(
                terminalOperationCID: cid,
                canonicalHandle: handle,
                materialTime: Date(timeIntervalSince1970: Double(createdAtMicros) / 1_000_000)
            )
        }
    }

    /// Returns whether the account-side `#sync` activation outbox row for this
    /// inbound migration activation operation has already been durably recorded.
    public func hasRecordedActivationSyncEvent(
        did: String,
        operationID: String
    ) async throws -> Bool {
        let sourceKey = PublicFirehoseSourceKey.syncActivation(
            did: did,
            operationID: operationID
        )
        return try await withReadConnectionGate {
            let rows = try await readConnection.query(
                """
                SELECT 1 FROM public_event_outbox
                WHERE source_key = ?
                LIMIT 1
                """,
                [.text(sourceKey)]
            )
            return !rows.isEmpty
        }
    }

    private func nextMonotonicInboundRevision(
        currentRevision: String,
        importedRevision: String,
        now: Date
    ) async throws -> String {
        let currentValue = try Self.decodeInboundRevisionValue(currentRevision)
        let importedValue = try Self.decodeInboundRevisionValue(importedRevision)
        let wallMicros = UInt64(max(0, Int64(now.timeIntervalSince1970 * 1_000_000)))
        let maxMicros = UInt64(Int64.max) >> 10
        let wallValue = min(wallMicros, maxMicros) << 10
        // Allow a small clock skew without letting an import effectively
        // exhaust the durable revision allocator.
        let maximumImportClockSkewMicroseconds: UInt64 = 5 * 60 * 1_000_000
        let maximumImportMicros = min(wallMicros + maximumImportClockSkewMicroseconds, maxMicros)
        guard importedValue <= ((maximumImportMicros << 10) | 1_023) else {
            throw InboundMigrationRepositoryImportError.invalidCAR
        }
        let allocatorValue = try await withReadConnectionGate { () -> UInt64 in
            let rows = try await readConnection.query(
                "SELECT highest_value FROM public_repository_revision_allocator WHERE singleton = 1"
            )
            if let value = rows.first?.column("highest_value")?.integer, value >= 0 {
                return UInt64(value)
            }
            return 0
        }
        let floor = max(max(currentValue, importedValue), allocatorValue)
        guard floor < UInt64(Int64.max) else {
            throw InboundMigrationRepositoryImportError.storageFailure
        }
        let nextValue = max(wallValue, floor + 1)
        return Self.encodeInboundRevisionValue(nextValue)
    }

    private static let inboundRevisionAlphabet = Array("234567abcdefghijklmnopqrstuvwxyz".utf8)

    private static func decodeInboundRevisionValue(_ revision: String) throws -> UInt64 {
        _ = try PublicRepositoryTID(revision)
        var value: UInt64 = 0
        for byte in revision.utf8 {
            guard let digit = inboundRevisionAlphabet.firstIndex(of: byte) else {
                throw InboundMigrationRepositoryImportError.invalidCAR
            }
            let (shifted, overflow) = value.multipliedReportingOverflow(by: 32)
            let (next, addOverflow) = shifted.addingReportingOverflow(UInt64(digit))
            guard !overflow, !addOverflow, next <= UInt64(Int64.max) else {
                throw InboundMigrationRepositoryImportError.invalidCAR
            }
            value = next
        }
        return value
    }

    private static func inboundBlobCIDs(
        in value: ATProtocolValueContainer,
        collection: String,
        limits: PublicRepositoryLimits = .standard
    ) -> [CID] {
        let record = try? PublicRepositoryRecordCodec.publicRecord(
            from: value, collection: collection, limits: limits
        )
        var blobs = Set(record.map { PublicRepositoryRecordCodec.publicBlobCIDs(in: $0) } ?? [])
        func visit(_ node: ATProtocolValueContainer, depth: Int) {
            guard depth <= 64 else { return }
            switch node {
            case let .link(link) where record == nil && link.cid.codec == .raw:
                blobs.insert(link.cid)
            case let .array(items):
                for item in items { visit(item, depth: depth + 1) }
            case let .object(fields):
                if case let .string(cidString) = fields["cid"],
                   case .string = fields["mimeType"],
                   let cid = try? CID.parse(cidString),
                   cid.codec == .raw {
                    blobs.insert(cid)
                }
                for child in fields.values { visit(child, depth: depth + 1) }
            case let .unknownType(_, inner):
                visit(inner, depth: depth + 1)
            default:
                break
            }
        }
        visit(value, depth: 0)
        return blobs.sorted { $0.string < $1.string }
    }

    private static func encodeInboundRevisionValue(_ raw: UInt64) -> String {
        var value = raw
        var bytes = Array(repeating: UInt8(ascii: "2"), count: 13)
        for index in stride(from: 12, through: 0, by: -1) {
            bytes[index] = inboundRevisionAlphabet[Int(value & 31)]
            value >>= 5
        }
        return String(decoding: bytes, as: UTF8.self)
    }
}
