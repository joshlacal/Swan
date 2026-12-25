import Foundation
import Crypto
import Petrel
import SQLiteNIO
import SwanCore
@_spi(PortableRestore) @testable import SwanSQLite
import PetrelRepo
import SwanSpaces
import SwanStorage
import XCTest

final class PermissionedBlobRepositoryReachabilityTests: XCTestCase {
    func testPortableRestoreRejectsSpaceBlobWithoutMatchingRepositoryStateAndLeavesNoReference()
        async throws
    {
        let fixture = try PermissionedBlobReachabilityFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }

        try await fixture.withDatabase { database in
            let payload = Data("orphaned portable space blob".utf8)
            let cid = CID.fromBlob(payload).string
            var rejected = false

            do {
                _ = try await database.restorePortableBlob(
                    payload,
                    expectedCID: cid,
                    namespace: .space(fixture.space)
                )
            } catch {
                rejected = true
            }

            XCTAssertTrue(
                rejected,
                "portable restore must reject a space blob when the account has no matching repository state"
            )
            let inventory = try await database.portableExportInventory()
            XCTAssertFalse(
                inventory.blobs.contains(
                    BlobReference(cid: cid, namespace: .space(fixture.space))
                ),
                "a rejected portable space blob must not leave a namespace reference"
            )
        }
    }

    func testUploadedSpaceBlobWithoutRepositoryStateIsNotReadable() async throws {
        let fixture = try PermissionedBlobReachabilityFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }

        try await fixture.withDatabase { database in
            let payload = Data("staged orphaned space blob".utf8)
            let reference = try await database.putBlob(
                payload,
                namespace: .space(fixture.space)
            )

            try await assertPermissionedBlobIsUnreadable(
                database,
                fixture: fixture,
                cid: reference.cid
            )
            let inventory = try await database.portableExportInventory()
            XCTAssertFalse(
                inventory.blobs.contains(reference),
                "staged private blobs without repository truth are not portable"
            )
        }
    }

    func testStagedPrivateBlobDoesNotHideSamePayloadPublicReferenceFromExport()
        async throws
    {
        let fixture = try PermissionedBlobReachabilityFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }

        try await fixture.withDatabase { database in
            let payload = Data("shared staged and public payload".utf8)
            let publicReference = try await database.putBlob(
                payload, namespace: .public
            )
            let stagedReference = try await database.putBlob(
                payload, namespace: .space(fixture.space)
            )
            XCTAssertEqual(publicReference.cid, stagedReference.cid)

            let inventory = try await database.portableExportInventory()
            XCTAssertTrue(inventory.blobs.contains(publicReference))
            XCTAssertFalse(inventory.blobs.contains(stagedReference))
        }
    }

    func testUploadedSpaceBlobWithActiveRepositoryStateRemainsReadable() async throws {
        let fixture = try PermissionedBlobReachabilityFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }

        try await fixture.withDatabase { database in
            let recordValue = Data([0xa1, 0x61, 0x61, 0x01])
            let recordCID = CID.fromDAGCBOR(recordValue).string
            _ = try await database.apply(
                space: fixture.space,
                author: fixture.author,
                expectedRevision: 0,
                requestID: UUID(),
                wireRevision: try TID(tidString: "2222222222222"),
                writes: [
                    .create(
                        uri: fixture.record,
                        value: recordValue,
                        cid: recordCID
                    ),
                ]
            )

            let payload = Data("repository-reachable space blob".utf8)
            let reference = try await database.putBlob(
                payload,
                namespace: .space(fixture.space)
            )
            let maybeAuthorized = try await database.permissionedBlob(
                space: fixture.space,
                author: fixture.author,
                cid: reference.cid
            )
            let authorized = try XCTUnwrap(maybeAuthorized)
            var received = Data()
            try await authorized.body.streamBody(maximumChunkBytes: 7) { chunk in
                received.append(chunk)
            }
            XCTAssertEqual(received, payload)
        }
    }

    func testPermissionedRecordPromotesUploadedBlobIntoPrivateNamespace() async throws {
        let fixture = try PermissionedBlobReachabilityFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }

        try await fixture.withDatabase { database in
            let payload = Data("promoted permissioned blob".utf8)
            let publicReference = try await database.putBlob(
                payload,
                namespace: .public,
                mimeType: "application/octet-stream"
            )
            let blobCID = try CID.parse(publicReference.cid)
            let value = try DAGCBOR.encodeValue(OrderedCBORMap(entries: [
                (key: "$type", value: "app.bsky.feed.post"),
                (key: "text", value: "private blob"),
                (key: "blob", value: OrderedCBORMap(entries: [
                    (key: "$type", value: "blob"),
                    (key: "ref", value: ATProtoLink(cid: blobCID)),
                    (key: "mimeType", value: "application/octet-stream"),
                    (key: "size", value: payload.count),
                ])),
            ]))
            let recordCID = CID.fromDAGCBOR(value).string

            _ = try await database.apply(
                space: fixture.space,
                author: fixture.author,
                expectedRevision: 0,
                requestID: UUID(),
                wireRevision: try TID(tidString: "2222222222222"),
                writes: [
                    .create(
                        uri: fixture.record,
                        value: value,
                        cid: recordCID
                    ),
                ]
            )

            let remainsPublic = try await database.publicBlobExists(cid: publicReference.cid)
            XCTAssertFalse(
                remainsPublic,
                "a blob attached only to a permissioned record must not remain publicly reachable"
            )
            let privateBlobReference = try await database.permissionedBlob(
                space: fixture.space,
                author: fixture.author,
                cid: publicReference.cid
            )
            let privateBlob = try XCTUnwrap(privateBlobReference)
            var received = Data()
            try await privateBlob.body.streamBody(maximumChunkBytes: 8) { chunk in
                received.append(chunk)
            }
            XCTAssertEqual(received, payload)
        }
    }

    func testPermissionedPromotionRetainsBlobStillReferencedByPublicRecord() async throws {
        let fixture = try PermissionedBlobReachabilityFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }

        try await fixture.withDatabase { database in
            let payload = Data("shared public and permissioned blob".utf8)
            let publicReference = try await database.putBlob(
                payload,
                namespace: .public,
                mimeType: "application/octet-stream"
            )
            let blobCID = try CID.parse(publicReference.cid)
            let signingKey = P256.Signing.PrivateKey()
            let genesis = try PublicRepositoryGenesisCodec.create(
                did: fixture.author,
                revision: "3jzfcijpj2z2a",
                signingKey: signingKey
            )
            _ = try await database.installPublicRepositoryGenesis(
                genesis,
                signingPublicKey: signingKey.publicKey,
                installedAt: Date(timeIntervalSince1970: 1_750_000_000)
            )
            let loadedInitial = try await database.loadPublicRepositoryState()
            let initial = try XCTUnwrap(loadedInitial)
            let publicPath = try PublicRepositoryPath(
                collection: "app.bsky.feed.post",
                recordKey: "shared"
            )
            let publicRequest = try PublicRepositoryMutationRequest(
                id: "shared-public-record",
                canonicalDigest: Data(repeating: 0x51, count: 32),
                baseCommitCID: initial.commitCID
            )
            guard case let .reserved(publicReservation) = try await database
                .reservePublicRepositoryRevision(
                    publicRequest,
                    wallClockMicroseconds: 1_750_000_000_000_000
                ) else {
                XCTFail("public request unexpectedly replayed")
                return
            }
            let publicRecord = PublicRecord([
                "$type": .string("app.bsky.feed.post"),
                "text": .string("public reference"),
                "blob": .object([
                    "$type": .string("blob"),
                    "ref": .link(blobCID),
                    "mimeType": .string("application/octet-stream"),
                    "size": .integer(payload.count),
                ]),
            ])
            let prepared = try await PublicRepositoryEngine.apply(
                repositoryDID: fixture.author,
                currentState: initial,
                blocks: database,
                revision: publicReservation.nextRevision,
                batch: try PublicRepositoryWriteBatch(
                    writes: [.create(path: publicPath, record: publicRecord)],
                    expectedCommitCID: initial.commitCID
                ),
                signer: P256PublicRepositoryCommitSigner(privateKey: signingKey)
            )
            _ = try await database.applyPublicRepositoryMutation(
                reservation: publicReservation,
                prepared: prepared
            )

            let permissionedValue = try DAGCBOR.encodeValue(
                OrderedCBORMap(entries: [
                    (key: "$type", value: "app.bsky.feed.post"),
                    (key: "text", value: "private reference"),
                    (key: "blob", value: OrderedCBORMap(entries: [
                        (key: "$type", value: "blob"),
                        (key: "ref", value: ATProtoLink(cid: blobCID)),
                        (key: "mimeType", value: "application/octet-stream"),
                        (key: "size", value: payload.count),
                    ])),
                ])
            )
            _ = try await database.apply(
                space: fixture.space,
                author: fixture.author,
                expectedRevision: 0,
                requestID: UUID(),
                wireRevision: try TID(tidString: "2222222222222"),
                writes: [
                    .create(
                        uri: fixture.record,
                        value: permissionedValue,
                        cid: CID.fromDAGCBOR(permissionedValue).string
                    ),
                ]
            )

            let remainsPublic = try await database.publicBlobExists(
                cid: publicReference.cid
            )
            let publicData = try await database.publicBlobData(
                cid: publicReference.cid
            )
            let privateBlob = try await database.permissionedBlob(
                space: fixture.space,
                author: fixture.author,
                cid: publicReference.cid
            )
            XCTAssertTrue(
                remainsPublic,
                "a public record reference must preserve public blob reachability"
            )
            XCTAssertEqual(publicData, payload)
            XCTAssertNotNil(privateBlob)
        }
    }

    func testRetainedPublicPromotionAdmitsBothMissingEdgesAtReferenceLimit() async throws {
        let fixture = try PermissionedBlobReachabilityFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        let quota = AccountBlobQuota(maximumUniqueBytes: 1_024, maximumReferences: 4)

        try await fixture.withDatabase(blobQuota: quota) { database in
            let payload = Data("quota-shared-public-blob".utf8)
            let uploaded = try await database.putBlob(
                payload,
                namespace: .public,
                mimeType: "application/octet-stream"
            )
            let blobCID = try CID.parse(uploaded.cid)
            let signingKey = P256.Signing.PrivateKey()
            let genesis = try PublicRepositoryGenesisCodec.create(
                did: fixture.author,
                revision: "3jzfcijpj2z2a",
                signingKey: signingKey
            )
            _ = try await database.installPublicRepositoryGenesis(
                genesis,
                signingPublicKey: signingKey.publicKey,
                installedAt: Date(timeIntervalSince1970: 1_750_000_000)
            )
            let loadedInitial = try await database.loadPublicRepositoryState()
            let initial = try XCTUnwrap(loadedInitial)
            let publicPath = try PublicRepositoryPath(
                collection: "app.bsky.feed.post", recordKey: "quota-shared"
            )
            let request = try PublicRepositoryMutationRequest(
                id: "quota-shared-public-record",
                canonicalDigest: Data(repeating: 0x61, count: 32),
                baseCommitCID: initial.commitCID
            )
            guard case let .reserved(reservation) = try await database
                .reservePublicRepositoryRevision(
                    request,
                    wallClockMicroseconds: 1_750_000_000_000_000
                ) else {
                return XCTFail("public request unexpectedly replayed")
            }
            let publicRecord = PublicRecord([
                "$type": .string("app.bsky.feed.post"),
                "blob": .object([
                    "$type": .string("blob"),
                    "ref": .link(blobCID),
                    "mimeType": .string("application/octet-stream"),
                    "size": .integer(payload.count),
                ]),
            ])
            let prepared = try await PublicRepositoryEngine.apply(
                repositoryDID: fixture.author,
                currentState: initial,
                blocks: database,
                revision: reservation.nextRevision,
                batch: try PublicRepositoryWriteBatch(
                    writes: [.create(path: publicPath, record: publicRecord)],
                    expectedCommitCID: initial.commitCID
                ),
                signer: P256PublicRepositoryCommitSigner(privateKey: signingKey)
            )
            _ = try await database.applyPublicRepositoryMutation(
                reservation: reservation, prepared: prepared
            )

            let privateValue = try DAGCBOR.encodeValue(OrderedCBORMap(entries: [
                (key: "$type", value: "app.bsky.feed.post"),
                (key: "blob", value: OrderedCBORMap(entries: [
                    (key: "$type", value: "blob"),
                    (key: "ref", value: ATProtoLink(cid: blobCID)),
                    (key: "mimeType", value: "application/octet-stream"),
                    (key: "size", value: payload.count),
                ])),
            ]))
            let privateCID = CID.fromDAGCBOR(privateValue).string
            _ = try await database.apply(
                space: fixture.space, author: fixture.author,
                expectedRevision: 0, requestID: UUID(),
                wireRevision: try TID(tidString: "2222222222222"),
                writes: [.create(
                    uri: fixture.record, value: privateValue, cid: privateCID
                )]
            )
            await database.installTestingHooks(SQLiteTestingHooks(
                permissionedBlobPublicReachabilityOverride: { cid in
                    cid == uploaded.cid ? true : nil
                },
                publicBlobDeletionReachabilityOverride: { cid in
                    cid == uploaded.cid ? false : nil
                }
            ))
            try await database.removeBlobReference(uploaded)
            let fillerOne = try await database.putBlob(Data("filler-one".utf8), namespace: .public)
            let fillerTwo = try await database.putBlob(Data("filler-two".utf8), namespace: .public)

            let secondSpace = try SpaceURI(
                authority: fixture.author,
                spaceType: "app.bsky.bookmarks",
                skey: "quota-second"
            )
            let secondRecord = try SpaceRecordURI(
                space: secondSpace,
                author: fixture.author,
                collection: "app.bsky.feed.post",
                rkey: "repository-state"
            )
            do {
                _ = try await database.apply(
                    space: secondSpace, author: fixture.author,
                    expectedRevision: 0, requestID: UUID(),
                    wireRevision: try TID(tidString: "2222222222223"),
                    writes: [.create(
                        uri: secondRecord, value: privateValue, cid: privateCID
                    )]
                )
                XCTFail("promotion must reject both planned edges at the limit")
            } catch {
                XCTAssertEqual(
                    error as? BlobQuotaError,
                    .referenceCountExceeded(limit: 4)
                )
            }
            let publicAfterRejectedPromotion = try await database.publicBlobExists(
                cid: uploaded.cid
            )
            XCTAssertFalse(publicAfterRejectedPromotion)
            let rejectedRepositoryState = try await database.repositoryState(
                space: secondSpace,
                author: fixture.author
            )
            XCTAssertNil(
                rejectedRepositoryState,
                "quota rejection must not create the second repository"
            )
            let rejectedRecord = try await database.spaceRecord(secondRecord)
            XCTAssertNil(
                rejectedRecord,
                "quota rejection must not persist the rejected record"
            )
            let rejectedInventory = try await blobReferenceInventory(
                fixture: fixture,
                cid: uploaded.cid
            )
            XCTAssertEqual(rejectedInventory.totalReferenceCount, 3)
            XCTAssertFalse(
                rejectedInventory.references.contains(
                    .init(namespaceKind: "space", spaceURI: secondSpace.rawValue)
                ),
                "quota rejection must not persist a second-space private edge"
            )
            XCTAssertFalse(
                rejectedInventory.references.contains(
                    .init(namespaceKind: "public", spaceURI: "")
                ),
                "quota rejection must not persist the planned public edge"
            )

            try await database.removeBlobReference(fillerTwo)
            XCTAssertNotEqual(fillerOne.cid, fillerTwo.cid)
            _ = try await database.apply(
                space: secondSpace, author: fixture.author,
                expectedRevision: 0, requestID: UUID(),
                wireRevision: try TID(tidString: "2222222222223"),
                writes: [.create(
                    uri: secondRecord, value: privateValue, cid: privateCID
                )]
            )
            let publicAfterAdmittedPromotion = try await database.publicBlobExists(
                cid: uploaded.cid
            )
            XCTAssertTrue(publicAfterAdmittedPromotion)
        }
    }

    /// Before the staged namespace existed this case documented the defect:
    /// an upload landed in `.public`, so re-uploading identical bytes after a
    /// permissioned record already owned them restored anonymous reachability
    /// until some *later* permissioned write happened to clean it up. The
    /// contract it was reaching for — a private promotion is never bypassed —
    /// is now enforced at the upload instead of repaired after the fact.
    func testRepeatedPrivatePromotionNeverPublishesARecreatedStagedReference() async throws {
        let fixture = try PermissionedBlobReachabilityFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }

        try await fixture.withDatabase { database in
            let payload = Data("recreated staged public reference".utf8)
            let firstUpload = try await database.putBlob(
                payload, namespace: .staged, mimeType: "application/octet-stream"
            )
            let blobCID = try CID.parse(firstUpload.cid)
            let value = try DAGCBOR.encodeValue(OrderedCBORMap(entries: [
                (key: "$type", value: "app.bsky.feed.post"),
                (key: "text", value: "private blob"),
                (key: "blob", value: OrderedCBORMap(entries: [
                    (key: "$type", value: "blob"),
                    (key: "ref", value: ATProtoLink(cid: blobCID)),
                    (key: "mimeType", value: "application/octet-stream"),
                    (key: "size", value: payload.count),
                ])),
            ]))
            let recordCID = CID.fromDAGCBOR(value).string
            _ = try await database.apply(
                space: fixture.space, author: fixture.author,
                expectedRevision: 0, requestID: UUID(),
                wireRevision: try TID(tidString: "2222222222222"),
                writes: [.create(uri: fixture.record, value: value, cid: recordCID)]
            )
            let publicAfterFirstPromotion = try await database.publicBlobExists(
                cid: firstUpload.cid
            )
            XCTAssertFalse(publicAfterFirstPromotion)

            let secondUpload = try await database.putBlob(
                payload, namespace: .staged, mimeType: "application/octet-stream"
            )
            XCTAssertEqual(secondUpload.cid, firstUpload.cid)
            let publicAfterReupload = try await database.publicBlobExists(
                cid: firstUpload.cid
            )
            XCTAssertFalse(
                publicAfterReupload,
                "re-uploading identical bytes must not restore anonymous reachability"
            )

            _ = try await database.apply(
                space: fixture.space, author: fixture.author,
                expectedRevision: 1, requestID: UUID(),
                wireRevision: try TID(tidString: "2222222222223"),
                writes: [.update(uri: fixture.record, value: value, cid: recordCID)]
            )
            let publicAfterSecondPromotion = try await database.publicBlobExists(
                cid: firstUpload.cid
            )
            XCTAssertFalse(
                publicAfterSecondPromotion,
                "private idempotency must not bypass staged public-reference cleanup"
            )
            let privateBlob = try await database.permissionedBlob(
                space: fixture.space, author: fixture.author, cid: firstUpload.cid
            )
            XCTAssertNotNil(privateBlob)
        }
    }

    /// Staging must not become a durable ledger of its own. An edge no commit
    /// ever claimed expires, and the payload it was the last reference to is
    /// reclaimed with it.
    func testExpiredStagedReferenceIsPurgedWithItsPayload() async throws {
        let fixture = try PermissionedBlobReachabilityFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }

        try await fixture.withDatabase { database in
            let abandoned = try await database.putBlob(
                Data("abandoned staged upload".utf8), namespace: .staged
            )
            let kept = try await database.putBlob(
                Data("fresh staged upload".utf8), namespace: .staged
            )
            let stagedInventory = try await blobReferenceInventory(
                fixture: fixture, cid: abandoned.cid
            )
            XCTAssertEqual(
                stagedInventory.references,
                [.init(namespaceKind: "staged", spaceURI: "")]
            )

            try await backdateReference(
                fixture: fixture,
                cid: abandoned.cid,
                namespaceKind: "staged",
                secondsAgo: 30 * 24 * 60 * 60
            )
            let purged = try await database.purgeExpiredStagedBlobReferences()
            XCTAssertEqual(purged, 1)

            let abandonedInventory = try await blobReferenceInventory(
                fixture: fixture, cid: abandoned.cid
            )
            XCTAssertTrue(
                abandonedInventory.references.isEmpty,
                "an expired staged edge must not survive its sweep"
            )
            let abandonedPayloadExists = try await blobPayloadExists(
                fixture: fixture, cid: abandoned.cid
            )
            XCTAssertFalse(
                abandonedPayloadExists,
                "the payload an expired staged edge was the last reference to is reclaimed"
            )
            let keptInventory = try await blobReferenceInventory(
                fixture: fixture, cid: kept.cid
            )
            XCTAssertEqual(
                keptInventory.references,
                [.init(namespaceKind: "staged", spaceURI: "")],
                "an unexpired staged edge is untouched"
            )
        }
    }

    /// A promoted blob keeps its bytes even though the staged edge that
    /// delivered them is gone, and the sweep must not touch it.
    func testPromotedBlobSurvivesTheStagedSweep() async throws {
        let fixture = try PermissionedBlobReachabilityFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }

        try await fixture.withDatabase { database in
            let payload = Data("promoted before expiry".utf8)
            let uploaded = try await database.putBlob(
                payload, namespace: .staged, mimeType: "application/octet-stream"
            )
            let value = try DAGCBOR.encodeValue(OrderedCBORMap(entries: [
                (key: "$type", value: "app.bsky.feed.post"),
                (key: "blob", value: OrderedCBORMap(entries: [
                    (key: "$type", value: "blob"),
                    (key: "ref", value: ATProtoLink(cid: try CID.parse(uploaded.cid))),
                    (key: "mimeType", value: "application/octet-stream"),
                    (key: "size", value: payload.count),
                ])),
            ]))
            _ = try await database.apply(
                space: fixture.space, author: fixture.author,
                expectedRevision: 0, requestID: UUID(),
                wireRevision: try TID(tidString: "2222222222222"),
                writes: [.create(
                    uri: fixture.record, value: value,
                    cid: CID.fromDAGCBOR(value).string
                )]
            )
            let purged = try await database.purgeExpiredStagedBlobReferences()
            XCTAssertEqual(
                purged,
                0,
                "promotion consumed the staged edge, so there is nothing to sweep"
            )
            let promoted = try await database.permissionedBlob(
                space: fixture.space, author: fixture.author, cid: uploaded.cid
            )
            XCTAssertNotNil(promoted)
        }
    }

    /// The deployed instance holds a pre-v15 reference table with live rows.
    /// Reopening it must widen the schema without changing what any existing
    /// edge means or what the account still serves.
    func testPreStagedSchemaUpgradePreservesExistingEdges() async throws {
        let fixture = try PermissionedBlobReachabilityFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }

        let publicCID = try await fixture.withDatabase { database in
            let published = try await database.putBlob(
                Data("already published".utf8),
                namespace: .public,
                mimeType: "application/octet-stream"
            )
            _ = try await database.putBlob(
                Data("already permissioned".utf8), namespace: .space(fixture.space)
            )
            return published.cid
        }
        try await installPreStagedBlobNamespaceSchema(fixture: fixture)

        try await fixture.withDatabase { database in
            let inventory = try await blobReferenceInventory(
                fixture: fixture, cid: publicCID
            )
            XCTAssertEqual(
                inventory.references,
                [.init(namespaceKind: "public", spaceURI: "")],
                "an existing public edge keeps its exact meaning across the upgrade"
            )
            XCTAssertEqual(inventory.totalReferenceCount, 2)
            // Inherited edges are stamped with the upgrade instant, not left
            // NULL and not zeroed. A zero would make every blob the account
            // already serves instantly collectable by the public sweep.
            let inheritedStamp = try await referenceCreatedAt(
                fixture: fixture, cid: publicCID, namespaceKind: "public"
            )
            let stamp = try XCTUnwrap(inheritedStamp)
            XCTAssertGreaterThan(stamp, Int(Date().timeIntervalSince1970) - 300)
            let stillServed = try await database.publicBlobExists(cid: publicCID)
            XCTAssertTrue(
                stillServed,
                "a blob the account already served must keep being served"
            )

            // The widened CHECK is what makes an upload possible at all.
            let staged = try await database.putBlob(
                Data("post-upgrade upload".utf8), namespace: .staged
            )
            let stagedIsPublic = try await database.publicBlobExists(cid: staged.cid)
            XCTAssertFalse(stagedIsPublic)
        }
    }

    // MARK: Unreferenced public edge collection

    /// The garbage collection the blob-isolation design named as owed. Nothing
    /// but a successful permissioned commit ever removed a public edge, so an
    /// upload no record claimed held its edge, its bytes, and its quota
    /// forever.
    func testAgedPublicEdgeNoRecordReferencesIsCollected() async throws {
        let fixture = try PermissionedBlobReachabilityFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }

        try await fixture.withDatabase { database in
            let orphan = try await database.putBlob(
                Data("nobody committed this".utf8),
                namespace: .public,
                mimeType: "application/octet-stream"
            )
            let servedBefore = try await database.publicBlobExists(cid: orphan.cid)
            XCTAssertTrue(servedBefore, "precondition: the edge exists")

            try await backdateReference(
                fixture: fixture,
                cid: orphan.cid,
                namespaceKind: "public",
                secondsAgo: 30 * 24 * 60 * 60
            )
            let collected = try await database.purgeUnreferencedPublicBlobReferences()
            XCTAssertEqual(collected, 1)

            let servedAfter = try await database.publicBlobExists(cid: orphan.cid)
            XCTAssertFalse(
                servedAfter,
                "an aged public edge no record justifies stops being served"
            )
            let payloadExists = try await blobPayloadExists(
                fixture: fixture, cid: orphan.cid
            )
            XCTAssertFalse(
                payloadExists,
                "the quota the abandoned upload held is returned"
            )
        }
    }

    /// The regression guard on the sweep. This is the failure that would take
    /// live images off the federated network, so it is asserted directly
    /// rather than inferred from the candidate query.
    func testAgedPublicEdgeAPublicRecordReferencesSurvivesTheSweep() async throws {
        let fixture = try PermissionedBlobReachabilityFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }

        try await fixture.withDatabase { database in
            let payload = Data("this one is genuinely published".utf8)
            let published = try await database.putBlob(
                payload, namespace: .public, mimeType: "application/octet-stream"
            )
            try await installPublicRecordReferencing(
                database: database,
                fixture: fixture,
                blobCID: try CID.parse(published.cid),
                size: payload.count,
                recordKey: "published"
            )

            try await backdateReference(
                fixture: fixture,
                cid: published.cid,
                namespaceKind: "public",
                secondsAgo: 365 * 24 * 60 * 60
            )
            let collected = try await database.purgeUnreferencedPublicBlobReferences()
            XCTAssertEqual(
                collected,
                0,
                "a blob a public record references is never collected, at any age"
            )
            let stillServed = try await database.publicBlobExists(cid: published.cid)
            XCTAssertTrue(stillServed)
            let data = try await database.publicBlobData(cid: published.cid)
            XCTAssertEqual(data, payload)
        }
    }

    /// The grace period is the only thing protecting a client that uploads and
    /// commits the record later, so prove it actually gates the sweep.
    func testPublicEdgeInsideItsGracePeriodIsNotCollected() async throws {
        let fixture = try PermissionedBlobReachabilityFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }

        try await fixture.withDatabase { database in
            let pending = try await database.putBlob(
                Data("uploaded, record still being composed".utf8),
                namespace: .public
            )
            let collected = try await database.purgeUnreferencedPublicBlobReferences()
            XCTAssertEqual(collected, 0)
            let stillServed = try await database.publicBlobExists(cid: pending.cid)
            XCTAssertTrue(
                stillServed,
                "a fresh upload must survive long enough to be committed"
            )
        }
    }

    /// Content-addressed storage is shared by CID within an account. A blob a
    /// permissioned record owns must never be reached by the public sweep,
    /// even though its public edge is exactly what the sweep looks for.
    func testPublicSweepNeverCollectsABlobAPermissionedRecordOwns() async throws {
        let fixture = try PermissionedBlobReachabilityFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }

        try await fixture.withDatabase { database in
            let payload = Data("owned by a space".utf8)
            let reference = try await database.putBlob(
                payload, namespace: .public, mimeType: "application/octet-stream"
            )
            _ = try await database.putBlob(
                payload, namespace: .space(fixture.space)
            )
            try await backdateReference(
                fixture: fixture,
                cid: reference.cid,
                namespaceKind: "public",
                secondsAgo: 365 * 24 * 60 * 60
            )

            let collected = try await database.purgeUnreferencedPublicBlobReferences()
            XCTAssertEqual(
                collected,
                0,
                "a space edge disqualifies the CID from the public sweep"
            )
            let payloadExists = try await blobPayloadExists(
                fixture: fixture, cid: reference.cid
            )
            XCTAssertTrue(payloadExists, "the permissioned bytes are untouched")
        }
    }

    // MARK: Blobs of deleted and changed permissioned records

    func testDeletingTheLastRecordRemovesItsBlobAndFile() async throws {
        let fixture = try PermissionedBlobReachabilityFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }

        try await fixture.withDatabase { database in
            let payload = Data("picture of a deleted record".utf8)
            let blob = try await database.putBlob(payload, namespace: .staged)
            let value = try permissionedValue(linking: [(blob.cid, payload.count)])
            _ = try await database.apply(
                space: fixture.space, author: fixture.author,
                expectedRevision: 0, requestID: UUID(),
                wireRevision: try TID(tidString: "2222222222222"),
                writes: [.create(
                    uri: fixture.record, value: value,
                    cid: CID.fromDAGCBOR(value).string
                )]
            )
            let served = try await database.permissionedBlob(
                space: fixture.space, author: fixture.author, cid: blob.cid
            )
            XCTAssertNotNil(served, "precondition: the record's blob is served")
            XCTAssertEqual(try blobFileCount(fixture, payload), 1)

            _ = try await database.apply(
                space: fixture.space, author: fixture.author,
                expectedRevision: 1, requestID: UUID(),
                wireRevision: try TID(tidString: "2222222222223"),
                writes: [.delete(uri: fixture.record)]
            )

            let afterDelete = try await database.permissionedBlob(
                space: fixture.space, author: fixture.author, cid: blob.cid
            )
            XCTAssertNil(afterDelete, "a deleted record's blob must stop being served")
            let payloadExists = try await blobPayloadExists(
                fixture: fixture, cid: blob.cid
            )
            XCTAssertFalse(payloadExists)
            XCTAssertEqual(
                try blobFileCount(fixture, payload), 1,
                "the write itself unlinks nothing; its caller does, after its leases"
            )
            await database.reclaimReleasedBlobs()
            XCTAssertEqual(
                try blobFileCount(fixture, payload), 0,
                "the bytes must leave the disk with the record"
            )

            // The same bytes can be uploaded and linked again.
            let again = try await database.putBlob(payload, namespace: .staged)
            XCTAssertEqual(again.cid, blob.cid)
            _ = try await database.apply(
                space: fixture.space, author: fixture.author,
                expectedRevision: 2, requestID: UUID(),
                wireRevision: try TID(tidString: "2222222222224"),
                writes: [.create(
                    uri: fixture.record, value: value,
                    cid: CID.fromDAGCBOR(value).string
                )]
            )
            let servedAgain = try await database.permissionedBlob(
                space: fixture.space, author: fixture.author, cid: blob.cid
            )
            XCTAssertNotNil(servedAgain)
            XCTAssertEqual(try blobFileCount(fixture, payload), 1)
        }
    }

    func testBlobSurvivesUntilTheLastRecordLinkingItGoes() async throws {
        let fixture = try PermissionedBlobReachabilityFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        let otherRecord = try SpaceRecordURI(
            space: fixture.space, author: fixture.author,
            collection: "app.bsky.feed.post", rkey: "other"
        )

        try await fixture.withDatabase { database in
            let shared = Data("linked by two records".utf8)
            let dropped = Data("dropped by an update".utf8)
            let sharedBlob = try await database.putBlob(shared, namespace: .staged)
            let droppedBlob = try await database.putBlob(dropped, namespace: .staged)
            let both = try permissionedValue(linking: [
                (sharedBlob.cid, shared.count), (droppedBlob.cid, dropped.count),
            ])
            let one = try permissionedValue(linking: [(sharedBlob.cid, shared.count)])
            _ = try await database.apply(
                space: fixture.space, author: fixture.author,
                expectedRevision: 0, requestID: UUID(),
                wireRevision: try TID(tidString: "2222222222222"),
                writes: [
                    .create(
                        uri: fixture.record, value: both,
                        cid: CID.fromDAGCBOR(both).string
                    ),
                    .create(
                        uri: otherRecord, value: one,
                        cid: CID.fromDAGCBOR(one).string
                    ),
                ]
            )

            _ = try await database.apply(
                space: fixture.space, author: fixture.author,
                expectedRevision: 1, requestID: UUID(),
                wireRevision: try TID(tidString: "2222222222223"),
                writes: [.update(
                    uri: fixture.record, value: one,
                    cid: CID.fromDAGCBOR(one).string
                )]
            )
            let droppedAfterUpdate = try await database.permissionedBlob(
                space: fixture.space, author: fixture.author, cid: droppedBlob.cid
            )
            XCTAssertNil(droppedAfterUpdate, "an update drops the blob it no longer links")
            await database.reclaimReleasedBlobs()
            XCTAssertEqual(try blobFileCount(fixture, dropped), 0)

            _ = try await database.apply(
                space: fixture.space, author: fixture.author,
                expectedRevision: 2, requestID: UUID(),
                wireRevision: try TID(tidString: "2222222222224"),
                writes: [.delete(uri: fixture.record)]
            )
            let sharedAfterFirstDelete = try await database.permissionedBlob(
                space: fixture.space, author: fixture.author, cid: sharedBlob.cid
            )
            XCTAssertNotNil(sharedAfterFirstDelete, "the other record still links it")
            await database.reclaimReleasedBlobs()
            XCTAssertEqual(try blobFileCount(fixture, shared), 1)

            // Deleting one link and adding another in one batch keeps it too.
            _ = try await database.apply(
                space: fixture.space, author: fixture.author,
                expectedRevision: 3, requestID: UUID(),
                wireRevision: try TID(tidString: "2222222222225"),
                writes: [
                    .delete(uri: otherRecord),
                    .create(
                        uri: fixture.record, value: one,
                        cid: CID.fromDAGCBOR(one).string
                    ),
                ]
            )
            let sharedAfterMove = try await database.permissionedBlob(
                space: fixture.space, author: fixture.author, cid: sharedBlob.cid
            )
            XCTAssertNotNil(sharedAfterMove)

            _ = try await database.apply(
                space: fixture.space, author: fixture.author,
                expectedRevision: 4, requestID: UUID(),
                wireRevision: try TID(tidString: "2222222222226"),
                writes: [.delete(uri: fixture.record)]
            )
            let sharedAfterLastDelete = try await database.permissionedBlob(
                space: fixture.space, author: fixture.author, cid: sharedBlob.cid
            )
            XCTAssertNil(sharedAfterLastDelete)
            await database.reclaimReleasedBlobs()
            XCTAssertEqual(try blobFileCount(fixture, shared), 0)
        }
    }

    func testDeletingAPermissionedRecordKeepsBytesOtherOwnersNeed() async throws {
        let fixture = try PermissionedBlobReachabilityFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        let otherSpace = try SpaceURI(
            authority: fixture.author, spaceType: "app.bsky.bookmarks", skey: "other"
        )

        try await fixture.withDatabase { database in
            let published = Data("also in a public record".utf8)
            let otherSpaced = Data("also in another space".utf8)
            let unlinked = Data("in the space, linked by nothing".utf8)
            let publicBlob = try await database.putBlob(
                published, namespace: .public, mimeType: "application/octet-stream"
            )
            try await installPublicRecordReferencing(
                database: database, fixture: fixture,
                blobCID: try CID.parse(publicBlob.cid), size: published.count,
                recordKey: "shared"
            )
            let spaceBlob = try await database.putBlob(
                otherSpaced, namespace: .space(otherSpace)
            )
            _ = try await database.putBlob(
                otherSpaced, namespace: .space(fixture.space)
            )
            let unlinkedBlob = try await database.putBlob(
                unlinked, namespace: .space(fixture.space)
            )
            let value = try permissionedValue(linking: [
                (publicBlob.cid, published.count), (spaceBlob.cid, otherSpaced.count),
            ])
            _ = try await database.apply(
                space: fixture.space, author: fixture.author,
                expectedRevision: 0, requestID: UUID(),
                wireRevision: try TID(tidString: "2222222222222"),
                writes: [.create(
                    uri: fixture.record, value: value,
                    cid: CID.fromDAGCBOR(value).string
                )]
            )
            _ = try await database.apply(
                space: fixture.space, author: fixture.author,
                expectedRevision: 1, requestID: UUID(),
                wireRevision: try TID(tidString: "2222222222223"),
                writes: [.delete(uri: fixture.record)]
            )

            await database.reclaimReleasedBlobs()
            for cid in [publicBlob.cid, spaceBlob.cid] {
                let here = try await database.permissionedBlob(
                    space: fixture.space, author: fixture.author, cid: cid
                )
                XCTAssertNil(here, "this space no longer links it")
            }
            let stillPublic = try await database.publicBlobData(cid: publicBlob.cid)
            XCTAssertEqual(stillPublic, published)
            let inOtherSpace = try await database.blobData(
                for: BlobReference(cid: spaceBlob.cid, namespace: .space(otherSpace))
            )
            XCTAssertEqual(inOtherSpace, otherSpaced)
            let neverLinked = try await database.blobData(
                for: BlobReference(cid: unlinkedBlob.cid, namespace: .space(fixture.space))
            )
            XCTAssertEqual(neverLinked, unlinked, "no deleted record linked this one")
        }
    }

    func testRejectedDeleteLeavesTheBlobInPlace() async throws {
        let fixture = try PermissionedBlobReachabilityFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }

        try await fixture.withDatabase { database in
            let payload = Data("kept by a rolled back delete".utf8)
            let blob = try await database.putBlob(payload, namespace: .staged)
            let value = try permissionedValue(linking: [(blob.cid, payload.count)])
            _ = try await database.apply(
                space: fixture.space, author: fixture.author,
                expectedRevision: 0, requestID: UUID(),
                wireRevision: try TID(tidString: "2222222222222"),
                writes: [.create(
                    uri: fixture.record, value: value,
                    cid: CID.fromDAGCBOR(value).string
                )]
            )
            let missing = try SpaceRecordURI(
                space: fixture.space, author: fixture.author,
                collection: "app.bsky.feed.post", rkey: "missing"
            )
            do {
                _ = try await database.apply(
                    space: fixture.space, author: fixture.author,
                    expectedRevision: 1, requestID: UUID(),
                    wireRevision: try TID(tidString: "2222222222223"),
                    writes: [.delete(uri: fixture.record), .delete(uri: missing)]
                )
                XCTFail("deleting a record that isn't there must fail the batch")
            } catch {}

            let stillServed = try await database.permissionedBlob(
                space: fixture.space, author: fixture.author, cid: blob.cid
            )
            await database.reclaimReleasedBlobs()
            XCTAssertNotNil(stillServed)
            XCTAssertEqual(try blobFileCount(fixture, payload), 1)
        }
    }

    func testAPictureUploadedAgainOutlivesTheRecordItReplaces() async throws {
        let fixture = try PermissionedBlobReachabilityFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        let replacement = try SpaceRecordURI(
            space: fixture.space, author: fixture.author,
            collection: "app.bsky.feed.post", rkey: "replacement"
        )

        try await fixture.withDatabase { database in
            let payload = Data("posted, deleted, posted again".utf8)
            let blob = try await uploadLikeHTTP(payload, to: database)
            let value = try permissionedValue(linking: [(blob.cid, payload.count)])
            _ = try await database.apply(
                space: fixture.space, author: fixture.author,
                expectedRevision: 0, requestID: UUID(),
                wireRevision: try TID(tidString: "2222222222222"),
                writes: [.create(
                    uri: fixture.record, value: value,
                    cid: CID.fromDAGCBOR(value).string
                )]
            )

            // Upload it for the new record, delete the old one, then post.
            _ = try await uploadLikeHTTP(payload, to: database)
            _ = try await database.apply(
                space: fixture.space, author: fixture.author,
                expectedRevision: 1, requestID: UUID(),
                wireRevision: try TID(tidString: "2222222222223"),
                writes: [.delete(uri: fixture.record)]
            )
            await database.reclaimReleasedBlobs()
            let betweenRecords = try await database.permissionedBlob(
                space: fixture.space, author: fixture.author, cid: blob.cid
            )
            XCTAssertNil(betweenRecords, "an upload no record links isn't served")
            _ = try await database.apply(
                space: fixture.space, author: fixture.author,
                expectedRevision: 2, requestID: UUID(),
                wireRevision: try TID(tidString: "2222222222224"),
                writes: [.create(
                    uri: replacement, value: value,
                    cid: CID.fromDAGCBOR(value).string
                )]
            )
            let afterReplacing = try await database.permissionedBlob(
                space: fixture.space, author: fixture.author, cid: blob.cid
            )
            XCTAssertNotNil(afterReplacing)
            XCTAssertEqual(try blobFileCount(fixture, payload), 1)
        }
    }

    func testABlobLinkedAndDroppedInOneBatchIsReleased() async throws {
        let fixture = try PermissionedBlobReachabilityFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }

        try await fixture.withDatabase { database in
            let payload = Data("linked and dropped at once".utf8)
            let blob = try await database.putBlob(payload, namespace: .staged)
            let linking = try permissionedValue(linking: [(blob.cid, payload.count)])
            let plain = try permissionedValue(linking: [])
            _ = try await database.apply(
                space: fixture.space, author: fixture.author,
                expectedRevision: 0, requestID: UUID(),
                wireRevision: try TID(tidString: "2222222222222"),
                writes: [
                    .create(
                        uri: fixture.record, value: linking,
                        cid: CID.fromDAGCBOR(linking).string
                    ),
                    .update(
                        uri: fixture.record, value: plain,
                        cid: CID.fromDAGCBOR(plain).string
                    ),
                ]
            )
            await database.reclaimReleasedBlobs()
            let stillServed = try await database.permissionedBlob(
                space: fixture.space, author: fixture.author, cid: blob.cid
            )
            XCTAssertNil(stillServed)
            XCTAssertEqual(try blobFileCount(fixture, payload), 0)
        }
    }

    func testClearingOrReplacingARepositoryReleasesItsBlobs() async throws {
        let fixture = try PermissionedBlobReachabilityFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        // Another account's space: its authority isn't this database's to check.
        let space = try SpaceURI(
            authority: "did:plc:bob", spaceType: "app.bsky.bookmarks", skey: "self"
        )
        let record = try SpaceRecordURI(
            space: space, author: fixture.author,
            collection: "app.bsky.feed.post", rkey: "picture"
        )

        try await fixture.withDatabase { database in
            let kept = Data("in the archive too".utf8)
            let replaced = Data("only in the old repository".utf8)
            let keptBlob = try await database.putBlob(kept, namespace: .staged)
            let replacedBlob = try await database.putBlob(replaced, namespace: .staged)
            let both = try permissionedValue(linking: [
                (keptBlob.cid, kept.count), (replacedBlob.cid, replaced.count),
            ])
            _ = try await database.apply(
                space: space, author: fixture.author,
                expectedRevision: 0, requestID: UUID(),
                wireRevision: try TID(tidString: "2222222222222"),
                writes: [.create(
                    uri: record, value: both,
                    cid: CID.fromDAGCBOR(both).string
                )]
            )

            let value = try permissionedValue(linking: [(keptBlob.cid, kept.count)])
            let cid = CID.fromDAGCBOR(value).string
            var digest = LtHash()
            digest.add(element: "app.bsky.feed.post/\(record.rkey)/\(cid)")
            _ = try await database.importSpaceRepository(
                space: space, author: fixture.author,
                records: [SpaceRecord(uri: record, value: value, cid: cid, revision: 0)],
                ltHash: digest.serialized
            )
            await database.reclaimReleasedBlobs()
            let keptAfterImport = try await database.permissionedBlob(
                space: space, author: fixture.author, cid: keptBlob.cid
            )
            XCTAssertNotNil(keptAfterImport)
            let replacedAfterImport = try await database.permissionedBlob(
                space: space, author: fixture.author, cid: replacedBlob.cid
            )
            XCTAssertNil(replacedAfterImport)
            XCTAssertEqual(try blobFileCount(fixture, replaced), 0)

            let cleared = try await database.clearSpaceRepository(
                space: space, author: fixture.author, keepCollections: []
            )
            XCTAssertNotNil(cleared)
            await database.reclaimReleasedBlobs()
            let keptAfterClear = try await database.permissionedBlob(
                space: space, author: fixture.author, cid: keptBlob.cid
            )
            XCTAssertNil(keptAfterClear)
            XCTAssertEqual(try blobFileCount(fixture, kept), 0)
        }
    }

    func testAnInterruptedReclaimFinishesWhenTheAccountNextOpens() async throws {
        let fixture = try PermissionedBlobReachabilityFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        let payload = Data("left behind by a crash".utf8)

        try await fixture.withDatabase { database in
            let blob = try await database.putBlob(payload, namespace: .staged)
            let value = try permissionedValue(linking: [(blob.cid, payload.count)])
            _ = try await database.apply(
                space: fixture.space, author: fixture.author,
                expectedRevision: 0, requestID: UUID(),
                wireRevision: try TID(tidString: "2222222222222"),
                writes: [.create(
                    uri: fixture.record, value: value,
                    cid: CID.fromDAGCBOR(value).string
                )]
            )
            _ = try await database.apply(
                space: fixture.space, author: fixture.author,
                expectedRevision: 1, requestID: UUID(),
                wireRevision: try TID(tidString: "2222222222223"),
                writes: [.delete(uri: fixture.record)]
            )
        }
        XCTAssertEqual(try blobFileCount(fixture, payload), 1)
        try await fixture.withDatabase { _ in }
        XCTAssertEqual(try blobFileCount(fixture, payload), 0)
    }
}

/// Uploads through the path the HTTP handler uses, which also attaches the
/// blob to imported records that are waiting for it.
private func uploadLikeHTTP(
    _ payload: Data,
    to database: SQLiteAccountDatabase
) async throws -> BlobReference {
    try await database.putStreaming(
        namespace: .staged, mimeType: "application/octet-stream", maximumBytes: 1_024
    ) { sink in
        try await sink(payload)
    }
}

private func permissionedValue(
    linking blobs: [(cid: String, size: Int)]
) throws -> Data {
    let links = try blobs.map { blob in
        OrderedCBORMap(entries: [
            (key: "$type", value: "blob"),
            (key: "ref", value: ATProtoLink(cid: try CID.parse(blob.cid))),
            (key: "mimeType", value: "application/octet-stream"),
            (key: "size", value: blob.size),
        ])
    }
    return try DAGCBOR.encodeValue(OrderedCBORMap(entries: [
        (key: "$type", value: "app.bsky.feed.post"),
        (key: "blobs", value: links),
    ]))
}

/// How many files under the account's data directory hold exactly `payload`.
private func blobFileCount(
    _ fixture: PermissionedBlobReachabilityFixture,
    _ payload: Data
) throws -> Int {
    let files = try XCTUnwrap(FileManager.default.enumerator(
        at: fixture.root, includingPropertiesForKeys: [.fileSizeKey]
    ))
    var count = 0
    for case let file as URL in files {
        let size = try file.resourceValues(forKeys: [.fileSizeKey]).fileSize
        if size == payload.count, try Data(contentsOf: file) == payload {
            count += 1
        }
    }
    return count
}

/// Installs a signed public repository commit whose record carries a typed
/// blob reference, so the sweep's projection has something real to find.
private func installPublicRecordReferencing(
    database: SQLiteAccountDatabase,
    fixture: PermissionedBlobReachabilityFixture,
    blobCID: CID,
    size: Int,
    recordKey: String
) async throws {
    let signingKey = P256.Signing.PrivateKey()
    let genesis = try PublicRepositoryGenesisCodec.create(
        did: fixture.author,
        revision: "3jzfcijpj2z2a",
        signingKey: signingKey
    )
    _ = try await database.installPublicRepositoryGenesis(
        genesis,
        signingPublicKey: signingKey.publicKey,
        installedAt: Date(timeIntervalSince1970: 1_750_000_000)
    )
    let loaded = try await database.loadPublicRepositoryState()
    let initial = try XCTUnwrap(loaded)
    let path = try PublicRepositoryPath(
        collection: "app.bsky.feed.post", recordKey: recordKey
    )
    let request = try PublicRepositoryMutationRequest(
        id: "sweep-\(recordKey)",
        canonicalDigest: Data(repeating: 0x71, count: 32),
        baseCommitCID: initial.commitCID
    )
    guard case let .reserved(reservation) = try await database
        .reservePublicRepositoryRevision(
            request, wallClockMicroseconds: 1_750_000_000_000_000
        ) else {
        throw PublicRecordInstallError.replayed
    }
    let record = PublicRecord([
        "$type": .string("app.bsky.feed.post"),
        "blob": .object([
            "$type": .string("blob"),
            "ref": .link(blobCID),
            "mimeType": .string("application/octet-stream"),
            "size": .integer(size),
        ]),
    ])
    let prepared = try await PublicRepositoryEngine.apply(
        repositoryDID: fixture.author,
        currentState: initial,
        blocks: database,
        revision: reservation.nextRevision,
        batch: try PublicRepositoryWriteBatch(
            writes: [.create(path: path, record: record)],
            expectedCommitCID: initial.commitCID
        ),
        signer: P256PublicRepositoryCommitSigner(privateKey: signingKey)
    )
    _ = try await database.applyPublicRepositoryMutation(
        reservation: reservation, prepared: prepared
    )
}

private enum PublicRecordInstallError: Error {
    case replayed
}

private func referenceCreatedAt(
    fixture: PermissionedBlobReachabilityFixture,
    cid: String,
    namespaceKind: String
) async throws -> Int? {
    let connection = try await SQLiteConnection.open(
        storage: .file(path: SQLiteLayout.accountDatabase(
            in: fixture.root, did: fixture.author
        ).path)
    )
    do {
        let rows = try await connection.query(
            """
            SELECT created_at FROM blob_namespace_references
            WHERE cid = ? AND namespace_kind = ?
            """,
            [.text(cid), .text(namespaceKind)]
        )
        let value = rows.first?.column("created_at")?.integer
        try await connection.close()
        return value
    } catch {
        try? await connection.close()
        throw error
    }
}

/// Rewrites the reference table into its pre-v15 shape with the v15 marker
/// left in place, which is also the restored-database case the migration has
/// to self-heal.
private func installPreStagedBlobNamespaceSchema(
    fixture: PermissionedBlobReachabilityFixture
) async throws {
    let connection = try await SQLiteConnection.open(
        storage: .file(path: SQLiteLayout.accountDatabase(
            in: fixture.root, did: fixture.author
        ).path)
    )
    do {
        _ = try await connection.query("PRAGMA foreign_keys=OFF")
        _ = try await connection.query("BEGIN IMMEDIATE")
        _ = try await connection.query(
            "ALTER TABLE blob_namespace_references RENAME TO blob_namespace_references_new"
        )
        _ = try await connection.query(
            """
            CREATE TABLE blob_namespace_references (
                cid TEXT NOT NULL REFERENCES blob_payloads(cid) ON DELETE CASCADE,
                namespace_kind TEXT NOT NULL
                    CHECK(namespace_kind IN ('public', 'space')),
                space_uri TEXT NOT NULL,
                PRIMARY KEY(cid, namespace_kind, space_uri),
                CHECK(
                    (namespace_kind = 'public' AND space_uri = '')
                    OR (namespace_kind = 'space' AND length(space_uri) > 0)
                )
            )
            """
        )
        _ = try await connection.query(
            """
            INSERT INTO blob_namespace_references(cid, namespace_kind, space_uri)
            SELECT cid, namespace_kind, space_uri
            FROM blob_namespace_references_new
            """
        )
        _ = try await connection.query("DROP TABLE blob_namespace_references_new")
        _ = try await connection.query("COMMIT")
        _ = try await connection.query("PRAGMA foreign_keys=ON")
        try await connection.close()
    } catch {
        _ = try? await connection.query("ROLLBACK")
        try? await connection.close()
        throw error
    }
}

private func backdateReference(
    fixture: PermissionedBlobReachabilityFixture,
    cid: String,
    namespaceKind: String,
    secondsAgo: Int
) async throws {
    let connection = try await SQLiteConnection.open(
        storage: .file(path: SQLiteLayout.accountDatabase(
            in: fixture.root, did: fixture.author
        ).path)
    )
    do {
        _ = try await connection.query(
            """
            UPDATE blob_namespace_references
            SET created_at = created_at - ?
            WHERE cid = ? AND namespace_kind = ?
            """,
            [.integer(secondsAgo), .text(cid), .text(namespaceKind)]
        )
        try await connection.close()
    } catch {
        try? await connection.close()
        throw error
    }
}

private func blobPayloadExists(
    fixture: PermissionedBlobReachabilityFixture,
    cid: String
) async throws -> Bool {
    let connection = try await SQLiteConnection.open(
        storage: .file(path: SQLiteLayout.accountDatabase(
            in: fixture.root, did: fixture.author
        ).path)
    )
    do {
        let rows = try await connection.query(
            "SELECT 1 FROM blob_payloads WHERE cid = ? LIMIT 1",
            [.text(cid)]
        )
        try await connection.close()
        return !rows.isEmpty
    } catch {
        try? await connection.close()
        throw error
    }
}

private struct BlobReferenceInventoryEntry: Hashable {
    let namespaceKind: String
    let spaceURI: String
}

private struct BlobReferenceInventory {
    let totalReferenceCount: Int
    let references: Set<BlobReferenceInventoryEntry>
}

private func blobReferenceInventory(
    fixture: PermissionedBlobReachabilityFixture,
    cid: String
) async throws -> BlobReferenceInventory {
    let connection = try await SQLiteConnection.open(
        storage: .file(path: SQLiteLayout.accountDatabase(
            in: fixture.root,
            did: fixture.author
        ).path)
    )
    do {
        let countRows = try await connection.query(
            "SELECT COUNT(*) AS reference_count FROM blob_namespace_references"
        )
        let referenceRows = try await connection.query(
            """
            SELECT namespace_kind, space_uri
            FROM blob_namespace_references
            WHERE cid = ?
            ORDER BY namespace_kind, space_uri
            """,
            [.text(cid)]
        )
        guard countRows.count == 1,
              let totalReferenceCount = countRows[0]
                .column("reference_count")?.integer else {
            throw BlobReferenceInventoryError.invalidRows
        }
        let references = try Set(referenceRows.map { row in
            guard let namespaceKind = row.column("namespace_kind")?.string,
                  let spaceURI = row.column("space_uri")?.string else {
                throw BlobReferenceInventoryError.invalidRows
            }
            return BlobReferenceInventoryEntry(
                namespaceKind: namespaceKind,
                spaceURI: spaceURI
            )
        })
        try await connection.close()
        return BlobReferenceInventory(
            totalReferenceCount: totalReferenceCount,
            references: references
        )
    } catch {
        try? await connection.close()
        throw error
    }
}

private enum BlobReferenceInventoryError: Error {
    case invalidRows
}

private struct PermissionedBlobReachabilityFixture {
    let root: URL
    let author = "did:plc:alice"
    let space: SpaceURI
    let record: SpaceRecordURI

    init() throws {
        root = FileManager.default.temporaryDirectory
            .appending(path: "PermissionedBlobReachability-\(UUID().uuidString)")
        space = try SpaceURI(
            authority: author,
            spaceType: "app.bsky.bookmarks",
            skey: "self"
        )
        record = try SpaceRecordURI(
            space: space,
            author: author,
            collection: "app.bsky.feed.post",
            rkey: "repository-state"
        )
    }

    func withDatabase<T>(
        blobQuota: AccountBlobQuota = .conservative,
        _ body: (SQLiteAccountDatabase) async throws -> T
    ) async throws -> T {
        let database = try await SQLiteAccountDatabase(
            dataDirectory: root,
            did: author,
            blobQuota: blobQuota
        )
        do {
            let result = try await body(database)
            try await database.close()
            return result
        } catch {
            try? await database.close()
            throw error
        }
    }
}

private func assertPermissionedBlobIsUnreadable(
    _ database: SQLiteAccountDatabase,
    fixture: PermissionedBlobReachabilityFixture,
    cid: String,
    file: StaticString = #filePath,
    line: UInt = #line
) async throws {
    do {
        let blob = try await database.permissionedBlob(
            space: fixture.space,
            author: fixture.author,
            cid: cid
        )
        XCTAssertNil(
            blob,
            "a staged space blob must not be readable before its repository exists",
            file: file,
            line: line
        )
    } catch {
        guard case .unauthorized = error as? SwanError else {
            throw error
        }
    }
}
