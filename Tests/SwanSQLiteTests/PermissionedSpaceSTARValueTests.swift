import Foundation
import Petrel
import PetrelRepo
import SQLiteNIO
import SwanCore
@testable import SwanSQLite
import SwanSpaces
import SwanStorage
import XCTest

final class PermissionedSpaceSTARValueTests: XCTestCase {
    func testSTARStreamsExactValuesAcrossTheChunkBoundary() async throws {
        let root = FileManager.default.temporaryDirectory
            .appending(path: "PermissionedSpaceSTAR-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        let author = "did:plc:alice"
        let space = try SpaceURI(authority: author, spaceType: "blue.catbird.partridge.mailbox", skey: "self")
        let collection = "blue.catbird.partridge.ownerBatch"
        let database = try await SQLiteAccountDatabase(dataDirectory: root, did: author)
        do {
            var expected = Data()
            var writes: [SQLiteSpaceWrite] = []
            let chunkSize = SpaceCARBodySpool.maximumChunkBytes
            let sizes = [chunkSize - 1, chunkSize, chunkSize + 1]
            for (index, count) in sizes.enumerated() {
                let uri = try SpaceRecordURI(
                    space: space, author: author, collection: collection, rkey: "record-\(index)"
                )
                // The canonical map, key and three-byte text length occupy nine bytes.
                let value = try DAGCBOR.encodeValue(OrderedCBORMap(entries: [
                    (key: "data", value: String(repeating: "x", count: count - 9))
                ]))
                XCTAssertEqual(value.count, count)
                writes.append(.create(uri: uri, value: value, cid: try CID.fromDAGCBOR(value).string))
                expected.append(try SpaceSTARCodec.framePrefix(
                    path: "\(uri.collection)/\(uri.rkey)", valueByteCount: value.count
                ))
                expected.append(value)
            }
            expected.append(0)
            _ = try await database.apply(
                space: space, author: author, expectedRevision: 0, requestID: UUID(),
                wireRevision: try TID(tidString: "2222222222222"), writes: writes
            )
            var cursor = Data()
            for (index, count) in sizes.enumerated() {
                let rows = try await database.connection.query(
                    SQLiteAccountDatabase.repositorySTARNextRecordSQL,
                    [.text(space.rawValue), .text(author), cursor.sqliteData!]
                )
                let row = try XCTUnwrap(rows.first)
                let chunk = try XCTUnwrap(row.column("value_chunk"))
                if case .null = chunk {
                    XCTAssertGreaterThan(count, chunkSize)
                } else {
                    XCTAssertLessThanOrEqual(count, chunkSize)
                    XCTAssertEqual(Data(sqliteData: chunk)?.count, count)
                }
                cursor = Data("\(collection)/record-\(index)".utf8)
            }

            let repo = try DurableSpaceRepository(database: database, space: space, author: author)
            let authorization = AuthorizationContext.accountOAuthForTesting(
                subject: author,
                scopes: ["space:\(space.spaceType)?authority=\(author)&skey=self&action=read"]
            )
            let result = try await repo.prepareSTARSnapshot(authorization: authorization)
            let spool = try XCTUnwrap(result?.spool)
            var actual = Data()
            try await spool.streamBody { actual.append($0) }
            XCTAssertEqual(actual, expected)
            XCTAssertTrue(spool.isCleanedUp)

            // Matching lengths alone cannot authorize a payload. A stale
            // stored CID must still prevent the snapshot from being served.
            _ = try await database.connection.query(
                """
                UPDATE permissioned_space_records SET value = zeroblob(length(value))
                WHERE space_uri = ? AND author_did = ? AND collection = ? AND rkey = ?
                """,
                [.text(space.rawValue), .text(author), .text(collection), .text("record-1")]
            )
            do {
                let invalid = try await repo.prepareSTARSnapshot(authorization: authorization)
                invalid?.spool.cleanup()
                XCTFail("A single-chunk value with a mismatched CID was exported")
            } catch let error as SQLiteRepositoryError {
                XCTAssertEqual(error, .corruptDatabase("permissioned CAR record CID does not match value"))
            }
            try await database.close()
        } catch {
            try? await database.close()
            throw error
        }
    }
}
