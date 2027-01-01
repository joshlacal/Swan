import Foundation
import Petrel
import SwanCore
@testable import SwanSQLite
import SwanSpaces
import XCTest

final class PermissionedSpaceRecordPageTests: XCTestCase {
    func testPagesRespectBoundsAcrossCollectionsInBothDirections() async throws {
        let root = FileManager.default.temporaryDirectory
            .appending(path: "PermissionedSpaceRecordPage-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        let author = "did:plc:alice"
        let space = try SpaceURI(authority: author, spaceType: "blue.catbird.partridge.mailbox", skey: "self")
        let database = try await SQLiteAccountDatabase(dataDirectory: root, did: author)
        do {
            let paths = [
                ("app.example.a", "a"), ("app.example.a", "b"),
                ("app.example.b", "a"), ("app.example.b", "b"),
            ]
            let uris = try paths.map {
                try SpaceRecordURI(space: space, author: author, collection: $0.0, rkey: $0.1)
            }
            let values = paths.indices.map { Data([0xa1, 0x61, 0x61, UInt8($0)]) }
            let writes = try zip(uris, values).map { uri, value in
                SQLiteSpaceWrite.create(uri: uri, value: value, cid: try CID.fromDAGCBOR(value).string)
            }
            _ = try await database.apply(
                space: space, author: author, expectedRevision: 0, requestID: UUID(),
                wireRevision: try TID(tidString: "2222222222222"), writes: writes
            )

            func page(
                collection: String? = nil, after cursor: SpaceRecordURI? = nil,
                reverse: Bool = false, limit: Int = 10, budget: Int = 64
            ) async throws -> [PersistedSpaceRecord] {
                try await database.repositoryRecordPage(
                    space: space, author: author, collection: collection,
                    cursorCollection: cursor?.collection, cursorRKey: cursor?.rkey,
                    reverse: reverse, limit: limit, maximumAggregateRecordBytes: budget
                )
            }

            for reverse in [false, true] {
                let order = reverse ? [0, 1, 2, 3] : [3, 2, 1, 0]
                let first = try await page(reverse: reverse, budget: 8)
                let second = try await page(after: first.last?.uri, reverse: reverse, limit: 2)
                let end = try await page(after: second.last?.uri, reverse: reverse)
                XCTAssertEqual(first.count, 2)
                XCTAssertEqual(second.count, 2)
                XCTAssertTrue(end.isEmpty)
                XCTAssertEqual((first + second).map(\.uri), order.map { uris[$0] })
                XCTAssertEqual((first + second).map(\.value), order.map { values[$0] })
                XCTAssertEqual((first + second).map(\.cid), try order.map { try CID.fromDAGCBOR(values[$0]).string })

                let filter = uris[order[2]].collection
                let filtered = try await page(collection: filter, after: uris[order[1]], reverse: reverse)
                XCTAssertEqual(filtered.map(\.uri), order.suffix(2).map { uris[$0] })
                let tail = try await page(collection: filter, after: uris[order[2]], reverse: reverse)
                XCTAssertEqual(tail.map(\.uri), [uris[order[3]]])
                let past = try await page(collection: uris[order[0]].collection, after: uris[order[3]], reverse: reverse)
                XCTAssertTrue(past.isEmpty)
            }
            do {
                _ = try await page(budget: 3)
                XCTFail("An oversized first value must fail instead of returning an empty page")
            } catch SwanError.unavailable { }
            try await database.close()
        } catch {
            try? await database.close()
            throw error
        }
    }
}
