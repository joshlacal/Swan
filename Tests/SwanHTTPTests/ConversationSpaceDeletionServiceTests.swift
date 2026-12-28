import Foundation
import Logging
import SwanCore
import SwanOAuth
import SwanSpaces
import SwanStorage
@testable import SwanHTTP
import XCTest

final class ConversationSpaceDeletionServiceTests: XCTestCase, @unchecked Sendable {
    func testRestartRetriesPendingRemoteDeletionAndFinishesOnlyAfterSuccess() async throws {
        let space = try SpaceURI(authority: "did:plc:abcdefghijklmnopqrstuvwx",
            spaceType: "blue.catbird.partridge.conversation", skey: UUID().uuidString.lowercased())
        let intent = try ConversationSpaceDeletion(space: space, eventID: UUID().uuidString.lowercased())
        let store = PendingDeletionStore(intent: intent)
        let remote = FailingThenSuccessfulDeletion()
        let first = SwanConversationSpaceDeletionService(lifecycle: store, remote: remote, authority: space.authority)
        let firstCount = try await first.runOnce()
        XCTAssertEqual(firstCount, 0)
        let pending = try await store.pendingConversationSpaceDeletions(authority: space.authority)
        XCTAssertEqual(pending, [intent])
        let restarted = SwanConversationSpaceDeletionService(lifecycle: store, remote: remote, authority: space.authority)
        let nextCount = try await restarted.runOnce()
        XCTAssertEqual(nextCount, 1)
        let final = try await store.pendingConversationSpaceDeletions(authority: space.authority)
        XCTAssertTrue(final.isEmpty)
        let finished = await store.finished
        XCTAssertEqual(finished, [intent])
        let observed = await remote.spaces
        XCTAssertEqual(observed, [space, space])
    }

    func testDeferredDeletionWarningOmitsSpaceURIAndLogsEventID() async throws {
        let space = try SpaceURI(
            authority: "did:plc:abcdefghijklmnopqrstuvwx",
            spaceType: "blue.catbird.partridge.conversation",
            skey: UUID().uuidString.lowercased()
        )
        let intent = try ConversationSpaceDeletion(space: space, eventID: UUID().uuidString.lowercased())
        let store = PendingDeletionStore(intent: intent)
        let remote = FailingThenSuccessfulDeletion()
        let logCapture = CapturingLogStore()
        let logger = Logger(label: "swan.conversation-deletion") { _ in
            CapturingLogHandler(store: logCapture)
        }
        let service = SwanConversationSpaceDeletionService(
            lifecycle: store,
            remote: remote,
            authority: space.authority,
            logger: logger
        )

        let finished = try await service.runOnce()
        XCTAssertEqual(finished, 0)

        let warnings = logCapture.records.filter { $0.level == .warning }
        XCTAssertEqual(warnings.count, 1)
        let warning = try XCTUnwrap(warnings.first)
        XCTAssertEqual(warning.message, "conversation deletion deferred")
        XCTAssertEqual(warning.metadata["event_id"], intent.eventID)
        XCTAssertNil(warning.metadata["space"])

        let forbiddenFragments = [space.rawValue, space.authority, space.spaceType, space.skey]
        for fragment in forbiddenFragments {
            XCTAssertFalse(warning.message.contains(fragment), "warning message leaked \(fragment)")
            for (key, value) in warning.metadata {
                XCTAssertFalse(key.contains(fragment), "warning metadata key leaked \(fragment)")
                XCTAssertFalse(value.contains(fragment), "warning metadata value leaked \(fragment)")
            }
        }
    }
}

private final class CapturingLogStore: @unchecked Sendable {
    struct Record: Sendable {
        let level: Logger.Level
        let message: String
        let metadata: [String: String]
    }

    private let lock = NSLock()
    private var storage: [Record] = []

    var records: [Record] {
        lock.lock()
        defer { lock.unlock() }
        return storage
    }

    func append(_ record: Record) {
        lock.lock()
        defer { lock.unlock() }
        storage.append(record)
    }
}

private struct CapturingLogHandler: LogHandler {
    let store: CapturingLogStore
    var logLevel: Logger.Level = .trace
    var metadata: Logger.Metadata = [:]

    subscript(metadataKey key: String) -> Logger.Metadata.Value? {
        get { metadata[key] }
        set { metadata[key] = newValue }
    }

    func log(event: LogEvent) {
        var merged = metadata
        if let explicitMetadata = event.metadata {
            merged.merge(explicitMetadata) { _, new in new }
        }
        store.append(.init(
            level: event.level,
            message: event.message.description,
            metadata: merged.mapValues(\.description)
        ))
    }
}
private actor FailingThenSuccessfulDeletion: ConversationSpaceDeleting {
    var spaces: [SpaceURI] = []
    func deleteGeneration(space: SpaceURI, now: Date) async throws {
        spaces.append(space)
        if spaces.count == 1 { throw SwanError.unavailable("disposable network failure") }
    }
}
private actor PendingDeletionStore: ConversationSpaceAuthorityLifecycle {
    private var intent: ConversationSpaceDeletion?
    var finished: [ConversationSpaceDeletion] = []
    init(intent: ConversationSpaceDeletion) { self.intent = intent }
    func pendingConversationSpaceDeletions(authority: String) async throws -> [ConversationSpaceDeletion] { intent.map { [$0] } ?? [] }
    func finishConversationSpaceDeletion(_ deletion: ConversationSpaceDeletion, now: Date) async throws {
        guard deletion == intent else { throw SwanError.unauthorized("event changed") }
        finished.append(deletion); intent = nil
    }
    func deferConversationSpaceDeletion(_ deletion: ConversationSpaceDeletion, now: Date) async throws {}
    func registerKnownConversationSpace(space: SpaceURI, now: Date) async throws { throw SwanError.unavailable("not exercised") }
    func requireConversationSpaceActive(space: SpaceURI) async throws { throw SwanError.unavailable("not exercised") }
    func beginConversationSpaceDeletion(space: SpaceURI, authorization: AuthorizationContext, now: Date) async throws -> ConversationSpaceDeletion { throw SwanError.unavailable("not exercised") }
    func receiveMembershipVerifiedConversationSpaceWriteNotification(_ notification: AuthorizedSpaceWriteNotification, now: Date) async throws { throw SwanError.unavailable("not exercised") }
}
