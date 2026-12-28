import Foundation
import SQLiteNIO
import SwanCore
@testable import SwanSQLite
import SwanSpaces
import SwanStorage
import XCTest

final class PreMigratedAccountDirectoryTests: XCTestCase {
    private let alice = "did:plc:abcdefghijklmnopqrstuvwx"
    private let bob = "did:plc:bcdefghijklmnopqrstuvwxy"
    private let carol = "did:plc:cdefghijklmnopqrstuvwxyz"

    func testActiveAccountInventoryIsStatusOnlyCanonicalAndOrdered() async throws {
        let root = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let control = try await SQLiteControlDatabase(dataDirectory: root)
        _ = try await control.createAccount(registration(did: bob, handle: "bob.example.com"))
        _ = try await control.createAccount(registration(did: alice, handle: "alice.example.com"))
        _ = try await control.createAccount(registration(did: carol, handle: "carol.example.com"))

        _ = try await control.transitionStatus(
            did: bob,
            to: .deactivated,
            declaration: .init(),
            now: Date(timeIntervalSince1970: 1_750_000_001)
        )
        let activeDIDs = try await control.activeAccountDIDs()
        XCTAssertEqual(activeDIDs, [alice, carol])
        try await control.close()
    }

    func testBootstrapPreopensActiveAccountAndProjectsOnlySafeDescription() async throws {
        let root = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let space = try makeSpace(authority: alice)
        try await installAccountDatabase(root: root, did: alice, space: space)
        let control = try await SQLiteControlDatabase(dataDirectory: root)
        _ = try await control.createAccount(registration(did: alice, handle: "alice.example.com"))

        let directory = try await SQLitePreMigratedAccountDirectory.bootstrap(
            dataDirectory: root,
            controlStore: control,
            publicIdentityVerifier: nil
        )
        let loaded = try await directory.space(
            space,
            authorization: .accountOAuthForTesting(
                subject: alice,
                scopes: ["space:*?authority=*&skey=*&action=read_self"]
            )
        )
        let description = try XCTUnwrap(loaded)
        XCTAssertEqual(description.space, space)
        XCTAssertEqual(description.configuration.readPolicy, .memberList)
        XCTAssertEqual(description.configuration.writePolicy, .memberList)

        // The public result type cannot accidentally grow a durable authority
        // snapshot: none of owner, members, revision, deletion state, or app
        // decisions are structurally present.
        let labels = Set(Mirror(reflecting: description).children.compactMap(\.label))
        XCTAssertEqual(labels, ["space", "configuration"])
        XCTAssertFalse(labels.contains("owner"))
        XCTAssertFalse(labels.contains("members"))
        XCTAssertFalse(labels.contains("revision"))
        XCTAssertFalse(labels.contains("isDeleted"))

        try await directory.close()
        try await control.close()
    }

    func testMissingDatabaseAndSymlinkedDatabaseFailBootstrapWithoutCreation() async throws {
        let root = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let control = try await SQLiteControlDatabase(dataDirectory: root)
        _ = try await control.createAccount(registration(did: alice, handle: "alice.example.com"))
        let accountURL = SQLiteLayout.accountDatabase(in: root, did: alice)

        await XCTAssertSwanUnavailableAsync(
            try await SQLitePreMigratedAccountDirectory.bootstrap(
                dataDirectory: root,
                controlStore: control,
                publicIdentityVerifier: nil
            )
        )
        assertNoAccountDatabase(root: root, did: alice)

        try FileManager.default.createDirectory(
            at: accountURL.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        let target = root.appending(path: "outside-account.sqlite")
        try Data("not a database".utf8).write(to: target)
        try FileManager.default.createSymbolicLink(
            atPath: accountURL.path,
            withDestinationPath: target.path
        )
        await XCTAssertSwanUnavailableAsync(
            try await SQLitePreMigratedAccountDirectory.bootstrap(
                dataDirectory: root,
                controlStore: control,
                publicIdentityVerifier: nil
            )
        )
        XCTAssertTrue(FileManager.default.fileExists(atPath: accountURL.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: target.path + "-wal"))
        XCTAssertFalse(FileManager.default.fileExists(atPath: target.path + "-shm"))
        try await control.close()
    }

    func testExistingManagedOpenFailsClosedWithoutCreatingAccountStorage() async throws {
        let root = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let control = try await SQLiteControlDatabase(dataDirectory: root)
        _ = try await control.createAccount(
            registration(did: alice, handle: "alice.example.com")
        )

        do {
            _ = try await SQLiteAccountDatabase(
                dataDirectory: root,
                did: alice,
                openMode: .existingManaged
            )
            XCTFail("existingManaged must not manufacture an account database")
        } catch let error as SwanError {
            guard case .unavailable = error else {
                XCTFail("expected unavailable, got \(error)")
                return
            }
        }
        assertNoAccountDatabase(root: root, did: alice)

        // Once durable account storage exists, the same mode is writable and
        // can be used by recovery without changing its fail-closed admission.
        let created = try await SQLiteAccountDatabase(dataDirectory: root, did: alice)
        try await created.close()
        let existing = try await SQLiteAccountDatabase(
            dataDirectory: root,
            did: alice,
            openMode: .existingManaged
        )
        _ = try await existing.portableExportInventory()
        try await existing.close()
        try await control.close()
    }

    func testUnknownForeignAndReactivatedAuthoritiesNeverOpenDatabasesAfterBootstrap() async throws {
        let root = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let aliceSpace = try makeSpace(authority: alice)
        let bobSpace = try makeSpace(authority: bob)
        let unknown = "did:plc:defghijklmnopqrstuvwxyza"
        let unknownSpace = try makeSpace(authority: unknown)
        try await installAccountDatabase(root: root, did: alice, space: aliceSpace)

        let control = try await SQLiteControlDatabase(dataDirectory: root)
        _ = try await control.createAccount(registration(did: alice, handle: "alice.example.com"))
        _ = try await control.createAccount(registration(did: bob, handle: "bob.example.com"))
        _ = try await control.transitionStatus(
            did: bob,
            to: .deactivated,
            declaration: .init(),
            now: Date(timeIntervalSince1970: 1_750_000_001)
        )
        let directory = try await SQLitePreMigratedAccountDirectory.bootstrap(
            dataDirectory: root,
            controlStore: control,
            publicIdentityVerifier: nil
        )

        let unknownResult = try await directory.space(
            unknownSpace,
            authorization: .accountOAuthForTesting(
                subject: unknown,
                scopes: ["space:*?authority=*&skey=*&action=read_self"]
            )
        )
        XCTAssertNil(unknownResult)
        let inactiveForeignResult = try await directory.space(
            bobSpace,
            authorization: .accountOAuthForTesting(
                subject: bob,
                scopes: ["space:*?authority=*&skey=*&action=read_self"]
            )
        )
        XCTAssertNil(inactiveForeignResult)
        assertNoAccountDatabase(root: root, did: bob)
        assertNoAccountDatabase(root: root, did: unknown)

        _ = try await control.transitionStatus(
            did: bob,
            to: .active,
            declaration: .init(),
            now: Date(timeIntervalSince1970: 1_750_000_002)
        )
        await XCTAssertSwanUnavailableAsync(
            try await directory.space(
                bobSpace,
                authorization: .accountOAuthForTesting(
                    subject: bob,
                    scopes: ["space:*?authority=*&skey=*&action=read_self"]
                )
            )
        )
        assertNoAccountDatabase(root: root, did: bob)

        try await directory.close()
        try await control.close()
    }

    func testLifecycleAndCloseRechecksHidePreopenedAuthorityState() async throws {
        let root = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let space = try makeSpace(authority: alice)
        try await installAccountDatabase(root: root, did: alice, space: space)
        let control = try await SQLiteControlDatabase(dataDirectory: root)
        _ = try await control.createAccount(registration(did: alice, handle: "alice.example.com"))
        let directory = try await SQLitePreMigratedAccountDirectory.bootstrap(
            dataDirectory: root,
            controlStore: control,
            publicIdentityVerifier: nil
        )
        let authorization: AuthorizationContext = .accountOAuthForTesting(
            subject: alice,
            scopes: ["space:*?authority=*&skey=*&action=read_self"]
        )
        let initiallyVisible = try await directory.space(space, authorization: authorization)
        XCTAssertNotNil(initiallyVisible)

        _ = try await control.transitionStatus(
            did: alice,
            to: .deactivated,
            declaration: .init(),
            now: Date(timeIntervalSince1970: 1_750_000_001)
        )
        let deactivatedResult = try await directory.space(space, authorization: authorization)
        XCTAssertNil(deactivatedResult)

        _ = try await control.transitionStatus(
            did: alice,
            to: .active,
            declaration: .init(),
            now: Date(timeIntervalSince1970: 1_750_000_002)
        )
        let reactivatedResult = try await directory.space(space, authorization: authorization)
        XCTAssertNotNil(reactivatedResult)

        _ = try await control.beginDeletion(
            did: alice,
            declaration: AccountLifecycleDeclaration(
                tombstone: try AccountTombstoneMetadata(
                    declaredAt: Date(
                        timeIntervalSince1970: 1_750_000_003
                    ),
                    reason: "directory-lifecycle-test"
                )
            ),
            now: Date(timeIntervalSince1970: 1_750_000_003)
        )
        let deletingResult = try await directory.space(
            space,
            authorization: authorization
        )
        XCTAssertNil(deletingResult)

        try await directory.close()
        await XCTAssertSwanUnavailableAsync(
            try await directory.space(space, authorization: authorization)
        )
        try await control.close()
    }

    func testVanishedPreopenedDatabaseFailsUnavailableWithoutRecreation() async throws {
        let root = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let space = try makeSpace(authority: alice)
        try await installAccountDatabase(root: root, did: alice, space: space)
        let control = try await SQLiteControlDatabase(dataDirectory: root)
        _ = try await control.createAccount(registration(did: alice, handle: "alice.example.com"))
        let directory = try await SQLitePreMigratedAccountDirectory.bootstrap(
            dataDirectory: root,
            controlStore: control,
            publicIdentityVerifier: nil
        )
        let databaseURL = SQLiteLayout.accountDatabase(in: root, did: alice)
        try FileManager.default.removeItem(at: databaseURL)

        await XCTAssertSwanUnavailableAsync(
            try await directory.space(
                space,
                authorization: .accountOAuthForTesting(
                    subject: alice,
                    scopes: ["space:*?authority=*&skey=*&action=read_self"]
                )
            )
        )
        // The existing preopened connection may retain its original WAL/SHM
        // sidecars until shutdown, but the primary path must stay absent: the
        // request was denied instead of recreating the account database.
        XCTAssertFalse(FileManager.default.fileExists(atPath: databaseURL.path))
        try await directory.close()
        try await control.close()
    }

    func testWrongCallerScopeAndCorruptConfigurationFailClosed() async throws {
        let root = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let space = try makeSpace(authority: alice)
        try await installAccountDatabase(root: root, did: alice, space: space)
        let control = try await SQLiteControlDatabase(dataDirectory: root)
        _ = try await control.createAccount(registration(did: alice, handle: "alice.example.com"))
        let directory = try await SQLitePreMigratedAccountDirectory.bootstrap(
            dataDirectory: root,
            controlStore: control,
            publicIdentityVerifier: nil
        )

        await XCTAssertSwanUnauthorizedAsync(
            try await directory.space(
                space,
                authorization: .accountOAuthForTesting(subject: bob, scopes: ["atproto"])
            )
        )
        await XCTAssertSwanUnauthorizedAsync(
            try await directory.space(
                space,
                authorization: .accountOAuthForTesting(subject: alice, scopes: ["atproto"])
            )
        )
        // The live space.getSpace contract gates the owner's OAuth on a
        // read_self-satisfying space grant — a scoped read for exactly this
        // space now succeeds where the retired manage-gated endpoint refused.
        let scopedDescription = try await directory.space(
            space,
            authorization: .accountOAuthForTesting(
                subject: alice,
                scopes: ["space:app.bsky.bookmarks?authority=\(alice)&skey=directory&action=read"]
            )
        )
        XCTAssertEqual(scopedDescription?.space, space)
        // A grant for a different skey binds another space entirely.
        await XCTAssertSwanUnauthorizedAsync(
            try await directory.space(
                space,
                authorization: .accountOAuthForTesting(
                    subject: alice,
                    scopes: ["space:app.bsky.bookmarks?authority=\(alice)&skey=other&action=read"]
                )
            )
        )
        try await directory.close()

        let raw = try await SQLiteConnection.open(
            storage: .file(path: SQLiteLayout.accountDatabase(in: root, did: alice).path)
        )
        do {
            _ = try await raw.query(
                "INSERT INTO permissioned_simple_space_clients(space_uri, client_id) VALUES (?, ?)",
                [.text(space.rawValue), .text("app.example.client")]
            )
            try await raw.close()
        } catch {
            try? await raw.close()
            throw error
        }
        let reopened = try await SQLitePreMigratedAccountDirectory.bootstrap(
            dataDirectory: root,
            controlStore: control,
            publicIdentityVerifier: nil
        )
        await XCTAssertSwanUnavailableAsync(
            try await reopened.space(
                space,
                authorization: .accountOAuthForTesting(
                    subject: alice,
                    scopes: ["space:*?authority=*&skey=*&action=read_self"]
                )
            )
        )
        try await reopened.close()
        try await control.close()
    }

    func testPermanentDeletionDrainFailureCanBeRetried() async throws {
        let root = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let space = try makeSpace(authority: alice)
        try await installAccountDatabase(root: root, did: alice, space: space)
        let control = try await SQLiteControlDatabase(dataDirectory: root)
        _ = try await control.createAccount(
            registration(did: alice, handle: "alice.example.com")
        )
        let directory = try await SQLitePreMigratedAccountDirectory.bootstrap(
            dataDirectory: root,
            controlStore: control,
            publicIdentityVerifier: nil
        )
        let failure = FailOncePermanentDeletionClose()
        try await directory.installPermanentDeletionTestingHooks(
            SQLiteTestingHooks(
                beforePermanentDeletionClose: {
                    try await failure.failOnce()
                }
            ),
            did: alice
        )

        await XCTAssertSwanUnavailableAsync(
            try await directory.revokeAndDrainAccount(did: alice)
        )
        await XCTAssertSwanUnavailableAsync(
            try await directory.space(
                space,
                authorization: .accountOAuthForTesting(
                    subject: alice,
                    scopes: ["space:*?authority=*&skey=*&action=read_self"]
                )
            )
        )

        try await directory.revokeAndDrainAccount(did: alice)
        let deletion = try SQLiteAccountDataDeletionStore(
            dataDirectory: root
        )
        let lease = try deletion.acquireExclusiveLease(did: alice)
        lease.release()

        try await directory.close()
        try await control.close()
    }
}

private actor FailOncePermanentDeletionClose {
    private var shouldFail = true

    func failOnce() throws {
        guard shouldFail else { return }
        shouldFail = false
        throw SwanError.unavailable("injected permanent-deletion close failure")
    }
}

private extension PreMigratedAccountDirectoryTests {
    func temporaryDirectory() throws -> URL {
        let root = FileManager.default.temporaryDirectory
            .appending(path: "SwanPreMigratedAccountDirectoryTests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: root.path)
        return root
    }

    func makeSpace(authority: String) throws -> SpaceURI {
        try SpaceURI(
            authority: authority,
            spaceType: "app.bsky.bookmarks",
            skey: "directory"
        )
    }

    func registration(did: String, handle: String) throws -> AccountControlRegistration {
        try AccountControlRegistration(
            did: did,
            canonicalHandle: handle,
            passwordVerifier: "$argon2id$v=19$m=65536,t=2,p=1$abcdefghijklmnopqrstuv$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ",
            signingKey: try AccountControlKeyReference(purpose: .signing, generation: 1),
            rotationKey: try AccountControlKeyReference(purpose: .rotation, generation: 1),
            createdAt: Date(timeIntervalSince1970: 1_750_000_000)
        )
    }

    func installAccountDatabase(root: URL, did: String, space: SpaceURI) async throws {
        let database = try await SQLiteAccountDatabase(dataDirectory: root, did: did)
        let authority = try DurableSimpleSpaceAuthority(
            database: database,
            credentialSecret: Data(repeating: 0xA5, count: 32)
        )
        _ = try await authority.create(
            space: space,
            owner: did,
            configuration: try SimpleSpaceConfiguration(readPolicy: .memberList, writePolicy: .memberList, appAccess: .open),
            authorization: .accountOAuthForTesting(
                subject: did,
                scopes: ["space:*?authority=*&skey=*&manage=create"]
            ),
            now: Date(timeIntervalSince1970: 1_750_000_000)
        )
        try await database.close()
    }

    func assertNoAccountDatabase(root: URL, did: String, file: StaticString = #filePath, line: UInt = #line) {
        let path = SQLiteLayout.accountDatabase(in: root, did: did).path
        XCTAssertFalse(FileManager.default.fileExists(atPath: path), file: file, line: line)
        XCTAssertFalse(FileManager.default.fileExists(atPath: path + "-wal"), file: file, line: line)
        XCTAssertFalse(FileManager.default.fileExists(atPath: path + "-shm"), file: file, line: line)
    }
}

private func XCTAssertSwanUnavailableAsync<T>(
    _ expression: @autoclosure () async throws -> T,
    file: StaticString = #filePath,
    line: UInt = #line
) async {
    do {
        _ = try await expression()
        XCTFail("expected unavailable", file: file, line: line)
    } catch let error as SwanError {
        guard case .unavailable = error else {
            return XCTFail("expected unavailable, got \(error)", file: file, line: line)
        }
    } catch {
        XCTFail("expected SwanError.unavailable, got \(error)", file: file, line: line)
    }
}

private func XCTAssertSwanUnauthorizedAsync<T>(
    _ expression: @autoclosure () async throws -> T,
    file: StaticString = #filePath,
    line: UInt = #line
) async {
    do {
        _ = try await expression()
        XCTFail("expected unauthorized", file: file, line: line)
    } catch let error as SwanError {
        guard case .unauthorized = error else {
            return XCTFail("expected unauthorized, got \(error)", file: file, line: line)
        }
    } catch {
        XCTFail("expected SwanError.unauthorized, got \(error)", file: file, line: line)
    }
}
