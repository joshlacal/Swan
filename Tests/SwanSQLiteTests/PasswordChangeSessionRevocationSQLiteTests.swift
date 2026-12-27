import Crypto
import Foundation
@testable import SwanAccounts
import SwanCore
@testable import SwanOAuth
@testable import SwanSQLite
import SwanStorage
import XCTest

final class PasswordChangeSessionRevocationSQLiteTests: XCTestCase {
    private let did = "did:plc:pwchangetargetaccountaaa"
    private let otherDID = "did:plc:pwchangeotheraccountbbbb"
    private let initialVerifier =
        "$argon2id$v=19$m=65536,t=2,p=1$initialsalt$initial-precomputed-verifier"
    private let replacementVerifier =
        "$argon2id$v=19$m=65536,t=2,p=1$newpwdsalt$replacement-precomputed-verifier"

    func testReplaceCredentialAtomicallyRevokesOAuthLegacyAndOtherManagementSessionsWhilePreservingCurrent() async throws {
        let root = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: root) }

        let database = try await SQLiteControlDatabase(dataDirectory: root)
        defer { Task { try? await database.close() } }

        let now = Date(timeIntervalSince1970: 1_750_000_000)
        try await createAccount(in: database, did: did, handle: "target.example.com", now: now)
        try await createAccount(in: database, did: otherDID, handle: "other.example.com", now: now)

        let targetOAuth = try await issueOAuthFamily(in: database, subject: did, marker: 0x11, now: now)
        let otherOAuth = try await issueOAuthFamily(in: database, subject: otherDID, marker: 0x21, now: now)

        let targetLegacyAccess = Data(repeating: 0x31, count: 32)
        let targetLegacyRefresh = Data(repeating: 0x32, count: 32)
        try await database.createLegacySessionFamily(
            familyID: "legacy-target-1",
            did: did,
            appPasswordID: nil,
            accessDigest: targetLegacyAccess,
            accessExpiresAt: now.addingTimeInterval(3600),
            refreshDigest: targetLegacyRefresh,
            refreshExpiresAt: now.addingTimeInterval(86_400),
            now: now
        )
        let otherLegacyAccess = Data(repeating: 0x41, count: 32)
        let otherLegacyRefresh = Data(repeating: 0x42, count: 32)
        try await database.createLegacySessionFamily(
            familyID: "legacy-other-1",
            did: otherDID,
            appPasswordID: nil,
            accessDigest: otherLegacyAccess,
            accessExpiresAt: now.addingTimeInterval(3600),
            refreshDigest: otherLegacyRefresh,
            refreshExpiresAt: now.addingTimeInterval(86_400),
            now: now
        )

        let preservedMgmtDigest = Data(repeating: 0x51, count: 32)
        let otherMgmtDigest = Data(repeating: 0x52, count: 32)
        let otherAccountMgmtDigest = Data(repeating: 0x53, count: 32)
        try await createManagementSession(in: database, did: did, digest: preservedMgmtDigest, now: now)
        try await createManagementSession(in: database, did: did, digest: otherMgmtDigest, now: now)
        try await createManagementSession(in: database, did: otherDID, digest: otherAccountMgmtDigest, now: now)

        let changeTime = now.addingTimeInterval(10)
        let result = try await database.replaceCredential(
            did: did,
            expectedVerifier: initialVerifier,
            replacementVerifier: replacementVerifier,
            preservingManagementSessionDigest: preservedMgmtDigest,
            now: changeTime
        )
        XCTAssertEqual(result, .replaced)
        let updatedCredential = try await database.credential(did: did)
        XCTAssertEqual(updatedCredential?.verifier, replacementVerifier)

        let checkTime = now.addingTimeInterval(11)

        // Target OAuth family is revoked and both access and refresh tokens fail immediately.
        await assertOAuthAccessRejected(database, digest: targetOAuth.accessDigest, now: checkTime)
        await assertOAuthRefreshRejected(database, digest: targetOAuth.refreshDigest, now: checkTime)

        // Target legacy family row is preserved with revoked_at set, and tokens are deleted.
        let legacyFamilyRows = try await database.connection.query(
            "SELECT family_id, revoked_at FROM legacy_session_families WHERE did = ?",
            [.text(did)]
        )
        XCTAssertEqual(legacyFamilyRows.count, 1)
        XCTAssertEqual(legacyFamilyRows.first?.column("revoked_at")?.isNull, false)

        let legacyTokenRows = try await database.connection.query(
            "SELECT family_id FROM legacy_session_tokens WHERE family_id = 'legacy-target-1'"
        )
        XCTAssertTrue(legacyTokenRows.isEmpty)

        // Preserved management session remains active; other management session is revoked.
        let preserved = try await database.managementSession(digest: preservedMgmtDigest, now: checkTime)
        XCTAssertNotNil(preserved)
        XCTAssertNil(preserved?.revokedAt)

        let revokedOtherMgmt = try await database.managementSession(digest: otherMgmtDigest, now: checkTime)
        XCTAssertNotNil(revokedOtherMgmt?.revokedAt)

        // Other account's OAuth, legacy, and management sessions remain untouched.
        let otherAccess = try await database.validatedAccessToken(
            accessTokenDigest: otherOAuth.accessDigest,
            requireActiveSubject: false,
            now: checkTime
        )
        XCTAssertEqual(otherAccess.subject, otherDID)

        let otherLegacyRows = try await database.connection.query(
            "SELECT revoked_at FROM legacy_session_families WHERE family_id = 'legacy-other-1'"
        )
        XCTAssertEqual(otherLegacyRows.first?.column("revoked_at")?.isNull, true)

        let otherLegacyTokenRows = try await database.connection.query(
            "SELECT family_id FROM legacy_session_tokens WHERE family_id = 'legacy-other-1'"
        )
        XCTAssertEqual(otherLegacyTokenRows.count, 2)

        let otherAccountMgmt = try await database.managementSession(digest: otherAccountMgmtDigest, now: checkTime)
        XCTAssertNil(otherAccountMgmt?.revokedAt)
    }

    func testReplaceCredentialWithoutPreservedDigestRevokesAllManagementSessions() async throws {
        let root = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: root) }

        let database = try await SQLiteControlDatabase(dataDirectory: root)
        defer { Task { try? await database.close() } }

        let now = Date(timeIntervalSince1970: 1_750_000_000)
        try await createAccount(in: database, did: did, handle: "allrevoke.example.com", now: now)

        let mgmtDigest = Data(repeating: 0x61, count: 32)
        try await createManagementSession(in: database, did: did, digest: mgmtDigest, now: now)

        let result = try await database.replaceCredential(
            did: did,
            expectedVerifier: initialVerifier,
            replacementVerifier: replacementVerifier,
            now: now.addingTimeInterval(5)
        )
        XCTAssertEqual(result, .replaced)

        let loaded = try await database.managementSession(digest: mgmtDigest, now: now.addingTimeInterval(6))
        XCTAssertNotNil(loaded?.revokedAt)
    }

    func testReplaceCredentialRollsBackPasswordAndSessionRevocationsAtomicallyOnSQLiteFailure() async throws {
        let root = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: root) }

        let database = try await SQLiteControlDatabase(dataDirectory: root)
        defer { Task { try? await database.close() } }

        let now = Date(timeIntervalSince1970: 1_750_000_000)
        try await createAccount(in: database, did: did, handle: "rollback.example.com", now: now)

        let oauth = try await issueOAuthFamily(in: database, subject: did, marker: 0x71, now: now)
        let legacyAccess = Data(repeating: 0x73, count: 32)
        let legacyRefresh = Data(repeating: 0x74, count: 32)
        try await database.createLegacySessionFamily(
            familyID: "legacy-rollback-1",
            did: did,
            appPasswordID: nil,
            accessDigest: legacyAccess,
            accessExpiresAt: now.addingTimeInterval(3600),
            refreshDigest: legacyRefresh,
            refreshExpiresAt: now.addingTimeInterval(86_400),
            now: now
        )
        let preservedDigest = Data(repeating: 0x75, count: 32)
        let otherDigest = Data(repeating: 0x76, count: 32)
        try await createManagementSession(in: database, did: did, digest: preservedDigest, now: now)
        try await createManagementSession(in: database, did: did, digest: otherDigest, now: now)

        // Inject a failure on the final statement of the replaceCredential transaction
        // (after accounts, oauth_control_token_families, and legacy tables have been updated).
        _ = try await database.connection.query(
            """
            CREATE TRIGGER fail_management_session_revocation
            BEFORE UPDATE ON management_sessions
            BEGIN
                SELECT RAISE(ABORT, 'simulated sqlite failure');
            END
            """
        )

        do {
            _ = try await database.replaceCredential(
                did: did,
                expectedVerifier: initialVerifier,
                replacementVerifier: replacementVerifier,
                preservingManagementSessionDigest: preservedDigest,
                now: now.addingTimeInterval(5)
            )
            XCTFail("expected replaceCredential to throw on simulated SQLite failure")
        } catch {
            // Expected rollback error.
        }

        _ = try await database.connection.query("DROP TRIGGER fail_management_session_revocation")

        // Password verifier must remain unchanged.
        let credential = try await database.credential(did: did)
        XCTAssertEqual(credential?.verifier, initialVerifier)

        // OAuth token family must remain unrevoked.
        let checkTime = now.addingTimeInterval(6)
        let accessRecord = try await database.validatedAccessToken(
            accessTokenDigest: oauth.accessDigest,
            requireActiveSubject: false,
            now: checkTime
        )
        XCTAssertEqual(accessRecord.subject, did)

        // Legacy session family and tokens must remain intact.
        let legacyFamilyRows = try await database.connection.query(
            "SELECT revoked_at FROM legacy_session_families WHERE family_id = 'legacy-rollback-1'"
        )
        XCTAssertEqual(legacyFamilyRows.first?.column("revoked_at")?.isNull, true)

        let legacyTokenRows = try await database.connection.query(
            "SELECT family_id FROM legacy_session_tokens WHERE family_id = 'legacy-rollback-1'"
        )
        XCTAssertEqual(legacyTokenRows.count, 2)

        // Both management sessions must remain unrevoked.
        let otherMgmt = try await database.managementSession(digest: otherDigest, now: checkTime)
        XCTAssertNil(otherMgmt?.revokedAt)
        let preservedMgmt = try await database.managementSession(digest: preservedDigest, now: checkTime)
        XCTAssertNil(preservedMgmt?.revokedAt)
    }

    func testRevokeOtherManagementSessionsAtomicallyRevokesLegacySessionsAndPreservesOAuthAndCurrent() async throws {
        let root = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: root) }

        let database = try await SQLiteControlDatabase(dataDirectory: root)
        defer { Task { try? await database.close() } }

        let now = Date(timeIntervalSince1970: 1_750_000_000)
        try await createAccount(in: database, did: did, handle: "bulk.example.com", now: now)
        try await createAccount(in: database, did: otherDID, handle: "bulkother.example.com", now: now)

        let targetOAuth = try await issueOAuthFamily(in: database, subject: did, marker: 0x81, now: now)

        try await database.createLegacySessionFamily(
            familyID: "legacy-bulk-target",
            did: did,
            appPasswordID: nil,
            accessDigest: Data(repeating: 0x83, count: 32),
            accessExpiresAt: now.addingTimeInterval(3600),
            refreshDigest: Data(repeating: 0x84, count: 32),
            refreshExpiresAt: now.addingTimeInterval(86_400),
            now: now
        )
        try await database.createLegacySessionFamily(
            familyID: "legacy-bulk-other",
            did: otherDID,
            appPasswordID: nil,
            accessDigest: Data(repeating: 0x85, count: 32),
            accessExpiresAt: now.addingTimeInterval(3600),
            refreshDigest: Data(repeating: 0x86, count: 32),
            refreshExpiresAt: now.addingTimeInterval(86_400),
            now: now
        )

        let currentDigest = Data(repeating: 0x87, count: 32)
        let secondDigest = Data(repeating: 0x88, count: 32)
        let otherAccountDigest = Data(repeating: 0x89, count: 32)
        try await createManagementSession(in: database, did: did, digest: currentDigest, now: now)
        try await createManagementSession(in: database, did: did, digest: secondDigest, now: now)
        try await createManagementSession(in: database, did: otherDID, digest: otherAccountDigest, now: now)

        let currentSessionID = try ManagementSessionID(digest: currentDigest)
        try await database.revokeOtherManagementSessions(
            accountDID: did,
            except: currentSessionID,
            now: now.addingTimeInterval(10)
        )

        let checkTime = now.addingTimeInterval(11)

        // Current management session preserved; second management session revoked.
        let current = try await database.managementSession(digest: currentDigest, now: checkTime)
        XCTAssertNil(current?.revokedAt)
        let second = try await database.managementSession(digest: secondDigest, now: checkTime)
        XCTAssertNotNil(second?.revokedAt)

        // Target legacy session family has revoked_at set and tokens deleted.
        let targetLegacyFamily = try await database.connection.query(
            "SELECT revoked_at FROM legacy_session_families WHERE family_id = 'legacy-bulk-target'"
        )
        XCTAssertEqual(targetLegacyFamily.count, 1)
        XCTAssertEqual(targetLegacyFamily.first?.column("revoked_at")?.isNull, false)

        let targetLegacyTokens = try await database.connection.query(
            "SELECT family_id FROM legacy_session_tokens WHERE family_id = 'legacy-bulk-target'"
        )
        XCTAssertTrue(targetLegacyTokens.isEmpty)

        // Connected OAuth app remains active (managed separately in Connected apps).
        let oauthAccess = try await database.validatedAccessToken(
            accessTokenDigest: targetOAuth.accessDigest,
            requireActiveSubject: false,
            now: checkTime
        )
        XCTAssertEqual(oauthAccess.subject, did)

        // Other account's sessions remain untouched.
        let otherLegacyFamily = try await database.connection.query(
            "SELECT revoked_at FROM legacy_session_families WHERE family_id = 'legacy-bulk-other'"
        )
        XCTAssertEqual(otherLegacyFamily.first?.column("revoked_at")?.isNull, true)
        let otherAccountMgmt = try await database.managementSession(digest: otherAccountDigest, now: checkTime)
        XCTAssertNil(otherAccountMgmt?.revokedAt)
    }

    // MARK: - Helpers

    private struct IssuedOAuthFamily {
        let familyID: UUID
        let accessDigest: Data
        let refreshDigest: Data
    }

    private func createAccount(
        in database: SQLiteControlDatabase,
        did: String,
        handle: String,
        now: Date
    ) async throws {
        _ = try await database.createAccount(
            try AccountControlRegistration(
                did: did,
                canonicalHandle: handle,
                passwordVerifier: initialVerifier,
                signingKey: try .init(purpose: .signing, generation: 1),
                rotationKey: try .init(purpose: .rotation, generation: 1),
                createdAt: now.addingTimeInterval(-60)
            )
        )
    }

    private func createManagementSession(
        in database: SQLiteControlDatabase,
        did: String,
        digest: Data,
        now: Date
    ) async throws {
        let metadata = try ManagementSessionMetadata(
            sessionID: try ManagementSessionID(digest: digest),
            accountDID: did,
            issuedAt: now,
            idleExpiresAt: now.addingTimeInterval(3600),
            absoluteExpiresAt: now.addingTimeInterval(86_400),
            strength: .password
        )
        try await database.createManagementSession(
            metadata,
            sessionDigest: digest,
            csrfDigest: Data(repeating: digest[0] ^ 0xFF, count: 32),
            now: now
        )
    }

    private func issueOAuthFamily(
        in database: SQLiteControlDatabase,
        subject: String,
        marker: UInt8,
        now: Date
    ) async throws -> IssuedOAuthFamily {
        let familyID = UUID()
        let accessDigest = Data(repeating: marker, count: 32)
        let refreshDigest = Data(repeating: marker &+ 1, count: 32)
        let family = OAuthTokenFamily(
            familyID: familyID,
            subject: subject,
            binding: OAuthClientBinding(
                issuer: "https://swan.example",
                clientID: "https://client.example/client-metadata.json",
                redirectURI: "https://client.example/callback",
                scopes: ["atproto"],
                dpopJKT: String(repeating: "A", count: 43)
            ),
            expiresAt: now.addingTimeInterval(86_400)
        )
        try await database.issueTokenPair(
            family: family,
            tokens: OAuthIssuedTokenDigests(
                familyID: familyID,
                accessTokenDigest: accessDigest,
                refreshTokenDigest: refreshDigest,
                accessExpiresAt: now.addingTimeInterval(300),
                refreshExpiresAt: now.addingTimeInterval(86_400)
            ),
            now: now
        )
        return IssuedOAuthFamily(
            familyID: familyID,
            accessDigest: accessDigest,
            refreshDigest: refreshDigest
        )
    }

    private func assertOAuthAccessRejected(
        _ database: SQLiteControlDatabase,
        digest: Data,
        now: Date,
        file: StaticString = #filePath,
        line: UInt = #line
    ) async {
        do {
            _ = try await database.validatedAccessToken(
                accessTokenDigest: digest,
                requireActiveSubject: false,
                now: now
            )
            XCTFail("expected revoked OAuth access token to fail", file: file, line: line)
        } catch {
            XCTAssertEqual(error as? OAuthControlStoreError, .expired, file: file, line: line)
        }
    }

    private func assertOAuthRefreshRejected(
        _ database: SQLiteControlDatabase,
        digest: Data,
        now: Date,
        file: StaticString = #filePath,
        line: UInt = #line
    ) async {
        do {
            _ = try await database.refreshTokenFamily(
                refreshTokenDigest: digest,
                now: now
            )
            XCTFail("expected revoked OAuth refresh token to fail", file: file, line: line)
        } catch {
            XCTAssertEqual(error as? OAuthControlStoreError, .expired, file: file, line: line)
        }
    }

    private func temporaryDirectory() throws -> URL {
        let root = FileManager.default.temporaryDirectory.appending(
            path: "PasswordChangeSessionRevocationSQLiteTests-\(UUID().uuidString)"
        )
        try FileManager.default.createDirectory(
            at: root,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        return root
    }
}
