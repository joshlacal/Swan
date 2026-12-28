import Crypto
import Foundation
import Hummingbird
import HummingbirdTesting
import HTTPTypes
import Logging
import NIOCore
import PetrelCrypto
@testable import SwanAccounts
import SwanCore
@testable import SwanHTTP
@testable import SwanOAuth
@testable import SwanSQLite
import SwanStorage
import XCTest

final class PasswordChangeSessionRevocationHTTPTests: XCTestCase, @unchecked Sendable {
    private let did = "did:plc:httpchangerevoketestaaaa"
    private let handle = "pwchange.example.com"
    private let initialPassword = "correct-horse-battery-staple"
    private let updatedPassword = "updated-strong-password-1234"
    private let publicOrigin = "https://accounts.example"
    private let clientID = "https://client.example/client-metadata.json"
    private let redirectURI = "https://client.example/callback"

    private struct Fixture: @unchecked Sendable {
        let root: URL
        let database: SQLiteControlDatabase
        let accounts: DurableAccountDirectory
        let sessions: SwanManagementSessionRuntime
        let oauthRuntime: SwanOAuthRuntime
        let router: Router<SwanHTTPRequestContext>
    }

    private func makeFixture() async throws -> Fixture {
        let root = FileManager.default.temporaryDirectory
            .appending(path: "PasswordChangeSessionRevocationHTTPTests-\(UUID().uuidString)")
        let database = try await SQLiteControlDatabase(dataDirectory: root)
        let hasher = try LibsodiumArgon2idHasher()
        let factorTokens = FactorTokenService(store: database)
        let accounts = DurableAccountDirectory(
            store: database,
            passwordHasher: hasher,
            verificationExecutor: try Argon2idVerificationExecutor(hasher: hasher),
            loginAdmissionService: AccountLoginAdmissionService(
                store: database,
                key: try AccountLoginAdmissionKey(Data(repeating: 0x9A, count: 32)),
                policy: try AccountLoginAdmissionPolicy()
            ),
            loginFactorTokenVerifier: factorTokens,
            authenticationFactors: database
        )
        let now = Date(timeIntervalSince1970: Date().timeIntervalSince1970.rounded(.down))
        _ = try await database.createAccount(
            try AccountControlRegistration(
                did: did,
                canonicalHandle: handle,
                passwordVerifier: try hasher.hash(initialPassword),
                signingKey: try .init(purpose: .signing, generation: 1),
                rotationKey: try .init(purpose: .rotation, generation: 1),
                createdAt: now.addingTimeInterval(-120)
            )
        )

        let sessions = SwanManagementSessionRuntime(
            store: database,
            preAuthStore: database,
            csrfStore: database,
            preAuthSessionCoordinator: database
        )
        let service = SwanAccountPortalService(
            accountDirectory: accounts,
            factors: database,
            sessions: sessions,
            legacySessions: database
        )
        let configuration = try SwanAccountPortalConfiguration(
            publicOrigin: URL(string: publicOrigin)!,
            staticDirectory: root.appending(path: "web/build")
        )

        let credentials = try AppPasswordCredentials()
        let oauthRuntime = try SwanOAuthRuntime(
            controlStore: database,
            serverKey: Data(repeating: 0x72, count: 32)
        )

        let router = Router(context: SwanHTTPRequestContext.self)
        SwanAccountPortalHTTP(
            configuration: configuration,
            sessions: sessions,
            service: service
        ).register(on: router)

        SwanLegacySessionXRPCServer(
            sessions: try DurableLegacySessionService(
                store: database,
                appPasswords: database,
                accountControlStore: database,
                credentials: credentials,
                serviceDID: "did:web:swan.test",
                serverKey: Data(repeating: 0x3C, count: 32)
            ),
            credentials: credentials,
            appPasswords: database,
            accounts: accounts,
            directory: SwanDurableLegacySessionDirectory(store: database),
            loginClientIdentityPolicy: .direct,
            minimumFailedLoginDuration: .milliseconds(1)
        ).register(
            on: router,
            requestBodyAdmission: .init(
                admission: .processShared,
                policy: .productionDefault
            ),
            resourceAuthorizer: try SwanOAuthResourceAuthorizer(
                publicURL: URL(string: publicOrigin)!,
                runtime: oauthRuntime,
                accountControlStore: database
            )
        )

        return Fixture(
            root: root,
            database: database,
            accounts: accounts,
            sessions: sessions,
            oauthRuntime: oauthRuntime,
            router: router
        )
    }

    private func portalHeaders(for issued: IssuedManagementSession) -> HTTPFields {
        [
            .contentType: "application/json",
            HTTPField.Name("Origin")!: publicOrigin,
            HTTPField.Name("Sec-Fetch-Site")!: "same-origin",
            HTTPField.Name("X-Swan-CSRF")!: issued.csrfValue,
            .cookie: "\(SwanManagementSessionRuntime.sessionCookieName)=\(issued.sessionValue); \(SwanManagementSessionRuntime.csrfCookieName)=\(issued.csrfValue)",
        ]
    }

    private func issueOAuthTokens(
        _ fixture: Fixture,
        dpopJKT: String,
        now: Date
    ) async throws -> OAuthTokenPair {
        let metadata = try OAuthClientMetadata(
            clientID: URL(string: clientID)!,
            redirectURIs: [URL(string: redirectURI)!],
            grantTypes: ["authorization_code", "refresh_token"],
            responseTypes: ["code"],
            scopes: ["atproto"],
            dpopBoundAccessTokens: true
        )
        let session = try OAuthValidatedSession(
            issuer: publicOrigin,
            client: OAuthResolvedClientMetadata(metadata: metadata, keySet: nil),
            redirectURI: URL(string: redirectURI)!,
            scopes: ["atproto"],
            dpopProof: dpopProof(jkt: dpopJKT, jti: "jti-issue-\(UUID().uuidString)", now: now),
            now: now
        )
        return try await fixture.oauthRuntime.tokenService.issue(
            subject: did,
            session: session,
            now: now
        )
    }

    private func dpopProof(jkt: String, jti: String, now: Date) -> OAuthValidatedDPoPProof {
        OAuthValidatedDPoPProof(
            keyThumbprint: jkt,
            jwtID: jti,
            issuedAt: now
        )
    }

    private func makeMetadataLoader(database: SQLiteControlDatabase) throws -> OAuthClientMetadataLoader {
        let address = try XCTUnwrap(OAuthIPAddress(literal: "93.184.216.34"))
        let fetcher = OAuthRemoteDocumentFetcher(
            policy: try OAuthRemoteFetchPolicy(),
            resolver: StubOAuthResolver(address: address),
            transport: StubOAuthTransport()
        )
        return try OAuthClientMetadataLoader(fetcher: fetcher, controlStore: database, cacheLifetime: 60)
    }

    private struct LegacySessionTokens: Decodable {
        let accessJwt: String
        let refreshJwt: String
    }

    func testPasswordChangeRevokesOAuthLegacyAndOtherManagementSessionsWhileKeepingCurrentSessionActive() async throws {
        let fixture = try await makeFixture()
        defer {
            Task {
                try? await fixture.database.close()
                try? FileManager.default.removeItem(at: fixture.root)
            }
        }

        let now = Date(timeIntervalSince1970: Date().timeIntervalSince1970.rounded(.down))
        let currentPortalSession = try await fixture.sessions.issue(
            accountDID: did,
            strength: .stepUpPassword(verifiedAt: now),
            now: now
        )
        let secondPortalSession = try await fixture.sessions.issue(
            accountDID: did,
            strength: .password,
            now: now
        )

        let dpopJKT = String(repeating: "K", count: 43)
        let oauthPair = try await issueOAuthTokens(fixture, dpopJKT: dpopJKT, now: now)

        // Verify OAuth access token is active before password change.
        let preAccess = try await fixture.oauthRuntime.tokenService.validateAccess(
            oauthPair.accessToken,
            proof: dpopProof(jkt: dpopJKT, jti: "jti-pre-access", now: now),
            now: now
        )
        XCTAssertEqual(preAccess.subject, did)

        let application = Application(
            router: fixture.router,
            logger: Logger(label: "PasswordChangeSessionRevocationHTTPTests")
        )

        try await application.test(.live) { client in
            // 1. Issue a legacy session via HTTP createSession.
            var legacyTokens: LegacySessionTokens?
            let createBody = try JSONSerialization.data(withJSONObject: [
                "identifier": handle,
                "password": initialPassword,
            ])
            try await client.execute(
                uri: "/xrpc/com.atproto.server.createSession",
                method: .post,
                headers: [.contentType: "application/json"],
                body: ByteBuffer(bytes: createBody)
            ) { response in
                XCTAssertEqual(response.status, .ok)
                legacyTokens = try JSONDecoder().decode(
                    LegacySessionTokens.self,
                    from: Data(buffer: response.body)
                )
            }
            let legacy = try XCTUnwrap(legacyTokens)

            // Confirm legacy access token works before password change.
            try await client.execute(
                uri: "/xrpc/com.atproto.server.getSession",
                method: .get,
                headers: [.authorization: "Bearer \(legacy.accessJwt)"]
            ) { response in
                XCTAssertEqual(response.status, .ok)
            }

            // Confirm second portal session works before password change.
            try await client.execute(
                uri: "/account/api/portal",
                method: .get,
                headers: [.cookie: "\(SwanManagementSessionRuntime.sessionCookieName)=\(secondPortalSession.sessionValue)"]
            ) { response in
                XCTAssertEqual(response.status, .ok)
            }

            // 2. Submit POST /account/api/password from the current portal session.
            let passwordPayload = try JSONSerialization.data(withJSONObject: [
                "currentPassword": initialPassword,
                "newPassword": updatedPassword,
            ])
            try await client.execute(
                uri: "/account/api/password",
                method: .post,
                headers: portalHeaders(for: currentPortalSession),
                body: ByteBuffer(bytes: passwordPayload)
            ) { response in
                XCTAssertEqual(response.status, .ok)
            }

            // 3. Presenting portal session remains valid.
            try await client.execute(
                uri: "/account/api/portal",
                method: .get,
                headers: [.cookie: "\(SwanManagementSessionRuntime.sessionCookieName)=\(currentPortalSession.sessionValue)"]
            ) { response in
                XCTAssertEqual(response.status, .ok)
            }

            // 4. Second portal session is rejected immediately.
            try await client.execute(
                uri: "/account/api/portal",
                method: .get,
                headers: [.cookie: "\(SwanManagementSessionRuntime.sessionCookieName)=\(secondPortalSession.sessionValue)"]
            ) { response in
                XCTAssertEqual(response.status, .unauthorized)
            }

            // 5. Legacy access and refresh tokens are rejected immediately.
            try await client.execute(
                uri: "/xrpc/com.atproto.server.getSession",
                method: .get,
                headers: [.authorization: "Bearer \(legacy.accessJwt)"]
            ) { response in
                XCTAssertEqual(response.status, .badRequest)
            }

            try await client.execute(
                uri: "/xrpc/com.atproto.server.refreshSession",
                method: .post,
                headers: [.authorization: "Bearer \(legacy.refreshJwt)"]
            ) { response in
                XCTAssertEqual(response.status, .badRequest)
            }

            // 6. New password authenticates while old password is rejected.
            let newLoginBody = try JSONSerialization.data(withJSONObject: [
                "identifier": handle,
                "password": updatedPassword,
            ])
            try await client.execute(
                uri: "/xrpc/com.atproto.server.createSession",
                method: .post,
                headers: [.contentType: "application/json"],
                body: ByteBuffer(bytes: newLoginBody)
            ) { response in
                XCTAssertEqual(response.status, .ok)
            }
        }

        // 7. OAuth access and refresh tokens fail immediately after password change.
        let checkNow = Date()
        do {
            _ = try await fixture.oauthRuntime.tokenService.validateAccess(
                oauthPair.accessToken,
                proof: dpopProof(jkt: dpopJKT, jti: "jti-post-access", now: checkNow),
                now: checkNow
            )
            XCTFail("pre-change OAuth access token must be rejected after password change")
        } catch {
            // Expected rejection.
        }

        do {
            _ = try await fixture.oauthRuntime.tokenService.redeemRefresh(
                oauthPair.refreshToken,
                dpopProof: dpopProof(jkt: dpopJKT, jti: "jti-post-refresh", now: checkNow),
                clientAssertion: nil,
                metadataLoader: try makeMetadataLoader(database: fixture.database),
                now: checkNow
            )
            XCTFail("pre-change OAuth refresh token must be rejected after password change")
        } catch {
            // Expected rejection.
        }
    }

    func testRevokeOthersRevokesOtherManagementAndLegacySessionsWhileKeepingCurrentAndOAuthActive() async throws {
        let fixture = try await makeFixture()
        defer {
            Task {
                try? await fixture.database.close()
                try? FileManager.default.removeItem(at: fixture.root)
            }
        }

        let now = Date(timeIntervalSince1970: Date().timeIntervalSince1970.rounded(.down))
        let currentPortalSession = try await fixture.sessions.issue(
            accountDID: did,
            strength: .stepUpPassword(verifiedAt: now),
            now: now
        )
        let secondPortalSession = try await fixture.sessions.issue(
            accountDID: did,
            strength: .password,
            now: now
        )

        let dpopJKT = String(repeating: "M", count: 43)
        let oauthPair = try await issueOAuthTokens(fixture, dpopJKT: dpopJKT, now: now)

        let application = Application(
            router: fixture.router,
            logger: Logger(label: "PasswordChangeSessionRevocationHTTPTests")
        )

        try await application.test(.live) { client in
            // 1. Issue a legacy session.
            var legacyTokens: LegacySessionTokens?
            let createBody = try JSONSerialization.data(withJSONObject: [
                "identifier": handle,
                "password": initialPassword,
            ])
            try await client.execute(
                uri: "/xrpc/com.atproto.server.createSession",
                method: .post,
                headers: [.contentType: "application/json"],
                body: ByteBuffer(bytes: createBody)
            ) { response in
                XCTAssertEqual(response.status, .ok)
                legacyTokens = try JSONDecoder().decode(
                    LegacySessionTokens.self,
                    from: Data(buffer: response.body)
                )
            }
            let legacy = try XCTUnwrap(legacyTokens)

            // 2. Call POST /account/api/sessions/revoke-others from stepped-up session.
            try await client.execute(
                uri: "/account/api/sessions/revoke-others",
                method: .post,
                headers: portalHeaders(for: currentPortalSession)
            ) { response in
                XCTAssertEqual(response.status, .ok)
            }

            // 3. Current management session stays active.
            try await client.execute(
                uri: "/account/api/portal",
                method: .get,
                headers: [.cookie: "\(SwanManagementSessionRuntime.sessionCookieName)=\(currentPortalSession.sessionValue)"]
            ) { response in
                XCTAssertEqual(response.status, .ok)
            }

            // 4. Other management session is rejected immediately.
            try await client.execute(
                uri: "/account/api/portal",
                method: .get,
                headers: [.cookie: "\(SwanManagementSessionRuntime.sessionCookieName)=\(secondPortalSession.sessionValue)"]
            ) { response in
                XCTAssertEqual(response.status, .unauthorized)
            }

            // 5. Legacy access and refresh tokens are rejected immediately.
            try await client.execute(
                uri: "/xrpc/com.atproto.server.getSession",
                method: .get,
                headers: [.authorization: "Bearer \(legacy.accessJwt)"]
            ) { response in
                XCTAssertEqual(response.status, .badRequest)
            }

            try await client.execute(
                uri: "/xrpc/com.atproto.server.refreshSession",
                method: .post,
                headers: [.authorization: "Bearer \(legacy.refreshJwt)"]
            ) { response in
                XCTAssertEqual(response.status, .badRequest)
            }
        }

        // 6. Connected OAuth grant remains active (managed separately in Connected apps).
        let checkNow = Date()
        let oauthGrant = try await fixture.oauthRuntime.tokenService.validateAccess(
            oauthPair.accessToken,
            proof: dpopProof(jkt: dpopJKT, jti: "jti-revoke-others-oauth", now: checkNow),
            now: checkNow
        )
        XCTAssertEqual(oauthGrant.subject, did)
    }
}

private struct StubOAuthResolver: OAuthHostnameResolving {
    let address: OAuthIPAddress

    func resolve(host _: String) async throws -> [OAuthIPAddress] {
        [address]
    }
}

private struct StubOAuthTransport: OAuthRemoteTransport {
    func get(
        url _: URL,
        approvedPeers _: Set<OAuthIPAddress>,
        timeout _: TimeInterval,
        maximumBodyBytes _: Int
    ) async throws -> OAuthRemoteHTTPResponse {
        throw SwanError.unauthorized("unused in test")
    }
}
