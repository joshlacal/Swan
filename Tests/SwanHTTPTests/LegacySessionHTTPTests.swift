import Crypto
import Foundation
import Hummingbird
import HummingbirdTesting
import HTTPTypes
import Logging
import NIOCore
import PetrelCrypto
import SwanAccounts
import SwanCore
@testable import SwanHTTP
@testable import SwanOAuth
import SwanSQLite
import SwanStorage
import XCTest

/// The four session endpoints, end to end over HTTP.
///
/// The property that matters most here is the one a status code alone cannot
/// show: an unknown account and a wrong password must be indistinguishable, in
/// body AND in shape, or the login boundary becomes an account-existence oracle.
final class LegacySessionHTTPTests: XCTestCase, @unchecked Sendable {
    private let did = "did:plc:abcdefghijklmnopqrstuvwx"
    private let handle = "legacy.example.com"
    /// The real account password, hashed with the same policy the directory
    /// verifies against — these tests exercise the account-password login path,
    /// so a placeholder verifier would not do.
    private static let accountPassword = "correct-horse-battery-staple"


    /// `Router` is not `Sendable`; the fixture is only ever used from the
    /// test's own task, so the escape hatch is accurate rather than a paper-over.
    private struct Fixture: @unchecked Sendable {
        let root: URL
        let database: SQLiteControlDatabase
        let credentials: AppPasswordCredentials
        let serviceAuthIssuer: TestServiceAuthIssuer
        let oauthRuntime: SwanOAuthRuntime
        let router: Router<SwanHTTPRequestContext>
    }

    private func makeFixture(
        admissionPolicy: AccountLoginAdmissionPolicy = try! .init(),
        loginClientIdentityPolicy: SwanLoginClientIdentityPolicy = .direct,
        serviceAuthIssuer: TestServiceAuthIssuer? = nil
    ) async throws -> Fixture {
        let root = FileManager.default.temporaryDirectory
            .appending(path: "LegacySessionHTTPTests-" + UUID().uuidString)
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
                policy: admissionPolicy
            ),
            loginFactorTokenVerifier: factorTokens,
            authenticationFactors: database
        )
        _ = try await database.createAccount(
            try AccountControlRegistration(
                did: did,
                canonicalHandle: handle,
                passwordVerifier: try hasher.hash(Self.accountPassword),
                signingKey: try .init(purpose: .signing, generation: 1),
                rotationKey: try .init(purpose: .rotation, generation: 1),
                createdAt: Date(timeIntervalSince1970: 1_750_000_000)
            )
        )
        let credentials = try AppPasswordCredentials()
        let serviceAuthIssuer = serviceAuthIssuer ?? TestServiceAuthIssuer()
        let oauthRuntime = try SwanOAuthRuntime(
            controlStore: database, serverKey: Data(repeating: 0x72, count: 32)
        )
        let router = Router(context: SwanHTTPRequestContext.self)
        SwanLegacySessionXRPCServer(
            sessions: try DurableLegacySessionService(
                store: database,
                appPasswords: database,
                accountControlStore: database,
                credentials: credentials,
                serviceDID: "did:web:swan.test",
                serverKey: Data(repeating: 0x3c, count: 32)
            ),
            credentials: credentials,
            appPasswords: database,
            accounts: accounts,
            directory: SwanDurableLegacySessionDirectory(store: database),
            loginClientIdentityPolicy: loginClientIdentityPolicy,
            serviceAuthIssuer: serviceAuthIssuer,
            // These tests assert behaviour, not timing. The production floor is
            // 350ms and would add seconds across the suite.
            minimumFailedLoginDuration: .milliseconds(1)
        ).register(
            on: router,
            requestBodyAdmission: .init(
                admission: .processShared,
                policy: .productionDefault
            ),
            resourceAuthorizer: try SwanOAuthResourceAuthorizer(
                publicURL: URL(string: "https://swan.test")!,
                runtime: oauthRuntime,
                accountControlStore: database
            )
        )
        // The fence these routes must coexist with, registered exactly as the
        // production assembly does.
        registerUnknownPublicEndpointGuards(on: router)
        return Fixture(root: root, database: database, credentials: credentials, serviceAuthIssuer: serviceAuthIssuer, oauthRuntime: oauthRuntime, router: router)
    }

    private func app(_ fixture: Fixture) -> some ApplicationProtocol {
        Application(
            router: fixture.router,
            logger: Logger(label: "LegacySessionHTTPTests")
        )
    }

    private func issuePassword(
        _ fixture: Fixture,
        name: String = "Bluesky app",
        scopes: String = "atproto transition:generic"
    ) async throws -> String {
        try await fixture.credentials.issue(
            did: did, name: name, scopes: scopes, into: fixture.database
        ).password
    }

    private func body(_ response: TestResponse) -> String {
        String(decoding: response.body.readableBytesView, as: UTF8.self)
    }

    private func json(_ response: TestResponse) throws -> [String: Any] {
        try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(response.body.readableBytesView))
                as? [String: Any]
        )
    }

    // MARK: - createSession

    func testCreateSessionReturnsTheFieldsTheClientNeeds() async throws {
        let fixture = try await makeFixture()
        defer {
            Task {
                try? await fixture.database.close()
                try? FileManager.default.removeItem(at: fixture.root)
            }
        }
        let password = try await issuePassword(fixture)
        try await app(fixture).test(.live) { client in
            try await client.execute(
                uri: "/xrpc/com.atproto.server.createSession",
                method: .post,
                headers: [.contentType: "application/json"],
                body: ByteBuffer(string:
                    "{\"identifier\":\"\(self.handle)\",\"password\":\"\(password)\"}"
                )
            ) { response in
                XCTAssertEqual(response.status, .ok, self.body(response))
                let payload = try self.json(response)
                XCTAssertEqual(payload["did"] as? String, self.did)
                XCTAssertEqual(payload["handle"] as? String, self.handle)
                XCTAssertNotNil(payload["accessJwt"] as? String)
                XCTAssertNotNil(payload["refreshJwt"] as? String)
            }
        }
    }

    /// The reason this path exists: there is no app-password UI, so the
    /// account password must work or nobody can sign in at all. Upstream
    /// accepts either (`account-manager.ts:620-633`).
    func testTheAccountPasswordSignsIn() async throws {
        let fixture = try await makeFixture()
        defer {
            Task {
                try? await fixture.database.close()
                try? FileManager.default.removeItem(at: fixture.root)
            }
        }
        try await app(fixture).test(.live) { client in
            try await client.execute(
                uri: "/xrpc/com.atproto.server.createSession",
                method: .post,
                headers: [.contentType: "application/json"],
                body: ByteBuffer(string:
                    "{\"identifier\":\"\(self.handle)\",\"password\":\"\(Self.accountPassword)\"}"
                )
            ) { response in
                XCTAssertEqual(response.status, .ok, self.body(response))
                let payload = try self.json(response)
                XCTAssertEqual(payload["did"] as? String, self.did)
                // The `scope` claim is upstream's credential-TYPE discriminator:
                // an account-password session is `com.atproto.access`, not
                // `com.atproto.appPass`.
                let access = try XCTUnwrap(payload["accessJwt"] as? String)
                let claims = try XCTUnwrap(
                    JSONSerialization.jsonObject(
                        with: try XCTUnwrap(
                            Data(base64URLEncoded: String(access.split(separator: ".")[1]))
                        )
                    ) as? [String: Any]
                )
                XCTAssertEqual(claims["scope"] as? String, "com.atproto.access")
            }
        }
    }

    /// Signing in with an app password produces a session of the SAME shape but
    /// a different credential type — which is where the narrowing lives.
    func testAnAppPasswordSignsInWithItsOwnDiscriminator() async throws {
        let fixture = try await makeFixture()
        defer {
            Task {
                try? await fixture.database.close()
                try? FileManager.default.removeItem(at: fixture.root)
            }
        }
        let password = try await issuePassword(fixture)
        try await app(fixture).test(.live) { client in
            try await client.execute(
                uri: "/xrpc/com.atproto.server.createSession",
                method: .post,
                headers: [.contentType: "application/json"],
                body: ByteBuffer(string:
                    "{\"identifier\":\"\(self.handle)\",\"password\":\"\(password)\"}"
                )
            ) { response in
                XCTAssertEqual(response.status, .ok, self.body(response))
                let access = try XCTUnwrap(try self.json(response)["accessJwt"] as? String)
                let claims = try XCTUnwrap(
                    JSONSerialization.jsonObject(
                        with: try XCTUnwrap(
                            Data(base64URLEncoded: String(access.split(separator: ".")[1]))
                        )
                    ) as? [String: Any]
                )
                XCTAssertEqual(claims["scope"] as? String, "com.atproto.appPass")
            }
        }
    }

    /// The oracle test. A wrong password on a REAL account and any password on
    /// an account that does not exist must be identical to the caller.
    func testUnknownAccountAndWrongPasswordAreIndistinguishable() async throws {
        let fixture = try await makeFixture()
        defer {
            Task {
                try? await fixture.database.close()
                try? FileManager.default.removeItem(at: fixture.root)
            }
        }
        _ = try await issuePassword(fixture)
        try await app(fixture).test(.live) { client in
            var observed: [String] = []
            var statuses: [HTTPResponse.Status] = []
            for identifier in [self.handle, "nobody.example.com"] {
                try await client.execute(
                    uri: "/xrpc/com.atproto.server.createSession",
                    method: .post,
                    headers: [.contentType: "application/json"],
                    body: ByteBuffer(string:
                        "{\"identifier\":\"\(identifier)\",\"password\":\"wrong-wrong-wrong-x\"}"
                    )
                ) { response in
                    statuses.append(response.status)
                    observed.append(self.body(response))
                }
            }
            XCTAssertEqual(statuses, [.unauthorized, .unauthorized])
            XCTAssertEqual(observed[0], observed[1], "the two must be byte-identical")
            XCTAssertEqual(observed[0], "{\"error\":\"AuthenticationRequired\"}")
        }
    }

    /// The official client always sends these two; rejecting an unknown key
    /// would fail every login.
    func testOptionalClientFieldsAreAccepted() async throws {
        let fixture = try await makeFixture()
        defer {
            Task {
                try? await fixture.database.close()
                try? FileManager.default.removeItem(at: fixture.root)
            }
        }
        let password = try await issuePassword(fixture)
        try await app(fixture).test(.live) { client in
            try await client.execute(
                uri: "/xrpc/com.atproto.server.createSession",
                method: .post,
                headers: [.contentType: "application/json"],
                body: ByteBuffer(string:
                    "{\"identifier\":\"\(self.handle)\",\"password\":\"\(password)\","
                        + "\"authFactorToken\":\"ignored\",\"allowTakendown\":false}"
                )
            ) { response in
                XCTAssertEqual(response.status, .ok, self.body(response))
            }
        }
    }
    /// When an account has an active second factor enrolled, a login attempt
    /// presenting the correct account password but omitting `authFactorToken`
    /// must be refused with HTTP 401 and error name `AuthFactorTokenRequired`,
    /// matching the lexicon definition in com.atproto.server.createSession.
    func testFactorEnrolledCorrectPasswordNoTokenReturnsAuthFactorTokenRequired() async throws {
        let fixture = try await makeFixture()
        defer {
            Task {
                try? await fixture.database.close()
                try? FileManager.default.removeItem(at: fixture.root)
            }
        }
        let factor = try AuthenticationFactorMetadata(
            id: "totp-factor",
            accountDID: did,
            kind: .totp,
            label: "Authenticator",
            lookupDigest: Data(repeating: 1, count: 32),
            createdAt: Date(timeIntervalSince1970: 1_750_000_000)
        )
        try await fixture.database.saveFactor(factor, now: Date(timeIntervalSince1970: 1_750_000_000))
        try await app(fixture).test(.live) { client in
            try await client.execute(
                uri: "/xrpc/com.atproto.server.createSession",
                method: .post,
                headers: [.contentType: "application/json"],
                body: ByteBuffer(string:
                    "{\"identifier\":\"\(self.handle)\",\"password\":\"\(Self.accountPassword)\"}"
                )
            ) { response in
                XCTAssertEqual(response.status, .unauthorized, self.body(response))
                let payload = try self.json(response)
                XCTAssertEqual(payload["error"] as? String, "AuthFactorTokenRequired")
            }
        }
    }

    /// A wrong password on a factor-enrolled account must return `AuthenticationRequired`,
    /// NEVER `AuthFactorTokenRequired`. Otherwise the error response becomes an
    /// existence-and-MFA oracle for handles probed by an attacker.
    func testFactorEnrolledWrongPasswordReturnsAuthenticationRequired() async throws {
        let fixture = try await makeFixture()
        defer {
            Task {
                try? await fixture.database.close()
                try? FileManager.default.removeItem(at: fixture.root)
            }
        }
        let factor = try AuthenticationFactorMetadata(
            id: "totp-factor",
            accountDID: did,
            kind: .totp,
            label: "Authenticator",
            lookupDigest: Data(repeating: 1, count: 32),
            createdAt: Date(timeIntervalSince1970: 1_750_000_000)
        )
        try await fixture.database.saveFactor(factor, now: Date(timeIntervalSince1970: 1_750_000_000))
        try await app(fixture).test(.live) { client in
            try await client.execute(
                uri: "/xrpc/com.atproto.server.createSession",
                method: .post,
                headers: [.contentType: "application/json"],
                body: ByteBuffer(string:
                    "{\"identifier\":\"\(self.handle)\",\"password\":\"wrong-password-value\"}"
                )
            ) { response in
                XCTAssertEqual(response.status, .unauthorized, self.body(response))
                let payload = try self.json(response)
                XCTAssertEqual(payload["error"] as? String, "AuthenticationRequired")
            }
        }
    }

    /// Presenting an invalid or expired factor token alongside the correct password
    /// must fail closed with `AuthenticationRequired`, not `AuthFactorTokenRequired`
    /// (a bad code is not a missing code).
    func testFactorEnrolledCorrectPasswordBadTokenReturnsAuthenticationRequired() async throws {
        let fixture = try await makeFixture()
        defer {
            Task {
                try? await fixture.database.close()
                try? FileManager.default.removeItem(at: fixture.root)
            }
        }
        let factor = try AuthenticationFactorMetadata(
            id: "totp-factor",
            accountDID: did,
            kind: .totp,
            label: "Authenticator",
            lookupDigest: Data(repeating: 1, count: 32),
            createdAt: Date(timeIntervalSince1970: 1_750_000_000)
        )
        try await fixture.database.saveFactor(factor, now: Date(timeIntervalSince1970: 1_750_000_000))
        try await app(fixture).test(.live) { client in
            try await client.execute(
                uri: "/xrpc/com.atproto.server.createSession",
                method: .post,
                headers: [.contentType: "application/json"],
                body: ByteBuffer(string:
                    "{\"identifier\":\"\(self.handle)\",\"password\":\"\(Self.accountPassword)\",\"authFactorToken\":\"bad-code-123456\"}"
                )
            ) { response in
                XCTAssertEqual(response.status, .unauthorized, self.body(response))
                let payload = try self.json(response)
                XCTAssertEqual(payload["error"] as? String, "AuthenticationRequired")
            }
        }
    }

    /// App password login on a factor-enrolled account must succeed without
    /// requiring an authFactorToken (app passwords bypass second-factor ceremony).
    func testFactorEnrolledAppPasswordBypassesMFA() async throws {
        let fixture = try await makeFixture()
        defer {
            Task {
                try? await fixture.database.close()
                try? FileManager.default.removeItem(at: fixture.root)
            }
        }
        let factor = try AuthenticationFactorMetadata(
            id: "totp-factor",
            accountDID: did,
            kind: .totp,
            label: "Authenticator",
            lookupDigest: Data(repeating: 1, count: 32),
            createdAt: Date(timeIntervalSince1970: 1_750_000_000)
        )
        try await fixture.database.saveFactor(factor, now: Date(timeIntervalSince1970: 1_750_000_000))
        let appPassword = try await issuePassword(fixture)
        try await app(fixture).test(.live) { client in
            try await client.execute(
                uri: "/xrpc/com.atproto.server.createSession",
                method: .post,
                headers: [.contentType: "application/json"],
                body: ByteBuffer(string:
                    "{\"identifier\":\"\(self.handle)\",\"password\":\"\(appPassword)\"}"
                )
            ) { response in
                XCTAssertEqual(response.status, .ok, self.body(response))
                let payload = try self.json(response)
                XCTAssertEqual(payload["did"] as? String, self.did)
            }
        }
    }

    /// Directory-level channel semantics verification:
    /// 1. `.legacy` channel + factor enrolled + correct password → `.authenticated(requiresFactor: true)`
    /// 2. `.oauth` channel + factor enrolled + correct password → `.authenticated(requiresFactor: true)`
    /// 3. `.portal` channel + factor enrolled + correct password (without token) → `.rejected`
    /// 4. No factor enrolled + correct password → `.authenticated(requiresFactor: false)` across all channels
    func testDirectoryChannelAuthenticationSemantics() async throws {
        let fixture = try await makeFixture()
        defer {
            Task {
                try? await fixture.database.close()
                try? FileManager.default.removeItem(at: fixture.root)
            }
        }
        let hasher = try LibsodiumArgon2idHasher()
        let factorTokens = FactorTokenService(store: fixture.database)
        let accounts = DurableAccountDirectory(
            store: fixture.database,
            passwordHasher: hasher,
            verificationExecutor: try Argon2idVerificationExecutor(hasher: hasher),
            loginFactorTokenVerifier: factorTokens,
            authenticationFactors: fixture.database
        )
        let now = Date(timeIntervalSince1970: 1_750_000_000)

        // 1. Without factors enrolled
        let legacyNoFactor = try await accounts.authenticateForLogin(
            handle: self.handle,
            password: Self.accountPassword,
            authFactorToken: nil,
            authorizationContext: try AccountAuthorizationContext(channel: .legacy, sessionID: "s1", purpose: "managementLogin"),
            now: now
        )
        guard case let .authenticated(legacyNoFactorSuccess) = legacyNoFactor else {
            XCTFail("expected .authenticated for legacy without factors")
            return
        }
        XCTAssertFalse(legacyNoFactorSuccess.requiresFactor)
        XCTAssertNotNil(legacyNoFactorSuccess.authorizationGrantDigest)

        let portalNoFactor = try await accounts.authenticateForLogin(
            handle: self.handle,
            password: Self.accountPassword,
            authFactorToken: nil,
            authorizationContext: try AccountAuthorizationContext(channel: .portal, sessionID: "s2", purpose: "managementLogin"),
            now: now
        )
        guard case let .authenticated(portalNoFactorSuccess) = portalNoFactor else {
            XCTFail("expected .authenticated for portal without factors")
            return
        }
        XCTAssertFalse(portalNoFactorSuccess.requiresFactor)
        XCTAssertNotNil(portalNoFactorSuccess.authorizationGrantDigest)

        // 2. Enroll a factor
        let factor = try AuthenticationFactorMetadata(
            id: "totp-factor",
            accountDID: did,
            kind: .totp,
            label: "Authenticator",
            lookupDigest: Data(repeating: 1, count: 32),
            createdAt: now
        )
        try await fixture.database.saveFactor(factor, now: now)

        // Legacy channel with factor enrolled + correct password → requiresFactor: true
        let legacyWithFactor = try await accounts.authenticateForLogin(
            handle: self.handle,
            password: Self.accountPassword,
            authFactorToken: nil,
            authorizationContext: try AccountAuthorizationContext(channel: .legacy, sessionID: "s3", purpose: "managementLogin"),
            now: now
        )
        guard case let .authenticated(legacyWithFactorSuccess) = legacyWithFactor else {
            XCTFail("expected .authenticated(requiresFactor: true) for legacy with factor enrolled")
            return
        }
        XCTAssertTrue(legacyWithFactorSuccess.requiresFactor)

        // OAuth channel with factor enrolled + correct password → requiresFactor: true
        let oauthContext = try AccountAuthorizationContext(
            channel: .oauth,
            sessionID: "s4",
            csrfDigest: Data(repeating: 0xAA, count: 32),
            clientID: "client.example",
            requestDigest: Data(repeating: 0xBB, count: 32),
            purpose: "oauthToken"
        )
        let oauthWithFactor = try await accounts.authenticateForLogin(
            handle: self.handle,
            password: Self.accountPassword,
            authFactorToken: nil,
            authorizationContext: oauthContext,
            now: now
        )
        guard case let .authenticated(oauthWithFactorSuccess) = oauthWithFactor else {
            XCTFail("expected .authenticated(requiresFactor: true) for oauth with factor enrolled")
            return
        }
        XCTAssertTrue(oauthWithFactorSuccess.requiresFactor)

        // Portal channel with factor enrolled + correct password (no token) → .rejected
        let portalWithFactor = try await accounts.authenticateForLogin(
            handle: self.handle,
            password: Self.accountPassword,
            authFactorToken: nil,
            authorizationContext: try AccountAuthorizationContext(channel: .portal, sessionID: "s5", purpose: "managementLogin"),
            now: now
        )
        XCTAssertEqual(portalWithFactor, .rejected)

        // Wrong password with factor enrolled → .rejected on all channels
        let legacyWrongPassword = try await accounts.authenticateForLogin(
            handle: self.handle,
            password: "wrong-password",
            authFactorToken: nil,
            authorizationContext: try AccountAuthorizationContext(channel: .legacy, sessionID: "s6", purpose: "managementLogin"),
            now: now
        )
        XCTAssertEqual(legacyWrongPassword, .rejected)
    }

    func testRateLimitedLoginIsRefused() async throws {
        let fixture = try await makeFixture(
            admissionPolicy: try AccountLoginAdmissionPolicy(
                handleAttempts: 1,
                directPeerAttempts: 1,
                pairAttempts: 1,
                window: 300
            )
        )
        defer {
            Task {
                try? await fixture.database.close()
                try? FileManager.default.removeItem(at: fixture.root)
            }
        }
        let password = try await issuePassword(fixture)
        try await app(fixture).test(.live) { client in
            // Attempt 1 consumes the single attempt
            try await client.execute(
                uri: "/xrpc/com.atproto.server.createSession",
                method: .post,
                headers: [.contentType: "application/json"],
                body: ByteBuffer(string:
                    "{\"identifier\":\"\(self.handle)\",\"password\":\"\(password)\"}"
                )
            ) { response in
                XCTAssertEqual(response.status, .ok)
            }

            // Attempt 2 is rate limited
            try await client.execute(
                uri: "/xrpc/com.atproto.server.createSession",
                method: .post,
                headers: [.contentType: "application/json"],
                body: ByteBuffer(string:
                    "{\"identifier\":\"\(self.handle)\",\"password\":\"\(password)\"}"
                )
            ) { response in
                XCTAssertEqual(response.status, .tooManyRequests)
            }
        }
    }

    // MARK: - The session lifecycle the app performs

    func testRefreshGetAndDeleteCompleteTheLifecycle() async throws {
        let fixture = try await makeFixture()
        defer {
            Task {
                try? await fixture.database.close()
                try? FileManager.default.removeItem(at: fixture.root)
            }
        }
        let password = try await issuePassword(fixture)
        try await app(fixture).test(.live) { client in
            var access = ""
            var refresh = ""
            try await client.execute(
                uri: "/xrpc/com.atproto.server.createSession",
                method: .post,
                headers: [.contentType: "application/json"],
                body: ByteBuffer(string:
                    "{\"identifier\":\"\(self.handle)\",\"password\":\"\(password)\"}"
                )
            ) { response in
                let payload = try self.json(response)
                access = try XCTUnwrap(payload["accessJwt"] as? String)
                refresh = try XCTUnwrap(payload["refreshJwt"] as? String)
            }

            // getSession with the access token — the app calls this on resume.
            try await client.execute(
                uri: "/xrpc/com.atproto.server.getSession",
                method: .get,
                headers: [.authorization: "Bearer \(access)"]
            ) { response in
                XCTAssertEqual(response.status, .ok, self.body(response))
                XCTAssertEqual(try self.json(response)["did"] as? String, self.did)
            }

            // refreshSession with the REFRESH token, which is what makes an app
            // restart work without re-login.
            var rotated = ""
            try await client.execute(
                uri: "/xrpc/com.atproto.server.refreshSession",
                method: .post,
                headers: [.authorization: "Bearer \(refresh)"]
            ) { response in
                XCTAssertEqual(response.status, .ok, self.body(response))
                let payload = try self.json(response)
                rotated = try XCTUnwrap(payload["refreshJwt"] as? String)
                XCTAssertNotEqual(rotated, refresh, "refresh must rotate")
            }

            // An access token is not a refresh token.
            try await client.execute(
                uri: "/xrpc/com.atproto.server.refreshSession",
                method: .post,
                headers: [.authorization: "Bearer \(access)"]
            ) { response in
                XCTAssertNotEqual(response.status, .ok)
            }

            // deleteSession ends it, and is idempotent.
            try await client.execute(
                uri: "/xrpc/com.atproto.server.deleteSession",
                method: .post,
                headers: [.authorization: "Bearer \(rotated)"]
            ) { response in
                XCTAssertEqual(response.status, .ok)
            }
            try await client.execute(
                uri: "/xrpc/com.atproto.server.deleteSession",
                method: .post,
                headers: [.authorization: "Bearer \(rotated)"]
            ) { response in
                XCTAssertEqual(response.status, .ok)
            }
        }
    }

    func testAMissingBearerIsRefused() async throws {
        let fixture = try await makeFixture()
        defer {
            Task {
                try? await fixture.database.close()
                try? FileManager.default.removeItem(at: fixture.root)
            }
        }
        try await app(fixture).test(.router) { client in
            try await client.execute(
                uri: "/xrpc/com.atproto.server.getSession",
                method: .get
            ) { response in
                XCTAssertNotEqual(response.status, .ok)
            }
        }
    }

    // MARK: - Service authentication

    func testOAuthServiceAuthHonorsDPoPAndDownstreamScope() async throws {
        let fixture = try await makeFixture()
        addTeardownBlock {
            try? await fixture.database.close()
            try? FileManager.default.removeItem(at: fixture.root)
        }
        let audience = "did:web:circles.catbird.blue#atproto_circles"
        let method = "blue.catbird.circle.getFeed"
        let oauthClient = try PermissionedScopeClient(
            scopes: ["atproto", "rpc:\(method)?aud=\(scopeQueryEncode(audience))"]
        )
        let now = Date()
        let session = try OAuthValidatedSession(
            issuer: "https://swan.test",
            client: OAuthResolvedClientMetadata(metadata: try oauthClient.metadata(), keySet: nil),
            redirectURI: oauthClient.redirectURI,
            scopes: oauthClient.scopeSet,
            dpopProof: OAuthValidatedDPoPProof(
                keyThumbprint: oauthClient.jwk.thumbprint(),
                jwtID: UUID().uuidString,
                issuedAt: now
            ),
            now: now
        )
        let tokens = try await fixture.oauthRuntime.tokenService.issue(subject: did, session: session, now: now)
        let path = "/xrpc/com.atproto.server.getServiceAuth"
        let query = "?aud=\(scopeQueryEncode(audience))&lxm=\(method)"
        try await app(fixture).test(.live) { client in
            var nonce = ""
            try await client.execute(
                uri: path + query, method: .get,
                headers: [.authorization: "DPoP \(tokens.accessToken)"]
            ) { response in
                XCTAssertEqual(response.status, .unauthorized, self.body(response))
                XCTAssertEqual(try self.json(response)["error"] as? String, "use_dpop_nonce")
                nonce = try XCTUnwrap(response.headers[HTTPField.Name("DPoP-Nonce")!])
            }
            let proof = try makeScopeDPoPProof(
                key: oauthClient.signingKey, jwk: oauthClient.jwk,
                jti: UUID().uuidString, nonce: nonce, method: "GET",
                target: "https://swan.test" + path, accessToken: tokens.accessToken
            )
            let headers: HTTPFields = [
                .authorization: "DPoP \(tokens.accessToken)",
                HTTPField.Name("DPoP")!: proof,
            ]
            try await client.execute(uri: path + query, method: .get, headers: headers) { response in
                XCTAssertEqual(response.status, .ok, self.body(response))
                let issuedNonce = try XCTUnwrap(response.headers[HTTPField.Name("DPoP-Nonce")!])
                XCTAssertTrue(fixture.oauthRuntime.dpopNonceService.isValid(issuedNonce))
                let token = try XCTUnwrap(try self.json(response)["token"] as? String)
                let claims = try XCTUnwrap(
                    JSONSerialization.jsonObject(
                        with: try XCTUnwrap(Data(base64URLEncoded: String(token.split(separator: ".")[1])))
                    ) as? [String: Any]
                )
                XCTAssertEqual(claims["iss"] as? String, self.did)
                XCTAssertEqual(claims["aud"] as? String, audience)
                XCTAssertEqual(claims["lxm"] as? String, method)
            }
            // Reusing the same proof must not mint another service token.
            try await client.execute(uri: path + query, method: .get, headers: headers) { response in
                XCTAssertEqual(response.status, .unauthorized)
            }
            let freshProof = try makeScopeDPoPProof(
                key: oauthClient.signingKey, jwk: oauthClient.jwk,
                jti: UUID().uuidString, nonce: nonce, method: "GET",
                target: "https://swan.test" + path, accessToken: tokens.accessToken
            )
            try await client.execute(
                uri: path + "?aud=\(scopeQueryEncode(audience))&lxm=blue.catbird.circle.activateCircle",
                method: .get,
                headers: [.authorization: "DPoP \(tokens.accessToken)", HTTPField.Name("DPoP")!: freshProof]
            ) { response in
                XCTAssertEqual(response.status, .unauthorized)
            }
            let sessionPath = "/xrpc/com.atproto.server.getSession"
            // A cached nonce can expire while the token remains valid. The
            // resource must challenge, not strand every subsequent login.
            let staleProof = try makeScopeDPoPProof(
                key: oauthClient.signingKey, jwk: oauthClient.jwk,
                jti: UUID().uuidString,
                nonce: fixture.oauthRuntime.dpopNonceService.issue(now: now.addingTimeInterval(-3_600)),
                method: "GET", target: "https://swan.test" + sessionPath,
                accessToken: tokens.accessToken
            )
            try await client.execute(
                uri: sessionPath, method: .get,
                headers: [.authorization: "DPoP \(tokens.accessToken)", HTTPField.Name("DPoP")!: staleProof]
            ) { response in
                XCTAssertEqual(response.status, .unauthorized)
                XCTAssertEqual(try self.json(response)["error"] as? String, "use_dpop_nonce")
                nonce = try XCTUnwrap(response.headers[HTTPField.Name("DPoP-Nonce")!])
            }
            let sessionProof = try makeScopeDPoPProof(
                key: oauthClient.signingKey, jwk: oauthClient.jwk,
                jti: UUID().uuidString, nonce: nonce, method: "GET",
                target: "https://swan.test" + sessionPath, accessToken: tokens.accessToken
            )
            try await client.execute(
                uri: sessionPath, method: .get,
                headers: [.authorization: "DPoP \(tokens.accessToken)", HTTPField.Name("DPoP")!: sessionProof]
            ) { response in
                XCTAssertEqual(response.status, .ok, self.body(response))
                let issuedNonce = try XCTUnwrap(response.headers[HTTPField.Name("DPoP-Nonce")!])
                XCTAssertTrue(fixture.oauthRuntime.dpopNonceService.isValid(issuedNonce))
                XCTAssertEqual(try self.json(response)["did"] as? String, self.did)
                XCTAssertEqual(try self.json(response)["handle"] as? String, self.handle)
            }
        }
    }

    func testGetServiceAuthRequiresBothMethodAndAudienceAndBindsTheSignedClaims() async throws {
        let fixture = try await makeFixture()
        defer {
            Task {
                try? await fixture.database.close()
                try? FileManager.default.removeItem(at: fixture.root)
            }
        }
        let audience = "did:web:remote.example#pds"
        let method = "com.atproto.repo.getRecord"
        let password = try await issuePassword(
            fixture,
            scopes: "atproto rpc:\(method)?aud=did:web:remote.example%23pds"
        )
        try await app(fixture).test(.live) { client in
            var access = ""
            try await client.execute(
                uri: "/xrpc/com.atproto.server.createSession",
                method: .post,
                headers: [.contentType: "application/json"],
                body: ByteBuffer(string: "{\"identifier\":\"\(self.handle)\",\"password\":\"\(password)\"}")
            ) { response in
                access = try XCTUnwrap(try self.json(response)["accessJwt"] as? String)
            }

            try await client.execute(
                uri: "/xrpc/com.atproto.server.getServiceAuth?aud=\(audience.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed)!)&lxm=\(method)",
                method: .get,
                headers: [.authorization: "Bearer \(access)"]
            ) { response in
                XCTAssertEqual(response.status, .ok, self.body(response))
                let token = try XCTUnwrap(try self.json(response)["token"] as? String)
                let pieces = token.split(separator: ".")
                XCTAssertEqual(pieces.count, 3)
                let claims = try XCTUnwrap(
                    JSONSerialization.jsonObject(
                        with: try XCTUnwrap(Data(base64URLEncoded: String(pieces[1])))
                    ) as? [String: Any]
                )
                XCTAssertEqual(claims["iss"] as? String, self.did)
                XCTAssertEqual(claims["aud"] as? String, audience)
                XCTAssertEqual(claims["lxm"] as? String, method)
                let issuedAt = try XCTUnwrap(claims["iat"] as? NSNumber).int64Value
                let expiresAt = try XCTUnwrap(claims["exp"] as? NSNumber).int64Value
                XCTAssertEqual(expiresAt - issuedAt, 60)
            }
            let calls = await fixture.serviceAuthIssuer.calls()
            XCTAssertEqual(calls.map(\.issuer), [self.did])
            XCTAssertEqual(calls.map(\.audience), [audience])
            XCTAssertEqual(calls.map(\.method), [method])

            // Omitting either binding must never mint a broad token.
            try await client.execute(
                uri: "/xrpc/com.atproto.server.getServiceAuth?aud=\(audience.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed)!)",
                method: .get,
                headers: [.authorization: "Bearer \(access)"]
            ) { response in
                XCTAssertEqual(response.status, .unauthorized)
            }
            try await client.execute(
                uri: "/xrpc/com.atproto.server.getServiceAuth?aud=\(audience.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed)!)&lxm=com.atproto.repo.deleteRecord",
                method: .get,
                headers: [.authorization: "Bearer \(access)"]
            ) { response in
                XCTAssertEqual(response.status, .unauthorized)
            }
        }
    }

    func testLegacyGetServiceAuthAfterDeactivationDoesNotInvokeIssuer() async throws {
        let fixture = try await makeFixture()
        addTeardownBlock { [fixture] in
            try? await fixture.database.close()
            try? FileManager.default.removeItem(at: fixture.root)
        }
        let audience = "did:web:remote.example#pds"
        let method = "com.atproto.repo.getRecord"
        let password = try await issuePassword(
            fixture,
            scopes: "atproto rpc:\(method)?aud=did:web:remote.example%23pds"
        )
        try await app(fixture).test(.live) { client in
            var access = ""
            try await client.execute(
                uri: "/xrpc/com.atproto.server.createSession",
                method: .post,
                headers: [.contentType: "application/json"],
                body: ByteBuffer(
                    string: "{\"identifier\":\"\(self.handle)\",\"password\":\"\(password)\"}"
                )
            ) { response in
                access = try XCTUnwrap(try self.json(response)["accessJwt"] as? String)
            }
            _ = try await fixture.database.transitionStatus(
                did: self.did,
                to: .deactivated,
                declaration: .init(),
                now: Date()
            )

            try await client.execute(
                uri: "/xrpc/com.atproto.server.getServiceAuth?aud=\(audience.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed)!)&lxm=\(method)",
                method: .get,
                headers: [.authorization: "Bearer \(access)"]
            ) { response in
                XCTAssertEqual(response.status, .badRequest, self.body(response))
                XCTAssertEqual(try self.json(response)["error"] as? String, "ExpiredToken")
            }
        }
        let calls = await fixture.serviceAuthIssuer.calls()
        XCTAssertEqual(calls, [])
    }

    // MARK: - App-password management

    private func fullAccessToken(
        _ client: some TestClientProtocol,
        fixture: Fixture
    ) async throws -> String {
        var token = ""
        try await client.execute(
            uri: "/xrpc/com.atproto.server.createSession",
            method: .post,
            headers: [.contentType: "application/json"],
            body: ByteBuffer(string:
                "{\"identifier\":\"\(self.handle)\",\"password\":\"\(Self.accountPassword)\"}"
            )
        ) { response in
            token = try XCTUnwrap(try self.json(response)["accessJwt"] as? String)
        }
        return token
    }

    func testAppPasswordMethodsFailClosedOverXRPC() async throws {
        let fixture = try await makeFixture()
        defer {
            Task {
                try? await fixture.database.close()
                try? FileManager.default.removeItem(at: fixture.root)
            }
        }
        try await app(fixture).test(.live) { client in
            let fullToken = try await self.fullAccessToken(client, fixture: fixture)
            let scoped = try await self.issuePassword(fixture, name: "scoped")
            var scopedToken = ""
            try await client.execute(
                uri: "/xrpc/com.atproto.server.createSession",
                method: .post,
                headers: [.contentType: "application/json"],
                body: ByteBuffer(string:
                    "{\"identifier\":\"\(self.handle)\",\"password\":\"\(scoped)\"}"
                )
            ) { response in
                XCTAssertEqual(response.status, .ok, self.body(response))
                scopedToken = try XCTUnwrap(try self.json(response)["accessJwt"] as? String)
            }

            for token in ["", fullToken, scopedToken] {
                var headers = HTTPFields()
                headers[.contentType] = "application/json"
                if !token.isEmpty {
                    headers[.authorization] = "Bearer \(token)"
                }
                for uri in [
                    "/xrpc/com.atproto.server.createAppPassword",
                    "/xrpc/com.atproto.server.listAppPasswords",
                    "/xrpc/com.atproto.server.revokeAppPassword",
                ] {
                    for method in [HTTPRequest.Method.post, .get, .put, .delete] {
                        try await client.execute(
                            uri: uri,
                            method: method,
                            headers: headers,
                            body: ByteBuffer(string: "{\"name\":\"phone\"}")
                        ) { response in
                            XCTAssertEqual(response.status, .forbidden, "for \(method.rawValue) \(uri)")
                            XCTAssertEqual(response.headers[.cacheControl], "no-store")
                            let payload = try? self.json(response)
                            XCTAssertEqual(payload?["error"] as? String, "request_not_allowed")
                        }
                    }
                }
            }
        }
    }

    // MARK: - The fence still holds

    /// The four exact routes must coexist with the `com.atproto.server.*` guard
    /// without weakening it. Exact paths outrank a `<prefix>.*` guard in
    /// Hummingbird's trie regardless of registration order.
    func testEveryOtherServerMethodStill404s() async throws {
        let fixture = try await makeFixture()
        defer {
            Task {
                try? await fixture.database.close()
                try? FileManager.default.removeItem(at: fixture.root)
            }
        }
        try await app(fixture).test(.router) { client in
            for nsid in [
                "com.atproto.server.createAccount",
                "com.atproto.server.resetPassword",
                "com.atproto.server.requestPasswordReset",
            ] {
                try await client.execute(
                    uri: "/xrpc/\(nsid)",
                    method: .post,
                    headers: [.contentType: "application/json"],
                    body: ByteBuffer(string: "{}")
                ) { response in
                    XCTAssertEqual(response.status, .notFound, "for \(nsid)")
                }
            }
        }
    }
}

private struct ServiceAuthCall: Sendable, Equatable {
    let issuer: String
    let audience: String
    let method: String
}

private actor TestServiceAuthIssuer: SwanProxyServiceTokenIssuing {
    private static let key = P256.Signing.PrivateKey()
    private var recordedCalls: [ServiceAuthCall] = []

    func issueProxyServiceToken(issuer: String, audience: String, method: String, now: Date) async throws -> String {
        recordedCalls.append(.init(issuer: issuer, audience: audience, method: method))
        return try ProxyServiceJWT.create(
            issuer: issuer,
            audience: audience,
            method: method,
            eventID: UUID().uuidString,
            key: Self.key,
            now: now
        )
    }

    func calls() -> [ServiceAuthCall] { recordedCalls }
}
