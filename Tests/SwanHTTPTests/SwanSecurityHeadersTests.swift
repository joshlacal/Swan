import Foundation
import HTTPTypes
import Hummingbird
import HummingbirdTesting
import Logging
import NIOCore
@testable import SwanAccounts
import SwanCore
@testable import SwanHTTP
import SwanOAuth
@testable import SwanSQLite
import SwanStorage
import XCTest

final class SwanSecurityHeadersTests: XCTestCase, @unchecked Sendable {
    private static let xContentTypeOptions = HTTPField.Name("X-Content-Type-Options")!
    private static let xFrameOptions = HTTPField.Name("X-Frame-Options")!
    private static let referrerPolicy = HTTPField.Name("Referrer-Policy")!
    private static let strictTransportSecurity = HTTPField.Name("Strict-Transport-Security")!
    private static let contentSecurityPolicy = HTTPField.Name("Content-Security-Policy")!
    private static let setCookie = HTTPField.Name("Set-Cookie")!

    func testHTTPSPublicRoutesEmitSecurityHeadersAndHSTS() async throws {
        try await withServer(publicURL: URL(string: "https://swan.example")!) { client in
            for uri in [
                "/health",
                "/.well-known/did.json",
                "/.well-known/oauth-protected-resource",
                "/account",
                "/account/api/bootstrap",
                "/account/api/portal",
                "/account/api/identity/did-web/admission",
                "/does-not-exist",
            ] {
                try await client.execute(uri: uri, method: .get) { response in
                    XCTAssertEqual(
                        response.headers[Self.xContentTypeOptions],
                        "nosniff",
                        uri
                    )
                    XCTAssertEqual(
                        response.headers[Self.xFrameOptions],
                        "DENY",
                        uri
                    )
                    XCTAssertEqual(
                        response.headers[Self.referrerPolicy],
                        "no-referrer",
                        uri
                    )
                    XCTAssertEqual(
                        response.headers[Self.strictTransportSecurity],
                        "max-age=31536000",
                        uri
                    )
                }
            }
        }
    }

    func testCleartextLoopbackConfigurationOmitsHSTSButKeepsDefensiveHeaders() async throws {
        try await withServer(publicURL: URL(string: "http://127.0.0.1:3000")!) { client in
            for uri in ["/health", "/.well-known/did.json", "/.well-known/oauth-protected-resource", "/does-not-exist"] {
                try await client.execute(uri: uri, method: .get) { response in
                    XCTAssertEqual(response.headers[Self.xContentTypeOptions], "nosniff", uri)
                    XCTAssertEqual(response.headers[Self.xFrameOptions], "DENY", uri)
                    XCTAssertEqual(response.headers[Self.referrerPolicy], "no-referrer", uri)
                    XCTAssertNil(response.headers[Self.strictTransportSecurity], uri)
                }
            }
        }
    }

    func testMiddlewarePreservesRouteSpecificCSPAndExistingSecurityHeaders() async throws {
        let router = Router(context: SwanHTTPRequestContext.self)
        router.add(
            middleware: SwanSecurityHeadersMiddleware<SwanHTTPRequestContext>(
                publicURL: URL(string: "https://swan.example")!
            )
        )
        router.get("/custom") { _, _ -> Response in
            var headers: HTTPFields = [.contentType: "text/html; charset=utf-8"]
            headers[Self.contentSecurityPolicy] = "default-src 'none'; form-action 'self' https://client.example"
            headers[Self.referrerPolicy] = "same-origin"
            return Response(status: .ok, headers: headers, body: .init())
        }
        let app = Application(
            router: router,
            configuration: .init(address: .hostname("127.0.0.1", port: 0), serverName: "security-headers-preserve"),
            logger: Logger(label: "security-headers-preserve")
        )
        try await app.test(.router) { client in
            try await client.execute(uri: "/custom", method: .get) { response in
                XCTAssertEqual(response.status, .ok)
                XCTAssertEqual(
                    response.headers[Self.contentSecurityPolicy],
                    "default-src 'none'; form-action 'self' https://client.example"
                )
                XCTAssertEqual(response.headers[Self.referrerPolicy], "same-origin")
                XCTAssertEqual(response.headers[Self.xFrameOptions], "DENY")
                XCTAssertEqual(response.headers[Self.xContentTypeOptions], "nosniff")
                XCTAssertEqual(response.headers[Self.strictTransportSecurity], "max-age=31536000")
            }
        }
    }

    func testStaticPortalCSPEnforcesFormActionSelf() async throws {
        try await withServer(publicURL: URL(string: "https://swan.example")!) { client in
            try await client.execute(uri: "/account", method: .get) { response in
                XCTAssertEqual(response.status, .ok)
                let csp = try XCTUnwrap(response.headers[Self.contentSecurityPolicy])
                XCTAssertTrue(csp.contains("form-action 'self'"), csp)
                XCTAssertTrue(csp.contains("frame-ancestors 'none'"), csp)
                XCTAssertTrue(csp.contains("base-uri 'none'"), csp)
            }
        }
    }

    func testPortalCookiesUseHostPrefixHttpOnlyPathRootOnBootstrapLoginAndLogout() async throws {
        let origin = "https://swan.example"
        try await withServer(publicURL: URL(string: origin)!) { client in
            // 1. Bootstrap sets __Host-swan_csrf_pre with Path=/; Secure; HttpOnly; SameSite=Strict
            var preAuthToken = ""
            try await client.execute(uri: "/account/api/bootstrap", method: .get) { response in
                XCTAssertEqual(response.status, .ok)
                let cookies = response.headers[values: Self.setCookie]
                XCTAssertEqual(cookies.count, 1)
                let preCookie = try XCTUnwrap(cookies.first)
                XCTAssertTrue(preCookie.hasPrefix("__Host-swan_csrf_pre="), preCookie)
                XCTAssertTrue(preCookie.contains("; Path=/; Secure; HttpOnly; SameSite=Strict"), preCookie)
                XCTAssertFalse(preCookie.contains("Domain="), preCookie)
                let payload = try XCTUnwrap(
                    try JSONSerialization.jsonObject(with: Data(response.body.readableBytesView)) as? [String: Any]
                )
                preAuthToken = try XCTUnwrap(payload["csrf"] as? String)
                XCTAssertFalse(preAuthToken.isEmpty)
            }

            // 2. Login sets __Host-swan_management & __Host-swan_csrf and expires __Host-swan_csrf_pre
            var sessionToken = ""
            var csrfToken = ""
            try await client.execute(
                uri: "/account/api/login",
                method: .post,
                headers: [
                    .contentType: "application/json",
                    HTTPField.Name("Origin")!: origin,
                    HTTPField.Name("Sec-Fetch-Site")!: "same-origin",
                    HTTPField.Name("X-Swan-CSRF")!: preAuthToken,
                    .cookie: "__Host-swan_csrf_pre=\(preAuthToken)",
                ],
                body: ByteBuffer(string: #"{"handle":"alice.swan.example","password":"correct-password"}"#)
            ) { response in
                XCTAssertEqual(response.status, .ok)
                let cookies = response.headers[values: Self.setCookie]
                XCTAssertEqual(cookies.count, 3)

                let sessionCookie = try XCTUnwrap(cookies.first { $0.hasPrefix("__Host-swan_management=") })
                let csrfCookie = try XCTUnwrap(cookies.first { $0.hasPrefix("__Host-swan_csrf=") })
                let expiredPre = try XCTUnwrap(cookies.first { $0.hasPrefix("__Host-swan_csrf_pre=;") })

                XCTAssertTrue(sessionCookie.contains("; Path=/; Secure; HttpOnly; SameSite=Strict"), sessionCookie)
                XCTAssertTrue(csrfCookie.contains("; Path=/; Secure; HttpOnly; SameSite=Strict"), csrfCookie)
                XCTAssertTrue(expiredPre.contains("; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0"), expiredPre)

                sessionToken = Self.extractCookieValue(from: sessionCookie, name: "__Host-swan_management")
                csrfToken = Self.extractCookieValue(from: csrfCookie, name: "__Host-swan_csrf")
                XCTAssertFalse(sessionToken.isEmpty)
                XCTAssertFalse(csrfToken.isEmpty)
            }

            // 3. Logout authenticates with __Host- cookies + X-Swan-CSRF and expires both
            try await client.execute(
                uri: "/account/api/logout",
                method: .post,
                headers: [
                    .contentType: "application/json",
                    HTTPField.Name("Origin")!: origin,
                    HTTPField.Name("Sec-Fetch-Site")!: "same-origin",
                    HTTPField.Name("X-Swan-CSRF")!: csrfToken,
                    .cookie: "__Host-swan_management=\(sessionToken); __Host-swan_csrf=\(csrfToken)",
                ]
            ) { response in
                XCTAssertEqual(response.status, .ok)
                let cookies = response.headers[values: Self.setCookie]
                XCTAssertEqual(cookies.count, 2)
                let expiredSession = try XCTUnwrap(cookies.first { $0.hasPrefix("__Host-swan_management=;") })
                let expiredCSRF = try XCTUnwrap(cookies.first { $0.hasPrefix("__Host-swan_csrf=;") })
                XCTAssertTrue(expiredSession.contains("; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0"), expiredSession)
                XCTAssertTrue(expiredCSRF.contains("; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0"), expiredCSRF)
            }
        }
    }

    // MARK: - Helpers

    private static func extractCookieValue(from header: String, name: String) -> String {
        let prefix = "\(name)="
        guard header.hasPrefix(prefix) else { return "" }
        let rest = header.dropFirst(prefix.count)
        return String(rest.prefix { $0 != ";" })
    }

    private func withServer(
        publicURL: URL,
        _ body: @escaping @Sendable (any TestClientProtocol) async throws -> Void
    ) async throws {
        let root = FileManager.default.temporaryDirectory
            .appending(path: "SwanSecurityHeadersTests-\(UUID().uuidString)")
        let staticDirectory = root.appending(path: "static")
        try FileManager.default.createDirectory(at: staticDirectory, withIntermediateDirectories: true)
        try Data("<!doctype html><html><body>portal</body></html>".utf8)
            .write(to: staticDirectory.appending(path: "index.html"))
        let control = try await SQLiteControlDatabase(dataDirectory: root.appending(path: "data"))
        defer { try? FileManager.default.removeItem(at: root) }
        do {
            try await control.migrateAccountPortalSessionSchema()
            let now = Date(timeIntervalSince1970: Date().timeIntervalSince1970.rounded(.down))
            let did = "did:plc:abcdefghijklmnopqrstuvwx"
            _ = try await control.createAccount(
                try AccountControlRegistration(
                    did: did,
                    canonicalHandle: "alice.swan.example",
                    passwordVerifier: "$argon2id$v=19$m=65536,t=2,p=1$initialsalt$initial-precomputed-verifier",
                    signingKey: try .init(purpose: .signing, generation: 1),
                    rotationKey: try .init(purpose: .rotation, generation: 1),
                    createdAt: now.addingTimeInterval(-60)
                )
            )
            let runtime = try SwanOAuthRuntime(
                controlStore: control,
                serverKey: Data(repeating: 0x42, count: 32)
            )
            let portal: SwanAccountPortalHTTP?
            if publicURL.scheme?.lowercased() == "https" {
                let sessions = SwanManagementSessionRuntime(
                    store: control,
                    preAuthStore: control,
                    csrfStore: control,
                    preAuthSessionCoordinator: control
                )
                let portalConfig = try SwanAccountPortalConfiguration(
                    publicOrigin: publicURL,
                    staticDirectory: staticDirectory
                )
                portal = SwanAccountPortalHTTP(
                    configuration: portalConfig,
                    sessions: sessions,
                    service: SecurityHeaderPortalStub(accountDID: did, handle: "alice.swan.example")
                )
            } else {
                portal = nil
            }
            let profile = try ProtocolProfile.load(
                from: Self.packageRoot().appending(path: "Profiles/permissioned-data-0016-2026-10-01.json")
            )
            let server = SwanHTTPServer(
                profile: profile,
                configuration: SwanHTTPConfiguration(
                    host: "127.0.0.1",
                    port: 3000,
                    publicURL: publicURL
                ),
                oauthRuntime: runtime,
                accountPortalHTTP: portal
            )
            let app = server.buildApplication(logger: Logger(label: "SwanSecurityHeadersTests"))
            try await app.test(.router, body)
            try await control.close()
        } catch {
            try? await control.close()
            throw error
        }
    }

    private static func packageRoot() -> URL {
        URL(filePath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
    }
}

private struct SecurityHeaderPortalStub: SwanAccountPortalServing {
    let accountDID: String
    let handle: String

    func bootstrap(now: Date) async throws -> SwanAccountPortalBootstrap {
        SwanAccountPortalBootstrap(csrf: "unused")
    }

    func authenticate(
        handle: String,
        password: String,
        authFactorToken: String?,
        now: Date
    ) async throws -> SwanAccountPortalAuthentication {
        guard handle == self.handle, password == "correct-password" else {
            throw SwanAccountPortalServiceError.unauthorized
        }
        return SwanAccountPortalAuthentication(accountDID: accountDID, strength: .password)
    }

    func portal(
        accountDID: String,
        currentSessionID: String?,
        now: Date
    ) async throws -> SwanAccountPortalSnapshot {
        SwanAccountPortalSnapshot(
            account: .init(did: accountDID, handle: handle, email: nil, lifecycle: "active"),
            identity: .init(method: "plc", handle: handle, state: "active"),
            strength: "password",
            factors: [],
            sessions: [],
            apps: [],
            passwords: []
        )
    }

    func mutate(
        path: String,
        context: SwanAccountPortalMutationContext,
        payload: Data?,
        now: Date
    ) async throws -> SwanAccountPortalMutation {
        SwanAccountPortalMutation(accepted: true, message: "ok")
    }
}
