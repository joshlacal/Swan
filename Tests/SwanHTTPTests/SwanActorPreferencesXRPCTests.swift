import Foundation
import HTTPTypes
import Hummingbird
import HummingbirdTesting
import Logging
import NIOCore
import SwanCore
import SwanOAuth
import SwanSpaces
import SwanSQLite
import SwanStorage
import XCTest

@testable import SwanHTTP

final class SwanActorPreferencesXRPCTests: XCTestCase, @unchecked Sendable {
    private static let did = "did:plc:abcdefghijklmnopqrstuvwx"
    private static let otherDID = "did:plc:bcdefghijklmnopqrstuvwxy"
    private static let appViewDID = SwanActorPreferencesXRPC.defaultAppViewDID
    private static let appViewServiceFragment = SwanActorPreferencesXRPC.defaultAppViewServiceFragment
    private static let appViewAud = "\(appViewDID)#\(appViewServiceFragment)"
    private static let pdsAud = "did:web:pds.example.com#atproto_pds"
    private static let realisticScopes: Set<String> = ["atproto", "transition:generic"]

    func testUnwrittenPreferencesReturnEmptyArray() async throws {
        try await withPreferencesStore { store in
            let app = self.makeApp(
                authorizer: PreferencesAuthorizer(
                    result: .success(.accountOAuthForTesting(subject: Self.did, scopes: Self.realisticScopes))
                ),
                store: store
            )
            try await app.test(.live) { client in
                try await client.execute(
                    uri: "/xrpc/app.bsky.actor.getPreferences",
                    method: .get
                ) { response in
                    // An account that has never called putPreferences must
                    // still resolve to an empty preferences array with 200 —
                    // never 404, which would make a client treat the account
                    // as broken.
                    XCTAssertEqual(response.status, .ok)
                    XCTAssertEqual(
                        response.headers[.contentType],
                        "application/json"
                    )
                    XCTAssertEqual(
                        self.bodyString(response),
                        #"{"preferences":[]}"#
                    )
                }
            }
        }
    }

    func testRoundTripsWrittenPreferences() async throws {
        try await withPreferencesStore { store in
            let app = self.makeApp(
                authorizer: PreferencesAuthorizer(
                    result: .success(.accountOAuthForTesting(subject: Self.did, scopes: Self.realisticScopes))
                ),
                store: store
            )
            let written =
                #"{"preferences":[{"$type":"app.bsky.actor.defs#adultContentPref","enabled":true}]}"#
            try await app.test(.live) { client in
                try await client.execute(
                    uri: "/xrpc/app.bsky.actor.putPreferences",
                    method: .post,
                    headers: self.jsonHeaders(),
                    body: ByteBuffer(string: written)
                ) { response in
                    XCTAssertEqual(response.status, .ok)
                    XCTAssertEqual(response.body.readableBytes, 0)
                }
                try await client.execute(
                    uri: "/xrpc/app.bsky.actor.getPreferences",
                    method: .get
                ) { response in
                    XCTAssertEqual(response.status, .ok)
                    // Exactly what was written, byte for byte.
                    XCTAssertEqual(self.bodyString(response), written)
                }
            }
        }
    }

    func testLegacyActorPreferencesPutAfterDeactivationDoesNotWrite() async throws {
        try await withPreferencesStore { store in
            _ = try await store.transitionStatus(
                did: Self.did,
                to: .deactivated,
                declaration: .init(),
                now: Date()
            )
            let app = self.makeApp(
                authorizer: PreferencesAuthorizer(
                    result: .success(
                        .accountLegacySession(
                            subject: Self.did,
                            permissions: SwanScopePermissions(
                                rawScopes: ["atproto", "transition:generic"],
                                subject: Self.did
                            )
                        )
                    )
                ),
                store: store
            )
            try await app.test(.live) { client in
                try await client.execute(
                    uri: "/xrpc/app.bsky.actor.putPreferences",
                    method: .post,
                    headers: self.jsonHeaders(),
                    body: ByteBuffer(string: #"{"preferences":[]}"#)
                ) { response in
                    self.assertError(
                        response,
                        status: .unauthorized,
                        code: "Unauthorized"
                    )
                }
            }
            let stored = try await store.actorPreferences(did: Self.did)
            XCTAssertNil(stored)
        }
    }

    func testAuthorizationThenDeactivationBeforeActorPreferencesWriteDoesNotCommit() async throws {
        try await withPreferencesStore { store in
            let parked = ParkingActorPreferencesStore(delegate: store)
            let app = self.makeApp(
                authorizer: PreferencesAuthorizer(
                    result: .success(
                        .accountLegacySession(
                            subject: Self.did,
                            permissions: SwanScopePermissions(
                                rawScopes: ["atproto", "transition:generic"],
                                subject: Self.did
                            )
                        )
                    )
                ),
                store: parked
            )
            try await app.test(.live) { client in
                let request = Task {
                    try await client.execute(
                        uri: "/xrpc/app.bsky.actor.putPreferences",
                        method: .post,
                        headers: self.jsonHeaders(),
                        body: ByteBuffer(string: #"{"preferences":[]}"#)
                    ) { response in
                        self.assertError(
                            response,
                            status: .unauthorized,
                            code: "Unauthorized"
                        )
                    }
                }
                await parked.waitUntilWriteParked()
                _ = try await store.transitionStatus(
                    did: Self.did,
                    to: .deactivated,
                    declaration: .init(),
                    now: Date()
                )
                await parked.releaseWrite()
                try await request.value
            }
            let stored = try await store.actorPreferences(did: Self.did)
            XCTAssertNil(stored)
        }
    }

    func testRejectsUnauthenticatedRequests() async throws {
        try await withPreferencesStore { store in
            let app = self.makeApp(
                authorizer: PreferencesAuthorizer(
                    result: .failure(.denied)
                ),
                store: store
            )
            try await app.test(.live) { client in
                try await client.execute(
                    uri: "/xrpc/app.bsky.actor.getPreferences",
                    method: .get
                ) { response in
                    self.assertError(response, status: .unauthorized, code: "Unauthorized")
                }
                try await client.execute(
                    uri: "/xrpc/app.bsky.actor.putPreferences",
                    method: .post,
                    headers: self.jsonHeaders(),
                    body: ByteBuffer(string: #"{"preferences":[]}"#)
                ) { response in
                    self.assertError(response, status: .unauthorized, code: "Unauthorized")
                }
            }
        }
    }

    func testOneAccountCannotReadAnothersPreferences() async throws {
        try await withPreferencesStore { store in
            let appA = self.makeApp(
                authorizer: PreferencesAuthorizer(
                    result: .success(.accountOAuthForTesting(subject: Self.did, scopes: Self.realisticScopes))
                ),
                store: store
            )
            let appB = self.makeApp(
                authorizer: PreferencesAuthorizer(
                    result: .success(.accountOAuthForTesting(subject: Self.otherDID, scopes: Self.realisticScopes))
                ),
                store: store
            )
            let secretToA =
                #"{"preferences":[{"$type":"app.bsky.actor.defs#personalDetailsPref","birthDate":"secret-to-a"}]}"#

            // Account A writes a distinguishing document.
            try await appA.test(.live) { client in
                try await client.execute(
                    uri: "/xrpc/app.bsky.actor.putPreferences",
                    method: .post,
                    headers: self.jsonHeaders(),
                    body: ByteBuffer(string: secretToA)
                ) { response in
                    XCTAssertEqual(response.status, .ok)
                }
            }

            // Account B, which never wrote anything, must observe an empty
            // array — never A's document. This is the security-critical
            // assertion: if storage were keyed by anything other than the
            // authenticated subject (e.g. a single global row, or a row
            // keyed off request data), B would see A's secret here.
            try await appB.test(.live) { client in
                try await client.execute(
                    uri: "/xrpc/app.bsky.actor.getPreferences",
                    method: .get
                ) { response in
                    XCTAssertEqual(response.status, .ok)
                    let body = self.bodyString(response)
                    XCTAssertEqual(body, #"{"preferences":[]}"#)
                    XCTAssertFalse(body.contains("secret-to-a"))
                }
            }

            // Account B now writes its own, different document.
            let secretToB =
                #"{"preferences":[{"$type":"app.bsky.actor.defs#personalDetailsPref","birthDate":"secret-to-b"}]}"#
            try await appB.test(.live) { client in
                try await client.execute(
                    uri: "/xrpc/app.bsky.actor.putPreferences",
                    method: .post,
                    headers: self.jsonHeaders(),
                    body: ByteBuffer(string: secretToB)
                ) { response in
                    XCTAssertEqual(response.status, .ok)
                }
            }

            // Account A must still observe exactly its own original
            // document — never B's, and never a merge of the two.
            try await appA.test(.live) { client in
                try await client.execute(
                    uri: "/xrpc/app.bsky.actor.getPreferences",
                    method: .get
                ) { response in
                    XCTAssertEqual(response.status, .ok)
                    XCTAssertEqual(self.bodyString(response), secretToA)
                }
            }
        }
    }

    func testRejectsMalformedPreferencesBody() async throws {
        try await withPreferencesStore { store in
            let app = self.makeApp(
                authorizer: PreferencesAuthorizer(
                    result: .success(.accountOAuthForTesting(subject: Self.did, scopes: Self.realisticScopes))
                ),
                store: store
            )
            try await app.test(.live) { client in
                // Non-JSON body.
                try await client.execute(
                    uri: "/xrpc/app.bsky.actor.putPreferences",
                    method: .post,
                    headers: self.jsonHeaders(),
                    body: ByteBuffer(string: "this is not json")
                ) { response in
                    self.assertError(response, status: .badRequest, code: "InvalidRequest")
                }
                // Valid JSON, but "preferences" is not an array.
                try await client.execute(
                    uri: "/xrpc/app.bsky.actor.putPreferences",
                    method: .post,
                    headers: self.jsonHeaders(),
                    body: ByteBuffer(string: #"{"preferences":"not-an-array"}"#)
                ) { response in
                    self.assertError(response, status: .badRequest, code: "InvalidRequest")
                }
                // Nothing must have been persisted by either rejected write.
                try await client.execute(
                    uri: "/xrpc/app.bsky.actor.getPreferences",
                    method: .get
                ) { response in
                    XCTAssertEqual(response.status, .ok)
                    XCTAssertEqual(
                        self.bodyString(response),
                        #"{"preferences":[]}"#
                    )
                }
            }
        }
    }

    /// Regression guard for the routes being wired only into a standalone
    /// test router and never into `SwanHTTPServer`'s actual production
    /// composition. Unlike every other test in this file (which registers
    /// via `registerSwanActorPreferencesXRPC` directly against a bare
    /// `Router`), this builds a real `SwanHTTPServer` — the same type the
    /// CLI constructs for a deployed Swan — and asserts the route answers
    /// through `SwanHTTPServer.buildApplication(logger:)`. This mirrors
    /// `AccountEmailXRPCTests.testEmailRoutesComposeIntoTheMainServerBeforeApplicationConstruction`
    /// exactly, which is the established pattern for this exact regression
    /// class (a capability that exists but was never composed in).
    func testActorPreferencesRoutesComposeIntoTheMainServerBeforeApplicationConstruction() async throws {
        let root = FileManager.default.temporaryDirectory
            .appending(path: "SwanActorPreferencesMainServer-\(UUID().uuidString)")
        let control = try await SQLiteControlDatabase(dataDirectory: root)
        defer { try? FileManager.default.removeItem(at: root) }
        do {
            try await seedAccount(Self.did, handle: "preferences-main.example.com", in: control)
            let runtime = try SwanOAuthRuntime(
                controlStore: control,
                serverKey: Data(repeating: 0x3D, count: 32)
            )
            let capability = SwanActorPreferencesXRPCServer(
                authorizer: PreferencesAuthorizer(
                    result: .success(.accountOAuthForTesting(subject: Self.did, scopes: Self.realisticScopes))
                ),
                store: control
            )
            let profile = try ProtocolProfile.load(
                from: packageRoot().appending(
                    path: "Profiles/permissioned-data-0016-2026-07-30.json"
                )
            )
            let server = SwanHTTPServer(
                profile: profile,
                configuration: .init(
                    host: "127.0.0.1",
                    port: 3_000,
                    publicURL: URL(string: "http://127.0.0.1:3000")!
                ),
                oauthRuntime: runtime,
                actorPreferencesXRPC: capability
            )
            let app = server.buildApplication(
                logger: Logger(label: "SwanActorPreferencesXRPCTests.main-server")
            )
            try await app.test(.live) { client in
                try await client.execute(
                    uri: "/xrpc/app.bsky.actor.getPreferences",
                    method: .get
                ) { response in
                    // If `SwanHTTPServer` never registered this capability,
                    // this falls through to the server's unknown-endpoint
                    // guard and comes back 404 instead of 200.
                    XCTAssertEqual(response.status, .ok)
                    XCTAssertEqual(self.bodyString(response), #"{"preferences":[]}"#)
                }
                try await client.execute(
                    uri: "/xrpc/app.bsky.actor.putPreferences",
                    method: .post,
                    headers: self.jsonHeaders(),
                    body: ByteBuffer(string: #"{"preferences":[]}"#)
                ) { response in
                    XCTAssertEqual(response.status, .ok)
                }
            }
            try await control.close()
        } catch {
            try? await control.close()
            throw error
        }
    }

    func testRejectsOversizedPreferencesBodyWith413() async throws {
        try await withPreferencesStore { store in
            let app = self.makeApp(
                authorizer: PreferencesAuthorizer(
                    result: .success(.accountOAuthForTesting(subject: Self.did, scopes: Self.realisticScopes))
                ),
                store: store
            )
            // One byte past the cap. The Content-Length check rejects this
            // before the body is ever read for JSON shape, so the content
            // does not need to be valid JSON.
            let oversized = String(
                repeating: "a",
                count: SwanActorPreferencesXRPC.maximumPreferencesJSONBytes + 1
            )
            try await app.test(.live) { client in
                try await client.execute(
                    uri: "/xrpc/app.bsky.actor.putPreferences",
                    method: .post,
                    headers: self.jsonHeaders(),
                    body: ByteBuffer(string: oversized)
                ) { response in
                    self.assertError(response, status: .contentTooLarge, code: "PayloadTooLarge")
                }
                // Nothing must have been persisted by the rejected write.
                try await client.execute(
                    uri: "/xrpc/app.bsky.actor.getPreferences",
                    method: .get
                ) { response in
                    XCTAssertEqual(response.status, .ok)
                    XCTAssertEqual(self.bodyString(response), #"{"preferences":[]}"#)
                }
            }
        }
    }

    func testMinimalATProtoScopeIsDeniedOnPreferencesRoutesAndLogsScopeDenied() async throws {
        try await withPreferencesStore { store in
            let authorizer = PreferencesAuthorizer(
                result: .success(.accountOAuthForTesting(subject: Self.did, scopes: ["atproto"]))
            )
            let logCapture = PreferencesScopeLogCapture()
            let app = self.makeApp(
                authorizer: authorizer,
                store: store,
                logger: logCapture.makeLogger(label: "SwanActorPreferencesXRPCTests.scope-denied")
            )
            try await app.test(.live) { client in
                try await client.execute(
                    uri: "/xrpc/app.bsky.actor.getPreferences",
                    method: .get
                ) { response in
                    self.assertError(response, status: .unauthorized, code: "Unauthorized")
                    let rendered = self.bodyString(response)
                    XCTAssertFalse(rendered.contains("rpc:"))
                    XCTAssertFalse(rendered.contains(Self.appViewDID))
                }
                try await client.execute(
                    uri: "/xrpc/app.bsky.actor.putPreferences",
                    method: .post,
                    headers: self.jsonHeaders(),
                    body: ByteBuffer(string: #"{"preferences":[{"$type":"app.bsky.actor.defs#adultContentPref","enabled":true}]}"#)
                ) { response in
                    self.assertError(response, status: .unauthorized, code: "Unauthorized")
                    let rendered = self.bodyString(response)
                    XCTAssertFalse(rendered.contains("rpc:"))
                    XCTAssertFalse(rendered.contains(Self.appViewDID))
                }
            }

            let callCount = await authorizer.callCount()
            XCTAssertEqual(callCount, 2)
            let stored = try await store.actorPreferences(did: Self.did)
            XCTAssertNil(stored)

            let denials = logCapture.scopeDeniedEntries()
            XCTAssertEqual(denials.count, 2)
            XCTAssertEqual(denials[0].level, .info)
            XCTAssertEqual(denials[0].route, "/xrpc/app.bsky.actor.getPreferences")
            XCTAssertEqual(
                denials[0].needed,
                "rpc:app.bsky.actor.getPreferences?aud=did:web:api.bsky.app%23bsky_appview"
            )
            XCTAssertEqual(denials[1].level, .info)
            XCTAssertEqual(denials[1].route, "/xrpc/app.bsky.actor.putPreferences")
            XCTAssertEqual(
                denials[1].needed,
                "rpc:app.bsky.actor.putPreferences?aud=did:web:api.bsky.app%23bsky_appview"
            )
        }
    }

    func testExactRPCScopeGrantsOnlyMatchingMethodAndAudience() async throws {
        try await withPreferencesStore { store in
            let getOnlyApp = self.makeApp(
                authorizer: PreferencesAuthorizer(
                    result: .success(.accountOAuthForTesting(
                        subject: Self.did,
                        scopes: ["atproto", "rpc:app.bsky.actor.getPreferences?aud=\(Self.appViewAud)"]
                    ))
                ),
                store: store
            )
            try await getOnlyApp.test(.live) { client in
                try await client.execute(
                    uri: "/xrpc/app.bsky.actor.getPreferences",
                    method: .get
                ) { response in
                    XCTAssertEqual(response.status, .ok)
                    XCTAssertEqual(self.bodyString(response), #"{"preferences":[]}"#)
                }
                try await client.execute(
                    uri: "/xrpc/app.bsky.actor.putPreferences",
                    method: .post,
                    headers: self.jsonHeaders(),
                    body: ByteBuffer(string: #"{"preferences":[]}"#)
                ) { response in
                    self.assertError(response, status: .unauthorized, code: "Unauthorized")
                }
            }

            let putOnlyApp = self.makeApp(
                authorizer: PreferencesAuthorizer(
                    result: .success(.accountOAuthForTesting(
                        subject: Self.did,
                        scopes: ["atproto", "rpc:app.bsky.actor.putPreferences?aud=\(Self.appViewAud)"]
                    ))
                ),
                store: store
            )
            try await putOnlyApp.test(.live) { client in
                try await client.execute(
                    uri: "/xrpc/app.bsky.actor.putPreferences",
                    method: .post,
                    headers: self.jsonHeaders(),
                    body: ByteBuffer(string: #"{"preferences":[]}"#)
                ) { response in
                    XCTAssertEqual(response.status, .ok)
                }
                try await client.execute(
                    uri: "/xrpc/app.bsky.actor.getPreferences",
                    method: .get
                ) { response in
                    self.assertError(response, status: .unauthorized, code: "Unauthorized")
                }
            }

            // A token scoped to the PDS DID rather than the configured AppView
            // must not match: upstream `computeProxyTo` uses `bskyAppView.did#bsky_appview`.
            let pdsAudApp = self.makeApp(
                authorizer: PreferencesAuthorizer(
                    result: .success(.accountOAuthForTesting(
                        subject: Self.did,
                        scopes: ["atproto", "rpc:app.bsky.actor.getPreferences?aud=\(Self.pdsAud)"]
                    ))
                ),
                store: store
            )
            try await pdsAudApp.test(.live) { client in
                try await client.execute(
                    uri: "/xrpc/app.bsky.actor.getPreferences",
                    method: .get
                ) { response in
                    self.assertError(response, status: .unauthorized, code: "Unauthorized")
                }
            }

            let wrongAudApp = self.makeApp(
                authorizer: PreferencesAuthorizer(
                    result: .success(.accountOAuthForTesting(
                        subject: Self.did,
                        scopes: ["atproto", "rpc:app.bsky.actor.getPreferences?aud=did:web:other.example.com#bsky_appview"]
                    ))
                ),
                store: store
            )
            try await wrongAudApp.test(.live) { client in
                try await client.execute(
                    uri: "/xrpc/app.bsky.actor.getPreferences",
                    method: .get
                ) { response in
                    self.assertError(response, status: .unauthorized, code: "Unauthorized")
                }
            }

            let wildcardAudApp = self.makeApp(
                authorizer: PreferencesAuthorizer(
                    result: .success(.accountOAuthForTesting(
                        subject: Self.did,
                        scopes: ["atproto", "rpc:app.bsky.actor.getPreferences?aud=*"]
                    ))
                ),
                store: store
            )
            try await wildcardAudApp.test(.live) { client in
                try await client.execute(
                    uri: "/xrpc/app.bsky.actor.getPreferences",
                    method: .get
                ) { response in
                    XCTAssertEqual(response.status, .ok)
                }
            }
        }
    }

    func testConfiguredAppViewAudienceAndProxyHeaderHandling() async throws {
        try await withPreferencesStore { store in
            let customDID = "did:web:custom.appview.example"
            let customFragment = "custom_appview"
            let customAud = "\(customDID)#\(customFragment)"

            let customAllowedApp = self.makeApp(
                authorizer: PreferencesAuthorizer(
                    result: .success(.accountOAuthForTesting(
                        subject: Self.did,
                        scopes: [
                            "atproto",
                            "rpc:app.bsky.actor.getPreferences?aud=\(customAud)",
                            "rpc:app.bsky.actor.putPreferences?aud=\(customAud)",
                        ]
                    ))
                ),
                store: store,
                appViewDID: customDID,
                appViewServiceFragment: customFragment
            )
            try await customAllowedApp.test(.live) { client in
                try await client.execute(
                    uri: "/xrpc/app.bsky.actor.getPreferences",
                    method: .get
                ) { response in
                    XCTAssertEqual(response.status, .ok)
                }
                var matchingProxyHeaders = self.jsonHeaders()
                matchingProxyHeaders[HTTPField.Name("atproto-proxy")!] = customAud
                try await client.execute(
                    uri: "/xrpc/app.bsky.actor.putPreferences",
                    method: .post,
                    headers: matchingProxyHeaders,
                    body: ByteBuffer(string: #"{"preferences":[]}"#)
                ) { response in
                    XCTAssertEqual(response.status, .ok)
                }
            }

            let customDeniedDefaultAudApp = self.makeApp(
                authorizer: PreferencesAuthorizer(
                    result: .success(.accountOAuthForTesting(
                        subject: Self.did,
                        scopes: ["atproto", "rpc:app.bsky.actor.getPreferences?aud=\(Self.appViewAud)"]
                    ))
                ),
                store: store,
                appViewDID: customDID,
                appViewServiceFragment: customFragment
            )
            try await customDeniedDefaultAudApp.test(.live) { client in
                try await client.execute(
                    uri: "/xrpc/app.bsky.actor.getPreferences",
                    method: .get
                ) { response in
                    self.assertError(response, status: .unauthorized, code: "Unauthorized")
                }
            }

            let authorizer = PreferencesAuthorizer(
                result: .success(.accountOAuthForTesting(
                    subject: Self.did,
                    scopes: ["atproto", "rpc:app.bsky.actor.getPreferences?aud=did:web:other.example#bsky_appview"]
                ))
            )
            let defaultApp = self.makeApp(authorizer: authorizer, store: store)
            try await defaultApp.test(.live) { client in
                // Non-matching `atproto-proxy` must be rejected with 400 before
                // hitting the authorizer: Swan never proxies preferences and
                // must not serve local Bluesky preferences under another
                // service's audience.
                var otherProxy: HTTPFields = [:]
                otherProxy[HTTPField.Name("atproto-proxy")!] = "did:web:other.example#bsky_appview"
                try await client.execute(
                    uri: "/xrpc/app.bsky.actor.getPreferences",
                    method: .get,
                    headers: otherProxy
                ) { response in
                    self.assertError(response, status: .badRequest, code: "InvalidRequest")
                }

                // Malformed `atproto-proxy` is 400 before authorization.
                var malformedProxy = self.jsonHeaders()
                malformedProxy[HTTPField.Name("atproto-proxy")!] = "not-a-did"
                try await client.execute(
                    uri: "/xrpc/app.bsky.actor.putPreferences",
                    method: .post,
                    headers: malformedProxy,
                    body: ByteBuffer(string: #"{"preferences":[]}"#)
                ) { response in
                    self.assertError(response, status: .badRequest, code: "InvalidRequest")
                }

                // Duplicate `atproto-proxy` headers are 400 before authorization.
                var duplicateProxy: HTTPFields = [:]
                duplicateProxy.append(
                    HTTPField(name: HTTPField.Name("atproto-proxy")!, value: Self.appViewAud)
                )
                duplicateProxy.append(
                    HTTPField(name: HTTPField.Name("atproto-proxy")!, value: "did:web:other.example#bsky_appview")
                )
                try await client.execute(
                    uri: "/xrpc/app.bsky.actor.getPreferences",
                    method: .get,
                    headers: duplicateProxy
                ) { response in
                    self.assertError(response, status: .badRequest, code: "InvalidRequest")
                }
            }
            let calls = await authorizer.callCount()
            XCTAssertEqual(calls, 0)
        }
    }

    func testLegacySessionEnforcesRPCScope() async throws {
        try await withPreferencesStore { store in
            let logCapture = PreferencesScopeLogCapture()
            let deniedApp = self.makeApp(
                authorizer: PreferencesAuthorizer(
                    result: .success(
                        .accountLegacySession(
                            subject: Self.did,
                            permissions: SwanScopePermissions(
                                rawScopes: ["atproto"],
                                subject: Self.did
                            )
                        )
                    )
                ),
                store: store,
                logger: logCapture.makeLogger(label: "SwanActorPreferencesXRPCTests.legacy-denied")
            )
            try await deniedApp.test(.live) { client in
                try await client.execute(
                    uri: "/xrpc/app.bsky.actor.getPreferences",
                    method: .get
                ) { response in
                    self.assertError(response, status: .unauthorized, code: "Unauthorized")
                }
                try await client.execute(
                    uri: "/xrpc/app.bsky.actor.putPreferences",
                    method: .post,
                    headers: self.jsonHeaders(),
                    body: ByteBuffer(string: #"{"preferences":[]}"#)
                ) { response in
                    self.assertError(response, status: .unauthorized, code: "Unauthorized")
                }
            }
            let denials = logCapture.scopeDeniedEntries()
            XCTAssertEqual(denials.count, 2)
            XCTAssertEqual(denials[0].route, "/xrpc/app.bsky.actor.getPreferences")
            XCTAssertEqual(denials[1].route, "/xrpc/app.bsky.actor.putPreferences")

            let allowedApp = self.makeApp(
                authorizer: PreferencesAuthorizer(
                    result: .success(
                        .accountLegacySession(
                            subject: Self.did,
                            permissions: SwanScopePermissions(
                                rawScopes: ["atproto", "transition:generic"],
                                subject: Self.did
                            )
                        )
                    )
                ),
                store: store
            )
            try await allowedApp.test(.live) { client in
                try await client.execute(
                    uri: "/xrpc/app.bsky.actor.putPreferences",
                    method: .post,
                    headers: self.jsonHeaders(),
                    body: ByteBuffer(string: #"{"preferences":[]}"#)
                ) { response in
                    XCTAssertEqual(response.status, .ok)
                }
                try await client.execute(
                    uri: "/xrpc/app.bsky.actor.getPreferences",
                    method: .get
                ) { response in
                    XCTAssertEqual(response.status, .ok)
                }
            }
        }
    }

    // MARK: Helpers

    private func packageRoot() -> URL {
        URL(filePath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
    }

    private func withPreferencesStore(
        _ body: (SQLiteControlDatabase) async throws -> Void
    ) async throws {
        let root = FileManager.default.temporaryDirectory
            .appending(path: "SwanActorPreferences-\(UUID().uuidString)")
        try FileManager.default.createDirectory(
            at: root,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try await SQLiteControlDatabase(dataDirectory: root)
        do {
            try await seedAccount(Self.did, handle: "preferences-a.example.com", in: store)
            try await seedAccount(Self.otherDID, handle: "preferences-b.example.com", in: store)
            try await body(store)
            try await store.close()
        } catch {
            try? await store.close()
            throw error
        }
    }

    private func seedAccount(
        _ did: String,
        handle: String,
        in store: SQLiteControlDatabase
    ) async throws {
        _ = try await store.createAccount(
            AccountControlRegistration(
                did: did,
                canonicalHandle: handle,
                passwordVerifier:
                    "$argon2id$v=19$m=65536,t=2,p=1$abcdefghijklmnopqrstuv$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ",
                signingKey: .init(purpose: .signing, generation: 1),
                rotationKey: .init(purpose: .rotation, generation: 1),
                createdAt: Date(timeIntervalSince1970: 1_750_000_000)
            )
        )
    }

    private func makeApp(
        authorizer: PreferencesAuthorizer,
        store: any ActorPreferencesStore,
        appViewDID: String = SwanActorPreferencesXRPCTests.appViewDID,
        appViewServiceFragment: String = SwanActorPreferencesXRPCTests.appViewServiceFragment,
        logger: Logger = Logger(label: "SwanActorPreferencesXRPCTests")
    ) -> some ApplicationProtocol {
        let router = Router(context: SwanHTTPRequestContext.self)
        registerSwanActorPreferencesXRPC(
            on: router,
            authorizer: authorizer,
            store: store,
            appViewDID: appViewDID,
            appViewServiceFragment: appViewServiceFragment
        )
        return Application(
            router: router,
            configuration: .init(
                address: .hostname("127.0.0.1", port: 0),
                serverName: "swan-actor-preferences-tests"
            ),
            logger: logger
        )
    }

    private func jsonHeaders() -> HTTPFields {
        [.contentType: "application/json"]
    }

    private func bodyString(_ response: TestResponse) -> String {
        String(decoding: response.body.readableBytesView, as: UTF8.self)
    }

    private func assertError(
        _ response: TestResponse,
        status: HTTPResponse.Status,
        code: String,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertEqual(response.status, status, file: file, line: line)
        XCTAssertEqual(response.headers[.contentType], "application/json", file: file, line: line)
        XCTAssertEqual(response.headers[.cacheControl], "no-store", file: file, line: line)
        let actual = try? Self.errorCode(response.body)
        XCTAssertEqual(actual, code, file: file, line: line)
    }

    private static func errorCode(_ body: ByteBuffer) throws -> String {
        let object = try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(buffer: body)) as? [String: Any]
        )
        XCTAssertEqual(Set(object.keys), ["error"])
        return try XCTUnwrap(object["error"] as? String)
    }
}

private actor ParkingActorPreferencesStore: ActorPreferencesStore {
    private let delegate: any ActorPreferencesStore
    private var writeParked = false
    private var parkedWaiters: [CheckedContinuation<Void, Never>] = []
    private var releaseContinuation: CheckedContinuation<Void, Never>?

    init(delegate: any ActorPreferencesStore) {
        self.delegate = delegate
    }

    func actorPreferences(did: String) async throws -> Data? {
        try await delegate.actorPreferences(did: did)
    }

    func setActorPreferences(did: String, json: Data) async throws {
        writeParked = true
        let waiters = parkedWaiters
        parkedWaiters.removeAll()
        waiters.forEach { $0.resume() }
        await withCheckedContinuation { releaseContinuation = $0 }
        try await delegate.setActorPreferences(did: did, json: json)
    }

    func waitUntilWriteParked() async {
        if writeParked { return }
        await withCheckedContinuation { parkedWaiters.append($0) }
    }

    func releaseWrite() {
        releaseContinuation?.resume()
        releaseContinuation = nil
    }
}

private actor PreferencesAuthorizer: SwanActorPreferencesResourceAuthorizing {
    private let result: Result<AuthorizationContext, SwanResourceAuthorizationFailure>
    private var invocations = 0

    init(result: Result<AuthorizationContext, SwanResourceAuthorizationFailure>) {
        self.result = result
    }

    func authorizeActorPreferences(
        request _: Request,
        method _: String,
        fixedPath _: String,
        now _: Date
    ) async throws -> AuthorizationContext {
        invocations += 1
        return try result.get()
    }

    func issueActorPreferencesNonce(now _: Date) async -> String {
        "test-nonce"
    }

    func callCount() -> Int {
        invocations
    }
}

private final class PreferencesScopeLogCapture: @unchecked Sendable {
    struct Entry: Sendable, Equatable {
        let level: Logger.Level
        let message: String
        let route: String?
        let needed: String?
    }

    private let lock = NSLock()
    private var entries: [Entry] = []

    func record(_ entry: Entry) {
        lock.lock()
        defer { lock.unlock() }
        entries.append(entry)
    }

    func scopeDeniedEntries() -> [Entry] {
        lock.lock()
        defer { lock.unlock() }
        return entries.filter { $0.message == "scope denied" }
    }

    func makeLogger(label: String) -> Logger {
        Logger(label: label) { _ in
            Handler(capture: self)
        }
    }

    private struct Handler: LogHandler {
        let capture: PreferencesScopeLogCapture
        var metadata: Logger.Metadata = [:]
        var logLevel: Logger.Level = .trace

        subscript(metadataKey key: String) -> Logger.Metadata.Value? {
            get { metadata[key] }
            set { metadata[key] = newValue }
        }

        func log(event: LogEvent) {
            let merged = self.metadata.merging(event.metadata ?? [:]) { _, new in new }
            capture.record(.init(
                level: event.level,
                message: event.message.description,
                route: merged["route"]?.description,
                needed: merged["needed"]?.description
            ))
        }
    }
}
