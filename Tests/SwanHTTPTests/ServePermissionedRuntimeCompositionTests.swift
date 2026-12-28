import Crypto
import Foundation
import Hummingbird
import HummingbirdTesting
import HTTPTypes
import Logging
import NIOCore
import Petrel
import PetrelCrypto
import SQLiteNIO
import XCTest
@testable import SwanAccounts
@testable import SwanCore
@testable import SwanHTTP
@testable import SwanOAuth
import SwanSQLite
import SwanSpaces
import SwanSpacesWire
import SwanStorage
@testable import swan

final class ServePermissionedRuntimeCompositionTests: XCTestCase, @unchecked Sendable {
    private let localDID = "did:plc:abcdefghijklmnopqrstuvwx"
    private let remoteDID = "did:plc:bcdefghijklmnopqrstuvwxy"
    private let managingAudience = "did:web:configured-managing.example"

    /// The order is deliberate: creation rows establish only the durable facts
    /// consumed by later rows, and destructive rows run last. Set equality
    /// below ensures this execution order cannot omit or invent a profile NSID.
    private enum SemanticInvariant: Sendable {
        case jsonKey(String)
        case jsonString(String, String)
        case jsonNonEmptyString(String)
        case jsonArray(String, minimumCount: Int)
        case jsonArrayContains(String, field: String, value: String)
        case jsonNestedString(String, String, String)
        case jsonBoolean(String, Bool)
        case jsonEmptyObject
        case jsonAccess(read: Bool, write: Bool)
        case emptyBody
        case blob(Data)
        case star
    }

    private struct SemanticCase: Sendable {
        let nsid: String
        let method: HTTPRequest.Method
        let uri: String
        let body: String?
        let authorization: SemanticAuthorization
        let invariant: SemanticInvariant
    }

    private enum SemanticAuthorization: Sendable {
        case oauth
        case credential
        case delegation
        case notifyRepoUpdate
        case notifyCredentialsRevoked
        case checkAccess
    }

    func testExactServeCompositionRetainsConfigurationAndInstallsAllRoutes() async throws {
        let fixture = try await Fixture.make(localDID: localDID)
        defer { fixture.cleanup() }
        do {
            let remoteKey = P256.Signing.PrivateKey()
            let notification = try makeNotificationRuntime(
                root: fixture.root,
                issuer: remoteDID,
                key: remoteKey.publicKey
            )
            let composition = try await ServePermissionedRuntime.compose(
                local: fixture.localRuntime,
                notification: notification
            )

            XCTAssertEqual(
                composition.managedSpaceCheckAccessConfiguration?.managingServiceAudience,
                managingAudience
            )

            let server = composition.makeServer(
                profile: try ProtocolProfile.load(
                    from: packageRoot().appending(
                        path: "Profiles/permissioned-data-0016-2026-11-12.json"
                    )
                ),
                configuration: .init(
                    host: "127.0.0.1",
                    port: 3_000,
                    publicURL: URL(string: "https://swan.example")!
                ),
                oauthRuntime: fixture.oauthRuntime,
                directory: fixture.directory,
                accountControlStore: fixture.control
            )

            XCTAssertNotNil(server.authenticatedGetSpace)
            XCTAssertNotNil(server.authenticatedSpaceRecords)
            XCTAssertNotNil(server.authenticatedSpaceList)
            XCTAssertNotNil(server.authenticatedSimpleSpaceLifecycle)
            XCTAssertNotNil(server.authenticatedSpaceCredentialExchange)
            XCTAssertNotNil(server.authenticatedSpaceDelegationMinting)
            XCTAssertNotNil(server.authenticatedSpaceRepositorySync)
            XCTAssertNotNil(server.authenticatedSpaceBlobs)
            XCTAssertNotNil(server.authenticatedSpaceNotifications)
            XCTAssertNotNil(server.managedSpaceCheckAccess)
            XCTAssertNotNil(server.publicRepositoryReadDirectory)

            let app = server.buildApplication(
                logger: Logger(label: "ServePermissionedRuntimeCompositionTests")
            )
            try await app.test(.router) { client in
                for path in [
                    "/xrpc/com.atproto.repo.describeRepo",
                    "/xrpc/com.atproto.repo.getRecord",
                    "/xrpc/com.atproto.repo.listRecords",
                    // A read, installed by the read directory. It used to sit
                    // in the deferred list below because it was registered
                    // from the mutation block, which meant this composition —
                    // public reads on, public writes off — served no blobs.
                    "/xrpc/com.atproto.sync.getBlob",
                    "/xrpc/com.atproto.sync.getLatestCommit",
                    // Declared by no public profile, and still installed by
                    // the read directory in the production composition.
                    "/xrpc/com.atproto.sync.getRecord",
                    "/xrpc/com.atproto.sync.getRepo",
                    "/xrpc/com.atproto.sync.getRepoStatus",
                ] {
                    try await client.execute(uri: path, method: .get) { response in
                        XCTAssertEqual(response.status, .badRequest, path)
                        XCTAssertNotEqual(response.status, .serviceUnavailable, path)
                    }
                }
                for (path, method): (String, HTTPRequest.Method) in [
                    ("/xrpc/com.atproto.repo.createRecord", .post),
                    ("/xrpc/com.atproto.repo.uploadBlob", .post),
                ] {
                    try await client.execute(uri: path, method: method) { response in
                        XCTAssertEqual(response.status, .serviceUnavailable, path)
                    }
                }
            }
            try await fixture.close()
        } catch {
            try? await fixture.close()
            throw error
        }
    }

    func testActiveProfileExecutesExactSemanticMatrixAndRejectsInvalidAndWrongMethods() async throws {
        let fixture = try await Fixture.make(localDID: localDID, installSemanticState: true)
        defer { fixture.cleanup() }
        do {
            let notification = try makeNotificationRuntime(
                root: fixture.root,
                issuer: localDID,
                key: fixture.localKey.publicKey
            )
            let composition = try await ServePermissionedRuntime.compose(
                local: fixture.localRuntime,
                notification: notification
            )
            let profile = try ProtocolProfile.load(
                from: packageRoot().appending(
                    path: "Profiles/permissioned-data-0016-2026-11-12.json"
                )
            )
            let server = composition.makeServer(
                profile: profile,
                configuration: .init(
                    host: "127.0.0.1",
                    port: 3_000,
                    publicURL: URL(string: "https://swan.example")!
                ),
                oauthRuntime: fixture.oauthRuntime,
                directory: fixture.directory,
                accountControlStore: fixture.control
            )
            let space = try XCTUnwrap(fixture.semanticSpace)
            let lifecycle = try XCTUnwrap(fixture.lifecycleSpace)
            let blobPayload = try XCTUnwrap(fixture.blobPayload)
            let blobCID = try XCTUnwrap(fixture.blobCID)
            let encodedSpace = percentEncode(space.rawValue)
            let encodedLifecycle = percentEncode(lifecycle.rawValue)
            let recordPrefix = "{\"space\":\"\(space.rawValue)\",\"repo\":\"\(localDID)\",\"collection\":\"app.bsky.feed.post\""
            let credential = try PermissionedDataJWT.createSpaceCredential(
                issuer: localDID,
                space: space,
                key: fixture.localKey,
                confirmationKeyID: SpaceCredentialSignatureTestSupport.keyID
            )
            let credentialJTI = try PermissionedDataJWT.inspectSpaceCredential(credential).claims.jti
            let exchangeDelegation = try PermissionedDataJWT.createDelegationToken(
                issuer: localDID,
                audience: "\(space.authority)#atproto_pds",
                space: space,
                key: fixture.localKey
            )
            let credentialExchangeBody = String(
                decoding: try JSONSerialization.data(withJSONObject: [
                    "space": space.rawValue,
                    "credentialKey": try SpaceCredentialSignatureTestSupport.keyID,
                    "delegationToken": exchangeDelegation,
                ], options: [.sortedKeys]),
                as: UTF8.self
            )
            let cases: [SemanticCase] = [
                .init(nsid: "com.atproto.space.createSpace", method: .post, uri: "/xrpc/com.atproto.space.createSpace", body: "{\"spaceType\":\"app.bsky.bookmarks\",\"skey\":\"\(lifecycle.skey)\",\"policy\":{\"$type\":\"com.atproto.memberspace.policy\",\"publicRead\":true,\"publicWrite\":true}}", authorization: .oauth, invariant: .jsonString("space", lifecycle.rawValue)),
                .init(nsid: "com.atproto.space.updateSpace", method: .post, uri: "/xrpc/com.atproto.space.updateSpace", body: "{\"space\":\"\(lifecycle.rawValue)\",\"policy\":{\"$type\":\"com.atproto.memberspace.policy\",\"publicRead\":true}}", authorization: .oauth, invariant: .emptyBody),
                .init(nsid: "com.atproto.memberspace.putMembers", method: .post, uri: "/xrpc/com.atproto.memberspace.putMembers", body: "{\"space\":\"\(lifecycle.rawValue)\",\"members\":[{\"did\":\"\(remoteDID)\",\"read\":true,\"write\":true}]}", authorization: .oauth, invariant: .emptyBody),
                .init(nsid: "com.atproto.memberspace.listMembers", method: .get, uri: "/xrpc/com.atproto.memberspace.listMembers?space=\(encodedLifecycle)", body: nil, authorization: .oauth, invariant: .jsonArrayContains("members", field: "did", value: remoteDID)),
                .init(nsid: "com.atproto.space.getSpace", method: .get, uri: "/xrpc/com.atproto.space.getSpace?space=\(encodedSpace)", body: nil, authorization: .oauth, invariant: .jsonString("space", space.rawValue)),
                .init(nsid: "com.atproto.space.listSpaces", method: .get, uri: "/xrpc/com.atproto.space.listSpaces", body: nil, authorization: .oauth, invariant: .jsonArrayContains("spaces", field: "space", value: lifecycle.rawValue)),
                .init(nsid: "com.atproto.space.getDelegationToken", method: .get, uri: "/xrpc/com.atproto.space.getDelegationToken?space=\(encodedSpace)", body: nil, authorization: .oauth, invariant: .jsonNonEmptyString("token")),
                .init(nsid: "com.atproto.space.authorizeSpaceSync", method: .post, uri: "/xrpc/com.atproto.space.authorizeSpaceSync", body: credentialExchangeBody, authorization: .delegation, invariant: .jsonNonEmptyString("credential")),
                .init(nsid: "com.atproto.space.createRecord", method: .post, uri: "/xrpc/com.atproto.space.createRecord", body: recordPrefix + ",\"rkey\":\"matrix-created\",\"record\":{\"$type\":\"app.bsky.feed.post\",\"text\":\"matrix-create\"}}", authorization: .oauth, invariant: .jsonNonEmptyString("cid")),
                .init(nsid: "com.atproto.space.putRecord", method: .post, uri: "/xrpc/com.atproto.space.putRecord", body: recordPrefix + ",\"rkey\":\"seed\",\"record\":{\"$type\":\"app.bsky.feed.post\",\"text\":\"matrix-put\"}}", authorization: .oauth, invariant: .jsonNonEmptyString("cid")),
                .init(nsid: "com.atproto.space.applyWrites", method: .post, uri: "/xrpc/com.atproto.space.applyWrites", body: "{\"space\":\"\(space.rawValue)\",\"repo\":\"\(localDID)\",\"writes\":[{\"$type\":\"com.atproto.space.applyWrites#create\",\"collection\":\"app.bsky.feed.post\",\"rkey\":\"matrix-batch\",\"value\":{\"$type\":\"app.bsky.feed.post\",\"text\":\"matrix-batch\"}}]}", authorization: .oauth, invariant: .jsonArrayContains("results", field: "uri", value: "\(space.rawValue)/\(localDID)/app.bsky.feed.post/matrix-batch")),
                .init(nsid: "com.atproto.space.getRecord", method: .get, uri: "/xrpc/com.atproto.space.getRecord?space=\(encodedSpace)&repo=\(localDID)&collection=app.bsky.feed.post&rkey=seed", body: nil, authorization: .oauth, invariant: .jsonNestedString("value", "text", "matrix-put")),
                .init(nsid: "com.atproto.space.listRecords", method: .get, uri: "/xrpc/com.atproto.space.listRecords?space=\(encodedSpace)&repo=\(localDID)&collection=app.bsky.feed.post", body: nil, authorization: .oauth, invariant: .jsonArrayContains("records", field: "rkey", value: "matrix-created")),
                .init(nsid: "com.atproto.space.listBlobs", method: .get, uri: "/xrpc/com.atproto.space.listBlobs?space=\(encodedSpace)&repo=\(localDID)", body: nil, authorization: .oauth, invariant: .jsonKey("cids")),
                .init(nsid: "com.atproto.space.getLatestCommit", method: .get, uri: "/xrpc/com.atproto.space.getLatestCommit?space=\(encodedSpace)&repo=\(localDID)", body: nil, authorization: .oauth, invariant: .jsonKey("commit")),
                .init(nsid: "com.atproto.space.listRepoOps", method: .get, uri: "/xrpc/com.atproto.space.listRepoOps?space=\(encodedSpace)&repo=\(localDID)&excludeValues=true", body: nil, authorization: .oauth, invariant: .jsonArray("ops", minimumCount: 1)),
                .init(nsid: "com.atproto.space.getRepo", method: .get, uri: "/xrpc/com.atproto.space.getRepo?space=\(encodedSpace)&repo=\(localDID)", body: nil, authorization: .oauth, invariant: .star),
                .init(nsid: "com.atproto.space.getBlob", method: .get, uri: "/xrpc/com.atproto.space.getBlob?space=\(encodedSpace)&repo=\(localDID)&cid=\(blobCID)", body: nil, authorization: .oauth, invariant: .blob(blobPayload)),
                .init(nsid: "com.atproto.space.notifyRepoUpdate", method: .post, uri: "/xrpc/com.atproto.space.notifyRepoUpdate", body: "{\"space\":\"\(space.rawValue)\",\"repo\":\"\(localDID)\",\"repoRev\":\"222222222222z\",\"data\":{\"$bytes\":\"\(Data(repeating: 0x31, count: 32).base64EncodedString())\"}}", authorization: .notifyRepoUpdate, invariant: .emptyBody),
                .init(nsid: "com.atproto.space.listWriters", method: .get, uri: "/xrpc/com.atproto.space.listWriters?space=\(encodedSpace)", body: nil, authorization: .credential, invariant: .jsonArrayContains("repos", field: "repo", value: localDID)),
                .init(nsid: ComAtprotoManagedspaceCheckAccess.typeIdentifier, method: .get, uri: "/xrpc/\(ComAtprotoManagedspaceCheckAccess.typeIdentifier)?space=\(encodedSpace)&repo=\(remoteDID)", body: nil, authorization: .checkAccess, invariant: .jsonAccess(read: false, write: false)),
                .init(nsid: "com.atproto.space.deleteRecord", method: .post, uri: "/xrpc/com.atproto.space.deleteRecord", body: recordPrefix + ",\"rkey\":\"delete-me\"}", authorization: .oauth, invariant: .jsonEmptyObject),
                .init(nsid: "com.atproto.memberspace.removeMembers", method: .post, uri: "/xrpc/com.atproto.memberspace.removeMembers", body: "{\"space\":\"\(lifecycle.rawValue)\",\"dids\":[\"\(remoteDID)\"]}", authorization: .oauth, invariant: .emptyBody),
                .init(nsid: "com.atproto.space.removeWriter", method: .post, uri: "/xrpc/com.atproto.space.removeWriter", body: "{\"space\":\"\(lifecycle.rawValue)\",\"repo\":\"\(remoteDID)\"}", authorization: .oauth, invariant: .emptyBody),
                .init(nsid: "com.atproto.space.deleteSpace", method: .post, uri: "/xrpc/com.atproto.space.deleteSpace", body: "{\"space\":\"\(lifecycle.rawValue)\"}", authorization: .oauth, invariant: .emptyBody),
                // Last: it revokes the matrix credential, checked after the loop.
                .init(nsid: "com.atproto.space.notifyCredentialsRevoked", method: .post, uri: "/xrpc/com.atproto.space.notifyCredentialsRevoked", body: "{\"space\":\"\(space.rawValue)\",\"credentials\":[\"\(credentialJTI)\"]}", authorization: .notifyCredentialsRevoked, invariant: .emptyBody),
            ]

            let profileSet = Set(profile.endpoints)
            let generatedSet = Set(PermissionedData0016.methods.map(\.nsid))
            let matrixSet = Set(cases.map(\.nsid))
            // Served profile methods outside this JSON matrix: their bodies or
            // responses are STAR archives, covered by their own tests. Here
            // they are checked to be live (not a 503 gate), method-correct and
            // refusing an unauthenticated caller.
            let servedOutsideMatrix: Set<String> = [
                "com.atproto.space.clearRecords",
                "com.atproto.space.exportSpaceMeta",
                "com.atproto.space.importRepo",
                "com.atproto.space.importSpaceMeta",
            ]
            let outboundCallbacks: Set<String> = [
                ComAtprotoSpaceConfirmRegistration.typeIdentifier,
                ComAtprotoSpaceNotifySpaceUpdate.typeIdentifier,
            ]
            XCTAssertEqual(profile.endpoints.count, 32)
            XCTAssertEqual(PermissionedData0016.methods.count, 32)
            XCTAssertEqual(cases.count, 26)
            XCTAssertEqual(profileSet, generatedSet)
            XCTAssertEqual(profileSet, matrixSet.union(servedOutsideMatrix).union(outboundCallbacks))
            XCTAssertTrue(matrixSet.isDisjoint(with: servedOutsideMatrix))
            XCTAssertTrue(matrixSet.isDisjoint(with: outboundCallbacks))
            XCTAssertEqual(matrixSet.count, cases.count, "matrix contains a duplicate NSID")

            let app = server.buildApplication(
                logger: Logger(label: "ServePermissionedRuntimeCompositionTests.semantic")
            )
            let tokenCapture = SemanticTokenCapture()
            try await app.test(.router) { client in
                for (index, testCase) in cases.enumerated() {
                    let path = "/xrpc/\(testCase.nsid)"
                    let headers = try self.semanticHeaders(
                        testCase.authorization,
                        fixture: fixture,
                        space: space,
                        path: path,
                        method: testCase.method,
                        jti: "matrix-valid-\(index)",
                        credential: credential,
                        hasBody: testCase.body != nil
                    )
                    try await client.execute(
                        uri: testCase.uri,
                        method: testCase.method,
                        headers: headers,
                        body: testCase.body.map(ByteBuffer.init(string:))
                    ) { response in
                        if response.status != .ok {
                            print(">>> FAILED NSID \(testCase.nsid) status=\(response.status) body=\(String(decoding: response.body.readableBytesView, as: UTF8.self))")
                        }
                        XCTAssertEqual(response.status, .ok, testCase.nsid)
                        let recovery = try self.verifySemanticMAC(
                            response,
                            requestHeaders: headers,
                            fixture: fixture,
                            space: space,
                            path: path
                        )
                        try self.assertSemanticInvariant(
                            testCase.invariant,
                            response: response,
                            nsid: testCase.nsid
                        )
                        if testCase.nsid == ComAtprotoSpaceGetDelegationToken.typeIdentifier {
                            await tokenCapture.setDelegation(
                                try XCTUnwrap(self.jsonObject(response.body)["token"] as? String)
                            )
                        } else if testCase.nsid == ComAtprotoSpaceAuthorizeSpaceSync.typeIdentifier {
                            await tokenCapture.setCredential(
                                try XCTUnwrap(self.jsonObject(response.body)["credential"] as? String)
                            )
                        } else if testCase.nsid == ComAtprotoSpaceGetLatestCommit.typeIdentifier {
                            let commit = try XCTUnwrap(
                                self.jsonObject(response.body)["commit"] as? [String: Any]
                            )
                            await tokenCapture.setLatestRevision(
                                try XCTUnwrap(commit["rev"] as? String)
                            )
                        } else if testCase.nsid == ComAtprotoSpaceListRepoOps.typeIdentifier {
                            let ops = try XCTUnwrap(
                                self.jsonObject(response.body)["ops"] as? [[String: Any]]
                            )
                            await tokenCapture.setOplogRevisions(
                                try ops.map { try XCTUnwrap($0["rev"] as? String) }
                            )
                        } else if testCase.nsid == ComAtprotoSpaceGetRepo.typeIdentifier {
                            await tokenCapture.setRecoverySTAR(try XCTUnwrap(recovery))
                        }
                    }

                    let invalid = self.semanticInvalidRequest(for: testCase)
                    let invalidHeaders = try self.semanticHeaders(
                        testCase.authorization,
                        fixture: fixture,
                        space: space,
                        path: path,
                        method: testCase.method,
                        jti: "matrix-invalid-\(index)",
                        credential: credential,
                        hasBody: invalid.body != nil
                    )
                    try await client.execute(
                        uri: invalid.uri,
                        method: testCase.method,
                        headers: invalidHeaders,
                        body: invalid.body.map(ByteBuffer.init(string:))
                    ) { response in
                        XCTAssertEqual(response.status, invalid.status, testCase.nsid)
                        XCTAssertEqual(try self.errorCode(response.body), invalid.code, testCase.nsid)
                        self.assertSemanticSecretsAbsent(
                            response.body,
                            nsid: testCase.nsid,
                            sensitiveMaterial: self.semanticSensitiveMaterial(
                                headers: invalidHeaders,
                                fixture: fixture,
                                credential: credential
                            )
                        )
                    }

                    let wrongMethod: HTTPRequest.Method = testCase.method == .get ? .post : .get
                    let wrongHeaders = try self.semanticHeaders(
                        testCase.authorization,
                        fixture: fixture,
                        space: space,
                        path: path,
                        method: wrongMethod,
                        jti: "matrix-wrong-method-\(index)",
                        credential: credential,
                        hasBody: false
                    )
                    try await client.execute(
                        uri: path,
                        method: wrongMethod,
                        headers: wrongHeaders
                    ) { response in
                        XCTAssertEqual(response.status, .notFound, testCase.nsid)
                        XCTAssertEqual(
                            try self.errorCode(response.body),
                            "permissioned_endpoint_unavailable",
                            testCase.nsid
                        )
                        self.assertSemanticSecretsAbsent(
                            response.body,
                            nsid: testCase.nsid,
                            sensitiveMaterial: self.semanticSensitiveMaterial(
                                headers: wrongHeaders,
                                fixture: fixture,
                                credential: credential
                            )
                        )
                    }
                }
                for nsid in servedOutsideMatrix.sorted() {
                    let isQuery = PermissionedData0016.methods.first { $0.nsid == nsid }?.kind == .query
                    let live: String
                    var liveHeaders = HTTPFields()
                    switch nsid {
                    case "com.atproto.space.exportSpaceMeta":
                        live = "/xrpc/\(nsid)?space=\(encodedSpace)"
                    case "com.atproto.space.clearRecords":
                        live = "/xrpc/\(nsid)"
                        liveHeaders[.contentType] = "application/json"
                    default:
                        live = "/xrpc/\(nsid)"
                        liveHeaders[.contentType] = SpaceSTARCodec.mediaType
                    }
                    let liveBody = nsid.hasSuffix("clearRecords")
                        ? ByteBuffer(string: "{\"space\":\"\(space.rawValue)\",\"repo\":\"\(localDID)\"}")
                        : ByteBuffer(bytes: SpaceSTARCodec.magic)
                    try await client.execute(
                        uri: live, method: isQuery ? .get : .post, headers: liveHeaders,
                        body: isQuery ? nil : liveBody
                    ) { response in
                        XCTAssertEqual(response.status, .unauthorized, nsid)
                    }
                    try await client.execute(uri: "/xrpc/\(nsid)", method: isQuery ? .post : .get) { response in
                        XCTAssertEqual(response.status, .notFound, nsid)
                    }
                }
                // The matrix's last case revoked the credential its listWriters
                // case used: the same signed presentation is now refused.
                try await client.execute(
                    uri: "/xrpc/com.atproto.space.listWriters?space=\(encodedSpace)",
                    method: .get,
                    headers: SpaceCredentialSignatureTestSupport.headers(
                        token: credential, audience: space.authority
                    )
                ) { response in
                    XCTAssertEqual(response.status, .unauthorized)
                    XCTAssertEqual(
                        try self.jsonObject(response.body)["error"] as? String,
                        "CredentialRevoked"
                    )
                }
            }

            let issued = await tokenCapture.values()
            let delegationToken = try XCTUnwrap(issued.delegation)
            let verifiedDelegation = try await DurableSpaceDelegationVerifier(
                publicKeys: try PinnedSpaceDelegationPublicKeyResolver(pins: [
                    try .init(
                        issuer: localDID,
                        generation: 1,
                        publicKey: fixture.localKey.publicKey
                    ),
                ])
            ).verifiedDelegation(
                for: delegationToken,
                expectedSpace: space
            )
            XCTAssertEqual(verifiedDelegation.issuer, localDID)
            XCTAssertEqual(
                verifiedDelegation.audience,
                "\(localDID)#atproto_pds"
            )
            let credentialToken = try XCTUnwrap(issued.credential)
            let credentialAuthorization = try await DurableSpaceCredentialVerifier(
                publicKeys: try PinnedSpaceCredentialPublicKeyResolver(pins: [
                    try .init(
                        authority: localDID,
                        keyID: PermissionedDataJWT.spaceCredentialFallbackKeyID,
                        generation: 1,
                        publicKey: fixture.localKey.publicKey
                    ),
                ])
            ).authorization(for: credentialToken, expectedSpace: space)
            guard case let .spaceCredential(grant) = credentialAuthorization else {
                return XCTFail("issued credential did not verify as a space credential")
            }
            XCTAssertEqual(grant.space, space)
            let latestRevision = try XCTUnwrap(issued.latestRevision)
            _ = try TID(tidString: latestRevision)
            XCTAssertFalse(issued.oplogRevisions.isEmpty)
            for revision in issued.oplogRevisions {
                _ = try TID(tidString: revision)
            }
            XCTAssertEqual(issued.oplogRevisions.last, latestRevision)
            let verifiedRecovery = try XCTUnwrap(issued.recoverySTAR)
            XCTAssertEqual(verifiedRecovery.commit.rev, latestRevision)
            let recoveryKeys = Set(
                verifiedRecovery.records.map {
                    "\($0.uri.collection)/\($0.uri.rkey)"
                }
            )
            XCTAssertTrue(recoveryKeys.contains("app.bsky.feed.post/seed"))
            XCTAssertTrue(recoveryKeys.contains("app.bsky.feed.post/matrix-created"))
            XCTAssertTrue(recoveryKeys.contains("app.bsky.feed.post/matrix-batch"))

            // Test-only route-owner mutation witness. The same predicate that
            // validates every real success above must reject a replacement
            // owner returning either common generic failure shape.
            for testCase in cases {
                XCTAssertFalse(semanticContractMatches(
                    status: .badRequest,
                    contentType: "application/json",
                    body: Data(#"{"error":"InvalidRequest"}"#.utf8),
                    invariant: testCase.invariant
                ), "\(testCase.nsid) accepted a generic 400 owner")
                XCTAssertFalse(semanticContractMatches(
                    status: .unauthorized,
                    contentType: "application/json",
                    body: Data(#"{"error":"Unauthorized"}"#.utf8),
                    invariant: testCase.invariant
                ), "\(testCase.nsid) accepted a generic 401 owner")
            }

            let database = try await SQLiteAccountDatabase(
                dataDirectory: fixture.root,
                did: localDID
            )
            do {
                let authorization = AuthorizationContext.accountOAuthForTesting(
                    subject: localDID,
                    scopes: fixture.semanticScopes
                )
                let repository = try DurableSpaceRepository(
                    database: database,
                    space: space,
                    author: localDID
                )
                let created = try await repository.record(
                    try SpaceRecordURI(
                        space: space,
                        author: localDID,
                        collection: "app.bsky.feed.post",
                        rkey: "matrix-created"
                    ),
                    authorization: authorization
                )
                XCTAssertNotNil(created, "createRecord did not leave its durable fact")
                let deleted = try await repository.record(
                    try SpaceRecordURI(
                        space: space,
                        author: localDID,
                        collection: "app.bsky.feed.post",
                        rkey: "delete-me"
                    ),
                    authorization: authorization
                )
                XCTAssertNil(deleted, "deleteRecord did not remove its durable fact")
                try await database.close()
            } catch {
                try? await database.close()
                throw error
            }

            let evidenceConnection = try await SQLiteConnection.open(
                storage: .file(
                    path: SQLiteLayout.accountDatabase(
                        in: fixture.root,
                        did: localDID
                    ).path
                )
            )
            do {
                let registrations = try await evidenceConnection.query(
                    """
                    SELECT endpoint
                    FROM permissioned_space_sync_registrations
                    WHERE space_uri = ?
                    """,
                    [.text(space.rawValue)]
                )
                XCTAssertTrue(registrations.isEmpty)
                let writers = try await evidenceConnection.query(
                    """
                    SELECT repo_did, wire_revision, space_rev
                    FROM permissioned_space_writers
                    WHERE space_uri = ?
                    """,
                    [.text(space.rawValue)]
                )
                XCTAssertEqual(writers.count, 1)
                XCTAssertEqual(writers.first?.column("repo_did")?.string, localDID)
                // The authority's own writes are sequenced inside their commit
                // (atproto#5574), so its writer row holds its latest repoRev.
                // The matrix's notifyRepoUpdate announces the older 222222222222z,
                // which the space host must ignore rather than regress to.
                let repositoryState = try await evidenceConnection.query(
                    """
                    SELECT wire_revision
                    FROM permissioned_repository_state
                    WHERE space_uri = ? AND author_did = ?
                    """,
                    [.text(space.rawValue), .text(localDID)]
                )
                let currentRevision = try XCTUnwrap(
                    repositoryState.first?.column("wire_revision")?.string
                )
                XCTAssertEqual(
                    writers.first?.column("wire_revision")?.string,
                    currentRevision
                )
                XCTAssertGreaterThan(currentRevision, "222222222222z")
                XCTAssertNotNil(
                    writers.first?.column("space_rev")?.string.flatMap { try? TID(tidString: $0) }
                )
                let lifecycleRows = try await evidenceConnection.query(
                    """
                    SELECT read_policy, write_policy, revision, is_deleted
                    FROM permissioned_simple_space_authorities
                    WHERE space_uri = ?
                    """,
                    [.text(lifecycle.rawValue)]
                )
                XCTAssertEqual(
                    lifecycleRows.first?.column("read_policy")?.string,
                    "public",
                    "updateSpace did not durably replace the default member-list policy"
                )
                XCTAssertEqual(
                    lifecycleRows.first?.column("write_policy")?.string,
                    "member-list",
                    "updateSpace replaces the policy wholesale: publicWrite was omitted"
                )
                XCTAssertGreaterThan(
                    lifecycleRows.first?.column("revision")?.integer ?? 0,
                    1,
                    "lifecycle revision did not advance beyond creation"
                )
                XCTAssertEqual(lifecycleRows.first?.column("is_deleted")?.integer, 1)
                let members = try await evidenceConnection.query(
                    """
                    SELECT member_did
                    FROM permissioned_simple_space_members
                    WHERE space_uri = ? AND member_did = ?
                    """,
                    [.text(lifecycle.rawValue), .text(remoteDID)]
                )
                XCTAssertTrue(members.isEmpty)
                let tombstones = try await evidenceConnection.query(
                    """
                    SELECT authority_did
                    FROM permissioned_space_recipient_tombstones
                    WHERE space_uri = ?
                    """,
                    [.text(lifecycle.rawValue)]
                )
                XCTAssertTrue(tombstones.isEmpty)
                try await evidenceConnection.close()
            } catch {
                try? await evidenceConnection.close()
                throw error
            }
            try await fixture.close()
        } catch {
            try? await fixture.close()
            throw error
        }
    }

    func testExactServeCompositionRejectsConflictingPinnedLocalIdentity() async throws {
        let fixture = try await Fixture.make(localDID: localDID)
        defer { fixture.cleanup() }
        do {
            let notification = try makeNotificationRuntime(
                root: fixture.root,
                issuer: localDID,
                key: P256.Signing.PrivateKey().publicKey
            )
            do {
                _ = try await ServePermissionedRuntime.compose(
                    local: fixture.localRuntime,
                    notification: notification
                )
                XCTFail("conflicting pinned/local key material must fail startup")
            } catch {}
            try await fixture.close()
        } catch {
            try? await fixture.close()
            throw error
        }
    }

    func testExactServeCompositionRetainsExplicitAttestationPolicy() async throws {
        let fixture = try await Fixture.make(localDID: localDID)
        defer { fixture.cleanup() }
        do {
            let marker = "https://composed-reader.example/client-metadata.json"
            let policy = CompositionAttestationPolicy(marker: marker)
            let composition = try await ServePermissionedRuntime.compose(
                local: fixture.localRuntime,
                notification: nil,
                clientAttestationPolicy: policy
            )
            let exchange = try XCTUnwrap(
                composition.credentialExchangeConfiguration
            )
            let resolved = try await exchange.clientAttestationPolicy
                .verifiedClientID(
                    for: "opaque-test-proof",
                    authority: localDID,
                    now: Date(timeIntervalSince1970: 1_750_000_000)
            )
            XCTAssertEqual(resolved, marker)
            let invocationCount = await policy.invocationCount()
            XCTAssertEqual(invocationCount, 1)
            try await fixture.close()
        } catch {
            try? await fixture.close()
            throw error
        }
    }

    func testManagingServiceAudienceMustBeExplicit() async throws {
        let fixture = try await Fixture.make(localDID: localDID)
        defer { fixture.cleanup() }
        do {
            let notification = try makeNotificationRuntime(
                root: fixture.root,
                issuer: remoteDID,
                key: P256.Signing.PrivateKey().publicKey,
                includeManagingAudience: false
            )
            let composition = try await ServePermissionedRuntime.compose(
                local: fixture.localRuntime,
                notification: notification
            )
            XCTAssertNotNil(composition.notificationConfiguration)
            XCTAssertNil(composition.managedSpaceCheckAccessConfiguration)
            try await fixture.close()
        } catch {
            try? await fixture.close()
            throw error
        }
    }

    func testNotificationConfigurationRejectsUnknownKeysRecursively() throws {
        let encoded = P256.Signing.PrivateKey().publicKey.x963Representation
            .base64URLEncodedString()
        let credential: [String: Any] = [
            "issuer": remoteDID,
            "generation": 1,
            "algorithm": "ES256",
            "publicKey": encoded,
        ]
        let service: [String: Any] = [
            "issuer": remoteDID,
            "generation": 1,
            "algorithm": "ES256",
            "publicKey": encoded,
        ]
        let destination: [String: Any] = [
            "key": remoteDID,
            "endpoint": "http://localhost:3000",
            "audience": managingAudience,
            "finalPeer": "127.0.0.1",
        ]
        let base: [String: Any] = [
            "credentialPublicKeys": [credential],
            "delegationPublicKeys": [credential],
            "servicePublicKeys": [service],
            "authorityDestinations": [destination],
            "registrationDestinations": [],
            "managingServiceAudience": managingAudience,
        ]
        var cases: [(String, [String: Any])] = []

        var root = base
        root["token"] = "must-not-be-accepted"
        cases.append(("top-level", root))

        var credentials = credential
        credentials["privateKey"] = "must-not-be-accepted"
        var credentialConfig = base
        credentialConfig["credentialPublicKeys"] = [credentials]
        cases.append(("credential key", credentialConfig))

        var delegations = credential
        delegations["token"] = "must-not-be-accepted"
        var delegationConfig = base
        delegationConfig["delegationPublicKeys"] = [delegations]
        cases.append(("delegation key", delegationConfig))

        var services = service
        services["privateKey"] = "must-not-be-accepted"
        var serviceConfig = base
        serviceConfig["servicePublicKeys"] = [services]
        cases.append(("service key", serviceConfig))

        var authority = destination
        authority["token"] = "must-not-be-accepted"
        var authorityConfig = base
        authorityConfig["authorityDestinations"] = [authority]
        cases.append(("authority destination", authorityConfig))

        var registration = destination
        registration["privateKey"] = "must-not-be-accepted"
        var registrationConfig = base
        registrationConfig["registrationDestinations"] = [registration]
        cases.append(("registration destination", registrationConfig))


        var plcConfig = base
        plcConfig["credentialKeyPLC"] = [
            "origin": "https://plc.example",
            "laboratory": false,
            "privateKey": "must-not-be-accepted",
        ]
        cases.append(("PLC configuration", plcConfig))

        var delegationPLCConfig = base
        delegationPLCConfig["delegationKeyPLC"] = [
            "origin": "https://plc.example",
            "laboratory": false,
            "allowedIssuers": [remoteDID],
            "privateKey": "must-not-be-accepted",
        ]
        cases.append(("delegation PLC configuration", delegationPLCConfig))

        for (label, object) in cases {
            let url = FileManager.default.temporaryDirectory.appending(
                path: "swan-notification-shape-\(UUID().uuidString).json"
            )
            defer { try? FileManager.default.removeItem(at: url) }
            try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
                .write(to: url)
            XCTAssertThrowsError(
                try ServeNotificationRuntime.load(
                    from: url,
                    continuityStore: TestPLCCredentialKeyContinuityStore()
                ),
                "\(label) must reject unknown keys"
            )
        }
    }

    func testNotificationConfigurationSupportsEmptyPLCAllowlistAndTrustRootsInOpenInterop() throws {
        let testCAPEM = """
        -----BEGIN CERTIFICATE-----
        MIIDZDCCAkwCCQD0NlEDBAHjqjANBgkqhkiG9w0BAQsFADB0MQswCQYDVQQGEwJV
        SzESMBAGA1UECAwJRWRpbmJ1cmdoMRIwEAYDVQQHDAlFZGluYnVyZ2gxFDASBgNV
        BAoMC0h1bW1pbmdiaXJkMQswCQYDVQQLDAJDQTEaMBgGA1UEAwwRaHVtbWluZ2Jp
        cmQuY29kZXMwHhcNMjUwMTI3MDg1NTM5WhcNMzAwMTI2MDg1NTM5WjB0MQswCQYD
        VQQGEwJVSzESMBAGA1UECAwJRWRpbmJ1cmdoMRIwEAYDVQQHDAlFZGluYnVyZ2gx
        FDASBgNVBAoMC0h1bW1pbmdiaXJkMQswCQYDVQQLDAJDQTEaMBgGA1UEAwwRaHVt
        bWluZ2JpcmQuY29kZXMwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDI
        uzaSit8quh4TvdVPAT0QqH6gYluhsGgVjU+w55E+Yx698Os44IE5pudYiI/ufo2a
        Ttc14uNqx15/irz6xWHYlPrAoBaH6Q14gs4Zw7ZPh1ngx8/JqzEwJ523a+CPCc73
        Q9VdwjfN09C9DpkRpym6Kuoo3+h9/StgTmf1izf5fyNKtr1sWlRAps1H1AZpFP0B
        K/qxCXC/oOfRzjeaQ+vw/vdEA4w998ePX0CaCkDOa/aQKZEFsjJ5w3xEhRipgzPw
        6pMdNhvrL/MzSwJvdt9Y2EjXzhlqj6H+JU8tCseUf8u1ij0Mv6ux+oBCBmRUs2vm
        CROEulZKLPAubjGUqi89AgMBAAEwDQYJKoZIhvcNAQELBQADggEBALkJRZaH6GtK
        fyFP3PnTdu319XShP6feBz1v0XlTGSJYA+ufE8fruoJoB+a/AonB0BqNnt5UUBL3
        fz3z3GEcEHiu9h83bq7vRnKYTyflqKn7YMtQegRMROLFmtPyPOvZTWt0OCKR2OwP
        OFAdj8yblVy/rYetoOBGjvX2H9UuAn9w+3fDbWExPD4BEyeEoZnMh9xUgXau8GMu
        bhQmaGE4lDGL8XU6a2M+XkI+YdwKQs+HviT2Cmv3QwCfBZuMnOD4U4+tcnYlz3q2
        O67quuvn46uQFcgxaZwuzQ2vVBzSWSj5JA2GDej4UQipGFLkoLtXdckiJI0LFkHr
        jGFTl9ts7yg=
        -----END CERTIFICATE-----
        """
        let base: [String: Any] = [
            "credentialPublicKeys": [],
            "servicePublicKeys": [],
            "authorityDestinations": [],
            "registrationDestinations": [],
            "credentialKeyPLC": [
                "origin": "http://plc:2582",
                "laboratory": true,
                "allowlistedHost": "plc",
            ],
            "additionalTrustRootsPEM": testCAPEM,
        ]
        let data = try JSONSerialization.data(withJSONObject: base, options: [.sortedKeys])

        XCTAssertThrowsError(
            try ServeNotificationRuntime.load(
                from: data,
                continuityStore: TestPLCCredentialKeyContinuityStore(),
                allowEmptyPLCAllowlist: false
            )
        )

        let runtime = try ServeNotificationRuntime.load(
            from: data,
            continuityStore: TestPLCCredentialKeyContinuityStore(),
            allowEmptyPLCAllowlist: true
        )
        XCTAssertNil(runtime.remoteCredentialPublicKeys)
        XCTAssertEqual(runtime.plcConfiguration?.origin.absoluteString, "http://plc:2582")
        XCTAssertEqual(
            runtime.peerPinnedTransportConfiguration.additionalTrustRootsPEM,
            Data(testCAPEM.utf8)
        )
    }

    func testLocalRuntimeCanEnableManagingAppAndNotificationCapabilitiesWithoutPinnedFile() async throws {
        let fixture = try await Fixture.make(localDID: localDID)
        defer { fixture.cleanup() }
        do {
            let composition = try await ServePermissionedRuntime.compose(
                local: fixture.localRuntime,
                notification: nil,
                managingServiceAudience: managingAudience
            )
            let server = composition.makeServer(
                profile: try ProtocolProfile.load(
                    from: packageRoot().appending(
                        path: "Profiles/permissioned-data-0016-2026-11-12.json"
                    )
                ),
                configuration: .init(
                    host: "127.0.0.1",
                    port: 3_000,
                    publicURL: URL(string: "https://swan.example")!
                ),
                oauthRuntime: fixture.oauthRuntime,
                directory: fixture.directory,
                accountControlStore: fixture.control
            )

            // Local account keys are a complete closed-world verifier for
            // inbound notification service JWTs. A notification JSON file is
            // only needed when outbound destinations or remote pins are
            // selected; it must not be required merely to expose the local
            // endpoint contracts.
            XCTAssertNotNil(composition.notificationConfiguration)
            XCTAssertNotNil(composition.managedSpaceCheckAccessConfiguration)
            XCTAssertNotNil(server.authenticatedSpaceNotifications)
            XCTAssertNotNil(server.managedSpaceCheckAccess)

            let app = server.buildApplication(
                logger: Logger(label: "ServePermissionedRuntimeCompositionTests.local")
            )
            try await app.test(.router) { client in
                try await client.execute(
                    uri: "/xrpc/com.atproto.space.getSpace",
                    method: .get
                ) { response in
                    XCTAssertEqual(response.status, .badRequest)
                    XCTAssertEqual(try self.errorCode(response.body), "InvalidRequest")
                }
            }
            try await fixture.close()
        } catch {
            try? await fixture.close()
            throw error
        }
    }

    func testExplicitManagingAudienceCannotConflictWithPinnedConfiguration() async throws {
        let fixture = try await Fixture.make(localDID: localDID)
        defer { fixture.cleanup() }
        do {
            let notification = try makeNotificationRuntime(
                root: fixture.root,
                issuer: remoteDID,
                key: P256.Signing.PrivateKey().publicKey
            )
            do {
                _ = try await ServePermissionedRuntime.compose(
                    local: fixture.localRuntime,
                    notification: notification,
                    managingServiceAudience: "did:web:another-managing.example"
                )
                XCTFail("conflicting managing audience must fail startup")
            } catch {}
            try await fixture.close()
        } catch {
            try? await fixture.close()
            throw error
        }
    }

    func testAccountBackedES256AndPinnedTypeScriptES256KVerifyInExactComposition() async throws {
        let local = "did:plc:cdefghijklmnopqrstuvwxyz"
        let fixture = try await Fixture.make(localDID: local)
        defer { fixture.cleanup() }
        do {
            let notification = try makeTypeScriptNotificationRuntime(root: fixture.root)
            let composition = try await ServePermissionedRuntime.compose(
                local: fixture.localRuntime,
                notification: notification
            )
            let localSpace = try SpaceURI(
                authority: local,
                spaceType: "app.bsky.bookmarks",
                skey: "local-composed"
            )
            let remoteSpace = try SpaceURI(
                authority: localDID,
                spaceType: "app.bsky.bookmarks",
                skey: "ts-golden"
            )
            let now = Date(timeIntervalSince1970: 1_750_000_010)
            let credentials = try XCTUnwrap(composition.credentialConfiguration)

            let localCredential = try PermissionedDataJWT.createSpaceCredential(
                issuer: local,
                space: localSpace,
                key: fixture.localKey,
                confirmationKeyID: SpaceCredentialSignatureTestSupport.keyID,
                now: now
            )
            _ = try await DurableSpaceCredentialVerifier(
                publicKeys: credentials.credentialPublicKeys
            ).authorization(for: localCredential, expectedSpace: localSpace, now: now)
            let remoteVerifier = DurableSpaceCredentialVerifier(
                publicKeys: credentials.credentialPublicKeys
            )
            do {
                _ = try await remoteVerifier.authorization(
                    for: Self.remoteCredential, expectedSpace: remoteSpace, now: now
                )
                XCTFail("the retained pre-DPoP credential must be rejected")
            } catch {}
            let boundInspection = try PermissionedDataJWT.inspectSpaceCredential(Self.remoteBoundCredential)
            XCTAssertEqual(boundInspection.claims.cnf.kid, try SpaceCredentialSignatureTestSupport.keyID)
            _ = try await remoteVerifier.authorization(
                for: Self.remoteBoundCredential,
                expectedSpace: remoteSpace,
                now: now
            )

            let localDelegation = try PermissionedDataJWT.createDelegationToken(
                issuer: local,
                audience: "\(local)#atproto_pds",
                space: localSpace,
                key: fixture.localKey,
                now: now
            )
            _ = try await DurableSpaceDelegationVerifier(
                publicKeys: credentials.delegationPublicKeys
            ).verifiedDelegation(for: localDelegation, expectedSpace: localSpace, now: now)
            do {
                _ = try await DurableSpaceDelegationVerifier(
                    publicKeys: credentials.delegationPublicKeys
                ).verifiedDelegation(
                    for: Self.legacyRemoteDelegation,
                    expectedSpace: remoteSpace,
                    now: now
                )
                XCTFail("the retained legacy delegation audience must be rejected")
            } catch {}
            _ = try await DurableSpaceDelegationVerifier(
                publicKeys: credentials.delegationPublicKeys
            ).verifiedDelegation(
                for: Self.remoteDelegation,
                expectedSpace: remoteSpace,
                now: now
            )

            let localService = try SpaceServiceJWT.create(
                issuer: local,
                audience: localDID,
                method: "com.atproto.space.notifyRepoUpdate",
                eventID: "local-composed-service",
                key: fixture.localKey,
                now: now
            )
            let service = try XCTUnwrap(composition.notificationConfiguration)
                .serviceAuthentication
            _ = try await service.authenticate(
                localService,
                expectedAudience: localDID,
                expectedMethod: "com.atproto.space.notifyRepoUpdate",
                expectedRequestBodyDigest: nil,
                now: now
            )
            // The retained TypeScript token is validly signed by the pinned
            // key, but names the retired notifyWrite method.
            do {
                _ = try await service.authenticate(
                    Self.remoteService,
                    expectedAudience: localDID,
                    expectedMethod: "com.atproto.space.notifyRepoUpdate",
                    expectedRequestBodyDigest: nil,
                    now: now
                )
                XCTFail("the retired notifyWrite service token must be rejected")
            } catch {}
            try await fixture.close()
        } catch {
            try? await fixture.close()
            throw error
        }
    }

    private func makeNotificationRuntime(
        root: URL,
        issuer: String,
        key: P256.Signing.PublicKey,
        includeManagingAudience: Bool = true
    ) throws -> ServeNotificationRuntime {
        let config = root.appending(path: "notification-\(UUID().uuidString).json")
        let encoded = key.x963Representation.base64URLEncodedString()
        var serviceKeys: [[String: Any]] = [
            [
                "issuer": issuer,
                "generation": 1,
                "algorithm": "ES256",
                "publicKey": encoded,
            ]
        ]
        if issuer != remoteDID {
            serviceKeys.append([
                "issuer": remoteDID,
                "generation": 1,
                "algorithm": "ES256",
                "publicKey": encoded,
            ])
        }
        var object: [String: Any] = [
            "credentialPublicKeys": [[
                "issuer": issuer,
                "generation": 1,
                "algorithm": "ES256",
                "publicKey": encoded,
            ]],
            "delegationPublicKeys": [[
                "issuer": issuer,
                "generation": 1,
                "algorithm": "ES256",
                "publicKey": encoded,
            ]],
            "servicePublicKeys": serviceKeys,
            "authorityDestinations": [[
                "key": issuer,
                "endpoint": "http://localhost:3000",
                "audience": managingAudience,
                "finalPeer": "127.0.0.1",
            ]],
            "registrationDestinations": [],
        ]
        if includeManagingAudience {
            object["managingServiceAudience"] = managingAudience
        }
        try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
            .write(to: config)
        return try ServeNotificationRuntime.load(
            from: config,
            continuityStore: TestPLCCredentialKeyContinuityStore()
        )
    }

    private func makeTypeScriptNotificationRuntime(root: URL) throws -> ServeNotificationRuntime {
        let config = root.appending(path: "typescript-notification.json")
        let object: [String: Any] = [
            "credentialPublicKeys": [[
                "issuer": localDID,
                "keyID": PermissionedDataJWT.spaceCredentialFallbackKeyID,
                "generation": 1,
                "algorithm": "ES256K",
                "publicKey": "AsYEf5RB7X1tMEVAbpXAfNhcd45LjO88p6usCblccJ7l",
            ]],
            "delegationPublicKeys": [[
                "issuer": remoteDID,
                "generation": 1,
                "algorithm": "ES256K",
                "publicKey": "Anm-Zn753LusVaBilc6HCwcCm_zbLc4o2VnygVsW-BeY",
            ]],
            "servicePublicKeys": [[
                "issuer": remoteDID,
                "generation": 1,
                "algorithm": "ES256K",
                "publicKey": "AoS_dWImK71pQAhXSPO-avpSrjFxVRgezjG2Y1HM_6Sw",
            ]],
            "authorityDestinations": [[
                "key": localDID,
                "endpoint": "http://localhost:3000",
                "audience": managingAudience,
                "finalPeer": "127.0.0.1",
            ]],
            "registrationDestinations": [],
            "managingServiceAudience": managingAudience,
        ]
        try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
            .write(to: config)
        return try ServeNotificationRuntime.load(
            from: config,
            continuityStore: TestPLCCredentialKeyContinuityStore()
        )
    }

    // Independently signed with Node.js crypto using the pinned secp256k1
    // scalar 1, SHA-256, P1363 encoding, and low-S normalization. Re-signed
    // with the same key for the `at:space/` `sub` (November 24 alpha); see
    // Scripts/space-token-goldens/README.md.
    private static let remoteDelegation =
        "eyJhbGciOiJFUzI1NksiLCJ0eXAiOiJhdHByb3RvLXNwYWNlLWRlbGVnYXRpb24rand0Iiwia2lkIjoiI2F0cHJvdG8ifQ.eyJpc3MiOiJkaWQ6cGxjOmJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eSIsImF1ZCI6ImRpZDpwbGM6YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4I2F0cHJvdG9fcGRzIiwic3ViIjoiYXQ6c3BhY2UvZGlkOnBsYzphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3gvYXBwLmJza3kuYm9va21hcmtzL3RzLWdvbGRlbiIsImlhdCI6MTc1MDAwMDAwMCwiZXhwIjoxNzUwMDAwMDYwLCJqdGkiOiJ0cy1ub25jZV8wMSJ9.TDswjah01N3piyA31xmoEjdMyejdjZzplxCtmKDZ6HgoMIaNS8TEnnjYLgM7XtGGem9aRdyaM6dPCVP3MgCCrw"
    private static let legacyRemoteDelegation =
        "eyJhbGciOiJFUzI1NksiLCJ0eXAiOiJhdHByb3RvLXNwYWNlLWRlbGVnYXRpb24rand0Iiwia2lkIjoiI2F0cHJvdG8ifQ.eyJpc3MiOiJkaWQ6cGxjOmJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eSIsImF1ZCI6ImRpZDpwbGM6YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4I2F0cHJvdG9fc3BhY2VfaG9zdCIsInN1YiI6ImF0OnNwYWNlL2RpZDpwbGM6YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4L2FwcC5ic2t5LmJvb2ttYXJrcy90cy1nb2xkZW4iLCJpYXQiOjE3NTAwMDAwMDAsImV4cCI6MTc1MDAwMDA2MCwianRpIjoidHMtbm9uY2VfMDEifQ.Us8J_z8yfqZwl9XM3nasfLNu8s1DEZoU7__pi9dOY8JqWJsdncXNi2iJTWrHN99og6Eh1_w1vPE40qhGcq9cXA"
    private static let remoteCredential =
        "eyJhbGciOiJFUzI1NksiLCJ0eXAiOiJhdHByb3RvLXNwYWNlLWNyZWRlbnRpYWwrand0Iiwia2lkIjoiI2F0cHJvdG8ifQ.eyJpc3MiOiJkaWQ6cGxjOmFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eCIsInN1YiI6ImF0OnNwYWNlL2RpZDpwbGM6YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4L2FwcC5ic2t5LmJvb2ttYXJrcy90cy1nb2xkZW4iLCJpYXQiOjE3NTAwMDAwMDAsImV4cCI6MTc1MDAwNzIwMCwianRpIjoidHMtY3JlZGVudGlhbC1ub25jZV8wMSJ9.zKJNjovfW2K6T1i1eX32l47XUF6s7v4coHe0suFfw2RcWPB7IHmFaNosHSWsSKTZm4Gvba3S_5VmYjGUpVKiZA"
    // Independently signed with Node.js crypto, secp256k1 scalar 2, SHA-256,
    // P1363 signature encoding and low-S normalization. cnf.kid binds the
    // P-256 holder key from SpaceCredentialSignatureTestSupport. Lifetime is
    // the one-hour #5567 ceiling (exp - iat == 3600). Re-signed with the same
    // key for the `at:space/` `sub` (November 24 alpha).
    private static let remoteBoundCredential =
        "eyJhbGciOiJFUzI1NksiLCJ0eXAiOiJhdHByb3RvLXNwYWNlLWNyZWRlbnRpYWwrand0Iiwia2lkIjoiI2F0cHJvdG8ifQ.eyJpc3MiOiJkaWQ6cGxjOmFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eCIsInN1YiI6ImF0OnNwYWNlL2RpZDpwbGM6YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4L2FwcC5ic2t5LmJvb2ttYXJrcy90cy1nb2xkZW4iLCJpYXQiOjE3NTAwMDAwMDAsImV4cCI6MTc1MDAwMzYwMCwianRpIjoibm9kZS1raWQtaHR0cC1jcmVkZW50aWFsLTAyIiwiY25mIjp7ImtpZCI6ImRpZDprZXk6ekRuYWVuV0xxSDhuZGR2S3ZZU2dqYVVzQ0prdW94WGhiWFNxZG1mOGVNOTQ2bkJRZSJ9fQ.8C7u5wo5yUp3MTiIpl28yTaFBa-_3pKvhecilYsxywg47GXWsQMq9Wt02PnHncmAU1Qvdua6BBi-cJeQ1Rw2pA"
    private static let remoteService =
        "eyJ0eXAiOiJKV1QiLCJhbGciOiJFUzI1NksifQ.eyJpYXQiOjE3NTAwMDAwMDAsImlzcyI6ImRpZDpwbGM6YmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5IiwiYXVkIjoiZGlkOnBsYzphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3giLCJleHAiOjE3NTAwMDAwNjAsImx4bSI6ImNvbS5hdHByb3RvLnNwYWNlLm5vdGlmeVdyaXRlIiwianRpIjoicGlubmVkLXRzLW5vdGlmeS0wMDEifQ.o782N9f1U23FL8bWXqQiNDBjp7c-5Cxj4IIlvqLdEUZFC4K0C-vUz-AN8PuGZINo1K2Y6_DY-qJmgak6Fk-aPA"

    private func semanticInvalidRequest(
        for testCase: SemanticCase
    ) -> (
        uri: String,
        body: String?,
        status: HTTPResponse.Status,
        code: String
    ) {
        let path = "/xrpc/\(testCase.nsid)"
        if testCase.method == .post {
            return (path, "{}", .badRequest, "InvalidRequest")
        }
        if testCase.nsid == ComAtprotoManagedspaceCheckAccess.typeIdentifier {
            // This endpoint deliberately makes malformed queries
            // indistinguishable from authorization denial.
            return (path, nil, .unauthorized, "Unauthorized")
        }
        if testCase.nsid == ComAtprotoSpaceListSpaces.typeIdentifier {
            return ("\(path)?unknown=matrix-invalid", nil, .badRequest, "InvalidRequest")
        }
        return (path, nil, .badRequest, "InvalidRequest")
    }

    private func semanticHeaders(
        _ authorization: SemanticAuthorization,
        fixture: Fixture,
        space: SpaceURI,
        path: String,
        method: HTTPRequest.Method,
        jti: String,
        credential: String,
        hasBody: Bool
    ) throws -> HTTPFields {
        var headers: HTTPFields
        switch authorization {
        case .oauth:
            headers = try signedHeaders(
                fixture: fixture,
                path: path,
                method: method.rawValue,
                jti: jti
            )
        case .credential:
            // listWriters: a space-host operation, so the authority's bare DID.
            headers = try SpaceCredentialSignatureTestSupport.headers(
                token: credential, audience: space.authority
            )
        case .delegation:
            // Delegation tokens and credential keys belong in the JSON body;
            // valid and malformed exchanges use the same content-type header.
            headers = SpaceCredentialSignatureTestSupport.exchangeHeaders()
        case .notifyRepoUpdate:
            let writeDigest = SpaceNotificationRequestDigest.write(
                space: space,
                repository: localDID,
                wireRevision: "222222222222z",
                commitment: Data(repeating: 0x31, count: 32)
            )
            let notifyRepoUpdate = try SpaceServiceJWT.create(
                issuer: localDID,
                audience: space.authority,
                method: ComAtprotoSpaceNotifyRepoUpdate.typeIdentifier,
                eventID: jti,
                requestBodyDigest: writeDigest,
                key: fixture.localKey
            )
            headers = [.authorization: "Bearer \(notifyRepoUpdate)"]
        case .notifyCredentialsRevoked:
            // Service auth from the space authority, addressed to a repo
            // account this host stores, binding the body by default.
            let credentialJTI = try PermissionedDataJWT.inspectSpaceCredential(credential).claims.jti
            let revocation = try SpaceServiceJWT.create(
                issuer: space.authority,
                audience: localDID,
                method: ComAtprotoSpaceNotifyCredentialsRevoked.typeIdentifier,
                eventID: jti,
                requestBodyDigest: SpaceNotificationRequestDigest.credentialRevocation(
                    space: space, credentials: [credentialJTI]
                ),
                key: fixture.localKey
            )
            headers = [.authorization: "Bearer \(revocation)"]
        case .checkAccess:
            let checkAccess = try SpaceServiceJWT.create(
                issuer: space.authority,
                audience: managingAudience,
                method: ComAtprotoManagedspaceCheckAccess.typeIdentifier,
                eventID: jti,
                key: fixture.localKey
            )
            headers = [.authorization: "Bearer \(checkAccess)"]
        }
        if method == .get, let profile = semanticMACProfile(for: path) {
            let exchange = try SpaceMACKeyAgreement.send(
                authorKeyID: AccountKEMKeyProvider.didKey(
                    fixture.localKEMKey.publicKey
                )
            )
            headers[HTTPField.Name(SpaceMACHeaders.requestHeader)!] =
                try SpaceMACHeaders.makeRequest(
                    keyID: exchange.keyID,
                    profile: profile
                ).headerValue
        }
        if hasBody { headers[.contentType] = "application/json" }
        return headers
    }

    private func semanticMACProfile(
        for path: String
    ) -> SpaceMACHeaders.Profile? {
        switch path {
        case "/xrpc/com.atproto.space.getRecord": .record
        case "/xrpc/com.atproto.space.getLatestCommit",
             "/xrpc/com.atproto.space.listRepoOps",
             "/xrpc/com.atproto.space.getRepo": .commit
        default: nil
        }
    }

    private func verifySemanticMAC(
        _ response: TestResponse,
        requestHeaders: HTTPFields,
        fixture: Fixture,
        space: SpaceURI,
        path: String
    ) throws -> VerifiedSpaceSTARRecovery? {
        guard let profile = semanticMACProfile(for: path) else { return nil }
        let request = try XCTUnwrap(SpaceMACHeaders.parseRequest(
            requestHeaders[values: HTTPField.Name(
                SpaceMACHeaders.requestHeader
            )!],
            profile: profile
        ))
        let sharedSecret = try SpaceMACKeyAgreement.receive(
            authorPrivateKey: fixture.localKEMKey,
            keyID: request.keyID
        )
        if path == "/xrpc/com.atproto.space.getRepo" {
            return try SpaceSTARCodec.decode(
                Data(buffer: response.body), space: space, author: localDID
            ) { commit in
                try SpaceMACHeaders.verifyCommit(
                    commit,
                    request: request,
                    sharedSecret: sharedSecret,
                    coveredHeader: response.headers[
                        HTTPField.Name(SpaceMACHeaders.commitHeader)!
                    ],
                    signatureInput: response.headers[
                        HTTPField.Name(SpaceMACHeaders.signatureInputHeader)!
                    ],
                    signature: response.headers[
                        HTTPField.Name(SpaceMACHeaders.signatureHeader)!
                    ]
                )
                return true
            }
        }
        if profile == .record {
            let output = try JSONDecoder().decode(
                ComAtprotoSpaceGetRecord.Output.self,
                from: Data(buffer: response.body)
            )
            let canonicalRecord = try DAGCBOR.encodeValue(
                output.value.toCBORValue()
            )
            XCTAssertEqual(output.cid.cid, CID.fromDAGCBOR(canonicalRecord))
            XCTAssertEqual(output.uri.uriString(), try SpaceRecordURI(
                space: space,
                author: localDID,
                collection: "app.bsky.feed.post",
                rkey: "seed"
            ).rawValue)
            try SpaceMACHeaders.verifyRecord(
                uri: output.uri.uriString(),
                cid: output.cid.string,
                request: request,
                sharedSecret: sharedSecret,
                coveredHeader: response.headers[
                    HTTPField.Name(SpaceMACHeaders.recordHeader)!
                ],
                signatureInput: response.headers[
                    HTTPField.Name(SpaceMACHeaders.signatureInputHeader)!
                ],
                signature: response.headers[
                    HTTPField.Name(SpaceMACHeaders.signatureHeader)!
                ]
            )
        } else {
            let object = try XCTUnwrap(
                jsonObject(response.body)["commit"] as? [String: Any]
            )
            let commit = try JSONDecoder().decode(
                SpaceRepositoryCommit.self,
                from: JSONSerialization.data(withJSONObject: object)
            )
            XCTAssertEqual(commit.space, space)
            XCTAssertEqual(commit.repo, localDID)
            try SpaceMACHeaders.verifyCommit(
                commit,
                request: request,
                sharedSecret: sharedSecret,
                coveredHeader: response.headers[
                    HTTPField.Name(SpaceMACHeaders.commitHeader)!
                ],
                signatureInput: response.headers[
                    HTTPField.Name(SpaceMACHeaders.signatureInputHeader)!
                ],
                signature: response.headers[
                    HTTPField.Name(SpaceMACHeaders.signatureHeader)!
                ]
            )
        }
        return nil
    }

    private func signedHeaders(
        fixture: Fixture,
        path: String,
        method: String,
        jti: String
    ) throws -> HTTPFields {
        struct Header: Encodable {
            let alg = "ES256"
            let typ = OAuthDPoPProofValidator.proofType
            let jwk: OAuthJSONWebKey
        }
        struct Claims: Encodable {
            let jti: String
            let iat: Int64
            let htm: String
            let htu: String
            let nonce: String
            let ath: String
        }
        let token = try XCTUnwrap(fixture.semanticToken)
        let key = try XCTUnwrap(fixture.semanticTokenKey)
        let jwk = try XCTUnwrap(fixture.semanticTokenJWK)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let header = try encoder.encode(Header(jwk: jwk)).base64URLEncodedString()
        let claims = try encoder.encode(Claims(
            jti: jti,
            iat: Int64(Date().timeIntervalSince1970),
            htm: method,
            htu: "https://swan.example\(path)",
            nonce: fixture.oauthRuntime.dpopNonceService.issue(),
            ath: Data(SHA256.hash(data: Data(token.utf8))).base64URLEncodedString()
        )).base64URLEncodedString()
        let input = "\(header).\(claims)"
        let signature = try P256WireSignature.sign(
            Data(input.utf8),
            using: key
        ).base64URLEncodedString()
        var headers = HTTPFields()
        headers[.authorization] = "DPoP \(token)"
        headers[HTTPField.Name("DPoP")!] = "\(input).\(signature)"
        return headers
    }

    private func assertSemanticInvariant(
        _ invariant: SemanticInvariant,
        response: TestResponse,
        nsid: String,
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws {
        XCTAssertTrue(
            semanticContractMatches(
                status: response.status,
                contentType: response.headers[.contentType],
                body: Data(buffer: response.body),
                invariant: invariant
            ),
            "\(nsid) did not satisfy its semantic contract",
            file: file,
            line: line
        )
        switch invariant {
        case let .jsonKey(key):
            XCTAssertEqual(response.headers[.contentType], "application/json", nsid, file: file, line: line)
            XCTAssertNotNil(try jsonObject(response.body)[key], nsid, file: file, line: line)
        case let .jsonString(key, expected):
            XCTAssertEqual(response.headers[.contentType], "application/json", nsid, file: file, line: line)
            XCTAssertEqual(try jsonObject(response.body)[key] as? String, expected, nsid, file: file, line: line)
        case let .jsonNonEmptyString(key):
            XCTAssertEqual(response.headers[.contentType], "application/json", nsid, file: file, line: line)
            XCTAssertFalse((try jsonObject(response.body)[key] as? String)?.isEmpty ?? true, nsid, file: file, line: line)
        case let .jsonArray(key, minimumCount):
            XCTAssertEqual(response.headers[.contentType], "application/json", nsid, file: file, line: line)
            XCTAssertGreaterThanOrEqual(
                (try jsonObject(response.body)[key] as? [Any])?.count ?? -1,
                minimumCount,
                nsid,
                file: file,
                line: line
            )
        case let .jsonArrayContains(key, field, expected):
            XCTAssertEqual(response.headers[.contentType], "application/json", nsid, file: file, line: line)
            let values = try jsonObject(response.body)[key] as? [[String: Any]]
            XCTAssertTrue(
                values?.contains { $0[field] as? String == expected } ?? false,
                nsid,
                file: file,
                line: line
            )
        case let .jsonNestedString(parent, key, expected):
            XCTAssertEqual(response.headers[.contentType], "application/json", nsid, file: file, line: line)
            XCTAssertEqual(
                (try jsonObject(response.body)[parent] as? [String: Any])?[key] as? String,
                expected,
                nsid,
                file: file,
                line: line
            )
        case let .jsonBoolean(key, value):
            XCTAssertEqual(response.headers[.contentType], "application/json", nsid, file: file, line: line)
            XCTAssertEqual(try jsonObject(response.body)[key] as? Bool, value, nsid, file: file, line: line)
        case let .jsonAccess(read, write):
            XCTAssertEqual(response.headers[.contentType], "application/json", nsid, file: file, line: line)
            let object = try jsonObject(response.body)
            XCTAssertEqual(Set(object.keys), ["read", "write"], nsid, file: file, line: line)
            XCTAssertEqual(object["read"] as? Bool, read, nsid, file: file, line: line)
            XCTAssertEqual(object["write"] as? Bool, write, nsid, file: file, line: line)
        case .jsonEmptyObject:
            XCTAssertEqual(response.headers[.contentType], "application/json", nsid, file: file, line: line)
            XCTAssertTrue(try jsonObject(response.body).isEmpty, nsid, file: file, line: line)
        case .emptyBody:
            XCTAssertEqual(response.body.readableBytes, 0, nsid, file: file, line: line)
        case let .blob(expected):
            XCTAssertEqual(response.headers[.contentType], "application/octet-stream", nsid, file: file, line: line)
            XCTAssertEqual(Data(buffer: response.body), expected, nsid, file: file, line: line)
        case .star:
            XCTAssertEqual(response.headers[.contentType], SpaceSTARCodec.mediaType, nsid, file: file, line: line)
            XCTAssertTrue(Data(buffer: response.body).starts(with: SpaceSTARCodec.magic), nsid, file: file, line: line)
        }
        XCTAssertEqual(response.headers[.cacheControl], "no-store", nsid, file: file, line: line)
    }

    private func semanticContractMatches(
        status: HTTPResponse.Status,
        contentType: String?,
        body: Data,
        invariant: SemanticInvariant
    ) -> Bool {
        guard status == .ok else { return false }
        switch invariant {
        case let .jsonKey(key):
            guard contentType == "application/json",
                  let object = try? JSONSerialization.jsonObject(with: body)
                    as? [String: Any] else { return false }
            return object[key] != nil
        case let .jsonString(key, expected):
            guard contentType == "application/json",
                  let object = try? JSONSerialization.jsonObject(with: body)
                    as? [String: Any] else { return false }
            return object[key] as? String == expected
        case let .jsonNonEmptyString(key):
            guard contentType == "application/json",
                  let object = try? JSONSerialization.jsonObject(with: body)
                    as? [String: Any] else { return false }
            return !(object[key] as? String ?? "").isEmpty
        case let .jsonArray(key, minimumCount):
            guard contentType == "application/json",
                  let object = try? JSONSerialization.jsonObject(with: body)
                    as? [String: Any] else { return false }
            return (object[key] as? [Any])?.count ?? -1 >= minimumCount
        case let .jsonArrayContains(key, field, expected):
            guard contentType == "application/json",
                  let object = try? JSONSerialization.jsonObject(with: body)
                    as? [String: Any],
                  let values = object[key] as? [[String: Any]] else {
                return false
            }
            return values.contains { $0[field] as? String == expected }
        case let .jsonNestedString(parent, key, expected):
            guard contentType == "application/json",
                  let object = try? JSONSerialization.jsonObject(with: body)
                    as? [String: Any] else { return false }
            return (object[parent] as? [String: Any])?[key] as? String == expected
        case let .jsonBoolean(key, value):
            guard contentType == "application/json",
                  let object = try? JSONSerialization.jsonObject(with: body)
                    as? [String: Any] else { return false }
            return object[key] as? Bool == value
        case let .jsonAccess(read, write):
            guard contentType == "application/json",
                  let object = try? JSONSerialization.jsonObject(with: body)
                    as? [String: Any] else { return false }
            return Set(object.keys) == ["read", "write"]
                && object["read"] as? Bool == read
                && object["write"] as? Bool == write
        case .jsonEmptyObject:
            return contentType == "application/json"
                && ((try? JSONSerialization.jsonObject(with: body) as? [String: Any])?.isEmpty == true)
        case .emptyBody:
            return body.isEmpty
        case let .blob(expected):
            return contentType == "application/octet-stream" && body == expected
        case .star:
            return contentType == SpaceSTARCodec.mediaType
                && body.starts(with: SpaceSTARCodec.magic)
        }
    }

    private func jsonObject(_ body: ByteBuffer) throws -> [String: Any] {
        try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(buffer: body))
                as? [String: Any]
        )
    }

    private func errorCode(_ body: ByteBuffer) throws -> String {
        try XCTUnwrap(jsonObject(body)["error"] as? String)
    }

    private func assertSemanticSecretsAbsent(
        _ body: ByteBuffer,
        nsid: String,
        sensitiveMaterial: [Data],
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        let response = Data(buffer: body)
        for (index, secret) in sensitiveMaterial.enumerated() where !secret.isEmpty {
            XCTAssertNil(
                response.range(of: secret),
                "\(nsid) leaked sensitive material \(index)",
                file: file,
                line: line
            )
        }
    }

    private func semanticSensitiveMaterial(
        headers: HTTPFields,
        fixture: Fixture,
        credential: String
    ) -> [Data] {
        var values = [
            credential,
            "matrix-private-record-sentinel",
            "delete-me",
            "matrix-create",
            "matrix-put",
            "matrix-batch",
        ]
        if let accessToken = fixture.semanticToken {
            values.append(accessToken)
        }
        if let authorization = headers[.authorization] {
            values.append(authorization)
            if let token = authorization.split(separator: " ", maxSplits: 1).last {
                values.append(String(token))
            }
        }
        if let dpop = headers[HTTPField.Name("DPoP")!] {
            values.append(dpop)
        }
        if let signature = headers[HTTPField.Name(SpaceHTTPSignature.signatureFieldName)!] {
            values.append(signature)
        }
        var material = values.map { Data($0.utf8) }
        if let blobPayload = fixture.blobPayload {
            material.append(blobPayload)
        }
        return material
    }

    private func percentEncode(_ value: String) -> String {
        value.addingPercentEncoding(withAllowedCharacters: .alphanumerics)!
    }

    private func packageRoot() -> URL {
        URL(filePath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
    }
}

private actor CompositionAttestationPolicy:
    SpaceCredentialClientAttestationPolicy
{
    let marker: String
    private var count = 0

    init(marker: String) {
        self.marker = marker
    }

    func verifiedClientID(
        for _: String?,
        authority _: String,
        now _: Date
    ) async throws -> String? {
        count += 1
        return marker
    }

    func invocationCount() -> Int {
        count
    }
}

/// Explicitly test-scoped continuity storage for synchronous configuration
/// parsing tests. The production `serve` path always supplies
/// `SQLiteControlDatabase`.
private actor TestPLCCredentialKeyContinuityStore:
    PLCCredentialKeyContinuityStore
{
    private var checkpoints:
        [String: PLCCredentialKeyContinuityCheckpoint] = [:]

    func advancePLCCredentialKeyContinuity(
        _ advance: PLCCredentialKeyContinuityAdvance
    ) async throws -> PLCCredentialKeyContinuityCheckpoint {
        if let existing = checkpoints[advance.checkpoint.issuer],
           existing.terminalCID != advance.checkpoint.terminalCID,
           !advance.auditCIDs.contains(existing.terminalCID) {
            throw PLCCredentialKeyContinuityStoreError.continuityViolation
        }
        checkpoints[advance.checkpoint.issuer] = advance.checkpoint
        return advance.checkpoint
    }

    func plcCredentialKeyContinuityCheckpoint(
        for issuer: String
    ) async throws -> PLCCredentialKeyContinuityCheckpoint? {
        checkpoints[issuer]
    }
}

private actor SemanticTokenCapture {
    private var delegation: String?
    private var credential: String?
    private var latestRevision: String?
    private var oplogRevisions: [String] = []
    private var recoverySTAR: VerifiedSpaceSTARRecovery?

    func setDelegation(_ value: String) {
        delegation = value
    }

    func setCredential(_ value: String) {
        credential = value
    }

    func setLatestRevision(_ value: String) {
        latestRevision = value
    }

    func setOplogRevisions(_ value: [String]) {
        oplogRevisions = value
    }

    func setRecoverySTAR(_ value: VerifiedSpaceSTARRecovery) {
        recoverySTAR = value
    }

    func values() -> (
        delegation: String?,
        credential: String?,
        latestRevision: String?,
        oplogRevisions: [String],
        recoverySTAR: VerifiedSpaceSTARRecovery?
    ) {
        (delegation, credential, latestRevision, oplogRevisions, recoverySTAR)
    }
}

private struct Fixture {
    let root: URL
    let control: SQLiteControlDatabase
    let directory: SQLitePreMigratedAccountDirectory
    let oauthRuntime: SwanOAuthRuntime
    let localRuntime: ServeLocalSpaceRuntime
    let localKey: P256.Signing.PrivateKey
    let localKEMKey: P256.KeyAgreement.PrivateKey
    let semanticSpace: SpaceURI?
    let lifecycleSpace: SpaceURI?
    let semanticScopes: Set<String>
    let semanticToken: String?
    let semanticTokenKey: P256.Signing.PrivateKey?
    let semanticTokenJWK: OAuthJSONWebKey?
    let blobCID: String?
    let blobPayload: Data?

    static func make(
        localDID: String,
        installSemanticState: Bool = false
    ) async throws -> Fixture {
        let root = FileManager.default.temporaryDirectory
            .appending(path: "ServePermissionedRuntimeCompositionTests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(
            at: root,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        let control = try await SQLiteControlDatabase(dataDirectory: root)
        do {
            let kek = Data(repeating: 0x5A, count: 32)
            let keyStore = try FileAccountKeyStore(
                root: root.appending(path: "keys"),
                configuration: try .init(activeKeyID: "composition", activeKey: kek)
            )
            let keys = try await AccountKeyProvisioner(keyStore: keyStore)
                .provisionInitial(accountDID: localDID)
            let localKey = try P256.Signing.PrivateKey(
                rawRepresentation: try await keyStore.key(for: keys.signingReference)
            )
            let localKEMKey = try await AccountKEMKeyProvider(keyStore: keyStore)
                .privateKey(accountDID: localDID)
            XCTAssertNotEqual(localKEMKey.rawRepresentation, localKey.rawRepresentation)
            _ = try await control.createAccount(try .init(
                did: localDID,
                canonicalHandle: "composition.example.com",
                passwordVerifier: "$argon2id$v=19$m=65536,t=2,p=1$abcdefghijklmnopqrstuv$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ",
                signingKey: .init(
                    purpose: .signing,
                    generation: keys.signingReference.generation
                ),
                rotationKey: .init(
                    purpose: .rotation,
                    generation: keys.rotationReference.generation
                ),
                createdAt: Date(timeIntervalSince1970: 1_750_000_000)
            ))
            let database = try await SQLiteAccountDatabase(
                dataDirectory: root,
                did: localDID
            )
            let semanticSpace: SpaceURI?
            let lifecycleSpace: SpaceURI?
            let semanticScopes: Set<String>
            let blobCID: String?
            let blobPayload: Data?
            do {
                if installSemanticState {
                let space = try SpaceURI(
                    authority: localDID,
                    spaceType: "app.bsky.bookmarks",
                    skey: "semantic-matrix"
                )
                let lifecycle = try SpaceURI(
                    authority: localDID,
                    spaceType: "app.bsky.bookmarks",
                    skey: "semantic-lifecycle"
                )
                let base = "space:\(space.spaceType)?authority=\(space.authority)&skey=\(space.skey)"
                let lifecycleBase = "space:\(lifecycle.spaceType)?authority=\(lifecycle.authority)&skey=\(lifecycle.skey)"
                let scopes: Set<String> = [
                    "atproto",
                    "space:*?authority=*&skey=*&action=read",
                    "\(base)&manage=create",
                    "\(lifecycleBase)&manage=create",
                    "\(lifecycleBase)&manage=update",
                    "\(lifecycleBase)&manage=delete",
                    "\(base)&action=read",
                    "\(base)&action=create&collection=app.bsky.feed.post",
                    "\(base)&action=update&collection=app.bsky.feed.post",
                    "\(base)&action=delete&collection=app.bsky.feed.post",
                ]
                let authorization = AuthorizationContext.accountOAuthForTesting(
                    subject: localDID,
                    scopes: scopes
                )
                _ = try await database.createSimpleSpace(
                    space: space,
                    owner: localDID,
                    configuration: try .init(readPolicy: .public, writePolicy: .public, appAccess: .open),
                    authorization: authorization
                )
                let repository = try DurableSpaceRepository(
                    database: database,
                    space: space,
                    author: localDID
                )
                let seed = try SpaceRecordURI(
                    space: space,
                    author: localDID,
                    collection: "app.bsky.feed.post",
                    rkey: "seed"
                )
                let deleteMe = try SpaceRecordURI(
                    space: space,
                    author: localDID,
                    collection: "app.bsky.feed.post",
                    rkey: "delete-me"
                )
                _ = try await repository.apply(
                    .put(
                        uri: seed,
                        value: Self.recordCBOR("matrix-private-record-sentinel")
                    ),
                    expectedRevision: 0,
                    requestID: UUID(),
                    wireRevision: try TID(tidString: "2222222222222"),
                    authorization: authorization
                )
                _ = try await repository.apply(
                    .put(uri: deleteMe, value: Self.recordCBOR("delete-me")),
                    expectedRevision: 1,
                    requestID: UUID(),
                    wireRevision: try TID(tidString: "2222222222223"),
                    authorization: authorization
                )
                let payload = Data("matrix-private-blob-sentinel".utf8)
                let blob = try await database.putBlob(payload, namespace: .space(space))
                semanticSpace = space
                lifecycleSpace = lifecycle
                semanticScopes = scopes
                blobCID = blob.cid
                blobPayload = payload
                } else {
                    semanticSpace = nil
                    lifecycleSpace = nil
                    semanticScopes = []
                    blobCID = nil
                    blobPayload = nil
                }
                try await database.close()
            } catch {
                try? await database.close()
                throw error
            }
            let mountedKEK = root.appending(path: "mounted-kek")
            try kek.base64URLEncodedString().data(using: .utf8)!.write(to: mountedKEK)
            try FileManager.default.setAttributes(
                [.posixPermissions: 0o600],
                ofItemAtPath: mountedKEK.path
            )
            let localRuntime = try await ServeLocalSpaceRuntime.make(
                keyDirectory: root.appending(path: "keys"),
                kekFile: mountedKEK,
                kekID: "composition",
                controlStore: control
            )
            let oauthRuntime = try SwanOAuthRuntime(
                controlStore: control,
                serverKey: Data(repeating: 0xA2, count: 32)
            )
            let semanticMaterial = installSemanticState
                ? try await issueToken(
                    runtime: oauthRuntime,
                    subject: localDID,
                    scopes: semanticScopes
                )
                : nil
            return Fixture(
                root: root,
                control: control,
                directory: try await .bootstrap(
                    dataDirectory: root,
                    controlStore: control,
                    publicIdentityVerifier: nil
                ),
                oauthRuntime: oauthRuntime,
                localRuntime: localRuntime,
                localKey: localKey,
                localKEMKey: localKEMKey,
                semanticSpace: semanticSpace,
                lifecycleSpace: lifecycleSpace,
                semanticScopes: semanticScopes,
                semanticToken: semanticMaterial?.token,
                semanticTokenKey: semanticMaterial?.key,
                semanticTokenJWK: semanticMaterial?.jwk,
                blobCID: blobCID,
                blobPayload: blobPayload
            )
        } catch {
            try? await control.close()
            try? FileManager.default.removeItem(at: root)
            throw error
        }
    }

    func close() async throws {
        try await directory.close()
        try await control.close()
    }

    func cleanup() {
        try? FileManager.default.removeItem(at: root)
    }

    private struct TokenMaterial {
        let token: String
        let key: P256.Signing.PrivateKey
        let jwk: OAuthJSONWebKey
    }

    private static func issueToken(
        runtime: SwanOAuthRuntime,
        subject: String,
        scopes: Set<String>
    ) async throws -> TokenMaterial {
        let key = P256.Signing.PrivateKey()
        let representation = key.publicKey.x963Representation
        let jwk = try OAuthJSONWebKey(
            x: Data(representation[1 ..< 33]).base64URLEncodedString(),
            y: Data(representation[33 ..< 65]).base64URLEncodedString()
        )
        let now = Date()
        let session = try OAuthValidatedSession(
            issuer: "https://swan.example",
            client: OAuthResolvedClientMetadata(
                metadata: try OAuthClientMetadata(
                    clientID: URL(string: "https://client.example/metadata")!,
                    redirectURIs: [URL(string: "https://client.example/callback")!],
                    grantTypes: ["authorization_code", "refresh_token"],
                    responseTypes: ["code"],
                    scopes: scopes,
                    dpopBoundAccessTokens: true
                ),
                keySet: nil
            ),
            redirectURI: URL(string: "https://client.example/callback")!,
            scopes: scopes,
            dpopProof: OAuthValidatedDPoPProof(
                keyThumbprint: jwk.thumbprint(),
                jwtID: "semantic-issue-\(UUID().uuidString)",
                issuedAt: now
            ),
            now: now
        )
        let tokens = try await runtime.tokenService.issue(
            subject: subject,
            session: session,
            now: now
        )
        return .init(token: tokens.accessToken, key: key, jwk: jwk)
    }

    private static func recordCBOR(_ text: String) -> Data {
        precondition(text.utf8.count < 256)
        let stringPrefix: [UInt8] = text.utf8.count < 24
            ? [UInt8(0x60 + text.utf8.count)]
            : [0x78, UInt8(text.utf8.count)]
        return Data([0xa1, 0x64, 0x74, 0x65, 0x78, 0x74] + stringPrefix)
            + Data(text.utf8)
    }
}
