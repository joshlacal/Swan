import Crypto
import Foundation
import Hummingbird
import HummingbirdTesting
import HTTPTypes
import Logging
import NIOCore
import Petrel
import PetrelCrypto
import PetrelRepo
import SwanCore
@testable import SwanHTTP
@testable import SwanOAuth
import SwanSQLite
import SwanSpaces
import XCTest
import SwanStorage

final class PermissionedRecordReadHTTPTests: XCTestCase, @unchecked Sendable {
    private static let alice = "did:plc:abcdefghijklmnopqrstuvwx"
    private static let bob = "did:plc:bcdefghijklmnopqrstuvwxy"
    private static let publicURL = URL(string: "https://swan.example")!
    private static let getPath = "/xrpc/com.atproto.space.getRecord"
    private static let listPath = "/xrpc/com.atproto.space.listRecords"
    private static let createPath = "/xrpc/com.atproto.space.createRecord"
    private static let putPath = "/xrpc/com.atproto.space.putRecord"
    private static let deletePath = "/xrpc/com.atproto.space.deleteRecord"
    private static let applyPath = "/xrpc/com.atproto.space.applyWrites"

    func testPermissionedWriteAdmissionReturnsTemporaryUnavailableBeforeDecode() async throws {
        let maximum = authenticatedSpaceWriteMaximumJSONBytes
        let admission = try PublicRepositoryJSONWriteAdmission(
            maximumConcurrentWrites: 1,
            maximumReservedRequestBytes: maximum
        )
        let policy = try SwanJSONWriteBodyPolicy(totalBodyTimeout: .seconds(5))
        let fixture = try await makeFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        do {
            let server = try makeServer(
                fixture,
                jsonWriteAdmission: admission,
                jsonWriteBodyPolicy: policy
            )
            XCTAssertTrue(server.jsonWriteAdmission === admission)
            XCTAssertTrue(server.jsonWriteBodyPolicy === policy)
            XCTAssertTrue(
                server.authenticatedSpaceRecords?.jsonWriteAdmission
                    === admission
            )
            XCTAssertTrue(
                server.authenticatedSpaceRecords?.jsonWriteBodyPolicy
                    === policy
            )
            let held = try XCTUnwrap(
                admission.reserve(maximumRequestBytes: maximum)
            )
            let app = server.buildApplication(
                logger: Logger(label: "PermissionedRecordWriteAdmissionTests")
            )
            let body = #"{"space":"\#(fixture.space.rawValue)","repo":"\#(Self.alice)","collection":"\#(Self.collection)","record":{"$type":"app.bsky.feed.post"}}"#
            try await app.test(.router) { client in
                let response = try await client.execute(
                    uri: Self.createPath,
                    method: .post,
                    headers: try writeHeaders(
                        fixture,
                        path: Self.createPath,
                        jti: "permissioned-write-admission"
                    ),
                    body: ByteBuffer(string: body)
                )
                XCTAssertEqual(response.status, .serviceUnavailable)
                XCTAssertEqual(
                    try self.jsonObject(response.body)["error"] as? String,
                    "temporarily_unavailable"
                )
            }
            held.release()
            XCTAssertEqual(admission.snapshot, .init(
                activeLeases: 0,
                reservedRequestBytes: 0
            ))
            try await close(fixture)
        } catch {
            try? await close(fixture)
            throw error
        }
    }

    func testPermissionedContentLengthDeclarationPolicyRejectsBeforeAdmission() {
        let maximum = authenticatedSpaceWriteMaximumJSONBytes
        for (name, values) in contentLengthRejectionCases(maximum: maximum) {
            XCTAssertFalse(acceptsAuthenticatedSpaceWriteContentLength(values), name)
        }
        XCTAssertTrue(acceptsAuthenticatedSpaceWriteContentLength([]), "missing")
        XCTAssertTrue(acceptsAuthenticatedSpaceWriteContentLength(["1"]), "valid")
        XCTAssertTrue(acceptsAuthenticatedSpaceWriteContentLength([String(maximum)]), "boundary")
    }

    func testPermissionedOversizedDeclarationRejectsBeforeAuthorizationAndDomain() async throws {
        let maximum = authenticatedSpaceWriteMaximumJSONBytes
        let admission = try PublicRepositoryJSONWriteAdmission(
            maximumConcurrentWrites: 1,
            maximumReservedRequestBytes: maximum
        )
        let fixture = try await makeFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        let directory = FailingPermissionedWriteDirectory(
            barrier: PermissionedCanonicalWriteBarrier()
        )
        do {
            let server = try makeServer(
                fixture,
                jsonWriteAdmission: admission,
                authenticatedDirectory: directory
            )
            let held = try XCTUnwrap(admission.reserve(maximumRequestBytes: maximum))
            let replayCount = try await oauthDPoPReplayCount(in: fixture.root)
            do {
                try await server.buildApplication(
                    logger: Logger(label: "PermissionedRecordWriteAdmissionTests.oversized-socket")
                ).test(.live) { client in
                    let response = try await executeRealSocketIncompleteHTTPBody(
                        port: try XCTUnwrap(client.port),
                        path: Self.createPath,
                        headers: try self.writeHeaders(
                            fixture,
                            path: Self.createPath,
                            jti: "permissioned-oversized-socket"
                        ),
                        declaredBodyBytes: maximum + 1,
                        emittedBody: "{"
                    )
                    XCTAssertEqual(response.statusCode, 400)
                    XCTAssertEqual(
                        try self.jsonObject(response.body)["error"] as? String,
                        "InvalidRequest"
                    )
                    XCTAssertEqual(response.emittedBodyBytes, 1)
                    XCTAssertEqual(
                        admission.snapshot,
                        .init(activeLeases: 1, reservedRequestBytes: maximum)
                    )
                    let finalReplayCount = try await oauthDPoPReplayCount(in: fixture.root)
                    let domainCallCount = await directory.domainCallCount
                    XCTAssertEqual(finalReplayCount, replayCount)
                    XCTAssertEqual(domainCallCount, 0)
                }
                held.release()
            } catch {
                held.release()
                throw error
            }
            try await close(fixture)
        } catch {
            try? await close(fixture)
            throw error
        }
    }

    func testServerSharesAdmissionAndDeadlineAcrossEveryJSONWriteCapability() async throws {
        let admission = try PublicRepositoryJSONWriteAdmission(
            maximumConcurrentWrites: 1,
            maximumReservedRequestBytes: authenticatedSpaceWriteMaximumJSONBytes
        )
        let policy = try SwanJSONWriteBodyPolicy(totalBodyTimeout: .seconds(7))
        let fixture = try await makeFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        do {
            let server = SwanHTTPServer(
                profile: try ProtocolProfile.load(
                    from: packageRoot().appending(
                        path: "Profiles/permissioned-data-0016-2026-07-30.json"
                    )
                ),
                configuration: .init(
                    host: "127.0.0.1",
                    port: 3_000,
                    publicURL: Self.publicURL
                ),
                oauthRuntime: fixture.runtime,
                authenticatedGetSpaceDirectory: fixture.directory,
                accountControlStore: fixture.control,
                publicRepositoryMutationDirectory: EmptyPublicMutationDirectory(),
                publicRepositoryMutationSignerProvider: UnavailableMutationSignerProvider(),
                jsonWriteAdmission: admission,
                jsonWriteBodyPolicy: policy
            )

            XCTAssertTrue(server.jsonWriteAdmission === admission)
            XCTAssertTrue(server.jsonWriteBodyPolicy === policy)
            XCTAssertTrue(server.publicRepositoryMutations?.jsonWriteAdmission === admission)
            XCTAssertTrue(server.publicRepositoryMutations?.jsonWriteBodyPolicy === policy)
            XCTAssertTrue(server.authenticatedSpaceRecords?.jsonWriteAdmission === admission)
            XCTAssertTrue(server.authenticatedSpaceRecords?.jsonWriteBodyPolicy === policy)
            XCTAssertTrue(server.authenticatedSimpleSpaceLifecycle?.jsonWriteAdmission === admission)
            XCTAssertTrue(server.authenticatedSimpleSpaceLifecycle?.jsonWriteBodyPolicy === policy)
            try await close(fixture)
        } catch {
            try? await close(fixture)
            throw error
        }
    }

    func testPermissionedCanonicalLeaseReleasesAfterAuthorizationAndHandlerFailures() async throws {
        let maximum = authenticatedSpaceWriteMaximumJSONBytes
        let admission = try PublicRepositoryJSONWriteAdmission(
            maximumConcurrentWrites: 1,
            maximumReservedRequestBytes: maximum
        )
        let fixture = try await makeFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        do {
            let barrier = PermissionedCanonicalWriteBarrier()
            let directory = FailingPermissionedWriteDirectory(barrier: barrier)
            let server = try makeServer(
                fixture,
                jsonWriteAdmission: admission,
                authenticatedDirectory: directory
            )
            let app = server.buildApplication(
                logger: Logger(label: "PermissionedRecordWriteAdmissionTests.canonical")
            )
            let body = #"{"space":"\#(fixture.space.rawValue)","repo":"\#(Self.alice)","collection":"\#(Self.collection)","rkey":"lease-held","record":{"$type":"app.bsky.feed.post","text":"canonical"}}"#

            try await app.test(.router) { client in
                let blocked = Task {
                    try await client.execute(
                        uri: Self.putPath,
                        method: .post,
                        headers: try self.writeHeaders(
                            fixture,
                            path: Self.putPath,
                            jti: "canonical-handler-failure"
                        ),
                        body: ByteBuffer(string: body)
                    )
                }
                try await barrier.waitUntilEntered()
                let canonicalByteCount = await barrier.canonicalByteCount
                XCTAssertGreaterThan(canonicalByteCount, 0)
                XCTAssertEqual(
                    admission.snapshot,
                    .init(activeLeases: 1, reservedRequestBytes: maximum)
                )
                await barrier.release()
                let failed = try await blocked.value
                XCTAssertEqual(failed.status, .serviceUnavailable)
                XCTAssertEqual(
                    admission.snapshot,
                    .init(activeLeases: 0, reservedRequestBytes: 0)
                )

                let fakeToken = "opaque-token-that-does-not-exist"
                var deniedHeaders = try self.signedHeaders(
                    token: fakeToken,
                    key: fixture.aliceKey,
                    jwk: fixture.aliceJWK,
                    path: Self.putPath,
                    nonce: fixture.runtime.dpopNonceService.issue(),
                    jti: "canonical-authorization-failure",
                    method: "POST"
                )
                deniedHeaders[.contentType] = "application/json"
                let denied = try await client.execute(
                    uri: Self.putPath,
                    method: .post,
                    headers: deniedHeaders,
                    body: ByteBuffer(string: body)
                )
                XCTAssertEqual(denied.status, .unauthorized)
                XCTAssertEqual(
                    admission.snapshot,
                    .init(activeLeases: 0, reservedRequestBytes: 0)
                )
            }
            try await close(fixture)
        } catch {
            try? await close(fixture)
            throw error
        }
    }
    private static let collection = "app.bsky.feed.post"
    private static let otherCollection = "app.example.records.item"

    func testDurableOAuthGetAndListUseExactWireProjectionAndReferencePagination() async throws {
        let fixture = try await makeFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        do {
            let app = try makeServer(fixture).buildApplication(
                logger: Logger(label: "PermissionedRecordReadHTTPTests.success")
            )
            let getURI = getURI(fixture, collection: Self.collection, rkey: "first")
            let getHeaders = try signedHeaders(fixture, subject: Self.alice, path: Self.getPath, jti: "get-success")
            let listHeaders = try signedHeaders(fixture, subject: Self.alice, path: Self.listPath, jti: "list-default")

            try await app.test(.router) { client in
                try await client.execute(uri: getURI, method: .get, headers: getHeaders) { response in
                    XCTAssertEqual(response.status, .ok)
                    self.assertNoStore(response)
                    let body = try self.jsonObject(response.body)
                    XCTAssertEqual(Set(body.keys), ["uri", "cid", "value"])
                    XCTAssertEqual(body["uri"] as? String, fixture.recordURIs[0].rawValue)
                    XCTAssertNotNil(body["cid"] as? String)
                    XCTAssertEqual((body["value"] as? [String: Any])?["text"] as? String, "first")
                    XCTAssertFalse(String(decoding: response.body.readableBytesView, as: UTF8.self).contains("$type"))
                }

                try await client.execute(uri: listURI(fixture, limit: 2), method: .get, headers: listHeaders) { response in
                    XCTAssertEqual(response.status, .ok)
                    self.assertNoStore(response)
                    let body = try self.jsonObject(response.body)
                    let records = try XCTUnwrap(body["records"] as? [[String: Any]])
                    XCTAssertEqual(records.count, 2)
                    // The pinned reader is descending by default.
                    XCTAssertEqual(records.map { "\($0["collection"] as! String)/\($0["rkey"] as! String)" }, [
                        "\(Self.otherCollection)/third",
                        "\(Self.collection)/second",
                    ])
                    XCTAssertEqual(body["cursor"] as? String, fixture.recordURIs[1].rawValue)
                    XCTAssertFalse(records.flatMap(\.keys).contains("$type"))
                }

                let nextHeaders = try self.signedHeaders(fixture, subject: Self.alice, path: Self.listPath, jti: "list-next")
                try await client.execute(
                    uri: self.listURI(fixture, limit: 2, cursor: fixture.recordURIs[1].rawValue),
                    method: .get,
                    headers: nextHeaders
                ) { response in
                    XCTAssertEqual(response.status, .ok)
                    let records = try XCTUnwrap((try self.jsonObject(response.body))["records"] as? [[String: Any]])
                    XCTAssertEqual(records.map { $0["rkey"] as? String }, ["first"])
                    XCTAssertNil((try self.jsonObject(response.body))["cursor"])
                }


                let excludedHeaders = try self.signedHeaders(fixture, subject: Self.alice, path: Self.listPath, jti: "list-excluded")
                try await client.execute(
                    uri: self.listURI(fixture, collection: Self.collection, excludeValues: true),
                    method: .get,
                    headers: excludedHeaders
                ) { response in
                    XCTAssertEqual(response.status, .ok)
                    let records = try XCTUnwrap((try self.jsonObject(response.body))["records"] as? [[String: Any]])
                    XCTAssertTrue(records.allSatisfy { $0["value"] == nil })
                }
            }
            try await close(fixture)
        } catch {
            try? await close(fixture)
            throw error
        }
    }

    func testByteLimitedRecordPageStillReturnsAContinuationCursor() async throws {
        let fixture = try await makeFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        do {
            // Five values exceed the four MiB read budget, even when the
            // response omits values. Every stored CID must still be verified.
            let database = try await SQLiteAccountDatabase(dataDirectory: fixture.root, did: Self.alice)
            do {
                let value = try DAGCBOR.encodeValue(OrderedCBORMap(entries: [
                    (key: "text", value: String(repeating: "x", count: 850 * 1024))
                ]))
                let cid = CID.fromDAGCBOR(value).string
                for index in 0..<5 {
                    let uri = try SpaceRecordURI(
                        space: fixture.space, author: Self.alice,
                        collection: Self.collection, rkey: "z-\(index)"
                    )
                    _ = try await database.apply(
                        space: fixture.space, author: Self.alice, expectedRevision: UInt64(3 + index),
                        requestID: UUID(), wireRevision: try tid(3 + index),
                        writes: [.create(uri: uri, value: value, cid: cid)]
                    )
                }
                try await database.close()
            } catch {
                try? await database.close()
                throw error
            }

            let app = try makeServer(fixture).buildApplication(
                logger: Logger(label: "PermissionedRecordReadHTTPTests.byteBudget")
            )
            try await app.test(.live) { client in
                var cursor: String?
                var keys: [String] = []
                // Short first page, then exactly three records, then the
                // terminal empty page used by the existing count-limit rule.
                for (index, limit) in [10, 3, 3].enumerated() {
                    let response = try await client.execute(
                        uri: self.listURI(
                            fixture, collection: Self.collection, limit: limit,
                            cursor: cursor, excludeValues: index != 1
                        ),
                        method: .get,
                        headers: try self.signedHeaders(
                            fixture, subject: Self.alice, path: Self.listPath,
                            jti: "list-byte-budget-\(index)"
                        )
                    )
                    XCTAssertEqual(response.status, .ok)
                    let body = try self.jsonObject(response.body)
                    let records = try XCTUnwrap(body["records"] as? [[String: Any]])
                    XCTAssertEqual(records.count, [4, 3, 0][index])
                    if index == 1 {
                        XCTAssertTrue(records.allSatisfy { $0["value"] != nil })
                    } else {
                        XCTAssertTrue(records.allSatisfy { $0["value"] == nil })
                    }
                    let pageKeys = try records.map { try XCTUnwrap($0["rkey"] as? String) }
                    keys += pageKeys
                    if let last = pageKeys.last {
                        let next = try XCTUnwrap(body["cursor"] as? String)
                        XCTAssertNotEqual(next, cursor)
                        XCTAssertEqual(try SpaceRecordURI(next).rkey, last)
                        cursor = next
                    } else {
                        XCTAssertNil(body["cursor"])
                    }
                }
                XCTAssertEqual(keys, ["z-4", "z-3", "z-2", "z-1", "z-0", "second", "first"])
            }
            try await close(fixture)
        } catch {
            try? await close(fixture)
            throw error
        }
    }

    func testRecordPageRejectsARepeatedCursorOrRow() async throws {
        let fixture = try await makeFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        do {
            let value = recordCBOR("first")
            let record = SpaceRecord(
                uri: fixture.recordURIs[0], value: value,
                cid: CID.fromDAGCBOR(value).string, revision: 1
            )
            // This directory only implements records(). Its default page
            // must still be checked before publishing a continuation.
            for (index, rows) in [[record], [record, record]].enumerated() {
                let directory = FailingPermissionedWriteDirectory(
                    barrier: PermissionedCanonicalWriteBarrier(), listedRecords: rows
                )
                let app = try makeServer(fixture, authenticatedDirectory: directory)
                    .buildApplication(logger: Logger(label: "PermissionedRecordReadHTTPTests.repeated"))
                try await app.test(.router) { client in
                    let response = try await client.execute(
                        uri: self.listURI(
                            fixture, collection: Self.collection, limit: rows.count,
                            cursor: index == 0 ? record.uri.rawValue : nil
                        ),
                        method: .get,
                        headers: try self.signedHeaders(
                            fixture, subject: Self.alice, path: Self.listPath,
                            jti: "list-stalled-cursor-\(index)"
                        )
                    )
                    XCTAssertEqual(response.status, .serviceUnavailable)
                    XCTAssertNil(try self.jsonObject(response.body)["cursor"])
                }
            }
            try await close(fixture)
        } catch {
            try? await close(fixture)
            throw error
        }
    }

    func testReadSelfGrantsIgnoreCollectionsButCannotRevealOtherRepositoriesOrAuthorities() async throws {
        let fixture = try await makeFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        do {
            let app = try makeServer(fixture).buildApplication(
                logger: Logger(label: "PermissionedRecordReadHTTPTests.scope")
            )
            let broadOther = try signedHeaders(fixture, subject: Self.bob, path: Self.getPath, jti: "other-repository")
            let narrowScope = "space:app.bsky.bookmarks?authority=\(Self.alice)&skey=record-read&action=read_self&collection=\(Self.collection)"
            let narrow = try await issueToken(fixture.runtime, subject: Self.alice, scopes: [narrowScope])
            let narrowGet = try signedHeaders(
                token: narrow.token,
                key: narrow.key,
                jwk: narrow.jwk,
                path: Self.getPath,
                nonce: fixture.runtime.dpopNonceService.issue(),
                jti: "narrow-get"
            )
            let narrowList = try signedHeaders(
                token: narrow.token,
                key: narrow.key,
                jwk: narrow.jwk,
                path: Self.listPath,
                nonce: fixture.runtime.dpopNonceService.issue(),
                jti: "narrow-list"
            )
            let narrowOtherCollection = try signedHeaders(
                token: narrow.token,
                key: narrow.key,
                jwk: narrow.jwk,
                path: Self.getPath,
                nonce: fixture.runtime.dpopNonceService.issue(),
                jti: "narrow-other"
            )
            let narrowForeignAuthority = try signedHeaders(
                token: narrow.token,
                key: narrow.key,
                jwk: narrow.jwk,
                path: Self.getPath,
                nonce: fixture.runtime.dpopNonceService.issue(),
                jti: "narrow-foreign-authority"
            )

            try await app.test(.router) { client in
                try await client.execute(
                    uri: self.getURI(fixture, collection: Self.collection, rkey: "first"),
                    method: .get,
                    headers: broadOther
                ) { response in
                    XCTAssertEqual(response.status, .notFound)
                    self.assertNoStore(response)
                    XCTAssertEqual(try self.errorCode(response.body), "SpaceNotFound")
                }
                try await client.execute(
                    uri: self.getURI(fixture, collection: Self.collection, rkey: "first"),
                    method: .get,
                    headers: narrowGet
                ) { response in
                    XCTAssertEqual(response.status, .ok)
                    self.assertNoStore(response)
                }
                try await client.execute(
                    uri: self.listURI(fixture, collection: Self.collection),
                    method: .get,
                    headers: narrowList
                ) { response in
                    XCTAssertEqual(response.status, .ok)
                    let records = try XCTUnwrap((try self.jsonObject(response.body))["records"] as? [[String: Any]])
                    XCTAssertEqual(records.count, 2)
                }
                try await client.execute(
                    uri: self.getURI(fixture, collection: Self.otherCollection, rkey: "third"),
                    method: .get,
                    headers: narrowOtherCollection
                ) { response in
                    XCTAssertEqual(response.status, .ok)
                    self.assertNoStore(response)
                    XCTAssertNotNil((try self.jsonObject(response.body))["value"])
                }
                // The record exists in Alice's opened repository, but an
                // exact grant for Alice's space cannot be replayed against a
                // space with Bob as authority.
                try await client.execute(
                    uri: self.getURI(
                        fixture,
                        space: fixture.foreignSpace,
                        collection: Self.collection,
                        rkey: "foreign"
                    ),
                    method: .get,
                    headers: narrowForeignAuthority
                ) { response in
                    XCTAssertEqual(response.status, .unauthorized)
                    self.assertNoStore(response)
                    XCTAssertEqual(try self.errorCode(response.body), "Unauthorized")
                }
            }
            try await close(fixture)
        } catch {
            try? await close(fixture)
            throw error
        }
    }

    /// Renamed and re-aimed. It previously asserted that a bare or action-less
    /// `space:` scope **could not be minted at all**, which encoded the retired
    /// `isIssuableQualified` gate (§9-D21): "issuable" is no longer a predicate,
    /// so admission now accepts these shapes and the old assertion fails for the
    /// right reason.
    ///
    /// The property that survives the retirement — and the one that actually
    /// protects anything — is that such a grant **authorizes no write**. It is
    /// not enforced at issuance any more; it is enforced by the matcher, because
    /// an empty `collection` list means NO write targets rather than "all
    /// collections" (M5). §9-D21's whole argument is that the dangers moved to
    /// the right layer rather than disappearing, so this is where the assertion
    /// belongs.
    func testBareAndActionUnqualifiedSpaceScopesAuthorizeNoWrite() async throws {
        let fixture = try await makeFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        do {
            // Both shapes now MINT — that is the §9-D21 change, asserted rather
            // than merely tolerated, so a future re-tightening at issuance shows
            // up here instead of silently narrowing the accept set.
            let unqualified = [
                "space:app.bsky.bookmarks",
                "space:app.bsky.bookmarks?authority=\(Self.alice)&skey=record-read",
            ]
            for scope in unqualified {
                XCTAssertNoThrow(
                    try {
                        _ = SwanScopePermissions(rawScopes: [scope], subject: Self.alice)
                    }(),
                    "§9-D21: an unqualified space scope is admitted; it is not an issuance error"
                )

                let permissions = SwanScopePermissions(
                    rawScopes: ["atproto", scope],
                    subject: Self.alice
                )
                XCTAssertTrue(
                    permissions.rejected.isEmpty,
                    "the scope parses — this test is about what it GRANTS, not whether it is legal"
                )

                // The property that matters: no write target, in any collection.
                for verb in [
                    SpaceScopeTarget.Operation.RecordWrite.create,
                    .update,
                    .delete,
                ] {
                    XCTAssertFalse(
                        permissions.allowsSpace(
                            SpaceScopeTarget(
                                type: "app.bsky.bookmarks",
                                authority: Self.alice,
                                skey: "record-read",
                                operation: .write(verb, collection: Self.collection)
                            )
                        ),
                        """
                        M5: an empty `collection` list means NO write targets, not \
                        "all collections". If this ever passes, a bare space grant \
                        has become a write grant — which is the amplification the \
                        retired issuance gate used to prevent by accident and the \
                        matcher must now prevent on purpose (§9-D21).
                        """
                    )
                }

                // ... and it must not become a delegation exchange either: the
                // action list is defaulted, never a stated single `action=read`.
                XCTAssertFalse(
                    permissions.allowsSpace(
                        SpaceScopeTarget(
                            type: "app.bsky.bookmarks",
                            authority: Self.alice,
                            skey: "*",
                            operation: .delegationExchange
                        )
                    ),
                    "§7.3 W1/W3: a defaulted action set is not a stated single `action=read`"
                )
            }
            try await close(fixture)
        } catch {
            try? await close(fixture)
            throw error
        }
    }

    func testRecordReadInputAndAuthorizationFailuresStayOpaqueAndClosed() async throws {
        let fixture = try await makeFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        do {
            let app = try makeServer(fixture).buildApplication(
                logger: Logger(label: "PermissionedRecordReadHTTPTests.failures")
            )
            let validGet = getURI(fixture, collection: Self.collection, rkey: "first")
            let validList = listURI(fixture)
            let invalidGetQueries = [
                "",
                "space=bad&repo=\(Self.alice)&collection=\(Self.collection)&rkey=first",
                "space=\(percentEncode(fixture.space.rawValue))&repo=\(Self.alice)&repo=\(Self.alice)&collection=\(Self.collection)&rkey=first",
                "space=%&repo=\(Self.alice)&collection=\(Self.collection)&rkey=first",
                "space=\(percentEncode(fixture.space.rawValue))&repo=\(Self.alice)&collection=\(Self.collection)&rkey=first&other=value",
            ]
            let invalidListQueries = [
                "space=\(percentEncode(fixture.space.rawValue))&repo=\(Self.alice)&limit=0",
                "space=\(percentEncode(fixture.space.rawValue))&repo=\(Self.alice)&limit=1001",
                "space=\(percentEncode(fixture.space.rawValue))&repo=\(Self.alice)&reverse=true",
            ]
            let invalidCursorQuery = "space=\(percentEncode(fixture.space.rawValue))&repo=\(Self.alice)&cursor=not-an-at-uri"
            let missingProof = authorizationHeaders(token: fixture.aliceToken)
            let replay = try signedHeaders(fixture, subject: Self.alice, path: Self.getPath, jti: "replay")
            let badTarget = try signedHeaders(fixture, subject: Self.alice, path: "/xrpc/not-this", jti: "bad-target")
            let expired = try signedHeaders(
                fixture,
                subject: Self.alice,
                path: Self.getPath,
                jti: "expired-proof",
                issuedAt: Date(timeIntervalSinceNow: -3_600)
            )

            try await app.test(.router) { client in
                for query in invalidGetQueries {
                    let suffix = query.isEmpty ? "" : "?\(query)"
                    try await client.execute(uri: "\(Self.getPath)\(suffix)", method: .get) { response in
                        XCTAssertEqual(response.status, .badRequest, query)
                        self.assertNoStore(response)
                        XCTAssertEqual(try self.errorCode(response.body), "InvalidRequest")
                    }
                }
                for query in invalidListQueries {
                    try await client.execute(uri: "\(Self.listPath)?\(query)", method: .get) { response in
                        XCTAssertEqual(response.status, .badRequest, query)
                        self.assertNoStore(response)
                        XCTAssertEqual(try self.errorCode(response.body), "InvalidRequest")
                    }
                }
                try await client.execute(uri: "\(Self.listPath)?\(invalidCursorQuery)", method: .get) { response in
                    XCTAssertEqual(response.status, .badRequest)
                    self.assertNoStore(response)
                    XCTAssertEqual(try self.errorCode(response.body), "InvalidCursor")
                }
                try await client.execute(uri: validGet, method: .get, headers: missingProof) { response in
                    XCTAssertEqual(response.status, .unauthorized)
                    self.assertNoStore(response)
                    XCTAssertEqual(response.headers[.wwwAuthenticate], "DPoP error=\"use_dpop_nonce\"")
                    XCTAssertNotNil(response.headers[HTTPField.Name("DPoP-Nonce")!])
                }
                try await client.execute(uri: validGet, method: .get, headers: badTarget) { response in
                    XCTAssertEqual(response.status, .unauthorized)
                    self.assertNoStore(response)
                    XCTAssertEqual(try self.errorCode(response.body), "Unauthorized")
                }
                try await client.execute(uri: validGet, method: .get, headers: expired) { response in
                    XCTAssertEqual(response.status, .unauthorized)
                    self.assertNoStore(response)
                    XCTAssertEqual(try self.errorCode(response.body), "Unauthorized")
                }
                let missingHeaders = try self.signedHeaders(fixture, subject: Self.alice, path: Self.getPath, jti: "missing-record")
                try await client.execute(
                    uri: self.getURI(fixture, collection: Self.collection, rkey: "missing"),
                    method: .get,
                    headers: missingHeaders
                ) { response in
                    XCTAssertEqual(response.status, .notFound)
                    self.assertNoStore(response)
                    XCTAssertEqual(try self.errorCode(response.body), "RecordNotFound")
                }
                try await client.execute(uri: validGet, method: .get, headers: replay) { response in
                    XCTAssertEqual(response.status, .ok)
                }
                try await client.execute(uri: validGet, method: .get, headers: replay) { response in
                    XCTAssertEqual(response.status, .unauthorized)
                    self.assertNoStore(response)
                    XCTAssertEqual(try self.errorCode(response.body), "Unauthorized")
                }
                let malformedCursorHeaders = try self.signedHeaders(fixture, subject: Self.alice, path: Self.listPath, jti: "cursor-invalid")
                try await client.execute(
                    uri: "\(validList)&cursor=not-a-valid-cursor",
                    method: .get,
                    headers: malformedCursorHeaders
                ) { response in
                    XCTAssertEqual(response.status, .badRequest)
                    XCTAssertEqual(try self.errorCode(response.body), "InvalidCursor")
                }
                try await client.execute(uri: validList, method: .post) { response in
                    XCTAssertEqual(response.status, .notFound)
                    self.assertNoStore(response)
                    XCTAssertEqual(try self.errorCode(response.body), "permissioned_endpoint_unavailable")
                }
            }

            _ = try await fixture.control.transitionStatus(
                did: Self.alice,
                to: .deactivated,
                declaration: .init(),
                now: Date()
            )
            let inactive = try signedHeaders(fixture, subject: Self.alice, path: Self.listPath, jti: "inactive")
            try await app.test(.router) { client in
                try await client.execute(uri: validList, method: .get, headers: inactive) { response in
                    XCTAssertEqual(response.status, .unauthorized)
                    self.assertNoStore(response)
                    XCTAssertEqual(try self.errorCode(response.body), "Unauthorized")
                }
                // The general public repository route has no permissioned
                // backing and cannot reveal a value by substituting its URI.
                try await client.execute(
                    uri: "/xrpc/com.atproto.repo.getRecord?repo=\(Self.alice)&collection=\(Self.collection)&rkey=first",
                    method: .get
                ) { response in
                    XCTAssertEqual(response.status, .serviceUnavailable)
                    XCTAssertEqual(try self.errorCode(response.body), "public_data_pending")
                    XCTAssertFalse(String(decoding: response.body.readableBytesView, as: UTF8.self).contains("first"))
                }
            }
            try await close(fixture)
        } catch {
            try? await close(fixture)
            throw error
        }
    }

    func testUnavailablePreopenedDirectoryStaysClosedWithoutRecreatingAccountDatabase() async throws {
        let fixture = try await makeFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        do {
            let app = try makeServer(fixture).buildApplication(
                logger: Logger(label: "PermissionedRecordReadHTTPTests.unavailable")
            )
            let accountPath = SQLiteLayout.accountDatabase(in: fixture.root, did: Self.alice)
            try FileManager.default.removeItem(at: accountPath)
            let headers = try signedHeaders(fixture, subject: Self.alice, path: Self.getPath, jti: "missing-db")
            try await app.test(.router) { client in
                try await client.execute(
                    uri: self.getURI(fixture, collection: Self.collection, rkey: "first"),
                    method: .get,
                    headers: headers
                ) { response in
                    XCTAssertEqual(response.status, .serviceUnavailable)
                    self.assertNoStore(response)
                    XCTAssertEqual(try self.errorCode(response.body), "temporarily_unavailable")
                }
            }
            XCTAssertFalse(FileManager.default.fileExists(atPath: accountPath.path))

            let profile = try ProtocolProfile.load(
                from: packageRoot().appending(path: "Profiles/permissioned-data-0016-2026-07-03.json")
            )
            let closed = SwanHTTPServer(
                profile: profile,
                configuration: .init(host: "127.0.0.1", port: 3_000, publicURL: Self.publicURL),
                oauthRuntime: fixture.runtime
            ).buildApplication(logger: Logger(label: "PermissionedRecordReadHTTPTests.closed"))
            try await closed.test(.router) { client in
                try await client.execute(
                    uri: self.listURI(fixture),
                    method: .get
                ) { response in
                    XCTAssertEqual(response.status, .serviceUnavailable)
                    self.assertNoStore(response)
                    XCTAssertEqual(try self.errorCode(response.body), "permissioned_data_pending")
                }
            }
            try await fixture.directory.close()
            try await fixture.control.close()
        } catch {
            try? await fixture.directory.close()
            try? await fixture.control.close()
            throw error
        }
    }

    func testCreateRecordKeepsRevisionConflictsAndOtherFailuresDistinct() async throws {
        let fixture = try await makeFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        do {
            let cases: [(SwanError, HTTPResponse.Status, String)] = [
                (.conflict(expected: 3, actual: 4), .conflict, "ConcurrentWrite"),
                (.malformed("wire revision must advance"), .badRequest, "InvalidRequest"),
                (.unauthorized("write denied"), .unauthorized, "Unauthorized"),
            ]
            let create = #"{"space":"\#(fixture.space.rawValue)","repo":"\#(Self.alice)","collection":"\#(Self.collection)","rkey":"fresh","record":{"$type":"app.bsky.feed.post","text":"new"}}"#
            for (index, (failure, status, code)) in cases.enumerated() {
                let directory = FailingPermissionedWriteDirectory(
                    barrier: PermissionedCanonicalWriteBarrier(), writeFailure: failure
                )
                let app = try makeServer(fixture, authenticatedDirectory: directory)
                    .buildApplication(logger: Logger(label: "PermissionedRecordWriteHTTPTests.failure"))
                try await app.test(.router) { client in
                    try await client.execute(
                        uri: Self.createPath, method: .post,
                        headers: try self.writeHeaders(fixture, path: Self.createPath, jti: "failure-\(index)"),
                        body: ByteBuffer(string: create)
                    ) { response in
                        XCTAssertEqual(response.status, status)
                        XCTAssertEqual(try self.errorCode(response.body), code)
                        self.assertNoStore(response)
                    }
                }
            }
            try await close(fixture)
        } catch {
            try? await close(fixture)
            throw error
        }
    }

    func testAuthenticatedWriteEndpointsPersistCanonicalPrivateRecordsAndFailAtomically() async throws {
        let fixture = try await makeFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        do {
            let app = try makeServer(fixture).buildApplication(logger: Logger(label: "PermissionedRecordWriteHTTPTests"))
            let rkey = "created"
            let createdURI = "\(fixture.space.rawValue)/\(Self.alice)/\(Self.collection)/\(rkey)"
            let create = #"{"space":"\#(fixture.space.rawValue)","repo":"\#(Self.alice)","collection":"\#(Self.collection)","rkey":"\#(rkey)","record":{"$type":"app.bsky.feed.post","text":"created"}}"#
            let createHeaders = try writeHeaders(fixture, path: Self.createPath, jti: "create")
            try await app.test(.router) { client in
                try await client.execute(uri: Self.createPath, method: .post, headers: createHeaders, body: ByteBuffer(string: create)) { response in
                    XCTAssertEqual(response.status, .ok)
                    self.assertNoStore(response)
                    let body = try self.jsonObject(response.body)
                    XCTAssertEqual(body["uri"] as? String, createdURI)
                    XCTAssertNotNil(body["cid"] as? String)
                }
                // A duplicate is actionable for clients retrying enrollment.
                // Even a duplicate in the second position aborts the batch.
                let duplicateBatch = #"""
                {"space":"\#(fixture.space.rawValue)","repo":"\#(Self.alice)","writes":[
                  {"$type":"com.atproto.space.applyWrites#create","collection":"\#(Self.collection)","rkey":"rolled-back","value":{"$type":"app.bsky.feed.post","text":"no"}},
                  {"$type":"com.atproto.space.applyWrites#create","collection":"\#(Self.collection)","rkey":"\#(rkey)","value":{"$type":"app.bsky.feed.post","text":"replaced"}}
                ]}
                """#
                for (index, (path, body)) in [(Self.createPath, create), (Self.applyPath, duplicateBatch)].enumerated() {
                    try await client.execute(
                        uri: path, method: .post,
                        headers: try self.writeHeaders(fixture, path: path, jti: "duplicate-create-\(index)"),
                        body: ByteBuffer(string: body)
                    ) { response in
                        XCTAssertEqual(response.status, .badRequest)
                        XCTAssertEqual(try self.errorCode(response.body), "RecordAlreadyExists")
                        self.assertNoStore(response)
                    }
                }
                try await client.execute(
                    uri: self.getURI(fixture, collection: Self.collection, rkey: "rolled-back"),
                    method: .get, headers: try self.signedHeaders(
                        fixture, subject: Self.alice, path: Self.getPath, jti: "duplicate-rollback-read"
                    )
                ) { response in
                    XCTAssertEqual(response.status, .notFound)
                    XCTAssertEqual(try self.errorCode(response.body), "RecordNotFound")
                }
                let getHeaders = try self.signedHeaders(fixture, subject: Self.alice, path: Self.getPath, jti: "created-read")
                try await client.execute(uri: self.getURI(fixture, collection: Self.collection, rkey: rkey), method: .get, headers: getHeaders) { response in
                    XCTAssertEqual(response.status, .ok)
                    let value = try XCTUnwrap((try self.jsonObject(response.body))["value"] as? [String: Any])
                    XCTAssertEqual(value["$type"] as? String, "app.bsky.feed.post")
                    XCTAssertEqual(value["text"] as? String, "created")
                }

                let put = #"{"space":"\#(fixture.space.rawValue)","repo":"\#(Self.alice)","collection":"\#(Self.collection)","rkey":"\#(rkey)","record":{"$type":"app.bsky.feed.post","text":"updated"}}"#
                try await client.execute(uri: Self.putPath, method: .post, headers: try self.writeHeaders(fixture, path: Self.putPath, jti: "put"), body: ByteBuffer(string: put)) { response in
                    XCTAssertEqual(response.status, .ok)
                    XCTAssertEqual((try self.jsonObject(response.body))["uri"] as? String, createdURI)
                }

                let apply = #"{"space":"\#(fixture.space.rawValue)","repo":"\#(Self.alice)","writes":[{"$type":"com.atproto.space.applyWrites#create","collection":"\#(Self.collection)","rkey":"batch","value":{"$type":"app.bsky.feed.post","text":"one"}},{"$type":"com.atproto.space.applyWrites#update","collection":"\#(Self.collection)","rkey":"batch","value":{"$type":"app.bsky.feed.post","text":"two"}}]}"#
                try await client.execute(uri: Self.applyPath, method: .post, headers: try self.writeHeaders(fixture, path: Self.applyPath, jti: "apply"), body: ByteBuffer(string: apply)) { response in
                    XCTAssertEqual(response.status, .ok)
                    let results = try XCTUnwrap((try self.jsonObject(response.body))["results"] as? [[String: Any]])
                    XCTAssertEqual(results.count, 2)
                    XCTAssertEqual(results.map { $0["$type"] as? String }, ["com.atproto.space.applyWrites#createResult", "com.atproto.space.applyWrites#updateResult"])
                }

                // COMPAT SHIM (anchor policy): the reference crate spells each
                // write as `{"action":"create",...}` with an empty `rkey`
                // meaning auto-TID — bulleted.app's exact emission, captured
                // off the wire. The dialect maps onto the lexicon's `$type`
                // union at decode; a bogus action never maps and refuses.
                let actionDialect = #"{"space":"\#(fixture.space.rawValue)","repo":"\#(Self.alice)","writes":[{"action":"create","collection":"\#(Self.collection)","rkey":"","value":{"$type":"app.bsky.feed.post","text":"crate dialect"}}]}"#
                try await client.execute(uri: Self.applyPath, method: .post, headers: try self.writeHeaders(fixture, path: Self.applyPath, jti: "apply-action-dialect"), body: ByteBuffer(string: actionDialect)) { response in
                    XCTAssertEqual(response.status, .ok)
                    let results = try XCTUnwrap((try self.jsonObject(response.body))["results"] as? [[String: Any]])
                    XCTAssertEqual(results.count, 1)
                    XCTAssertEqual(results.first?["$type"] as? String, "com.atproto.space.applyWrites#createResult")
                    let uri = try XCTUnwrap(results.first?["uri"] as? String)
                    XCTAssertFalse(uri.hasSuffix("/"), "an empty crate-dialect rkey must auto-generate a TID")
                }
                let bogusAction = #"{"space":"\#(fixture.space.rawValue)","repo":"\#(Self.alice)","writes":[{"action":"upsert","collection":"\#(Self.collection)","value":{"$type":"app.bsky.feed.post","text":"no"}}]}"#
                try await client.execute(uri: Self.applyPath, method: .post, headers: try self.writeHeaders(fixture, path: Self.applyPath, jti: "apply-bogus-action"), body: ByteBuffer(string: bogusAction)) { response in
                    XCTAssertEqual(response.status, .badRequest)
                    XCTAssertEqual(try self.errorCode(response.body), "InvalidRequest")
                }

                let atomicFailure = #"{"space":"\#(fixture.space.rawValue)","repo":"\#(Self.alice)","writes":[{"$type":"com.atproto.space.applyWrites#create","collection":"\#(Self.collection)","rkey":"must-not-appear","value":{"$type":"app.bsky.feed.post","text":"no"}},{"$type":"com.atproto.space.applyWrites#update","collection":"\#(Self.collection)","rkey":"missing","value":{"$type":"app.bsky.feed.post","text":"no"}}]}"#
                try await client.execute(uri: Self.applyPath, method: .post, headers: try self.writeHeaders(fixture, path: Self.applyPath, jti: "apply-atomic"), body: ByteBuffer(string: atomicFailure)) { response in
                    XCTAssertEqual(response.status, .badRequest)
                    XCTAssertEqual(try self.errorCode(response.body), "InvalidRequest")
                }
                try await client.execute(uri: self.getURI(fixture, collection: Self.collection, rkey: "must-not-appear"), method: .get, headers: try self.signedHeaders(fixture, subject: Self.alice, path: Self.getPath, jti: "atomic-read")) { response in
                    XCTAssertEqual(response.status, .notFound)
                    XCTAssertEqual(try self.errorCode(response.body), "RecordNotFound")
                }

                let missingDelete = #"{"space":"\#(fixture.space.rawValue)","repo":"\#(Self.alice)","collection":"\#(Self.collection)","rkey":"missing"}"#
                try await client.execute(uri: Self.deletePath, method: .post, headers: try self.writeHeaders(fixture, path: Self.deletePath, jti: "missing-delete"), body: ByteBuffer(string: missingDelete)) { response in
                    XCTAssertEqual(response.status, .badRequest)
                    self.assertNoStore(response)
                    XCTAssertEqual(try self.errorCode(response.body), "InvalidRequest")
                }
                let duplicate = #"{"space":"\#(fixture.space.rawValue)","space":"\#(fixture.space.rawValue)","repo":"\#(Self.alice)","collection":"\#(Self.collection)","record":{"$type":"app.bsky.feed.post"}}"#
                try await client.execute(uri: Self.createPath, method: .post, headers: try self.writeHeaders(fixture, path: Self.createPath, jti: "duplicate"), body: ByteBuffer(string: duplicate)) { response in
                    XCTAssertEqual(response.status, .badRequest)
                    XCTAssertEqual(try self.errorCode(response.body), "InvalidRequest")
                }
            }
            try await close(fixture)
        } catch {
            try? await close(fixture)
            throw error
        }
    }

    /// October 29 section 1e: the published policy and member collections
    /// are written only by the authority through the policy methods. Direct
    /// writes into them are refused with 400 before any mutation.
    func testDirectWritesIntoPublishedPolicyCollectionsAreRefused() async throws {
        let fixture = try await makeFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        do {
            let app = try makeServer(fixture).buildApplication(logger: Logger(label: "PermissionedRecordWriteHTTPTests.published"))
            let space = fixture.space.rawValue
            let cases: [(String, String)] = [
                (Self.createPath, #"{"space":"\#(space)","repo":"\#(Self.alice)","collection":"com.atproto.space.policy","rkey":"self","record":{"$type":"com.atproto.space.policy","policy":{"$type":"com.atproto.personalspace.policy"}}}"#),
                (Self.putPath, #"{"space":"\#(space)","repo":"\#(Self.alice)","collection":"com.atproto.memberspace.member","rkey":"\#(Self.alice)","record":{"$type":"com.atproto.memberspace.member","read":true,"write":true}}"#),
                (Self.deletePath, #"{"space":"\#(space)","repo":"\#(Self.alice)","collection":"com.atproto.space.policy","rkey":"self"}"#),
                (Self.applyPath, #"{"space":"\#(space)","repo":"\#(Self.alice)","writes":[{"$type":"com.atproto.space.applyWrites#create","collection":"\#(Self.collection)","rkey":"ok","value":{"$type":"app.bsky.feed.post","text":"fine"}},{"$type":"com.atproto.space.applyWrites#create","collection":"com.atproto.memberspace.member","rkey":"\#(Self.alice)","value":{"$type":"com.atproto.memberspace.member","read":true,"write":true}}]}"#),
            ]
            try await app.test(.router) { client in
                for (index, (path, body)) in cases.enumerated() {
                    try await client.execute(uri: path, method: .post, headers: try self.writeHeaders(fixture, path: path, jti: "published-\(index)"), body: ByteBuffer(string: body)) { response in
                        XCTAssertEqual(response.status, .badRequest, path)
                        XCTAssertEqual(try self.errorCode(response.body), "InvalidRequest", path)
                    }
                }
                // The refused batch was atomic: its ordinary record is absent.
                try await client.execute(uri: self.getURI(fixture, collection: Self.collection, rkey: "ok"), method: .get, headers: try self.signedHeaders(fixture, subject: Self.alice, path: Self.getPath, jti: "published-atomic")) { response in
                    XCTAssertEqual(response.status, .notFound)
                }
            }
            try await close(fixture)
        } catch {
            try? await close(fixture)
            throw error
        }
    }

    func testValidateTrueMatchesPinnedSpaceWriteParityWithoutWeakeningAtomicity() async throws {
        let fixture = try await makeFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        do {
            let app = try makeServer(fixture).buildApplication(
                logger: Logger(label: "PermissionedRecordWriteValidateTrueTests")
            )
            let schemaInvalidRecord = #"{"$type":"app.bsky.feed.post","text":7}"#
            let createdRKey = "validate-created"
            let batchRKey = "validate-batch"
            try await app.test(.router) { client in
                let create = #"{"space":"\#(fixture.space.rawValue)","repo":"\#(Self.alice)","collection":"\#(Self.collection)","rkey":"\#(createdRKey)","validate":true,"record":\#(schemaInvalidRecord)}"#
                try await client.execute(
                    uri: Self.createPath,
                    method: .post,
                    headers: try self.writeHeaders(fixture, path: Self.createPath, jti: "validate-create"),
                    body: ByteBuffer(string: create)
                ) { response in
                    XCTAssertEqual(response.status, .ok)
                    let body = try self.jsonObject(response.body)
                    XCTAssertNil(body["validationStatus"])
                }
                try await client.execute(
                    uri: self.getURI(fixture, collection: Self.collection, rkey: createdRKey),
                    method: .get,
                    headers: try self.signedHeaders(fixture, subject: Self.alice, path: Self.getPath, jti: "validate-create-read")
                ) { response in
                    XCTAssertEqual(response.status, .ok)
                    let value = try XCTUnwrap((try self.jsonObject(response.body))["value"] as? [String: Any])
                    XCTAssertEqual(value["$type"] as? String, "app.bsky.feed.post")
                    XCTAssertEqual(value["text"] as? Int, 7)
                }

                let put = #"{"space":"\#(fixture.space.rawValue)","repo":"\#(Self.alice)","collection":"\#(Self.collection)","rkey":"\#(createdRKey)","validate":true,"record":{"$type":"app.bsky.feed.post","text":8}}"#
                try await client.execute(
                    uri: Self.putPath,
                    method: .post,
                    headers: try self.writeHeaders(fixture, path: Self.putPath, jti: "validate-put"),
                    body: ByteBuffer(string: put)
                ) { response in
                    XCTAssertEqual(response.status, .ok)
                    XCTAssertNil((try self.jsonObject(response.body))["validationStatus"])
                }
                try await client.execute(
                    uri: self.getURI(fixture, collection: Self.collection, rkey: createdRKey),
                    method: .get,
                    headers: try self.signedHeaders(fixture, subject: Self.alice, path: Self.getPath, jti: "validate-put-read")
                ) { response in
                    XCTAssertEqual(response.status, .ok)
                    XCTAssertEqual(((try self.jsonObject(response.body))["value"] as? [String: Any])?["text"] as? Int, 8)
                }

                let apply = #"{"space":"\#(fixture.space.rawValue)","repo":"\#(Self.alice)","validate":true,"writes":[{"$type":"com.atproto.space.applyWrites#create","collection":"\#(Self.collection)","rkey":"\#(batchRKey)","value":{"$type":"app.bsky.feed.post","text":9}},{"$type":"com.atproto.space.applyWrites#update","collection":"\#(Self.collection)","rkey":"\#(batchRKey)","value":{"$type":"app.bsky.feed.post","text":10}}]}"#
                try await client.execute(
                    uri: Self.applyPath,
                    method: .post,
                    headers: try self.writeHeaders(fixture, path: Self.applyPath, jti: "validate-apply"),
                    body: ByteBuffer(string: apply)
                ) { response in
                    XCTAssertEqual(response.status, .ok)
                    let results = try XCTUnwrap((try self.jsonObject(response.body))["results"] as? [[String: Any]])
                    XCTAssertEqual(results.map { $0["$type"] as? String }, [
                        "com.atproto.space.applyWrites#createResult",
                        "com.atproto.space.applyWrites#updateResult",
                    ])
                    XCTAssertTrue(results.allSatisfy { $0["validationStatus"] == nil })
                }
                try await client.execute(
                    uri: self.getURI(fixture, collection: Self.collection, rkey: batchRKey),
                    method: .get,
                    headers: try self.signedHeaders(fixture, subject: Self.alice, path: Self.getPath, jti: "validate-apply-read")
                ) { response in
                    XCTAssertEqual(response.status, .ok)
                    XCTAssertEqual(((try self.jsonObject(response.body))["value"] as? [String: Any])?["text"] as? Int, 10)
                }

                let atomicFailure = #"{"space":"\#(fixture.space.rawValue)","repo":"\#(Self.alice)","validate":true,"writes":[{"$type":"com.atproto.space.applyWrites#create","collection":"\#(Self.collection)","rkey":"validate-must-not-appear","value":\#(schemaInvalidRecord)},{"$type":"com.atproto.space.applyWrites#update","collection":"\#(Self.collection)","rkey":"validate-missing","value":\#(schemaInvalidRecord)}]}"#
                try await client.execute(
                    uri: Self.applyPath,
                    method: .post,
                    headers: try self.writeHeaders(fixture, path: Self.applyPath, jti: "validate-atomic"),
                    body: ByteBuffer(string: atomicFailure)
                ) { response in
                    XCTAssertEqual(response.status, .badRequest)
                    XCTAssertEqual(try self.errorCode(response.body), "InvalidRequest")
                }
                try await client.execute(
                    uri: self.getURI(fixture, collection: Self.collection, rkey: "validate-must-not-appear"),
                    method: .get,
                    headers: try self.signedHeaders(fixture, subject: Self.alice, path: Self.getPath, jti: "validate-atomic-read")
                ) { response in
                    XCTAssertEqual(response.status, .notFound)
                    XCTAssertEqual(try self.errorCode(response.body), "RecordNotFound")
                }
            }
            try await close(fixture)
        } catch {
            try? await close(fixture)
            throw error
        }
    }

    func testOmittedApplyWriteRKeysRemainUniquePastPetrelCounterRange() async throws {
        let fixture = try await makeFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        do {
            let app = try makeServer(fixture).buildApplication(logger: Logger(label: "PermissionedRecordWriteTIDTests"))
            let operationCount = 1_026
            let create = #"{"$type":"com.atproto.space.applyWrites#create","collection":"\#(Self.collection)","value":{"$type":"app.bsky.feed.post"}}"#
            let batch = #"{"space":"\#(fixture.space.rawValue)","repo":"\#(Self.alice)","writes":[\#(Array(repeating: create, count: operationCount).joined(separator: ","))]}"#
            XCTAssertLessThan(batch.utf8.count, 1 * 1024 * 1024)
            try await app.test(.router) { client in
                try await client.execute(
                    uri: Self.applyPath,
                    method: .post,
                    headers: try self.writeHeaders(fixture, path: Self.applyPath, jti: "omitted-batch"),
                    body: ByteBuffer(string: batch)
                ) { response in
                    XCTAssertEqual(response.status, .ok)
                    let results = try XCTUnwrap((try self.jsonObject(response.body))["results"] as? [[String: Any]])
                    XCTAssertEqual(results.count, operationCount)
                    let uris = try Set(results.map { try XCTUnwrap($0["uri"] as? String) })
                    XCTAssertEqual(uris.count, operationCount)

                    let postBatchCreate = #"{"space":"\#(fixture.space.rawValue)","repo":"\#(Self.alice)","collection":"\#(Self.collection)","record":{"$type":"app.bsky.feed.post"}}"#
                    try await client.execute(
                        uri: Self.createPath,
                        method: .post,
                        headers: try self.writeHeaders(fixture, path: Self.createPath, jti: "omitted-after-batch"),
                        body: ByteBuffer(string: postBatchCreate)
                    ) { response in
                        XCTAssertEqual(response.status, .ok)
                        XCTAssertFalse(uris.contains(try XCTUnwrap((try self.jsonObject(response.body))["uri"] as? String)))
                    }
                }
            }

            // Omitted rkeys are allocated before the write reaches the CAS
            // transaction. Exercise genuinely concurrent HTTP invocations,
            // then test the same allocator directly so losing CAS contenders
            // cannot mask an accidental duplicate allocation.
            let concurrentRequestCount = 32
            let concurrentRequests = try (0 ..< concurrentRequestCount).map { index -> (HTTPFields, String) in
                let body = #"{"space":"\#(fixture.space.rawValue)","repo":"\#(Self.alice)","collection":"\#(Self.collection)","record":{"$type":"app.bsky.feed.post","text":"concurrent-\#(index)"}}"#
                return (
                    try writeHeaders(fixture, path: Self.createPath, jti: "omitted-concurrent-\(index)"),
                    body
                )
            }
            try await app.test(.router) { client in
                let outcomes = await withTaskGroup(of: ConcurrentWriteOutcome.self, returning: [ConcurrentWriteOutcome].self) { group in
                    for (headers, body) in concurrentRequests {
                        group.addTask {
                            do {
                                return try await client.execute(
                                    uri: Self.createPath,
                                    method: .post,
                                    headers: headers,
                                    body: ByteBuffer(string: body)
                                ) { response in
                                    let uri: String?
                                    if response.status == .ok {
                                        let object = try JSONSerialization.jsonObject(with: Data(buffer: response.body)) as? [String: Any]
                                        uri = object?["uri"] as? String
                                    } else {
                                        uri = nil
                                    }
                                    return ConcurrentWriteOutcome(status: response.status.code, uri: uri)
                                }
                            } catch {
                                return ConcurrentWriteOutcome(status: -1, uri: nil)
                            }
                        }
                    }
                    return await group.reduce(into: []) { $0.append($1) }
                }
                XCTAssertFalse(outcomes.contains { $0.status == -1 })
                XCTAssertTrue(outcomes.allSatisfy { $0.status == 200 || $0.status == 409 })
                let successfulURIs = outcomes.compactMap(\.uri)
                XCTAssertFalse(successfulURIs.isEmpty)
                XCTAssertEqual(Set(successfulURIs).count, successfulURIs.count)
            }
            let allocator = SwanPermissionedTIDAllocator()
            let allocated = await withTaskGroup(of: String?.self, returning: [String].self) { group in
                for _ in 0 ..< concurrentRequestCount {
                    group.addTask { try? await allocator.next().toString() }
                }
                return await group.reduce(into: []) { values, value in
                    if let value { values.append(value) }
                }
            }
            XCTAssertEqual(allocated.count, concurrentRequestCount)
            XCTAssertEqual(Set(allocated).count, concurrentRequestCount)
            try await close(fixture)
        } catch {
            try? await close(fixture)
            throw error
        }
    }

    func testPermissionedTIDAllocatorObservesDurableRevisionAfterRestart() async throws {
        let durableRevision = try TID(tidString: "7777777777777")
        let allocator = SwanPermissionedTIDAllocator()
        await allocator.observe(durableRevision)

        let next = try await allocator.next()
        XCTAssertGreaterThan(next, durableRevision)
        XCTAssertEqual(next.toString().utf8.count, 13)
    }

    func testApplyWritesCreateRejectsMalformedPresentRKeyWithoutMutationAndAcceptsOmission() async throws {
        let fixture = try await makeFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        let inspectionDatabase = try await SQLiteAccountDatabase(
            dataDirectory: fixture.root,
            did: Self.alice
        )
        do {
            let loadedInitialSnapshot =
                try await inspectionDatabase.repositorySnapshot(
                    space: fixture.space,
                    author: Self.alice
                )
            let initialSnapshot = try XCTUnwrap(
                loadedInitialSnapshot
            )
            let malformedRKeys = [
                ("invalid-string", #""bad/key""#),
                ("wrong-type", "7"),
                ("null", "null"),
            ]
            let app = try makeServer(fixture).buildApplication(
                logger: Logger(label: "PermissionedRecordReadHTTPTests.strict-rkey")
            )

            try await app.test(.router) { client in
                for (name, rkey) in malformedRKeys {
                    let body = #"{"space":"\#(fixture.space.rawValue)","repo":"\#(Self.alice)","writes":[{"$type":"com.atproto.space.applyWrites#create","collection":"\#(Self.collection)","rkey":\#(rkey),"value":{"$type":"app.bsky.feed.post","text":"must-not-appear"}}]}"#
                    let response = try await client.execute(
                        uri: Self.applyPath,
                        method: .post,
                        headers: try self.writeHeaders(
                            fixture,
                            path: Self.applyPath,
                            jti: "apply-malformed-\(name)"
                        ),
                        body: ByteBuffer(string: body)
                    )

                    XCTAssertEqual(response.status, .badRequest, name)
                    XCTAssertEqual(try self.errorCode(response.body), "InvalidRequest", name)
                    self.assertNoStore(response)
                    let snapshotAfterRejectedRequest =
                        try await inspectionDatabase.repositorySnapshot(
                            space: fixture.space,
                            author: Self.alice
                        )
                    XCTAssertEqual(
                        snapshotAfterRejectedRequest,
                        initialSnapshot,
                        name
                    )
                }

                let omitted = #"{"space":"\#(fixture.space.rawValue)","repo":"\#(Self.alice)","writes":[{"$type":"com.atproto.space.applyWrites#create","collection":"\#(Self.collection)","value":{"$type":"app.bsky.feed.post","text":"generated-rkey"}}]}"#
                let response = try await client.execute(
                    uri: Self.applyPath,
                    method: .post,
                    headers: try self.writeHeaders(
                        fixture,
                        path: Self.applyPath,
                        jti: "apply-omitted-rkey-strict-decoder"
                    ),
                    body: ByteBuffer(string: omitted)
                )

                XCTAssertEqual(
                    response.status,
                    .ok,
                    String(decoding: response.body.readableBytesView, as: UTF8.self)
                )
                let results = try XCTUnwrap(
                    (try self.jsonObject(response.body))["results"] as? [[String: Any]]
                )
                XCTAssertEqual(results.count, 1)
                XCTAssertTrue(
                    try XCTUnwrap(results.first?["uri"] as? String)
                        .hasPrefix("\(fixture.space.rawValue)/\(Self.alice)/\(Self.collection)/")
                )
                let snapshotAfterOmittedRKey =
                    try await inspectionDatabase.repositorySnapshot(
                        space: fixture.space,
                        author: Self.alice
                    )
                XCTAssertNotEqual(snapshotAfterOmittedRKey, initialSnapshot)
            }
            try await inspectionDatabase.close()
            try await close(fixture)
        } catch {
            try? await inspectionDatabase.close()
            try? await close(fixture)
            throw error
        }
    }

    func testWriteBoundaryScopesReplayAndPrivateIsolation() async throws {
        let fixture = try await makeFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        do {
            let app = try makeServer(fixture).buildApplication(logger: Logger(label: "PermissionedRecordWriteBoundaryTests"))
            let createBody = #"{"space":"\#(fixture.space.rawValue)","repo":"\#(Self.alice)","collection":"\#(Self.collection)","rkey":"scoped","record":{"$type":"app.bsky.feed.post"}}"#
            let createScope = "space:app.bsky.bookmarks?authority=\(Self.alice)&skey=record-read&action=create&collection=\(Self.collection)"
            let updateScope = "space:app.bsky.bookmarks?authority=\(Self.alice)&skey=record-read&action=update&collection=\(Self.collection)"
            let deleteScope = "space:app.bsky.bookmarks?authority=\(Self.alice)&skey=record-read&action=delete&collection=\(Self.collection)"
            let createToken = try await issueToken(fixture.runtime, subject: Self.alice, scopes: [createScope])
            let updateToken = try await issueToken(fixture.runtime, subject: Self.alice, scopes: [updateScope])
            let deleteToken = try await issueToken(fixture.runtime, subject: Self.alice, scopes: [deleteScope])
            try await app.test(.router) { client in
                try await client.execute(uri: Self.createPath, method: .post, headers: try self.writeHeaders(createToken, fixture: fixture, path: Self.createPath, jti: "create-scope"), body: ByteBuffer(string: createBody)) { response in
                    XCTAssertEqual(response.status, .ok)
                }
                // A put needs both possible state-transition grants, while an
                // update and delete each need their own action grant.
                try await client.execute(uri: Self.putPath, method: .post, headers: try self.writeHeaders(createToken, fixture: fixture, path: Self.putPath, jti: "put-needs-update"), body: ByteBuffer(string: createBody)) { response in
                    XCTAssertEqual(response.status, .unauthorized)
                }
                let update = #"{"space":"\#(fixture.space.rawValue)","repo":"\#(Self.alice)","writes":[{"$type":"com.atproto.space.applyWrites#update","collection":"\#(Self.collection)","rkey":"scoped","value":{"$type":"app.bsky.feed.post","text":"updated"}}]}"#
                try await client.execute(uri: Self.applyPath, method: .post, headers: try self.writeHeaders(updateToken, fixture: fixture, path: Self.applyPath, jti: "update-scope"), body: ByteBuffer(string: update)) { response in
                    XCTAssertEqual(response.status, .ok)
                }
                let deleteCreate = createBody.replacingOccurrences(of: "scoped", with: "delete-me")
                try await client.execute(uri: Self.createPath, method: .post, headers: try self.writeHeaders(createToken, fixture: fixture, path: Self.createPath, jti: "delete-create"), body: ByteBuffer(string: deleteCreate)) { response in
                    XCTAssertEqual(response.status, .ok)
                }
                let delete = #"{"space":"\#(fixture.space.rawValue)","repo":"\#(Self.alice)","collection":"\#(Self.collection)","rkey":"delete-me"}"#
                try await client.execute(uri: Self.deletePath, method: .post, headers: try self.writeHeaders(deleteToken, fixture: fixture, path: Self.deletePath, jti: "delete-scope"), body: ByteBuffer(string: delete)) { response in
                    XCTAssertEqual(response.status, .ok)
                }
                var absentType = try self.signedHeaders(fixture, subject: Self.alice, path: Self.createPath, jti: "absent-content", method: "POST")
                try await client.execute(uri: Self.createPath, method: .post, headers: absentType, body: ByteBuffer(string: createBody)) { response in
                    XCTAssertEqual(response.status, .badRequest)
                }
                absentType[.contentType] = "text/plain"
                try await client.execute(uri: Self.createPath, method: .post, headers: absentType, body: ByteBuffer(string: createBody)) { response in
                    XCTAssertEqual(response.status, .badRequest)
                }
                let oversized = String(repeating: " ", count: 1 * 1024 * 1024 + 1)
                try await client.execute(uri: Self.createPath, method: .post, headers: try self.writeHeaders(fixture, path: Self.createPath, jti: "oversized"), body: ByteBuffer(string: oversized)) { response in
                    XCTAssertEqual(response.status, .badRequest)
                    XCTAssertEqual(try self.errorCode(response.body), "InvalidRequest")
                }
                // Keep the authority URI unchanged.  The route must fail
                // before it can probe Bob's repository and disclose whether
                // it is open or contains this rkey.
                let foreign = createBody.replacingOccurrences(
                    of: "\"repo\":\"\(Self.alice)\"",
                    with: "\"repo\":\"\(Self.bob)\""
                )
                try await client.execute(uri: Self.createPath, method: .post, headers: try self.writeHeaders(fixture, path: Self.createPath, jti: "foreign"), body: ByteBuffer(string: foreign)) { response in
                    XCTAssertEqual(response.status, .notFound)
                    XCTAssertEqual(try self.errorCode(response.body), "SpaceNotFound")
                }
                let replay = try self.writeHeaders(fixture, path: Self.createPath, jti: "replay")
                let replayBody = createBody.replacingOccurrences(of: "scoped", with: "replay")
                try await client.execute(uri: Self.createPath, method: .post, headers: replay, body: ByteBuffer(string: replayBody)) { response in XCTAssertEqual(response.status, .ok) }
                try await client.execute(uri: Self.createPath, method: .post, headers: replay, body: ByteBuffer(string: replayBody)) { response in XCTAssertEqual(response.status, .unauthorized) }
                let wrongTarget = try self.signedHeaders(fixture, subject: Self.alice, path: Self.getPath, jti: "wrong-target", method: "POST")
                var wrongTargetJSON = wrongTarget; wrongTargetJSON[.contentType] = "application/json"
                try await client.execute(uri: Self.createPath, method: .post, headers: wrongTargetJSON, body: ByteBuffer(string: createBody.replacingOccurrences(of: "scoped", with: "wrong-target"))) { response in XCTAssertEqual(response.status, .unauthorized) }
                try await client.execute(uri: "/xrpc/com.atproto.repo.getRecord?repo=\(Self.alice)&collection=\(Self.collection)&rkey=scoped", method: .get) { response in
                    XCTAssertEqual(response.status, .serviceUnavailable)
                    XCTAssertEqual(try self.errorCode(response.body), "public_data_pending")
                    XCTAssertFalse(String(decoding: response.body.readableBytesView, as: UTF8.self).contains("scoped"))
                }
            }

            // These direct reads inspect only durable postconditions of the
            // HTTP writes: each successful request advanced the oplog and
            // atomically inserted an opaque, pending notification intent.
            let database = try await SQLiteAccountDatabase(dataDirectory: fixture.root, did: Self.alice)
            let facts = try await database.spaceOplog(space: fixture.space, author: Self.alice, since: 3)
            guard case let .incremental(entries) = facts else {
                try await database.close()
                return XCTFail("recent HTTP writes unexpectedly require full recovery")
            }
            XCTAssertEqual(entries.map(\.action), [.create, .update, .create, .delete, .create])
            // SWAN-SYNC-2: the outbox coalesces to one pending row per
            // (space, author), carrying the latest committed revision.
            let outbox = try await database.pendingOutbox(limit: 20)
            XCTAssertEqual(outbox.filter { $0.revision > 3 }.map(\.revision), [8])
            XCTAssertTrue(outbox.allSatisfy { !$0.payload.contains(Data("scoped".utf8)) })
            try await database.close()

            _ = try await fixture.control.transitionStatus(
                did: Self.alice,
                to: .deactivated,
                declaration: .init(),
                now: Date()
            )
            try await app.test(.router) { client in
                try await client.execute(uri: Self.createPath, method: .post, headers: try self.writeHeaders(fixture, path: Self.createPath, jti: "deactivated-write"), body: ByteBuffer(string: createBody.replacingOccurrences(of: "scoped", with: "inactive"))) { response in
                    XCTAssertEqual(response.status, .unauthorized)
                    XCTAssertEqual(try self.errorCode(response.body), "Unauthorized")
                }
            }
            try await close(fixture)
        } catch { try? await close(fixture); throw error }
    }

    func testWriteFailsClosedWhenPreopenedDatabaseVanishes() async throws {
        let fixture = try await makeFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        do {
            let app = try makeServer(fixture).buildApplication(
                logger: Logger(label: "PermissionedRecordWriteMissingDatabaseTests")
            )
            let accountPath = SQLiteLayout.accountDatabase(in: fixture.root, did: Self.alice)
            try FileManager.default.removeItem(at: accountPath)
            let body = #"{"space":"\#(fixture.space.rawValue)","repo":"\#(Self.alice)","collection":"\#(Self.collection)","rkey":"missing-db","record":{"$type":"app.bsky.feed.post"}}"#
            try await app.test(.router) { client in
                try await client.execute(uri: Self.createPath, method: .post, headers: try self.writeHeaders(fixture, path: Self.createPath, jti: "missing-db-write"), body: ByteBuffer(string: body)) { response in
                    XCTAssertEqual(response.status, .serviceUnavailable)
                    self.assertNoStore(response)
                    XCTAssertEqual(try self.errorCode(response.body), "temporarily_unavailable")
                }
            }
            XCTAssertFalse(FileManager.default.fileExists(atPath: accountPath.path))
            try await close(fixture)
        } catch {
            try? await close(fixture)
            throw error
        }
    }

    /// Concurrent permissioned writes to one repository are serialized by the
    /// control-plane authorization fence, so every one of them commits in a
    /// total order and none is lost.
    ///
    /// This test used to require at least one `409`. It cannot any more, and
    /// that is by design, not by accident: `SQLitePreMigratedAccountDirectory.apply`
    /// now runs `applyAuthorizedWrites` inside
    /// `SQLiteControlDatabase.withActiveAccountAuthorization` (F46), which
    /// holds the control-plane write transaction across the account-database
    /// batch. The control database is one per process, so every request reads
    /// a fresh repository revision and the CAS on `expectedRevision` has
    /// nothing left to conflict with in-process. `PublicFirehoseCommitFence`
    /// has always imposed the same serialization on the public mutation path,
    /// so public posting has never surfaced a `409` here either — the
    /// permissioned path now matches it rather than diverging from it.
    ///
    /// The `409` branch is therefore unreachable **in-process**; do not
    /// "restore" an assertion that it happens. Cross-process CAS still exists
    /// and still has direct coverage: `SwanSQLiteTests.testSeparateConnectionsRaceThroughSQLiteCAS`
    /// (two separate connections, exactly one `SwanError.conflict`) and
    /// `SwanSQLiteTests.testCASFailureAndInvalidBatchRollBackEveryFact`.
    ///
    /// What this test guards now is the property the fence must never break:
    /// 16 concurrent writes, 16 commits, 16 distinct revisions, no lost fact.
    func testConcurrentHTTPWritesAllCommitInATotalOrderUnderTheAuthorizationFence() async throws {
        let fixture = try await makeFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        do {
            let app = try makeServer(fixture).buildApplication(
                logger: Logger(label: "PermissionedRecordWriteFenceOrderingTests")
            )
            let requestCount = 16
            let requests = try (0 ..< requestCount).map { index -> (HTTPFields, String) in
                let body = #"{"space":"\#(fixture.space.rawValue)","repo":"\#(Self.alice)","collection":"\#(Self.collection)","rkey":"race-\#(index)","record":{"$type":"app.bsky.feed.post"}}"#
                return (
                    try writeHeaders(fixture, path: Self.createPath, jti: "cas-race-\(index)"),
                    body
                )
            }
            try await app.test(.router) { client in
                let statuses = await withTaskGroup(of: Int.self, returning: [Int].self) { group in
                    for (headers, body) in requests {
                        group.addTask {
                            do {
                                return try await client.execute(
                                    uri: Self.createPath,
                                    method: .post,
                                    headers: headers,
                                    body: ByteBuffer(string: body)
                                ) { $0.status.code }
                            } catch {
                                return -1
                            }
                        }
                    }
                    return await group.reduce(into: []) { $0.append($1) }
                }
                XCTAssertFalse(statuses.contains(-1), "no request may fail in transport")
                XCTAssertEqual(
                    statuses.filter { $0 == 200 }.count,
                    requestCount,
                    """
                    every concurrent permissioned write must commit under the \
                    control-plane authorization fence; a 409 here would mean \
                    the fence stopped serializing (statuses: \(statuses.sorted()))
                    """
                )

                let database = try await SQLiteAccountDatabase(dataDirectory: fixture.root, did: Self.alice)
                let facts = try await database.spaceOplog(space: fixture.space, author: Self.alice, since: 3)
                guard case let .incremental(entries) = facts else {
                    try await database.close()
                    return XCTFail("concurrent HTTP writes unexpectedly require full recovery")
                }
                // Every accepted write is durable, and the accepted set is all
                // of them: no fact may be acknowledged and then lost.
                XCTAssertEqual(entries.count, requestCount)
                XCTAssertEqual(entries.count, statuses.filter { $0 == 200 }.count)
                let committedKeys = entries.map { entry -> String in
                    switch entry.write {
                    case let .create(uri, _, _), let .put(uri, _, _),
                         let .update(uri, _, _), let .delete(uri):
                        uri.rkey
                    }
                }
                XCTAssertEqual(
                    Set(committedKeys),
                    Set((0 ..< requestCount).map { "race-\($0)" }),
                    "each concurrent write must land exactly once"
                )
                XCTAssertEqual(committedKeys.count, requestCount)
                // A total order: distinct wire revisions, and distinct,
                // strictly increasing durable revisions with no reuse.
                XCTAssertEqual(Set(entries.map(\.wireRevision)).count, entries.count)
                let revisions = entries.map(\.revision)
                XCTAssertEqual(Set(revisions).count, entries.count)
                XCTAssertEqual(revisions, revisions.sorted())
                try await database.close()
            }
            try await close(fixture)
        } catch {
            try? await close(fixture)
            throw error
        }
    }

    private func makeFixture() async throws -> Fixture {
        let root = FileManager.default.temporaryDirectory
            .appending(path: "PermissionedRecordReadHTTPTests-\(UUID().uuidString)")
        let space = try SpaceURI(authority: Self.alice, spaceType: "app.bsky.bookmarks", skey: "record-read")
        let foreignSpace = try SpaceURI(authority: Self.bob, spaceType: "app.bsky.bookmarks", skey: "record-read")
        let control = try await SQLiteControlDatabase(dataDirectory: root)
        do {
            _ = try await control.createAccount(registration(did: Self.alice, handle: "alice.example.com"))
            _ = try await control.createAccount(registration(did: Self.bob, handle: "bob.example.com"))
            let records = try await installRecords(root: root, space: space, foreignSpace: foreignSpace)
            try await installEmptyAccountDatabase(root: root, did: Self.bob)
            let directory = try await SQLitePreMigratedAccountDirectory.bootstrap(
                dataDirectory: root,
                controlStore: control,
                publicIdentityVerifier: nil
            )
            let runtime = try SwanOAuthRuntime(controlStore: control, serverKey: Data(repeating: 0xB7, count: 32))
            let repositoryScopes = repositoryScopes(for: space)
            let alice = try await issueToken(
                runtime,
                subject: Self.alice,
                scopes: repositoryScopes
            )
            let bob = try await issueToken(
                runtime,
                subject: Self.bob,
                scopes: repositoryScopes
            )
            return Fixture(
                root: root,
                space: space,
                foreignSpace: foreignSpace,
                control: control,
                directory: directory,
                runtime: runtime,
                aliceToken: alice.token,
                aliceKey: alice.key,
                aliceJWK: alice.jwk,
                bobToken: bob.token,
                bobKey: bob.key,
                bobJWK: bob.jwk,
                recordURIs: records
            )
        } catch {
            try? await control.close()
            try? FileManager.default.removeItem(at: root)
            throw error
        }
    }

    private func installRecords(
        root: URL,
        space: SpaceURI,
        foreignSpace: SpaceURI
    ) async throws -> [SpaceRecordURI] {
        let database = try await SQLiteAccountDatabase(dataDirectory: root, did: Self.alice)
        do {
            let repository = try DurableSpaceRepository(database: database, space: space, author: Self.alice)
            let records = [
                try SpaceRecordURI(space: space, author: Self.alice, collection: Self.collection, rkey: "first"),
                try SpaceRecordURI(space: space, author: Self.alice, collection: Self.collection, rkey: "second"),
                try SpaceRecordURI(space: space, author: Self.alice, collection: Self.otherCollection, rkey: "third"),
            ]
            let values = ["first", "second", "third"]
            let authorization = AuthorizationContext.accountOAuthForTesting(
                subject: Self.alice,
                scopes: repositoryScopes(for: space)
            )
            for (index, record) in records.enumerated() {
                _ = try await repository.apply(
                    .put(uri: record, value: recordCBOR(values[index])),
                    expectedRevision: UInt64(index),
                    requestID: UUID(),
                    wireRevision: try tid(index),
                    authorization: authorization
                )
            }
            let foreignRepository = try DurableSpaceRepository(
                database: database,
                space: foreignSpace,
                author: Self.alice
            )
            let foreignRecord = try SpaceRecordURI(
                space: foreignSpace,
                author: Self.alice,
                collection: Self.collection,
                rkey: "foreign"
            )
            _ = try await foreignRepository.apply(
                .put(uri: foreignRecord, value: recordCBOR("foreign")),
                expectedRevision: 0,
                requestID: UUID(),
                wireRevision: try tid(0),
                authorization: .accountOAuthForTesting(
                    subject: Self.alice,
                    scopes: repositoryScopes(for: foreignSpace)
                )
            )
            try await database.close()
            return records
        } catch {
            try? await database.close()
            throw error
        }
    }

    private func recordCBOR(_ text: String) -> Data {
        // Canonical DAG-CBOR for {"text": text}; fixtures use only these
        // short ASCII literals, keeping the durable source explicit.
        Data([0xa1, 0x64, 0x74, 0x65, 0x78, 0x74, UInt8(0x60 + text.utf8.count)]) + Data(text.utf8)
    }

    private func repositoryScopes(for space: SpaceURI) -> Set<String> {
        let base = "space:\(space.spaceType)?authority=\(space.authority)&skey=\(space.skey)"
        return [
            "\(base)&action=read",
            "\(base)&action=create&collection=\(Self.collection)",
            "\(base)&action=create&collection=\(Self.otherCollection)",
            "\(base)&action=update&collection=\(Self.collection)",
            "\(base)&action=update&collection=\(Self.otherCollection)",
            "\(base)&action=delete&collection=\(Self.collection)",
            "\(base)&action=delete&collection=\(Self.otherCollection)",
        ]
    }

    private func installEmptyAccountDatabase(root: URL, did: String) async throws {
        let database = try await SQLiteAccountDatabase(dataDirectory: root, did: did)
        try await database.close()
    }

    private func makeServer(
        _ fixture: Fixture,
        jsonWriteAdmission: PublicRepositoryJSONWriteAdmission? = nil,
        jsonWriteBodyPolicy: SwanJSONWriteBodyPolicy? = nil,
        authenticatedDirectory: (any AuthorizedSimpleSpaceDirectory)? = nil
    ) throws -> SwanHTTPServer {
        let profile = try ProtocolProfile.load(
            from: packageRoot().appending(path: "Profiles/permissioned-data-0016-2026-07-30.json")
        )
        let resolvedWriteAdmission = try jsonWriteAdmission
            ?? PublicRepositoryJSONWriteAdmission(
                maximumConcurrentWrites: 64,
                maximumReservedRequestBytes: 64 * 1_024 * 1_024
            )
        let resolvedDirectory: any AuthorizedSimpleSpaceDirectory =
            authenticatedDirectory ?? fixture.directory
        return SwanHTTPServer(
            profile: profile,
            configuration: .init(host: "127.0.0.1", port: 3_000, publicURL: Self.publicURL),
            oauthRuntime: fixture.runtime,
            authenticatedGetSpaceDirectory: resolvedDirectory,
            accountControlStore: fixture.control,
            jsonWriteAdmission: resolvedWriteAdmission,
            jsonWriteBodyPolicy: jsonWriteBodyPolicy
        )
    }

    private func issueToken(
        _ runtime: SwanOAuthRuntime,
        subject: String,
        scopes: Set<String>
    ) async throws -> TokenMaterial {
        let key = P256.Signing.PrivateKey()
        let jwk = try makeJWK(key)
        let now = Date()
        let session = try OAuthValidatedSession(
            issuer: Self.publicURL.absoluteString,
            client: OAuthResolvedClientMetadata(
                metadata: try OAuthClientMetadata(
                    clientID: URL(string: "https://client.example/metadata")!,
                    redirectURIs: [URL(string: "https://client.example/callback")!],
                    grantTypes: ["authorization_code", "refresh_token"],
                    responseTypes: ["code"],
                    // Client metadata retains the mandatory base AT Protocol
                    // capability even when this individual token asks only
                    // for a narrow permissioned-space grant.
                    scopes: scopes.union(["atproto"]),
                    dpopBoundAccessTokens: true
                ),
                keySet: nil
            ),
            redirectURI: URL(string: "https://client.example/callback")!,
            scopes: scopes,
            dpopProof: OAuthValidatedDPoPProof(keyThumbprint: jwk.thumbprint(), jwtID: "record-read-issue-\(UUID().uuidString)", issuedAt: now),
            now: now
        )
        let tokens = try await runtime.tokenService.issue(subject: subject, session: session, now: now)
        return TokenMaterial(token: tokens.accessToken, key: key, jwk: jwk)
    }

    private func signedHeaders(
        _ fixture: Fixture,
        subject: String,
        path: String,
        jti: String,
        method: String = "GET",
        issuedAt: Date = Date()
    ) throws -> HTTPFields {
        let material = subject == Self.alice
            ? TokenMaterial(token: fixture.aliceToken, key: fixture.aliceKey, jwk: fixture.aliceJWK)
            : TokenMaterial(token: fixture.bobToken, key: fixture.bobKey, jwk: fixture.bobJWK)
        return try signedHeaders(
            token: material.token,
            key: material.key,
            jwk: material.jwk,
            path: path,
            nonce: fixture.runtime.dpopNonceService.issue(),
            jti: jti,
            method: method,
            issuedAt: issuedAt
        )
    }

    private func signedHeaders(
        token: String,
        key: P256.Signing.PrivateKey,
        jwk: OAuthJSONWebKey,
        path: String,
        nonce: String,
        jti: String,
        method: String = "GET",
        issuedAt: Date = Date()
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
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let header = try encoder.encode(Header(jwk: jwk)).base64URLEncodedString()
        let claims = try encoder.encode(Claims(
            jti: jti,
            iat: Int64(issuedAt.timeIntervalSince1970),
            htm: method,
            htu: "\(Self.publicURL.absoluteString)\(path)",
            nonce: nonce,
            ath: Data(SHA256.hash(data: Data(token.utf8))).base64URLEncodedString()
        )).base64URLEncodedString()
        let input = "\(header).\(claims)"
        let signature = try P256WireSignature.sign(Data(input.utf8), using: key).base64URLEncodedString()
        return authorizationHeaders(token: token, proof: "\(input).\(signature)")
    }

    private func authorizationHeaders(token: String, proof: String? = nil) -> HTTPFields {
        var headers = HTTPFields()
        headers[.authorization] = "DPoP \(token)"
        if let proof { headers[HTTPField.Name("DPoP")!] = proof }
        return headers
    }

    private func writeHeaders(_ fixture: Fixture, path: String, jti: String) throws -> HTTPFields {
        var headers = try signedHeaders(fixture, subject: Self.alice, path: path, jti: jti, method: "POST")
        headers[.contentType] = "application/json"
        return headers
    }

    private func writeHeaders(_ token: TokenMaterial, fixture: Fixture, path: String, jti: String) throws -> HTTPFields {
        var headers = try signedHeaders(token: token.token, key: token.key, jwk: token.jwk, path: path, nonce: fixture.runtime.dpopNonceService.issue(), jti: jti, method: "POST")
        headers[.contentType] = "application/json"
        return headers
    }

    private func getURI(
        _ fixture: Fixture,
        space: SpaceURI? = nil,
        collection: String,
        rkey: String
    ) -> String {
        "\(Self.getPath)?space=\(percentEncode((space ?? fixture.space).rawValue))&repo=\(Self.alice)&collection=\(collection)&rkey=\(rkey)"
    }

    private func listURI(
        _ fixture: Fixture,
        collection: String? = nil,
        limit: Int? = nil,
        cursor: String? = nil,
        excludeValues: Bool? = nil
    ) -> String {
        var fields = ["space=\(percentEncode(fixture.space.rawValue))", "repo=\(Self.alice)"]
        if let collection { fields.append("collection=\(collection)") }
        if let limit { fields.append("limit=\(limit)") }
        if let cursor { fields.append("cursor=\(percentEncode(cursor))") }
        if let excludeValues { fields.append("excludeValues=\(excludeValues ? "true" : "false")") }
        return "\(Self.listPath)?\(fields.joined(separator: "&"))"
    }

    private func registration(did: String, handle: String) throws -> AccountControlRegistration {
        try AccountControlRegistration(
            did: did,
            canonicalHandle: handle,
            passwordVerifier: "$argon2id$v=19$m=65536,t=2,p=1$abcdefghijklmnopqrstuv$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ",
            signingKey: try AccountControlKeyReference(purpose: .signing, generation: 1),
            rotationKey: try AccountControlKeyReference(purpose: .rotation, generation: 1),
            createdAt: Date(timeIntervalSince1970: 1_750_000_000)
        )
    }

    private func makeJWK(_ key: P256.Signing.PrivateKey) throws -> OAuthJSONWebKey {
        let representation = key.publicKey.x963Representation
        return try OAuthJSONWebKey(
            x: Data(representation[1 ..< 33]).base64URLEncodedString(),
            y: Data(representation[33 ..< 65]).base64URLEncodedString()
        )
    }

    private func tid(_ offset: Int) throws -> TID {
        let alphabet = Array("234567abcdefghijklmnopqrstuvwxyz")
        return try TID(tidString: "222222222222\(alphabet[offset])")
    }

    private func close(_ fixture: Fixture) async throws {
        try await fixture.directory.close()
        try await fixture.control.close()
    }

    private func percentEncode(_ value: String) -> String {
        value.addingPercentEncoding(withAllowedCharacters: .alphanumerics)!
    }

    private func jsonObject(_ body: ByteBuffer) throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: Data(buffer: body)) as? [String: Any])
    }

    private func errorCode(_ body: ByteBuffer) throws -> String {
        try XCTUnwrap(jsonObject(body)["error"] as? String)
    }

    private func assertNoStore(_ response: TestResponse, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(response.headers[.contentType], "application/json", file: file, line: line)
        XCTAssertEqual(response.headers[.cacheControl], "no-store", file: file, line: line)
    }

    private func packageRoot() -> URL {
        URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    }
}

private struct TokenMaterial: Sendable {
    let token: String
    let key: P256.Signing.PrivateKey
    let jwk: OAuthJSONWebKey
}

private struct ConcurrentWriteOutcome: Sendable {
    let status: Int
    let uri: String?
}

private actor PermissionedCanonicalWriteBarrier {
    private var entered = false
    private var released = false
    private(set) var canonicalByteCount = 0

    func arriveAndWait(canonicalByteCount: Int) async throws {
        self.canonicalByteCount = canonicalByteCount
        entered = true
        while !released {
            try Task.checkCancellation()
            try await Task.sleep(for: .milliseconds(2))
        }
    }

    func waitUntilEntered() async throws {
        let deadline = ContinuousClock().now.advanced(by: .seconds(5))
        while !entered {
            guard ContinuousClock().now < deadline else {
                throw PermissionedCanonicalWriteBarrierTimeout()
            }
            try await Task.sleep(for: .milliseconds(2))
        }
    }

    func release() {
        released = true
    }
}

private struct PermissionedCanonicalWriteBarrierTimeout: Error {}

private actor FailingPermissionedWriteDirectory:
    AuthorizedSimpleSpaceDirectory,
    AuthorizedSpaceRepositoryDirectory
{
    let barrier: PermissionedCanonicalWriteBarrier
    private(set) var domainCallCount = 0

    private let listedRecords: [SpaceRecord]

    private let writeFailure: SwanError?

    init(
        barrier: PermissionedCanonicalWriteBarrier,
        listedRecords: [SpaceRecord] = [],
        writeFailure: SwanError? = nil
    ) {
        self.writeFailure = writeFailure
        self.listedRecords = listedRecords
        self.barrier = barrier
    }

    func space(
        _ space: SpaceURI,
        authorization: AuthorizationContext
    ) async throws -> AuthenticatedSimpleSpaceDescription? { nil }

    func close() async throws {}

    func record(
        _ uri: SpaceRecordURI,
        authorization: AuthorizationContext
    ) async throws -> SpaceRecord? { nil }

    func records(
        space: SpaceURI,
        author: String,
        collection: String?,
        limit: Int,
        cursor: String?,
        reverse: Bool,
        authorization: AuthorizationContext
    ) async throws -> [SpaceRecord] { listedRecords }

    func repositoryBlobCIDs(
        space: SpaceURI,
        author: String,
        since: String?,
        limit: Int,
        cursor: String?,
        authorization: AuthorizationContext
    ) async throws -> [String] { [] }

    func repositoryCommitState(
        space: SpaceURI,
        author: String,
        authorization: AuthorizationContext
    ) async throws -> AuthorizedSpaceRepositoryCommitState {
        throw SwanError.unavailable("test handler failure")
    }

    func repositoryOplog(
        space: SpaceURI,
        author: String,
        since: String?,
        limit: Int,
        includeValues: Bool,
        maximumAggregateValueBytes: Int,
        authorization: AuthorizationContext
    ) async throws -> AuthorizedSpaceRepositoryOplogRead {
        throw SwanError.unavailable("test handler failure")
    }

    func repositoryCARSnapshot(
        space: SpaceURI,
        author: String,
        authorization: AuthorizationContext
    ) async throws -> AuthorizedSpaceRepositoryCARSnapshot? {
        throw SwanError.unavailable("test handler failure")
    }

    func apply(
        space: SpaceURI,
        author: String,
        writes: [AuthorizedSpaceRepositoryWrite],
        requestID: UUID,
        wireRevision: String,
        authorization: AuthorizationContext
    ) async throws -> [AuthorizedSpaceRepositoryWriteResult] {
        domainCallCount += 1
        if let writeFailure { throw writeFailure }
        var byteCount = 0
        for write in writes {
            switch write {
            case let .create(_, value), let .put(_, value), let .update(_, value):
                _ = try CARRepository.decodeRecordCBOR(value)
                byteCount += value.count
            case .delete:
                break
            }
        }
        try await barrier.arriveAndWait(canonicalByteCount: byteCount)
        throw SwanError.unavailable("test handler failure")
    }
}

private struct EmptyPublicMutationDirectory: PublicRepositoryMutationDirectory {
    func publicRepositoryMutationTarget(
        selector: String
    ) async throws -> PublicRepositoryMutationTarget? { nil }
}

private struct UnavailableMutationSignerProvider: PublicRepositoryMutationSignerProvider {
    func signer(
        for did: String
    ) async throws -> PublicRepositoryMutationSigner {
        throw SwanError.unavailable("test signer unavailable")
    }
}

private struct Fixture: Sendable {
    let root: URL
    let space: SpaceURI
    let foreignSpace: SpaceURI
    let control: SQLiteControlDatabase
    let directory: SQLitePreMigratedAccountDirectory
    let runtime: SwanOAuthRuntime
    let aliceToken: String
    let aliceKey: P256.Signing.PrivateKey
    let aliceJWK: OAuthJSONWebKey
    let bobToken: String
    let bobKey: P256.Signing.PrivateKey
    let bobJWK: OAuthJSONWebKey
    let recordURIs: [SpaceRecordURI]
}
