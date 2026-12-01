import Foundation
import SwanCore
import SwanStorage
import XCTest
@testable import SwanOAuth

/// Verifies the separation between `OAuthScopeBudget.rawInput` (tight wire cap)
/// and `OAuthScopeBudget.expandedGrant` (post-expansion budget sized for real
/// ATProto permission sets such as `app.bsky.authFullApp` +
/// `chat.bsky.authFullChatClient`).
final class OAuthScopeBudgetTests: XCTestCase {
    private static let subject = "did:plc:useruseruseruseruseruser"
    private static let appViewAud = "did:web:api.bsky.app#bsky_appview"
    private static let chatAud = "did:web:api.bsky.chat#bsky_chat"

    private final class StubLexiconResolver: SwanLexiconResolving, @unchecked Sendable {
        private let documents: [String: SwanLexiconDocument]

        init(_ documents: [String: SwanLexiconDocument]) {
            self.documents = documents
        }

        func resolve(_ nsid: String) async throws -> SwanLexiconResolution {
            guard let document = documents[nsid] else { return .unresolvable }
            return .resolved(
                document,
                sourceURI: "at://did:plc:authorityauthorityauthority/com.atproto.lexicon.schema/\(nsid)",
                verifiedCID: "bafyreistubstubstubstubstubstubstubstubstubstubstubstubstub"
            )
        }
    }

    // MARK: - Raw input budget stays tight

    func testRawInputBudgetRemainsStrictlyCapped() {
        XCTAssertEqual(OAuthScopeBudget.rawInput.bytesPerScope, 1_024)
        XCTAssertEqual(OAuthScopeBudget.rawInput.scopeCount, 64)
        XCTAssertEqual(OAuthScopeBudget.rawInput.bytesPerSet, 8_192)

        // 65 distinct scopes must fail rawInput tokenization.
        let tooMany = (0 ..< 65).map { "repo:com.example.col\($0)" }.joined(separator: " ")
        XCTAssertThrowsError(try OAuthScopeTokenizer.tokenize(tooMany)) { error in
            XCTAssertEqual(
                error as? OAuthScopeAdmissionError,
                .tooManyScopes(count: 65, limit: 64)
            )
        }

        // A single scope over 1,024 bytes must fail rawInput tokenization.
        let oversizedScope = "repo:" + String(repeating: "a", count: 1_025 - "repo:".utf8.count)
        XCTAssertThrowsError(try OAuthScopeTokenizer.tokenize(oversizedScope)) { error in
            XCTAssertEqual(
                error as? OAuthScopeAdmissionError,
                .rawScopeTooLong(bytes: 1_025, limit: 1_024)
            )
        }

        // A raw request over 8,192 bytes (even with <= 64 scopes, each <= 1,024 bytes) must fail.
        let chunkyScopes = (0 ..< 16).map { index -> String in
            let prefix = "repo:com.example.set\(index)."
            return prefix + String(repeating: "a", count: 600 - prefix.utf8.count)
        }.joined(separator: " ")
        XCTAssertGreaterThan(chunkyScopes.utf8.count, 8_192)
        XCTAssertThrowsError(try OAuthScopeTokenizer.tokenize(chunkyScopes)) { error in
            XCTAssertEqual(
                error as? OAuthScopeAdmissionError,
                .rawRequestTooLong(bytes: chunkyScopes.utf8.count, limit: 8_192)
            )
        }
    }

    // MARK: - Bluesky-sized grouped permission-set expansion

    func testGroupedBlueskySizedPermissionSetsPassExpandedGrantBudget() async throws {
        // Mirrors upstream app.bsky.authFullApp (115 RPC methods in one grouped
        // rpc permission + 18 repo collections) plus chat.bsky.authFullChatClient
        // (40 RPC methods + chat declaration) alongside Catbird's granular sign-in scopes.
        let appMethods = (0 ..< 115).map { "app.bsky.feed.methodNumber\($0)WithRealisticName" }
        let appCollections = (0 ..< 18).map { "app.bsky.feed.collection\($0)" }
        let chatMethods = (0 ..< 40).map { "chat.bsky.convo.chatMethodNumber\($0)Action" }

        let resolver = StubLexiconResolver([
            "app.bsky.authFullApp": .permissionSet(
                LexiconPermissionSet(permissions: [
                    LexiconPermission(
                        resource: "rpc",
                        fields: [
                            "inheritAud": .bool(true),
                            "lxm": .list(appMethods.map(LexiconValue.string)),
                        ]
                    ),
                    LexiconPermission(
                        resource: "repo",
                        fields: [
                            "action": .list([.string("create"), .string("update"), .string("delete")]),
                            "collection": .list(appCollections.map(LexiconValue.string)),
                        ]
                    ),
                ])
            ),
            "chat.bsky.authFullChatClient": .permissionSet(
                LexiconPermissionSet(permissions: [
                    LexiconPermission(
                        resource: "rpc",
                        fields: [
                            "inheritAud": .bool(true),
                            "lxm": .list(chatMethods.map(LexiconValue.string)),
                        ]
                    ),
                    LexiconPermission(
                        resource: "repo",
                        fields: [
                            "action": .list([.string("create"), .string("update"), .string("delete")]),
                            "collection": .list([.string("chat.bsky.actor.declaration")]),
                        ]
                    ),
                ])
            ),
        ])

        let rawRequest = [
            "atproto",
            "include:app.bsky.authFullApp?aud=did:web:api.bsky.app%23bsky_appview",
            "include:chat.bsky.authFullChatClient?aud=did:web:api.bsky.chat%23bsky_chat",
            "blob:*/*",
            "rpc:com.atproto.moderation.createReport?aud=*",
            "rpc:app.bsky.video.getUploadLimits?aud=*",
            "rpc:app.bsky.video.uploadVideo?aud=*",
            "rpc:com.atproto.repo.uploadBlob?aud=*",
            "rpc:*?aud=did:web:chat.catbird.blue%23atproto_mls",
            "rpc:*?aud=did:web:circles.catbird.blue%23atproto_circles",
            "rpc:*?aud=did:web:intel.catbird.blue%23catbird_intel",
            "repo:blue.catbird.chat.declaration",
        ].joined(separator: " ")

        let tokenized = try OAuthScopeTokenizer.tokenize(rawRequest)
        let admission = try OAuthScopeAdmissionPolicy.admit(requested: tokenized, declaredBy: tokenized)

        let binding = OAuthClientBinding(
            issuer: "https://swan.example",
            clientID: "https://catbird.blue/oauth-client-metadata.json",
            redirectURI: "https://catbird.blue/oauth/callback",
            scopes: admission.requestedScopes,
            scopeProvenance: admission.provenance
        )

        let resolved = try await OAuthLexiconScopeResolution.resolvingLexiconGrants(
            binding,
            subject: Self.subject,
            resolver: resolver
        )

        // Expanded single rpc scope for 115 methods is well past both 1,024 and 4,096 bytes.
        let largestScopeBytes = resolved.scopes.map(\.utf8.count).max() ?? 0
        XCTAssertGreaterThan(largestScopeBytes, 4_096)
        XCTAssertLessThanOrEqual(largestScopeBytes, OAuthScopeBudget.expandedGrant.bytesPerScope)
        XCTAssertEqual(resolved.requestedScopes, tokenized)
        XCTAssertNoThrow(try OAuthScopeAdmissionPolicy.admitNewlyMintedGrant(resolved.scopes))

        // Confirm matched permissions actually work after expansion.
        let permissions = SwanScopePermissions(rawScopes: resolved.scopes, subject: Self.subject)
        XCTAssertTrue(permissions.allowsRPC(.init(lxm: appMethods[0], aud: Self.appViewAud)))
        XCTAssertTrue(permissions.allowsRPC(.init(lxm: appMethods[114], aud: Self.appViewAud)))
        XCTAssertTrue(permissions.allowsRPC(.init(lxm: chatMethods[39], aud: Self.chatAud)))
        XCTAssertTrue(permissions.allowsRPC(.init(lxm: "app.bsky.video.getUploadLimits", aud: "did:web:video.bsky.app")))
        XCTAssertTrue(permissions.allowsRPC(.init(lxm: "app.bsky.video.uploadVideo", aud: "did:web:video.bsky.app")))
        XCTAssertTrue(permissions.allowsRepo(.init(collection: appCollections[17], action: .create)))
        XCTAssertTrue(permissions.allowsRepo(.init(collection: "chat.bsky.actor.declaration", action: .update)))
    }

    // MARK: - Per-method permission-set expansion (>170 scopes, >12 KiB)

    func testPerMethodBlueskySizedPermissionSetsPassExpandedGrantBudget() async throws {
        // Exercises permission sets whose entries expand to individual scope strings:
        // 115 rpc + 18 repo + 40 chat rpc + 1 chat repo + 10 Catbird scopes = 184 scopes (>64, >12 KiB).
        let appPermissions: [LexiconPermission] =
            (0 ..< 115).map { index in
                LexiconPermission(
                    resource: "rpc",
                    fields: [
                        "inheritAud": .bool(true),
                        "lxm": .list([.string("app.bsky.feed.method\(index)")]),
                    ]
                )
            }
            + (0 ..< 18).map { index in
                LexiconPermission(
                    resource: "repo",
                    fields: [
                        "action": .list([.string("create"), .string("update"), .string("delete")]),
                        "collection": .list([.string("app.bsky.feed.record\(index)")]),
                    ]
                )
            }
        let chatPermissions: [LexiconPermission] =
            (0 ..< 40).map { index in
                LexiconPermission(
                    resource: "rpc",
                    fields: [
                        "inheritAud": .bool(true),
                        "lxm": .list([.string("chat.bsky.convo.action\(index)")]),
                    ]
                )
            }
            + [
                LexiconPermission(
                    resource: "repo",
                    fields: [
                        "action": .list([.string("create"), .string("update"), .string("delete")]),
                        "collection": .list([.string("chat.bsky.actor.declaration")]),
                    ]
                ),
            ]

        let resolver = StubLexiconResolver([
            "app.bsky.authFullApp": .permissionSet(LexiconPermissionSet(permissions: appPermissions)),
            "chat.bsky.authFullChatClient": .permissionSet(LexiconPermissionSet(permissions: chatPermissions)),
        ])

        let requested: Set<String> = [
            "atproto",
            "include:app.bsky.authFullApp?aud=did:web:api.bsky.app%23bsky_appview",
            "include:chat.bsky.authFullChatClient?aud=did:web:api.bsky.chat%23bsky_chat",
            "blob:*/*",
            "rpc:com.atproto.moderation.createReport?aud=*",
            "rpc:*?aud=did:web:chat.catbird.blue%23atproto_mls",
            "rpc:*?aud=did:web:circles.catbird.blue%23atproto_circles",
            "rpc:*?aud=did:web:intel.catbird.blue%23catbird_intel",
            "repo:blue.catbird.chat.declaration",
        ]

        // Raw request is tiny (9 scopes) and passes rawInput easily.
        let rawWire = requested.sorted().joined(separator: " ")
        XCTAssertNoThrow(try OAuthScopeTokenizer.tokenize(rawWire))

        let binding = OAuthClientBinding(
            issuer: "https://swan.example",
            clientID: "https://catbird.blue/oauth-client-metadata.json",
            redirectURI: "https://catbird.blue/oauth/callback",
            scopes: requested
        )
        let resolved = try await OAuthLexiconScopeResolution.resolvingLexiconGrants(
            binding,
            subject: Self.subject,
            resolver: resolver
        )

        let totalWireBytes = resolved.scopes.sorted().joined(separator: " ").utf8.count
        XCTAssertGreaterThan(resolved.scopes.count, OAuthScopeBudget.rawInput.scopeCount)
        XCTAssertGreaterThan(totalWireBytes, OAuthScopeBudget.rawInput.bytesPerSet)
        XCTAssertEqual(resolved.scopes.count, 181)
        XCTAssertNoThrow(try OAuthScopeAdmissionPolicy.admitNewlyMintedGrant(resolved.scopes))
    }

    // MARK: - Expanded grant budget upper bounds remain enforced

    func testExpandedGrantBudgetEnforcesUpperBounds() {
        XCTAssertEqual(OAuthScopeBudget.expandedGrant.bytesPerScope, 16_384)
        XCTAssertEqual(OAuthScopeBudget.expandedGrant.scopeCount, 256)
        XCTAssertEqual(OAuthScopeBudget.expandedGrant.bytesPerSet, 32_768)

        // > 256 scopes throws expandedGrantTooManyScopes.
        let overCount = Set((0 ..< 257).map { "repo:com.example.r\($0)" })
        XCTAssertThrowsError(
            try OAuthScopeAdmissionPolicy.enforceExpandedGrantBudget(overCount)
        ) { error in
            XCTAssertEqual(
                error as? OAuthScopeAdmissionError,
                .expandedGrantTooManyScopes(count: 257, limit: 256)
            )
        }

        // Single scope > 16,384 bytes throws expandedScopeTooLong.
        let overScope = "repo:" + String(repeating: "a", count: 16_385 - "repo:".utf8.count)
        XCTAssertThrowsError(
            try OAuthScopeAdmissionPolicy.enforceExpandedGrantBudget([overScope])
        ) { error in
            XCTAssertEqual(
                error as? OAuthScopeAdmissionError,
                .expandedScopeTooLong(bytes: 16_385, limit: 16_384)
            )
        }

        // Total set > 32,768 bytes (even within scopeCount & bytesPerScope) throws expandedGrantTooLong.
        let overSet = Set((0 ..< 4).map { index in
            let prefix = "repo:com.example.big\(index)."
            return prefix + String(repeating: "a", count: 9_000 - prefix.utf8.count)
        })
        XCTAssertThrowsError(
            try OAuthScopeAdmissionPolicy.enforceExpandedGrantBudget(overSet)
        ) { error in
            guard case let .expandedGrantTooLong(bytes, limit)? = error as? OAuthScopeAdmissionError else {
                return XCTFail("expected expandedGrantTooLong, got \(error)")
            }
            XCTAssertGreaterThan(bytes, 32_768)
            XCTAssertEqual(limit, 32_768)
        }
    }
}
