import Crypto
import Foundation
import Petrel
import PetrelCrypto
import SwanCore
@testable import SwanSQLite
@testable import SwanSpaces
@testable import SwanStorage
import XCTest

final class SwanSpacesTests: XCTestCase {
    func testBLAKE3ReferenceVectorAndLtHashInvolution() throws {
        XCTAssertEqual(
            Blake3.xof(Data(), outputLength: 32).map { String(format: "%02x", $0) }.joined(),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        )
        var state = LtHash()
        let original = state.serialized
        XCTAssertEqual(
            Hex.encode(state.commitment),
            "e5a00aa9991ac8a5ee3109844d84a55583bd20572ad3ffcd42792f3c36b183ad"
        )
        state.add(element: "record-token")
        XCTAssertNotEqual(state.commitment, Data(SHA256.hash(data: original)))
        let afterFirstAdd = state.serialized
        state.add(element: "record-token")
        XCTAssertNotEqual(state.serialized, original, "LtHash is modular addition, not XOR")
        state.remove(element: "record-token")
        XCTAssertEqual(state.serialized, afterFirstAdd)
        state.remove(element: "record-token")
        XCTAssertEqual(state.serialized, original)
    }

    func testStrictSpaceURIGrammar() throws {
        let uri = try SpaceRecordURI("at:space/did:plc:alice/app.bsky.bookmarks/self/did:plc:bob/app.bsky.feed.post/one")
        XCTAssertEqual(uri.space.authority, "did:plc:alice")
        XCTAssertEqual(uri.space.spaceType, "app.bsky.bookmarks")
        XCTAssertEqual(uri.author, "did:plc:bob")
        XCTAssertEqual(uri.rawValue, "at:space/did:plc:alice/app.bsky.bookmarks/self/did:plc:bob/app.bsky.feed.post/one")
        XCTAssertEqual(uri.space.rawValue, "at:space/did:plc:alice/app.bsky.bookmarks/self")
        XCTAssertEqual(try SpaceURI("at:space/did:plc:alice/app.bsky.bookmarks/self"), uri.space)
        let ref = try uri.space.toSpaceRef()
        XCTAssertEqual(ref.uriString(), uri.space.rawValue)
        XCTAssertEqual(try SpaceURI(ref), uri.space)
        XCTAssertEqual(try ref.recordURI(authorDID: uri.author, collection: uri.collection, recordKey: uri.rkey).uriString(), uri.rawValue)
        XCTAssertThrowsError(try SpaceURI("at://did:plc:alice/not-space/bookmarks"))
        // Strict: the spaces alpha form and handle authorities are rejected.
        XCTAssertThrowsError(try SpaceURI("at://did:plc:alice/space/app.bsky.bookmarks/self"))
        XCTAssertThrowsError(try SpaceRecordURI("at://did:plc:alice/space/app.bsky.bookmarks/self/did:plc:bob/app.bsky.feed.post/one"))
        XCTAssertThrowsError(try SpaceURI("at:space/alice.example.com/app.bsky.bookmarks/self"))
        XCTAssertThrowsError(try SpaceRecordURI("at:space/did:plc:alice/app.bsky.bookmarks/self/bob.example.com/app.bsky.feed.post/one"))
        XCTAssertThrowsError(try SpaceURI("at:space/did:plc:alice/app.bsky.bookmarks/self/"))
        XCTAssertThrowsError(try SpaceURI("at:space/did:plc:alice/app.bsky.bookmarks/self?x=1"))
        XCTAssertThrowsError(try SpaceRecordURI("at:space/did:plc:alice/app.bsky.bookmarks/self/app.bsky.feed.post/one"))
        // Lenient, for record values written during the alpha only.
        XCTAssertEqual(
            SpaceURI.fromLegacySpaceURI("at://did:plc:alice/space/app.bsky.bookmarks/self"),
            "at:space/did:plc:alice/app.bsky.bookmarks/self"
        )
        XCTAssertNil(SpaceURI.fromLegacySpaceURI("at:space/did:plc:alice/app.bsky.bookmarks/self"))
        XCTAssertNil(SpaceURI.fromLegacySpaceURI("at://did:plc:alice/app.bsky.feed.post/one"))
        XCTAssertEqual(
            try SpaceRecordURI(lenientRecordValue: "at://did:plc:alice/space/app.bsky.bookmarks/self/did:plc:bob/app.bsky.feed.post/one"),
            uri
        )
        XCTAssertEqual(try SpaceRecordURI(lenientRecordValue: uri.rawValue), uri)
    }

    func testRepositoryEnforcesCredentialAndRecoversAfterOplogGap() async throws {
        let space = try SpaceURI(authority: "did:plc:alice", spaceType: "app.bsky.bookmarks", skey: "self")
        let first = try SpaceRecordURI(space: space, author: "did:plc:alice", collection: "app.bsky.feed.post", rkey: "one")
        let second = try SpaceRecordURI(space: space, author: "did:plc:alice", collection: "app.bsky.feed.post", rkey: "two")
        let grant = SpaceGrant(
            subject: "did:plc:bob", space: space,
            permissions: [.read],
            expiresAt: .distantFuture
        )
        let repository = try SpaceRepository(space: space, author: "did:plc:alice", retention: 1)
        do {
            _ = try await repository.apply(.put(uri: first, value: Data("first".utf8)), authorization: .public)
            XCTFail("a public context must never write a space repository")
        } catch {}
        let author = AuthorizationContext.accountOAuthForTesting(
            subject: "did:plc:alice",
            scopes: [
                "space:app.bsky.bookmarks?authority=did:plc:alice&skey=self&action=create&collection=app.bsky.feed.post",
            ]
        )
        _ = try await repository.apply(.put(uri: first, value: Data("first".utf8)), authorization: author)
        _ = try await repository.apply(.put(uri: second, value: Data("second".utf8)), authorization: author)

        let sync = try await repository.sync(since: 0, authorization: .spaceCredential(grant))
        guard case let .fullSnapshot(revision, records, _) = sync else {
            return XCTFail("retention gap must require a full snapshot")
        }
        XCTAssertEqual(revision, 2)
        XCTAssertEqual(records.count, 2)
    }

    func testSameSubjectAtprotoOnlyCannotReadPermissionedRecord() async throws {
        let author = "did:plc:alice"
        let space = try SpaceURI(
            authority: author,
            spaceType: "app.bsky.bookmarks",
            skey: "scope-boundary"
        )
        let uri = try SpaceRecordURI(
            space: space,
            author: author,
            collection: "app.bsky.feed.post",
            rkey: "private"
        )
        let repository = try SpaceRepository(space: space, author: author)
        let createScope = "space:app.bsky.bookmarks?authority=did:plc:alice&skey=scope-boundary&action=create&collection=app.bsky.feed.post"
        _ = try await repository.apply(
            .put(uri: uri, value: Data("private".utf8)),
            authorization: .accountOAuthForTesting(subject: author, scopes: [createScope])
        )

        await XCTAssertThrowsErrorAsync(
            try await repository.record(
                uri,
                authorization: .accountOAuthForTesting(subject: author, scopes: ["atproto"])
            )
        )
    }

    func testAtprotoOnlyCannotListPermissionedSpacesButQualifiedWildcardCan() {
        XCTAssertFalse(PermissionedSpaceScopeSyntax.permitsAggregateSpaceList(
            ["atproto"],
            spaceType: nil,
            authority: nil
        ))
        XCTAssertTrue(PermissionedSpaceScopeSyntax.permitsAggregateSpaceList(
            ["space:*?authority=*&skey=*&action=read"],
            spaceType: nil,
            authority: nil
        ))
    }

    func testWildcardTupleScopesAuthorizeResourceAndManagementOperations() async throws {
        let author = "did:plc:alice"
        let space = try SpaceURI(
            authority: author,
            spaceType: "app.bsky.bookmarks",
            skey: "wildcard"
        )
        let record = try SpaceRecordURI(
            space: space,
            author: author,
            collection: "app.bsky.feed.post",
            rkey: "wildcard"
        )
        let repository = try SpaceRepository(space: space, author: author)
        let resourceAuthorization = AuthorizationContext.accountOAuthForTesting(
            subject: author,
            scopes: [
                "space:*?authority=*&skey=*&action=create&collection=app.bsky.feed.post",
                "space:*?authority=*&skey=*&action=read",
            ]
        )

        _ = try await repository.apply(
            .put(uri: record, value: Data("wildcard".utf8)),
            authorization: resourceAuthorization
        )
        let readRecord = try await repository.record(
            record,
            authorization: resourceAuthorization
        )
        XCTAssertEqual(readRecord?.value, Data("wildcard".utf8))
        await XCTAssertThrowsErrorAsync(
            try await repository.record(
                record,
                authorization: .accountOAuthForTesting(
                    subject: author,
                    scopes: [
                        "space:*?authority=*&skey=*&action=read&unexpected=ignored"
                    ]
                )
            )
        )
        XCTAssertNoThrow(
            try SpaceAuthorizationPolicy.requireManagement(
                space: space,
                authorization: .accountOAuthForTesting(
                    subject: author,
                    scopes: ["space:*?authority=*&skey=*&manage=create"]
                ),
                operation: .create
            )
        )
    }

    func testPrivateBlobCanNeverUseThePublicReadPath() async throws {
        let root = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        let store = try FileBlobStore(root: root)
        let space = try SpaceURI(authority: "did:plc:alice", spaceType: "app.bsky.bookmarks", skey: "private")
        let privateReference = try await store.put(Data("secret".utf8), namespace: .space(space))
        let privatePublicData = try await store.publicData(cid: privateReference.cid)
        XCTAssertNil(privatePublicData)
        let publicReference = try await store.put(Data("public".utf8), namespace: .public)
        let publicData = try await store.publicData(cid: publicReference.cid)
        XCTAssertEqual(publicData, Data("public".utf8))
    }

    func testContextSignatureAndDeniableBindingAreVerifiedSeparately() throws {
        let space = try SpaceURI(authority: "did:plc:alice", spaceType: "app.bsky.bookmarks", skey: "shared")
        let key = P256.Signing.PrivateKey()
        let context = try SpaceCommitContext(space: space, author: "did:plc:alice", rev: "3m2q2l5w2kq", ikm: Data(repeating: 8, count: 32))
        let envelope = try SpaceCommitCodec.sign(context: context, commitment: Data(repeating: 3, count: 32), key: key)
        XCTAssertTrue(try SpaceCommitCodec.verifyContextSignature(envelope, publicKey: key.publicKey))
        XCTAssertTrue(SpaceCommitCodec.verifyContentBinding(envelope))
        let firstReaderEnvelope = try SpaceCommitCodec.createReaderEnvelope(
            space: space, author: "did:plc:alice", rev: "3m2q2l5w2kq", commitment: Data(repeating: 3, count: 32), key: key
        )
        let secondReaderEnvelope = try SpaceCommitCodec.createReaderEnvelope(
            space: space, author: "did:plc:alice", rev: "3m2q2l5w2kq", commitment: Data(repeating: 3, count: 32), key: key
        )
        XCTAssertNotEqual(firstReaderEnvelope.context.ikm, secondReaderEnvelope.context.ikm)
        XCTAssertNotEqual(firstReaderEnvelope.contentBinding, secondReaderEnvelope.contentBinding)
    }

    func testContentBindingMatchesPermissionedData0016ExpandVector() throws {
        let space = try SpaceURI(
            authority: "did:plc:alice",
            spaceType: "app.swan.interop",
            skey: "vector"
        )
        let context = try SpaceCommitContext(
            space: space,
            author: "did:plc:bob",
            rev: "3jzfcj2zq2m2a",
            ikm: Data(0..<32)
        )
        let commitment = Data(1...32)
        // The signed context carries the space URI string, so this vector is
        // for `at:space/did:plc:alice/app.swan.interop/vector`. The alpha form
        // `at://did:plc:alice/space/app.swan.interop/vector` gave d19d214e….
        XCTAssertEqual(space.rawValue, "at:space/did:plc:alice/app.swan.interop/vector")
        let expectedBinding = Data([
            0x9f, 0xf7, 0x7c, 0x6a, 0x87, 0xd8, 0x1d, 0x8d,
            0x48, 0xc0, 0x34, 0x10, 0x01, 0x31, 0x80, 0x99,
            0x43, 0xdf, 0x7e, 0x0e, 0xa3, 0xd2, 0xd6, 0x7d,
            0x8d, 0x8b, 0x8c, 0xc5, 0x4f, 0x80, 0xdc, 0x02,
        ])
        let envelope = SpaceCommitEnvelope(
            context: context,
            contextSignature: Data(),
            contentBinding: expectedBinding,
            commitment: commitment
        )
        XCTAssertTrue(SpaceCommitCodec.verifyContentBinding(envelope))
        var corrupted = expectedBinding
        corrupted[0] ^= 0x01
        XCTAssertFalse(SpaceCommitCodec.verifyContentBinding(SpaceCommitEnvelope(
            context: context,
            contextSignature: Data(),
            contentBinding: corrupted,
            commitment: commitment
        )))
    }

    func testContextSignaturesEmitAndRequireCanonicalLowSValues() throws {
        let space = try SpaceURI(authority: "did:plc:alice", spaceType: "app.bsky.bookmarks", skey: "shared")
        let key = P256.Signing.PrivateKey()
        let context = try SpaceCommitContext(
            space: space,
            author: "did:plc:alice",
            rev: "3m2q2l5w2kq",
            ikm: Data(repeating: 8, count: 32)
        )
        let envelope = try SpaceCommitCodec.sign(
            context: context,
            commitment: Data(repeating: 3, count: 32),
            key: key
        )
        XCTAssertTrue(P256WireSignature.isCanonicalLowS(envelope.contextSignature))

        let malleated = SpaceCommitEnvelope(
            context: context,
            contextSignature: highSVariant(of: envelope.contextSignature),
            contentBinding: envelope.contentBinding,
            commitment: envelope.commitment
        )
        XCTAssertThrowsError(try SpaceCommitCodec.verifyContextSignature(malleated, publicKey: key.publicKey))
    }

    func testApplyWritesIsAtomicWhenOneWriteIsInvalid() async throws {
        let space = try SpaceURI(authority: "did:plc:alice", spaceType: "app.bsky.bookmarks", skey: "self")
        let first = try SpaceRecordURI(space: space, author: "did:plc:alice", collection: "app.bsky.feed.post", rkey: "one")
        let missing = try SpaceRecordURI(space: space, author: "did:plc:alice", collection: "app.bsky.feed.post", rkey: "missing")
        let repository = try SpaceRepository(space: space, author: "did:plc:alice")
        let authorization = AuthorizationContext.accountOAuthForTesting(
            subject: "did:plc:alice",
            scopes: [
                "space:app.bsky.bookmarks?authority=did:plc:alice&skey=self&action=create&collection=app.bsky.feed.post",
                "space:app.bsky.bookmarks?authority=did:plc:alice&skey=self&action=delete&collection=app.bsky.feed.post",
                "space:app.bsky.bookmarks?authority=did:plc:alice&skey=self&action=read",
            ]
        )

        do {
            _ = try await repository.applyAtomically([
                .put(uri: first, value: Data("first".utf8)),
                .delete(uri: missing),
            ], authorization: authorization)
            XCTFail("a missing delete must reject the whole batch")
        } catch {}

        let record = try await repository.record(first, authorization: authorization)
        let state = await repository.currentState()
        XCTAssertNil(record)
        XCTAssertEqual(state.revision, 0)
    }

    func testInMemoryRepositoryRejectsOversizedWriteBatchBeforeMutation() async throws {
        let space = try SpaceURI(
            authority: "did:plc:alice",
            spaceType: "app.bsky.bookmarks",
            skey: "bounded"
        )
        let repository = try SpaceRepository(space: space, author: "did:plc:alice")
        let authorization = AuthorizationContext.accountOAuthForTesting(
            subject: "did:plc:alice",
            scopes: [
                "space:app.bsky.bookmarks?authority=did:plc:alice&skey=bounded&action=create&collection=app.bsky.feed.post"
            ]
        )
        let value = Data([0xa1, 0x61, 0x76, 0x01])
        let writes = try (0...SpaceWriteLimits.maximumOperations).map { index in
            let uri = try SpaceRecordURI(
                space: space,
                author: "did:plc:alice",
                collection: "app.bsky.feed.post",
                rkey: "r\(index)"
            )
            return SpaceWrite.put(uri: uri, value: value)
        }

        await XCTAssertThrowsErrorAsync(
            try await repository.applyAtomically(
                writes,
                authorization: authorization
            )
        )
        let state = await repository.currentState()
        XCTAssertEqual(state.revision, 0)
    }

    func testSimpleSpaceEvaluatesMemberManagingAppAndClientPoliciesIndependently() async throws {
        let authority = SimpleSpaceAuthority(credentialSecret: Data(repeating: 4, count: 32))
        let memberSpace = try SpaceURI(authority: "did:plc:alice", spaceType: "app.bsky.bookmarks", skey: "members")
        _ = try await authority.create(
            space: memberSpace,
            owner: "did:plc:alice",
            configuration: try .init(readPolicy: .memberList, writePolicy: .memberList, appAccess: .allowList(["https://reader.example/client.json"]))
        )
        try await authority.putMembers(
            space: memberSpace,
            members: [.init(did: "did:plc:bob", read: true, write: true)],
            by: "did:plc:alice"
        )
        _ = try await authority.issueReadCredential(
            space: memberSpace, user: "did:plc:bob", clientID: "https://reader.example/client.json"
        )
        await XCTAssertThrowsErrorAsync(
            try await authority.issueReadCredential(space: memberSpace, user: "did:plc:mallory", clientID: "https://reader.example/client.json")
        )
        await XCTAssertThrowsErrorAsync(
            try await authority.issueReadCredential(space: memberSpace, user: "did:plc:bob", clientID: "https://wrong.example/client.json")
        )

        let managedSpace = try SpaceURI(authority: "did:plc:alice", spaceType: "app.bsky.bookmarks", skey: "managed")
        _ = try await authority.create(
            space: managedSpace,
            owner: "did:plc:alice",
            configuration: try .init(readPolicy: .managingApp, readManagingApp: "did:web:app.example#space", writePolicy: .managingApp, writeManagingApp: "did:web:app.example#space", appAccess: .open)
        )
        await XCTAssertThrowsErrorAsync(
            try await authority.issueReadCredential(space: managedSpace, user: "did:plc:bob", clientID: nil)
        )
        try await authority.setManagingAppAccess(
            space: managedSpace, user: "did:plc:bob", allowed: true, by: "did:web:app.example#space"
        )
        _ = try await authority.issueReadCredential(space: managedSpace, user: "did:plc:bob", clientID: nil)

        // October 29: a policy is replaced wholesale, and any configured
        // managing app makes the space a managedspace (`read ?? write`, as
        // the reference `configToPolicy`). Leaving the managedspace drops the
        // app, and an old allow decision is never retained when it returns.
        let managedFromOneSide = try SimpleSpaceConfiguration(
            readPolicy: .public,
            readManagingApp: "did:web:app.example#space",
            writePolicy: .public,
            appAccess: .open
        )
        XCTAssertEqual(
            managedFromOneSide.policy,
            .managed(try ManagedSpacePolicy(managingApp: "did:web:app.example#space"))
        )
        try await authority.update(
            space: managedSpace,
            configuration: SimpleSpaceConfiguration(policy: .member(try MemberSpacePolicy(publicRead: true, publicWrite: true))),
            by: "did:plc:alice"
        )
        let publicState = await authority.space(managedSpace)
        XCTAssertNil(publicState?.configuration.readManagingApp)
        XCTAssertNil(publicState?.configuration.writeManagingApp)
        await XCTAssertThrowsErrorAsync(
            try await authority.setManagingAppAccess(
                space: managedSpace,
                user: "did:plc:bob",
                allowed: true,
                by: "did:web:app.example#space"
            )
        )
        try await authority.update(
            space: managedSpace,
            configuration: try .init(
                readPolicy: .managingApp,
                readManagingApp: "did:web:app.example#space",
                writePolicy: .managingApp,
                writeManagingApp: "did:web:app.example#space",
                appAccess: .open
            ),
            by: "did:plc:alice"
        )
        await XCTAssertThrowsErrorAsync(
            try await authority.issueReadCredential(
                space: managedSpace,
                user: "did:plc:bob",
                clientID: nil
            )
        )
    }
    func testSimpleSpaceIndependentReadWriteAccessAsymmetry() async throws {
        let authority = SimpleSpaceAuthority(credentialSecret: Data(repeating: 5, count: 32))
        let spaceURI = try SpaceURI(authority: "did:plc:alice", spaceType: "app.bsky.bookmarks", skey: "asymm")
        _ = try await authority.create(
            space: spaceURI,
            owner: "did:plc:alice",
            configuration: try .init(readPolicy: .memberList, writePolicy: .public, appAccess: .open)
        )
        // Non-member bob: public write admits write, memberList read denies read
        try await authority.authorizeWrite(space: spaceURI, writer: "did:plc:bob")
        await XCTAssertThrowsErrorAsync(
            try await authority.issueReadCredential(space: spaceURI, user: "did:plc:bob", clientID: nil)
        )

        // Add bob with read: true, write: false.
        try await authority.putMembers(
            space: spaceURI,
            members: [.init(did: "did:plc:bob", read: true, write: false)],
            by: "did:plc:alice"
        )
        // Now bob can read
        _ = try await authority.issueReadCredential(space: spaceURI, user: "did:plc:bob", clientID: nil)
        // A member's explicit write:false overrides publicWrite.
        await XCTAssertThrowsErrorAsync(
            try await authority.authorizeWrite(space: spaceURI, writer: "did:plc:bob")
        )

        // Change write policy to member-list: now bob cannot write (write: false)
        try await authority.update(
            space: spaceURI,
            configuration: try .init(readPolicy: .memberList, writePolicy: .memberList, appAccess: .open),
            by: "did:plc:alice"
        )
        _ = try await authority.issueReadCredential(space: spaceURI, user: "did:plc:bob", clientID: nil)
        await XCTAssertThrowsErrorAsync(
            try await authority.authorizeWrite(space: spaceURI, writer: "did:plc:bob")
        )

        // Update bob to read: false, write: true
        try await authority.putMembers(
            space: spaceURI,
            members: [.init(did: "did:plc:bob", read: false, write: true)],
            by: "did:plc:alice"
        )
        // Now bob can write but cannot read
        try await authority.authorizeWrite(space: spaceURI, writer: "did:plc:bob")
        await XCTAssertThrowsErrorAsync(
            try await authority.issueReadCredential(space: spaceURI, user: "did:plc:bob", clientID: nil)
        )

        // Authority access is identity-based, even after an explicit flag downgrade.
        try await authority.putMembers(
            space: spaceURI,
            members: [.init(did: "did:plc:alice", read: false, write: false)],
            by: "did:plc:alice"
        )
        _ = try await authority.issueReadCredential(space: spaceURI, user: "did:plc:alice", clientID: nil)
        try await authority.authorizeWrite(space: spaceURI, writer: "did:plc:alice")
    }


    func testSimpleSpaceDomainRejectsMalformedIdentifiersAcrossAuthorityOperations() async throws {
        await XCTAssertThrowsErrorAsync(
            try SimpleSpaceConfiguration(
                readPolicy: .memberList,
                writePolicy: .memberList,
                appAccess: .allowList(["reader\u{0000}client"])
            )
        )
        await XCTAssertThrowsErrorAsync(
            try SimpleSpaceConfiguration(
                readPolicy: .managingApp,
                readManagingApp: "app\u{007f}service",
                writePolicy: .managingApp,
                writeManagingApp: "app\u{007f}service",
                appAccess: .open
            )
        )

        let authority = SimpleSpaceAuthority(credentialSecret: Data(repeating: 7, count: 32))
        let space = try SpaceURI(
            authority: "did:plc:alice",
            spaceType: "app.bsky.bookmarks",
            skey: "identifier-validation"
        )
        _ = try await authority.create(
            space: space,
            owner: space.authority,
            configuration: try SimpleSpaceConfiguration(readPolicy: .public, writePolicy: .public)
        )
        await XCTAssertThrowsErrorAsync(
            try await authority.issueReadCredential(
                space: space,
                user: "not-a-did",
                clientID: nil
            )
        )
        await XCTAssertThrowsErrorAsync(
            try await authority.issueReadCredential(
                space: space,
                user: space.authority,
                clientID: "reader\u{0000}client"
            )
        )
        await XCTAssertThrowsErrorAsync(
            try await authority.setManagingAppAccess(
                space: space,
                user: "not-a-did",
                allowed: true,
                by: "unused"
            )
        )
        await XCTAssertThrowsErrorAsync(
            try await authority.removeMembers(
                space: space,
                members: ["not-a-did"],
                by: space.authority
            )
        )
    }

    func testProcessLocalSimpleSpaceAuthorityBoundsTotalSpaceState() async throws {
        let authority = SimpleSpaceAuthority(credentialSecret: Data(repeating: 9, count: 32))
        let owner = "did:plc:alice"
        let configuration = try SimpleSpaceConfiguration(readPolicy: .public, writePolicy: .public)
        for index in 0 ..< SimpleSpaceLimits.maximumSpacesPerAuthority {
            let space = try SpaceURI(
                authority: owner,
                spaceType: "app.bsky.bookmarks",
                skey: "bounded-\(index)"
            )
            _ = try await authority.create(
                space: space,
                owner: owner,
                configuration: configuration
            )
        }

        let overflow = try SpaceURI(
            authority: owner,
            spaceType: "app.bsky.bookmarks",
            skey: "bounded-overflow"
        )
        do {
            _ = try await authority.create(
                space: overflow,
                owner: owner,
                configuration: configuration
            )
            XCTFail("expected bounded process-local authority capacity")
        } catch let error as SwanError {
            guard case .unavailable = error else {
                return XCTFail("expected bounded process-local authority capacity")
            }
        }
    }

    func testTwoRootCARAuthenticatesIndexAndRecordBlocks() async throws {
        let space = try SpaceURI(authority: "did:plc:alice", spaceType: "app.bsky.bookmarks", skey: "shared")
        let uri = try SpaceRecordURI(space: space, author: "did:plc:alice", collection: "app.bsky.feed.post", rkey: "one")
        let repository = try SpaceRepository(space: space, author: "did:plc:alice")
        let authorization = AuthorizationContext.accountOAuthForTesting(
            subject: "did:plc:alice",
            scopes: [
                "space:app.bsky.bookmarks?authority=did:plc:alice&skey=shared&action=create&collection=app.bsky.feed.post",
                "space:app.bsky.bookmarks?authority=did:plc:alice&skey=shared&action=read",
            ]
        )
        // Canonical DAG-CBOR for {"text": "hello"}.
        let recordCBOR = Data([0xa1, 0x64, 0x74, 0x65, 0x78, 0x74, 0x65, 0x68, 0x65, 0x6c, 0x6c, 0x6f])
        _ = try await repository.apply(.put(uri: uri, value: recordCBOR), authorization: authorization)
        let state = await repository.currentState()
        let key = P256.Signing.PrivateKey()
        let context = try SpaceCommitContext(space: space, author: "did:plc:alice", rev: "3m2q2l5w2kq", ikm: Data(repeating: 7, count: 32))
        let commit = try SpaceCommitCodec.sign(context: context, commitment: state.commitment, key: key)
        let car = try SpaceCARCodec.encode(commit: commit, records: try await repository.snapshot(authorization: authorization))
        let recovered = try SpaceCARCodec.verify(car.data, space: space, author: "did:plc:alice", publicKey: key.publicKey)
        XCTAssertEqual(recovered["app.bsky.feed.post/one"], recordCBOR)

        var corrupted = car.data
        corrupted[corrupted.index(before: corrupted.endIndex)] ^= 1
        XCTAssertThrowsError(try SpaceCARCodec.verify(corrupted, space: space, author: "did:plc:alice", publicKey: key.publicKey))
    }

    func testSQLiteCommitsOplogAndOutboxTogether() async throws {
        let root = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        let database = try await SQLiteAccountDatabase(dataDirectory: root, did: "did:plc:alice")
        do {
            let space = try SpaceURI(authority: "did:plc:alice", spaceType: "app.bsky.bookmarks", skey: "shared")
            let event = try await database.appendOplogAndOutbox(
                space: space,
                revision: 1,
                operation: Data("put".utf8),
                commitment: Data(repeating: 1, count: 32)
            )
            let initialEvents = try await database.pendingOutbox()
            XCTAssertEqual(initialEvents, [event])
            XCTAssertEqual(event.payload, Data(event.id.uuidString.lowercased().utf8))
            XCTAssertNotEqual(event.payload, Data("notify".utf8))
            let now = Date(timeIntervalSinceNow: 10)
            let maybeFirstLease = try await database.leaseNextOutbox(
                now: now,
                leaseDuration: 30
            )
            let firstLease = try XCTUnwrap(maybeFirstLease)
            let attempts = try await database.failOutboxLease(
                eventID: event.id,
                token: firstLease.token,
                retryAt: now.addingTimeInterval(1)
            )
            XCTAssertEqual(attempts, 1)
            let afterAttempt = try await database.pendingOutbox()
            XCTAssertEqual(afterAttempt.first?.attempts, 1)
            let maybeSecondLease = try await database.leaseNextOutbox(
                now: now.addingTimeInterval(2),
                leaseDuration: 30
            )
            let secondLease = try XCTUnwrap(maybeSecondLease)
            let delivered = try await database.completeOutboxLease(
                eventID: event.id,
                token: secondLease.token
            )
            XCTAssertTrue(delivered)
            let remainingEvents = try await database.pendingOutbox()
            XCTAssertEqual(remainingEvents, [])
            try await database.close()
        } catch {
            try? await database.close()
            throw error
        }
    }

    func testDurableRepositoryRestartsFromSQLiteWithoutFacadeState() async throws {
        let fixture = try DurableRepositoryFixture()
        let requestID = UUID(uuidString: "11111111-1111-1111-1111-111111111111")!
        let database = try await fixture.open()
        let repository = try DurableSpaceRepository(
            database: database,
            space: fixture.space,
            author: fixture.author
        )
        let entry = try await repository.apply(
            .put(uri: fixture.first, value: fixture.firstValue),
            expectedRevision: 0,
            requestID: requestID,
            wireRevision: try fixture.tid(0),
            authorization: fixture.authorized
        )
        XCTAssertEqual(entry.revision, 1)
        let initialState = try await repository.currentState(authorization: fixture.authorized)
        let firstWireRevision = try fixture.tid(0)
        XCTAssertEqual(initialState.revision, 1)
        XCTAssertEqual(initialState.wireRevision, firstWireRevision)
        try await database.close()

        let reopened = try await fixture.open()
        let reloaded = try DurableSpaceRepository(
            database: reopened,
            space: fixture.space,
            author: fixture.author
        )
        let reloadedRecord = try await reloaded.record(
            fixture.first,
            authorization: fixture.authorized
        )
        let reloadedSnapshot = try await reloaded.snapshot(authorization: fixture.authorized)
        let reloadedState = try await reloaded.currentState(authorization: fixture.authorized)
        XCTAssertEqual(reloadedRecord?.value, fixture.firstValue)
        XCTAssertEqual(reloadedSnapshot.map(\.uri), [fixture.first])
        XCTAssertEqual(reloadedState.revision, 1)
        XCTAssertEqual(reloadedState.wireRevision, firstWireRevision)
        try await reopened.close()
    }

    func testDurableRepositoryAuthorizesScopedOAuthAndRejectsCredentialSelfAndServiceWrites() async throws {
        let fixture = try DurableRepositoryFixture()
        let database = try await fixture.open()
        defer { Task { try? await database.close() } }
        let durable = try DurableSpaceRepository(
            database: database,
            space: fixture.space,
            author: fixture.author
        )
        let grant = SpaceGrant(
            subject: "did:plc:reader",
            space: fixture.space,
            permissions: [.manage],
            expiresAt: .distantFuture
        )
        let service = AuthorizationContext.service(
            subject: "did:web:service.example",
            audience: fixture.space.authority
        )

        await XCTAssertThrowsErrorAsync(
            try await durable.apply(
                .put(uri: fixture.first, value: fixture.firstValue),
                expectedRevision: 0,
                requestID: UUID(),
                wireRevision: try fixture.tid(0),
                authorization: .public
            )
        )
        await XCTAssertThrowsErrorAsync(
            try await durable.apply(
                .put(uri: fixture.first, value: fixture.firstValue),
                expectedRevision: 0,
                requestID: UUID(),
                wireRevision: try fixture.tid(0),
                authorization: .spaceCredential(grant)
            )
        )
        await XCTAssertThrowsErrorAsync(
            try await durable.apply(
                .put(uri: fixture.first, value: fixture.firstValue),
                expectedRevision: 0,
                requestID: UUID(),
                wireRevision: try fixture.tid(0),
                authorization: .spaceSelfRead(subject: fixture.author, space: fixture.space)
            )
        )
        await XCTAssertThrowsErrorAsync(
            try await durable.apply(
                .put(uri: fixture.first, value: fixture.firstValue),
                expectedRevision: 0,
                requestID: UUID(),
                wireRevision: try fixture.tid(0),
                authorization: service
            )
        )
        await XCTAssertThrowsErrorAsync(
            try await durable.apply(
                .put(uri: fixture.first, value: fixture.firstValue),
                expectedRevision: 0,
                requestID: UUID(),
                wireRevision: try fixture.tid(0),
                authorization: .accountOAuthForTesting(subject: "did:plc:other", scopes: ["atproto"])
            )
        )

        // A spoofed scope must not authorize a write. The VECTOR changed with
        // the grammar port; the assertion did not.
        //
        // This used to duplicate `action=create&action=create`. The retired
        // grammar rejected duplicate keys wholesale (`SwanCore.swift:224`), so
        // that string was unparseable and the write was denied. Under the new
        // grammar `action` has arity `.multiple` — repeats are its wire
        // encoding for a list — so `["create","create"]` normalizes to
        // `["create"]` and the grant becomes identical in effect to the
        // `scopedCreate` scope below, which this same test expects to SUCCEED.
        // It stopped being a rejection, and a test that can only fail because
        // of a retired parser artifact is not testing anything real (§5.6.3's
        // comment block names this exact string; §7.3 row W4 replaces the
        // grammar-artifact denial with a semantic one).
        //
        // Duplicating a SINGLE-arity key is still a hard rejection, and it is
        // the one that matters: `authority` selects WHICH space's records the
        // grant reaches, so a parser that accepted two of them — or picked
        // either — would be a real privilege confusion.
        // `ScopeParameterSchema.swift:155-157` throws
        // `.repeatedSingleValuedParameter` here, citing `parser.ts:121-122`.
        let spoofedScope = """
        space:\(fixture.space.spaceType)?authority=\(fixture.space.authority)&authority=did:plc:other&skey=\(fixture.space.skey)&action=create&collection=\(fixture.first.collection)
        """
        await XCTAssertThrowsErrorAsync(
            try await durable.apply(
                .put(uri: fixture.first, value: fixture.firstValue),
                expectedRevision: 0,
                requestID: UUID(),
                wireRevision: try fixture.tid(0),
                authorization: .accountOAuthForTesting(subject: fixture.author, scopes: [spoofedScope])
            )
        )

        let scopedCreate = """
        space:\(fixture.space.spaceType)?authority=\(fixture.space.authority)&skey=\(fixture.space.skey)&action=create&collection=\(fixture.first.collection)
        """
        _ = try await durable.apply(
            .put(uri: fixture.first, value: fixture.firstValue),
            expectedRevision: 0,
            requestID: UUID(),
            wireRevision: try fixture.tid(0),
            authorization: .accountOAuthForTesting(subject: fixture.author, scopes: [scopedCreate])
        )
        let serviceRead = try await durable.record(fixture.first, authorization: service)
        XCTAssertEqual(serviceRead?.value, fixture.firstValue)

        let inMemory = try SpaceRepository(space: fixture.space, author: fixture.author)
        await XCTAssertThrowsErrorAsync(
            try await inMemory.apply(
                .put(uri: fixture.second, value: fixture.secondValue),
                authorization: service
            )
        )
    }

    func testQualifiedCollectionReadScopesPermitAllCollectionsAndAggregateReads() async throws {
        let fixture = try DurableRepositoryFixture()
        let database = try await fixture.open()
        defer { Task { try? await database.close() } }
        let repository = try DurableSpaceRepository(
            database: database,
            space: fixture.space,
            author: fixture.author
        )
        let otherCollection = try SpaceRecordURI(
            space: fixture.space,
            author: fixture.author,
            collection: "app.bsky.actor.profile",
            rkey: "self"
        )
        _ = try await repository.apply(
            .put(uri: fixture.first, value: fixture.firstValue),
            expectedRevision: 0,
            requestID: UUID(),
            wireRevision: try fixture.tid(0),
            authorization: fixture.authorized
        )
        _ = try await repository.apply(
            .put(uri: otherCollection, value: fixture.secondValue),
            expectedRevision: 1,
            requestID: UUID(),
            wireRevision: try fixture.tid(1),
            authorization: fixture.authorized
        )

        let collectionLimitedScope = """
        space:\(fixture.space.spaceType)?authority=\(fixture.space.authority)&skey=\(fixture.space.skey)&action=read&collection=\(fixture.first.collection)
        """
        XCTAssertTrue(
            PermissionedSpaceScopeSyntax.isQualified(collectionLimitedScope),
            collectionLimitedScope.debugDescription
        )
        let collectionLimited = AuthorizationContext.accountOAuthForTesting(
            subject: fixture.author,
            scopes: [collectionLimitedScope]
        )
        let allowedRecord = try await repository.record(
            fixture.first,
            authorization: collectionLimited
        )
        XCTAssertEqual(allowedRecord?.value, fixture.firstValue)
        let otherRecord = try await repository.record(otherCollection, authorization: collectionLimited)
        XCTAssertEqual(otherRecord?.value, fixture.secondValue)
        let qualifiedSnapshot = try await repository.snapshot(authorization: collectionLimited)
        XCTAssertEqual(qualifiedSnapshot.map(\.uri), [otherCollection, fixture.first])
        guard case let .incremental(qualifiedEntries) = try await repository.sync(
            since: 0, authorization: collectionLimited
        ) else { return XCTFail("a collection-qualified read must permit aggregate sync") }
        XCTAssertEqual(qualifiedEntries.count, 2)
        let signingKey = P256.Signing.PrivateKey()
        let qualifiedExport = try await repository.exportCAR(
            rev: try fixture.tid(2).toString(),
            signingKey: signingKey,
            authorization: collectionLimited
        )
        XCTAssertFalse(qualifiedExport.data.isEmpty)

        let wildcardScope = """
        space:\(fixture.space.spaceType)?authority=\(fixture.space.authority)&skey=\(fixture.space.skey)&action=read&collection=*
        """
        let wildcard = AuthorizationContext.accountOAuthForTesting(
            subject: fixture.author,
            scopes: [wildcardScope]
        )
        let wildcardSnapshot = try await repository.snapshot(authorization: wildcard)
        XCTAssertEqual(wildcardSnapshot.map(\.uri), [otherCollection, fixture.first])

        let unspecifiedScope = """
        space:\(fixture.space.spaceType)?authority=\(fixture.space.authority)&skey=\(fixture.space.skey)&action=read
        """
        let unspecified = AuthorizationContext.accountOAuthForTesting(
            subject: fixture.author,
            scopes: [unspecifiedScope]
        )
        guard case let .incremental(entries) = try await repository.sync(
            since: 0,
            authorization: unspecified
        ) else {
            return XCTFail("an unspecified read collection must permit an aggregate sync")
        }
        XCTAssertEqual(entries.count, 2)
        let export = try await repository.exportCAR(
            rev: try fixture.tid(2).toString(),
            signingKey: signingKey,
            authorization: unspecified
        )
        XCTAssertFalse(export.data.isEmpty)
    }

    func testDurableRepositoryPropagatesSQLiteCASRaceAndReplay() async throws {
        let fixture = try DurableRepositoryFixture()
        let firstDatabase = try await fixture.open()
        let secondDatabase = try await fixture.open()
        defer {
            Task {
                try? await firstDatabase.close()
                try? await secondDatabase.close()
            }
        }
        let first = try DurableSpaceRepository(
            database: firstDatabase,
            space: fixture.space,
            author: fixture.author
        )
        let second = try DurableSpaceRepository(
            database: secondDatabase,
            space: fixture.space,
            author: fixture.author
        )

        let outcomes = await withTaskGroup(
            of: Result<DurableSpaceOplogEntry, any Error>.self,
            returning: [Result<DurableSpaceOplogEntry, any Error>].self
        ) { group in
            group.addTask {
                do {
                    return .success(try await first.apply(
                        .put(uri: fixture.first, value: fixture.firstValue),
                        expectedRevision: 0,
                        requestID: UUID(),
                        wireRevision: try fixture.tid(0),
                        authorization: fixture.authorized
                    ))
                } catch {
                    return .failure(error)
                }
            }
            group.addTask {
                do {
                    return .success(try await second.apply(
                        .put(uri: fixture.second, value: fixture.secondValue),
                        expectedRevision: 0,
                        requestID: UUID(),
                        wireRevision: try fixture.tid(0),
                        authorization: fixture.authorized
                    ))
                } catch {
                    return .failure(error)
                }
            }
            return await group.reduce(into: []) { $0.append($1) }
        }
        XCTAssertEqual(outcomes.compactMap { try? $0.get() }.count, 1)
        let errors = outcomes.compactMap { result -> (any Error)? in
            guard case let .failure(error) = result else { return nil }
            return error
        }
        XCTAssertEqual(errors.count, 1)
        XCTAssertEqual(errors.first as? SwanError, .conflict(expected: 0, actual: 1))

        let replayID = UUID(uuidString: "22222222-2222-2222-2222-222222222222")!
        let third = try fixture.record(rkey: "third")
        _ = try await first.apply(
            .put(uri: third, value: fixture.thirdValue),
            expectedRevision: 1,
            requestID: replayID,
            wireRevision: try fixture.tid(1),
            authorization: fixture.authorized
        )
        let fourth = try fixture.record(rkey: "fourth")
        do {
            _ = try await second.apply(
                .put(uri: fourth, value: fixture.thirdValue),
                expectedRevision: 2,
                requestID: replayID,
                wireRevision: try fixture.tid(2),
                authorization: fixture.authorized
            )
            XCTFail("the SQLite replay reservation must propagate through the facade")
        } catch {
            XCTAssertEqual(error as? SQLiteRepositoryError, .duplicateRequest(replayID))
        }
    }

    func testDurableRepositoryRetentionReturnsSnapshotWithoutMutatingState() async throws {
        let fixture = try DurableRepositoryFixture()
        let database = try await fixture.open(retention: 1)
        defer { Task { try? await database.close() } }
        let repository = try DurableSpaceRepository(
            database: database,
            space: fixture.space,
            author: fixture.author
        )
        let records = [fixture.first, fixture.second, try fixture.record(rkey: "third")]
        let values = [fixture.firstValue, fixture.secondValue, fixture.thirdValue]
        for (index, record) in records.enumerated() {
            _ = try await repository.apply(
                .put(uri: record, value: values[index]),
                expectedRevision: UInt64(index),
                requestID: UUID(),
                wireRevision: try fixture.tid(index),
                authorization: fixture.authorized
            )
        }

        guard case let .fullSnapshot(revision, recovered, commitment) = try await repository.sync(
            since: 0,
            authorization: fixture.authorized
        ) else {
            return XCTFail("expired retention must return a durable full snapshot")
        }
        XCTAssertEqual(revision, 3)
        XCTAssertEqual(recovered.map(\.uri), records)
        let stateAfterRecovery = try await repository.currentState(authorization: fixture.authorized)
        XCTAssertEqual(stateAfterRecovery.commitment, commitment)
        XCTAssertEqual(stateAfterRecovery.revision, 3)
    }

    func testDurableRepositorySyncRetainsOrderedCursorTIDAndDeleteFacts() async throws {
        let fixture = try DurableRepositoryFixture()
        let database = try await fixture.open()
        defer { Task { try? await database.close() } }
        let repository = try DurableSpaceRepository(
            database: database,
            space: fixture.space,
            author: fixture.author
        )
        let created = try await repository.applyAtomically(
            [
                .put(uri: fixture.first, value: fixture.firstValue),
                .put(uri: fixture.second, value: fixture.secondValue),
            ],
            expectedRevision: 0,
            requestID: UUID(),
            wireRevision: try fixture.tid(0),
            authorization: fixture.authorized
        )
        XCTAssertEqual(created.map(\.cursor), [
            PersistedOplogCursor(revision: 1, index: 0),
            PersistedOplogCursor(revision: 1, index: 1),
        ])
        XCTAssertEqual(created.map(\.action), [.create, .create])

        let updatedFirstValue = Data([
            0xa1, 0x64, 0x74, 0x65, 0x78, 0x74,
            0x67, 0x75, 0x70, 0x64, 0x61, 0x74, 0x65, 0x64,
        ])
        let changed = try await repository.applyAtomically(
            [
                .put(uri: fixture.first, value: updatedFirstValue),
                .delete(uri: fixture.second),
            ],
            expectedRevision: 1,
            requestID: UUID(),
            wireRevision: try fixture.tid(1),
            authorization: fixture.authorized
        )
        XCTAssertEqual(changed.map(\.cursor), [
            PersistedOplogCursor(revision: 2, index: 0),
            PersistedOplogCursor(revision: 2, index: 1),
        ])
        XCTAssertEqual(changed.map(\.action), [.update, .delete])
        XCTAssertEqual(changed[0].previousCID, created[0].cid)
        XCTAssertEqual(changed[1].previousCID, created[1].cid)
        XCTAssertNil(changed[1].cid)

        guard case let .incremental(entries) = try await repository.sync(
            since: 0,
            authorization: fixture.authorized
        ) else {
            return XCTFail("retained oplog must remain incremental")
        }
        XCTAssertEqual(entries.map(\.cursor), [
            PersistedOplogCursor(revision: 1, index: 0),
            PersistedOplogCursor(revision: 1, index: 1),
            PersistedOplogCursor(revision: 2, index: 0),
            PersistedOplogCursor(revision: 2, index: 1),
        ])
        XCTAssertEqual(entries.map(\.wireRevision), [
            try fixture.tid(0), try fixture.tid(0),
            try fixture.tid(1), try fixture.tid(1),
        ])
        XCTAssertEqual(entries.map(\.action), [.create, .create, .update, .delete])
        XCTAssertEqual(entries[2].previousCID, created[0].cid)
        XCTAssertNil(entries[3].cid)
        XCTAssertEqual(entries[3].previousCID, created[1].cid)
    }

    func testDurableRepositoryExportsFreshReaderCARsFromTheSameSQLiteRecords() async throws {
        let fixture = try DurableRepositoryFixture()
        let database = try await fixture.open()
        defer { Task { try? await database.close() } }
        let repository = try DurableSpaceRepository(
            database: database,
            space: fixture.space,
            author: fixture.author
        )
        _ = try await repository.apply(
            .put(uri: fixture.first, value: fixture.firstValue),
            expectedRevision: 0,
            requestID: UUID(),
            wireRevision: try fixture.tid(0),
            authorization: fixture.authorized
        )
        let beforeExportSnapshot = try await database.repositorySnapshot(
            space: fixture.space,
            author: fixture.author
        )
        let persistedBeforeExport = try XCTUnwrap(beforeExportSnapshot)
        let signingKey = P256.Signing.PrivateKey()
        let firstCAR = try await repository.exportCAR(
            rev: try fixture.tid(1).toString(),
            signingKey: signingKey,
            authorization: fixture.authorized
        )
        let secondCAR = try await repository.exportCAR(
            rev: try fixture.tid(1).toString(),
            signingKey: signingKey,
            authorization: fixture.authorized
        )
        XCTAssertNotEqual(firstCAR.commitCID, secondCAR.commitCID)
        XCTAssertEqual(firstCAR.indexCID, secondCAR.indexCID)
        XCTAssertEqual(
            try SpaceCARCodec.verify(
                firstCAR.data,
                space: fixture.space,
                author: fixture.author,
                publicKey: signingKey.publicKey
            )["app.bsky.feed.post/first"],
            fixture.firstValue
        )
        XCTAssertEqual(
            try SpaceCARCodec.verify(
                secondCAR.data,
                space: fixture.space,
                author: fixture.author,
                publicKey: signingKey.publicKey
            )["app.bsky.feed.post/first"],
            fixture.firstValue
        )
        let afterExportSnapshot = try await database.repositorySnapshot(
            space: fixture.space,
            author: fixture.author
        )
        let persistedAfterExport = try XCTUnwrap(afterExportSnapshot)
        XCTAssertEqual(persistedAfterExport.state.commit, persistedBeforeExport.state.commit)
        XCTAssertNil(persistedAfterExport.state.commit.range(of: fixture.firstValue))
    }

    func testDurableRepositoryOutboxAndPublicNamespaceNeverExposeRecordValue() async throws {
        let fixture = try DurableRepositoryFixture()
        let database = try await fixture.open()
        defer { Task { try? await database.close() } }
        let repository = try DurableSpaceRepository(
            database: database,
            space: fixture.space,
            author: fixture.author
        )
        // Canonical DAG-CBOR for {"secret": "private-value"}.
        let privateValue = Data([
            0xa1, 0x66, 0x73, 0x65, 0x63, 0x72, 0x65, 0x74,
            0x6d, 0x70, 0x72, 0x69, 0x76, 0x61, 0x74, 0x65,
            0x2d, 0x76, 0x61, 0x6c, 0x75, 0x65,
        ])
        _ = try await repository.apply(
            .put(uri: fixture.first, value: privateValue),
            expectedRevision: 0,
            requestID: UUID(),
            wireRevision: try fixture.tid(0),
            authorization: fixture.authorized
        )
        let privateRecord = try await repository.record(
            fixture.first,
            authorization: fixture.authorized
        )
        let record = try XCTUnwrap(privateRecord)
        let pendingEvents = try await database.pendingOutbox()
        let event = try XCTUnwrap(pendingEvents.only)
        XCTAssertNil(event.payload.range(of: privateValue))
        XCTAssertNil(event.payload.range(of: Data(record.cid.utf8)))
        let publicBlob = try await database.publicData(cid: record.cid)
        XCTAssertNil(publicBlob)
        let publicURI = try PublicRecordURI(
            "at://\(fixture.author)/\(fixture.first.collection)/\(fixture.first.rkey)"
        )
        let publicRecord = try await database.publicRecord(publicURI)
        XCTAssertNil(publicRecord)
    }

    func testDurableSimpleSpaceAuthorityPersistsPolicyAndMakesDuplicateMutationsNoOps() async throws {
        let root = FileManager.default.temporaryDirectory
            .appending(path: "SwanDurableAuthorityTests-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        let authorityDID = "did:plc:alice"
        let space = try SpaceURI(
            authority: authorityDID,
            spaceType: "app.bsky.bookmarks",
            skey: "authority"
        )
        let credentialSecret = Data(repeating: 0x5A, count: 32)
        let manage = AuthorizationContext.accountOAuthForTesting(
            subject: authorityDID,
            scopes: [
                "space:\(space.spaceType)?authority=\(space.authority)&skey=\(space.skey)&manage=create",
                "space:\(space.spaceType)?authority=\(space.authority)&skey=\(space.skey)&manage=update",
            ]
        )
        let initialConfiguration = try SimpleSpaceConfiguration(
            readPolicy: .memberList,
            writePolicy: .memberList,
            appAccess: .allowList(["https://reader.example/client.json"])
        )
        let database = try await SQLiteAccountDatabase(
            dataDirectory: root,
            did: authorityDID
        )
        let authority = try DurableSimpleSpaceAuthority(
            database: database,
            credentialSecret: credentialSecret
        )
        let created = try await authority.create(
            space: space,
            owner: authorityDID,
            configuration: initialConfiguration,
            authorization: manage
        )
        XCTAssertEqual(created.revision, 1)
        XCTAssertEqual(created.space.members, [authorityDID: SimpleSpaceMember(did: authorityDID, read: true, write: true)])

        await XCTAssertThrowsErrorAsync(
            try await authority.putMembers(
                space: space,
                members: [.init(did: "did:plc:bob", read: true, write: true)],
                authorization: .accountOAuthForTesting(subject: "did:plc:mallory", scopes: ["atproto"])
            )
        )
        let firstMemberMutation = try await authority.putMembers(
            space: space,
            members: [.init(did: "did:plc:bob", read: true, write: true)],
            authorization: manage
        )
        XCTAssertEqual(firstMemberMutation.revision, 2)
        let duplicateMemberMutation = try await authority.putMembers(
            space: space,
            members: [.init(did: "did:plc:bob", read: true, write: true)],
            authorization: manage
        )
        XCTAssertEqual(duplicateMemberMutation, firstMemberMutation)

        let clientMutation = try await authority.setClientAccess(
            space: space,
            clientID: "https://second-reader.example/client.json",
            allowed: true,
            authorization: manage
        )
        XCTAssertEqual(clientMutation.revision, 3)
        let duplicateClientMutation = try await authority.setClientAccess(
            space: space,
            clientID: "https://second-reader.example/client.json",
            allowed: true,
            authorization: manage
        )
        XCTAssertEqual(duplicateClientMutation, clientMutation)

        // Bob is an authorized member, but Mallory must not be able to mint
        // a credential for Bob by naming him as the requested user.
        await XCTAssertThrowsErrorAsync(
            try await authority.issueReadCredential(
                space: space,
                user: "did:plc:bob",
                clientID: "https://second-reader.example/client.json",
                authorization: .accountOAuthForTesting(
                    subject: "did:plc:mallory",
                    scopes: ["atproto"]
                )
            )
        )

        let credential = try await authority.issueReadCredential(
            space: space,
            user: "did:plc:bob",
            clientID: "https://second-reader.example/client.json",
            authorization: .accountOAuthForTesting(
                subject: "did:plc:bob",
                scopes: ["atproto"]
            )
        )
        let verified = try HMACSpaceCredentialAuthority(key: credentialSecret)
            .verify(credential)
        XCTAssertEqual(verified.subject, "did:plc:bob")
        await XCTAssertThrowsErrorAsync(
            try await authority.issueReadCredential(
                space: space,
                user: "did:plc:bob",
                clientID: "https://wrong.example/client.json",
                authorization: .accountOAuthForTesting(
                    subject: "did:plc:bob",
                    scopes: ["atproto"]
                )
            )
        )
        await XCTAssertThrowsErrorAsync(
            try await authority.space(
                space,
                authorization: .accountOAuthForTesting(
                    subject: "did:plc:bob",
                    scopes: ["atproto"]
                )
            )
        )
        try await database.close()

        let reopenedDatabase = try await SQLiteAccountDatabase(
            dataDirectory: root,
            did: authorityDID
        )
        let reopened = try DurableSimpleSpaceAuthority(
            database: reopenedDatabase,
            credentialSecret: credentialSecret
        )
        let restoredState = try await reopened.space(
            space,
            authorization: manage
        )
        let restored = try XCTUnwrap(restoredState)
        XCTAssertEqual(restored, clientMutation)
        let restoredCredential = try await reopened.issueReadCredential(
            space: space,
            user: "did:plc:bob",
            clientID: "https://second-reader.example/client.json",
            authorization: .accountOAuthForTesting(
                subject: "did:plc:bob",
                scopes: ["atproto"]
            )
        )
        XCTAssertEqual(
            try HMACSpaceCredentialAuthority(key: credentialSecret)
                .verify(restoredCredential).subject,
            "did:plc:bob"
        )
        try await reopenedDatabase.close()
    }

    func testDurableSimpleSpaceManagingAppAndDeletionFailClosedAcrossAuthorityAccounts() async throws {
        let root = FileManager.default.temporaryDirectory
            .appending(path: "SwanDurableAuthorityAccountsTests-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        let alice = "did:plc:alice"
        let bob = "did:plc:bob"
        let space = try SpaceURI(
            authority: bob,
            spaceType: "app.bsky.bookmarks",
            skey: "managed"
        )
        let configuration = try SimpleSpaceConfiguration(
            readPolicy: .managingApp,
            readManagingApp: "did:web:reader.example#space",
            writePolicy: .managingApp,
            writeManagingApp: "did:web:reader.example#space",
            appAccess: .open
        )
        let aliceDatabase = try await SQLiteAccountDatabase(dataDirectory: root, did: alice)
        let aliceAuthority = try DurableSimpleSpaceAuthority(
            database: aliceDatabase,
            credentialSecret: Data(repeating: 1, count: 32)
        )
        await XCTAssertThrowsErrorAsync(
            try await aliceAuthority.create(
                space: space,
                owner: bob,
                configuration: configuration,
                authorization: .accountOAuthForTesting(subject: bob, scopes: ["atproto"])
            )
        )
        await XCTAssertThrowsErrorAsync(
            try await aliceAuthority.space(
                space,
                authorization: .accountOAuthForTesting(subject: bob, scopes: ["atproto"])
            )
        )

        let bobDatabase = try await SQLiteAccountDatabase(dataDirectory: root, did: bob)
        let bobAuthority = try DurableSimpleSpaceAuthority(
            database: bobDatabase,
            credentialSecret: Data(repeating: 2, count: 32)
        )
        let ownerAuthorization = AuthorizationContext.accountOAuthForTesting(
            subject: bob,
            scopes: [
                "space:\(space.spaceType)?authority=\(space.authority)&skey=\(space.skey)&manage=create",
                "space:\(space.spaceType)?authority=\(space.authority)&skey=\(space.skey)&manage=delete",
                "space:\(space.spaceType)?authority=\(space.authority)&skey=\(space.skey)&action=read_self",
            ]
        )
        _ = try await bobAuthority.create(
            space: space,
            owner: bob,
            configuration: configuration,
            authorization: ownerAuthorization
        )
        await XCTAssertThrowsErrorAsync(
            try await bobAuthority.setManagingAppAccess(
                space: space,
                user: alice,
                allowed: true,
                authorization: .service(
                    subject: "did:web:wrong.example#space",
                    audience: bob
                )
            )
        )
        await XCTAssertThrowsErrorAsync(
            try await bobAuthority.setManagingAppAccess(
                space: space,
                user: alice,
                allowed: true,
                authorization: .service(
                    subject: "did:web:reader.example#space",
                    audience: alice
                )
            )
        )
        // October 29: a managedspace defers every non-authority user to the
        // managing app at request time. A stored decision is no longer
        // consulted, and this facade has no outbound checker, so alice is
        // refused even after a recorded approval. The authority itself is
        // always authorized.
        _ = try await bobAuthority.setManagingAppAccess(
            space: space,
            user: alice,
            allowed: true,
            authorization: .service(
                subject: "did:web:reader.example#space",
                audience: bob
            )
        )
        await XCTAssertThrowsErrorAsync(
            try await bobAuthority.issueReadCredential(
                space: space,
                user: alice,
                clientID: nil,
                authorization: .accountOAuthForTesting(subject: alice, scopes: ["atproto"])
            )
        )
        _ = try await bobAuthority.issueReadCredential(
            space: space,
            user: bob,
            clientID: nil,
            authorization: ownerAuthorization
        )
        let deleted = try await bobAuthority.delete(
            space: space,
            authorization: ownerAuthorization
        )
        XCTAssertTrue(deleted.space.isDeleted)
        let duplicateDelete = try await bobAuthority.delete(
            space: space,
            authorization: ownerAuthorization
        )
        XCTAssertEqual(duplicateDelete, deleted)
        await XCTAssertThrowsErrorAsync(
            try await bobAuthority.issueReadCredential(
                space: space,
                user: bob,
                clientID: nil,
                authorization: ownerAuthorization
            )
        )
        try await aliceDatabase.close()
        try await bobDatabase.close()
    }

    func testPrivateCARSpoolBoundsChunksAndCleansUpOnSuccessAndFailure() async throws {
        let root = FileManager.default.temporaryDirectory
            .appending(path: "SwanCARSpoolTests-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)

        let successURL = root.appending(path: "success.spool")
        FileManager.default.createFile(
            atPath: successURL.path,
            contents: nil,
            attributes: [.posixPermissions: NSNumber(value: 0o600)]
        )
        let expectedBytes = SpaceCARBodySpool.maximumChunkBytes * 3 + 19
        let successHandle = try FileHandle(forWritingTo: successURL)
        let sourceChunk = Data(repeating: 0x5a, count: SpaceCARBodySpool.maximumChunkBytes)
        for _ in 0 ..< 3 { try successHandle.write(contentsOf: sourceChunk) }
        try successHandle.write(contentsOf: Data(repeating: 0xa5, count: 19))
        try successHandle.close()

        let spool = try SpaceCARBodySpool(
            indexCID: CID.fromDAGCBOR(Data([0xa0])),
            bodyURL: successURL
        )
        let collector = CARChunkCollector()
        try await spool.streamBody { chunk in
            await collector.append(chunk.count)
        }
        let streamedTotal = await collector.total
        let maximumChunk = await collector.maximum
        XCTAssertEqual(streamedTotal, expectedBytes)
        XCTAssertEqual(maximumChunk, SpaceCARBodySpool.maximumChunkBytes)
        XCTAssertTrue(spool.isCleanedUp)
        XCTAssertFalse(FileManager.default.fileExists(atPath: successURL.path))

        let failureURL = root.appending(path: "failure.spool")
        try Data(repeating: 0x3c, count: SpaceCARBodySpool.maximumChunkBytes + 1)
            .write(to: failureURL, options: .atomic)
        let failingSpool = try SpaceCARBodySpool(
            indexCID: CID.fromDAGCBOR(Data([0xa0])),
            bodyURL: failureURL
        )
        await XCTAssertThrowsErrorAsync(
            try await failingSpool.streamBody { _ in throw CARSpoolTestError.stop }
        )
        XCTAssertTrue(failingSpool.isCleanedUp)
        XCTAssertFalse(FileManager.default.fileExists(atPath: failureURL.path))

        let truncatedURL = root.appending(path: "truncated.spool")
        try Data([0x01, 0x02, 0x03]).write(
            to: truncatedURL,
            options: .atomic
        )
        let truncatedSpool = try SpaceCARBodySpool(
            indexCID: CID.fromDAGCBOR(Data([0xa0])),
            bodyURL: truncatedURL,
            bodyByteCount: 4
        )
        await XCTAssertThrowsErrorAsync(
            try await truncatedSpool.streamBody { _ in }
        )
        XCTAssertTrue(truncatedSpool.isCleanedUp)
        XCTAssertFalse(
            FileManager.default.fileExists(atPath: truncatedURL.path)
        )
    }

    func testPrivateCARSpool256MiBStressWhenExplicitlyEnabled() async throws {
        guard ProcessInfo.processInfo.environment["SWAN_CAR_256M_STRESS"] == "1" else {
            throw XCTSkip("set SWAN_CAR_256M_STRESS=1 to run the 256 MiB CAR streaming stress harness")
        }
        let root = FileManager.default.temporaryDirectory
            .appending(path: "SwanCARSpoolStress-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let url = root.appending(path: "car.spool")
        FileManager.default.createFile(
            atPath: url.path,
            contents: nil,
            attributes: [.posixPermissions: NSNumber(value: 0o600)]
        )
        let handle = try FileHandle(forWritingTo: url)
        let chunk = Data(repeating: 0x91, count: SpaceCARBodySpool.maximumChunkBytes)
        for _ in 0 ..< (256 * 1_024 * 1_024 / SpaceCARBodySpool.maximumChunkBytes) {
            try handle.write(contentsOf: chunk)
        }
        try handle.close()

        let spool = try SpaceCARBodySpool(
            indexCID: CID.fromDAGCBOR(Data([0xa0])),
            bodyURL: url
        )
        let collector = CARChunkCollector()
        try await spool.streamBody { bodyChunk in
            await collector.append(bodyChunk.count)
        }
        let streamedTotal = await collector.total
        let maximumChunk = await collector.maximum
        XCTAssertEqual(streamedTotal, 256 * 1_024 * 1_024)
        XCTAssertEqual(maximumChunk, SpaceCARBodySpool.maximumChunkBytes)
        XCTAssertTrue(spool.isCleanedUp)
    }
}

private enum CARSpoolTestError: Error { case stop }

private actor CARChunkCollector {
    private(set) var total = 0
    private(set) var maximum = 0

    func append(_ count: Int) {
        total += count
        maximum = max(maximum, count)
    }
}

private func highSVariant(of canonicalSignature: Data) -> Data {
    precondition(canonicalSignature.count == 64)
    let order: [UInt8] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
        0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
    ]
    let lowS = Array(canonicalSignature.suffix(32))
    var highS = Array(repeating: UInt8.zero, count: 32)
    var borrow = 0
    for index in stride(from: 31, through: 0, by: -1) {
        var value = Int(order[index]) - Int(lowS[index]) - borrow
        if value < 0 {
            value += 256
            borrow = 1
        } else {
            borrow = 0
        }
        highS[index] = UInt8(value)
    }
    precondition(borrow == 0)
    return Data(canonicalSignature.prefix(32)) + Data(highS)
}

private func XCTAssertThrowsErrorAsync<T>(_ expression: @autoclosure () async throws -> T, file: StaticString = #filePath, line: UInt = #line) async {
    do {
        _ = try await expression()
        XCTFail("expected error", file: file, line: line)
    } catch {}
}

private struct DurableRepositoryFixture {
    let root: URL
    let author = "did:plc:alice"
    let space: SpaceURI
    let first: SpaceRecordURI
    let second: SpaceRecordURI
    let firstValue = Data([0xa1, 0x64, 0x74, 0x65, 0x78, 0x74, 0x65, 0x66, 0x69, 0x72, 0x73, 0x74])
    let secondValue = Data([0xa1, 0x64, 0x74, 0x65, 0x78, 0x74, 0x66, 0x73, 0x65, 0x63, 0x6f, 0x6e, 0x64])
    let thirdValue = Data([0xa1, 0x64, 0x74, 0x65, 0x78, 0x74, 0x65, 0x74, 0x68, 0x69, 0x72, 0x64])

    var authorized: AuthorizationContext {
        .accountOAuthForTesting(
            subject: author,
            scopes: [
                "space:app.bsky.bookmarks?authority=did:plc:alice&skey=self&action=read",
                "space:app.bsky.bookmarks?authority=did:plc:alice&skey=self&action=create&collection=*",
                "space:app.bsky.bookmarks?authority=did:plc:alice&skey=self&action=update&collection=*",
                "space:app.bsky.bookmarks?authority=did:plc:alice&skey=self&action=delete&collection=*",
            ]
        )
    }

    init() throws {
        root = FileManager.default.temporaryDirectory
            .appending(path: "SwanDurableRepositoryTests-\(UUID().uuidString)")
        space = try SpaceURI(
            authority: author,
            spaceType: "app.bsky.bookmarks",
            skey: "self"
        )
        first = try SpaceRecordURI(
            space: space,
            author: author,
            collection: "app.bsky.feed.post",
            rkey: "first"
        )
        second = try SpaceRecordURI(
            space: space,
            author: author,
            collection: "app.bsky.feed.post",
            rkey: "second"
        )
    }

    func open(retention: Int = 10_000) async throws -> SQLiteAccountDatabase {
        try await SQLiteAccountDatabase(
            dataDirectory: root,
            did: author,
            oplogRetention: retention
        )
    }

    func record(rkey: String) throws -> SpaceRecordURI {
        try SpaceRecordURI(
            space: space,
            author: author,
            collection: "app.bsky.feed.post",
            rkey: rkey
        )
    }

    func tid(_ offset: Int) throws -> TID {
        let alphabet = Array("234567abcdefghijklmnopqrstuvwxyz")
        return try TID(tidString: "222222222222\(alphabet[offset])")
    }
}

private extension Array {
    var only: Element? { count == 1 ? first : nil }
}

/// The position `AuthorizationContext.accountLegacySession` was added to force.
///
/// App-password sessions carry the same payload as OAuth ones and are evaluated
/// by the same matcher, so nothing but a separate case stops them inheriting
/// every grant the OAuth case has. These pin the refusal so it survives someone
/// later "simplifying" the two cases together.
final class LegacySessionSpaceDenialTests: XCTestCase {
    private let author = "did:plc:alice"

    private func space() throws -> SpaceURI {
        try SpaceURI(authority: author, spaceType: "app.bsky.bookmarks", skey: "key")
    }

    /// The widest scope set a legacy session could possibly present — every
    /// transition scope, plus a wildcard space grant — still cannot reach a
    /// space. The grant is deliberately generous so the test is measuring the
    /// CASE, not a narrow scope set.
    func testTheMostPermissiveLegacySessionStillCannotReachASpace() throws {
        let space = try space()
        let record = try SpaceRecordURI(
            space: space,
            author: author,
            collection: "app.bsky.feed.post",
            rkey: "key"
        )
        let legacy = AuthorizationContext.accountLegacySessionForTesting(
            subject: author,
            scopes: [
                "atproto",
                "transition:generic",
                "transition:chat.bsky",
                "transition:email",
                "space:*?authority=*&skey=*&action=create&action=read",
                "space:*?authority=*&skey=*&manage=create",
            ],
            statedKeys: [
                "space:*?authority=*&skey=*&action=create&action=read":
                    ["authority", "skey", "action"],
            ]
        )
        for permission in [SpacePermission.read, .create, .update, .delete] {
            XCTAssertThrowsError(
                try SpaceAuthorizationPolicy.require(
                    space: space,
                    author: author,
                    uri: record,
                    authorization: legacy,
                    permission: permission
                ),
                "legacy sessions must not reach a space for \(permission)"
            )
        }
    }

    /// The identical grant as `.accountOAuth` DOES pass, which is what proves
    /// the refusal above comes from the credential type and not from the scopes.
    func testTheSameGrantAsOAuthIsAdmitted() throws {
        let space = try space()
        let record = try SpaceRecordURI(
            space: space,
            author: author,
            collection: "app.bsky.feed.post",
            rkey: "key"
        )
        XCTAssertNoThrow(
            try SpaceAuthorizationPolicy.require(
                space: space,
                author: author,
                uri: record,
                authorization: .accountOAuthForTesting(
                    subject: author,
                    scopes: ["space:*?authority=*&skey=*&action=create&collection=app.bsky.feed.post"]
                ),
                permission: .create
            )
        )
    }

    func testLegacySessionsAreRefusedManagement() throws {
        XCTAssertThrowsError(
            try SpaceAuthorizationPolicy.requireManagement(
                space: try space(),
                authorization: .accountLegacySessionForTesting(
                    subject: author,
                    scopes: ["space:*?authority=*&skey=*&manage=create"]
                ),
                operation: .create
            )
        )
    }

    func testBareAtprotoDoesNotAuthorizeSpaceDescriptionReadOrManagement() throws {
        let targetSpace = try space()
        let bareAtproto = AuthorizationContext.accountOAuthForTesting(
            subject: author,
            scopes: ["atproto"]
        )
        let transitionGeneric = AuthorizationContext.accountOAuthForTesting(
            subject: author,
            scopes: ["atproto", "transition:generic"]
        )

        for auth in [bareAtproto, transitionGeneric] {
            XCTAssertThrowsError(
                try SpaceAuthorizationPolicy.requireSpaceDescriptionRead(
                    space: targetSpace,
                    authorization: auth
                )
            ) { error in
                guard case SwanError.unauthorized = error else {
                    XCTFail("expected SwanError.unauthorized, got \(error)")
                    return
                }
            }
            for operation in [
                SimpleSpaceManagementOperation.create,
                .update,
                .delete,
            ] {
                XCTAssertThrowsError(
                    try SpaceAuthorizationPolicy.requireManagement(
                        space: targetSpace,
                        authorization: auth,
                        operation: operation
                    )
                ) { error in
                    guard case SwanError.unauthorized = error else {
                        XCTFail("expected SwanError.unauthorized for \(operation), got \(error)")
                        return
                    }
                }
            }
        }
    }

    func testExplicitSpaceScopesAuthorizeDescriptionReadAndManagementForOwnerOnly() throws {
        let targetSpace = try space()
        let foreign = "did:plc:bob"

        for readScope in [
            "space:\(targetSpace.spaceType)?authority=\(targetSpace.authority)&skey=\(targetSpace.skey)&action=read_self",
            "space:\(targetSpace.spaceType)?authority=\(targetSpace.authority)&skey=\(targetSpace.skey)&action=read",
        ] {
            XCTAssertNoThrow(
                try SpaceAuthorizationPolicy.requireSpaceDescriptionRead(
                    space: targetSpace,
                    authorization: .accountOAuthForTesting(subject: author, scopes: [readScope])
                )
            )
            XCTAssertThrowsError(
                try SpaceAuthorizationPolicy.requireSpaceDescriptionRead(
                    space: targetSpace,
                    authorization: .accountOAuthForTesting(subject: foreign, scopes: [readScope])
                )
            )
        }

        let manageCases: [(SimpleSpaceManagementOperation, String)] = [
            (.create, "create"),
            (.update, "update"),
            (.delete, "delete"),
        ]
        for (operation, verb) in manageCases {
            let scope = "space:\(targetSpace.spaceType)?authority=\(targetSpace.authority)&skey=\(targetSpace.skey)&manage=\(verb)"
            XCTAssertNoThrow(
                try SpaceAuthorizationPolicy.requireManagement(
                    space: targetSpace,
                    authorization: .accountOAuthForTesting(subject: author, scopes: [scope]),
                    operation: operation
                )
            )
            XCTAssertThrowsError(
                try SpaceAuthorizationPolicy.requireManagement(
                    space: targetSpace,
                    authorization: .accountOAuthForTesting(subject: foreign, scopes: [scope]),
                    operation: operation
                )
            )
        }
    }

    func testAccountManagementAndLegacySessionsAreRefusedDescriptionReadAndManagement() throws {
        let targetSpace = try space()
        let allSpaceScopes: Set<String> = [
            "atproto",
            "space:*?authority=*&skey=*&action=read_self",
            "space:*?authority=*&skey=*&manage=create",
            "space:*?authority=*&skey=*&manage=update",
            "space:*?authority=*&skey=*&manage=delete",
        ]
        let rejectedContexts: [AuthorizationContext] = [
            .accountManagement(
                subject: author,
                sessionID: try ManagementSessionID(rawValue: "management-0000000000000000000000"),
                strength: .password
            ),
            .accountLegacySessionForTesting(subject: author, scopes: allSpaceScopes),
        ]
        for auth in rejectedContexts {
            XCTAssertThrowsError(
                try SpaceAuthorizationPolicy.requireSpaceDescriptionRead(
                    space: targetSpace,
                    authorization: auth
                )
            )
            for operation in [SimpleSpaceManagementOperation.create, .update, .delete] {
                XCTAssertThrowsError(
                    try SpaceAuthorizationPolicy.requireManagement(
                        space: targetSpace,
                        authorization: auth,
                        operation: operation
                    )
                )
            }
        }
    }
}
