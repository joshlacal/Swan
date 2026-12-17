import Crypto
import Foundation
import PetrelCrypto
import SwanCore
import SwanSpaces
import XCTest
@testable import SwanOAuth

/// Current DID-document credential-key and PDS service resolution for
/// did:plc / did:web issuers, with malformed entries rejected.
final class SpacesOpenFederationTests: XCTestCase {
    private let authority = "did:web:authority.example.com"
    private let key = P256.Signing.PrivateKey()

    private var multikey: String {
        String(PLCDIDVerificationKey.p256(key.publicKey).didKey.dropFirst("did:key:".count))
    }

    private func resolver(
        _ documents: [String: String],
        limits: SwanDIDDocumentSpaceResolver.Limits = .standard
    ) -> (SwanDIDDocumentSpaceResolver, CountingDIDDocumentFetcher) {
        let fetcher = CountingDIDDocumentFetcher(
            documents: documents.mapValues { Data($0.utf8) }
        )
        return (SwanDIDDocumentSpaceResolver(documents: fetcher, limits: limits), fetcher)
    }

    private func document(methods: String = "", services: String = "") -> String {
        """
        {"id":"\(authority)","verificationMethod":[\(methods)],"service":[\(services)]}
        """
    }

    private var atprotoMethod: String {
        ##"{"id":"#atproto","type":"Multikey","controller":"\##(authority)","publicKeyMultibase":"\##(multikey)"}"##
    }

    func testResolvesAtprotoKeyForCredentialsDelegationsAndServiceJWTs() async throws {
        let (resolver, fetcher) = resolver([authority: document(methods: atprotoMethod)])
        let expected = PermissionedDataJWTVerificationKey.p256(key.publicKey).deterministicIdentity
        let credential: PermissionedDataJWTVerificationKey? =
            try await resolver.publicKey(for: authority, keyID: "#atproto")
        XCTAssertEqual(credential?.deterministicIdentity, expected)
        // The retired dedicated signing-key identifier is never an alias.
        let dedicated: PermissionedDataJWTVerificationKey? =
            try await resolver.publicKey(for: authority, keyID: "#atproto_space")
        XCTAssertNil(dedicated)
        let service: PermissionedDataJWTVerificationKey? =
            try await resolver.publicKey(for: "\(authority)#atproto_pds")
        XCTAssertEqual(service?.deterministicIdentity, expected)
        let unknownKid: PermissionedDataJWTVerificationKey? =
            try await resolver.publicKey(for: authority, keyID: "#other")
        XCTAssertNil(unknownKid)
        // One fetch served every lookup (60 s cache).
        let fetches = await fetcher.count()
        XCTAssertEqual(fetches, 1)
    }

    func testCredentialKeyNeverFallsBackToDedicatedSpaceKey() async throws {
        let dedicated = ##"{"id":"#atproto_space","type":"Multikey","controller":"\##(authority)","publicKeyMultibase":"\##(multikey)"}"##
        let (resolver, _) = resolver([authority: document(methods: dedicated)])
        let ordinary: PermissionedDataJWTVerificationKey? =
            try await resolver.publicKey(for: authority, keyID: "#atproto")
        XCTAssertNil(ordinary)
        let retired: PermissionedDataJWTVerificationKey? =
            try await resolver.publicKey(for: authority, keyID: "#atproto_space")
        XCTAssertNil(retired)
    }

    func testMalformedAtprotoKeyFailsWithoutDedicatedFallback() async throws {
        let malformed = ##"{"id":"#atproto","type":"Multikey","controller":"\##(authority)","publicKeyMultibase":"zNotAKey"}"##
        let dedicated = ##"{"id":"#atproto_space","type":"Multikey","controller":"\##(authority)","publicKeyMultibase":"\##(multikey)"}"##
        let (resolver, _) = resolver([authority: document(methods: "\(malformed),\(dedicated)")])
        do {
            let _: PermissionedDataJWTVerificationKey? = try await resolver.publicKey(for: authority, keyID: "#atproto")
            XCTFail("malformed #atproto must not resolve through another key")
        } catch {}
    }

    func testUnsupportedMethodsAndForeignDocumentsResolveNothing() async throws {
        let (resolver, fetcher) = resolver([
            "did:web:mismatch.example.com": document(methods: atprotoMethod),
        ])
        let other: PermissionedDataJWTVerificationKey? =
            try await resolver.publicKey(for: "did:key:z6Mk", keyID: "#atproto")
        XCTAssertNil(other)
        let fetchesAfterUnsupported = await fetcher.count()
        XCTAssertEqual(fetchesAfterUnsupported, 0)
        // A document whose id is not the requested DID is refused.
        do {
            let _: PermissionedDataJWTVerificationKey? =
                try await resolver.publicKey(for: "did:web:mismatch.example.com", keyID: "#atproto")
            XCTFail("a document for another DID must not resolve")
        } catch {}
    }

    func testNotifyDestinationUsesPDSOnly() async throws {
        let retired = ##"{"id":"#atproto_space_host","type":"AtprotoSpaceHost","serviceEndpoint":"https://retired.example"}"##
        let pds = ##"{"id":"#atproto_pds","type":"AtprotoPersonalDataServer","serviceEndpoint":"https://pds.example"}"##
        let (both, _) = resolver([authority: document(services: "\(pds),\(retired)")])
        let destination = try await both.notifyDestination(forAuthority: authority)
        XCTAssertEqual(destination?.endpoint.absoluteString, "https://pds.example")
        XCTAssertEqual(destination?.audience, "\(authority)#atproto_pds")
        let (retiredOnly, _) = resolver([authority: document(services: retired)])
        let missing = try await retiredOnly.notifyDestination(forAuthority: authority)
        XCTAssertNil(missing)
    }

    func testMalformedPDSIsAnErrorWithoutRetiredServiceFallback() async throws {
        let retired = ##"{"id":"#atproto_space_host","type":"AtprotoSpaceHost","serviceEndpoint":"https://retired.example"}"##
        for badPDS in [
            ##"{"id":"#atproto_pds","type":"AtprotoPersonalDataServer","serviceEndpoint":"http://pds.example"}"##,
            ##"{"id":"#atproto_pds","type":"AtprotoPersonalDataServer"}"##,
            ##"{"id":"#atproto_pds","serviceEndpoint":"https://first.example"},{"id":"#atproto_pds","serviceEndpoint":"https://second.example"}"##,
        ] {
            let (resolver, _) = resolver([authority: document(services: "\(retired),\(badPDS)")])
            do {
                _ = try await resolver.notifyDestination(forAuthority: authority)
                XCTFail("malformed or duplicate #atproto_pds must be rejected")
            } catch {}
        }
    }

    func testNewIssuerLookupsAreRateLimited() async throws {
        let limits = SwanDIDDocumentSpaceResolver.Limits(
            documentLifetime: 60,
            negativeLifetime: 30,
            maximumCachedDocuments: 16,
            maximumNewLookupsPerMinute: 2
        )
        let (resolver, fetcher) = resolver([:], limits: limits)
        for index in 0 ..< 4 {
            do {
                let _: PermissionedDataJWTVerificationKey? = try await resolver.publicKey(
                    for: "did:web:issuer\(index).example.com",
                    keyID: "#atproto"
                )
            } catch {}
        }
        let fetches = await fetcher.count()
        XCTAssertEqual(fetches, 2)
    }

    func testServiceDelegationAndCredentialVerifiersRefreshOnceOnKeyRotationAndThrottleSpam() async throws {
        let firstKey = P256.Signing.PrivateKey()
        let secondKey = P256.Signing.PrivateKey()
        let strangerKey = P256.Signing.PrivateKey()
        let firstMultikey = String(
            PLCDIDVerificationKey.p256(firstKey.publicKey).didKey.dropFirst("did:key:".count)
        )
        let secondMultikey = String(
            PLCDIDVerificationKey.p256(secondKey.publicKey).didKey.dropFirst("did:key:".count)
        )
        let firstMethod = ##"{"id":"#atproto","type":"Multikey","controller":"\##(authority)","publicKeyMultibase":"\##(firstMultikey)"}"##
        let secondMethod = ##"{"id":"#atproto","type":"Multikey","controller":"\##(authority)","publicKeyMultibase":"\##(secondMultikey)"}"##

        let fetcher = MutableDIDDocumentFetcher(
            documents: [authority: Data(document(methods: firstMethod).utf8)]
        )
        let clock = MutableTestClock(now: Date(timeIntervalSince1970: 1_750_000_000))
        let resolver = SwanDIDDocumentSpaceResolver(
            documents: fetcher,
            limits: .init(
                documentLifetime: 60,
                negativeLifetime: 30,
                maximumCachedDocuments: 16,
                maximumNewLookupsPerMinute: 120,
                minimumRefreshInterval: 10
            ),
            clock: { clock.now }
        )

        let serviceVerifier = DurableSpaceServiceAuthenticationVerifier(publicKeys: resolver)
        let firstService = try SpaceServiceJWT.create(
            issuer: authority,
            audience: "did:web:repo.example.com",
            method: "com.atproto.space.notifyCredentialsRevoked",
            eventID: "svc-1",
            key: firstKey,
            now: clock.now
        )
        let verified1 = try await serviceVerifier.authenticate(
            firstService,
            expectedAudience: "did:web:repo.example.com",
            expectedMethod: "com.atproto.space.notifyCredentialsRevoked",
            now: clock.now
        )
        XCTAssertEqual(verified1.issuer, authority)

        // Rotate DID document key to `secondKey`. Immediate retry with new key
        // triggers one forced refresh and succeeds without waiting 60s.
        await fetcher.set(document: Data(document(methods: secondMethod).utf8), for: authority)
        let secondService = try SpaceServiceJWT.create(
            issuer: authority,
            audience: "did:web:repo.example.com",
            method: "com.atproto.space.notifyCredentialsRevoked",
            eventID: "svc-2",
            key: secondKey,
            now: clock.now
        )
        let verified2 = try await serviceVerifier.authenticate(
            secondService,
            expectedAudience: "did:web:repo.example.com",
            expectedMethod: "com.atproto.space.notifyCredentialsRevoked",
            now: clock.now
        )
        XCTAssertEqual(verified2.eventID, "svc-2")
        let fetchesAfterServiceRotation = await fetcher.count()
        XCTAssertEqual(fetchesAfterServiceRotation, 2)

        // Stranger key is rejected (401-equivalent unauthorized, NOT 503 unavailable)
        // and cooldown throttles repeated forced refreshes.
        let forgedService = try SpaceServiceJWT.create(
            issuer: authority,
            audience: "did:web:repo.example.com",
            method: "com.atproto.space.notifyCredentialsRevoked",
            eventID: "svc-bad",
            key: strangerKey,
            now: clock.now
        )
        for _ in 0 ..< 3 {
            do {
                _ = try await serviceVerifier.authenticate(
                    forgedService,
                    expectedAudience: "did:web:repo.example.com",
                    expectedMethod: "com.atproto.space.notifyCredentialsRevoked",
                    now: clock.now
                )
                XCTFail("stranger service token must be rejected")
            } catch let error as SwanError {
                guard case .unauthorized = error else {
                    return XCTFail("expected unauthorized, got \(error)")
                }
            }
        }
        let fetchesAfterCooldown = await fetcher.count()
        XCTAssertEqual(fetchesAfterCooldown, 2, "cooldown must prevent extra network fetches")

        // Advance past cooldown and verify delegation + credential rotation also refreshes.
        clock.now = clock.now.addingTimeInterval(15)
        await fetcher.set(document: Data(document(methods: firstMethod).utf8), for: authority)
        let space = try SpaceURI(authority: authority, spaceType: "app.bsky.bookmarks", skey: "rot")
        let delVerifier = DurableSpaceDelegationVerifier(publicKeys: resolver)
        let del1 = try PermissionedDataJWT.createDelegationToken(
            issuer: authority,
            audience: "\(authority)#atproto_pds",
            space: space,
            key: firstKey,
            now: clock.now
        )
        _ = try await delVerifier.verifiedDelegation(for: del1, expectedSpace: space, now: clock.now)

        clock.now = clock.now.addingTimeInterval(15)
        await fetcher.set(document: Data(document(methods: secondMethod).utf8), for: authority)
        let del2 = try PermissionedDataJWT.createDelegationToken(
            issuer: authority,
            audience: "\(authority)#atproto_pds",
            space: space,
            key: secondKey,
            now: clock.now
        )
        let verifiedDel2 = try await delVerifier.verifiedDelegation(
            for: del2,
            expectedSpace: space,
            now: clock.now
        )
        XCTAssertEqual(verifiedDel2.issuer, authority)

        // Advance past cooldown again and verify credential rotation refreshes too.
        clock.now = clock.now.addingTimeInterval(15)
        let credVerifier = DurableSpaceCredentialVerifier(publicKeys: resolver)
        let holderKey = PLCDIDVerificationKey.p256(P256.Signing.PrivateKey().publicKey).didKey
        let cred2 = try PermissionedDataJWT.createSpaceCredential(
            issuer: authority,
            space: space,
            key: secondKey,
            confirmationKeyID: holderKey,
            now: clock.now
        )
        _ = try await credVerifier.authorization(for: cred2, expectedSpace: space, now: clock.now)

        await fetcher.set(document: Data(document(methods: firstMethod).utf8), for: authority)
        let cred1 = try PermissionedDataJWT.createSpaceCredential(
            issuer: authority,
            space: space,
            key: firstKey,
            confirmationKeyID: holderKey,
            now: clock.now
        )
        let credAuth = try await credVerifier.authorization(for: cred1, expectedSpace: space, now: clock.now)
        if case let .spaceCredential(grant) = credAuth {
            XCTAssertEqual(grant.subject, authority)
        } else {
            XCTFail("expected spaceCredential grant")
        }
    }

    func testFallbackResolversFallThroughOnRemoteUnavailableButKeepLocalNegativesTerminal() async throws {
        let (openFederation, _) = resolver([authority: document(methods: atprotoMethod)])
        let expected = PermissionedDataJWTVerificationKey.p256(key.publicKey).deterministicIdentity

        let credRemoteUnavailable = FallbackSpaceCredentialPublicKeyResolver(
            primary: StubCredentialPrimary(outcome: .throwError(SwanError.unavailable("not in PLC allowlist"))),
            fallback: openFederation
        )
        let resolvedCred = try await credRemoteUnavailable.publicKey(for: authority, keyID: "#atproto")
        XCTAssertEqual(resolvedCred?.deterministicIdentity, expected)

        let credLocalTerminal = FallbackSpaceCredentialPublicKeyResolver(
            primary: StubCredentialPrimary(outcome: .throwError(SpaceCredentialPublicKeyResolutionError.unavailable)),
            fallback: openFederation
        )
        do {
            _ = try await credLocalTerminal.publicKey(for: authority, keyID: "#atproto")
            XCTFail("authoritative local negative must remain terminal")
        } catch is SpaceCredentialPublicKeyResolutionError {
        }

        let credConflictTerminal = FallbackSpaceCredentialPublicKeyResolver(
            primary: StubCredentialPrimary(outcome: .throwError(SwanError.malformed("conflicting keys"))),
            fallback: openFederation
        )
        do {
            _ = try await credConflictTerminal.publicKey(for: authority, keyID: "#atproto")
            XCTFail("pin conflict must remain terminal")
        } catch SwanError.malformed {
        }

        let delRemoteUnavailable = FallbackSpaceDelegationPublicKeyResolver(
            primary: StubDelegationPrimary(outcome: .throwError(SwanError.unavailable("not in PLC allowlist"))),
            fallback: openFederation
        )
        let resolvedDel = try await delRemoteUnavailable.publicKey(for: authority, keyID: "#atproto")
        XCTAssertEqual(resolvedDel?.deterministicIdentity, expected)

        let delLocalTerminal = FallbackSpaceDelegationPublicKeyResolver(
            primary: StubDelegationPrimary(outcome: .throwError(SpaceDelegationPublicKeyResolutionError.unavailable)),
            fallback: openFederation
        )
        do {
            _ = try await delLocalTerminal.publicKey(for: authority, keyID: "#atproto")
            XCTFail("authoritative local delegation negative must remain terminal")
        } catch is SpaceDelegationPublicKeyResolutionError {
        }
    }
}

private actor MutableDIDDocumentFetcher: SwanDIDDocumentFetching {
    private var documents: [String: Data]
    private var fetches = 0

    init(documents: [String: Data]) {
        self.documents = documents
    }

    func set(document: Data, for did: String) {
        documents[did] = document
    }

    func documentJSON(forDID did: String) async throws -> Data {
        fetches += 1
        guard let data = documents[did] else {
            throw SwanServiceResolutionFailure.unresolvableService
        }
        return data
    }

    func count() -> Int { fetches }
}

private final class MutableTestClock: @unchecked Sendable {
    var now: Date
    init(now: Date) { self.now = now }
}

private struct StubCredentialPrimary: SpaceCredentialPublicKeyResolver {
    enum Outcome: Sendable { case throwError(any Error) }
    let outcome: Outcome
    func publicKey(for _: String, keyID _: String) async throws -> PermissionedDataJWTVerificationKey? {
        switch outcome {
        case let .throwError(error): throw error
        }
    }
}

private struct StubDelegationPrimary: SpaceDelegationPublicKeyResolver {
    enum Outcome: Sendable { case throwError(any Error) }
    let outcome: Outcome
    func publicKey(for _: String, keyID _: String) async throws -> PermissionedDataJWTVerificationKey? {
        switch outcome {
        case let .throwError(error): throw error
        }
    }
}

private actor CountingDIDDocumentFetcher: SwanDIDDocumentFetching {
    private let documents: [String: Data]
    private var fetches = 0

    init(documents: [String: Data]) {
        self.documents = documents
    }

    func documentJSON(forDID did: String) async throws -> Data {
        fetches += 1
        guard let data = documents[did] else {
            throw SwanServiceResolutionFailure.unresolvableService
        }
        return data
    }

    func count() -> Int { fetches }
}
