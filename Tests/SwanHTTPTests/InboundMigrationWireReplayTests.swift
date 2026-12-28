import Crypto
import Foundation
import HTTPTypes
import Hummingbird
import HummingbirdTesting
import Logging
import NIOConcurrencyHelpers
import NIOCore
import Petrel
import PetrelCrypto
import PetrelPLC
import PetrelRepo
@testable import SwanAccounts
@testable import SwanCore
@testable import SwanHTTP
@testable import SwanOAuth
import SwanPublicWire
@testable import SwanSQLite
import SwanSpaces
import SwanStorage
@testable import swan
import XCTest

// MARK: - In-Memory Test Doubles

private actor MockMigrationPLCClient: PLCClient {
    private var audits: [String: [PLCAuditEntry]] = [:]
    private(set) var submittedOperations: [(did: String, operation: PLCSignedOperation)] = []

    func registerGenesis(
        did: String,
        operation: PLCSignedOperation,
        createdAt: String = "2024-01-15T10:00:00.000Z"
    ) throws {
        let entry = PLCAuditEntry(
            did: did,
            operation: operation,
            cid: try operation.cid.string,
            nullified: false,
            createdAt: createdAt
        )
        _ = try PLCAuditLogVerifier.verify([entry], did: did)
        audits[did] = [entry]
    }

    func submit(did: String, operation: PLCSignedOperation) async throws {
        guard var current = audits[did], !current.isEmpty else {
            throw PetrelPLCError.notFound(did: did)
        }
        let verified = try PLCAuditLogVerifier.verify(current, did: did)
        try verified.verifyNextOperation(operation)
        let entry = PLCAuditEntry(
            did: did,
            operation: operation,
            cid: try operation.cid.string,
            nullified: false,
            createdAt: "2026-12-01T12:00:00.000Z"
        )
        current.append(entry)
        _ = try PLCAuditLogVerifier.verify(current, did: did)
        audits[did] = current
        submittedOperations.append((did: did, operation: operation))
    }

    func fetchAudit(did: String) async throws -> [PLCAuditEntry] {
        guard let current = audits[did] else {
            throw PetrelPLCError.notFound(did: did)
        }
        return current
    }

    func fetchState(did: String) async throws -> PLCDocumentData {
        let audit = try await fetchAudit(did: did)
        let verified = try PLCAuditLogVerifier.verify(audit, did: did)
        guard let doc = verified.documentData else {
            throw PetrelPLCError.tombstoned(did: did)
        }
        return doc
    }

    func submitCount() -> Int {
        submittedOperations.count
    }
}

private actor WireReplayCustomHandleVerifier: PLCHandleVerifying {
    private(set) var verificationCount = 0

    func verify(
        plcState: PLCDocumentData,
        expectedDID: String,
        handle: String,
        pdsOrigin: String
    ) async throws -> VerifiedATHandleIdentity {
        guard handle == "erin.example.org" else {
            throw ATHandleVerificationError.verificationFailed
        }
        let result = try await StaticLaboratoryHandleVerifier().verify(
            plcState: plcState,
            expectedDID: expectedDID,
            handle: handle,
            pdsOrigin: pdsOrigin
        )
        verificationCount += 1
        return result
    }
}

private actor WireReplayCARSink: PublicRepositoryCARByteSink {
    private(set) var data = Data()

    func write(_ bytes: Data) async throws {
        data.append(bytes)
    }
}

private actor WireReplayBlockStream: PublicRepositoryCARBlockStream {
    private let blocks: [PublicRepositoryBlock]
    private var index = 0

    init(_ blocks: [PublicRepositoryBlock]) {
        self.blocks = blocks
    }

    func nextBlock() async throws -> PublicRepositoryBlock? {
        guard index < blocks.count else { return nil }
        let block = blocks[index]
        index += 1
        return block
    }
}

private struct WireReplayPublicMutationDirectory: PublicRepositoryMutationDirectory {
    let directory: SQLitePreMigratedAccountDirectory
    let controls: SQLiteControlDatabase

    func publicRepositoryMutationTarget(
        selector: String
    ) async throws -> PublicRepositoryMutationTarget? {
        let account: AccountControlAccount?
        if (try? AccountIdentifiers.validateDID(selector)) != nil {
            account = try await controls.account(did: selector)
        } else if let handle = try? AccountIdentifiers.canonicalHandle(selector) {
            account = try await controls.account(canonicalHandle: handle)
        } else {
            account = nil
        }
        guard let account,
              account.status == .active,
              let db = try await directory.migrationAccountDatabase(did: account.did) else {
            return nil
        }
        return try PublicRepositoryMutationTarget(
            did: account.did,
            status: account.status,
            store: db
        )
    }
}

private struct WireReplayCommitSignerProvider: PublicRepositoryMutationSignerProvider {
    let keyStore: FileAccountKeyStore
    let controls: SQLiteControlDatabase

    func signer(
        for did: String
    ) async throws -> PublicRepositoryMutationSigner {
        guard let account = try await controls.account(did: did),
              let signingRef = account.signingKey else {
            throw PublicRepositoryMutationCapabilityError.unavailable
        }
        let ref = try AccountKeyReference(
            accountDID: did,
            purpose: .signing,
            generation: signingRef.generation
        )
        let raw = try await keyStore.key(for: ref)
        let key = try P256.Signing.PrivateKey(rawRepresentation: raw)
        return PublicRepositoryMutationSigner(
            generation: signingRef.generation,
            signer: P256PublicRepositoryCommitSigner(privateKey: key)
        )
    }
}

private struct WireReplaySpaceSigningKeyResolver: SpaceCredentialSigningKeyResolver {
    func signingKey(for authority: String) async throws -> SpaceCredentialAuthoritySigningKey? { nil }
}

private struct WireReplaySpaceDelegationKeyResolver: SpaceDelegationPublicKeyResolver {
    func publicKey(for issuer: String, keyID: String) async throws -> PermissionedDataJWTVerificationKey? { nil }
}

private struct WireReplaySpaceCredentialKeyResolver: SpaceCredentialPublicKeyResolver {
    func publicKey(for issuer: String, keyID: String) async throws -> PermissionedDataJWTVerificationKey? { nil }
}

private final class WireReplayServiceAuthIssuer: SwanProxyServiceTokenIssuing, @unchecked Sendable {
    private let lock = NIOLockedValueBox<Int>(0)

    var callCount: Int {
        lock.withLockedValue { $0 }
    }

    func issueProxyServiceToken(
        issuer: String,
        audience: String,
        method: String,
        now: Date
    ) async throws -> String {
        lock.withLockedValue { $0 += 1 }
        return "mock-service-auth.\(issuer).\(audience).\(method)"
    }
}

private final class FailingOnceLifecycleEmitter: PublicLifecycleEventEmitting, @unchecked Sendable {
    private let underlying: any PublicLifecycleEventEmitting
    private let state = NIOLockedValueBox<(remainingFailures: Int, attempts: Int)>((1, 0))

    init(underlying: any PublicLifecycleEventEmitting, failCount: Int = 1) {
        self.underlying = underlying
        state.withLockedValue { $0 = (failCount, 0) }
    }

    var attempts: Int {
        state.withLockedValue { $0.attempts }
    }

    func emitActivation(
        did: String,
        operationID: String,
        plcOperationCID: String,
        handle: String?,
        materialTime: Date,
        now: Date
    ) async throws {
        let shouldFail: Bool = state.withLockedValue { s in
            s.attempts += 1
            if s.remainingFailures > 0 {
                s.remainingFailures -= 1
                return true
            }
            return false
        }
        if shouldFail {
            throw SwanError.unavailable("injected activation emission failure")
        }
        try await underlying.emitActivation(
            did: did,
            operationID: operationID,
            plcOperationCID: plcOperationCID,
            handle: handle,
            materialTime: materialTime,
            now: now
        )
    }

    func emitRotationIdentity(
        did: String,
        plcOperationCID: String,
        handle: String?,
        materialTime: Date,
        now: Date
    ) async throws {
        try await underlying.emitRotationIdentity(
            did: did,
            plcOperationCID: plcOperationCID,
            handle: handle,
            materialTime: materialTime,
            now: now
        )
    }

    func emitReactivationSync(did: String, operationID: String, now: Date) async throws {
        try await underlying.emitReactivationSync(did: did, operationID: operationID, now: now)
    }

    func emitManualSync(did: String, requestUUID: String, now: Date) async throws {
        try await underlying.emitManualSync(did: did, requestUUID: requestUUID, now: now)
    }
}

private final class DataCARByteSource: PublicRepositoryCARByteSource, @unchecked Sendable {
    private let state: NIOLockedValueBox<(data: Data, offset: Int)>

    init(data: Data) {
        self.state = NIOLockedValueBox((data, 0))
    }

    func read(maximumBytes: Int) async throws -> Data? {
        guard maximumBytes > 0 else { return Data() }
        return state.withLockedValue { s in
            guard s.offset < s.data.count else { return nil }
            let end = min(s.data.count, s.offset + maximumBytes)
            let slice = s.data.subdata(in: s.offset ..< end)
            s.offset = end
            return slice
        }
    }
}

private struct WireReplayPLCAccountStoreOpener: PLCAccountPreparationAccountStoreOpener {
    let directory: SQLitePreMigratedAccountDirectory

    func openPLCAccountPreparationStore(
        did: String
    ) async throws -> any PLCAccountPreparationAccountStore {
        guard let db = try await directory.migrationAccountDatabase(did: did) else {
            throw PLCAccountPreparationStoreError.unavailable
        }
        return db
    }
}

// MARK: - Wire-Replay & Security Test Suite

final class InboundMigrationWireReplayTests: XCTestCase, @unchecked Sendable {
    private static let publicURL = URL(string: "https://swan.place")!
    private static let serviceDID = "did:web:swan.place"
    private static let oldPDSOrigin = "https://morel.us-east.host.bsky.network"

    private func packageRoot() -> URL {
        URL(filePath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
    }

    private struct Harness {
        let root: URL
        let dataDirectory: URL
        let keyDirectory: URL
        let control: SQLiteControlDatabase
        let directory: SQLitePreMigratedAccountDirectory
        let keyStore: FileAccountKeyStore
        let keyConfig: AccountKeyEncryptionConfiguration
        let inviteService: SignupInviteService
        let legacySessions: DurableLegacySessionService
        let serviceAuthIssuer: WireReplayServiceAuthIssuer
        let plcClient: MockMigrationPLCClient
        let server: SwanHTTPServer

        func close() async {
            try? await directory.close()
            try? await control.close()
            try? FileManager.default.removeItem(at: root)
        }
    }

    private func makeHarness(
        existingRoot: URL? = nil,
        existingPLC: MockMigrationPLCClient? = nil,
        customHandleVerifier: (any PLCHandleVerifying)? = nil,
        lifecycleEmitterFactory: ((SQLiteControlDatabase, SQLitePreMigratedAccountDirectory) -> any PublicLifecycleEventEmitting)? = nil
    ) async throws -> Harness {
        let root: URL
        if let existingRoot {
            root = existingRoot
        } else {
            root = FileManager.default.temporaryDirectory
                .appending(path: "InboundMigrationWireReplayTests-\(UUID().uuidString)")
            try FileManager.default.createDirectory(
                at: root,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
        }
        let dataDir = root.appending(path: "data")
        let keyDir = root.appending(path: "keys")
        try FileManager.default.createDirectory(
            at: dataDir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        try FileManager.default.createDirectory(
            at: keyDir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )

        let control = try await SQLiteControlDatabase(dataDirectory: dataDir)
        let directory: SQLitePreMigratedAccountDirectory
        do {
            directory = try await SQLitePreMigratedAccountDirectory.bootstrap(
                dataDirectory: dataDir,
                controlStore: control,
                publicIdentityVerifier: SwanPublicPLCGenesisVerifier(),
                preopenMigratingAccounts: true
            )
        } catch {
            try? await control.close()
            throw error
        }
        do {
            let keyConfig = try AccountKeyEncryptionConfiguration(
                activeKeyID: "primary",
                activeKey: Data(repeating: 0x2A, count: 32)
            )
            let keyStore = try FileAccountKeyStore(root: keyDir, configuration: keyConfig)
            let keyProvisioner = AccountKeyProvisioner(keyStore: keyStore)
            let passwordHasher = try LibsodiumArgon2idHasher()
            let credentials = try AppPasswordCredentials()
            let factorTokens = FactorTokenService(store: control)
            let accounts = DurableAccountDirectory(
                store: control,
                passwordHasher: passwordHasher,
                verificationExecutor: try Argon2idVerificationExecutor(hasher: passwordHasher),
                loginAdmissionService: AccountLoginAdmissionService(
                    store: control,
                    key: try AccountLoginAdmissionKey(Data(repeating: 0x3C, count: 32))
                ),
                loginFactorTokenVerifier: factorTokens,
                authenticationFactors: control
            )
            let legacySessions = try DurableLegacySessionService(
                store: control,
                appPasswords: control,
                accountControlStore: control,
                credentials: credentials,
                serviceDID: Self.serviceDID,
                serverKey: Data(repeating: 0x4D, count: 32)
            )
            let serviceAuthIssuer = WireReplayServiceAuthIssuer()
            let legacySessionXRPC = SwanLegacySessionXRPCServer(
                sessions: legacySessions,
                credentials: credentials,
                appPasswords: control,
                accounts: accounts,
                directory: SwanDurableLegacySessionDirectory(store: control),
                loginClientIdentityPolicy: .direct,
                serviceAuthIssuer: serviceAuthIssuer,
                minimumFailedLoginDuration: .milliseconds(1),
                allowDeactivatedAccountSessions: true
            )
            let oauthRuntime = try SwanOAuthRuntime(
                controlStore: control,
                serverKey: Data(repeating: 0x5E, count: 32)
            )
            let oauthAuthorizer = try SwanOAuthResourceAuthorizer(
                publicURL: Self.publicURL,
                runtime: oauthRuntime,
                accountControlStore: control,
                legacySessions: legacySessions
            )
            let actorPreferencesXRPC = SwanActorPreferencesXRPCServer(
                authorizer: oauthAuthorizer,
                store: control
            )
            let inviteService = SignupInviteService(
                secret: try SignupSecret(Data(repeating: 0x6F, count: 32))
            )
            let plcClient = existingPLC ?? MockMigrationPLCClient()
            let lifecycleEmitter: any PublicLifecycleEventEmitting = lifecycleEmitterFactory?(control, directory)
                ?? SQLitePublicLifecycleEmitter(control: control, accounts: directory)

            let inboundMigrationXRPC = try SwanInboundMigrationXRPCServer(
                serviceDID: Self.serviceDID,
                publicURL: Self.publicURL,
                availableUserDomains: [".swan.place"],
                dataDirectory: dataDir,
                controlStore: control,
                accountDirectory: directory,
                keyStore: keyStore,
                keyProvisioner: keyProvisioner,
                passwordHasher: passwordHasher,
                sessions: legacySessions,
                inviteService: inviteService,
                plcClient: plcClient,
                customHandleVerifier: customHandleVerifier,
                didWebFetcher: nil,
                lifecycleEmitter: lifecycleEmitter,
                loginClientIdentityPolicy: .direct,
                inviteRateAdmission: try SignupInviteRateAdmission(maximum: 50, globalMaximum: 500, window: 60),
                oauthAuthorizer: oauthAuthorizer
            )

            let profile = try ProtocolProfile.load(
                from: packageRoot().appending(path: "Profiles/permissioned-data-0016-2026-11-12.json")
            )
            let credentialExchangeConfig = SwanSpaceCredentialHTTPConfiguration(
                authoritySigningKeys: WireReplaySpaceSigningKeyResolver(),
                delegationPublicKeys: WireReplaySpaceDelegationKeyResolver(),
                credentialPublicKeys: WireReplaySpaceCredentialKeyResolver()
            )
            let server = SwanHTTPServer(
                profile: profile,
                configuration: .init(
                    host: "127.0.0.1",
                    port: 3000,
                    publicURL: Self.publicURL,
                    inviteCodeRequired: true,
                    availableUserDomains: [".swan.place"]
                ),
                oauthRuntime: oauthRuntime,
                authenticatedGetSpaceDirectory: directory,
                accountControlStore: control,
                spaceCredentialExchangeConfiguration: credentialExchangeConfig,
                publicRepositoryReadDirectory: directory,
                publicRepositoryMutationDirectory: WireReplayPublicMutationDirectory(
                    directory: directory,
                    controls: control
                ),
                publicRepositoryMutationSignerProvider: WireReplayCommitSignerProvider(
                    keyStore: keyStore,
                    controls: control
                ),
                publicBlobSpoolAdmission: directory.publicRepositorySpoolAdmission,
                blobStreamAdmission: directory.publicRepositorySpoolAdmission,
                legacySessionXRPC: legacySessionXRPC,
                inboundMigrationXRPC: inboundMigrationXRPC,
                actorPreferencesXRPC: actorPreferencesXRPC,
                simpleSpaceLifecycleDirectory: directory
            )

            return Harness(
                root: root,
                dataDirectory: dataDir,
                keyDirectory: keyDir,
                control: control,
                directory: directory,
                keyStore: keyStore,
                keyConfig: keyConfig,
                inviteService: inviteService,
                legacySessions: legacySessions,
                serviceAuthIssuer: serviceAuthIssuer,
                plcClient: plcClient,
                server: server
            )
        } catch {
            try? await directory.close()
            try? await control.close()
            throw error
        }
    }

    private func mintInvite(
        in harness: Harness,
        issuedAt: Date = Date(),
        expiresAt: Date? = Date().addingTimeInterval(3_600)
    ) async throws -> String {
        let issued = try harness.inviteService.generate(expiresAt: expiresAt)
        let invite = try SignupInvite(
            digest: issued.digest,
            issuedAt: issuedAt,
            expiresAt: issued.expiresAt
        )
        try await harness.control.persistInvite(invite)
        return issued.code
    }

    private func createOldAccountIdentityK256(
        handle: String,
        in plcClient: MockMigrationPLCClient
    ) async throws -> (did: String, signingKey: K256Keypair, rotationKey: K256Keypair, genesisCID: String) {
        let signingKey = K256Keypair.generate()
        let rotationKey = K256Keypair.generate()
        let unsigned = PLCUnsignedOperation.regular(try PLCUnsignedRegularOperation(
            rotationKeys: [rotationKey.didKey],
            verificationMethods: ["atproto": signingKey.didKey],
            alsoKnownAs: ["at://\(handle)"],
            services: [
                "atproto_pds": PLCService(
                    type: "AtprotoPersonalDataServer",
                    endpoint: Self.oldPDSOrigin
                ),
            ],
            prev: nil
        ))
        let signed = try await PLCOperationCodec.sign(unsigned, with: rotationKey)
        let did = try PLCOperationCodec.genesisDID(for: signed)
        try await plcClient.registerGenesis(did: did, operation: signed)
        return (did: did, signingKey: signingKey, rotationKey: rotationKey, genesisCID: try signed.cid.string)
    }

    private func createOldAccountIdentityP256(
        handle: String,
        in plcClient: MockMigrationPLCClient
    ) async throws -> (did: String, signingKey: P256Keypair, rotationKey: P256Keypair, genesisCID: String) {
        let signingKey = P256Keypair(P256.Signing.PrivateKey())
        let rotationKey = P256Keypair(P256.Signing.PrivateKey())
        let unsigned = PLCUnsignedOperation.regular(try PLCUnsignedRegularOperation(
            rotationKeys: [rotationKey.didKey],
            verificationMethods: ["atproto": signingKey.didKey],
            alsoKnownAs: ["at://\(handle)"],
            services: [
                "atproto_pds": PLCService(
                    type: "AtprotoPersonalDataServer",
                    endpoint: Self.oldPDSOrigin
                ),
            ],
            prev: nil
        ))
        let signed = try await PLCOperationCodec.sign(unsigned, with: rotationKey)
        let did = try PLCOperationCodec.genesisDID(for: signed)
        try await plcClient.registerGenesis(did: did, operation: signed)
        return (did: did, signingKey: signingKey, rotationKey: rotationKey, genesisCID: try signed.cid.string)
    }

    /// Builds a genuine CAR v1 repository signed by `signingKey` (including
    /// secp256k1 from an old PDS) containing a profile + post referencing two blobs.
    private func buildSourceCAR(
        did: String,
        signingKey: any ATProtoSigner,
        avatarBytes: Data,
        imageBytes: Data
    ) async throws -> (carBytes: Data, avatarCID: CID, imageCID: CID) {
        let tempRoot = FileManager.default.temporaryDirectory
            .appending(path: "OldPDSCAR-\(UUID().uuidString)")
        try FileManager.default.createDirectory(
            at: tempRoot,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let avatarCID = CID(
            codec: .raw,
            multihash: Multihash(
                algorithm: Multihash.sha256Code,
                length: Multihash.sha256Length,
                digest: Data(SHA256.hash(data: avatarBytes))
            )
        )
        let imageCID = CID(
            codec: .raw,
            multihash: Multihash(
                algorithm: Multihash.sha256Code,
                length: Multihash.sha256Length,
                digest: Data(SHA256.hash(data: imageBytes))
            )
        )

        let tempKey = P256.Signing.PrivateKey()
        let oldDB = try await SQLiteAccountDatabase(dataDirectory: tempRoot, did: did)
        do {
            let genesis = try PublicRepositoryGenesisCodec.create(
                did: did,
                revision: "3l44444444442",
                signingKey: tempKey
            )
            _ = try await oldDB.installPublicRepositoryGenesis(
                genesis,
                signingPublicKey: tempKey.publicKey,
                installedAt: Date(timeIntervalSince1970: 1_700_000_000)
            )
            let loadedInitial = try await oldDB.loadPublicRepositoryState()
            let initialState = try XCTUnwrap(loadedInitial)
            let profilePath = try PublicRepositoryPath(collection: "app.bsky.actor.profile", recordKey: "self")
            let postPath = try PublicRepositoryPath(collection: "app.bsky.feed.post", recordKey: "3l55555555552")

            let batch = try PublicRepositoryWriteBatch(
                writes: [
                    .create(
                        path: profilePath,
                        record: PublicRecord([
                            "$type": .string("app.bsky.actor.profile"),
                            "displayName": .string("Alice Migrated"),
                            "avatar": .object([
                                "$type": .string("blob"),
                                "ref": .link(avatarCID),
                                "mimeType": .string("image/png"),
                                "size": .integer(avatarBytes.count),
                            ]),
                        ])
                    ),
                    .create(
                        path: postPath,
                        record: PublicRecord([
                            "$type": .string("app.bsky.feed.post"),
                            "text": .string("Migrating to Swan via PDS MOOver!"),
                            "createdAt": .string("2026-11-30T12:00:00.000Z"),
                            "embed": .object([
                                "$type": .string("app.bsky.embed.images"),
                                "images": .array([
                                    .object([
                                        "alt": .string("swan"),
                                        "image": .object([
                                            "$type": .string("blob"),
                                            "ref": .link(imageCID),
                                            "mimeType": .string("image/jpeg"),
                                            "size": .integer(imageBytes.count),
                                        ]),
                                    ]),
                                ]),
                            ]),
                        ])
                    ),
                ],
                expectedCommitCID: initialState.commitCID
            )
            let applied = try await PublicRepositoryEngine.apply(
                repositoryDID: did,
                currentState: initialState,
                blocks: oldDB,
                revision: "3l55555555554",
                batch: batch,
                signer: P256PublicRepositoryCommitSigner(privateKey: tempKey)
            )

            // Re-sign the commit with the caller's actual old PDS key (e.g. K256!).
            let oldCommit = try await PublicRepositoryCommitCodec.prepare(
                did: did,
                revision: "3l55555555554",
                dataCID: applied.state.dataCID,
                currentRevision: nil,
                signer: signingKey
            )
            var frames: [PublicRepositoryBlock] = [
                PublicRepositoryBlock(cid: oldCommit.commitCID, bytes: oldCommit.signedCommitBytes),
            ]
            var seen: Set<CID> = [oldCommit.commitCID]
            for block in applied.newBlocks.orderedBlocks where block.cid != applied.state.commitCID {
                if seen.insert(block.cid).inserted {
                    frames.append(block)
                }
            }
            let sink = WireReplayCARSink()
            _ = try await PublicRepositoryCAR.write(
                rootCID: oldCommit.commitCID,
                blocks: WireReplayBlockStream(frames),
                to: sink
            )
            try await oldDB.close()
            return (carBytes: await sink.data, avatarCID: avatarCID, imageCID: imageCID)
        } catch {
            try? await oldDB.close()
            throw error
        }
    }

    /// Builds genuine Spaces beta STAR archives (`exportSpaceMeta` + `getRepo`)
    /// from a temporary source account database, including a Space blob reference.
    private func buildSourceSpaceArchives(
        ownerDID: String,
        space: SpaceURI,
        spaceBlobBytes: Data
    ) async throws -> (metaSTAR: Data, repoSTAR: Data, spaceBlobCID: CID) {
        let tempRoot = FileManager.default.temporaryDirectory
            .appending(path: "OldPDSSpace-\(UUID().uuidString)")
        try FileManager.default.createDirectory(
            at: tempRoot,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let oldDB = try await SQLiteAccountDatabase(dataDirectory: tempRoot, did: ownerDID)
        do {
            let ownerAuth = AuthorizationContext.accountOAuth(
                subject: ownerDID,
                permissions: SwanScopePermissions(
                    rawScopes: [
                        "space:*?authority=*&skey=*&action=read_self",
                        "space:*?authority=*&skey=*&manage=create",
                        "space:*?authority=*&skey=*&manage=update",
                        "space:*?authority=*&skey=*&manage=delete",
                    ],
                    subject: ownerDID
                )
            )
            let policy = SpacePolicy.member(try MemberSpacePolicy(publishPolicy: true))
            _ = try await oldDB.createSimpleSpace(
                space: space,
                owner: ownerDID,
                configuration: SimpleSpaceConfiguration(policy: policy),
                authorization: ownerAuth
            )

            let spaceBlobCID = CID(
                codec: .raw,
                multihash: Multihash(
                    algorithm: Multihash.sha256Code,
                    length: Multihash.sha256Length,
                    digest: Data(SHA256.hash(data: spaceBlobBytes))
                )
            )
            _ = try await oldDB.putStreaming(
                namespace: .staged,
                mimeType: "application/octet-stream",
                maximumBytes: 1_048_576
            ) { sink in
                try await sink(spaceBlobBytes)
            }
            let recordBytes = try DAGCBOR.encodeValue(OrderedCBORMap(entries: [
                (key: "$type", value: "app.bsky.feed.post"),
                (key: "text", value: "Private space note migrated via MOOver"),
                (key: "attachment", value: OrderedCBORMap(entries: [
                    (key: "$type", value: "blob"),
                    (key: "ref", value: ATProtoLink(cid: spaceBlobCID)),
                    (key: "mimeType", value: "application/octet-stream"),
                    (key: "size", value: spaceBlobBytes.count),
                ])),
            ]))
            let stateBefore = try await oldDB.repositoryState(space: space, author: ownerDID)
            let wireRev = try TID(tidString: await TIDGenerator.next())
            _ = try await oldDB.apply(
                space: space,
                author: ownerDID,
                expectedRevision: stateBefore?.revision ?? 0,
                requestID: UUID(),
                wireRevision: wireRev,
                writes: [
                    .create(
                        uri: try SpaceRecordURI(
                            space: space,
                            author: ownerDID,
                            collection: "app.bsky.feed.post",
                            rkey: "migrated-1"
                        ),
                        value: recordBytes,
                        cid: CID.fromDAGCBOR(recordBytes).string
                    ),
                ]
            )

            let metaArchive = try await oldDB.exportSpaceMeta(space: space, authorization: ownerAuth)
            let metaSTAR = try SpaceMetaSTARCodec.encode(metaArchive)

            let loadedSpaceState = try await oldDB.repositoryState(space: space, author: ownerDID)
            let state = try XCTUnwrap(loadedSpaceState)
            let rows = try await oldDB.connection.query(
                """
                SELECT collection, rkey, value, cid FROM permissioned_space_records
                WHERE space_uri = ? AND author_did = ? ORDER BY collection, rkey
                """,
                [.text(space.rawValue), .text(ownerDID)]
            )
            let records = try rows.map { row -> SpaceRecord in
                let value = try XCTUnwrap(row.column("value").flatMap { Data(sqliteData: $0) })
                return SpaceRecord(
                    uri: try SpaceRecordURI(
                        space: space,
                        author: ownerDID,
                        collection: row.column("collection")?.string ?? "",
                        rkey: row.column("rkey")?.string ?? ""
                    ),
                    value: value,
                    cid: row.column("cid")?.string ?? "",
                    revision: 0
                )
            }
            let commit = try SpaceRepositoryCommit(
                repo: ownerDID,
                space: space,
                rev: state.wireRevision.toString(),
                data: state.commitment
            )
            let repoSTAR = try SpaceSTARCodec.encode(commit: commit, records: records)
            try await oldDB.close()
            return (metaSTAR: metaSTAR, repoSTAR: repoSTAR, spaceBlobCID: spaceBlobCID)
        } catch {
            try? await oldDB.close()
            throw error
        }
    }

    private func decodeJSON(_ buffer: ByteBuffer) throws -> [String: Any] {
        let data = Data(buffer: buffer)
        return try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
    }

    private func jsonBody(_ object: [String: Any]) throws -> ByteBuffer {
        let data = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
        return ByteBuffer(bytes: data)
    }

    // MARK: - Test 1: Complete PDS MOOver Wire Replay + Spaces Beta + Cold Restart

    func testFullPDSMooverWireReplayWithSpacesBetaAndColdRestart() async throws {
        let harness = try await makeHarness()
        let activeHarness = NIOLockedValueBox<Harness?>(harness)
        addTeardownBlock {
            if let h = activeHarness.withLockedValue({ let v = $0; $0 = nil; return v }) {
                await h.close()
            }
        }

        let oldIdentity = try await createOldAccountIdentityK256(
            handle: "alice.bsky.social",
            in: harness.plcClient
        )
        let inviteCode = try await mintInvite(in: harness)
        let avatarBytes = Data("fake-png-avatar-bytes-1234567890".utf8)
        let imageBytes = Data("fake-jpeg-post-image-bytes-abcdefghij".utf8)
        let sourceCAR = try await buildSourceCAR(
            did: oldIdentity.did,
            signingKey: oldIdentity.signingKey,
            avatarBytes: avatarBytes,
            imageBytes: imageBytes
        )

        let ownSpace = try SpaceURI(
            authority: oldIdentity.did,
            spaceType: "app.bsky.bookmarks",
            skey: "mine"
        )
        let spaceBlobBytes = Data("private-space-blob-bytes-xyz987654".utf8)
        let spaceArchives = try await buildSourceSpaceArchives(
            ownerDID: oldIdentity.did,
            space: ownSpace,
            spaceBlobBytes: spaceBlobBytes
        )

        let serviceAuthJWT = try await ServiceJWT.mint(
            issuer: oldIdentity.did,
            audience: Self.serviceDID,
            lexiconMethod: "com.atproto.server.createAccount",
            signer: oldIdentity.signingKey
        )

        let app = harness.server.buildApplication(
            logger: Logger(label: "InboundMigrationWireReplayTests.full")
        )
        let activatedAccessJWT = NIOLockedValueBox("")

        try await app.test(.live) { client in
            // 1. describeServer
            try await client.execute(
                uri: "/xrpc/com.atproto.server.describeServer",
                method: .get
            ) { response in
                XCTAssertEqual(response.status, .ok)
                let json = try self.decodeJSON(response.body)
                XCTAssertEqual(json["did"] as? String, Self.serviceDID)
                XCTAssertEqual(json["inviteCodeRequired"] as? Bool, true)
                XCTAssertEqual(json["availableUserDomains"] as? [String], [".swan.place"])
            }

            // 2. PDS MOOver probeSpacesSupport: POST authorizeSpaceSync {} -> 400 InvalidRequest
            try await client.execute(
                uri: "/xrpc/com.atproto.space.authorizeSpaceSync",
                method: .post,
                headers: [.contentType: "application/json"],
                body: ByteBuffer(string: "{}")
            ) { response in
                XCTAssertEqual(response.status, .badRequest)
                let json = try self.decodeJSON(response.body)
                XCTAssertEqual(json["error"] as? String, "InvalidRequest")
            }

            // 3. describeRepo before creation -> 400 RepoNotFound
            try await client.execute(
                uri: "/xrpc/com.atproto.repo.describeRepo?repo=\(oldIdentity.did)",
                method: .get
            ) { response in
                XCTAssertEqual(response.status, .badRequest)
                let json = try self.decodeJSON(response.body)
                XCTAssertEqual(json["error"] as? String, "RepoNotFound")
            }

            // 4. createAccount with ES256K service-auth JWT + inviteCode
            var accessJWT = ""
            var refreshJWT = ""
            let createBody = try self.jsonBody([
                "did": oldIdentity.did,
                "handle": "alice.swan.place",
                "email": "alice@example.com",
                "password": "correct-horse-battery-staple!",
                "inviteCode": inviteCode,
            ])
            try await client.execute(
                uri: "/xrpc/com.atproto.server.createAccount",
                method: .post,
                headers: [
                    .contentType: "application/json",
                    .authorization: "Bearer \(serviceAuthJWT)",
                ],
                body: createBody
            ) { response in
                XCTAssertEqual(response.status, .ok)
                let json = try self.decodeJSON(response.body)
                XCTAssertEqual(json["did"] as? String, oldIdentity.did)
                XCTAssertEqual(json["handle"] as? String, "alice.swan.place")
                accessJWT = try XCTUnwrap(json["accessJwt"] as? String)
                refreshJWT = try XCTUnwrap(json["refreshJwt"] as? String)
                XCTAssertFalse(accessJWT.isEmpty)
                XCTAssertFalse(refreshJWT.isEmpty)
            }

            // 5. Deactivated account isolation: anonymous public reads & write mutations denied!
            for readPath in [
                "/xrpc/com.atproto.repo.describeRepo?repo=\(oldIdentity.did)",
                "/xrpc/com.atproto.repo.getRecord?repo=\(oldIdentity.did)&collection=app.bsky.actor.profile&rkey=self",
                "/xrpc/com.atproto.sync.getRepo?did=\(oldIdentity.did)",
            ] {
                try await client.execute(uri: readPath, method: .get) { response in
                    XCTAssertEqual(response.status, .badRequest, readPath)
                    let json = try self.decodeJSON(response.body)
                    XCTAssertEqual(json["error"] as? String, "RepoDeactivated", readPath)
                }
            }
            try await client.execute(
                uri: "/xrpc/com.atproto.repo.createRecord",
                method: .post,
                headers: [
                    .contentType: "application/json",
                    .authorization: "Bearer \(accessJWT)",
                ],
                body: try self.jsonBody([
                    "repo": oldIdentity.did,
                    "collection": "app.bsky.feed.post",
                    "record": ["$type": "app.bsky.feed.post", "text": "blocked while deactivated"],
                ])
            ) { response in
                XCTAssertEqual(response.status, .unauthorized)
            }

            // 6. Deactivated createSession (identifier = DID), getSession, refreshSession
            try await client.execute(
                uri: "/xrpc/com.atproto.server.createSession",
                method: .post,
                headers: [.contentType: "application/json"],
                body: try self.jsonBody([
                    "identifier": oldIdentity.did,
                    "password": "correct-horse-battery-staple!",
                ])
            ) { response in
                XCTAssertEqual(response.status, .ok)
                let json = try self.decodeJSON(response.body)
                XCTAssertEqual(json["did"] as? String, oldIdentity.did)
                XCTAssertEqual(json["active"] as? Bool, false)
                XCTAssertEqual(json["status"] as? String, "deactivated")
                accessJWT = try XCTUnwrap(json["accessJwt"] as? String)
                refreshJWT = try XCTUnwrap(json["refreshJwt"] as? String)
            }

            try await client.execute(
                uri: "/xrpc/com.atproto.server.getSession",
                method: .get,
                headers: [.authorization: "Bearer \(accessJWT)"]
            ) { response in
                XCTAssertEqual(response.status, .ok)
                let json = try self.decodeJSON(response.body)
                XCTAssertEqual(json["active"] as? Bool, false)
                XCTAssertEqual(json["status"] as? String, "deactivated")
            }

            try await client.execute(
                uri: "/xrpc/com.atproto.server.refreshSession",
                method: .post,
                headers: [.authorization: "Bearer \(refreshJWT)"]
            ) { response in
                XCTAssertEqual(response.status, .ok)
                let json = try self.decodeJSON(response.body)
                XCTAssertEqual(json["active"] as? Bool, false)
                XCTAssertEqual(json["status"] as? String, "deactivated")
                accessJWT = try XCTUnwrap(json["accessJwt"] as? String)
                refreshJWT = try XCTUnwrap(json["refreshJwt"] as? String)
            }

            // 7. importRepo with genuine K256-signed CAR
            try await client.execute(
                uri: "/xrpc/com.atproto.repo.importRepo",
                method: .post,
                headers: [
                    .contentType: "application/vnd.ipld.car",
                    .contentLength: String(sourceCAR.carBytes.count),
                    .authorization: "Bearer \(accessJWT)",
                ],
                body: ByteBuffer(bytes: sourceCAR.carBytes)
            ) { response in
                XCTAssertEqual(response.status, .ok)
            }

            // 8. checkAccountStatus before blob upload & PLC cutover
            try await client.execute(
                uri: "/xrpc/com.atproto.server.checkAccountStatus",
                method: .get,
                headers: [.authorization: "Bearer \(accessJWT)"]
            ) { response in
                XCTAssertEqual(response.status, .ok)
                let json = try self.decodeJSON(response.body)
                XCTAssertEqual(json["activated"] as? Bool, false)
                XCTAssertEqual(json["validDid"] as? Bool, false)
                XCTAssertEqual(json["indexedRecords"] as? Int, 2)
                XCTAssertEqual(json["expectedBlobs"] as? Int, 2)
                XCTAssertEqual(json["importedBlobs"] as? Int, 0)
            }

            // 9. listMissingBlobs with cursor pagination (limit=1 across 2 blobs)
            var foundCIDs: [String] = []
            var cursor: String?
            for page in 0 ..< 3 {
                let query = cursor.map { "limit=1&cursor=\($0)" } ?? "limit=1"
                try await client.execute(
                    uri: "/xrpc/com.atproto.repo.listMissingBlobs?\(query)",
                    method: .get,
                    headers: [.authorization: "Bearer \(accessJWT)"]
                ) { response in
                    XCTAssertEqual(response.status, .ok)
                    let json = try self.decodeJSON(response.body)
                    let blobs = try XCTUnwrap(json["blobs"] as? [[String: Any]])
                    for entry in blobs {
                        foundCIDs.append(try XCTUnwrap(entry["cid"] as? String))
                    }
                    cursor = json["cursor"] as? String
                    if page == 2 {
                        XCTAssertTrue(blobs.isEmpty)
                        XCTAssertNil(cursor)
                    }
                }
                if cursor == nil { break }
            }
            XCTAssertEqual(
                Set(foundCIDs),
                Set([sourceCAR.avatarCID.string, sourceCAR.imageCID.string])
            )

            // 10. uploadBlob for both missing public blobs while still deactivated
            for (bytes, mime) in [(avatarBytes, "image/png"), (imageBytes, "image/jpeg")] {
                try await client.execute(
                    uri: "/xrpc/com.atproto.repo.uploadBlob",
                    method: .post,
                    headers: [
                        .contentType: mime,
                        .contentLength: String(bytes.count),
                        .authorization: "Bearer \(accessJWT)",
                    ],
                    body: ByteBuffer(bytes: bytes)
                ) { response in
                    XCTAssertEqual(response.status, .ok)
                }
            }

            try await client.execute(
                uri: "/xrpc/com.atproto.repo.listMissingBlobs",
                method: .get,
                headers: [.authorization: "Bearer \(accessJWT)"]
            ) { response in
                XCTAssertEqual(response.status, .ok)
                let json = try self.decodeJSON(response.body)
                let blobs = try XCTUnwrap(json["blobs"] as? [[String: Any]])
                XCTAssertTrue(blobs.isEmpty)
                XCTAssertNil(json["cursor"])
            }

            try await client.execute(
                uri: "/xrpc/com.atproto.server.checkAccountStatus",
                method: .get,
                headers: [.authorization: "Bearer \(accessJWT)"]
            ) { response in
                XCTAssertEqual(response.status, .ok)
                let json = try self.decodeJSON(response.body)
                XCTAssertEqual(json["expectedBlobs"] as? Int, 2)
                XCTAssertEqual(json["importedBlobs"] as? Int, 2)
            }

            // 11. Spaces beta: importSpaceMeta -> space.importRepo -> uploadBlob for Space blob
            try await client.execute(
                uri: "/xrpc/com.atproto.space.importSpaceMeta",
                method: .post,
                headers: [
                    .contentType: "application/vnd.dasl.star",
                    .contentLength: String(spaceArchives.metaSTAR.count),
                    .authorization: "Bearer \(accessJWT)",
                ],
                body: ByteBuffer(bytes: spaceArchives.metaSTAR)
            ) { response in
                XCTAssertEqual(response.status, .ok)
            }

            try await client.execute(
                uri: "/xrpc/com.atproto.space.importRepo",
                method: .post,
                headers: [
                    .contentType: "application/vnd.dasl.star",
                    .contentLength: String(spaceArchives.repoSTAR.count),
                    .authorization: "Bearer \(accessJWT)",
                ],
                body: ByteBuffer(bytes: spaceArchives.repoSTAR)
            ) { response in
                XCTAssertEqual(response.status, .ok)
            }

            try await client.execute(
                uri: "/xrpc/com.atproto.repo.uploadBlob",
                method: .post,
                headers: [
                    .contentType: "application/octet-stream",
                    .contentLength: String(spaceBlobBytes.count),
                    .authorization: "Bearer \(accessJWT)",
                ],
                body: ByteBuffer(bytes: spaceBlobBytes)
            ) { response in
                XCTAssertEqual(response.status, .ok)
            }

            // 12. putPreferences while deactivated
            try await client.execute(
                uri: "/xrpc/app.bsky.actor.putPreferences",
                method: .post,
                headers: [
                    .contentType: "application/json",
                    .authorization: "Bearer \(accessJWT)",
                ],
                body: try self.jsonBody([
                    "preferences": [
                        [
                            "$type": "app.bsky.actor.defs#adultContentPref",
                            "enabled": true,
                        ],
                    ],
                ])
            ) { response in
                XCTAssertEqual(response.status, .ok)
            }

            // 13. getRecommendedDidCredentials (must include atproto AND atproto_kem!)
            var recommendedRotationKeys: [String] = []
            var recommendedVerificationMethods: [String: String] = [:]
            var recommendedAlsoKnownAs: [String] = []
            var recommendedServices: [String: PLCService] = [:]
            try await client.execute(
                uri: "/xrpc/com.atproto.identity.getRecommendedDidCredentials",
                method: .get,
                headers: [.authorization: "Bearer \(accessJWT)"]
            ) { response in
                XCTAssertEqual(response.status, .ok)
                let json = try self.decodeJSON(response.body)
                recommendedRotationKeys = try XCTUnwrap(json["rotationKeys"] as? [String])
                recommendedVerificationMethods = try XCTUnwrap(json["verificationMethods"] as? [String: String])
                recommendedAlsoKnownAs = try XCTUnwrap(json["alsoKnownAs"] as? [String])
                let services = try XCTUnwrap(json["services"] as? [String: [String: String]])
                let pds = try XCTUnwrap(services["atproto_pds"])
                XCTAssertEqual(pds["type"], "AtprotoPersonalDataServer")
                XCTAssertEqual(pds["endpoint"], "https://swan.place")
                XCTAssertNotNil(recommendedVerificationMethods["atproto"])
                XCTAssertNotNil(recommendedVerificationMethods["atproto_kem"])
                XCTAssertEqual(recommendedAlsoKnownAs, ["at://alice.swan.place"])
                recommendedServices = [
                    "atproto_pds": PLCService(
                        type: try XCTUnwrap(pds["type"]),
                        endpoint: try XCTUnwrap(pds["endpoint"])
                    ),
                ]
            }

            // 14. Sign PLC update with old K256 rotation key (preserving user's own recovery key + Swan's rotation key)
            let userRecoveryKey = K256Keypair.generate()
            let updateUnsigned = PLCUnsignedOperation.regular(try PLCUnsignedRegularOperation(
                rotationKeys: [userRecoveryKey.didKey] + recommendedRotationKeys,
                verificationMethods: recommendedVerificationMethods,
                alsoKnownAs: recommendedAlsoKnownAs,
                services: recommendedServices,
                prev: oldIdentity.genesisCID
            ))
            let signedUpdate = try await PLCOperationCodec.sign(updateUnsigned, with: oldIdentity.rotationKey)
            let signedUpdateObject = try JSONSerialization.jsonObject(
                with: try signedUpdate.canonicalJSON
            )
            try await client.execute(
                uri: "/xrpc/com.atproto.identity.submitPlcOperation",
                method: .post,
                headers: [
                    .contentType: "application/json",
                    .authorization: "Bearer \(accessJWT)",
                ],
                body: try self.jsonBody(["operation": signedUpdateObject])
            ) { response in
                XCTAssertEqual(response.status, .ok)
            }

            try await client.execute(
                uri: "/xrpc/com.atproto.server.checkAccountStatus",
                method: .get,
                headers: [.authorization: "Bearer \(accessJWT)"]
            ) { response in
                XCTAssertEqual(response.status, .ok)
                let json = try self.decodeJSON(response.body)
                XCTAssertEqual(json["activated"] as? Bool, false)
                XCTAssertEqual(json["validDid"] as? Bool, true)
            }

            // 15. activateAccount (plus idempotent retry)
            for _ in 0 ..< 2 {
                try await client.execute(
                    uri: "/xrpc/com.atproto.server.activateAccount",
                    method: .post,
                    headers: [.authorization: "Bearer \(accessJWT)"]
                ) { response in
                    XCTAssertEqual(response.status, .ok)
                }
            }

            // 16. Post-activation end-to-end reads
            try await client.execute(
                uri: "/xrpc/com.atproto.server.checkAccountStatus",
                method: .get,
                headers: [.authorization: "Bearer \(accessJWT)"]
            ) { response in
                XCTAssertEqual(response.status, .ok)
                let json = try self.decodeJSON(response.body)
                XCTAssertEqual(json["activated"] as? Bool, true)
                XCTAssertEqual(json["validDid"] as? Bool, true)
            }

            try await client.execute(
                uri: "/xrpc/com.atproto.repo.describeRepo?repo=\(oldIdentity.did)",
                method: .get
            ) { response in
                XCTAssertEqual(response.status, .ok)
                let json = try self.decodeJSON(response.body)
                let collections = Set(try XCTUnwrap(json["collections"] as? [String]))
                XCTAssertEqual(collections, ["app.bsky.actor.profile", "app.bsky.feed.post"])
            }

            try await client.execute(
                uri: "/xrpc/com.atproto.repo.getRecord?repo=\(oldIdentity.did)&collection=app.bsky.feed.post&rkey=3l55555555552",
                method: .get
            ) { response in
                XCTAssertEqual(response.status, .ok)
                let json = try self.decodeJSON(response.body)
                let value = try XCTUnwrap(json["value"] as? [String: Any])
                XCTAssertEqual(value["text"] as? String, "Migrating to Swan via PDS MOOver!")
            }

            try await client.execute(
                uri: "/xrpc/com.atproto.sync.getBlob?did=\(oldIdentity.did)&cid=\(sourceCAR.avatarCID.string)",
                method: .get
            ) { response in
                XCTAssertEqual(response.status, .ok)
                XCTAssertEqual(Data(buffer: response.body), avatarBytes)
            }

            try await client.execute(
                uri: "/xrpc/com.atproto.sync.getRepo?did=\(oldIdentity.did)",
                method: .get
            ) { response in
                XCTAssertEqual(response.status, .ok)
                XCTAssertGreaterThan(response.body.readableBytes, 0)
            }

            try await client.execute(
                uri: "/xrpc/app.bsky.actor.getPreferences",
                method: .get,
                headers: [.authorization: "Bearer \(accessJWT)"]
            ) { response in
                XCTAssertEqual(response.status, .ok)
                let json = try self.decodeJSON(response.body)
                let prefs = try XCTUnwrap(json["preferences"] as? [[String: Any]])
                XCTAssertEqual(prefs.count, 1)
                XCTAssertEqual(prefs.first?["$type"] as? String, "app.bsky.actor.defs#adultContentPref")
            }

            activatedAccessJWT.withLockedValue { $0 = accessJWT }
        }

        // Verify firehose outbox events AND Space record + promoted Space blob in account DB.
        // Lifecycle #identity + #account(active:true) live in control.sqlite's lifecycle_event_batches;
        // #sync lives in the per-account DB's public_firehose_outbox.
        let pendingLifecycle = try await harness.control.nextPendingLifecycleBatch(did: oldIdentity.did)
        let lifecycleBatch = try XCTUnwrap(pendingLifecycle)
        let lifecycleKinds = Set(lifecycleBatch.items.map(\.kind))
        XCTAssertTrue(lifecycleKinds.contains(.identity))
        XCTAssertTrue(lifecycleKinds.contains(.account))

        let loadedActiveDB = try await harness.directory.migrationAccountDatabase(did: oldIdentity.did)
        let activeDB = try XCTUnwrap(loadedActiveDB)
        let outbox = try await activeDB.pendingPublicFirehoseOutbox()
        let outboxKinds = Set(outbox.map(\.kind))
        XCTAssertTrue(outboxKinds.contains(.sync))

        let spaceRecordRows = try await activeDB.connection.query(
            "SELECT rkey FROM permissioned_space_records WHERE space_uri = ? AND author_did = ? AND collection = 'app.bsky.feed.post'",
            [.text(ownSpace.rawValue), .text(oldIdentity.did)]
        )
        XCTAssertEqual(spaceRecordRows.map { $0.column("rkey")?.string }, ["migrated-1"])
        let spaceBlobEdges = try await activeDB.connection.query(
            "SELECT namespace_kind, space_uri FROM blob_namespace_references WHERE cid = ?",
            [.text(spaceArchives.spaceBlobCID.string)]
        )
        XCTAssertEqual(spaceBlobEdges.map { $0.column("namespace_kind")?.string }, ["space"])
        XCTAssertEqual(spaceBlobEdges.first?.column("space_uri")?.string, ownSpace.rawValue)

        // Simulate a COLD PROCESS RESTART from disk and confirm public read admission passes!
        let savedRoot = harness.root
        let savedPLC = harness.plcClient
        let finalAccessJWT = activatedAccessJWT.withLockedValue { $0 }
        try await harness.directory.close()
        try await harness.control.close()
        activeHarness.withLockedValue { $0 = nil }

        let restarted = try await makeHarness(existingRoot: savedRoot, existingPLC: savedPLC)
        activeHarness.withLockedValue { $0 = restarted }
        let restartedApp = restarted.server.buildApplication(
            logger: Logger(label: "InboundMigrationWireReplayTests.restarted")
        )
        try await restartedApp.test(.live) { client in
            try await client.execute(
                uri: "/xrpc/com.atproto.repo.getRecord?repo=\(oldIdentity.did)&collection=app.bsky.actor.profile&rkey=self",
                method: .get
            ) { response in
                XCTAssertEqual(response.status, .ok)
                let json = try self.decodeJSON(response.body)
                let value = try XCTUnwrap(json["value"] as? [String: Any])
                XCTAssertEqual(value["displayName"] as? String, "Alice Migrated")
            }
            try await client.execute(
                uri: "/xrpc/com.atproto.sync.getBlob?did=\(oldIdentity.did)&cid=\(sourceCAR.imageCID.string)",
                method: .get
            ) { response in
                XCTAssertEqual(response.status, .ok)
                XCTAssertEqual(Data(buffer: response.body), imageBytes)
            }
            try await client.execute(
                uri: "/xrpc/com.atproto.server.checkAccountStatus",
                method: .get,
                headers: [.authorization: "Bearer \(finalAccessJWT)"]
            ) { response in
                XCTAssertEqual(response.status, .ok)
                let json = try self.decodeJSON(response.body)
                XCTAssertEqual(json["activated"] as? Bool, true)
                XCTAssertEqual(json["validDid"] as? Bool, true)
            }
        }
    }

    // MARK: - Test 2: ES256 (P-256) Service Auth + Mid-Migration Restart Recovery

    func testES256ServiceAuthAndMidMigrationRestartResume() async throws {
        let harness = try await makeHarness()
        let activeHarness = NIOLockedValueBox<Harness?>(harness)
        addTeardownBlock {
            if let h = activeHarness.withLockedValue({ let v = $0; $0 = nil; return v }) {
                await h.close()
            }
        }

        let oldIdentity = try await createOldAccountIdentityP256(
            handle: "bob.example.net",
            in: harness.plcClient
        )
        let inviteCode = try await mintInvite(in: harness)
        let avatarBytes = Data("bob-p256-avatar-bytes".utf8)
        let imageBytes = Data("bob-p256-post-image-bytes".utf8)
        let sourceCAR = try await buildSourceCAR(
            did: oldIdentity.did,
            signingKey: oldIdentity.signingKey,
            avatarBytes: avatarBytes,
            imageBytes: imageBytes
        )
        let serviceAuthJWT = try await ServiceJWT.mint(
            issuer: oldIdentity.did,
            audience: Self.serviceDID,
            lexiconMethod: "com.atproto.server.createAccount",
            signer: oldIdentity.signingKey
        )

        let app1 = harness.server.buildApplication(
            logger: Logger(label: "InboundMigrationWireReplayTests.p256.phase1")
        )
        try await app1.test(.live) { client in
            var accessJWT = ""
            try await client.execute(
                uri: "/xrpc/com.atproto.server.createAccount",
                method: .post,
                headers: [
                    .contentType: "application/json",
                    .authorization: "Bearer \(serviceAuthJWT)",
                ],
                body: try self.jsonBody([
                    "did": oldIdentity.did,
                    "handle": "bob.swan.place",
                    "email": "bob@example.com",
                    "password": "p256-migration-password!",
                    "inviteCode": inviteCode,
                ])
            ) { response in
                XCTAssertEqual(response.status, .ok)
                let json = try self.decodeJSON(response.body)
                accessJWT = try XCTUnwrap(json["accessJwt"] as? String)
            }

            try await client.execute(
                uri: "/xrpc/com.atproto.repo.importRepo",
                method: .post,
                headers: [
                    .contentType: "application/vnd.ipld.car",
                    .contentLength: String(sourceCAR.carBytes.count),
                    .authorization: "Bearer \(accessJWT)",
                ],
                body: ByteBuffer(bytes: sourceCAR.carBytes)
            ) { response in
                XCTAssertEqual(response.status, .ok)
            }
        }

        // Crash/restart mid-migration before blobs, PLC cutover, or activation!
        let savedRoot = harness.root
        let savedPLC = harness.plcClient
        try await harness.directory.close()
        try await harness.control.close()
        activeHarness.withLockedValue { $0 = nil }

        let restarted = try await makeHarness(existingRoot: savedRoot, existingPLC: savedPLC)
        activeHarness.withLockedValue { $0 = restarted }
        let app2 = restarted.server.buildApplication(
            logger: Logger(label: "InboundMigrationWireReplayTests.p256.phase2")
        )
        try await app2.test(.live) { client in
            var accessJWT = ""
            try await client.execute(
                uri: "/xrpc/com.atproto.server.createSession",
                method: .post,
                headers: [.contentType: "application/json"],
                body: try self.jsonBody([
                    "identifier": oldIdentity.did,
                    "password": "p256-migration-password!",
                ])
            ) { response in
                XCTAssertEqual(response.status, .ok)
                let json = try self.decodeJSON(response.body)
                XCTAssertEqual(json["active"] as? Bool, false)
                XCTAssertEqual(json["status"] as? String, "deactivated")
                accessJWT = try XCTUnwrap(json["accessJwt"] as? String)
            }

            // Still sees both missing blobs after restart, uploads them, submits PLC op, activates!
            try await client.execute(
                uri: "/xrpc/com.atproto.repo.listMissingBlobs",
                method: .get,
                headers: [.authorization: "Bearer \(accessJWT)"]
            ) { response in
                XCTAssertEqual(response.status, .ok)
                let json = try self.decodeJSON(response.body)
                XCTAssertEqual((json["blobs"] as? [[String: Any]])?.count, 2)
            }

            for bytes in [avatarBytes, imageBytes] {
                try await client.execute(
                    uri: "/xrpc/com.atproto.repo.uploadBlob",
                    method: .post,
                    headers: [
                        .contentType: "application/octet-stream",
                        .contentLength: String(bytes.count),
                        .authorization: "Bearer \(accessJWT)",
                    ],
                    body: ByteBuffer(bytes: bytes)
                ) { response in
                    XCTAssertEqual(response.status, .ok)
                }
            }

            var recommendedRotationKeys: [String] = []
            var recommendedVerificationMethods: [String: String] = [:]
            try await client.execute(
                uri: "/xrpc/com.atproto.identity.getRecommendedDidCredentials",
                method: .get,
                headers: [.authorization: "Bearer \(accessJWT)"]
            ) { response in
                XCTAssertEqual(response.status, .ok)
                let json = try self.decodeJSON(response.body)
                recommendedRotationKeys = try XCTUnwrap(json["rotationKeys"] as? [String])
                recommendedVerificationMethods = try XCTUnwrap(json["verificationMethods"] as? [String: String])
            }

            let updateOp = try await PLCOperationCodec.sign(
                .regular(try PLCUnsignedRegularOperation(
                    rotationKeys: recommendedRotationKeys,
                    verificationMethods: recommendedVerificationMethods,
                    alsoKnownAs: ["at://bob.swan.place"],
                    services: [
                        "atproto_pds": PLCService(
                            type: "AtprotoPersonalDataServer",
                            endpoint: "https://swan.place"
                        ),
                    ],
                    prev: oldIdentity.genesisCID
                )),
                with: oldIdentity.rotationKey
            )
            let opObj = try JSONSerialization.jsonObject(with: try updateOp.canonicalJSON)
            try await client.execute(
                uri: "/xrpc/com.atproto.identity.submitPlcOperation",
                method: .post,
                headers: [
                    .contentType: "application/json",
                    .authorization: "Bearer \(accessJWT)",
                ],
                body: try self.jsonBody(["operation": opObj])
            ) { response in
                XCTAssertEqual(response.status, .ok)
            }

            try await client.execute(
                uri: "/xrpc/com.atproto.server.activateAccount",
                method: .post,
                headers: [.authorization: "Bearer \(accessJWT)"]
            ) { response in
                XCTAssertEqual(response.status, .ok)
            }

            try await client.execute(
                uri: "/xrpc/com.atproto.repo.getRecord?repo=\(oldIdentity.did)&collection=app.bsky.feed.post&rkey=3l55555555552",
                method: .get
            ) { response in
                XCTAssertEqual(response.status, .ok)
            }
        }
    }

    // MARK: - Test 3: Comprehensive Negative Security Invariants

    func testInboundMigrationNegativeSecurityInvariants() async throws {
        let harness = try await makeHarness()
        let activeHarness = NIOLockedValueBox<Harness?>(harness)
        addTeardownBlock {
            if let h = activeHarness.withLockedValue({ let v = $0; $0 = nil; return v }) {
                await h.close()
            }
        }

        let oldIdentity = try await createOldAccountIdentityK256(
            handle: "carol.bsky.social",
            in: harness.plcClient
        )
        let attackerKey = K256Keypair.generate()
        let validInvite = try await mintInvite(in: harness)
        let expiredInvite = "expired-invite-code-test-1234567890"
        let expiredDigest = try harness.inviteService.digest(code: expiredInvite)
        try await harness.control.persistInvite(try SignupInvite(
            digest: expiredDigest,
            issuedAt: Date().addingTimeInterval(-120),
            expiresAt: Date().addingTimeInterval(-60)
        ))

        let app = harness.server.buildApplication(
            logger: Logger(label: "InboundMigrationWireReplayTests.security")
        )

        try await app.test(.live) { client in
            // 1. Missing Bearer token on createAccount with closed server -> 401
            try await client.execute(
                uri: "/xrpc/com.atproto.server.createAccount",
                method: .post,
                headers: [.contentType: "application/json"],
                body: try self.jsonBody([
                    "did": oldIdentity.did,
                    "handle": "carol.swan.place",
                    "email": "carol@example.com",
                    "password": "password-12345",
                    "inviteCode": validInvite,
                ])
            ) { response in
                XCTAssertEqual(response.status, .unauthorized)
            }

            // 2. Forged signature (wrong key) -> 401
            let forgedJWT = try await ServiceJWT.mint(
                issuer: oldIdentity.did,
                audience: Self.serviceDID,
                lexiconMethod: "com.atproto.server.createAccount",
                signer: attackerKey
            )
            try await client.execute(
                uri: "/xrpc/com.atproto.server.createAccount",
                method: .post,
                headers: [
                    .contentType: "application/json",
                    .authorization: "Bearer \(forgedJWT)",
                ],
                body: try self.jsonBody([
                    "did": oldIdentity.did,
                    "handle": "carol.swan.place",
                    "email": "carol@example.com",
                    "password": "password-12345",
                    "inviteCode": validInvite,
                ])
            ) { response in
                XCTAssertEqual(response.status, .unauthorized)
            }

            // 3. Wrong audience -> 401
            let wrongAudJWT = try await ServiceJWT.mint(
                issuer: oldIdentity.did,
                audience: "did:web:other.example",
                lexiconMethod: "com.atproto.server.createAccount",
                signer: oldIdentity.signingKey
            )
            try await client.execute(
                uri: "/xrpc/com.atproto.server.createAccount",
                method: .post,
                headers: [
                    .contentType: "application/json",
                    .authorization: "Bearer \(wrongAudJWT)",
                ],
                body: try self.jsonBody([
                    "did": oldIdentity.did,
                    "handle": "carol.swan.place",
                    "email": "carol@example.com",
                    "password": "password-12345",
                    "inviteCode": validInvite,
                ])
            ) { response in
                XCTAssertEqual(response.status, .unauthorized)
            }

            // 4. Wrong lxm -> 401
            let wrongLxmJWT = try await ServiceJWT.mint(
                issuer: oldIdentity.did,
                audience: Self.serviceDID,
                lexiconMethod: "com.atproto.repo.importRepo",
                signer: oldIdentity.signingKey
            )
            try await client.execute(
                uri: "/xrpc/com.atproto.server.createAccount",
                method: .post,
                headers: [
                    .contentType: "application/json",
                    .authorization: "Bearer \(wrongLxmJWT)",
                ],
                body: try self.jsonBody([
                    "did": oldIdentity.did,
                    "handle": "carol.swan.place",
                    "email": "carol@example.com",
                    "password": "password-12345",
                    "inviteCode": validInvite,
                ])
            ) { response in
                XCTAssertEqual(response.status, .unauthorized)
            }

            // 5. Expired service-auth JWT -> 401 ExpiredToken
            let expiredJWT = try await ServiceJWT.mint(
                issuer: oldIdentity.did,
                audience: Self.serviceDID,
                lexiconMethod: "com.atproto.server.createAccount",
                signer: oldIdentity.signingKey,
                now: Date().addingTimeInterval(-600),
                lifetime: 60
            )
            try await client.execute(
                uri: "/xrpc/com.atproto.server.createAccount",
                method: .post,
                headers: [
                    .contentType: "application/json",
                    .authorization: "Bearer \(expiredJWT)",
                ],
                body: try self.jsonBody([
                    "did": oldIdentity.did,
                    "handle": "carol.swan.place",
                    "email": "carol@example.com",
                    "password": "password-12345",
                    "inviteCode": validInvite,
                ])
            ) { response in
                XCTAssertEqual(response.status, .unauthorized)
                let json = try self.decodeJSON(response.body)
                XCTAssertEqual(json["error"] as? String, "ExpiredToken")
            }

            // 6. Missing / bad / expired invite code -> 400 InvalidInviteCode
            for badCode in [nil, "not-a-real-invite", expiredInvite] {
                let freshJWT = try await ServiceJWT.mint(
                    issuer: oldIdentity.did,
                    audience: Self.serviceDID,
                    lexiconMethod: "com.atproto.server.createAccount",
                    signer: oldIdentity.signingKey
                )
                var payload: [String: Any] = [
                    "did": oldIdentity.did,
                    "handle": "carol.swan.place",
                    "email": "carol@example.com",
                    "password": "password-12345",
                ]
                if let badCode { payload["inviteCode"] = badCode }
                try await client.execute(
                    uri: "/xrpc/com.atproto.server.createAccount",
                    method: .post,
                    headers: [
                        .contentType: "application/json",
                        .authorization: "Bearer \(freshJWT)",
                    ],
                    body: try self.jsonBody(payload)
                ) { response in
                    XCTAssertEqual(response.status, .badRequest)
                    let json = try self.decodeJSON(response.body)
                    XCTAssertEqual(json["error"] as? String, "InvalidInviteCode")
                }
            }

            // 7. Create migrating account with valid invite, then verify JTI replay + duplicate DID + invite reuse!
            let createJWT = try await ServiceJWT.mint(
                issuer: oldIdentity.did,
                audience: Self.serviceDID,
                lexiconMethod: "com.atproto.server.createAccount",
                signer: oldIdentity.signingKey
            )
            var accessJWT = ""
            try await client.execute(
                uri: "/xrpc/com.atproto.server.createAccount",
                method: .post,
                headers: [
                    .contentType: "application/json",
                    .authorization: "Bearer \(createJWT)",
                ],
                body: try self.jsonBody([
                    "did": oldIdentity.did,
                    "handle": "carol.swan.place",
                    "email": "carol@example.com",
                    "password": "password-12345",
                    "inviteCode": validInvite,
                ])
            ) { response in
                XCTAssertEqual(response.status, .ok)
                let json = try self.decodeJSON(response.body)
                accessJWT = try XCTUnwrap(json["accessJwt"] as? String)
            }

            // Replay exact same JWT -> 401!
            try await client.execute(
                uri: "/xrpc/com.atproto.server.createAccount",
                method: .post,
                headers: [
                    .contentType: "application/json",
                    .authorization: "Bearer \(createJWT)",
                ],
                body: try self.jsonBody([
                    "did": oldIdentity.did,
                    "handle": "carol.swan.place",
                    "email": "carol@example.com",
                    "password": "password-12345",
                    "inviteCode": validInvite,
                ])
            ) { response in
                XCTAssertEqual(response.status, .unauthorized)
            }

            // Duplicate DID with fresh JWT -> 400 AlreadyExists!
            let secondInvite = try await mintInvite(in: harness)
            let dupJWT = try await ServiceJWT.mint(
                issuer: oldIdentity.did,
                audience: Self.serviceDID,
                lexiconMethod: "com.atproto.server.createAccount",
                signer: oldIdentity.signingKey
            )
            try await client.execute(
                uri: "/xrpc/com.atproto.server.createAccount",
                method: .post,
                headers: [
                    .contentType: "application/json",
                    .authorization: "Bearer \(dupJWT)",
                ],
                body: try self.jsonBody([
                    "did": oldIdentity.did,
                    "handle": "carol2.swan.place",
                    "email": "carol2@example.com",
                    "password": "password-12345",
                    "inviteCode": secondInvite,
                ])
            ) { response in
                XCTAssertEqual(response.status, .badRequest)
                let json = try self.decodeJSON(response.body)
                XCTAssertEqual(json["error"] as? String, "AlreadyExists")
            }

            // Reusing already-redeemed invite for a DIFFERENT DID -> 400 InvalidInviteCode!
            let daveIdentity = try await createOldAccountIdentityK256(
                handle: "dave.bsky.social",
                in: harness.plcClient
            )
            let daveJWT = try await ServiceJWT.mint(
                issuer: daveIdentity.did,
                audience: Self.serviceDID,
                lexiconMethod: "com.atproto.server.createAccount",
                signer: daveIdentity.signingKey
            )
            try await client.execute(
                uri: "/xrpc/com.atproto.server.createAccount",
                method: .post,
                headers: [
                    .contentType: "application/json",
                    .authorization: "Bearer \(daveJWT)",
                ],
                body: try self.jsonBody([
                    "did": daveIdentity.did,
                    "handle": "dave.swan.place",
                    "email": "dave@example.com",
                    "password": "password-12345",
                    "inviteCode": validInvite,
                ])
            ) { response in
                XCTAssertEqual(response.status, .badRequest)
                let json = try self.decodeJSON(response.body)
                XCTAssertEqual(json["error"] as? String, "InvalidInviteCode")
            }

            // 8. Corrupt CAR & wrong-DID CAR rejected on importRepo with 400 InvalidRequest
            try await client.execute(
                uri: "/xrpc/com.atproto.repo.importRepo",
                method: .post,
                headers: [
                    .contentType: "application/vnd.ipld.car",
                    .contentLength: "16",
                    .authorization: "Bearer \(accessJWT)",
                ],
                body: ByteBuffer(bytes: Data(repeating: 0xFF, count: 16))
            ) { response in
                XCTAssertEqual(response.status, .badRequest)
                let json = try self.decodeJSON(response.body)
                XCTAssertEqual(json["error"] as? String, "InvalidRequest")
            }

            let wrongDIDCAR = try await buildSourceCAR(
                did: daveIdentity.did,
                signingKey: daveIdentity.signingKey,
                avatarBytes: Data("a".utf8),
                imageBytes: Data("b".utf8)
            )
            try await client.execute(
                uri: "/xrpc/com.atproto.repo.importRepo",
                method: .post,
                headers: [
                    .contentType: "application/vnd.ipld.car",
                    .contentLength: String(wrongDIDCAR.carBytes.count),
                    .authorization: "Bearer \(accessJWT)",
                ],
                body: ByteBuffer(bytes: wrongDIDCAR.carBytes)
            ) { response in
                XCTAssertEqual(response.status, .badRequest)
                let json = try self.decodeJSON(response.body)
                XCTAssertEqual(json["error"] as? String, "InvalidRequest")
            }

            // 9. submitPlcOperation rejects bad endpoint, missing atproto_kem, missing Swan rotation key, or forged sig
            var recRotationKeys: [String] = []
            var recMethods: [String: String] = [:]
            try await client.execute(
                uri: "/xrpc/com.atproto.identity.getRecommendedDidCredentials",
                method: .get,
                headers: [.authorization: "Bearer \(accessJWT)"]
            ) { response in
                XCTAssertEqual(response.status, .ok)
                let json = try self.decodeJSON(response.body)
                recRotationKeys = try XCTUnwrap(json["rotationKeys"] as? [String])
                recMethods = try XCTUnwrap(json["verificationMethods"] as? [String: String])
            }

            let badEndpointOp = try await PLCOperationCodec.sign(
                .regular(try PLCUnsignedRegularOperation(
                    rotationKeys: recRotationKeys,
                    verificationMethods: recMethods,
                    alsoKnownAs: ["at://carol.swan.place"],
                    services: ["atproto_pds": PLCService(type: "AtprotoPersonalDataServer", endpoint: "https://evil.example")],
                    prev: oldIdentity.genesisCID
                )),
                with: oldIdentity.rotationKey
            )
            let missingKEMOp = try await PLCOperationCodec.sign(
                .regular(try PLCUnsignedRegularOperation(
                    rotationKeys: recRotationKeys,
                    verificationMethods: ["atproto": try XCTUnwrap(recMethods["atproto"])],
                    alsoKnownAs: ["at://carol.swan.place"],
                    services: ["atproto_pds": PLCService(type: "AtprotoPersonalDataServer", endpoint: "https://swan.place")],
                    prev: oldIdentity.genesisCID
                )),
                with: oldIdentity.rotationKey
            )
            let missingSwanRotationOp = try await PLCOperationCodec.sign(
                .regular(try PLCUnsignedRegularOperation(
                    rotationKeys: [attackerKey.didKey],
                    verificationMethods: recMethods,
                    alsoKnownAs: ["at://carol.swan.place"],
                    services: ["atproto_pds": PLCService(type: "AtprotoPersonalDataServer", endpoint: "https://swan.place")],
                    prev: oldIdentity.genesisCID
                )),
                with: oldIdentity.rotationKey
            )
            let forgedSigOp = try await PLCOperationCodec.sign(
                .regular(try PLCUnsignedRegularOperation(
                    rotationKeys: recRotationKeys,
                    verificationMethods: recMethods,
                    alsoKnownAs: ["at://carol.swan.place"],
                    services: ["atproto_pds": PLCService(type: "AtprotoPersonalDataServer", endpoint: "https://swan.place")],
                    prev: oldIdentity.genesisCID
                )),
                with: attackerKey
            )

            for badOp in [badEndpointOp, missingKEMOp, missingSwanRotationOp, forgedSigOp] {
                let opObj = try JSONSerialization.jsonObject(with: try badOp.canonicalJSON)
                try await client.execute(
                    uri: "/xrpc/com.atproto.identity.submitPlcOperation",
                    method: .post,
                    headers: [
                        .contentType: "application/json",
                        .authorization: "Bearer \(accessJWT)",
                    ],
                    body: try self.jsonBody(["operation": opObj])
                ) { response in
                    XCTAssertEqual(response.status, .badRequest)
                    let json = try self.decodeJSON(response.body)
                    XCTAssertEqual(json["error"] as? String, "InvalidRequest")
                }
            }
            let submits = await harness.plcClient.submitCount()
            XCTAssertEqual(submits, 0, "invalid PLC ops must never be forwarded to plc.directory")

            // 10. activateAccount before PLC cutover -> 400 InvalidRequest, account stays deactivated!
            try await client.execute(
                uri: "/xrpc/com.atproto.server.activateAccount",
                method: .post,
                headers: [.authorization: "Bearer \(accessJWT)"]
            ) { response in
                XCTAssertEqual(response.status, .badRequest)
                let json = try self.decodeJSON(response.body)
                XCTAssertEqual(json["error"] as? String, "InvalidRequest")
            }
            let carolAccount = try await harness.control.account(did: oldIdentity.did)
            XCTAssertEqual(carolAccount?.status, .deactivated)

            // 11. getServiceAuth rejected while account is deactivated (never invokes issuer)
            try await client.execute(
                uri: "/xrpc/com.atproto.server.getServiceAuth?aud=did:web:appview.example&lxm=app.bsky.feed.getTimeline",
                method: .get,
                headers: [.authorization: "Bearer \(accessJWT)"]
            ) { response in
                XCTAssertEqual(response.status, .badRequest)
                let json = try self.decodeJSON(response.body)
                XCTAssertEqual(json["error"] as? String, "ExpiredToken")
            }
            XCTAssertEqual(harness.serviceAuthIssuer.callCount, 0)
        }
    }

    // MARK: - Test 4: Codex Audit Regression Invariants

    func testCodexSecurityAndReliabilityInvariants() async throws {
        // Covers:
        // (1) P1: Private Space-only blobs are NEVER promoted to public by importRepo
        //     without an explicit public uploadBlob (anonymous sync.getBlob stays denied).
        // (2) P1: did:web inbound migration is rejected upfront (400 InvalidRequest)
        //     before provisioning an account or consuming the invite code.
        // (3) P2: activateAccount retry after a post-.active emitter failure resumes
        //     idempotent #identity + #account + #sync emission without conflicting.
        // (4) P2: Concurrent repository head change between signing and commit is
        //     fenced with .concurrentHeadChange without clobbering the newer head.
        let failingEmitterBox = NIOLockedValueBox<FailingOnceLifecycleEmitter?>(nil)
        let harness = try await makeHarness(
            lifecycleEmitterFactory: { control, directory in
                let real = SQLitePublicLifecycleEmitter(control: control, accounts: directory)
                let wrapper = FailingOnceLifecycleEmitter(underlying: real, failCount: 1)
                failingEmitterBox.withLockedValue { $0 = wrapper }
                return wrapper
            }
        )
        let cleanup = NIOLockedValueBox<Harness?>(harness)
        addTeardownBlock {
            if let h = cleanup.withLockedValue({ let v = $0; $0 = nil; return v }) {
                await h.close()
            }
        }

        let inviteCode = try await mintInvite(in: harness)
        let oldIdentity = try await createOldAccountIdentityK256(
            handle: "dana.bsky.social",
            in: harness.plcClient
        )

        // Private Space bytes vs distinct public image bytes; the public CAR will
        // intentionally reference the private Space blob CID WITHOUT uploading
        // it publicly first.
        let privateSpaceBlobBytes = Data("super-secret-space-only-blob-bytes".utf8)
        let otherPublicImageBytes = Data("other-public-image-bytes-for-car-1".utf8)
        let secondPublicImageBytes = Data("second-public-image-bytes-for-car-2".utf8)
        let ownSpace = try SpaceURI(
            authority: oldIdentity.did,
            spaceType: "blue.catbird.private.notes",
            skey: "3l99999999999"
        )
        let spaceArchives = try await buildSourceSpaceArchives(
            ownerDID: oldIdentity.did,
            space: ownSpace,
            spaceBlobBytes: privateSpaceBlobBytes
        )
        let carReferencingPrivateSpaceBlob = try await buildSourceCAR(
            did: oldIdentity.did,
            signingKey: oldIdentity.signingKey,
            avatarBytes: privateSpaceBlobBytes,
            imageBytes: otherPublicImageBytes
        )
        let secondCAR = try await buildSourceCAR(
            did: oldIdentity.did,
            signingKey: oldIdentity.signingKey,
            avatarBytes: privateSpaceBlobBytes,
            imageBytes: secondPublicImageBytes
        )

        let app = harness.server.buildApplication(
            logger: Logger(label: "InboundMigrationWireReplayTests.codex")
        )
        try await app.test(.live) { client in
            // 1. did:web createAccount rejected upfront BEFORE consuming inviteCode!
            let didWebServiceJWT = try await ServiceJWT.mint(
                issuer: "did:web:example.com",
                audience: Self.serviceDID,
                lexiconMethod: "com.atproto.server.createAccount",
                signer: oldIdentity.signingKey
            )
            try await client.execute(
                uri: "/xrpc/com.atproto.server.createAccount",
                method: .post,
                headers: [
                    .contentType: "application/json",
                    .authorization: "Bearer \(didWebServiceJWT)",
                ],
                body: try self.jsonBody([
                    "did": "did:web:example.com",
                    "handle": "example.swan.place",
                    "email": "web@example.com",
                    "password": "WebPassword!2026",
                    "inviteCode": inviteCode,
                ])
            ) { response in
                XCTAssertEqual(response.status, .badRequest)
                let json = try self.decodeJSON(response.body)
                XCTAssertEqual(json["error"] as? String, "InvalidRequest")
            }
            let didWebAccount = try await harness.control.account(did: "did:web:example.com")
            XCTAssertNil(didWebAccount, "did:web must never provision an account row")

            // 2. Same inviteCode is still unconsumed and succeeds for did:plc!
            let createJWT = try await ServiceJWT.mint(
                issuer: oldIdentity.did,
                audience: Self.serviceDID,
                lexiconMethod: "com.atproto.server.createAccount",
                signer: oldIdentity.signingKey
            )
            var accessJWT = ""
            try await client.execute(
                uri: "/xrpc/com.atproto.server.createAccount",
                method: .post,
                headers: [
                    .contentType: "application/json",
                    .authorization: "Bearer \(createJWT)",
                ],
                body: try self.jsonBody([
                    "did": oldIdentity.did,
                    "handle": "dana.swan.place",
                    "email": "dana@example.com",
                    "password": "DanaPassword!2026",
                    "inviteCode": inviteCode,
                ])
            ) { response in
                XCTAssertEqual(response.status, .ok)
                let json = try self.decodeJSON(response.body)
                accessJWT = try XCTUnwrap(json["accessJwt"] as? String)
            }

            // 3. Import Space meta + Space repo + upload Space blob FIRST so the
            //    blob holds ONLY a `namespace_kind = 'space'` edge (NO staged/public edge).
            try await client.execute(
                uri: "/xrpc/com.atproto.space.importSpaceMeta",
                method: .post,
                headers: [
                    .contentType: "application/vnd.dasl.star",
                    .contentLength: String(spaceArchives.metaSTAR.count),
                    .authorization: "Bearer \(accessJWT)",
                ],
                body: ByteBuffer(bytes: spaceArchives.metaSTAR)
            ) { response in
                XCTAssertEqual(response.status, .ok)
            }
            try await client.execute(
                uri: "/xrpc/com.atproto.space.importRepo",
                method: .post,
                headers: [
                    .contentType: "application/vnd.dasl.star",
                    .contentLength: String(spaceArchives.repoSTAR.count),
                    .authorization: "Bearer \(accessJWT)",
                ],
                body: ByteBuffer(bytes: spaceArchives.repoSTAR)
            ) { response in
                XCTAssertEqual(response.status, .ok)
            }
            try await client.execute(
                uri: "/xrpc/com.atproto.repo.uploadBlob",
                method: .post,
                headers: [
                    .contentType: "application/octet-stream",
                    .contentLength: String(privateSpaceBlobBytes.count),
                    .authorization: "Bearer \(accessJWT)",
                ],
                body: ByteBuffer(bytes: privateSpaceBlobBytes)
            ) { response in
                XCTAssertEqual(response.status, .ok)
            }

            let loadedDB = try await harness.directory.migrationAccountDatabase(did: oldIdentity.did)
            let migratingDB = try XCTUnwrap(loadedDB)
            let preImportEdges = try await migratingDB.connection.query(
                "SELECT namespace_kind FROM blob_namespace_references WHERE cid = ? ORDER BY namespace_kind",
                [.text(spaceArchives.spaceBlobCID.string)]
            )
            XCTAssertEqual(
                preImportEdges.compactMap { $0.column("namespace_kind")?.string },
                ["space"],
                "space blob must have only a private space edge before public importRepo"
            )

            // 4. Now importRepo a public CAR claiming that exact private Space CID!
            //    MUST NOT promote the private Space blob to public!
            try await client.execute(
                uri: "/xrpc/com.atproto.repo.importRepo",
                method: .post,
                headers: [
                    .contentType: "application/vnd.ipld.car",
                    .contentLength: String(carReferencingPrivateSpaceBlob.carBytes.count),
                    .authorization: "Bearer \(accessJWT)",
                ],
                body: ByteBuffer(bytes: carReferencingPrivateSpaceBlob.carBytes)
            ) { response in
                XCTAssertEqual(response.status, .ok)
            }

            let postImportEdges = try await migratingDB.connection.query(
                "SELECT namespace_kind FROM blob_namespace_references WHERE cid = ? ORDER BY namespace_kind",
                [.text(spaceArchives.spaceBlobCID.string)]
            )
            XCTAssertEqual(
                postImportEdges.compactMap { $0.column("namespace_kind")?.string },
                ["space"],
                "importRepo MUST NOT promote a private-only Space blob into the public namespace"
            )

            try await client.execute(
                uri: "/xrpc/com.atproto.repo.listMissingBlobs",
                method: .get,
                headers: [.authorization: "Bearer \(accessJWT)"]
            ) { response in
                XCTAssertEqual(response.status, .ok)
                let json = try self.decodeJSON(response.body)
                let blobs = try XCTUnwrap(json["blobs"] as? [[String: Any]])
                XCTAssertTrue(
                    blobs.contains(where: { $0["cid"] as? String == spaceArchives.spaceBlobCID.string }),
                    "private-only Space blob must still be listed as missing for the public repo"
                )
            }

            // 5. Cut over PLC and test crash-recovery activateAccount retry!
            var recommended: [String: Any] = [:]
            try await client.execute(
                uri: "/xrpc/com.atproto.identity.getRecommendedDidCredentials",
                method: .get,
                headers: [.authorization: "Bearer \(accessJWT)"]
            ) { response in
                XCTAssertEqual(response.status, .ok)
                recommended = try self.decodeJSON(response.body)
            }
            let rotationKeys = try XCTUnwrap(recommended["rotationKeys"] as? [String])
            let alsoKnownAs = try XCTUnwrap(recommended["alsoKnownAs"] as? [String])
            let verificationMethods = try XCTUnwrap(recommended["verificationMethods"] as? [String: String])
            let servicesJSON = try XCTUnwrap(recommended["services"] as? [String: [String: String]])
            let pdsEndpoint = try XCTUnwrap(servicesJSON["atproto_pds"]?["endpoint"])

            let unsignedCutover = PLCUnsignedOperation.regular(try PLCUnsignedRegularOperation(
                rotationKeys: rotationKeys + [oldIdentity.rotationKey.didKey],
                verificationMethods: verificationMethods,
                alsoKnownAs: alsoKnownAs,
                services: ["atproto_pds": PLCService(type: "AtprotoPersonalDataServer", endpoint: pdsEndpoint)],
                prev: oldIdentity.genesisCID
            ))
            let signedCutover = try await PLCOperationCodec.sign(
                unsignedCutover,
                with: oldIdentity.rotationKey
            )
            let opObj = try JSONSerialization.jsonObject(with: try signedCutover.canonicalJSON)
            try await client.execute(
                uri: "/xrpc/com.atproto.identity.submitPlcOperation",
                method: .post,
                headers: [
                    .contentType: "application/json",
                    .authorization: "Bearer \(accessJWT)",
                ],
                body: try self.jsonBody(["operation": opObj])
            ) { response in
                XCTAssertEqual(response.status, .ok)
            }

            // First activateAccount transitions durable status to .active, then
            // hits the injected FailingOnceLifecycleEmitter error -> 503.
            try await client.execute(
                uri: "/xrpc/com.atproto.server.activateAccount",
                method: .post,
                headers: [.authorization: "Bearer \(accessJWT)"]
            ) { response in
                XCTAssertEqual(response.status, .serviceUnavailable)
            }
            let activeAfterFailure = try await harness.control.account(did: oldIdentity.did)
            XCTAssertEqual(activeAfterFailure?.status, .active)
            let pendingBeforeRetry = try await harness.control.nextPendingLifecycleBatch(did: oldIdentity.did)
            XCTAssertNil(pendingBeforeRetry, "lifecycle batch should not be present before retry")

            // Retry activateAccount on already-.active account -> 200 OK AND
            // resumes idempotent #identity + #account + #sync emission!
            try await client.execute(
                uri: "/xrpc/com.atproto.server.activateAccount",
                method: .post,
                headers: [.authorization: "Bearer \(accessJWT)"]
            ) { response in
                XCTAssertEqual(response.status, .ok)
            }
            let pendingAfterRetry = try await harness.control.nextPendingLifecycleBatch(did: oldIdentity.did)
            let batchAfterRetry = try XCTUnwrap(pendingAfterRetry)
            XCTAssertEqual(Set(batchAfterRetry.items.map(\.kind)), [.identity, .account])
            let loadedActiveDB = try await harness.directory.migrationAccountDatabase(did: oldIdentity.did)
            let activeDB = try XCTUnwrap(loadedActiveDB)
            let syncKindsAfterRetry = Set(try await activeDB.pendingPublicFirehoseOutbox().map(\.kind))
            XCTAssertTrue(syncKindsAfterRetry.contains(.sync))

            // Third activateAccount (after emission already completed) -> 200 OK, no extra emit call!
            let attemptsBeforeThird = failingEmitterBox.withLockedValue { $0?.attempts ?? -1 }
            XCTAssertEqual(attemptsBeforeThird, 2)
            try await client.execute(
                uri: "/xrpc/com.atproto.server.activateAccount",
                method: .post,
                headers: [.authorization: "Bearer \(accessJWT)"]
            ) { response in
                XCTAssertEqual(response.status, .ok)
            }
            let attemptsAfterThird = failingEmitterBox.withLockedValue { $0?.attempts ?? -1 }
            XCTAssertEqual(attemptsAfterThird, 2, "completed activation must not re-invoke emitter on subsequent retries")

            // Even while active, anonymous sync.getBlob MUST STILL DENY the private-only Space blob!
            try await client.execute(
                uri: "/xrpc/com.atproto.sync.getBlob?did=\(oldIdentity.did)&cid=\(spaceArchives.spaceBlobCID.string)",
                method: .get
            ) { response in
                XCTAssertNotEqual(response.status, .ok, "private Space blob must stay unreachable via anonymous sync.getBlob")
            }

            // Once explicitly uploaded via uploadBlob, it promotes to public AND retains its space edge!
            try await client.execute(
                uri: "/xrpc/com.atproto.repo.uploadBlob",
                method: .post,
                headers: [
                    .contentType: "image/png",
                    .contentLength: String(privateSpaceBlobBytes.count),
                    .authorization: "Bearer \(accessJWT)",
                ],
                body: ByteBuffer(bytes: privateSpaceBlobBytes)
            ) { response in
                XCTAssertEqual(response.status, .ok)
            }
            let sharedEdges = try await activeDB.connection.query(
                "SELECT namespace_kind FROM blob_namespace_references WHERE cid = ? ORDER BY namespace_kind",
                [.text(spaceArchives.spaceBlobCID.string)]
            )
            XCTAssertEqual(
                sharedEdges.compactMap { $0.column("namespace_kind")?.string },
                ["public", "space"],
                "explicit uploadBlob for shared CID must promote to public while keeping private space edge"
            )
            try await client.execute(
                uri: "/xrpc/com.atproto.sync.getBlob?did=\(oldIdentity.did)&cid=\(spaceArchives.spaceBlobCID.string)",
                method: .get
            ) { response in
                XCTAssertEqual(response.status, .ok)
                XCTAssertEqual(Data(buffer: response.body), privateSpaceBlobBytes)
            }

            // 6. Concurrent head-change fencing check on installInboundMigratedRepository!
            let loadedAccount = try await harness.control.account(did: oldIdentity.did)
            let account = try XCTUnwrap(loadedAccount)
            let signingRef = try XCTUnwrap(account.signingKey)
            let rawSigningKey = try await harness.keyStore.key(
                for: AccountKeyReference(
                    accountDID: oldIdentity.did,
                    purpose: .signing,
                    generation: signingRef.generation
                )
            )
            let signingKey = try P256.Signing.PrivateKey(rawRepresentation: rawSigningKey)
            let racingHeadBox = NIOLockedValueBox<PublicRepositoryState?>(nil)
            do {
                _ = try await activeDB.installInboundMigratedRepository(
                    from: DataCARByteSource(data: carReferencingPrivateSpaceBlob.carBytes),
                    signingKey: signingKey,
                    now: Date(),
                    beforeCommit: {
                        // Simulate a concurrent import advancing the head after
                        // the outer import already snapshotted & signed its commit.
                        let winner = try await activeDB.installInboundMigratedRepository(
                            from: DataCARByteSource(data: secondCAR.carBytes),
                            signingKey: signingKey,
                            now: Date().addingTimeInterval(1)
                        )
                        racingHeadBox.withLockedValue { $0 = winner }
                    }
                )
                XCTFail("Expected concurrentHeadChange when repository head advances before commit")
            } catch let error as InboundMigrationRepositoryImportError {
                XCTAssertEqual(error, .concurrentHeadChange)
            }
            let winnerHead = try XCTUnwrap(racingHeadBox.withLockedValue { $0 })
            let loadedPersistedHead = try await activeDB.loadPublicRepositoryState()
            let persistedHead = try XCTUnwrap(loadedPersistedHead)
            XCTAssertEqual(persistedHead.commitCID, winnerHead.commitCID)
            XCTAssertEqual(persistedHead.revision, winnerHead.revision)
        }
    }

    // MARK: - Test 5: Codex Round-2 Regression Invariants

    func testCodexRound2ReachabilityActiveImportSyncAndKeyRotation() async throws {
        // Covers:
        // (1) P1: Deleted/replaced imported public record does NOT allow a later
        //     staged upload of that blob CID to auto-promote to `public` (both
        //     normal mutation pruning AND live reachability re-check in
        //     `promoteImportedPublicBlobReferenceIfExpected`).
        // (2) P2: `importRepo` into an already-active account publishes a durable
        //     head `#sync` firehose event referencing the newly imported commit/rev.
        // (3) P2: An inbound-migrated account (foreign K256 genesis -> Swan P-256
        //     cutover at gen 1) can rotate its PLC keys to generation 2 via
        //     `PLCAccountRotationService.rotate(did:)` AND still passes cold-restart
        //     public repository admission.
        let handleVerifier = WireReplayCustomHandleVerifier()
        let harness = try await makeHarness(customHandleVerifier: handleVerifier)
        let activeHarness = NIOLockedValueBox<Harness?>(harness)
        addTeardownBlock {
            if let h = activeHarness.withLockedValue({ let v = $0; $0 = nil; return v }) {
                await h.close()
            }
        }

        let inviteCode = try await mintInvite(in: harness)
        let oldIdentity = try await createOldAccountIdentityK256(
            handle: "erin.bsky.social",
            in: harness.plcClient
        )
        let avatarBytes = Data("erin-avatar-png-bytes-111".utf8)
        let deletedPostImageBytes = Data("erin-deleted-post-image-bytes-222".utf8)
        let replacementImageBytes = Data("erin-active-reimport-image-bytes-333".utf8)
        let initialCAR = try await buildSourceCAR(
            did: oldIdentity.did,
            signingKey: oldIdentity.signingKey,
            avatarBytes: avatarBytes,
            imageBytes: deletedPostImageBytes
        )
        let activeReimportCAR = try await buildSourceCAR(
            did: oldIdentity.did,
            signingKey: oldIdentity.signingKey,
            avatarBytes: avatarBytes,
            imageBytes: replacementImageBytes
        )

        let createJWT = try await ServiceJWT.mint(
            issuer: oldIdentity.did,
            audience: Self.serviceDID,
            lexiconMethod: "com.atproto.server.createAccount",
            signer: oldIdentity.signingKey
        )

        let app = harness.server.buildApplication(
            logger: Logger(label: "InboundMigrationWireReplayTests.codex2")
        )
        try await app.test(.live) { client in
            var accessJWT = ""
            try await client.execute(
                uri: "/xrpc/com.atproto.server.createAccount",
                method: .post,
                headers: [
                    .contentType: "application/json",
                    .authorization: "Bearer \(createJWT)",
                ],
                body: try self.jsonBody([
                    "did": oldIdentity.did,
                    "handle": "erin.example.org",
                    "email": "erin@example.com",
                    "password": "ErinPassword!2026",
                    "inviteCode": inviteCode,
                ])
            ) { response in
                XCTAssertEqual(response.status, .ok)
                let json = try self.decodeJSON(response.body)
                accessJWT = try XCTUnwrap(json["accessJwt"] as? String)
            }

            // Import initial CAR (profile references avatarBytes, post references deletedPostImageBytes).
            // Upload ONLY avatarBytes; leave deletedPostImageBytes un-uploaded!
            try await client.execute(
                uri: "/xrpc/com.atproto.repo.importRepo",
                method: .post,
                headers: [
                    .contentType: "application/vnd.ipld.car",
                    .contentLength: String(initialCAR.carBytes.count),
                    .authorization: "Bearer \(accessJWT)",
                ],
                body: ByteBuffer(bytes: initialCAR.carBytes)
            ) { response in
                XCTAssertEqual(response.status, .ok)
            }
            try await client.execute(
                uri: "/xrpc/com.atproto.repo.uploadBlob",
                method: .post,
                headers: [
                    .contentType: "image/png",
                    .contentLength: String(avatarBytes.count),
                    .authorization: "Bearer \(accessJWT)",
                ],
                body: ByteBuffer(bytes: avatarBytes)
            ) { response in
                XCTAssertEqual(response.status, .ok)
            }

            // Cut over PLC and activate account.
            var recommended: [String: Any] = [:]
            try await client.execute(
                uri: "/xrpc/com.atproto.identity.getRecommendedDidCredentials",
                method: .get,
                headers: [.authorization: "Bearer \(accessJWT)"]
            ) { response in
                XCTAssertEqual(response.status, .ok)
                recommended = try self.decodeJSON(response.body)
            }
            let rotationKeys = try XCTUnwrap(recommended["rotationKeys"] as? [String])
            let alsoKnownAs = try XCTUnwrap(recommended["alsoKnownAs"] as? [String])
            let verificationMethods = try XCTUnwrap(recommended["verificationMethods"] as? [String: String])
            let servicesJSON = try XCTUnwrap(recommended["services"] as? [String: [String: String]])
            let pdsEndpoint = try XCTUnwrap(servicesJSON["atproto_pds"]?["endpoint"])
            let unsignedCutover = PLCUnsignedOperation.regular(try PLCUnsignedRegularOperation(
                rotationKeys: rotationKeys + [oldIdentity.rotationKey.didKey],
                verificationMethods: verificationMethods,
                alsoKnownAs: alsoKnownAs,
                services: ["atproto_pds": PLCService(type: "AtprotoPersonalDataServer", endpoint: pdsEndpoint)],
                prev: oldIdentity.genesisCID
            ))
            let signedCutover = try await PLCOperationCodec.sign(
                unsignedCutover,
                with: oldIdentity.rotationKey
            )
            let opObj = try JSONSerialization.jsonObject(with: try signedCutover.canonicalJSON)
            try await client.execute(
                uri: "/xrpc/com.atproto.identity.submitPlcOperation",
                method: .post,
                headers: [
                    .contentType: "application/json",
                    .authorization: "Bearer \(accessJWT)",
                ],
                body: try self.jsonBody(["operation": opObj])
            ) { response in
                XCTAssertEqual(response.status, .ok)
            }
            try await client.execute(
                uri: "/xrpc/com.atproto.server.activateAccount",
                method: .post,
                headers: [.authorization: "Bearer \(accessJWT)"]
            ) { response in
                XCTAssertEqual(response.status, .ok)
            }

            // 1. Delete the post referencing deletedPostImageBytes via normal deleteRecord!
            let postURI = "at://\(oldIdentity.did)/app.bsky.feed.post/3l55555555552"
            try await client.execute(
                uri: "/xrpc/com.atproto.repo.deleteRecord",
                method: .post,
                headers: [
                    .contentType: "application/json",
                    .authorization: "Bearer \(accessJWT)",
                ],
                body: try self.jsonBody([
                    "repo": oldIdentity.did,
                    "collection": "app.bsky.feed.post",
                    "rkey": "3l55555555552",
                ])
            ) { response in
                XCTAssertEqual(response.status, .ok)
            }

            let loadedActiveDB = try await harness.directory.migrationAccountDatabase(did: oldIdentity.did)
            let activeDB = try XCTUnwrap(loadedActiveDB)
            let remainingRefsAfterDelete = try await activeDB.connection.query(
                "SELECT cid FROM public_repository_blob_refs WHERE record_uri = ?",
                [.text(postURI)]
            )
            XCTAssertTrue(
                remainingRefsAfterDelete.isEmpty,
                "normal deleteRecord must prune public_repository_blob_refs for deleted record"
            )

            // Also re-insert a synthetic stale row to directly prove live
            // reachability verification inside promoteImportedPublicBlobReferenceIfExpected!
            _ = try await activeDB.connection.query(
                "INSERT INTO public_repository_blob_refs(cid, record_uri) VALUES (?, ?)",
                [.text(initialCAR.imageCID.string), .text(postURI)]
            )
            try await client.execute(
                uri: "/xrpc/com.atproto.repo.uploadBlob",
                method: .post,
                headers: [
                    .contentType: "image/jpeg",
                    .contentLength: String(deletedPostImageBytes.count),
                    .authorization: "Bearer \(accessJWT)",
                ],
                body: ByteBuffer(bytes: deletedPostImageBytes)
            ) { response in
                XCTAssertEqual(response.status, .ok)
            }
            let uploadedEdges = try await activeDB.connection.query(
                "SELECT namespace_kind FROM blob_namespace_references WHERE cid = ? ORDER BY namespace_kind",
                [.text(initialCAR.imageCID.string)]
            )
            XCTAssertEqual(
                uploadedEdges.compactMap { $0.column("namespace_kind")?.string },
                ["staged"],
                "deleted record's blob must stay staged and NEVER auto-promote to public"
            )
            let prunedStaleRows = try await activeDB.connection.query(
                "SELECT cid FROM public_repository_blob_refs WHERE cid = ?",
                [.text(initialCAR.imageCID.string)]
            )
            XCTAssertTrue(prunedStaleRows.isEmpty, "stale public_repository_blob_refs row must be pruned")
            try await client.execute(
                uri: "/xrpc/com.atproto.sync.getBlob?did=\(oldIdentity.did)&cid=\(initialCAR.imageCID.string)",
                method: .get
            ) { response in
                XCTAssertNotEqual(response.status, .ok)
            }

            // 2. Active-account importRepo MUST publish a durable `#sync` firehose event!
            let syncOutboxBefore = try await activeDB.pendingPublicFirehoseOutbox()
                .filter { $0.kind == .sync }
            try await client.execute(
                uri: "/xrpc/com.atproto.repo.importRepo",
                method: .post,
                headers: [
                    .contentType: "application/vnd.ipld.car",
                    .contentLength: String(activeReimportCAR.carBytes.count),
                    .authorization: "Bearer \(accessJWT)",
                ],
                body: ByteBuffer(bytes: activeReimportCAR.carBytes)
            ) { response in
                XCTAssertEqual(response.status, .ok)
            }
            let loadedPostActiveImportHead = try await activeDB.loadPublicRepositoryState()
            let postActiveImportHead = try XCTUnwrap(loadedPostActiveImportHead)
            let syncOutboxAfter = try await activeDB.pendingPublicFirehoseOutbox()
                .filter { $0.kind == .sync }
            XCTAssertEqual(
                syncOutboxAfter.count,
                syncOutboxBefore.count + 1,
                "active-account importRepo must enqueue a fresh #sync outbox event"
            )
            let newSync = try XCTUnwrap(syncOutboxAfter.last)
            let syncPayloadString = String(decoding: newSync.payload, as: UTF8.self)
            XCTAssertTrue(syncPayloadString.contains(postActiveImportHead.commitCID.string))
            XCTAssertTrue(syncPayloadString.contains(postActiveImportHead.revision))

            // 3. PLC key rotation (`PLCAccountRotationService.rotate`) works on migrated accounts!
            let rotationService = PLCAccountRotationService(
                controlStore: harness.control,
                accountStoreOpener: WireReplayPLCAccountStoreOpener(directory: harness.directory),
                keyStore: harness.keyStore,
                plcClient: harness.plcClient,
                lifecycleEmitter: SQLitePublicLifecycleEmitter(
                    control: harness.control,
                    accounts: harness.directory
                )
            )
            let rotated = try await rotationService.rotate(
                did: oldIdentity.did,
                now: Date().addingTimeInterval(60)
            )
            XCTAssertEqual(rotated.generation, 2)
            XCTAssertEqual(rotated.account.signingKey?.generation, 2)
            XCTAssertEqual(rotated.account.rotationKey?.generation, 2)
            let plcAuditAfterRotation = try await harness.plcClient.fetchAudit(did: oldIdentity.did)
            XCTAssertEqual(plcAuditAfterRotation.count, 3)

            // Commit a new post after rotation so the repository head is signed
            // with generation 2's key (matching Swan's post-rotation commit
            // authentication contract) before cold-restarting from disk.
            try await client.execute(
                uri: "/xrpc/com.atproto.repo.createRecord",
                method: .post,
                headers: [
                    .contentType: "application/json",
                    .authorization: "Bearer \(accessJWT)",
                ],
                body: try self.jsonBody([
                    "repo": oldIdentity.did,
                    "collection": "app.bsky.feed.post",
                    "rkey": "3l66666666662",
                    "record": [
                        "$type": "app.bsky.feed.post",
                        "text": "Post signed with rotated generation-2 key!",
                        "createdAt": "2026-12-01T21:00:00.000Z",
                    ],
                ])
            ) { response in
                XCTAssertEqual(response.status, .ok)
            }

            let beforeReactivation = try await activeDB.migratedPLCIdentityJournal()
            let historyBeforeReactivation = try await activeDB.publicPLCOperationHistory()
            _ = try await harness.control.transitionStatus(
                did: oldIdentity.did,
                to: .deactivated,
                declaration: .init(),
                emitting: nil,
                now: Date().addingTimeInterval(61)
            )
            do {
                _ = try await harness.legacySessions.issueForMigration(did: oldIdentity.did)
                XCTFail("operator-deactivated accounts must not get migration sessions")
            } catch let error as AccountControlStoreError {
                XCTAssertEqual(error, .invalidTransition)
            }
            _ = try await harness.control.transitionStatus(
                did: oldIdentity.did,
                to: .active,
                declaration: .init(),
                emitting: nil,
                now: Date().addingTimeInterval(62)
            )

            let verifiedHandleCount = await handleVerifier.verificationCount
            XCTAssertEqual(verifiedHandleCount, 2)

            let afterReactivation = try await activeDB.migratedPLCIdentityJournal()
            let historyAfterReactivation = try await activeDB.publicPLCOperationHistory()
            XCTAssertEqual(afterReactivation, beforeReactivation)
            XCTAssertEqual(historyAfterReactivation, historyBeforeReactivation)
            XCTAssertEqual(historyAfterReactivation.last?.signingKeyGeneration, 2)
        }

        // Cold restart after migrating + rotating keys to generation 2 -> public read admission passes!
        let savedRoot = harness.root
        let savedPLC = harness.plcClient
        try await harness.directory.close()
        try await harness.control.close()
        activeHarness.withLockedValue { $0 = nil }

        let restarted = try await makeHarness(
            existingRoot: savedRoot,
            existingPLC: savedPLC
        )
        activeHarness.withLockedValue { $0 = restarted }
        let restartedApp = restarted.server.buildApplication(
            logger: Logger(label: "InboundMigrationWireReplayTests.codex2.restarted")
        )
        try await restartedApp.test(.live) { client in
            try await client.execute(
                uri: "/xrpc/com.atproto.repo.describeRepo?repo=\(oldIdentity.did)",
                method: .get
            ) { response in
                XCTAssertEqual(response.status, .ok)
                let json = try self.decodeJSON(response.body)
                XCTAssertEqual(json["did"] as? String, oldIdentity.did)
                XCTAssertEqual(json["handle"] as? String, "erin.example.org")
            }
            try await client.execute(
                uri: "/xrpc/com.atproto.repo.getRecord?repo=\(oldIdentity.did)&collection=app.bsky.feed.post&rkey=3l66666666662",
                method: .get
            ) { response in
                XCTAssertEqual(response.status, .ok)
                let json = try self.decodeJSON(response.body)
                let value = try XCTUnwrap(json["value"] as? [String: Any])
                XCTAssertEqual(value["text"] as? String, "Post signed with rotated generation-2 key!")
            }
        }
    }
}
