import Foundation
import Petrel
import PetrelRepo
import SwanCore

/// One blob referenced by an imported or authored public repository record
/// whose bytes are not yet present in the account's public CAS namespace.
public struct InboundMigrationMissingBlob: Sendable, Equatable, Codable {
    public let cid: String
    public let recordURI: String

    public init(cid: String, recordURI: String) {
        self.cid = cid
        self.recordURI = recordURI
    }
}

/// Summary statistics returned by `com.atproto.server.checkAccountStatus`.
public struct PublicRepositoryMigrationStats: Sendable, Equatable {
    public let commitCID: CID
    public let revision: String
    public let blockCount: Int
    public let indexedRecordCount: Int
    public let expectedBlobCount: Int
    public let importedBlobCount: Int

    public init(
        commitCID: CID,
        revision: String,
        blockCount: Int,
        indexedRecordCount: Int,
        expectedBlobCount: Int,
        importedBlobCount: Int
    ) {
        self.commitCID = commitCID
        self.revision = revision
        self.blockCount = blockCount
        self.indexedRecordCount = indexedRecordCount
        self.expectedBlobCount = expectedBlobCount
        self.importedBlobCount = importedBlobCount
    }
}

/// Durable adoption record stored in a per-account SQLite database for an
/// inbound-migrated `did:plc:` identity. Mutually exclusive with
/// `plc_account_preparation_journal` (which only describes Swan-created genesis
/// operations).
public struct PublicMigratedPLCIdentityJournal: Sendable, Equatable {
    public let requestID: String
    public let genesisOperationCID: String
    /// 1-based sequence index in `plc_identity_operations` at which Swan's
    /// generation-1 signing and rotation keys took custody of the identity.
    public let adoptedSequence: Int
    public let canonicalHandle: String
    public let pdsOrigin: String
    public let signingKey: AccountControlKeyReference
    public let rotationKey: AccountControlKeyReference
    public let publicGenesisCommitCID: String
    public let stage: PLCAccountPreparationStage

    public init(
        requestID: String,
        genesisOperationCID: String,
        adoptedSequence: Int,
        canonicalHandle: String,
        pdsOrigin: String,
        signingKey: AccountControlKeyReference,
        rotationKey: AccountControlKeyReference,
        publicGenesisCommitCID: String,
        stage: PLCAccountPreparationStage
    ) throws {
        guard PLCAccountPreparationValidation.isRequestID(requestID),
              PLCAccountPreparationValidation.isCID(genesisOperationCID),
              adoptedSequence > 0,
              PLCAccountPreparationValidation.isCanonicalHandle(canonicalHandle),
              PLCAccountPreparationValidation.isOrigin(pdsOrigin),
              signingKey.isCanonicalValue,
              rotationKey.isCanonicalValue,
              signingKey.purpose == .signing,
              rotationKey.purpose == .rotation,
              signingKey.generation == 1,
              rotationKey.generation == 1,
              PLCAccountPreparationValidation.isCID(publicGenesisCommitCID),
              stage == .submitted else {
            throw PLCAccountPreparationStoreError.invalidInput
        }
        self.requestID = requestID
        self.genesisOperationCID = genesisOperationCID
        self.adoptedSequence = adoptedSequence
        self.canonicalHandle = canonicalHandle
        self.pdsOrigin = pdsOrigin
        self.signingKey = signingKey
        self.rotationKey = rotationKey
        self.publicGenesisCommitCID = publicGenesisCommitCID
        self.stage = stage
    }
}

/// Input for atomically creating a deactivated inbound-migration account,
/// associating its email, and consuming its one-time invite code.
public struct InboundMigrationAccountRegistration: Sendable {
    public let registration: AccountControlRegistration
    public let email: AccountEmailAddress
    public let inviteDigest: Data?

    public init(
        registration: AccountControlRegistration,
        email: AccountEmailAddress,
        inviteDigest: Data?
    ) throws {
        if let inviteDigest {
            guard inviteDigest.count == 32 else {
                throw AccountControlStoreError.invalidInput
            }
        }
        self.registration = registration
        self.email = email
        self.inviteDigest = inviteDigest
    }
}

public enum InboundMigrationControlError: Error, Sendable, Equatable {
    case duplicateDID
    case duplicateHandle
    case duplicateEmail
    case invalidInviteCode
    case invalidInput
    case unavailable
}

/// Control-plane operations required specifically by inbound PDS migration.
/// Separated from `AccountControlStore` so existing test doubles remain
/// untouched while `SQLiteControlDatabase` implements the full durable surface.
public protocol InboundMigrationControlStore: Sendable {
    /// Atomically creates a `deactivated` account row, binds its email in
    /// `account_emails`, and redeems the one-time invite digest (if provided).
    func createMigratingAccount(
        _ input: InboundMigrationAccountRegistration,
        now: Date
    ) async throws -> AccountControlAccount

    /// Returns DIDs of accounts currently in `deactivated` status in sorted order.
    func deactivatedAccountDIDs() async throws -> [String]

    /// Returns `true` when the invite digest exists, is unredeemed, and is not
    /// expired at `now`. Used as a pre-check before provisioning account keys;
    /// `createMigratingAccount` still enforces atomic single-use redemption.
    func hasAvailableSignupInvite(
        digest: Data,
        now: Date
    ) async throws -> Bool

    /// Claims a service-auth JWT `jti` digest once for replay protection.
    /// Returns `true` when newly claimed, `false` on replay.
    func claimInboundMigrationServiceAuthJTI(
        digest: Data,
        expiresAt: Date,
        now: Date
    ) async throws -> Bool

    /// Loads the stored password verifier strictly for a `deactivated` account
    /// during inbound migration / reactivation login. Never returns verifiers
    /// for active, takendown, suspended, deleting, or deleted accounts.
    func deactivatedMigrationCredential(
        did: String
    ) async throws -> AccountControlCredential?

    /// Finalizes a password authentication specifically for a `deactivated`
    /// account during inbound migration / reactivation. Never accepts
    /// takendown, suspended, deleting, or deleted accounts.
    func finalizeDeactivatedMigrationAuthentication(
        did: String,
        expectedVerifier: String,
        now: Date
    ) async throws -> AccountAuthenticationFinalization?

    /// Writes `app.bsky.actor.putPreferences` payload for a `deactivated`
    /// migrating account (or an `active` account) without relaxing
    /// `ActorPreferencesStore.setActorPreferences`'s active-only contract.
    func setMigratingActorPreferences(
        did: String,
        json: Data
    ) async throws

    /// Installs or idempotently confirms the control-plane PLC intent row for
    /// a migrated `did:plc:` account at `.submitted` stage so public-read
    /// admission verifies control/account-DB agreement across restarts.
    func installMigratedPLCPreparationIntent(
        _ intent: PLCAccountPreparationIntent
    ) async throws
}
