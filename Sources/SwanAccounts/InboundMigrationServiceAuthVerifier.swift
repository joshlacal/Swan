import Crypto
import Foundation
import PetrelCrypto
import PetrelPLC
import SwanCore
import SwanStorage

public enum InboundMigrationServiceAuthError: Error, Sendable, Equatable {
    case invalidToken
    case expiredToken
    case audienceMismatch
    case methodMismatch
    case issuerMismatch
    case replayedToken
    case unresolvableDID
    case unavailable
}

/// Verified identity and claims extracted from a service-auth JWT presented on
/// `com.atproto.server.createAccount` during inbound PDS migration.
public struct VerifiedInboundMigrationServiceAuth: Sendable, Equatable {
    public let issuerDID: String
    public let signingDIDKey: String
    public let expiresAt: Date
    public let replayDigest: Data
}

/// Resolves the `#atproto` verification key for an incoming migrating DID
/// (`did:plc:` via verified PLC audit log, or `did:web:` via SSRF-pinned fetch)
/// and verifies the compact JWS (`ES256K` or `ES256`), audience, method (`lxm`),
/// expiry, and single-use replay protection.
public struct InboundMigrationServiceAuthVerifier: Sendable {
    public static let expectedCreateAccountMethod = "com.atproto.server.createAccount"
    /// Bounded clock skew tolerated on `exp` and `iat`.
    public static let clockSkewSeconds: TimeInterval = 30
    /// Reference PDS caps `getServiceAuth` expiry at 1 hour; reject eternal JWTs.
    public static let maximumLifetimeSeconds: TimeInterval = 3_660
    public static let maximumTokenBytes = 8 * 1_024

    private let expectedAudience: String
    private let plcClient: any PLCClient
    private let didWebFetcher: (any SwanDidWebDocumentFetching)?
    private let replayStore: any InboundMigrationControlStore

    public init(
        expectedAudience: String,
        plcClient: any PLCClient,
        didWebFetcher: (any SwanDidWebDocumentFetching)? = nil,
        replayStore: any InboundMigrationControlStore
    ) {
        self.expectedAudience = expectedAudience
        self.plcClient = plcClient
        self.didWebFetcher = didWebFetcher
        self.replayStore = replayStore
    }

    public func verifyCreateAccountToken(
        _ jwt: String,
        expectedDID: String,
        now: Date = Date()
    ) async throws -> VerifiedInboundMigrationServiceAuth {
        let trimmed = jwt.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.utf8.count <= Self.maximumTokenBytes else {
            throw InboundMigrationServiceAuthError.invalidToken
        }
        let parts = trimmed.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3 else {
            throw InboundMigrationServiceAuthError.invalidToken
        }
        let headerPart = String(parts[0])
        let payloadPart = String(parts[1])
        let signaturePart = String(parts[2])

        guard let headerData = Self.decodeBase64URL(headerPart),
              let payloadData = Self.decodeBase64URL(payloadPart),
              let signatureData = Self.decodeBase64URL(signaturePart),
              let header = try? JSONDecoder().decode(ServiceJWTHeader.self, from: headerData),
              let payload = try? JSONDecoder().decode(ServiceJWTPayload.self, from: payloadData) else {
            throw InboundMigrationServiceAuthError.invalidToken
        }

        let alg = header.alg
        guard alg == "ES256K" || alg == "ES256" else {
            throw InboundMigrationServiceAuthError.invalidToken
        }
        if let typ = header.typ {
            let forbiddenTypes: Set<String> = ["at+jwt", "refresh+jwt", "dpop+jwt"]
            guard !forbiddenTypes.contains(typ) else {
                throw InboundMigrationServiceAuthError.invalidToken
            }
        }

        let iss = payload.iss
        let aud = payload.aud
        let expSeconds = payload.exp
        guard expSeconds.isFinite, expSeconds > 0 else {
            throw InboundMigrationServiceAuthError.invalidToken
        }
        guard iss == expectedDID else {
            throw InboundMigrationServiceAuthError.issuerMismatch
        }
        guard aud == expectedAudience else {
            throw InboundMigrationServiceAuthError.audienceMismatch
        }
        guard payload.lxm == Self.expectedCreateAccountMethod else {
            throw InboundMigrationServiceAuthError.methodMismatch
        }

        let nowSeconds = now.timeIntervalSince1970
        guard expSeconds + Self.clockSkewSeconds >= nowSeconds else {
            throw InboundMigrationServiceAuthError.expiredToken
        }
        guard expSeconds <= nowSeconds + Self.maximumLifetimeSeconds else {
            throw InboundMigrationServiceAuthError.invalidToken
        }
        if let iatSeconds = payload.iat {
            guard iatSeconds.isFinite,
                  iatSeconds > 0,
                  iatSeconds <= nowSeconds + Self.clockSkewSeconds,
                  expSeconds >= iatSeconds else {
                throw InboundMigrationServiceAuthError.invalidToken
            }
        }

        // Compute deterministic domain-separated replay digest: uses `jti`
        // when present (all reference PDSes emit a 32-hex random `jti`), and
        // falls back to hashing the full signed JWT when omitted so replay is
        // still prevented.
        let replaySeed: Data
        if let jti = payload.jti {
            guard !jti.isEmpty, jti.utf8.count <= 256 else {
                throw InboundMigrationServiceAuthError.invalidToken
            }
            replaySeed = Data("swan.inbound-migration.service-auth.jti.v1\0\(iss)\0\(jti)".utf8)
        } else {
            replaySeed = Data("swan.inbound-migration.service-auth.jwt.v1\0\(trimmed)".utf8)
        }
        let replayDigest = Data(SHA256.hash(data: replaySeed))

        // Resolve the authoritative `#atproto` verification key for `expectedDID`.
        let (verificationKey, signingDIDKey) = try await resolveAtprotoVerificationKey(forDID: expectedDID)

        let signingInput = Data("\(headerPart).\(payloadPart)".utf8)
        let verified: Bool
        do {
            verified = try verificationKey.verify(
                signature: signatureData,
                signingInput: signingInput,
                algorithm: alg,
                options: .jwt
            )
        } catch {
            throw InboundMigrationServiceAuthError.invalidToken
        }
        guard verified else {
            throw InboundMigrationServiceAuthError.invalidToken
        }

        // Claim the replay digest ONLY after cryptographic verification passes,
        // so an unauthenticated attacker cannot exhaust replay capacity or
        // pre-claim a real user's JTI.
        let expiresAt = Date(timeIntervalSince1970: expSeconds + Self.clockSkewSeconds)
        let claimed: Bool
        do {
            claimed = try await replayStore.claimInboundMigrationServiceAuthJTI(
                digest: replayDigest,
                expiresAt: expiresAt,
                now: now
            )
        } catch {
            throw InboundMigrationServiceAuthError.unavailable
        }
        guard claimed else {
            throw InboundMigrationServiceAuthError.replayedToken
        }

        return VerifiedInboundMigrationServiceAuth(
            issuerDID: iss,
            signingDIDKey: signingDIDKey,
            expiresAt: Date(timeIntervalSince1970: expSeconds),
            replayDigest: replayDigest
        )
    }

    private func resolveAtprotoVerificationKey(
        forDID did: String
    ) async throws -> (ATProtoJWTVerificationKey, String) {
        if did.hasPrefix("did:plc:") {
            let state: PLCDocumentData
            do {
                state = try await plcClient.fetchState(did: did)
            } catch PetrelPLCError.notFound, PetrelPLCError.tombstoned {
                throw InboundMigrationServiceAuthError.unresolvableDID
            } catch {
                throw InboundMigrationServiceAuthError.unavailable
            }
            guard let signingDIDKey = state.atprotoSigningKey else {
                throw InboundMigrationServiceAuthError.unresolvableDID
            }
            do {
                let publicKey = try ATProtoPublicKey(didKey: signingDIDKey)
                return (try ATProtoJWTVerificationKey(publicKey), signingDIDKey)
            } catch {
                throw InboundMigrationServiceAuthError.unresolvableDID
            }
        }
        if did.hasPrefix("did:web:") {
            guard let didWebFetcher else {
                throw InboundMigrationServiceAuthError.unresolvableDID
            }
            let docBytes: Data
            do {
                docBytes = try await didWebFetcher.documentJSON(forDID: did)
            } catch {
                throw InboundMigrationServiceAuthError.unresolvableDID
            }
            guard let doc = try? JSONSerialization.jsonObject(with: docBytes) as? [String: Any],
                  doc["id"] as? String == did,
                  let methods = doc["verificationMethod"] as? [[String: Any]] else {
                throw InboundMigrationServiceAuthError.unresolvableDID
            }
            for method in methods {
                guard let id = method["id"] as? String,
                      id == "#atproto" || id == "\(did)#atproto",
                      let type = method["type"] as? String,
                      let multibase = method["publicKeyMultibase"] as? String else {
                    continue
                }
                if let publicKey = try? ATProtoPublicKey(
                    verificationMethodType: type,
                    publicKeyMultibase: multibase
                ),
                   let jwtKey = try? ATProtoJWTVerificationKey(publicKey) {
                    return (jwtKey, publicKey.didKey)
                }
            }
            throw InboundMigrationServiceAuthError.unresolvableDID
        }
        throw InboundMigrationServiceAuthError.unresolvableDID
    }

    private struct ServiceJWTHeader: Decodable {
        let alg: String
        let typ: String?
    }

    private struct ServiceJWTPayload: Decodable {
        let iss: String
        let aud: String
        let exp: Double
        let iat: Double?
        let lxm: String?
        let jti: String?
    }

    private static func decodeBase64URL(_ encoded: String) -> Data? {
        guard !encoded.isEmpty,
              encoded.utf8.allSatisfy({
                  (48 ... 57).contains($0)
                      || (65 ... 90).contains($0)
                      || (97 ... 122).contains($0)
                      || $0 == 45 || $0 == 95
              }) else {
            return nil
        }
        var standard = encoded
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = standard.count % 4
        if remainder == 1 { return nil }
        if remainder > 0 {
            standard += String(repeating: "=", count: 4 - remainder)
        }
        return Data(base64Encoded: standard)
    }
}
