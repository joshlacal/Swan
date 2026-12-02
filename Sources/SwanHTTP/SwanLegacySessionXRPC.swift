import Foundation
import HTTPTypes
import Hummingbird
import NIOCore
import Petrel
import PetrelCrypto
import PetrelPLC
import SwanAccounts
import SwanCore
import SwanOAuth
import SwanSpaces
import SwanStorage

/// `com.atproto.server.{createSession,refreshSession,getSession,deleteSession}`
/// — the legacy session family the official Bluesky client uses.
///
/// ## Account password OR app password, matching upstream
///
/// `account-manager.ts:587-641`: try the account password; if it does not match,
/// try the account's app passwords; reject if neither. Swan does the same.
///
/// An earlier revision here accepted only app passwords, on the argument that
/// the credential a legacy client holds should be narrower than the account.
/// That argument loses to two facts. There is no app-password UI, so
/// app-password-only means nobody can sign in at all — a login path that cannot
/// be used is not a safer login path. And divergence from the reference costs
/// interop for no gain: the official client offers one password field, and a
/// user who types their account password into it expects it to work.
///
/// The two differ in AUTHORITY, which is where the narrowing actually lives: an
/// app-password session carries exactly its row's scopes, an account-password
/// session carries full legacy authority. Neither reaches the permissioned-data
/// surface.
///
/// ## The types are Petrel's
///
/// `SwanPublicWire` carries a deliberately pinned 21-lexicon inventory for the
/// permissioned-data surface, and the session family is not part of it. These
/// are ordinary `com.atproto.server.*` methods, so they use Petrel's generated
/// types exactly as `SwanAccountEmailXRPC` already does for the email family —
/// no pinned manifest is touched.
public enum SwanLegacySessionXRPCFailure: Error, Sendable, Equatable {
    case invalidRequest
    /// Bad identifier, bad password, unknown account, or an account whose status
    /// does not authorize it. **One code for all of them**, so the boundary is
    /// not an account-existence oracle.
    case authenticationRequired
    /// The account password verified successfully, but the account has active
    /// authentication factors and no `authFactorToken` was presented on the
    /// request. Lexicon: `AuthFactorTokenRequired`.
    case authFactorTokenRequired
    case invalidToken
    case expiredToken
    case payloadTooLarge
    case rateLimited
    /// Infrastructure, never credentials. Reported as 503 so a storage outage
    /// does not look to a client like a wrong password and trigger a re-login
    /// loop that locks the user out of their own session.
    case unavailable
}

/// Why a `createSession` was refused, for the operator log only.
///
/// The wire response is one fixed error for every value here — the boundary is
/// still not an account-existence oracle — but a failed password login that
/// leaves no server-side trace is undiagnosable, which is how a live 401 from
/// bsky.app ended up unattributable.
enum LegacyLoginStage: String, Sendable {
    /// The identifier is not a DID or handle of an account this server
    /// authorizes. An email address lands here too: this server resolves DIDs
    /// and handles only.
    case identifierUnresolved = "identifier_unresolved"
    /// The identifier resolved, but neither the account password nor any app
    /// password matched.
    case noCredentialMatched = "no_credential_matched"
    /// The account password verified, but the account has active authentication
    /// factors and no factor token was presented.
    case authFactorTokenRequired = "auth_factor_token_required"
    case rateLimited = "rate_limited"
    case malformedRequest = "malformed_request"
    case tokenRejected = "token_rejected"
    case unavailable = "unavailable"
}

/// A refusal that carries its stage. `failure` is what reaches the client.
struct LegacyLoginRejection: Error {
    let stage: LegacyLoginStage
    var failure: SwanLegacySessionXRPCFailure = .authenticationRequired
}

func legacyLoginStage(for error: any Error) -> LegacyLoginStage {
    if let rejection = error as? LegacyLoginRejection { return rejection.stage }
    switch (error as? SwanLegacySessionXRPCFailure) ?? .invalidRequest {
    case .rateLimited: return .rateLimited
    case .unavailable: return .unavailable
    case .invalidToken, .expiredToken: return .tokenRejected
    case .invalidRequest, .payloadTooLarge: return .malformedRequest
    case .authenticationRequired: return .noCredentialMatched
    case .authFactorTokenRequired: return .authFactorTokenRequired
    }
}

/// Resolves a login identifier to an account.
public protocol SwanLegacySessionDirectory: Sendable {
    /// Handle, DID, or email → the DID of an account whose status authorizes it.
    /// `nil` for every failure, so no caller can distinguish them.
    func resolveLoginIdentifier(_ identifier: String) async throws -> String?
    /// Handle or DID → the DID and status of an account in `active` or
    /// `deactivated` status, used only when deactivated-account migration
    /// sessions are explicitly enabled.
    func resolveLoginIdentifierAllowingDeactivated(
        _ identifier: String
    ) async throws -> (did: String, status: AccountControlStatus)?
    /// The handle to echo back in the session response.
    func canonicalHandle(did: String) async throws -> String?
}

public extension SwanLegacySessionDirectory {
    func resolveLoginIdentifierAllowingDeactivated(
        _ identifier: String
    ) async throws -> (did: String, status: AccountControlStatus)? {
        guard let did = try await resolveLoginIdentifier(identifier) else { return nil }
        return (did: did, status: .active)
    }
}

public struct SwanLegacySessionXRPCServer: Sendable {
    static let maximumJSONBytes = 8 * 1024

    /// The eight methods this service claims in the legacy hierarchy.
    public static let methodNSIDs: Set<String> = [
        ComAtprotoServerCreateSession.typeIdentifier,
        ComAtprotoServerRefreshSession.typeIdentifier,
        ComAtprotoServerGetSession.typeIdentifier,
        ComAtprotoServerDeleteSession.typeIdentifier,
        ComAtprotoServerGetServiceAuth.typeIdentifier,
        ComAtprotoServerCreateAppPassword.typeIdentifier,
        ComAtprotoServerListAppPasswords.typeIdentifier,
        ComAtprotoServerRevokeAppPassword.typeIdentifier,
    ]

    /// The five methods served locally by this service. The three app-password
    /// methods are portal-only and fail closed (403 request_not_allowed).
    public static let servedMethodNSIDs: Set<String> = [
        ComAtprotoServerCreateSession.typeIdentifier,
        ComAtprotoServerRefreshSession.typeIdentifier,
        ComAtprotoServerGetSession.typeIdentifier,
        ComAtprotoServerDeleteSession.typeIdentifier,
        ComAtprotoServerGetServiceAuth.typeIdentifier,
    ]

    /// Also handed to the resource authorizers, so a legacy bearer token is
    /// recognised on the protected routes and not only on this service's own.
    public let sessions: DurableLegacySessionService
    private let credentials: AppPasswordCredentials
    private let appPasswords: any AppPasswordStore
    private let accounts: DurableAccountDirectory
    private let directory: any SwanLegacySessionDirectory
    public let loginClientIdentityPolicy: SwanLoginClientIdentityPolicy
    /// Account-key-backed service-JWT issuer. The route remains installed when
    /// composition has no key store, but fails closed as unavailable rather
    /// than falling back to the obsolete HMAC ``LegacyAuthService``.
    private let serviceAuthIssuer: (any SwanProxyServiceTokenIssuing)?
    /// A floor on how long a failed `createSession` takes.
    ///
    /// Upstream pads every login to 350ms (`account-manager.ts:640`) for exactly
    /// this reason: resolving an identifier touches storage, and without a floor
    /// the difference between "no such handle" and "wrong password" is
    /// measurable. Swan already uses this technique for password recovery.
    private let minimumFailedLoginDuration: Duration
    /// Opt-in flag set when inbound PDS migration is enabled: allows full-access
    /// account-password sessions for `deactivated` accounts on `createSession`,
    /// `refreshSession`, and `getSession` (returning `active: false, status: "deactivated"`).
    /// App passwords remain active-only, and pre-deactivation revoked sessions
    /// remain permanently rejected.
    public let allowDeactivatedAccountSessions: Bool

    public init(
        sessions: DurableLegacySessionService,
        credentials: AppPasswordCredentials,
        appPasswords: any AppPasswordStore,
        accounts: DurableAccountDirectory,
        directory: any SwanLegacySessionDirectory,
        loginClientIdentityPolicy: SwanLoginClientIdentityPolicy = .direct,
        serviceAuthIssuer: (any SwanProxyServiceTokenIssuing)? = nil,
        minimumFailedLoginDuration: Duration = .milliseconds(350),
        allowDeactivatedAccountSessions: Bool = false
    ) {
        self.sessions = sessions
        self.credentials = credentials
        self.appPasswords = appPasswords
        self.accounts = accounts
        self.directory = directory
        self.loginClientIdentityPolicy = loginClientIdentityPolicy
        self.serviceAuthIssuer = serviceAuthIssuer
        self.minimumFailedLoginDuration = minimumFailedLoginDuration
        self.allowDeactivatedAccountSessions = allowDeactivatedAccountSessions
    }

    /// Installs the four routes as EXACT paths.
    ///
    /// They coexist with `registerUnknownPublicEndpointGuards`, which closes
    /// `/xrpc/com.atproto.server.*` with a flat 404: exact paths outrank a
    /// `<prefix>.*` guard in Hummingbird's trie regardless of registration
    /// order, which is how `describeServer` already survives it. The guard is
    /// NOT weakened — every other `com.atproto.server.*` method still 404s.
    func register(
        on router: Router<SwanHTTPRequestContext>,
        requestBodyAdmission: SwanRequestBodyAdmissionConfiguration,
        resourceAuthorizer: SwanOAuthResourceAuthorizer?
    ) {
        let handlers = Handlers(
            sessions: sessions,
            credentials: credentials,
            appPasswords: appPasswords,
            accounts: accounts,
            directory: directory,
            loginClientIdentityPolicy: loginClientIdentityPolicy,
            serviceAuthIssuer: serviceAuthIssuer,
            resourceAuthorizer: resourceAuthorizer,
            requestBodyAdmission: requestBodyAdmission,
            minimumFailedLoginDuration: minimumFailedLoginDuration,
            allowDeactivatedAccountSessions: allowDeactivatedAccountSessions
        )
        router.post("/xrpc/\(ComAtprotoServerCreateSession.typeIdentifier)") {
            request, context async -> Response in
            await handlers.createSession(request, context: context)
        }
        router.post("/xrpc/\(ComAtprotoServerRefreshSession.typeIdentifier)") {
            request, context async -> Response in
            await handlers.refreshSession(request, context: context)
        }
        router.get("/xrpc/\(ComAtprotoServerGetSession.typeIdentifier)") {
            request, context async -> Response in
            await handlers.getSession(request, context: context)
        }
        router.get("/xrpc/\(ComAtprotoServerGetServiceAuth.typeIdentifier)") {
            request, context async -> Response in
            await handlers.getServiceAuth(request, context: context)
        }
        router.post("/xrpc/\(ComAtprotoServerDeleteSession.typeIdentifier)") {
            request, context async -> Response in
            await handlers.deleteSession(request, context: context)
        }
        let allMethods: [HTTPRequest.Method] = [
            .get, .head, .post, .put, .patch, .delete, .options, .connect, .trace,
        ]
        for path in [
            "/xrpc/\(ComAtprotoServerCreateAppPassword.typeIdentifier)",
            "/xrpc/\(ComAtprotoServerListAppPasswords.typeIdentifier)",
            "/xrpc/\(ComAtprotoServerRevokeAppPassword.typeIdentifier)",
        ] {
            let routePath = RouterPath(path)
            for method in allMethods {
                router.on(routePath, method: method) { _, _ async -> Response in
                    jsonResponseWithStatus(.forbidden, body: ["error": "request_not_allowed"])
                }
            }
        }
    }
}

private struct Handlers: Sendable {
    let sessions: DurableLegacySessionService
    let credentials: AppPasswordCredentials
    let appPasswords: any AppPasswordStore
    let accounts: DurableAccountDirectory
    let directory: any SwanLegacySessionDirectory
    let loginClientIdentityPolicy: SwanLoginClientIdentityPolicy
    let serviceAuthIssuer: (any SwanProxyServiceTokenIssuing)?
    let resourceAuthorizer: SwanOAuthResourceAuthorizer?
    let requestBodyAdmission: SwanRequestBodyAdmissionConfiguration
    let minimumFailedLoginDuration: Duration
    let allowDeactivatedAccountSessions: Bool

    // MARK: createSession

    func createSession(_ request: Request, context: SwanHTTPRequestContext) async -> Response {
        let started = ContinuousClock.now
        // Set after the body decodes, read by the rejection log below.
        var factorTokenShape = "absent"
        do {
            try await requireNoQuery(request, context: context)
            let input: ComAtprotoServerCreateSession.Input = try await decodeExactJSON(
                request,
                context: context,
                required: ["identifier", "password"],
                optional: ["authFactorToken", "allowTakendown"]
            )
            let rawPeer = context.remoteAddress?.ipAddress
            guard let clientIP = try? loginClientIdentityPolicy.clientIPAddress(
                directPeer: rawPeer,
                headers: request.headers
            ) else {
                throw SwanLegacySessionXRPCFailure.unavailable
            }
            do {
                let decision = try await accounts.admitLogin(
                    handle: input.identifier,
                    directPeer: clientIP,
                    now: Date()
                )
                guard decision == .allowed else {
                    throw SwanLegacySessionXRPCFailure.rateLimited
                }
            } catch is CancellationError {
                throw CancellationError()
            } catch let failure as SwanLegacySessionXRPCFailure {
                throw failure
            } catch {
                throw SwanLegacySessionXRPCFailure.unavailable
            }

            // An empty `authFactorToken` is a client sending the field it always
            // sends, not a token: several clients populate the key with `""`
            // when the user never entered a code. Treating it as present sends
            // the request down the factor-verification branch, where an empty
            // string can only fail, and turns a correct password into
            // `AuthenticationRequired` with no way for the user to tell.
            let presentedFactorToken = input.authFactorToken.flatMap {
                $0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : $0
            }
            factorTokenShape =
                input.authFactorToken == nil
                ? "absent" : (presentedFactorToken == nil ? "empty" : "present")
            let authenticated = try await authenticate(
                identifier: input.identifier,
                password: input.password,
                authFactorToken: presentedFactorToken,
                sessionBinding: UUID().uuidString.lowercased()
            )
            let handle = try await directory.canonicalHandle(did: authenticated.tokens.did)
            let isActive = authenticated.status == .active
            return try json(
                .ok,
                ComAtprotoServerCreateSession.Output(
                    accessJwt: authenticated.tokens.accessJWT,
                    refreshJwt: authenticated.tokens.refreshJWT,
                    handle: try Handle(handleString: handle ?? ""),
                    did: try DID(didString: authenticated.tokens.did),
                    didDoc: nil,
                    email: nil,
                    emailConfirmed: nil,
                    emailAuthFactor: nil,
                    active: isActive,
                    status: isActive ? nil : authenticated.status.rawValue
                )
            )
        } catch {
            // Every failed login costs the same floor, so the boundary does not
            // leak whether the identifier exists. Applied to failures only:
            // padding successes would slow every legitimate sign-in for nothing.
            await padTo(minimumFailedLoginDuration, since: started)
            // The wire response stays the fixed opaque error; the operator gets
            // the stage. Without this a failed password login is invisible
            // server-side — the state that made a live bsky.app 401 impossible
            // to attribute. `LegacyLoginStage` is a fixed vocabulary and never
            // carries an identifier, a password, or a token.
            // `factorToken` records the SHAPE of the field, never its value:
            // `absent`, `empty` (the key was sent with no code in it), or
            // `present`. That distinction is the difference between "wrong
            // password" and "client sent a field this server mishandled", and
            // guessing between the two is what made the last 401 opaque.
            context.logger.info(
                "legacy createSession rejected",
                metadata: [
                    "stage": .string(legacyLoginStage(for: error).rawValue),
                    "factorToken": .string(factorTokenShape),
                ]
            )
            return response(for: error)
        }
    }

    /// Account password first, then app passwords — upstream's order
    /// (`account-manager.ts:620-633`).
    ///
    /// Written so the work does not depend on whether the account exists. Both
    /// verifications run on every path: `authenticateForLogin` performs exactly
    /// one Argon2id on every route including the unknown-account one, using its
    /// boot-generated dummy verifier, and the app-password digest is a second
    /// fixed-cost Argon2id salted by the DID (or, for an unknown account, by the
    /// identifier presented). Neither "the expensive step happened" nor "it
    /// happened twice" separates a missing account from a wrong password.
    private func authenticate(
        identifier: String,
        password: String,
        authFactorToken: String? = nil,
        sessionBinding: String
    ) async throws -> (tokens: SwanOAuth.LegacySessionTokens, status: AccountControlStatus) {
        let resolved: String?
        let resolvedStatus: AccountControlStatus
        let handle: String?
        do {
            if allowDeactivatedAccountSessions,
               let candidate = try await directory.resolveLoginIdentifierAllowingDeactivated(identifier) {
                resolved = candidate.did
                resolvedStatus = candidate.status
                handle = try await directory.canonicalHandle(did: candidate.did)
            } else if let activeDID = try await directory.resolveLoginIdentifier(identifier) {
                resolved = activeDID
                resolvedStatus = .active
                handle = try await directory.canonicalHandle(did: activeDID)
            } else {
                resolved = nil
                resolvedStatus = .active
                handle = nil
            }
        } catch {
            throw SwanLegacySessionXRPCFailure.unavailable
        }

        // 1. The account password. `authenticateForLogin` (and its deactivated
        //    migration counterpart) is enumeration-resistant, so it runs on
        //    every attempt including unknown identifiers.
        let context = try AccountAuthorizationContext(
            channel: .legacy,
            sessionID: sessionBinding,
            purpose: "managementLogin"
        )
        let outcome: AccountLoginAuthenticationOutcome
        do {
            if allowDeactivatedAccountSessions, resolvedStatus == .deactivated, let handle {
                outcome = try await accounts.authenticateForDeactivatedMigrationLogin(
                    handle: handle,
                    password: password,
                    authFactorToken: authFactorToken
                )
            } else {
                outcome = try await accounts.authenticateForLogin(
                    handle: handle ?? identifier,
                    password: password,
                    authFactorToken: authFactorToken,
                    authorizationContext: context
                )
            }
        } catch {
            // `AccountLoginAuthenticationError.unavailable` is infrastructure,
            // never a credential verdict.
            throw SwanLegacySessionXRPCFailure.unavailable
        }

        // 2. The app-password digest, computed unconditionally so step 1's
        //    outcome is not observable in the cost of step 2.
        let did = resolved ?? identifier
        let digest: Data
        do {
            digest = try credentials.digest(did: did, password: password)
        } catch {
            throw SwanLegacySessionXRPCFailure.unavailable
        }

        if case let .authenticated(success) = outcome, let resolved {
            if success.requiresFactor {
                throw LegacyLoginRejection(
                    stage: .authFactorTokenRequired,
                    failure: .authFactorTokenRequired
                )
            }
            if resolvedStatus == .deactivated {
                do {
                    let tokens = try await sessions.issueForMigration(did: resolved)
                    return (tokens, .deactivated)
                } catch {
                    throw SwanLegacySessionXRPCFailure.unavailable
                }
            }
            let tokens = try await open(
                did: resolved,
                appPassword: nil,
                authorizationGrantDigest: success.authorizationGrantDigest,
                authorizationContext: success.authorizationGrantDigest == nil ? nil : context
            )
            return (tokens, .active)
        }
        guard let resolved, resolvedStatus == .active else {
            throw LegacyLoginRejection(stage: resolved == nil ? .identifierUnresolved : .noCredentialMatched)
        }
        let record: AppPasswordRecord?
        do {
            record = try await appPasswords.appPassword(did: resolved, digest: digest)
        } catch {
            throw SwanLegacySessionXRPCFailure.unavailable
        }
        guard let record else {
            throw LegacyLoginRejection(stage: .noCredentialMatched)
        }
        let tokens = try await open(did: resolved, appPassword: record)
        return (tokens, .active)
    }

    private func open(
        did: String,
        appPassword: AppPasswordRecord?,
        authorizationGrantDigest: Data? = nil,
        authorizationContext: AccountAuthorizationContext? = nil
    ) async throws -> SwanOAuth.LegacySessionTokens {
        do {
            return try await sessions.issue(
                did: did,
                appPassword: appPassword,
                authorizationGrantDigest: authorizationGrantDigest,
                authorizationContext: authorizationContext
            )
        } catch {
            throw SwanLegacySessionXRPCFailure.unavailable
        }
    }

    // MARK: refreshSession

    func refreshSession(_ request: Request, context: SwanHTTPRequestContext) async -> Response {
        do {
            try await requireNoQuery(request, context: context)
            let presented = try bearerToken(request)
            let tokens: SwanOAuth.LegacySessionTokens
            let status: AccountControlStatus
            do {
                if allowDeactivatedAccountSessions {
                    let refreshed = try await sessions.refreshAllowingDeactivated(refreshJWT: presented)
                    tokens = refreshed.tokens
                    status = refreshed.status
                } else {
                    tokens = try await sessions.refresh(refreshJWT: presented)
                    status = .active
                }
            } catch {
                throw SwanLegacySessionXRPCFailure.expiredToken
            }
            let handle = try await directory.canonicalHandle(did: tokens.did)
            let isActive = status == .active
            return try json(
                .ok,
                ComAtprotoServerRefreshSession.Output(
                    accessJwt: tokens.accessJWT,
                    refreshJwt: tokens.refreshJWT,
                    handle: try Handle(handleString: handle ?? ""),
                    did: try DID(didString: tokens.did),
                    didDoc: nil,
                    active: isActive,
                    status: isActive ? nil : status.rawValue
                )
            )
        } catch {
            return response(for: error)
        }
    }

    // MARK: getSession

    func getSession(_ request: Request, context: SwanHTTPRequestContext) async -> Response {
        var isOAuthDPoP = false
        do {
            let did: String
            let accountStatus: AccountControlStatus
            if allowDeactivatedAccountSessions, let bearer = try? bearerToken(request) {
                let principal: DurableLegacySessionService.MigrationSessionPrincipal
                do {
                    principal = try await sessions.authorizeForMigration(
                        accessJWT: bearer,
                        requireFullAccess: false
                    )
                } catch {
                    throw SwanLegacySessionXRPCFailure.expiredToken
                }
                did = principal.did
                accountStatus = principal.status
            } else {
                let authorization = try await authorizeAccount(
                    request, fixedPath: "/xrpc/\(ComAtprotoServerGetSession.typeIdentifier)"
                )
                switch authorization {
                case let .accountOAuth(subject, _):
                    did = subject
                    isOAuthDPoP = true
                case let .accountLegacySession(subject, _):
                    did = subject
                default:
                    throw SwanLegacySessionXRPCFailure.expiredToken
                }
                accountStatus = .active
            }
            let handle = try await directory.canonicalHandle(did: did)
            let isActive = accountStatus == .active
            let result = try json(
                .ok,
                ComAtprotoServerGetSession.Output(
                    handle: try Handle(handleString: handle ?? ""),
                    did: try DID(didString: did),
                    didDoc: nil,
                    email: nil,
                    emailConfirmed: nil,
                    emailAuthFactor: nil,
                    active: isActive,
                    status: isActive ? nil : accountStatus.rawValue
                )
            )
            guard isOAuthDPoP, let resourceAuthorizer else { return result }
            return SwanDPoPHeaders.attachNonceIfMissing(result) {
                resourceAuthorizer.issueNonce()
            }
        } catch {
            let result = response(for: error)
            guard isOAuthDPoP, result.status != .unauthorized, let resourceAuthorizer else {
                return result
            }
            return SwanDPoPHeaders.attachNonceIfMissing(result) {
                resourceAuthorizer.issueNonce()
            }
        }
    }

    // MARK: deleteSession

    func deleteSession(_ request: Request, context: SwanHTTPRequestContext) async -> Response {
        do {
            try await requireNoQuery(request, context: context)
            let presented = try bearerToken(request)
            // Idempotent and silent. Reporting whether the token was genuine
            // would make logout a probe.
            try? await sessions.revoke(refreshJWT: presented)
            return Response(status: .ok, headers: [:], body: .init())
        } catch {
            return response(for: error)
        }
    }

    // MARK: getServiceAuth

    /// Mints an account-key service token only after OAuth or legacy
    /// authorization admits the exact downstream `(lxm, aud)` target.
    func getServiceAuth(_ request: Request, context: SwanHTTPRequestContext) async -> Response {
        let now = Date()
        var isOAuthDPoP = false
        do {
            guard let issuer = serviceAuthIssuer else {
                throw SwanLegacySessionXRPCFailure.unavailable
            }
            let parameters = try serviceAuthParameters(from: request.uri.query)
            if let requestedExpiry = parameters.exp {
                let nowEpoch = Int64(now.timeIntervalSince1970.rounded(.towardZero))
                guard requestedExpiry > nowEpoch,
                      requestedExpiry <= nowEpoch + Int64(ProxyServiceJWT.maximumLifetime) else {
                    throw SwanLegacySessionXRPCFailure.invalidRequest
                }
            }
            let authorization = try await authorizeAccount(
                request, fixedPath: "/xrpc/\(ComAtprotoServerGetServiceAuth.typeIdentifier)", now: now
            )
            let did: String
            let permissions: SwanScopePermissions
            switch authorization {
            case let .accountOAuth(subject, scopePermissions):
                did = subject
                permissions = scopePermissions
                isOAuthDPoP = true
            case let .accountLegacySession(subject, scopePermissions):
                did = subject
                permissions = scopePermissions
            default:
                throw SwanLegacySessionXRPCFailure.expiredToken
            }
            do {
                try permissions.requireRPC(
                    .init(lxm: parameters.method, aud: parameters.audience)
                )
            } catch {
                throw SwanLegacySessionXRPCFailure.authenticationRequired
            }
            let token: String
            do {
                token = try await issuer.issueProxyServiceToken(
                    issuer: did,
                    audience: parameters.audience,
                    method: parameters.method,
                    now: now,
                    requestedExpiry: parameters.exp.map {
                        Date(timeIntervalSince1970: TimeInterval($0))
                    }
                )
            } catch {
                throw SwanLegacySessionXRPCFailure.unavailable
            }
            let result = try json(.ok, ComAtprotoServerGetServiceAuth.Output(token: token))
            guard isOAuthDPoP, let resourceAuthorizer else { return result }
            return SwanDPoPHeaders.attachNonceIfMissing(result) {
                resourceAuthorizer.issueNonce(now: now)
            }
        } catch {
            let result = response(for: error)
            guard isOAuthDPoP, result.status != .unauthorized, let resourceAuthorizer else {
                return result
            }
            return SwanDPoPHeaders.attachNonceIfMissing(result) {
                resourceAuthorizer.issueNonce(now: now)
            }
        }
    }


    // MARK: shared

    private func authorizeAccount(
        _ request: Request, fixedPath: String, now: Date = Date()
    ) async throws -> AuthorizationContext {
        if request.headers[.authorization]?.hasPrefix("DPoP ") == true {
            guard let resourceAuthorizer else {
                throw SwanResourceAuthorizationFailure.unavailable
            }
            return try await resourceAuthorizer.authorize(
                request: request, method: "GET", fixedPath: fixedPath, now: now
            )
        }
        let presented = try bearerToken(request)
        do {
            return try await sessions.authorize(accessJWT: presented, now: now)
        } catch {
            throw SwanLegacySessionXRPCFailure.expiredToken
        }
    }

    private func bearerToken(_ request: Request) throws -> String {
        guard let header = request.headers[.authorization],
              header.hasPrefix("Bearer "),
              case let token = String(header.dropFirst("Bearer ".count)),
              !token.isEmpty else {
            throw SwanLegacySessionXRPCFailure.invalidToken
        }
        return token
    }

    private struct ServiceAuthParameters: Sendable {
        let audience: String
        let method: String
        let exp: Int64?
    }

    /// Strictly parses the generated `getServiceAuth` query shape. Both
    /// audience and method are required even for transition grants; omitting
    /// either would let a narrow legacy bearer mint a token with a broader
    /// downstream meaning.
    private func serviceAuthParameters(from query: String?) throws -> ServiceAuthParameters {
        guard let query, !query.isEmpty,
              let components = URLComponents(string: "https://swan.invalid/?\(query)"),
              let items = components.queryItems else {
            throw SwanLegacySessionXRPCFailure.authenticationRequired
        }
        var audience: String?
        var method: String?
        var exp: Int64?
        for item in items {
            switch item.name {
            case "aud":
                guard audience == nil, let value = item.value, !value.isEmpty else {
                    throw SwanLegacySessionXRPCFailure.authenticationRequired
                }
                audience = value
            case "lxm":
                guard method == nil, let value = item.value,
                      let nsid = try? NSID(nsidString: value) else {
                    throw SwanLegacySessionXRPCFailure.authenticationRequired
                }
                method = nsid.description
            case "exp":
                guard exp == nil, let value = item.value, let parsed = Int64(value), parsed >= 0 else {
                    throw SwanLegacySessionXRPCFailure.invalidRequest
                }
                exp = parsed
            default:
                throw SwanLegacySessionXRPCFailure.invalidRequest
            }
        }
        guard let audience, let method else {
            throw SwanLegacySessionXRPCFailure.authenticationRequired
        }
        return ServiceAuthParameters(audience: audience, method: method, exp: exp)
    }

    private func padTo(_ floor: Duration, since started: ContinuousClock.Instant) async {
        let elapsed = ContinuousClock.now - started
        guard elapsed < floor else { return }
        try? await Task.sleep(for: floor - elapsed)
    }

    private func json(_ status: HTTPResponse.Status, _ value: some Encodable) throws -> Response {
        let data = try JSONEncoder().encode(value)
        return Response(
            status: status,
            headers: [.contentType: "application/json"],
            body: .init(byteBuffer: ByteBuffer(bytes: data))
        )
    }

    private func response(for error: any Error) -> Response {
        if let failure = error as? SwanResourceAuthorizationFailure {
            switch failure {
            case .nonceChallengeRequired:
                guard let resourceAuthorizer else {
                    return errorResponse(.serviceUnavailable, "temporarily_unavailable")
                }
                return authenticatedGetSpaceNonceChallenge(authorizer: resourceAuthorizer)
            case .denied:
                return errorResponse(.unauthorized, "AuthenticationRequired")
            case .unavailable:
                return errorResponse(.serviceUnavailable, "temporarily_unavailable")
            }
        }
        // A staged rejection uses its configured failure on the wire.
        // For noCredentialMatched / identifierUnresolved, failure is
        // AuthenticationRequired. For authFactorTokenRequired, failure is
        // AuthFactorTokenRequired (HTTP 401).
        let failure =
            (error as? LegacyLoginRejection)?.failure
            ?? (error as? SwanLegacySessionXRPCFailure)
            ?? .invalidRequest
        switch failure {
        case .invalidRequest:
            return errorResponse(.badRequest, "InvalidRequest")
        case .authenticationRequired:
            return errorResponse(.unauthorized, "AuthenticationRequired")
        case .authFactorTokenRequired:
            return errorResponse(.unauthorized, "AuthFactorTokenRequired")
        case .invalidToken:
            return errorResponse(.badRequest, "InvalidToken")
        case .expiredToken:
            return errorResponse(.badRequest, "ExpiredToken")
        case .payloadTooLarge:
            return errorResponse(.contentTooLarge, "InvalidRequest")
        case .rateLimited:
            return errorResponse(.tooManyRequests, "RateLimitExceeded")
        case .unavailable:
            return errorResponse(.serviceUnavailable, "temporarily_unavailable")
        }
    }

    private func errorResponse(_ status: HTTPResponse.Status, _ code: String) -> Response {
        Response(
            status: status,
            headers: [.contentType: "application/json"],
            body: .init(byteBuffer: ByteBuffer(string: "{\"error\":\"\(code)\"}"))
        )
    }

    private func requireNoQuery(_ request: Request, context: SwanHTTPRequestContext) async throws {
        guard request.uri.query?.isEmpty ?? true else {
            try? await drainRejectedRequestBody(
                request,
                admission: requestBodyAdmission.admission,
                policy: requestBodyAdmission.policy,
                termination: context.jsonWriteBodyTermination
            )
            throw SwanLegacySessionXRPCFailure.invalidRequest
        }
    }

    private func decodeExactJSON<Value: Decodable>(
        _ request: Request,
        context: SwanHTTPRequestContext,
        required: Set<String>,
        optional: Set<String>
    ) async throws -> Value {
        let buffer: SwanAdmittedRequestBody
        do {
            buffer = try await collectAdmittedRequestBody(
                request,
                mediaType: .json,
                admission: requestBodyAdmission.admission,
                policy: requestBodyAdmission.policy,
                maximumBytes: SwanLegacySessionXRPCServer.maximumJSONBytes,
                termination: context.jsonWriteBodyTermination
            )
        } catch let failure as SwanRequestBodyCollectionFailure {
            switch failure {
            case .invalidRequest: throw SwanLegacySessionXRPCFailure.invalidRequest
            case .payloadTooLarge: throw SwanLegacySessionXRPCFailure.payloadTooLarge
            case .unavailable: throw SwanLegacySessionXRPCFailure.unavailable
            }
        } catch {
            throw SwanLegacySessionXRPCFailure.invalidRequest
        }
        defer { withExtendedLifetime(buffer) {} }
        guard buffer.readableBytes > 0,
              let bytes = buffer.getBytes(
                  at: buffer.readerIndex, length: buffer.readableBytes
              ) else {
            throw SwanLegacySessionXRPCFailure.invalidRequest
        }
        let data = Data(bytes)
        do {
            try StrictJSON.validate(data)
            guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                throw SwanLegacySessionXRPCFailure.invalidRequest
            }
            let keys = Set(object.keys)
            guard required.isSubset(of: keys),
                  keys.isSubset(of: required.union(optional)),
                  !object.values.contains(where: { $0 is NSNull }) else {
                throw SwanLegacySessionXRPCFailure.invalidRequest
            }
            return try JSONDecoder().decode(Value.self, from: data)
        } catch let failure as SwanLegacySessionXRPCFailure {
            throw failure
        } catch {
            throw SwanLegacySessionXRPCFailure.invalidRequest
        }
    }
}

/// Production identifier resolution, over the account control store.
///
/// Handle and DID only. Upstream also accepts an EMAIL as the login identifier
/// (`account-manager.ts:603-607`); Swan does not, and the refusal is the same
/// `authenticationRequired` every other failure gets, so declining an email is
/// not distinguishable from declining a wrong password. Supporting it would need
/// a reverse index from address to account, and that index is itself an
/// enumeration surface — `associatedEmail` is deliberately one-directional here.
public struct SwanDurableLegacySessionDirectory: SwanLegacySessionDirectory {
    private let store: any AccountControlStore

    public init(store: any AccountControlStore) {
        self.store = store
    }

    public func resolveLoginIdentifier(_ identifier: String) async throws -> String? {
        let normalized = identifier.trimmingCharacters(in: .whitespacesAndNewlines)
        // A DID identifier is used as presented; anything else must canonicalize
        // as a handle. Both paths end at the same status check, so a
        // deactivated account is refused exactly like an absent one.
        if let did = try? AccountIdentifiers.validateDID(normalized) {
            let account = try await store.account(did: did)
            return account?.status.authorizesAccount == true ? account?.did : nil
        }
        guard let handle = try? AccountIdentifiers.canonicalHandle(normalized) else {
            return nil
        }
        let account = try await store.account(canonicalHandle: handle)
        return account?.status.authorizesAccount == true ? account?.did : nil
    }

    public func resolveLoginIdentifierAllowingDeactivated(
        _ identifier: String
    ) async throws -> (did: String, status: AccountControlStatus)? {
        let normalized = identifier.trimmingCharacters(in: .whitespacesAndNewlines)
        let account: AccountControlAccount?
        if let did = try? AccountIdentifiers.validateDID(normalized) {
            account = try await store.account(did: did)
        } else if let handle = try? AccountIdentifiers.canonicalHandle(normalized) {
            account = try await store.account(canonicalHandle: handle)
        } else {
            account = nil
        }
        guard let account,
              account.status == .active || account.hasPendingInboundMigration else {
            return nil
        }
        return (did: account.did, status: account.status)
    }

    public func canonicalHandle(did: String) async throws -> String? {
        try await store.account(did: did)?.canonicalHandle
    }
}

