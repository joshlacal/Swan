import Foundation
import Hummingbird
import HTTPTypes
import NIOCore
import Petrel
import PetrelCrypto
import SwanAccounts
import SwanCore
import SwanOAuth
import SwanSpaces
import SwanStorage

/// The 1 MiB write cap mirrors the storage layer's CHECK constraint exactly.
/// A body over this bound is rejected here with 413 (`PayloadTooLarge`,
/// matching `SwanAccountEmailXRPC.swift`'s `.contentTooLarge` mapping) before
/// it ever reaches the database, so the constraint itself is never the thing
/// that fails an oversized write.
public enum SwanActorPreferencesXRPC {
    public static let maximumPreferencesJSONBytes = 1_048_576
    /// Upstream Bluesky PDS checks `app.bsky.actor.{get,put}Preferences`
    /// against the configured AppView's `did#serviceId` (via `computeProxyTo`)
    /// because `app.bsky.authFullApp` declares `inheritAud: true` and static
    /// OAuth clients expand granular scopes against the AppView DID rather
    /// than each user's PDS DID.
    public static let defaultAppViewDID = "did:web:api.bsky.app"
    public static let defaultAppViewServiceFragment = "bsky_appview"
}

/// Narrow OAuth boundary for the two `app.bsky.actor` preferences routes.
/// Mirrors ``SwanAccountEmailResourceAuthorizing`` exactly: tests can
/// substitute an authorizer without constructing bearer tokens or DPoP
/// proofs, and production delegates to the same sender-constrained resource
/// authorizer used by every other protected route.
public protocol SwanActorPreferencesResourceAuthorizing: Sendable {
    func authorizeActorPreferences(
        request: Request,
        method: String,
        fixedPath: String,
        now: Date
    ) async throws -> AuthorizationContext

    func issueActorPreferencesNonce(now: Date) async -> String
}

extension SwanOAuthResourceAuthorizer: SwanActorPreferencesResourceAuthorizing {
    public func authorizeActorPreferences(
        request: Request,
        method: String,
        fixedPath: String,
        now: Date
    ) async throws -> AuthorizationContext {
        try await authorize(
            request: request,
            method: method,
            fixedPath: fixedPath,
            now: now
        )
    }

    public func issueActorPreferencesNonce(now: Date) async -> String {
        issueNonce(now: now)
    }
}

private enum ActorPreferencesXRPCFailure: Error {
    case invalidRequest
    case payloadTooLarge
    case unauthorized
    case nonce
    case unavailable
}

/// The bundled dependency capability for the two `app.bsky.actor`
/// preferences routes, in the same shape as
/// ``SwanAccountEmailXRPCServer``: `SwanHTTPServer` holds one optional
/// instance of this type and registers it conditionally during
/// `buildRouter()`, exactly like `accountEmailXRPC`. A `nil` capability at
/// the server means the routes simply do not exist, the same as every other
/// optional capability on `SwanHTTPServer`.
public struct SwanActorPreferencesXRPCServer: Sendable {
    let authorizer: any SwanActorPreferencesResourceAuthorizing
    let store: any ActorPreferencesStore
    let appViewDID: String
    let appViewServiceFragment: String
    let migrationLegacySessions: DurableLegacySessionService?

    public init(
        authorizer: any SwanActorPreferencesResourceAuthorizing,
        store: any ActorPreferencesStore,
        appViewDID: String = SwanActorPreferencesXRPC.defaultAppViewDID,
        appViewServiceFragment: String = SwanActorPreferencesXRPC.defaultAppViewServiceFragment,
        migrationLegacySessions: DurableLegacySessionService? = nil
    ) {
        self.authorizer = authorizer
        self.store = store
        self.appViewDID = appViewDID
        self.appViewServiceFragment = appViewServiceFragment
        self.migrationLegacySessions = migrationLegacySessions
    }

    /// Installs the routes using the process-wide production body admission
    /// policy. Exposed for focused standalone testing of this capability in
    /// isolation from `SwanHTTPServer`.
    public func register(on router: Router<SwanHTTPRequestContext>) {
        registerSwanActorPreferencesXRPC(
            on: router,
            authorizer: authorizer,
            store: store,
            appViewDID: appViewDID,
            appViewServiceFragment: appViewServiceFragment,
            migrationLegacySessions: migrationLegacySessions
        )
    }

    /// Installs the routes using the caller's shared body admission policy.
    /// `SwanHTTPServer.buildRouter()` calls this so every route in the
    /// process shares the same admission instance, exactly like
    /// `accountEmailXRPC?.register(on:requestBodyAdmission:)`.
    func register(
        on router: Router<SwanHTTPRequestContext>,
        requestBodyAdmission: SwanRequestBodyAdmissionConfiguration,
        migrationLegacySessions overrideMigrationSessions: DurableLegacySessionService? = nil
    ) {
        registerSwanActorPreferencesXRPC(
            on: router,
            authorizer: authorizer,
            store: store,
            appViewDID: appViewDID,
            appViewServiceFragment: appViewServiceFragment,
            requestBodyAdmission: requestBodyAdmission,
            migrationLegacySessions: overrideMigrationSessions ?? migrationLegacySessions
        )
    }
}

/// Installs `app.bsky.actor.getPreferences` and `app.bsky.actor.putPreferences`
/// on an already assembled router, using the process-wide production body
/// admission policy. Callers must invoke this before constructing the
/// Hummingbird `Application`; adding routes after application construction is
/// unsupported by Hummingbird.
public func registerSwanActorPreferencesXRPC(
    on router: Router<SwanHTTPRequestContext>,
    authorizer: any SwanActorPreferencesResourceAuthorizing,
    store: any ActorPreferencesStore,
    appViewDID: String = SwanActorPreferencesXRPC.defaultAppViewDID,
    appViewServiceFragment: String = SwanActorPreferencesXRPC.defaultAppViewServiceFragment,
    migrationLegacySessions: DurableLegacySessionService? = nil
) {
    registerSwanActorPreferencesXRPC(
        on: router,
        authorizer: authorizer,
        store: store,
        appViewDID: appViewDID,
        appViewServiceFragment: appViewServiceFragment,
        requestBodyAdmission: .init(
            admission: .processShared,
            policy: .productionDefault
        ),
        migrationLegacySessions: migrationLegacySessions
    )
}

func registerSwanActorPreferencesXRPC(
    on router: Router<SwanHTTPRequestContext>,
    authorizer: any SwanActorPreferencesResourceAuthorizing,
    store: any ActorPreferencesStore,
    appViewDID: String = SwanActorPreferencesXRPC.defaultAppViewDID,
    appViewServiceFragment: String = SwanActorPreferencesXRPC.defaultAppViewServiceFragment,
    requestBodyAdmission: SwanRequestBodyAdmissionConfiguration,
    migrationLegacySessions: DurableLegacySessionService? = nil
) {
    let getPath = RouterPath("/xrpc/\(AppBskyActorGetPreferences.typeIdentifier)")
    let putPath = RouterPath("/xrpc/\(AppBskyActorPutPreferences.typeIdentifier)")

    router.get(getPath) { request, context async -> Response in
        await handleGetActorPreferences(
            request,
            context: context,
            authorizer: authorizer,
            store: store,
            appViewDID: appViewDID,
            appViewServiceFragment: appViewServiceFragment,
            migrationLegacySessions: migrationLegacySessions
        )
    }
    router.post(putPath) { request, context async -> Response in
        await handlePutActorPreferences(
            request,
            context: context,
            authorizer: authorizer,
            store: store,
            appViewDID: appViewDID,
            appViewServiceFragment: appViewServiceFragment,
            requestBodyAdmission: requestBodyAdmission,
            migrationLegacySessions: migrationLegacySessions
        )
    }

    let allMethods: [HTTPRequest.Method] = [
        .get, .head, .post, .put, .patch, .delete, .options, .connect, .trace,
    ]
    for method in allMethods where method != .get {
        router.on(getPath, method: method) { _, _ -> Response in
            actorPreferencesError(.notFound, "EndpointUnavailable")
        }
    }
    for method in allMethods where method != .post {
        router.on(putPath, method: method) { _, _ -> Response in
            actorPreferencesError(.notFound, "EndpointUnavailable")
        }
    }
}

private func handleGetActorPreferences(
    _ request: Request,
    context: SwanHTTPRequestContext,
    authorizer: any SwanActorPreferencesResourceAuthorizing,
    store: any ActorPreferencesStore,
    appViewDID: String,
    appViewServiceFragment: String,
    migrationLegacySessions: DurableLegacySessionService?
) async -> Response {
    let lxm = AppBskyActorGetPreferences.typeIdentifier
    let path = "/xrpc/\(lxm)"
    let now = Date()
    var isOAuthDPoP = false
    do {
        guard request.uri.query?.isEmpty ?? true else {
            throw ActorPreferencesXRPCFailure.invalidRequest
        }
        let scopeAudience = try actorPreferencesScopeAudience(
            for: request,
            appViewDID: appViewDID,
            appViewServiceFragment: appViewServiceFragment
        )
        let authorized = try await authorizedActorPreferencesSubject(
            request,
            method: "GET",
            path: path,
            authorizer: authorizer,
            migrationLegacySessions: migrationLegacySessions,
            now: now
        )
        isOAuthDPoP = authorized.isOAuth
        try enforcingScope(
            route: path,
            logger: context.logger,
            denial: ActorPreferencesXRPCFailure.unauthorized
        ) {
            try authorized.principal.permissions.requireRPC(
                .init(
                    lxm: lxm,
                    aud: scopeAudience
                )
            )
        }
        let stored = try await store.actorPreferences(did: authorized.principal.subject)
        // An account that has never written preferences is not broken: it
        // must resolve to an empty array with 200, never 404.
        let body = stored ?? Data(#"{"preferences":[]}"#.utf8)
        let result = actorPreferencesJSON(.ok, body)
        guard isOAuthDPoP else { return result }
        return await SwanDPoPHeaders.attachNonceIfMissing(result) {
            await authorizer.issueActorPreferencesNonce(now: now)
        }
    } catch {
        let result = await actorPreferencesFailureResponse(
            for: error,
            authorizer: authorizer,
            now: now
        )
        guard isOAuthDPoP, result.status != .unauthorized else { return result }
        return await SwanDPoPHeaders.attachNonceIfMissing(result) {
            await authorizer.issueActorPreferencesNonce(now: now)
        }
    }
}

private func handlePutActorPreferences(
    _ request: Request,
    context: SwanHTTPRequestContext,
    authorizer: any SwanActorPreferencesResourceAuthorizing,
    store: any ActorPreferencesStore,
    appViewDID: String,
    appViewServiceFragment: String,
    requestBodyAdmission: SwanRequestBodyAdmissionConfiguration,
    migrationLegacySessions: DurableLegacySessionService?
) async -> Response {
    let lxm = AppBskyActorPutPreferences.typeIdentifier
    let path = "/xrpc/\(lxm)"
    let now = Date()
    var isOAuthDPoP = false
    do {
        guard request.uri.query?.isEmpty ?? true else {
            try await drainRejectedRequestBody(
                request,
                admission: requestBodyAdmission.admission,
                policy: requestBodyAdmission.policy,
                termination: context.jsonWriteBodyTermination
            )
            throw ActorPreferencesXRPCFailure.invalidRequest
        }
        let scopeAudience: String
        do {
            scopeAudience = try actorPreferencesScopeAudience(
                for: request,
                appViewDID: appViewDID,
                appViewServiceFragment: appViewServiceFragment
            )
        } catch {
            try await drainRejectedRequestBody(
                request,
                admission: requestBodyAdmission.admission,
                policy: requestBodyAdmission.policy,
                termination: context.jsonWriteBodyTermination
            )
            throw error
        }
        // Validate the body's shape before DPoP authorization, exactly like
        // the account-email routes: a malformed request must not consume the
        // proof's durable replay reservation.
        let json = try await collectValidatedActorPreferencesJSON(
            request,
            context: context,
            requestBodyAdmission: requestBodyAdmission
        )
        let authorized = try await authorizedActorPreferencesSubject(
            request,
            method: "POST",
            path: path,
            authorizer: authorizer,
            migrationLegacySessions: migrationLegacySessions,
            now: now
        )
        isOAuthDPoP = authorized.isOAuth
        try enforcingScope(
            route: path,
            logger: context.logger,
            denial: ActorPreferencesXRPCFailure.unauthorized
        ) {
            try authorized.principal.permissions.requireRPC(
                .init(
                    lxm: lxm,
                    aud: scopeAudience
                )
            )
        }
        // Always write under the authenticated subject. The request body
        // has no DID field at all in this lexicon, so there is nothing to
        // accidentally trust from the caller here.
        if authorized.isDeactivatedMigration {
            guard let migrationStore = store as? any InboundMigrationControlStore else {
                throw ActorPreferencesXRPCFailure.unavailable
            }
            try await migrationStore.setMigratingActorPreferences(did: authorized.principal.subject, json: json)
        } else {
            try await store.setActorPreferences(did: authorized.principal.subject, json: json)
        }
        let result = actorPreferencesSuccess()
        guard isOAuthDPoP else { return result }
        return await SwanDPoPHeaders.attachNonceIfMissing(result) {
            await authorizer.issueActorPreferencesNonce(now: now)
        }
    } catch {
        let result = await actorPreferencesFailureResponse(
            for: error,
            authorizer: authorizer,
            now: now
        )
        guard isOAuthDPoP, result.status != .unauthorized else { return result }
        return await SwanDPoPHeaders.attachNonceIfMissing(result) {
            await authorizer.issueActorPreferencesNonce(now: now)
        }
    }
}

private func actorPreferencesScopeAudience(
    for request: Request,
    appViewDID: String,
    appViewServiceFragment: String
) throws -> String {
    let configuredAudience = appViewDID.contains("#")
        ? appViewDID
        : "\(appViewDID)#\(appViewServiceFragment)"
    guard let name = HTTPField.Name("atproto-proxy") else {
        return configuredAudience
    }
    let values = request.headers[values: name]
    switch values.count {
    case 0:
        return configuredAudience
    case 1:
        let parts = values[0].split(separator: "#", omittingEmptySubsequences: false)
        guard parts.count == 2 else {
            throw ActorPreferencesXRPCFailure.invalidRequest
        }
        let did = String(parts[0])
        let fragment = String(parts[1])
        guard !did.isEmpty, !fragment.isEmpty,
              did.hasPrefix("did:"), did.utf8.count <= 2_048, fragment.utf8.count <= 512,
              did.utf8.allSatisfy({ $0 > 0x20 && $0 < 0x7F }),
              fragment.utf8.allSatisfy({ $0 > 0x20 && $0 < 0x7F })
        else {
            throw ActorPreferencesXRPCFailure.invalidRequest
        }
        let requestedAudience = "\(did)#\(fragment)"
        // Swan never proxies `app.bsky.actor.{get,put}Preferences` to a
        // third-party service (see `SwanXRPCProxyRouter.deniedMethods`):
        // serving local PDS preferences under an unrelated `atproto-proxy`
        // audience would both misroute the request and allow a token scoped
        // only to another service to reach Bluesky PDS preferences.
        guard requestedAudience == configuredAudience else {
            throw ActorPreferencesXRPCFailure.invalidRequest
        }
        return configuredAudience
    default:
        throw ActorPreferencesXRPCFailure.invalidRequest
    }
}

private func authorizedActorPreferencesSubject(
    _ request: Request,
    method: String,
    path: String,
    authorizer: any SwanActorPreferencesResourceAuthorizing,
    migrationLegacySessions: DurableLegacySessionService?,
    now: Date
) async throws -> (principal: AuthorizedPrincipal, isOAuth: Bool, isDeactivatedMigration: Bool) {
    if let migrationLegacySessions,
       let authHeader = request.headers[values: .authorization].first,
       request.headers[values: .authorization].count == 1 {
        let parts = authHeader.split(separator: " ", maxSplits: 1, omittingEmptySubsequences: false)
        if parts.count == 2, parts[0].lowercased() == "bearer", !parts[1].isEmpty {
            if let principal = try? await migrationLegacySessions.authorizeForMigration(
                accessJWT: String(parts[1]),
                requireFullAccess: false,
                now: now
            ) {
                guard principal.permissions.hasBaseATProtocolScope else {
                    throw ActorPreferencesXRPCFailure.unauthorized
                }
                return (
                    principal: AuthorizedPrincipal(
                        subject: principal.did,
                        permissions: principal.permissions
                    ),
                    isOAuth: false,
                    isDeactivatedMigration: principal.status == .deactivated
                )
            }
        }
    }
    let authorization: AuthorizationContext
    do {
        authorization = try await authorizer.authorizeActorPreferences(
            request: request,
            method: method,
            fixedPath: path,
            now: now
        )
    } catch let failure as SwanResourceAuthorizationFailure {
        switch failure {
        case .nonceChallengeRequired:
            throw ActorPreferencesXRPCFailure.nonce
        case .denied:
            throw ActorPreferencesXRPCFailure.unauthorized
        case .unavailable:
            throw ActorPreferencesXRPCFailure.unavailable
        }
    } catch {
        throw ActorPreferencesXRPCFailure.unavailable
    }
    // OPT-IN for legacy sessions (§D3). Preferences are the third and last
    // surface opened: the official client reads them on launch, and a 401 here
    // leaves it unable to finish signing in even though its token is valid.
    //
    // Reading one's OWN preferences is what the credential is for, and the
    // subject is taken from the authenticated context — never from the request
    // — so an admitted session can only reach its own row.
    //
    // Both `.accountOAuth` and `.accountLegacySession` (as well as the
    // migration legacy path above) return their parsed permissions so the
    // caller enforces `requireRPC` via `enforcingScope` immediately after this
    // single authorization call.
    let subject: String
    let permissions: SwanScopePermissions
    let isOAuth: Bool
    switch authorization {
    case let .accountOAuth(oauthSubject, oauthPermissions):
        subject = oauthSubject
        permissions = oauthPermissions
        isOAuth = true
    case let .accountLegacySession(legacySubject, legacyPermissions):
        subject = legacySubject
        permissions = legacyPermissions
        isOAuth = false
    default:
        throw ActorPreferencesXRPCFailure.unauthorized
    }
    guard permissions.hasBaseATProtocolScope else {
        throw ActorPreferencesXRPCFailure.unauthorized
    }
    return (
        principal: AuthorizedPrincipal(subject: subject, permissions: permissions),
        isOAuth: isOAuth,
        isDeactivatedMigration: false
    )
}

/// Collects the PUT body under the shared admission policy and validates
/// only its wire shape: valid JSON, no duplicate members, exactly the one
/// `preferences` key, and that key holding an array. The array's elements
/// are deliberately not typed-decoded here — this boundary stores an opaque
/// document, exactly like the reference PDS.
private func collectValidatedActorPreferencesJSON(
    _ request: Request,
    context: SwanHTTPRequestContext,
    requestBodyAdmission: SwanRequestBodyAdmissionConfiguration
) async throws -> Data {
    let buffer: SwanAdmittedRequestBody
    do {
        buffer = try await collectAdmittedRequestBody(
            request,
            mediaType: .json,
            admission: requestBodyAdmission.admission,
            policy: requestBodyAdmission.policy,
            maximumBytes: SwanActorPreferencesXRPC.maximumPreferencesJSONBytes,
            termination: context.jsonWriteBodyTermination
        )
    } catch let failure as SwanRequestBodyCollectionFailure {
        switch failure {
        case .invalidRequest:
            throw ActorPreferencesXRPCFailure.invalidRequest
        case .payloadTooLarge:
            throw ActorPreferencesXRPCFailure.payloadTooLarge
        case .unavailable:
            throw ActorPreferencesXRPCFailure.unavailable
        }
    } catch {
        throw ActorPreferencesXRPCFailure.invalidRequest
    }
    defer { withExtendedLifetime(buffer) {} }
    guard buffer.readableBytes > 0,
          let bytes = buffer.getBytes(
              at: buffer.readerIndex,
              length: buffer.readableBytes
          ) else {
        throw ActorPreferencesXRPCFailure.invalidRequest
    }
    let data = Data(bytes)
    do {
        try StrictJSON.validate(data)
        guard let object = try JSONSerialization.jsonObject(
            with: data,
            options: []
        ) as? [String: Any] else {
            throw ActorPreferencesXRPCFailure.invalidRequest
        }
        guard Set(object.keys) == ["preferences"],
              object["preferences"] is [Any] else {
            throw ActorPreferencesXRPCFailure.invalidRequest
        }
    } catch let failure as ActorPreferencesXRPCFailure {
        throw failure
    } catch {
        throw ActorPreferencesXRPCFailure.invalidRequest
    }
    return data
}

private func actorPreferencesFailureResponse(
    for error: any Error,
    authorizer: any SwanActorPreferencesResourceAuthorizing,
    now: Date
) async -> Response {
    if let failure = error as? ActorPreferencesXRPCFailure {
        switch failure {
        case .invalidRequest:
            return actorPreferencesError(.badRequest, "InvalidRequest")
        case .payloadTooLarge:
            return actorPreferencesError(.contentTooLarge, "PayloadTooLarge")
        case .unauthorized:
            return actorPreferencesError(.unauthorized, "Unauthorized")
        case .nonce:
            let nonce = await authorizer.issueActorPreferencesNonce(now: now)
            var headers: HTTPFields = [
                .contentType: "application/json",
                .cacheControl: "no-store",
                .wwwAuthenticate: #"DPoP error="use_dpop_nonce""#,
            ]
            headers[HTTPField.Name("DPoP-Nonce")!] = nonce
            return actorPreferencesError(
                .unauthorized,
                "use_dpop_nonce",
                headers: headers
            )
        case .unavailable:
            return actorPreferencesError(
                .serviceUnavailable,
                "temporarily_unavailable"
            )
        }
    }
    if let storageError = error as? AccountControlStoreError {
        if storageError == .invalidTransition {
            return actorPreferencesError(.unauthorized, "Unauthorized")
        }
        return actorPreferencesError(
            storageError == .unavailable
                ? .serviceUnavailable
                : .badRequest,
            storageError == .unavailable
                ? "temporarily_unavailable"
                : "InvalidRequest"
        )
    }
    return actorPreferencesError(
        .serviceUnavailable,
        "temporarily_unavailable"
    )
}

private func actorPreferencesSuccess() -> Response {
    Response(status: .ok, headers: [.cacheControl: "no-store"])
}

private func actorPreferencesJSON(
    _ status: HTTPResponse.Status,
    _ data: Data
) -> Response {
    Response(
        status: status,
        headers: [
            .contentType: "application/json",
            .cacheControl: "no-store",
        ],
        body: .init(byteBuffer: ByteBuffer(data: data))
    )
}

private func actorPreferencesError(
    _ status: HTTPResponse.Status,
    _ code: String,
    headers: HTTPFields? = nil
) -> Response {
    struct Body: Encodable {
        let error: String
    }
    let data = (try? SwanJSONEncoders.sortedKeys.encode(Body(error: code))) ?? Data("{}".utf8)
    return Response(
        status: status,
        headers: headers ?? [
            .contentType: "application/json",
            .cacheControl: "no-store",
        ],
        body: .init(byteBuffer: ByteBuffer(data: data))
    )
}
