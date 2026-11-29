import Crypto
import Foundation
import Hummingbird
import HTTPTypes
import NIOCore
import SwanAccounts
import SwanCore
import SwanOAuth
import SwanStorage

/// The bounded, opt-in browser authorization bridge for the profile's
/// localhost development client. It deliberately does not accept a client
/// metadata URL from a browser form: PAR has already validated the virtual
/// client and stored the complete DPoP/PKCE/redirect binding durably.
enum SwanLocalhostOAuthHTTP {
    static let maximumFormBytes = 16 * 1024
    static let maximumQueryBytes = 12 * 1024
    static let cookieName = "__Host-swan-oauth"
    static let sessionLifetime: TimeInterval = 10 * 60
}

private enum LocalhostOAuthRequestError: Error {
    case malformed
    case payloadTooLarge
}

private struct LocalhostAuthorizeQuery {
    let clientID: URL
    let requestURI: String
}

private struct LocalhostLoginForm {
    let csrf: String
    let handle: String
    let password: String
    let authFactorToken: String?
}

private struct LocalhostOAuthMFAForm {
    let csrf: String
    let handle: String
    let kind: AuthenticationFactorKind
    let factorID: String
    let code: String?
    let challenge: String?
    let clientDataJSON: String?
    let authenticatorData: String?
    let credentialID: String?
    let signature: String?

    func payload() throws -> Data {
        var value: [String: Any] = ["kind": kind.rawValue, "factorID": factorID]
        if let code { value["code"] = code }
        if let challenge { value["challenge"] = challenge }
        if let clientDataJSON { value["clientDataJSON"] = clientDataJSON }
        if let authenticatorData { value["authenticatorData"] = authenticatorData }
        if let credentialID { value["credentialID"] = credentialID }
        if let signature { value["signature"] = signature }
        return try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys])
    }
}

private func localhostOAuthAuthorizationContext(
    session: OAuthBrowserApprovalSession,
    binding: OAuthClientBinding
) throws -> AccountAuthorizationContext {
    try AccountAuthorizationContext(
        channel: .oauth,
        sessionID: session.csrfToken,
        csrfDigest: Data(SHA256.hash(data: Data(session.csrfToken.utf8))),
        clientID: binding.clientID,
        requestDigest: Data(SHA256.hash(data: Data(session.requestURI.utf8))),
        purpose: "oauthToken")
}

private enum LocalhostConsentDecision: String {
    case approve
    case deny
}

private struct LocalhostConsentForm {
    let csrf: String
    let decision: LocalhostConsentDecision
}

private enum LocalhostTokenGrant: String {
    case authorizationCode = "authorization_code"
    case refreshToken = "refresh_token"
}

private struct LocalhostTokenForm {
    let grant: LocalhostTokenGrant
    let clientID: URL
    let redirectURI: URL?
    let code: String?
    let verifier: String?
    let refreshToken: String?
    let scopes: Set<String>?
}

private struct LocalhostRevocationForm {
    let token: String
    let clientID: URL
    let requestedKind: OAuthOpaqueTokenKind?
}

private struct LocalhostTokenSuccess: Encodable {
    let accessToken: String
    let refreshToken: String
    let tokenType = "DPoP"
    let expiresIn: Int
    let scope: String
    let subject: String

    enum CodingKeys: String, CodingKey {
        case accessToken = "access_token"
        case refreshToken = "refresh_token"
        case tokenType = "token_type"
        case expiresIn = "expires_in"
        case scope
        case subject = "sub"
    }
}

private struct LocalhostOAuthError: Encodable {
    let error: String
}

private struct UntrustedLocalDPoPNonce: Decodable {
    let nonce: String
}

/// Register all local browser routes before `Application` construction. The
/// PAR endpoint is registered separately by `SwanHTTPServer` because its
/// strict DPoP form adapter is also useful in PAR-only mode.
func registerLocalhostOAuthEndpoints(
    on router: Router<BasicRequestContext>,
    configuration: SwanLocalhostOAuthConfiguration,
    runtime: SwanOAuthRuntime,
    loginClientIdentityPolicy: SwanLoginClientIdentityPolicy,
    requestBodyAdmission: SwanRequestBodyAdmissionConfiguration
) {
    router.get("/oauth/authorize") { request, _ async -> Response in
        await beginLocalhostAuthorization(
            request: request,
            configuration: configuration,
            runtime: runtime
        )
    }
    router.post("/oauth/authorize") { request, context async -> Response in
        await loginLocalhostAuthorization(
            request: request,
            context: context,
            configuration: configuration,
            runtime: runtime,
            loginClientIdentityPolicy: loginClientIdentityPolicy,
            requestBodyAdmission: requestBodyAdmission
        )
    }
    router.post("/oauth/authorize/mfa") { request, context async -> Response in
        await completeLocalhostAuthorizationMFA(
            request: request,
            context: context,
            configuration: configuration,
            runtime: runtime,
            requestBodyAdmission: requestBodyAdmission
        )
    }
    router.post("/oauth/authorize/consent") { request, context async -> Response in
        await consentLocalhostAuthorization(
            request: request,
            context: context,
            configuration: configuration,
            runtime: runtime,
            requestBodyAdmission: requestBodyAdmission
        )
    }
    router.post("/oauth/token") { request, context async -> Response in
        SwanDPoPHeaders.decorateAuthorizationServerResponse(
            await exchangeLocalhostToken(
                request: request,
                context: context,
                configuration: configuration,
                runtime: runtime,
                requestBodyAdmission: requestBodyAdmission
            ),
            request: request,
            runtime: runtime
        )
    }
    router.post("/oauth/revoke") { request, context async -> Response in
        SwanDPoPHeaders.decorateAuthorizationServerResponse(
            await revokeLocalhostToken(
                request: request,
                context: context,
                configuration: configuration,
                runtime: runtime,
                requestBodyAdmission: requestBodyAdmission
            ),
            request: request,
            runtime: runtime
        )
    }
}

private func beginLocalhostAuthorization(
    request: Request,
    configuration: SwanLocalhostOAuthConfiguration,
    runtime: SwanOAuthRuntime
) async -> Response {
    let query: LocalhostAuthorizeQuery
    do {
        query = try parseAuthorizeQuery(request)
        let metadata = try OAuthClientMetadata.localhostDevelopmentMetadata(clientID: query.clientID)
        guard metadata.isLocalhostDevelopmentClient,
              let pushed = try await runtime.tokenService.activePushedAuthorizationRequest(query.requestURI),
              pushed.binding.issuer == configuration.issuer.absoluteString,
              pushed.binding.clientID == query.clientID.absoluteString else {
            return localhostAuthorizationError(.badRequest)
        }
        let issued = try runtime.browserSessionService.issue(
            requestURI: query.requestURI,
            lifetime: SwanLocalhostOAuthHTTP.sessionLifetime
        )
        return localhostHTML(
            .ok,
            SwanBrowserPages.login(csrf: issued.session.csrfToken),
            setCookie: browserCookie(issued.value)
        )
    } catch {
        // Whether a high-entropy request URI was unknown, consumed, expired,
        // malformed, or database-backed state was unavailable is not a
        // browser-visible oracle.
        return localhostAuthorizationError(.badRequest)
    }
}

private func loginLocalhostAuthorization(
    request: Request,
    context: SwanHTTPRequestContext,
    configuration: SwanLocalhostOAuthConfiguration,
    runtime: SwanOAuthRuntime,
    loginClientIdentityPolicy: SwanLoginClientIdentityPolicy,
    requestBodyAdmission: SwanRequestBodyAdmissionConfiguration
) async -> Response {
    do {
        let form = try await parseLoginForm(
            request, context: context, requestBodyAdmission: requestBodyAdmission)
        let session = try browserSession(from: request, runtime: runtime)
        guard session.subject == nil,
              form.csrf == session.csrfToken,
              let pushed = try await runtime.tokenService.activePushedAuthorizationRequest(session.requestURI),
              pushed.binding.issuer == configuration.issuer.absoluteString else {
            return localhostAuthorizationError(.badRequest)
        }
        let clientIPAddress = try loginClientIdentityPolicy.clientIPAddress(
            directPeer: context.remoteAddress?.ipAddress,
            headers: request.headers
        )
        switch try await configuration.accounts.admitLogin(
            handle: form.handle,
            directPeer: clientIPAddress
        ) {
        case .rateLimited:
            return localhostAuthorizationError(.tooManyRequests)
        case .allowed:
            break
        }
        let authorizationContext = try localhostOAuthAuthorizationContext(
            session: session, binding: pushed.binding)
        let authenticated: AccountAuthenticationSuccess
        let outcome: AccountLoginAuthenticationOutcome
        if let grantDirectory = configuration.accounts as? any SwanAccountPortalAuthorizationGrantAccountDirectory {
            outcome = try await grantDirectory.authenticateForLogin(
                handle: form.handle,
                password: form.password,
                authFactorToken: form.authFactorToken,
                authorizationContext: authorizationContext,
                now: Date())
        } else {
            outcome = try await configuration.accounts.authenticateForLogin(
                handle: form.handle,
                password: form.password,
                authFactorToken: form.authFactorToken,
                authFactorSessionID: session.csrfToken)
        }
        switch outcome {
        case let .authenticated(passwordProof) where passwordProof.requiresFactor:
            guard let mfa = configuration.mfaService else {
                return localhostAuthorizationError(.unauthorized)
            }
            let challenge = try await mfa.beginOAuthFactor(
                accountDID: passwordProof.account.did,
                sessionID: session.csrfToken,
                context: authorizationContext,
                factorID: nil,
                now: Date()
            )
            let nonce = localhostCSPNonce()
            return localhostHTML(
                .ok,
                oauthMFAChallengePage(
                    csrf: session.csrfToken,
                    handle: form.handle,
                    factor: challenge,
                    nonce: nonce
                ),
                cspNonce: nonce
            )
        case .rejected:
            // Never retry Argon2 for an already-rejected browser request. The
            // canonical directory owns the single admitted password phase;
            // this branch must not become a password oracle or an alternate
            // MFA admission path.
            return localhostAuthorizationError(.unauthorized)
        case let .authenticated(success):
            authenticated = success
        }
        let issued = try runtime.browserSessionService.issue(
            requestURI: session.requestURI,
            subject: authenticated.account.did,
            subjectUpdatedAt: authenticated.account.updatedAt,
            authorizationGrantDigest: authenticated.authorizationGrantDigest,
            csrfToken: session.csrfToken,
            lifetime: session.expiresAt.timeIntervalSinceNow
        )
        let spaceTitles = try await OAuthLexiconScopeResolution.resolveSpaceTitles(
            pushed.binding.scopes, resolver: runtime.lexiconResolver)
        return localhostHTML(
            .ok,
            SwanBrowserPages.consent(
                csrf: issued.session.csrfToken,
                subject: authenticated.account.did,
                clientID: pushed.binding.clientID,
                scopes: pushed.binding.scopes,
                spaceTitles: spaceTitles
            ),
            setCookie: browserCookie(issued.value)
        )
    } catch is AccountLoginAdmissionError {
        return localhostAuthorizationError(.serviceUnavailable)
    } catch is AccountLoginAuthenticationError {
        return localhostAuthorizationError(.serviceUnavailable)
    } catch is SwanLoginClientIdentityError {
        return localhostAuthorizationError(.serviceUnavailable)
    } catch let failure as SwanRequestBodyCollectionFailure {
        return localhostAuthorizationError(
            failure == .unavailable ? .serviceUnavailable : .badRequest
        )
    } catch {
        return localhostAuthorizationError(.badRequest)
    }
}

private func completeLocalhostAuthorizationMFA(
    request: Request,
    context: SwanHTTPRequestContext,
    configuration: SwanLocalhostOAuthConfiguration,
    runtime: SwanOAuthRuntime,
    requestBodyAdmission: SwanRequestBodyAdmissionConfiguration
) async -> Response {
    do {
        guard let mfa = configuration.mfaService else { return localhostAuthorizationError(.unauthorized) }
        let form = try await parseOAuthMFAForm(request, context: context, requestBodyAdmission: requestBodyAdmission)
        let session = try browserSession(from: request, runtime: runtime)
        guard session.subject == nil,
              form.csrf == session.csrfToken,
              let pushed = try await runtime.tokenService.activePushedAuthorizationRequest(session.requestURI),
              pushed.binding.issuer == configuration.issuer.absoluteString,
              let account = try await configuration.accounts.resolve(handle: form.handle),
              account.status.authorizesAccount else {
            return localhostAuthorizationError(.badRequest)
        }
        let authorizationContext = try localhostOAuthAuthorizationContext(
            session: session, binding: pushed.binding)
        let proof = try await mfa.verifyOAuthFactor(
            accountDID: account.did,
            sessionID: session.csrfToken,
            context: authorizationContext,
            payload: try form.payload(),
            now: Date()
        )
        guard let token = proof.factorToken else { return localhostAuthorizationError(.unauthorized) }
        guard let grantDirectory = configuration.accounts as? any SwanAccountPortalAuthorizationGrantAccountDirectory else {
            return localhostAuthorizationError(.serviceUnavailable)
        }
        let authenticated: AccountAuthenticationSuccess
        switch try await grantDirectory.authenticateFactorForLogin(
            accountDID: account.did,
            authFactorToken: token,
            authorizationContext: authorizationContext,
            now: Date()) {
        case .rejected: return localhostAuthorizationError(.unauthorized)
        case let .authenticated(value): authenticated = value
        }
        guard authenticated.account.did == account.did else { return localhostAuthorizationError(.unauthorized) }
        let issued = try runtime.browserSessionService.issue(
            requestURI: session.requestURI,
            subject: authenticated.account.did,
            subjectUpdatedAt: authenticated.account.updatedAt,
            authorizationGrantDigest: authenticated.authorizationGrantDigest,
            csrfToken: session.csrfToken,
            lifetime: session.expiresAt.timeIntervalSinceNow
        )
        let spaceTitles = try await OAuthLexiconScopeResolution.resolveSpaceTitles(
            pushed.binding.scopes, resolver: runtime.lexiconResolver)
        return localhostHTML(
            .ok,
            SwanBrowserPages.consent(
                csrf: issued.session.csrfToken,
                subject: authenticated.account.did,
                clientID: pushed.binding.clientID,
                scopes: pushed.binding.scopes,
                spaceTitles: spaceTitles
            ),
            setCookie: browserCookie(issued.value)
        )
    } catch is SwanRequestBodyCollectionFailure {
        return localhostAuthorizationError(.badRequest)
    } catch is AccountLoginAuthenticationError {
        return localhostAuthorizationError(.serviceUnavailable)
    } catch {
        return localhostAuthorizationError(.unauthorized)
    }
}

private func consentLocalhostAuthorization(
    request: Request,
    context: SwanHTTPRequestContext,
    configuration: SwanLocalhostOAuthConfiguration,
    runtime: SwanOAuthRuntime,
    requestBodyAdmission: SwanRequestBodyAdmissionConfiguration
) async -> Response {
    let fallback: Response = localhostAuthorizationError(.badRequest, clearCookie: true)
    do {
        let form = try await parseConsentForm(
            request, context: context, requestBodyAdmission: requestBodyAdmission)
        let session = try browserSession(from: request, runtime: runtime)
        guard let subject = session.subject,
              let subjectRevision = session.subjectRevisionMicroseconds,
              form.csrf == session.csrfToken,
              let account = try await configuration.accounts.account(did: subject),
              account.status.authorizesAccount,
              OAuthBrowserSessionService.subjectRevisionMicroseconds(
                  for: account.updatedAt
              ) == subjectRevision,
              let pushed = try await runtime.tokenService.activePushedAuthorizationRequest(session.requestURI),
              pushed.binding.issuer == configuration.issuer.absoluteString else {
            return fallback
        }

        // Consume immediately before emitting a redirect. A transient failure
        // before this point does not consume the PAR; a response race after it
        // cannot mint a second code because the store compares this exact
        // durable binding atomically.
        let consumed = try await runtime.tokenService.consumePushedAuthorizationRequest(
            session.requestURI,
            binding: pushed.binding
        )
        let authorizationContext = try localhostOAuthAuthorizationContext(
            session: session, binding: consumed.binding)
        let destination: URL
        switch form.decision {
        case .approve:
            guard let authorizationGrantDigest = session.authorizationGrantDigest else {
                return fallback
            }
            let code = try await runtime.tokenService.issueAuthorizationCode(
                subject: account.did,
                binding: consumed.binding,
                codeChallengeS256: consumed.codeChallengeS256,
                activeSubjectRevisionMicroseconds: subjectRevision,
                authorizationGrantDigest: authorizationGrantDigest,
                authorizationContext: authorizationContext
            )
            destination = try authorizationRedirect(
                base: consumed.binding.redirectURI,
                parameters: [
                    ("code", code), ("state", consumed.state),
                    ("iss", configuration.issuer.absoluteString),
                ]
            )
        case .deny:
            destination = try authorizationRedirect(
                base: consumed.binding.redirectURI,
                parameters: [
                    ("error", "access_denied"), ("state", consumed.state),
                    ("iss", configuration.issuer.absoluteString),
                ]
            )
        }
        return localhostRedirect(destination, clearCookie: true)
    } catch let failure as SwanRequestBodyCollectionFailure {
        return failure == .unavailable
            ? localhostAuthorizationError(.serviceUnavailable, clearCookie: true)
            : fallback
    } catch {
        return fallback
    }
}

private func exchangeLocalhostToken(
    request: Request,
    context: SwanHTTPRequestContext,
    configuration: SwanLocalhostOAuthConfiguration,
    runtime: SwanOAuthRuntime,
    requestBodyAdmission: SwanRequestBodyAdmissionConfiguration
) async -> Response {
    let form: LocalhostTokenForm
    do {
        form = try await parseTokenForm(
            request, context: context, requestBodyAdmission: requestBodyAdmission)
    } catch let failure as SwanRequestBodyCollectionFailure {
        return localhostBodyFailure(failure)
    } catch let error as LocalhostOAuthRequestError {
        return switch error {
        case .payloadTooLarge: localhostTokenError(.contentTooLarge)
        case .malformed: localhostTokenError(.badRequest)
        }
    } catch {
        return localhostTokenError(.badRequest)
    }

    guard let proof = localDPoPProof(from: request.headers),
          let nonce = localUntrustedDPoPNonce(from: proof) else {
        return localhostTokenNonceChallenge(runtime: runtime)
    }
    let dpopProof: OAuthValidatedDPoPProof
    do {
        let validator = try OAuthDPoPProofValidator(runtime: runtime)
        dpopProof = try await validator.validate(
            proof,
            request: OAuthDPoPRequest(
                method: "POST",
                target: configuration.issuer.appending(path: "oauth/token"),
                serverNonce: nonce
            )
        )
    } catch let error as SwanError {
        if case .unavailable = error {
            return localhostTokenError(.serviceUnavailable, error: "temporarily_unavailable")
        }
        return localhostTokenNonceChallenge(runtime: runtime)
    } catch {
        return localhostTokenNonceChallenge(runtime: runtime)
    }

    do {
        let issued: OAuthTokenGrantResult
        switch form.grant {
        case .authorizationCode:
            guard let code = form.code, let verifier = form.verifier, let redirectURI = form.redirectURI else {
                return localhostTokenError(.badRequest)
            }
            let metadata = try OAuthClientMetadata.localhostDevelopmentMetadata(clientID: form.clientID)
            issued = try await runtime.tokenService.redeemAuthorizationCodeForClient(
                code,
                verifier: verifier,
                redirectURI: redirectURI,
                authorizationServerIssuer: configuration.issuer.absoluteString,
                client: OAuthResolvedClientMetadata(metadata: metadata, keySet: nil),
                dpopProof: dpopProof,
                clientAssertion: nil
            )
        case .refreshToken:
            guard let refreshToken = form.refreshToken else { return localhostTokenError(.badRequest) }
            let pair = try await runtime.tokenService.redeemLocalhostPublicRefresh(
                refreshToken,
                clientID: form.clientID,
                dpopProof: dpopProof,
                requestedScopes: form.scopes
            )
            let grant = try await runtime.tokenService.validateAccess(
                pair.accessToken,
                proof: dpopProof
            )
            issued = OAuthTokenGrantResult(
                accessToken: pair.accessToken,
                accessExpiresAt: pair.accessExpiresAt,
                scopes: grant.scopes,
                subject: grant.subject,
                refreshToken: pair.refreshToken,
                scopesRequested: grant.scopesRequested
            )
        }
        let expiresIn = max(0, Int(issued.accessExpiresAt.timeIntervalSinceNow.rounded(.down)))
        return localhostTokenJSON(
            .ok,
            LocalhostTokenSuccess(
                accessToken: issued.accessToken,
                refreshToken: issued.refreshToken ?? "",
                expiresIn: expiresIn,
                scope: issued.scopes.sorted().joined(separator: " "),
                subject: issued.subject
            )
        )
    } catch let error as SwanError {
        if case .unavailable = error {
            return localhostTokenError(.serviceUnavailable, error: "temporarily_unavailable")
        }
        // Code/PAR/family existence, PKCE, DPoP JKT, client binding, expiry,
        // and refresh reuse share this response. In particular a reused
        // refresh may revoke its family durably without advertising that fact.
        return localhostTokenError(.badRequest, error: "invalid_grant")
    } catch {
        return localhostTokenError(.serviceUnavailable, error: "temporarily_unavailable")
    }
}

private func revokeLocalhostToken(
    request: Request,
    context: SwanHTTPRequestContext,
    configuration: SwanLocalhostOAuthConfiguration,
    runtime: SwanOAuthRuntime,
    requestBodyAdmission: SwanRequestBodyAdmissionConfiguration
) async -> Response {
    let form: LocalhostRevocationForm
    do {
        form = try await parseRevocationForm(
            request, context: context, requestBodyAdmission: requestBodyAdmission)
    } catch let failure as SwanRequestBodyCollectionFailure {
        return localhostBodyFailure(failure)
    } catch let error as LocalhostOAuthRequestError {
        return switch error {
        case .payloadTooLarge: localhostTokenError(.contentTooLarge)
        case .malformed: localhostTokenError(.badRequest)
        }
    } catch {
        return localhostTokenError(.badRequest)
    }
    guard let proof = localDPoPProof(from: request.headers),
          let nonce = localUntrustedDPoPNonce(from: proof) else {
        return localhostTokenNonceChallenge(runtime: runtime)
    }
    let dpopProof: OAuthValidatedDPoPProof
    do {
        let validator = try OAuthDPoPProofValidator(runtime: runtime)
        dpopProof = try await validator.validate(
            proof,
            request: OAuthDPoPRequest(
                method: "POST",
                target: configuration.issuer.appending(path: "oauth/revoke"),
                serverNonce: nonce
            )
        )
    } catch let error as SwanError {
        if case .unavailable = error {
            return localhostTokenError(.serviceUnavailable, error: "temporarily_unavailable")
        }
        return localhostTokenNonceChallenge(runtime: runtime)
    } catch {
        return localhostTokenNonceChallenge(runtime: runtime)
    }

    do {
        let kinds: [OAuthOpaqueTokenKind]
        if let requestedKind = form.requestedKind {
            kinds = [requestedKind]
        } else {
            // A high-entropy opaque token can only be in one table. Check the
            // refresh table first because a successful match allows whole
            // family revocation without inspecting any access-token value.
            kinds = [.refreshToken, .accessToken]
        }
        for kind in kinds {
            if try await runtime.tokenService.revokeLocalhostPublicToken(
                form.token,
                kind: kind,
                clientID: form.clientID,
                dpopProof: dpopProof
            ) {
                break
            }
        }
        // RFC 7009 deliberately returns 200 whether a token existed, was
        // expired, belonged to another client, or was already revoked.
        return Response(status: .ok, headers: [.cacheControl: "no-store"])
    } catch let error as SwanError {
        if case .unavailable = error {
            return localhostTokenError(.serviceUnavailable, error: "temporarily_unavailable")
        }
        return Response(status: .ok, headers: [.cacheControl: "no-store"])
    } catch {
        return localhostTokenError(.serviceUnavailable, error: "temporarily_unavailable")
    }
}

private func parseAuthorizeQuery(_ request: Request) throws -> LocalhostAuthorizeQuery {
    guard let query = request.uri.query,
          !query.isEmpty, query.utf8.count <= SwanLocalhostOAuthHTTP.maximumQueryBytes else {
        throw LocalhostOAuthRequestError.malformed
    }
    let fields = try strictURLEncodedFields(
        Array(query.utf8),
        maximumBytes: SwanLocalhostOAuthHTTP.maximumQueryBytes
    )
    guard Set(fields.keys) == ["client_id", "request_uri"],
          let clientIDText = fields["client_id"],
          let requestURI = fields["request_uri"],
          clientIDText.utf8.count <= 4_096,
          requestURI.utf8.count <= 256,
          let clientID = URL(string: clientIDText),
          clientID.absoluteString == clientIDText else {
        throw LocalhostOAuthRequestError.malformed
    }
    return LocalhostAuthorizeQuery(clientID: clientID, requestURI: requestURI)
}

private func parseLoginForm(
    _ request: Request,
    context: SwanHTTPRequestContext,
    requestBodyAdmission: SwanRequestBodyAdmissionConfiguration
) async throws -> LocalhostLoginForm {
    let fields = try await strictForm(
        request, context: context, requestBodyAdmission: requestBodyAdmission)
    guard Set(fields.keys) == ["csrf", "handle", "password"]
            || Set(fields.keys) == ["csrf", "handle", "password", "authFactorToken"],
          let csrf = fields["csrf"], let handle = fields["handle"], let password = fields["password"],
          validBrowserOpaqueValue(csrf),
          !handle.isEmpty, handle.utf8.count <= 253,
          !password.isEmpty, password.utf8.count <= 1_024,
          !password.utf8.contains(0) else {
        throw LocalhostOAuthRequestError.malformed
    }
    let authFactorToken = fields["authFactorToken"]
    if let authFactorToken, !validOpaqueToken(authFactorToken) {
        throw LocalhostOAuthRequestError.malformed
    }
    return LocalhostLoginForm(csrf: csrf, handle: handle, password: password, authFactorToken: authFactorToken)
}

private func parseOAuthMFAForm(
    _ request: Request,
    context: SwanHTTPRequestContext,
    requestBodyAdmission: SwanRequestBodyAdmissionConfiguration
) async throws -> LocalhostOAuthMFAForm {
    let fields = try await strictForm(request, context: context, requestBodyAdmission: requestBodyAdmission)
    // Accept a legacy cached password field but never use it in phase two;
    // the durable password-admitted phase is the only authority here.
    let allowed = Set(["csrf", "handle", "password", "kind", "factorID", "code", "challenge", "clientDataJSON", "authenticatorData", "credentialID", "signature"])
    guard Set(fields.keys).isSubset(of: allowed),
          let csrf = fields["csrf"], validBrowserOpaqueValue(csrf),
          let handle = fields["handle"], !handle.isEmpty, handle.utf8.count <= 253,
          let kindText = fields["kind"], let kind = AuthenticationFactorKind(rawValue: kindText),
          let factorID = fields["factorID"], !factorID.isEmpty, factorID.utf8.count <= 128 else {
        throw LocalhostOAuthRequestError.malformed
    }
    guard fields.values.allSatisfy({ $0.utf8.count <= 16 * 1024 && !$0.utf8.contains(0) }) else {
        throw LocalhostOAuthRequestError.malformed
    }
    return LocalhostOAuthMFAForm(
        csrf: csrf, handle: handle, kind: kind, factorID: factorID,
        code: fields["code"], challenge: fields["challenge"], clientDataJSON: fields["clientDataJSON"],
        authenticatorData: fields["authenticatorData"], credentialID: fields["credentialID"], signature: fields["signature"]
    )
}

private func parseConsentForm(
    _ request: Request,
    context: SwanHTTPRequestContext,
    requestBodyAdmission: SwanRequestBodyAdmissionConfiguration
) async throws -> LocalhostConsentForm {
    let fields = try await strictForm(
        request, context: context, requestBodyAdmission: requestBodyAdmission)
    guard Set(fields.keys) == ["csrf", "decision"],
          let csrf = fields["csrf"], let decisionText = fields["decision"],
          validBrowserOpaqueValue(csrf), let decision = LocalhostConsentDecision(rawValue: decisionText) else {
        throw LocalhostOAuthRequestError.malformed
    }
    return LocalhostConsentForm(csrf: csrf, decision: decision)
}

private func parseTokenForm(
    _ request: Request,
    context: SwanHTTPRequestContext,
    requestBodyAdmission: SwanRequestBodyAdmissionConfiguration
) async throws -> LocalhostTokenForm {
    let fields = try await strictForm(
        request, context: context, requestBodyAdmission: requestBodyAdmission)
    guard let grant = fields["grant_type"].flatMap(LocalhostTokenGrant.init(rawValue:)),
          let clientIDText = fields["client_id"],
          clientIDText.utf8.count <= 4_096,
          let clientID = URL(string: clientIDText), clientID.absoluteString == clientIDText else {
        throw LocalhostOAuthRequestError.malformed
    }
    _ = try OAuthClientMetadata.localhostDevelopmentMetadata(clientID: clientID)
    switch grant {
    case .authorizationCode:
        guard Set(fields.keys) == ["grant_type", "client_id", "redirect_uri", "code", "code_verifier"],
              let redirectText = fields["redirect_uri"], let code = fields["code"], let verifier = fields["code_verifier"],
              let redirectURI = URL(string: redirectText), redirectURI.absoluteString == redirectText,
              validOpaqueToken(code), validPKCEVerifier(verifier) else {
            throw LocalhostOAuthRequestError.malformed
        }
        let metadata = try OAuthClientMetadata.localhostDevelopmentMetadata(clientID: clientID)
        guard metadata.matchesRedirectURI(redirectURI) else { throw LocalhostOAuthRequestError.malformed }
        return LocalhostTokenForm(
            grant: grant, clientID: clientID, redirectURI: redirectURI,
            code: code, verifier: verifier, refreshToken: nil, scopes: nil
        )
    case .refreshToken:
        guard Set(fields.keys) == ["grant_type", "client_id", "refresh_token"] ||
                Set(fields.keys) == ["grant_type", "client_id", "refresh_token", "scope"],
              let refreshToken = fields["refresh_token"], validOpaqueToken(refreshToken) else {
            throw LocalhostOAuthRequestError.malformed
        }
        return LocalhostTokenForm(
            grant: grant, clientID: clientID, redirectURI: nil,
            code: nil, verifier: nil, refreshToken: refreshToken,
            scopes: try OAuthClientMetadata.localhostRequestedScopes(fields["scope"])
        )
    }
}

private func parseRevocationForm(
    _ request: Request,
    context: SwanHTTPRequestContext,
    requestBodyAdmission: SwanRequestBodyAdmissionConfiguration
) async throws -> LocalhostRevocationForm {
    let fields = try await strictForm(
        request, context: context, requestBodyAdmission: requestBodyAdmission)
    guard Set(fields.keys) == ["token", "client_id"] || Set(fields.keys) == ["token", "client_id", "token_type_hint"],
          let token = fields["token"], validOpaqueToken(token),
          let clientIDText = fields["client_id"], clientIDText.utf8.count <= 4_096,
          let clientID = URL(string: clientIDText), clientID.absoluteString == clientIDText else {
        throw LocalhostOAuthRequestError.malformed
    }
    _ = try OAuthClientMetadata.localhostDevelopmentMetadata(clientID: clientID)
    let kind: OAuthOpaqueTokenKind?
    switch fields["token_type_hint"] {
    case nil: kind = nil
    case "access_token": kind = .accessToken
    case "refresh_token": kind = .refreshToken
    default: throw LocalhostOAuthRequestError.malformed
    }
    return LocalhostRevocationForm(token: token, clientID: clientID, requestedKind: kind)
}

private func strictForm(
    _ request: Request,
    context: SwanHTTPRequestContext,
    requestBodyAdmission: SwanRequestBodyAdmissionConfiguration
) async throws -> [String: String] {
    let body = try await collectAdmittedRequestBody(
        request,
        mediaType: .formURLEncoded,
        admission: requestBodyAdmission.admission,
        policy: requestBodyAdmission.policy,
        maximumBytes: SwanLocalhostOAuthHTTP.maximumFormBytes,
        termination: context.jsonWriteBodyTermination
    )
    defer { withExtendedLifetime(body) {} }
    guard body.readableBytes > 0,
          let bytes = body.getBytes(at: body.readerIndex, length: body.readableBytes) else {
        throw LocalhostOAuthRequestError.malformed
    }
    return try strictURLEncodedFields(bytes, maximumBytes: SwanLocalhostOAuthHTTP.maximumFormBytes)
}

private func isFormContentType(_ headers: HTTPFields) -> Bool {
    let values = headers[values: .contentType]
    guard values.count == 1 else { return false }
    let pieces = values[0].split(separator: ";", omittingEmptySubsequences: false)
        .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
    guard pieces.first?.lowercased() == "application/x-www-form-urlencoded" else { return false }
    return pieces.count == 1 || (pieces.count == 2 && pieces[1].lowercased() == "charset=utf-8")
}

private func strictURLEncodedFields(_ bytes: [UInt8], maximumBytes: Int) throws -> [String: String] {
    guard !bytes.isEmpty, bytes.count <= maximumBytes else { throw LocalhostOAuthRequestError.malformed }
    var values: [String: String] = [:]
    var start = 0
    for index in 0 ... bytes.count {
        if index == bytes.count || bytes[index] == UInt8(ascii: "&") {
            guard index > start else { throw LocalhostOAuthRequestError.malformed }
            let component = bytes[start ..< index]
            guard let separator = component.firstIndex(of: UInt8(ascii: "=")), separator != component.startIndex else {
                throw LocalhostOAuthRequestError.malformed
            }
            let key = try strictURLDecode(component[..<separator])
            let value = try strictURLDecode(component[component.index(after: separator)...])
            guard values[key] == nil else { throw LocalhostOAuthRequestError.malformed }
            values[key] = value
            start = index + 1
        }
    }
    return values
}

private func strictURLDecode(_ encoded: some Collection<UInt8>) throws -> String {
    var output: [UInt8] = []
    output.reserveCapacity(encoded.count)
    var iterator = encoded.makeIterator()
    while let byte = iterator.next() {
        switch byte {
        case UInt8(ascii: "+"):
            output.append(UInt8(ascii: " "))
        case UInt8(ascii: "%"):
            guard let high = iterator.next(), let low = iterator.next(),
                  let highNibble = localHexNibble(high), let lowNibble = localHexNibble(low) else {
                throw LocalhostOAuthRequestError.malformed
            }
            output.append(highNibble << 4 | lowNibble)
        case 0 ... 31, 127:
            throw LocalhostOAuthRequestError.malformed
        default:
            output.append(byte)
        }
    }
    guard let string = String(bytes: output, encoding: .utf8), !string.utf8.contains(0) else {
        throw LocalhostOAuthRequestError.malformed
    }
    return string
}

private func localHexNibble(_ byte: UInt8) -> UInt8? {
    switch byte {
    case UInt8(ascii: "0") ... UInt8(ascii: "9"): byte - UInt8(ascii: "0")
    case UInt8(ascii: "A") ... UInt8(ascii: "F"): byte - UInt8(ascii: "A") + 10
    case UInt8(ascii: "a") ... UInt8(ascii: "f"): byte - UInt8(ascii: "a") + 10
    default: nil
    }
}

private func browserSession(from request: Request, runtime: SwanOAuthRuntime) throws -> OAuthBrowserApprovalSession {
    let cookieValues = request.headers[values: .cookie]
    guard cookieValues.count == 1,
          let value = singleCookie(named: SwanLocalhostOAuthHTTP.cookieName, header: cookieValues[0]) else {
        throw LocalhostOAuthRequestError.malformed
    }
    return try runtime.browserSessionService.verify(value)
}

private func singleCookie(named name: String, header: String) -> String? {
    var result: String?
    for piece in header.split(separator: ";", omittingEmptySubsequences: false) {
        let trimmed = piece.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let separator = trimmed.firstIndex(of: "=") else { return nil }
        let key = String(trimmed[..<separator])
        let value = String(trimmed[trimmed.index(after: separator)...])
        guard !key.isEmpty, !value.isEmpty else { return nil }
        if key == name {
            guard result == nil, value.utf8.count <= 8 * 1024 else { return nil }
            result = value
        }
    }
    return result
}

private func authorizationRedirect(base: String, parameters: [(String, String)]) throws -> URL {
    guard var components = URLComponents(string: base),
          components.scheme?.lowercased() == "http",
          let host = components.host?.trimmingCharacters(in: CharacterSet(charactersIn: "[]")),
          ["127.0.0.1", "::1"].contains(host),
          components.user == nil, components.password == nil,
          components.fragment == nil,
          !components.percentEncodedPath.isEmpty else {
        throw LocalhostOAuthRequestError.malformed
    }
    let existing = components.queryItems ?? []
    guard !existing.contains(where: { ["code", "state", "error"].contains($0.name) }) else {
        throw LocalhostOAuthRequestError.malformed
    }
    components.queryItems = existing + parameters.map(URLQueryItem.init)
    guard let url = components.url, url.absoluteString.utf8.count <= 8 * 1024 else {
        throw LocalhostOAuthRequestError.malformed
    }
    return url
}

private func browserCookie(_ value: String) -> String {
    "\(SwanLocalhostOAuthHTTP.cookieName)=\(value); Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=600"
}

private func expiredBrowserCookie() -> String {
    "\(SwanLocalhostOAuthHTTP.cookieName)=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0"
}

private func validBrowserOpaqueValue(_ value: String) -> Bool {
    value.utf8.count == 43 && value.utf8.allSatisfy { byte in
        (65 ... 90).contains(byte) || (97 ... 122).contains(byte) ||
            (48 ... 57).contains(byte) || byte == 45 || byte == 95
    }
}

private func validOpaqueToken(_ value: String) -> Bool {
    validBrowserOpaqueValue(value)
}

private func validPKCEVerifier(_ value: String) -> Bool {
    guard (43 ... 128).contains(value.utf8.count) else { return false }
    return value.utf8.allSatisfy { byte in
        (65 ... 90).contains(byte) || (97 ... 122).contains(byte) ||
            (48 ... 57).contains(byte) || [45, 46, 95, 126].contains(byte)
    }
}

private func localDPoPProof(from headers: HTTPFields) -> String? {
    let values = headers[values: HTTPField.Name("DPoP")!]
    guard values.count == 1, !values[0].isEmpty,
          values[0].utf8.count <= 32_768, !values[0].utf8.contains(0) else {
        return nil
    }
    return values[0]
}

private func localUntrustedDPoPNonce(from proof: String) -> String? {
    let parts = proof.split(separator: ".", omittingEmptySubsequences: false)
    guard parts.count == 3,
          let payload = try? OAuthBase64URL.decode(String(parts[1]), maxBytes: 16_384),
          let claims = try? JSONDecoder().decode(UntrustedLocalDPoPNonce.self, from: payload),
          !claims.nonce.isEmpty, claims.nonce.utf8.count <= 4_096,
          !claims.nonce.utf8.contains(0) else {
        return nil
    }
    return claims.nonce
}

private func oauthMFAChallengePage(csrf: String, handle: String, factor: SwanAccountPortalMutation, nonce: String) -> String {
    let factorID = factor.factorID ?? ""
    let challenge = factor.challenge ?? ""
    let kind = factor.factorKind ?? (factor.challenge == nil ? .totp : .passkey)
    let proof: String
    switch kind {
    case .passkey:
        // The inline script carries the same per-response nonce the CSP
        // `script-src 'nonce-…'` allows, so the ceremony executes under the
        // strict policy instead of being blocked by `default-src 'none'`.
        proof = "<input type=\"hidden\" name=\"challenge\" id=\"swan-challenge\" value=\"\(SwanBrowserPages.escape(challenge))\"><input type=\"hidden\" name=\"clientDataJSON\" id=\"swan-client-data\"><input type=\"hidden\" name=\"authenticatorData\" id=\"swan-auth-data\"><input type=\"hidden\" name=\"credentialID\" id=\"swan-credential\"><input type=\"hidden\" name=\"signature\" id=\"swan-signature\"><script nonce=\"\(SwanBrowserPages.escape(nonce))\">(async()=>{const f=document.forms[0],b=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/').padEnd(Math.ceil(s.length/4)*4,'=')),c=>c.charCodeAt(0)),e=a=>{let s='';new Uint8Array(a).forEach(c=>s+=String.fromCharCode(c));return btoa(s).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'')};try{const c=await navigator.credentials.get({publicKey:{challenge:b(document.getElementById('swan-challenge').value),rp:{id:location.hostname},user:{id:b('swan-user'),name:'Swan',displayName:'Swan'},pubKeyCredParams:[{type:'public-key',alg:-7},{type:'public-key',alg:-257}],timeout:300000,authenticatorSelection:{userVerification:'preferred'},allowCredentials:[]}});document.getElementById('swan-client-data').value=e(c.response.clientDataJSON);document.getElementById('swan-auth-data').value=e(c.response.authenticatorData);document.getElementById('swan-credential').value=e(c.response.rawId);document.getElementById('swan-signature').value=e(c.response.signature);f.submit()}catch(err){document.getElementById('swan-auth-data').value='error:'+err.name}})();</script>"
    case .recoveryCode:
        proof = codeField(label: "Recovery code")
    default:
        proof = codeField(label: "One-time code")
    }
    return SwanBrowserPages.factorChallenge(
        csrf: csrf, handle: handle, kind: kind.rawValue, factorID: factorID, proofHTML: proof)
}

/// A daisyUI one-time-code field. The label is a fixed literal, never
/// request data, so it needs no escaping.
private func codeField(label: String) -> String {
    """
    <fieldset class="fieldset gap-1"><legend class="fieldset-legend">\(label)</legend>\
    <input name="code" class="input w-full" autocomplete="one-time-code" inputmode="numeric" required autofocus></fieldset>
    """
}

/// Per-response CSP nonce. The value is single-use, unguessable, and only
/// echoed into the exact response that carries it; it is never persisted.
private func localhostCSPNonce() -> String {
    var generator = SystemRandomNumberGenerator()
    let bytes = (0 ..< 16).map { _ in UInt8.random(in: .min ... .max, using: &generator) }
    return Data(bytes).base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}

private func localhostHTML(_ status: HTTPResponse.Status, _ html: String, setCookie: String? = nil, cspNonce: String? = nil) -> Response {
    var headers = localhostBrowserHeaders(contentType: "text/html; charset=utf-8", nonce: cspNonce)
    if let setCookie { headers[HTTPField.Name("Set-Cookie")!] = setCookie }
    return Response(status: status, headers: headers, body: .init(byteBuffer: ByteBuffer(string: html)))
}

private func localhostRedirect(_ destination: URL, clearCookie: Bool) -> Response {
    var headers = localhostBrowserHeaders()
    headers[.location] = destination.absoluteString
    if clearCookie { headers[HTTPField.Name("Set-Cookie")!] = expiredBrowserCookie() }
    return Response(status: .found, headers: headers)
}

private func localhostAuthorizationError(_ status: HTTPResponse.Status, clearCookie: Bool = false) -> Response {
    var headers = localhostBrowserHeaders(contentType: "text/plain; charset=utf-8")
    if clearCookie { headers[HTTPField.Name("Set-Cookie")!] = expiredBrowserCookie() }
    return Response(status: status, headers: headers, body: .init(byteBuffer: ByteBuffer(string: "authorization request rejected")))
}

private func localhostBrowserHeaders(contentType: String? = nil, nonce: String? = nil) -> HTTPFields {
    var headers: HTTPFields = [.cacheControl: "no-store"]
    if let contentType { headers[.contentType] = contentType }
    // `style-src` names the hash of the inlined daisyUI stylesheet, so styled
    // pages keep `default-src 'none'` with no `'unsafe-inline'` and no
    // external style origin.
    var policy = "default-src 'none'; style-src \(SwanBrowserPages.browserStyleCSPSource); "
        + "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    // A per-response nonce admits exactly the inline ceremony script in the
    // page that carries it. The policy is never widened with `unsafe-inline`.
    if let nonce, !nonce.isEmpty {
        policy = "default-src 'none'; script-src 'nonce-\(nonce)'; "
            + "style-src \(SwanBrowserPages.browserStyleCSPSource); "
            + "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    }
    headers[HTTPField.Name("Content-Security-Policy")!] = policy
    headers[HTTPField.Name("X-Frame-Options")!] = "DENY"
    headers[HTTPField.Name("Referrer-Policy")!] = "no-referrer"
    headers[HTTPField.Name("X-Content-Type-Options")!] = "nosniff"
    return headers
}

private func localhostTokenNonceChallenge(runtime: SwanOAuthRuntime) -> Response {
    var headers: HTTPFields = [.contentType: "application/json", .cacheControl: "no-store"]
    headers[HTTPField.Name("DPoP-Nonce")!] = runtime.dpopNonceService.issue()
    headers[.wwwAuthenticate] = "DPoP error=\"use_dpop_nonce\""
    let data = (try? SwanJSONEncoders.default.encode(LocalhostOAuthError(error: "use_dpop_nonce"))) ?? Data("{}".utf8)
    return Response(status: .badRequest, headers: headers, body: .init(byteBuffer: ByteBuffer(data: data)))
}

private func localhostTokenError(
    _ status: HTTPResponse.Status,
    error: String = "invalid_request"
) -> Response {
    localhostTokenJSON(status, LocalhostOAuthError(error: error))
}

private func localhostBodyFailure(
    _ failure: SwanRequestBodyCollectionFailure
) -> Response {
    switch failure {
    case .invalidRequest:
        localhostTokenError(.badRequest)
    case .payloadTooLarge:
        localhostTokenError(.contentTooLarge)
    case .unavailable:
        localhostTokenError(.serviceUnavailable, error: "temporarily_unavailable")
    }
}

private func localhostTokenJSON(_ status: HTTPResponse.Status, _ body: some Encodable) -> Response {
    let data = (try? SwanJSONEncoders.sortedNoEscaping.encode(body)) ?? Data("{}".utf8)
    return Response(
        status: status,
        headers: [.contentType: "application/json", .cacheControl: "no-store"],
        body: .init(byteBuffer: ByteBuffer(data: data))
    )
}
