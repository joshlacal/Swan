import HTTPTypes
import Hummingbird
import SwanOAuth

/// Shared `DPoP` and `DPoP-Nonce` response decoration for Swan's OAuth
/// authorization server and protected resource server.
///
/// The AT Protocol OAuth profile makes server-provided DPoP nonces mandatory
/// and requires clients to reject responses to proof-bearing requests that omit
/// `DPoP-Nonce` (RFC 9449 §8.2, §9; atproto.com/specs/oauth).
enum SwanDPoPHeaders {
    static let proof = HTTPField.Name("DPoP")!
    static let nonce = HTTPField.Name("DPoP-Nonce")!

    /// Whether the inbound request carries at least one `DPoP` header.
    static func requestCarriesProof(_ request: Request) -> Bool {
        !request.headers[values: proof].isEmpty
    }

    /// Whether the inbound request presents an OAuth DPoP access token along
    /// with a `DPoP` proof header. Legacy `Bearer` sessions and
    /// `Atproto-Space-Credential` presentations return `false`.
    static func requestCarriesOAuthDPoP(_ request: Request) -> Bool {
        let authValues = request.headers[values: .authorization]
        return authValues.count == 1
            && authValues[0].hasPrefix("DPoP ")
            && requestCarriesProof(request)
    }

    /// Attaches a fresh `DPoP-Nonce` header if the response does not already
    /// carry one, preventing duplicate headers on challenge responses.
    static func attachNonceIfMissing(
        _ response: Response,
        issue: () -> String
    ) -> Response {
        guard response.headers[nonce] == nil else { return response }
        var decorated = response
        decorated.headers[nonce] = issue()
        return decorated
    }

    /// Async overload for standalone resource adapters whose authorizer
    /// protocol issues nonces asynchronously.
    static func attachNonceIfMissing(
        _ response: Response,
        issue: () async -> String
    ) async -> Response {
        guard response.headers[nonce] == nil else { return response }
        var decorated = response
        decorated.headers[nonce] = await issue()
        return decorated
    }

    /// Decorates a response from `/oauth/par`, `/oauth/token`, or
    /// `/oauth/revoke`.
    ///
    /// Proof-bearing requests always receive a current `DPoP-Nonce` header
    /// (whether the endpoint succeeds or returns an OAuth error) so clients
    /// stay synchronized across nonce rotations and satisfy the AT Protocol
    /// OAuth profile. Structurally malformed requests that carried no `DPoP`
    /// header keep their pre-DPoP refusal without a nonce.
    static func decorateAuthorizationServerResponse(
        _ response: Response,
        request: Request,
        runtime: SwanOAuthRuntime
    ) -> Response {
        guard requestCarriesProof(request) else { return response }
        return attachNonceIfMissing(response) {
            runtime.dpopNonceService.issue()
        }
    }
}

/// Attaches a fresh `DPoP-Nonce` header to `/xrpc/*` responses for proof-bearing
/// OAuth DPoP requests so clients keep their resource-server nonce fresh without
/// waiting for a 401 expiry round trip.
///
/// Non-challenge `401 Unauthorized` responses (replayed proofs, invalid tokens,
/// scope shortfalls) deliberately stay undecorated so opaque denials remain
/// distinct from `401 use_dpop_nonce` challenges, which emit `DPoP-Nonce` and
/// `WWW-Authenticate` themselves.
struct SwanResourceDPoPNonceMiddleware<Context: RequestContext>: RouterMiddleware {
    let nonceService: DPoPNonceService

    func handle(
        _ request: Request,
        context: Context,
        next: (Request, Context) async throws -> Response
    ) async throws -> Response {
        guard request.uri.path.hasPrefix("/xrpc/"),
              SwanDPoPHeaders.requestCarriesOAuthDPoP(request) else {
            return try await next(request, context)
        }
        do {
            let response = try await next(request, context)
            guard response.status != .unauthorized else { return response }
            return SwanDPoPHeaders.attachNonceIfMissing(response) {
                nonceService.issue()
            }
        } catch let error as any HTTPResponseError {
            let response = try error.response(from: request, context: context)
            guard response.status != .unauthorized else { return response }
            return SwanDPoPHeaders.attachNonceIfMissing(response) {
                nonceService.issue()
            }
        }
    }
}
