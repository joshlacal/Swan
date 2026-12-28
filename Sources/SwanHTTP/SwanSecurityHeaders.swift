import Foundation
import HTTPTypes
import Hummingbird

/// Shared defensive browser security headers for the public HTTP listener.
///
/// Emits `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and
/// `Referrer-Policy: no-referrer` whenever a route response has not already
/// declared its own value, and emits `Strict-Transport-Security: max-age=31536000`
/// only when the configured public origin uses `https` (omitting HSTS on
/// cleartext loopback development listeners).
///
/// Existing route-specific headers such as `Content-Security-Policy` are never
/// overwritten.
enum SwanSecurityHeaders {
    static let xContentTypeOptions = HTTPField.Name("X-Content-Type-Options")!
    static let xFrameOptions = HTTPField.Name("X-Frame-Options")!
    static let referrerPolicy = HTTPField.Name("Referrer-Policy")!
    static let strictTransportSecurity = HTTPField.Name("Strict-Transport-Security")!

    static let hstsValue = "max-age=31536000"
}

struct SwanSecurityHeadersMiddleware<Context: RequestContext>: RouterMiddleware {
    let emitHSTS: Bool

    init(publicURL: URL) {
        self.emitHSTS = Self.shouldEmitHSTS(for: publicURL)
    }

    init(emitHSTS: Bool) {
        self.emitHSTS = emitHSTS
    }

    static func shouldEmitHSTS(for publicURL: URL) -> Bool {
        publicURL.scheme?.lowercased() == "https"
    }

    func handle(
        _ request: Request,
        context: Context,
        next: (Request, Context) async throws -> Response
    ) async throws -> Response {
        do {
            var response = try await next(request, context)
            Self.decorate(&response.headers, emitHSTS: emitHSTS)
            return response
        } catch let error as any HTTPResponseError {
            var response = try error.response(from: request, context: context)
            Self.decorate(&response.headers, emitHSTS: emitHSTS)
            return response
        }
    }

    static func decorate(_ headers: inout HTTPFields, emitHSTS: Bool) {
        if headers[SwanSecurityHeaders.xContentTypeOptions] == nil {
            headers[SwanSecurityHeaders.xContentTypeOptions] = "nosniff"
        }
        if headers[SwanSecurityHeaders.xFrameOptions] == nil {
            headers[SwanSecurityHeaders.xFrameOptions] = "DENY"
        }
        if headers[SwanSecurityHeaders.referrerPolicy] == nil {
            headers[SwanSecurityHeaders.referrerPolicy] = "no-referrer"
        }
        if emitHSTS, headers[SwanSecurityHeaders.strictTransportSecurity] == nil {
            headers[SwanSecurityHeaders.strictTransportSecurity] = SwanSecurityHeaders.hstsValue
        }
    }
}
