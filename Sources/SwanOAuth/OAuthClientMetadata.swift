import Foundation
import PetrelCrypto
import SwanCore

/// The two application environments the AT Protocol OAuth profile permits.
public enum OAuthClientApplicationType: String, Codable, Sendable, Equatable {
    case web
    case native
}

/// Swan deliberately supports only AT Protocol's public and confidential
/// client modes. In particular, shared secrets and arbitrary OAuth client
/// authentication methods cannot reach a future endpoint implementation.
public enum OAuthTokenEndpointAuthenticationMethod: String, Codable, Sendable, Equatable {
    case none
    case privateKeyJWT = "private_key_jwt"
}

/// A validated AT Protocol client metadata document. Constructing or decoding
/// this value applies the profile invariants; callers must additionally bind a
/// fetched document to its requested response URL with
/// `validateResponseIdentity(_:)`.
public struct OAuthClientMetadata: Codable, Sendable, Equatable {
    public let clientID: URL
    public let applicationType: OAuthClientApplicationType
    public let redirectURIs: [URL]
    public let grantTypes: Set<String>
    public let responseTypes: Set<String>
    public let scopes: Set<String>
    public let tokenEndpointAuthMethod: OAuthTokenEndpointAuthenticationMethod
    public let tokenEndpointAuthSigningAlgorithm: String?
    public let dpopBoundAccessTokens: Bool
    public let jwks: OAuthJSONWebKeySet?
    public let jwksURI: URL?
    public let clientName: String?
    public let clientURI: URL?
    public let logoURI: URL?
    public let termsOfServiceURI: URL?
    public let policyURI: URL?

    /// True only for the specified `http://localhost` development virtual
    /// metadata document. This is never accepted from a fetched JSON body.
    public let isLocalhostDevelopmentClient: Bool

    /// Compatibility initializer for existing in-process callers. It creates
    /// a public, DPoP-bound AT Protocol client rather than the old underspecified
    /// three-field metadata value.
    public init(
        clientID: URL,
        redirectURIs: [URL],
        tokenEndpointAuthMethod: String = "none"
    ) throws {
        guard let method = OAuthTokenEndpointAuthenticationMethod(rawValue: tokenEndpointAuthMethod) else {
            throw SwanError.malformed("unsupported OAuth client authentication method")
        }
        try self.init(
            clientID: clientID,
            applicationType: .web,
            redirectURIs: redirectURIs,
            grantTypes: ["authorization_code"],
            responseTypes: ["code"],
            scopes: ["atproto"],
            tokenEndpointAuthMethod: method,
            tokenEndpointAuthSigningAlgorithm: nil,
            dpopBoundAccessTokens: true,
            jwks: nil,
            jwksURI: nil,
            clientName: nil,
            clientURI: nil,
            logoURI: nil,
            termsOfServiceURI: nil,
            policyURI: nil,
            isLocalhostDevelopmentClient: false
        )
    }

    public init(
        clientID: URL,
        applicationType: OAuthClientApplicationType = .web,
        redirectURIs: [URL],
        grantTypes: Set<String>,
        responseTypes: Set<String>,
        scopes: Set<String>,
        tokenEndpointAuthMethod: OAuthTokenEndpointAuthenticationMethod = .none,
        tokenEndpointAuthSigningAlgorithm: String? = nil,
        dpopBoundAccessTokens: Bool,
        jwks: OAuthJSONWebKeySet? = nil,
        jwksURI: URL? = nil,
        clientName: String? = nil,
        clientURI: URL? = nil,
        logoURI: URL? = nil,
        termsOfServiceURI: URL? = nil,
        policyURI: URL? = nil
    ) throws {
        try self.init(
            clientID: clientID,
            applicationType: applicationType,
            redirectURIs: redirectURIs,
            grantTypes: grantTypes,
            responseTypes: responseTypes,
            scopes: scopes,
            tokenEndpointAuthMethod: tokenEndpointAuthMethod,
            tokenEndpointAuthSigningAlgorithm: tokenEndpointAuthSigningAlgorithm,
            dpopBoundAccessTokens: dpopBoundAccessTokens,
            jwks: jwks,
            jwksURI: jwksURI,
            clientName: clientName,
            clientURI: clientURI,
            logoURI: logoURI,
            termsOfServiceURI: termsOfServiceURI,
            policyURI: policyURI,
            isLocalhostDevelopmentClient: false
        )
    }

    private init(
        clientID: URL,
        applicationType: OAuthClientApplicationType,
        redirectURIs: [URL],
        grantTypes: Set<String>,
        responseTypes: Set<String>,
        scopes: Set<String>,
        tokenEndpointAuthMethod: OAuthTokenEndpointAuthenticationMethod,
        tokenEndpointAuthSigningAlgorithm: String?,
        dpopBoundAccessTokens: Bool,
        jwks: OAuthJSONWebKeySet?,
        jwksURI: URL?,
        clientName: String?,
        clientURI: URL?,
        logoURI: URL?,
        termsOfServiceURI: URL?,
        policyURI: URL?,
        isLocalhostDevelopmentClient: Bool
    ) throws {
        self.clientID = clientID
        self.applicationType = applicationType
        self.redirectURIs = redirectURIs
        self.grantTypes = grantTypes
        self.responseTypes = responseTypes
        self.scopes = scopes
        self.tokenEndpointAuthMethod = tokenEndpointAuthMethod
        self.tokenEndpointAuthSigningAlgorithm = tokenEndpointAuthSigningAlgorithm
        self.dpopBoundAccessTokens = dpopBoundAccessTokens
        self.jwks = jwks
        self.jwksURI = jwksURI
        self.clientName = clientName
        self.clientURI = clientURI
        self.logoURI = logoURI
        self.termsOfServiceURI = termsOfServiceURI
        self.policyURI = policyURI
        self.isLocalhostDevelopmentClient = isLocalhostDevelopmentClient
        try validate()
    }

    private enum CodingKeys: String, CodingKey {
        case clientID = "client_id"
        case applicationType = "application_type"
        case redirectURIs = "redirect_uris"
        case grantTypes = "grant_types"
        case responseTypes = "response_types"
        case scope
        case tokenEndpointAuthMethod = "token_endpoint_auth_method"
        case tokenEndpointAuthSigningAlgorithm = "token_endpoint_auth_signing_alg"
        case dpopBoundAccessTokens = "dpop_bound_access_tokens"
        case jwks
        case jwksURI = "jwks_uri"
        case clientName = "client_name"
        case clientURI = "client_uri"
        case logoURI = "logo_uri"
        case termsOfServiceURI = "tos_uri"
        case policyURI = "policy_uri"
    }

    public init(from decoder: any Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        let clientID = try values.decode(URL.self, forKey: .clientID)
        let applicationType = try values.decodeIfPresent(OAuthClientApplicationType.self, forKey: .applicationType) ?? .web
        let redirectURIs = try values.decode([URL].self, forKey: .redirectURIs)
        let decodedGrantTypes = try values.decode([String].self, forKey: .grantTypes)
        let decodedResponseTypes = try values.decode([String].self, forKey: .responseTypes)
        guard decodedGrantTypes.count == Set(decodedGrantTypes).count,
              decodedResponseTypes.count == Set(decodedResponseTypes).count else {
            throw SwanError.malformed("OAuth client metadata contains duplicate type declarations")
        }
        let grantTypes = Set(decodedGrantTypes)
        let responseTypes = Set(decodedResponseTypes)
        let scopes = try Self.parseScopes(values.decode(String.self, forKey: .scope))
        let method = try values.decodeIfPresent(OAuthTokenEndpointAuthenticationMethod.self, forKey: .tokenEndpointAuthMethod) ?? .none
        try self.init(
            clientID: clientID,
            applicationType: applicationType,
            redirectURIs: redirectURIs,
            grantTypes: grantTypes,
            responseTypes: responseTypes,
            scopes: scopes,
            tokenEndpointAuthMethod: method,
            tokenEndpointAuthSigningAlgorithm: try values.decodeIfPresent(String.self, forKey: .tokenEndpointAuthSigningAlgorithm),
            dpopBoundAccessTokens: try values.decode(Bool.self, forKey: .dpopBoundAccessTokens),
            jwks: try values.decodeIfPresent(OAuthJSONWebKeySet.self, forKey: .jwks),
            jwksURI: try values.decodeIfPresent(URL.self, forKey: .jwksURI),
            clientName: try values.decodeIfPresent(String.self, forKey: .clientName),
            clientURI: try values.decodeIfPresent(URL.self, forKey: .clientURI),
            logoURI: try values.decodeIfPresent(URL.self, forKey: .logoURI),
            termsOfServiceURI: try values.decodeIfPresent(URL.self, forKey: .termsOfServiceURI),
            policyURI: try values.decodeIfPresent(URL.self, forKey: .policyURI),
            isLocalhostDevelopmentClient: false
        )
    }

    public func encode(to encoder: any Encoder) throws {
        var values = encoder.container(keyedBy: CodingKeys.self)
        try values.encode(clientID, forKey: .clientID)
        try values.encode(applicationType, forKey: .applicationType)
        try values.encode(redirectURIs, forKey: .redirectURIs)
        try values.encode(grantTypes.sorted(), forKey: .grantTypes)
        try values.encode(responseTypes.sorted(), forKey: .responseTypes)
        try values.encode(scopes.sorted().joined(separator: " "), forKey: .scope)
        try values.encode(tokenEndpointAuthMethod, forKey: .tokenEndpointAuthMethod)
        try values.encodeIfPresent(tokenEndpointAuthSigningAlgorithm, forKey: .tokenEndpointAuthSigningAlgorithm)
        try values.encode(dpopBoundAccessTokens, forKey: .dpopBoundAccessTokens)
        try values.encodeIfPresent(jwks, forKey: .jwks)
        try values.encodeIfPresent(jwksURI, forKey: .jwksURI)
        try values.encodeIfPresent(clientName, forKey: .clientName)
        try values.encodeIfPresent(clientURI, forKey: .clientURI)
        try values.encodeIfPresent(logoURI, forKey: .logoURI)
        try values.encodeIfPresent(termsOfServiceURI, forKey: .termsOfServiceURI)
        try values.encodeIfPresent(policyURI, forKey: .policyURI)
    }

    /// Decodes a fetched document after rejecting duplicate JSON member names.
    /// `responseURL` must be the final response URL; redirects are not an
    /// accepted way to satisfy the `client_id` identity relation.
    public static func decodeValidated(_ data: Data, responseURL: URL) throws -> Self {
        let metadata = try StrictJSON.decode(Self.self, from: data)
        try metadata.validateResponseIdentity(responseURL)
        return metadata
    }

    /// The response URL comparison is byte-for-byte at the URL string level,
    /// not Foundation URL equivalence. This avoids normalizing away an identity
    /// difference that an HTTP client might otherwise conceal.
    public func validateResponseIdentity(_ responseURL: URL) throws {
        guard !isLocalhostDevelopmentClient,
              clientID.absoluteString == responseURL.absoluteString else {
            throw SwanError.unauthorized("OAuth client metadata response URL does not match client_id")
        }
    }

    /// Checks a requested authorization redirect against the registered
    /// redirect set. The localhost virtual client has the profile's special
    /// port-insensitive loopback matching; all other registrations are exact.
    public func matchesRedirectURI(_ requested: URL) -> Bool {
        if isLocalhostDevelopmentClient {
            return redirectURIs.contains { Self.matchesVirtualLocalhostRedirect($0, requested) }
        }
        return redirectURIs.contains { $0.absoluteString == requested.absoluteString }
    }

    /// Generates the exact virtual public-client metadata defined by the AT
    /// Protocol localhost development exception. It performs no HTTP request.
    public static func localhostDevelopmentMetadata(clientID: URL) throws -> Self {
        guard isExactLocalhostDevelopmentClientID(clientID) else {
            throw SwanError.malformed("invalid localhost development client_id")
        }
        guard let components = URLComponents(url: clientID, resolvingAgainstBaseURL: false) else {
            throw SwanError.malformed("invalid localhost development client_id")
        }
        let items = try parseLocalhostQueryItems(components.percentEncodedQuery)
        let permitted = Set(["redirect_uri", "scope"])
        guard items.allSatisfy({ permitted.contains($0.name) }),
              items.filter({ $0.name == "scope" }).count <= 1 else {
            throw SwanError.malformed("invalid localhost development client_id query")
        }
        let redirectItems = items.filter { $0.name == "redirect_uri" }
        guard redirectItems.allSatisfy({ $0.value != nil }) else {
            throw SwanError.malformed("invalid localhost development redirect_uri")
        }
        let redirectValues = redirectItems.compactMap(\.value)
        let redirects: [URL]
        if redirectValues.isEmpty {
            redirects = [
                URL(string: "http://127.0.0.1/")!,
                URL(string: "http://[::1]/")!,
            ]
        } else {
            redirects = try redirectValues.map {
                guard let url = URL(string: $0), isVirtualLocalhostRedirect(url) else {
                    throw SwanError.malformed("invalid localhost development redirect_uri")
                }
                return url
            }
        }
        // Registration is LEXICAL ONLY and grants nothing (§9-D21). The
        // `isIssuableQualified` allow-list that stood here was the registration
        // half of a semantic gate that is retired, not relocated: upstream
        // validates `OAuthClientMetadata.scope` with `oauthScopeSchema`
        // (`oauth-types/src/oauth-client-metadata.ts:36` → `oauth-scope.ts:17-19`)
        // = `OAUTH_SCOPE_REGEXP` and nothing else — no dictionary of permission
        // families at all. An unknown or future scope name registers fine and is
        // refused later, at PAR, if it is actually requested.
        let scope = try parseScopes(items.first(where: { $0.name == "scope" })?.value ?? "atproto")
        return try Self(
            clientID: clientID,
            applicationType: .native,
            redirectURIs: redirects,
            grantTypes: ["authorization_code", "refresh_token"],
            responseTypes: ["code"],
            scopes: scope,
            tokenEndpointAuthMethod: .none,
            tokenEndpointAuthSigningAlgorithm: nil,
            dpopBoundAccessTokens: true,
            jwks: nil,
            jwksURI: nil,
            clientName: "Development client",
            clientURI: nil,
            logoURI: nil,
            termsOfServiceURI: nil,
            policyURI: nil,
            isLocalhostDevelopmentClient: true
        )
    }

    public static func isExactLocalhostDevelopmentClientID(_ url: URL) -> Bool {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              components.scheme == "http", components.host == "localhost",
              components.port == nil, components.user == nil, components.password == nil,
              components.fragment == nil,
              components.path.isEmpty || components.path == "/" else {
            return false
        }
        return true
    }

    /// Validates the non-development `client_id` URL form before any remote
    /// fetch is attempted. Response identity still has to be validated after
    /// a successful exact-200 document fetch.
    public static func validateStandardClientID(_ url: URL) throws {
        try validateHTTPSClientID(url)
    }

    /// `internal`, not `private`, because §7.4 Stage 2 of the OAuth
    /// permission-scopes spec asserts against this method **directly** — see
    /// `Tests/SwanHTTPTests/RemoteClientPermissionedScopeE2ETests.swift`, which
    /// reaches it through `@testable import`. Stage 2 is the stage that failed
    /// hardest before §9-D21: `:343-344` gated the issuable-scope disjunct behind
    /// `isLocalhostDevelopmentClient &&`, so a remote client could carry only a
    /// bare `atproto`. Do not narrow this back on the reasonable-looking grounds
    /// that nothing in `Sources/` calls it from outside the type.
    ///
    /// It stays non-`public`: the invariant is still that callers get a
    /// validated value from the initializer, which is the only production caller
    /// (`:151`).
    func validate() throws {
        if isLocalhostDevelopmentClient {
            guard Self.isExactLocalhostDevelopmentClientID(clientID) else {
                throw SwanError.malformed("invalid localhost development client_id")
            }
        } else {
            try Self.validateHTTPSClientID(clientID)
        }
        // Metadata validation keeps NO scope predicate at all — not the
        // resource-scope disjunct, and not the `scopes.contains("atproto")` arm
        // either (§9-D21). A base-scope requirement at registration is semantic
        // registration policy, and the four-layer boundary puts every semantic
        // question at PAR/admission, where the client is actually asking for
        // something. The floor lives there and only there
        // (`OAuthScopeAdmissionPolicy`, stage E) and reports `invalid_scope`.
        // Layer 1's floor, and it must live HERE rather than only in
        // `parseScopes`. `parseScopes` runs on the two paths that build scopes
        // from a string — the Decodable init (`:186`) and the localhost
        // query-string form (`:298`) — but the public memberwise initializer
        // (`:76-113`) takes a `Set<String>` already split, so it reaches neither.
        // `validate()` is the one funnel every construction path passes through,
        // which makes it the only place the floor actually holds.
        //
        // This is not belt-and-braces: after §9-D21 the lexical floor is the
        // ENTIRE defence at registration. A floor that admitted `"` (0x22) or
        // `\` (0x5C) would be looser than upstream's `OAUTH_SCOPE_REGEXP`
        // (`oauth-types/src/oauth-scope.ts:5-6`), which is the whole of
        // upstream's client-metadata scope validation — so retiring the
        // semantic gate would have widened the layer rather than relocating it.
        //
        // Routed through `ScopeToken.isScopeToken` and `OAuthScopeBudget.rawInput`
        // so there is ONE charset and ONE budget shared with both wire
        // tokenizers, rather than a second copy here that can drift.
        let declaredWireForm = scopes.sorted().joined(separator: " ")
        guard !scopes.isEmpty,
              scopes.count <= OAuthScopeBudget.rawInput.scopeCount,
              scopes.allSatisfy(ScopeToken.isScopeToken),
              scopes.allSatisfy({ $0.utf8.count <= OAuthScopeBudget.rawInput.bytesPerScope }),
              declaredWireForm.utf8.count <= OAuthScopeBudget.rawInput.bytesPerSet else {
            throw SwanError.malformed("OAuth client metadata scope is not a valid scope-token list")
        }
        guard !redirectURIs.isEmpty,
              grantTypes.contains("authorization_code"),
              responseTypes.contains("code"),
              dpopBoundAccessTokens else {
            throw SwanError.malformed("OAuth client metadata misses a required AT Protocol field")
        }
        guard redirectURIs.count == Set(redirectURIs.map(\.absoluteString)).count else {
            throw SwanError.malformed("OAuth client metadata contains duplicate redirect URIs")
        }
        try redirectURIs.forEach { try validateRedirectURI($0) }
        guard jwks == nil || jwksURI == nil else {
            throw SwanError.malformed("OAuth client metadata cannot contain both jwks and jwks_uri")
        }
        switch tokenEndpointAuthMethod {
        case .none:
            guard tokenEndpointAuthSigningAlgorithm == nil, jwks == nil, jwksURI == nil else {
                throw SwanError.malformed("public OAuth clients cannot declare client authentication keys")
            }
        case .privateKeyJWT:
            guard tokenEndpointAuthSigningAlgorithm == "ES256", jwks != nil || jwksURI != nil else {
                throw SwanError.malformed("confidential OAuth clients require ES256 and exactly one JWKS source")
            }
            if let jwksURI {
                try Self.validateHTTPSURL(jwksURI, message: "jwks_uri must be an HTTPS URL")
            }
        }
        if let clientURI {
            try Self.validateHTTPSURL(clientURI, message: "client_uri must be an HTTPS URL")
            guard clientURI.host?.lowercased() == clientID.host?.lowercased() else {
                throw SwanError.malformed("client_uri hostname must match client_id")
            }
        }
        for uri in [logoURI, termsOfServiceURI, policyURI].compactMap({ $0 }) {
            try Self.validateHTTPSURL(uri, message: "display metadata URI must be an HTTPS URL")
        }
    }

    private func validateRedirectURI(_ redirect: URL) throws {
        guard let components = URLComponents(url: redirect, resolvingAgainstBaseURL: false),
              components.user == nil, components.password == nil, components.fragment == nil else {
            throw SwanError.malformed("OAuth redirect URI is malformed")
        }
        if isLocalhostDevelopmentClient {
            guard Self.isVirtualLocalhostRedirect(redirect) else {
                throw SwanError.malformed("localhost development redirect URI is invalid")
            }
            return
        }
        switch applicationType {
        case .web:
            guard components.scheme?.lowercased() == "https", components.host != nil,
                  components.port != 443 else {
                throw SwanError.malformed("web OAuth redirect URI must be HTTPS without default port")
            }
        case .native:
            if components.scheme?.lowercased() == "https" {
                guard components.host?.lowercased() == clientID.host?.lowercased(),
                      components.port == nil else {
                    throw SwanError.malformed("native HTTPS redirect URI must share client_id origin")
                }
            } else {
                guard let scheme = components.scheme?.lowercased(),
                      scheme != "http", scheme != "https",
                      components.host == nil,
                      !components.path.isEmpty, components.path != "/",
                      redirect.absoluteString.hasPrefix("\(scheme):/"),
                      !redirect.absoluteString.hasPrefix("\(scheme)://"),
                      let clientHost = clientID.host?.lowercased(),
                      scheme == clientHost.split(separator: ".").reversed().joined(separator: ".") else {
                    throw SwanError.malformed("native OAuth redirect URI does not match client_id")
                }
            }
        }
    }

    private static func validateHTTPSClientID(_ url: URL) throws {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              components.scheme?.lowercased() == "https", components.host != nil,
              components.port == nil, components.user == nil, components.password == nil,
              components.fragment == nil else {
            throw SwanError.malformed("OAuth client_id must be an HTTPS URL without an explicit port")
        }
    }

    private static func validateHTTPSURL(_ url: URL, message: String) throws {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              components.scheme?.lowercased() == "https", components.host != nil,
              components.user == nil, components.password == nil, components.fragment == nil else {
            throw SwanError.malformed(message)
        }
    }

    /// Client-metadata `scope` validation — stage D, and the whole of layer 1.
    ///
    /// Lexical and budgeted, nothing more (§9-D21). The old predicate
    /// `$0 > 0x20 && $0 < 0x7F` admitted `"` (0x22) and `\` (0x5C), which RFC
    /// 6749 §3.3 excludes and upstream's `OAUTH_SCOPE_REGEXP` excludes with it;
    /// `ScopeToken.isScopeToken` is that charset exactly.
    private static func parseScopes(_ raw: String) throws -> Set<String> {
        do {
            return try OAuthScopeTokenizer.tokenize(raw)
        } catch {
            throw SwanError.malformed("OAuth scope declaration is invalid")
        }
    }

    /// Stage A′ — the localhost bridge's wire tokenizer.
    ///
    /// It used to be a tokenizer **and** a second issuance gate,
    /// `value == "atproto" || isIssuableQualified(value)`. That gate is DELETED,
    /// not re-expressed over the new parser (§9-D21): A′ is now tokenizer plus
    /// raw-input budget, matching stage A exactly, and every semantic question
    /// moves to stage B/E.
    ///
    /// Deleting it is what makes the localhost flow usable at all:
    /// `isIssuableQualified` admits ZERO of bulleted.app's five scopes, so
    /// leaving A′ alone would have left this path rejecting four of five even
    /// after the rest of the grammar shipped. The dangers the gate reached for —
    /// a defaulted `self` authority, a `skey=*`, a defaulted action set — are
    /// handled at the resource plane by the delegation and listing provenance
    /// fences, which are the layer that can see what is being asked for.
    ///
    /// The own 4096-byte per-token cap goes with it: it was the fifth of five
    /// disagreeing caps and the one that would have survived an incomplete
    /// unification, leaving this path admitting 4096-byte tokens while every
    /// other layer capped at 1024 (§6.4).
    public static func localhostRequestedScopes(_ raw: String?) throws -> Set<String>? {
        guard let raw else { return nil }
        do {
            return try OAuthScopeTokenizer.tokenize(raw)
        } catch {
            throw SwanError.malformed("localhost OAuth scope is invalid")
        }
    }

    private static func isVirtualLocalhostRedirect(_ url: URL) -> Bool {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              components.scheme == "http", components.user == nil, components.password == nil,
              components.fragment == nil, !components.path.isEmpty,
              ["127.0.0.1", "::1"].contains(
                  components.host?.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
              ) else {
            return false
        }
        return true
    }

    private static func matchesVirtualLocalhostRedirect(_ registered: URL, _ requested: URL) -> Bool {
        guard isVirtualLocalhostRedirect(registered), isVirtualLocalhostRedirect(requested),
              let left = URLComponents(url: registered, resolvingAgainstBaseURL: false),
              let right = URLComponents(url: requested, resolvingAgainstBaseURL: false) else {
            return false
        }
        return left.scheme == right.scheme &&
            left.host?.trimmingCharacters(in: CharacterSet(charactersIn: "[]")) ==
                right.host?.trimmingCharacters(in: CharacterSet(charactersIn: "[]")) &&
            left.percentEncodedPath == right.percentEncodedPath &&
            left.percentEncodedQuery == right.percentEncodedQuery
    }

    /// Parses `http://localhost?...` query parameters with WHATWG
    /// `application/x-www-form-urlencoded` rules (`+` -> space, `%XX` -> byte),
    /// matching `URLSearchParams` clients while preserving `%2B` as literal `+`.
    private static func parseLocalhostQueryItems(
        _ percentEncodedQuery: String?
    ) throws -> [(name: String, value: String?)] {
        guard let percentEncodedQuery, !percentEncodedQuery.isEmpty else {
            return []
        }
        let bytes = Array(percentEncodedQuery.utf8)
        var items: [(name: String, value: String?)] = []
        var start = 0
        for index in 0 ... bytes.count where index == bytes.count || bytes[index] == UInt8(ascii: "&") {
            guard index > start else {
                throw SwanError.malformed("invalid localhost development client_id query")
            }
            let component = bytes[start ..< index]
            if let separator = component.firstIndex(of: UInt8(ascii: "=")) {
                let name = try decodeFormURLEncoded(component[..<separator])
                let value = try decodeFormURLEncoded(component[component.index(after: separator)...])
                items.append((name: name, value: value))
            } else {
                let name = try decodeFormURLEncoded(component)
                items.append((name: name, value: nil))
            }
            start = index + 1
        }
        return items
    }

    private static func decodeFormURLEncoded(_ encoded: some Collection<UInt8>) throws -> String {
        var output: [UInt8] = []
        output.reserveCapacity(encoded.count)
        var iterator = encoded.makeIterator()
        while let byte = iterator.next() {
            switch byte {
            case UInt8(ascii: "+"):
                output.append(UInt8(ascii: " "))
            case UInt8(ascii: "%"):
                guard let high = iterator.next(), let low = iterator.next(),
                      let highNibble = hexNibble(high), let lowNibble = hexNibble(low) else {
                    throw SwanError.malformed("invalid localhost development client_id query")
                }
                let decodedByte = (highNibble << 4) | lowNibble
                if decodedByte <= 31 || decodedByte == 127 {
                    throw SwanError.malformed("invalid localhost development client_id query")
                }
                output.append(decodedByte)
            case 0 ... 31, 127:
                throw SwanError.malformed("invalid localhost development client_id query")
            default:
                output.append(byte)
            }
        }
        guard let string = String(bytes: output, encoding: .utf8), !string.utf8.contains(0) else {
            throw SwanError.malformed("invalid localhost development client_id query")
        }
        return string
    }

    private static func hexNibble(_ byte: UInt8) -> UInt8? {
        switch byte {
        case UInt8(ascii: "0") ... UInt8(ascii: "9"): byte - UInt8(ascii: "0")
        case UInt8(ascii: "A") ... UInt8(ascii: "F"): byte - UInt8(ascii: "A") + 10
        case UInt8(ascii: "a") ... UInt8(ascii: "f"): byte - UInt8(ascii: "a") + 10
        default: nil
        }
    }
}
