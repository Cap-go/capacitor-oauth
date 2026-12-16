import CryptoKit
import Foundation
import Security

@objc public class OAuth: NSObject {
    private static let pluginVersion = "9.0.0"
    private static let wellKnownSuffix = "/.well-known/openid-configuration"
    private static let discoveryEndpointFields = [
        "authorization_endpoint",
        "token_endpoint",
        "end_session_endpoint",
        "userinfo_endpoint",
        "revocation_endpoint",
        "jwks_uri"
    ]

    @objc public func getPluginVersion() -> String {
        return Self.pluginVersion
    }

    public func base64URLEncode(_ data: Data) -> String {
        return data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    public func generateRandomBase64URL(byteCount: Int) throws -> String {
        var bytes = [UInt8](repeating: 0, count: byteCount)
        let status = SecRandomCopyBytes(kSecRandomDefault, byteCount, &bytes)
        guard status == errSecSuccess else {
            throw OAuthError.randomGenerationFailed(status)
        }
        return base64URLEncode(Data(bytes))
    }

    public func generateCodeVerifier() throws -> String {
        return try generateRandomBase64URL(byteCount: 64)
    }

    public func generateCodeChallenge(codeVerifier: String) -> String {
        let digest = SHA256.hash(data: Data(codeVerifier.utf8))
        return base64URLEncode(Data(digest))
    }

    public func generateState() throws -> String {
        return try generateRandomBase64URL(byteCount: 32)
    }

    public func normalizeDiscoveryURL(_ discoveryUrl: String) throws -> URL {
        let trimmed = discoveryUrl.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw OAuthError.invalidParameter("discoveryUrl is required")
        }
        guard var components = URLComponents(string: trimmed), components.scheme != nil, components.host != nil else {
            throw OAuthError.invalidURL(trimmed)
        }
        let path = trimTrailingSlashes(components.percentEncodedPath)
        components.percentEncodedPath = path.hasSuffix(OAuth.wellKnownSuffix) ? path : path + OAuth.wellKnownSuffix
        components.fragment = nil
        guard let url = components.url else {
            throw OAuthError.invalidURL(trimmed)
        }
        try requireHTTPSURL(url, label: "discoveryUrl")
        return url
    }

    /// Throws unless `url` is an absolute https URL with a host.
    public func requireHTTPSURL(_ url: URL, label: String) throws {
        guard url.scheme?.lowercased() == "https", let host = url.host, !host.isEmpty else {
            throw OAuthError.invalidParameter("\(label) must be an https URL: \(url.absoluteString)")
        }
    }

    /// The issuer implied by a discovery URL: scheme, authority and path without the terminal
    /// /.well-known/openid-configuration suffix, and without any query string. An earlier occurrence
    /// inside the issuer path is kept.
    public func expectedIssuer(for discoveryUrl: String) throws -> String {
        let normalized = try normalizeDiscoveryURL(discoveryUrl)
        guard var components = URLComponents(url: normalized, resolvingAgainstBaseURL: false) else {
            throw OAuthError.invalidURL(discoveryUrl)
        }
        var path = components.percentEncodedPath
        if path.hasSuffix(OAuth.wellKnownSuffix) {
            path = String(path.dropLast(OAuth.wellKnownSuffix.count))
        }
        components.percentEncodedPath = trimTrailingSlashes(path)
        components.query = nil
        components.fragment = nil
        return components.string ?? normalized.absoluteString
    }

    /// Validates a fetched discovery document (OpenID Connect Discovery 1.0, section 4.3).
    /// The document issuer must match the issuer implied by the discovery URL and every endpoint
    /// present in the document must be an https URL. Throws when a check fails.
    public func validateDiscoveryDocument(_ json: [String: Any], discoveryUrl: String) throws {
        guard let issuer = json["issuer"] as? String, !issuer.isEmpty else {
            throw OAuthError.invalidResponse("OIDC discovery document is missing issuer")
        }
        let expected = try expectedIssuer(for: discoveryUrl)
        guard trimTrailingSlashes(issuer) == expected else {
            throw OAuthError.invalidResponse(
                "OIDC discovery issuer mismatch: expected \(expected) but the document reports \(issuer)"
            )
        }
        for field in OAuth.discoveryEndpointFields {
            guard let value = json[field] as? String else { continue }
            guard let url = URL(string: value), url.scheme != nil, url.host != nil else {
                throw OAuthError.invalidResponse("Invalid OIDC discovery \(field): \(value)")
            }
            do {
                try requireHTTPSURL(url, label: "OIDC discovery \(field)")
            } catch {
                throw OAuthError.invalidResponse("OIDC discovery \(field) must be an https URL: \(value)")
            }
        }
    }

    private func trimTrailingSlashes(_ value: String) -> String {
        var result = value
        while result.hasSuffix("/") {
            result.removeLast()
        }
        return result
    }

    public func buildAuthorizationURL(_ request: AuthorizationRequest) throws -> URL {
        var entries: [(String, String)] = [
            ("client_id", request.clientId),
            ("redirect_uri", request.redirectUrl),
            ("response_type", request.responseType),
            ("state", request.state)
        ]
        if let scope = request.scope, !scope.isEmpty {
            entries.append(("scope", scope))
        }
        if let codeChallenge = request.codeChallenge, !codeChallenge.isEmpty {
            entries.append(("code_challenge", codeChallenge))
            entries.append(("code_challenge_method", "S256"))
        }
        appendSorted(request.additionalParameters, to: &entries)
        return try appendQueryParameters(to: request.authorizationBaseUrl, entries: entries)
    }

    public func buildLogoutURL(_ request: LogoutRequest) throws -> URL {
        var entries: [(String, String)] = []
        if let idTokenHint = request.idTokenHint, !idTokenHint.isEmpty {
            entries.append(("id_token_hint", idTokenHint))
        }
        if let postLogoutRedirectUri = request.postLogoutRedirectUri, !postLogoutRedirectUri.isEmpty {
            entries.append(("post_logout_redirect_uri", postLogoutRedirectUri))
        }
        if let clientId = request.clientId, !clientId.isEmpty {
            entries.append(("client_id", clientId))
        }
        if let state = request.state, !state.isEmpty {
            entries.append(("state", state))
        }
        appendSorted(request.additionalParameters, to: &entries)
        return try appendQueryParameters(to: request.endSessionEndpoint, entries: entries)
    }

    public func extractCallbackParameters(from callbackURL: URL) -> [String: String] {
        var result: [String: String] = [:]
        guard let components = URLComponents(url: callbackURL, resolvingAgainstBaseURL: false) else {
            return result
        }
        if let fragment = components.fragment, !fragment.isEmpty {
            var fragmentComponents = URLComponents()
            fragmentComponents.percentEncodedQuery = fragment
            for item in fragmentComponents.queryItems ?? [] {
                result[item.name] = item.value ?? ""
            }
        }
        for item in components.queryItems ?? [] {
            result[item.name] = item.value ?? ""
        }
        return result
    }

    public func formURLEncodedBody(_ parameters: [(String, String)]) -> Data {
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._~")
        let encoded = parameters.map { key, value -> String in
            let encodedKey = key.addingPercentEncoding(withAllowedCharacters: allowed) ?? key
            let encodedValue = value.addingPercentEncoding(withAllowedCharacters: allowed) ?? value
            return "\(encodedKey)=\(encodedValue)"
        }
        return Data(encoded.joined(separator: "&").utf8)
    }

    public func parseTokenResponse(
        _ raw: [String: Any],
        authorizationCode: String? = nil,
        state: String? = nil
    ) -> [String: Any] {
        var result: [String: Any] = [
            "accessToken": raw["access_token"] as? String ?? "",
            "rawResponse": raw
        ]
        copyString("refresh_token", to: "refreshToken", from: raw, into: &result)
        copyString("id_token", to: "idToken", from: raw, into: &result)
        copyString("token_type", to: "tokenType", from: raw, into: &result)
        copyString("scope", to: "scope", from: raw, into: &result)
        if let expiresIn = raw["expires_in"] as? NSNumber {
            result["expiresIn"] = expiresIn.intValue
        } else if let str = raw["expires_in"] as? String, let parsed = Int(str) {
            result["expiresIn"] = parsed
        }
        if let code = authorizationCode, !code.isEmpty {
            result["authorizationCode"] = code
        }
        if let state = state, !state.isEmpty {
            result["state"] = state
        }
        return result
    }

    func copyString(_ sourceKey: String, to targetKey: String, from raw: [String: Any], into dest: inout [String: Any]) {
        if let value = raw[sourceKey] as? String {
            dest[targetKey] = value
        }
    }

    private func appendQueryParameters(to baseUrl: String, entries: [(String, String)]) throws -> URL {
        guard var components = URLComponents(string: baseUrl), components.scheme != nil else {
            throw OAuthError.invalidURL(baseUrl)
        }
        var items = components.queryItems ?? []
        for (name, value) in entries {
            items.removeAll { $0.name == name }
            items.append(URLQueryItem(name: name, value: value))
        }
        components.queryItems = items.isEmpty ? nil : items
        guard let url = components.url else {
            throw OAuthError.invalidURL(baseUrl)
        }
        return url
    }

    private func appendSorted(_ dict: [String: String]?, to entries: inout [(String, String)]) {
        guard let dict = dict else { return }
        for key in dict.keys.sorted() {
            if let value = dict[key] {
                entries.append((key, value))
            }
        }
    }
}
