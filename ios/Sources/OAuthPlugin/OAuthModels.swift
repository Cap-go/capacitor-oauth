import Foundation

public enum OAuthError: LocalizedError {
    case invalidParameter(String)
    case randomGenerationFailed(OSStatus)
    case invalidURL(String)
    case networkError(String)
    case invalidResponse(String)
    case stateMismatch
    case providerError(String, String?)
    case cancelled

    public var errorDescription: String? {
        switch self {
        case .invalidParameter(let message):
            return message
        case .randomGenerationFailed(let status):
            return "Failed to generate cryptographically secure random bytes (OSStatus: \(status))"
        case .invalidURL(let url):
            return "Invalid URL: \(url)"
        case .networkError(let message):
            return message
        case .invalidResponse(let message):
            return message
        case .stateMismatch:
            return "OAuth state mismatch (possible CSRF attack)"
        case .providerError(let error, let description):
            if let description = description, !description.isEmpty {
                return "\(error): \(description)"
            }
            return error
        case .cancelled:
            return "User cancelled authentication"
        }
    }
}

public struct AuthorizationRequest {
    public let authorizationBaseUrl: String
    public let clientId: String
    public let redirectUrl: String
    public let responseType: String
    public let scope: String?
    public let state: String
    public let codeChallenge: String?
    public let additionalParameters: [String: String]?

    public init(
        authorizationBaseUrl: String,
        clientId: String,
        redirectUrl: String,
        state: String,
        responseType: String = "code",
        scope: String? = nil,
        codeChallenge: String? = nil,
        additionalParameters: [String: String]? = nil
    ) {
        self.authorizationBaseUrl = authorizationBaseUrl
        self.clientId = clientId
        self.redirectUrl = redirectUrl
        self.responseType = responseType
        self.scope = scope
        self.state = state
        self.codeChallenge = codeChallenge
        self.additionalParameters = additionalParameters
    }
}

public struct LogoutRequest {
    public let endSessionEndpoint: String
    public let idTokenHint: String?
    public let postLogoutRedirectUri: String?
    public let clientId: String?
    public let state: String?
    public let additionalParameters: [String: String]?

    public init(
        endSessionEndpoint: String,
        idTokenHint: String? = nil,
        postLogoutRedirectUri: String? = nil,
        clientId: String? = nil,
        state: String? = nil,
        additionalParameters: [String: String]? = nil
    ) {
        self.endSessionEndpoint = endSessionEndpoint
        self.idTokenHint = idTokenHint
        self.postLogoutRedirectUri = postLogoutRedirectUri
        self.clientId = clientId
        self.state = state
        self.additionalParameters = additionalParameters
    }
}

struct AuthCallbackContext {
    let expectedState: String
    let codeVerifier: String?
    let clientId: String
    let clientSecret: String?
    let redirectUrl: String
    let accessTokenEndpoint: String?
    let additionalTokenParameters: [String: String]?
}
