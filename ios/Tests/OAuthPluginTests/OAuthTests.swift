import XCTest
@testable import OAuthPlugin

class OAuthTests: XCTestCase {
    func testGetPluginVersion() {
        let implementation = OAuth()
        XCTAssertEqual("9.0.0", implementation.getPluginVersion())
    }

    func testPkceRfc7636TestVector() {
        let implementation = OAuth()
        // RFC 7636 Appendix B test vector
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        let expectedChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

        let challenge = implementation.generateCodeChallenge(codeVerifier: verifier)
        XCTAssertEqual(challenge, expectedChallenge)
    }

    func testGenerateCodeVerifierLengthAndCharset() throws {
        let implementation = OAuth()
        let verifier = try implementation.generateCodeVerifier()
        XCTAssertGreaterThanOrEqual(verifier.count, 43)
        XCTAssertLessThanOrEqual(verifier.count, 128)
        XCTAssertFalse(verifier.contains("+"))
        XCTAssertFalse(verifier.contains("/"))
        XCTAssertFalse(verifier.contains("="))
    }

    func testNormalizeDiscoveryURL() throws {
        let implementation = OAuth()
        let fromIssuer = try implementation.normalizeDiscoveryURL("https://accounts.example.com/")
        XCTAssertEqual(
            fromIssuer.absoluteString,
            "https://accounts.example.com/.well-known/openid-configuration"
        )

        let alreadyFull = try implementation.normalizeDiscoveryURL(
            "https://accounts.example.com/.well-known/openid-configuration"
        )
        XCTAssertEqual(
            alreadyFull.absoluteString,
            "https://accounts.example.com/.well-known/openid-configuration"
        )
    }

    func testBuildAuthorizationURL() throws {
        let implementation = OAuth()
        let request = AuthorizationRequest(
            authorizationBaseUrl: "https://idp.example.com/oauth2/authorize",
            clientId: "client-123",
            redirectUrl: "app.capgo.oauth://callback",
            state: "state-xyz",
            responseType: "code",
            scope: "openid profile email",
            codeChallenge: "challenge-abc",
            additionalParameters: ["prompt": "login", "audience": "https://api.example.com"]
        )
        let url = try implementation.buildAuthorizationURL(request)

        let components = try XCTUnwrap(URLComponents(url: url, resolvingAgainstBaseURL: false))
        let params = Dictionary(uniqueKeysWithValues: (components.queryItems ?? []).map { ($0.name, $0.value ?? "") })
        XCTAssertEqual(params["client_id"], "client-123")
        XCTAssertEqual(params["redirect_uri"], "app.capgo.oauth://callback")
        XCTAssertEqual(params["response_type"], "code")
        XCTAssertEqual(params["scope"], "openid profile email")
        XCTAssertEqual(params["state"], "state-xyz")
        XCTAssertEqual(params["code_challenge"], "challenge-abc")
        XCTAssertEqual(params["code_challenge_method"], "S256")
        XCTAssertEqual(params["prompt"], "login")
        XCTAssertEqual(params["audience"], "https://api.example.com")
    }

    func testExtractCallbackParametersQueryAndFragment() throws {
        let implementation = OAuth()
        let callbackURL = try XCTUnwrap(
            URL(string: "app.capgo.oauth://callback?code=auth-code-1&state=s123#access_token=tok&state=ignored")
        )
        let params = implementation.extractCallbackParameters(from: callbackURL)
        XCTAssertEqual(params["code"], "auth-code-1")
        XCTAssertEqual(params["state"], "s123")
        XCTAssertEqual(params["access_token"], "tok")
    }

    func testNormalizeDiscoveryURLRejectsNonHTTPS() {
        let implementation = OAuth()
        XCTAssertThrowsError(try implementation.normalizeDiscoveryURL("http://issuer.example.com"))
        XCTAssertThrowsError(try implementation.normalizeDiscoveryURL("ftp://issuer.example.com"))
        XCTAssertThrowsError(
            try implementation.normalizeDiscoveryURL("http://issuer.example.com/.well-known/openid-configuration")
        )
    }

    func testExpectedIssuerStripsWellKnownSuffixAndTrailingSlash() throws {
        let implementation = OAuth()
        XCTAssertEqual(try implementation.expectedIssuer(for: "https://issuer.example.com/"), "https://issuer.example.com")
        XCTAssertEqual(
            try implementation.expectedIssuer(
                for: "https://issuer.example.com/realms/main/.well-known/openid-configuration"
            ),
            "https://issuer.example.com/realms/main"
        )
    }

    func testNormalizeDiscoveryURLKeepsQueryAndAppendsSuffixToPathOnly() throws {
        let implementation = OAuth()
        let full = "https://issuer.example.com/realms/main/.well-known/openid-configuration?tenant=a"
        XCTAssertEqual(
            try implementation.normalizeDiscoveryURL("https://issuer.example.com/realms/main?tenant=a").absoluteString,
            full
        )
        XCTAssertEqual(
            try implementation.normalizeDiscoveryURL("https://issuer.example.com/?tenant=a").absoluteString,
            "https://issuer.example.com/.well-known/openid-configuration?tenant=a"
        )
        XCTAssertEqual(try implementation.normalizeDiscoveryURL(full).absoluteString, full)
        XCTAssertEqual(
            try implementation.normalizeDiscoveryURL(
                "https://issuer.example.com/realms/main/.well-known/openid-configuration/?tenant=a"
            ).absoluteString,
            full
        )
    }

    func testExpectedIssuerIgnoresQuery() throws {
        let implementation = OAuth()
        let urls = [
            "https://issuer.example.com/realms/main/.well-known/openid-configuration?tenant=a",
            "https://issuer.example.com/realms/main?tenant=a"
        ]
        for url in urls {
            XCTAssertEqual(try implementation.expectedIssuer(for: url), "https://issuer.example.com/realms/main")
            try implementation.validateDiscoveryDocument(
                discoveryDocument(issuer: "https://issuer.example.com/realms/main"),
                discoveryUrl: url
            )
            XCTAssertThrowsError(
                try implementation.validateDiscoveryDocument(
                    discoveryDocument(issuer: "https://issuer.example.com/realms/main?tenant=a"),
                    discoveryUrl: url
                )
            )
        }
    }

    private let issuersWithInteriorSuffix = [
        "https://issuer.example.com/tenant/.well-known/openid-configuration/realm",
        "https://issuer.example.com/.well-known/openid-configuration/tenant",
        "https://issuer.example.com/tenant/.well-known/openid-configuration-v2"
    ]

    func testExpectedIssuerStripsOnlyTerminalWellKnownSuffix() throws {
        let implementation = OAuth()
        for issuer in issuersWithInteriorSuffix {
            let full = issuer + "/.well-known/openid-configuration"
            XCTAssertEqual(try implementation.expectedIssuer(for: full), issuer)
            XCTAssertEqual(try implementation.expectedIssuer(for: full + "/"), issuer)
            XCTAssertEqual(try implementation.normalizeDiscoveryURL(issuer).absoluteString, full)
            XCTAssertEqual(try implementation.expectedIssuer(for: issuer), issuer)
        }
    }

    func testValidateDiscoveryDocumentAcceptsIssuerWithInteriorWellKnownSegment() throws {
        let implementation = OAuth()
        for issuer in issuersWithInteriorSuffix {
            let full = issuer + "/.well-known/openid-configuration"
            try implementation.validateDiscoveryDocument(discoveryDocument(issuer: issuer), discoveryUrl: full)
            XCTAssertThrowsError(
                try implementation.validateDiscoveryDocument(
                    discoveryDocument(issuer: "https://issuer.example.com/tenant"),
                    discoveryUrl: full
                )
            )
        }
    }

    private let discoveryUrl = "https://issuer.example.com/.well-known/openid-configuration"

    private func discoveryDocument(
        issuer: String? = "https://issuer.example.com",
        overrides: [String: Any] = [:]
    ) -> [String: Any] {
        var doc: [String: Any] = [
            "authorization_endpoint": "https://issuer.example.com/authorize",
            "token_endpoint": "https://issuer.example.com/token"
        ]
        if let issuer = issuer {
            doc["issuer"] = issuer
        }
        for (key, value) in overrides {
            doc[key] = value
        }
        return doc
    }

    func testValidateDiscoveryDocumentAcceptsMatchingIssuerAndHTTPSEndpoints() throws {
        let implementation = OAuth()
        try implementation.validateDiscoveryDocument(discoveryDocument(), discoveryUrl: discoveryUrl)
        try implementation.validateDiscoveryDocument(
            discoveryDocument(issuer: "https://issuer.example.com/"),
            discoveryUrl: discoveryUrl
        )
    }

    func testValidateDiscoveryDocumentRejectsIssuerMismatch() {
        let implementation = OAuth()
        for issuer in ["https://evil.example.com", "https://issuer.example.com/other", "http://issuer.example.com"] {
            XCTAssertThrowsError(
                try implementation.validateDiscoveryDocument(discoveryDocument(issuer: issuer), discoveryUrl: discoveryUrl)
            )
        }
    }

    func testValidateDiscoveryDocumentRejectsMissingIssuer() {
        let implementation = OAuth()
        XCTAssertThrowsError(
            try implementation.validateDiscoveryDocument(discoveryDocument(issuer: nil), discoveryUrl: discoveryUrl)
        )
        XCTAssertThrowsError(
            try implementation.validateDiscoveryDocument(discoveryDocument(issuer: ""), discoveryUrl: discoveryUrl)
        )
    }

    func testValidateDiscoveryDocumentRejectsNonHTTPSEndpoints() {
        let implementation = OAuth()
        let badTokenEndpoints = [
            "http://issuer.example.com/token",
            "ftp://issuer.example.com/token",
            "//issuer.example.com/token"
        ]
        for bad in badTokenEndpoints {
            XCTAssertThrowsError(
                try implementation.validateDiscoveryDocument(
                    discoveryDocument(overrides: ["token_endpoint": bad]),
                    discoveryUrl: discoveryUrl
                )
            )
        }
        XCTAssertThrowsError(
            try implementation.validateDiscoveryDocument(
                discoveryDocument(overrides: ["jwks_uri": "http://issuer.example.com/jwks"]),
                discoveryUrl: discoveryUrl
            )
        )
    }
}
