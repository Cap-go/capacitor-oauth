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
}
