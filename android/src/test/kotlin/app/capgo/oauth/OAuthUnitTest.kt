package app.capgo.oauth

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.URI

class OAuthUnitTest {

    private val oauth = OAuth()

    @Test
    fun getPluginVersion_returnsExpectedVersion() {
        assertEquals("9.0.0", oauth.getPluginVersion())
    }

    @Test
    fun generateCodeChallenge_matchesRfc7636AppendixBTestVector() {
        // RFC 7636 Appendix B test vector
        val verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        val expectedChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

        assertEquals(expectedChallenge, oauth.generateCodeChallenge(verifier))
    }

    @Test
    fun generateCodeVerifier_producesValidUrlSafeString() {
        val verifier = oauth.generateCodeVerifier()
        assertTrue("Verifier must be at least 43 characters", verifier.length >= 43)
        assertTrue("Verifier must be at most 128 characters", verifier.length <= 128)
        assertFalse("Verifier must not contain '+'", verifier.contains('+'))
        assertFalse("Verifier must not contain '/'", verifier.contains('/'))
        assertFalse("Verifier must not contain '='", verifier.contains('='))
    }

    @Test
    fun normalizeDiscoveryUrl_appendsWellKnownPathWhenMissing() {
        assertEquals(
            "https://issuer.example.com/.well-known/openid-configuration",
            oauth.normalizeDiscoveryUrl("https://issuer.example.com/"),
        )
        assertEquals(
            "https://issuer.example.com/realms/main/.well-known/openid-configuration",
            oauth.normalizeDiscoveryUrl("https://issuer.example.com/realms/main/.well-known/openid-configuration"),
        )
    }

    @Test
    fun buildAuthorizationUrl_includesPkceAndAdditionalParameters() {
        val url = oauth.buildAuthorizationUrl(
            authorizationBaseUrl = "https://idp.example.com/oauth2/authorize",
            clientId = "client-123",
            redirectUrl = "app.capgo.oauth://callback",
            responseType = "code",
            scope = "openid profile email",
            state = "state-xyz",
            codeChallenge = "challenge-abc",
            additionalParameters = mapOf(
                "prompt" to "login",
                "audience" to "https://api.example.com",
            ),
        )

        val uri = URI(url)
        assertEquals("https", uri.scheme)
        assertEquals("idp.example.com", uri.host)
        assertEquals("/oauth2/authorize", uri.path)

        val params = oauth.extractCallbackParameters(url)
        assertEquals("client-123", params["client_id"])
        assertEquals("app.capgo.oauth://callback", params["redirect_uri"])
        assertEquals("code", params["response_type"])
        assertEquals("openid profile email", params["scope"])
        assertEquals("state-xyz", params["state"])
        assertEquals("challenge-abc", params["code_challenge"])
        assertEquals("S256", params["code_challenge_method"])
        assertEquals("login", params["prompt"])
        assertEquals("https://api.example.com", params["audience"])
    }

    @Test
    fun buildLogoutUrl_appendsOidcEndSessionParameters() {
        val url = oauth.buildLogoutUrl(
            endSessionEndpoint = "https://idp.example.com/oauth2/logout",
            idTokenHint = "eyJhbGciOiJSUzI1NiJ9.payload.sig",
            postLogoutRedirectUri = "app.capgo.oauth://logout",
            clientId = "client-123",
            state = "logout-state",
            additionalParameters = mapOf("federated" to "true"),
        )

        val params = oauth.extractCallbackParameters(url)
        assertEquals("eyJhbGciOiJSUzI1NiJ9.payload.sig", params["id_token_hint"])
        assertEquals("app.capgo.oauth://logout", params["post_logout_redirect_uri"])
        assertEquals("client-123", params["client_id"])
        assertEquals("logout-state", params["state"])
        assertEquals("true", params["federated"])
    }

    @Test
    fun extractCallbackParameters_parsesQueryAndFragmentWithQueryPrecedence() {
        val params = oauth.extractCallbackParameters(
            "app.capgo.oauth://callback?code=auth-code-1&state=s123#access_token=tok&state=ignored",
        )
        assertEquals("auth-code-1", params["code"])
        assertEquals("s123", params["state"])
        assertEquals("tok", params["access_token"])
    }

    @Test
    fun matchesRedirectUri_validatesSchemeHostAndPath() {
        assertTrue(
            oauth.matchesRedirectUri(
                "app.capgo.oauth://callback?code=123&state=abc",
                "app.capgo.oauth://callback",
            ),
        )
        assertTrue(
            oauth.matchesRedirectUri(
                "https://app.example.com/oauth/callback?code=123",
                "https://app.example.com/oauth/callback",
            ),
        )
        assertFalse(
            oauth.matchesRedirectUri(
                "other.scheme://callback?code=123",
                "app.capgo.oauth://callback",
            ),
        )
    }

    @Test
    fun encodeFormParameters_percentEncodesValues() {
        val encoded = oauth.encodeFormParameters(
            listOf(
                "grant_type" to "authorization_code",
                "redirect_uri" to "app.capgo.oauth://callback",
                "scope" to "openid profile",
            ),
        )
        assertEquals(
            "grant_type=authorization_code&redirect_uri=app.capgo.oauth%3A%2F%2Fcallback&scope=openid%20profile",
            encoded,
        )
    }

    @Test
    fun normalizeDiscoveryUrl_rejectsNonHttpsSchemes() {
        listOf(
            "http://issuer.example.com",
            "ftp://issuer.example.com",
            "http://issuer.example.com/.well-known/openid-configuration",
        ).forEach { url ->
            assertThrows(OAuthException::class.java) { oauth.normalizeDiscoveryUrl(url) }
        }
    }

    @Test
    fun expectedIssuerFor_stripsWellKnownSuffixAndTrailingSlash() {
        assertEquals("https://issuer.example.com", oauth.expectedIssuerFor("https://issuer.example.com/"))
        assertEquals(
            "https://issuer.example.com/realms/main",
            oauth.expectedIssuerFor("https://issuer.example.com/realms/main/.well-known/openid-configuration"),
        )
    }

    @Test
    fun normalizeDiscoveryUrl_keepsQueryAndAppendsSuffixToPathOnly() {
        assertEquals(
            "https://issuer.example.com/realms/main/.well-known/openid-configuration?tenant=a",
            oauth.normalizeDiscoveryUrl("https://issuer.example.com/realms/main?tenant=a"),
        )
        assertEquals(
            "https://issuer.example.com/.well-known/openid-configuration?tenant=a",
            oauth.normalizeDiscoveryUrl("https://issuer.example.com/?tenant=a"),
        )
        val full = "https://issuer.example.com/realms/main/.well-known/openid-configuration?tenant=a"
        assertEquals(full, oauth.normalizeDiscoveryUrl(full))
        assertEquals(
            full,
            oauth.normalizeDiscoveryUrl("https://issuer.example.com/realms/main/.well-known/openid-configuration/?tenant=a"),
        )
    }

    @Test
    fun expectedIssuerFor_ignoresQuery() {
        val urls = listOf(
            "https://issuer.example.com/realms/main/.well-known/openid-configuration?tenant=a",
            "https://issuer.example.com/realms/main?tenant=a",
        )
        urls.forEach { url ->
            assertEquals("https://issuer.example.com/realms/main", oauth.expectedIssuerFor(url))
            oauth.validateDiscoveryDocument("https://issuer.example.com/realms/main", httpsEndpoints(), url)
            assertThrows(OAuthException::class.java) {
                oauth.validateDiscoveryDocument("https://issuer.example.com/realms/main?tenant=a", httpsEndpoints(), url)
            }
        }
    }

    private val issuersWithInteriorSuffix = listOf(
        "https://issuer.example.com/tenant/.well-known/openid-configuration/realm",
        "https://issuer.example.com/.well-known/openid-configuration/tenant",
        "https://issuer.example.com/tenant/.well-known/openid-configuration-v2",
    )

    @Test
    fun expectedIssuerFor_stripsOnlyTerminalWellKnownSuffix() {
        issuersWithInteriorSuffix.forEach { issuer ->
            val full = "$issuer/.well-known/openid-configuration"
            assertEquals(issuer, oauth.expectedIssuerFor(full))
            assertEquals(issuer, oauth.expectedIssuerFor("$full/"))
            assertEquals(full, oauth.normalizeDiscoveryUrl(issuer))
            assertEquals(issuer, oauth.expectedIssuerFor(issuer))
        }
    }

    @Test
    fun validateDiscoveryDocument_acceptsIssuerWithInteriorWellKnownSegment() {
        issuersWithInteriorSuffix.forEach { issuer ->
            val full = "$issuer/.well-known/openid-configuration"
            oauth.validateDiscoveryDocument(issuer, httpsEndpoints(), full)
            assertThrows(OAuthException::class.java) {
                oauth.validateDiscoveryDocument("https://issuer.example.com/tenant", httpsEndpoints(), full)
            }
        }
    }

    private val discoveryUrl = "https://issuer.example.com/.well-known/openid-configuration"

    private fun httpsEndpoints() = mapOf<String, String?>(
        "authorization_endpoint" to "https://issuer.example.com/authorize",
        "token_endpoint" to "https://issuer.example.com/token",
        "end_session_endpoint" to null,
    )

    @Test
    fun validateDiscoveryDocument_acceptsMatchingIssuerAndHttpsEndpoints() {
        oauth.validateDiscoveryDocument("https://issuer.example.com", httpsEndpoints(), discoveryUrl)
        oauth.validateDiscoveryDocument("https://issuer.example.com/", httpsEndpoints(), discoveryUrl)
    }

    @Test
    fun validateDiscoveryDocument_rejectsIssuerMismatch() {
        listOf("https://evil.example.com", "https://issuer.example.com/other", "http://issuer.example.com").forEach { issuer ->
            assertThrows(OAuthException::class.java) {
                oauth.validateDiscoveryDocument(issuer, httpsEndpoints(), discoveryUrl)
            }
        }
    }

    @Test
    fun validateDiscoveryDocument_rejectsMissingIssuer() {
        assertThrows(OAuthException::class.java) {
            oauth.validateDiscoveryDocument(null, httpsEndpoints(), discoveryUrl)
        }
        assertThrows(OAuthException::class.java) {
            oauth.validateDiscoveryDocument("", httpsEndpoints(), discoveryUrl)
        }
    }

    @Test
    fun validateDiscoveryDocument_rejectsNonHttpsEndpoints() {
        listOf("http://issuer.example.com/token", "ftp://issuer.example.com/token", "//issuer.example.com/token", "not a url").forEach { bad ->
            val endpoints = httpsEndpoints() + ("token_endpoint" to bad)
            assertThrows(OAuthException::class.java) {
                oauth.validateDiscoveryDocument("https://issuer.example.com", endpoints, discoveryUrl)
            }
        }
        val badJwks = httpsEndpoints() + ("jwks_uri" to "http://issuer.example.com/jwks")
        assertThrows(OAuthException::class.java) {
            oauth.validateDiscoveryDocument("https://issuer.example.com", badJwks, discoveryUrl)
        }
    }
}
