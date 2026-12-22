package app.capgo.oauth

import com.getcapacitor.JSObject
import java.io.BufferedReader
import java.io.InputStream
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.net.URLDecoder
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

class OAuthException(
    message: String,
    val code: String? = null,
    cause: Throwable? = null,
) : Exception(message, cause)

class OAuth {

    companion object {
        private const val PLUGIN_VERSION = "9.0.0"
        private const val WELL_KNOWN_SUFFIX = "/.well-known/openid-configuration"
        private val DISCOVERY_ENDPOINT_FIELDS = listOf(
            "authorization_endpoint",
            "token_endpoint",
            "end_session_endpoint",
            "userinfo_endpoint",
            "revocation_endpoint",
            "jwks_uri",
        )
        private const val CONNECT_TIMEOUT_MS = 30_000
        private const val READ_TIMEOUT_MS = 30_000
        private val secureRandom = SecureRandom()
    }

    fun getPluginVersion(): String {
        return PLUGIN_VERSION
    }

    fun generateRandomBase64Url(byteCount: Int): String {
        val bytes = ByteArray(byteCount)
        secureRandom.nextBytes(bytes)
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    }

    fun generateCodeVerifier(): String {
        return generateRandomBase64Url(64)
    }

    fun generateCodeChallenge(codeVerifier: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(codeVerifier.toByteArray(StandardCharsets.US_ASCII))
        return Base64.getUrlEncoder().withoutPadding().encodeToString(digest)
    }

    fun generateState(): String {
        return generateRandomBase64Url(32)
    }

    fun normalizeDiscoveryUrl(discoveryUrl: String): String {
        val trimmed = discoveryUrl.trim()
        if (trimmed.isEmpty()) {
            throw OAuthException("discoveryUrl is required")
        }
        requireHttpsUrl(trimmed, "discoveryUrl")
        val uri = URI(trimmed)
        val path = (uri.rawPath ?: "").trimEnd('/')
        val newPath = if (path.endsWith(WELL_KNOWN_SUFFIX)) path else "$path$WELL_KNOWN_SUFFIX"
        val query = uri.rawQuery?.let { "?$it" } ?: ""
        return "${uri.scheme}://${uri.rawAuthority}$newPath$query"
    }

    /**
     * Throws unless [value] is an absolute https URL with a host.
     */
    fun requireHttpsUrl(value: String, label: String) {
        val uri = try {
            URI(value)
        } catch (e: Exception) {
            throw OAuthException("Invalid $label: $value", cause = e)
        }
        if (uri.scheme.isNullOrBlank() || uri.host.isNullOrBlank()) {
            throw OAuthException("Invalid $label: $value")
        }
        if (!uri.scheme.equals("https", ignoreCase = true)) {
            throw OAuthException("$label must be an https URL: $value")
        }
    }

    /**
     * The issuer implied by a discovery URL: scheme, authority and path without the terminal
     * /.well-known/openid-configuration suffix, and without any query string. An earlier occurrence
     * inside the issuer path is kept.
     */
    fun expectedIssuerFor(discoveryUrl: String): String {
        val uri = URI(normalizeDiscoveryUrl(discoveryUrl))
        val path = uri.rawPath.removeSuffix(WELL_KNOWN_SUFFIX)
        return "${uri.scheme}://${uri.rawAuthority}$path".trimEnd('/')
    }

    /**
     * Validates the fields of a fetched discovery document (OpenID Connect Discovery 1.0, section 4.3).
     * The document issuer must match the issuer implied by the discovery URL and every endpoint
     * present in the document must be an https URL. Throws [OAuthException] when a check fails.
     */
    fun validateDiscoveryDocument(issuer: String?, endpoints: Map<String, String?>, discoveryUrl: String) {
        if (issuer.isNullOrEmpty()) {
            throw OAuthException("OIDC discovery document is missing issuer")
        }
        val expected = expectedIssuerFor(discoveryUrl)
        if (issuer.trimEnd('/') != expected) {
            throw OAuthException("OIDC discovery issuer mismatch: expected $expected but the document reports $issuer")
        }
        endpoints.forEach { (field, value) ->
            if (value != null) {
                requireHttpsUrl(value, "OIDC discovery $field")
            }
        }
    }

    fun buildAuthorizationUrl(
        authorizationBaseUrl: String,
        clientId: String,
        redirectUrl: String,
        responseType: String,
        scope: String?,
        state: String,
        codeChallenge: String?,
        additionalParameters: Map<String, String>?,
    ): String {
        val params = LinkedHashMap<String, String>()
        params["client_id"] = clientId
        params["redirect_uri"] = redirectUrl
        params["response_type"] = responseType
        params["state"] = state
        if (!scope.isNullOrBlank()) {
            params["scope"] = scope
        }
        if (!codeChallenge.isNullOrBlank()) {
            params["code_challenge"] = codeChallenge
            params["code_challenge_method"] = "S256"
        }
        if (!additionalParameters.isNullOrEmpty()) {
            additionalParameters.toSortedMap().forEach { (key, value) ->
                params[key] = value
            }
        }
        return appendQueryParameters(authorizationBaseUrl, params)
    }

    fun buildLogoutUrl(
        endSessionEndpoint: String,
        idTokenHint: String?,
        postLogoutRedirectUri: String?,
        clientId: String?,
        state: String?,
        additionalParameters: Map<String, String>?,
    ): String {
        val params = LinkedHashMap<String, String>()
        if (!idTokenHint.isNullOrBlank()) {
            params["id_token_hint"] = idTokenHint
        }
        if (!postLogoutRedirectUri.isNullOrBlank()) {
            params["post_logout_redirect_uri"] = postLogoutRedirectUri
        }
        if (!clientId.isNullOrBlank()) {
            params["client_id"] = clientId
        }
        if (!state.isNullOrBlank()) {
            params["state"] = state
        }
        if (!additionalParameters.isNullOrEmpty()) {
            additionalParameters.toSortedMap().forEach { (key, value) ->
                params[key] = value
            }
        }
        return appendQueryParameters(endSessionEndpoint, params)
    }

    fun extractCallbackParameters(callbackUrl: String): Map<String, String> {
        val uri = try {
            URI(callbackUrl)
        } catch (e: Exception) {
            return emptyMap()
        }
        val params = LinkedHashMap<String, String>()
        parseQueryString(uri.rawFragment, params)
        parseQueryString(uri.rawQuery, params)
        return params
    }

    fun matchesRedirectUri(callbackUrl: String, expectedRedirectUrl: String): Boolean {
        val callbackUri = try {
            URI(callbackUrl)
        } catch (e: Exception) {
            return false
        }
        val expectedUri = try {
            URI(expectedRedirectUrl)
        } catch (e: Exception) {
            return false
        }
        val callbackScheme = callbackUri.scheme ?: return false
        val expectedScheme = expectedUri.scheme ?: return false
        if (!callbackScheme.equals(expectedScheme, ignoreCase = true)) {
            return false
        }
        val expectedHost = expectedUri.host
        if (!expectedHost.isNullOrEmpty()) {
            val callbackHost = callbackUri.host ?: return false
            if (!callbackHost.equals(expectedHost, ignoreCase = true)) {
                return false
            }
        }
        val expectedPath = expectedUri.path
        if (!expectedPath.isNullOrEmpty() && expectedPath != "/") {
            val callbackPath = callbackUri.path ?: ""
            if (!callbackPath.startsWith(expectedPath)) {
                return false
            }
        }
        return true
    }

    fun encodeFormParameters(parameters: List<Pair<String, String>>): String {
        return parameters.joinToString("&") { (key, value) ->
            "${percentEncode(key)}=${percentEncode(value)}"
        }
    }

    fun discoverConfiguration(discoveryUrl: String): JSObject {
        val normalizedUrl = normalizeDiscoveryUrl(discoveryUrl)
        val connection = (URL(normalizedUrl).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            setRequestProperty("Accept", "application/json")
            connectTimeout = CONNECT_TIMEOUT_MS
            readTimeout = READ_TIMEOUT_MS
        }

        try {
            val statusCode = connection.responseCode
            val body = readStream(if (statusCode in 200..299) connection.inputStream else connection.errorStream)
            if (statusCode !in 200..299) {
                throw OAuthException("OIDC discovery failed with HTTP $statusCode")
            }

            val raw = try {
                JSObject(body)
            } catch (e: Exception) {
                throw OAuthException("OIDC discovery response was not valid JSON", cause = e)
            }

            val authorizationEndpoint = raw.getString("authorization_endpoint")
            if (authorizationEndpoint.isNullOrBlank()) {
                throw OAuthException("OIDC discovery document is missing authorization_endpoint")
            }

            validateDiscoveryDocument(
                issuer = raw.getString("issuer"),
                endpoints = DISCOVERY_ENDPOINT_FIELDS.associateWith { raw.getString(it) },
                discoveryUrl = normalizedUrl,
            )

            return JSObject().apply {
                put("issuer", raw.getString("issuer") ?: "")
                put("authorizationEndpoint", authorizationEndpoint)
                raw.getString("token_endpoint")?.let { put("tokenEndpoint", it) }
                raw.getString("end_session_endpoint")?.let { put("endSessionEndpoint", it) }
                raw.getString("userinfo_endpoint")?.let { put("userinfoEndpoint", it) }
                raw.getString("revocation_endpoint")?.let { put("revocationEndpoint", it) }
                raw.getString("jwks_uri")?.let { put("jwksUri", it) }
                put("rawDocument", raw)
            }
        } finally {
            connection.disconnect()
        }
    }

    fun exchangeToken(
        tokenEndpoint: String,
        parameters: List<Pair<String, String>>,
        authorizationCode: String? = null,
        state: String? = null,
    ): JSObject {
        val endpointUrl = try {
            val uri = URI(tokenEndpoint)
            if (uri.scheme.isNullOrBlank() || uri.host.isNullOrBlank()) {
                throw OAuthException("Invalid tokenEndpoint: $tokenEndpoint")
            }
            URL(tokenEndpoint)
        } catch (e: OAuthException) {
            throw e
        } catch (e: Exception) {
            throw OAuthException("Invalid tokenEndpoint: $tokenEndpoint", cause = e)
        }

        val formBody = encodeFormParameters(parameters)
        val connection = (endpointUrl.openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            doOutput = true
            setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
            setRequestProperty("Accept", "application/json")
            connectTimeout = CONNECT_TIMEOUT_MS
            readTimeout = READ_TIMEOUT_MS
        }

        try {
            OutputStreamWriter(connection.outputStream, StandardCharsets.UTF_8).use { writer ->
                writer.write(formBody)
                writer.flush()
            }

            val statusCode = connection.responseCode
            val body = readStream(if (statusCode in 200..299) connection.inputStream else connection.errorStream)
            val raw = parseRawResponseBody(body)

            if (statusCode !in 200..299) {
                val oauthError = raw.getString("error") ?: "HTTP $statusCode"
                val description = raw.getString("error_description") ?: body
                val message = if (description.isNotBlank()) {
                    "Token request failed ($oauthError): $description"
                } else {
                    "Token request failed ($oauthError)"
                }
                throw OAuthException(message, code = oauthError)
            }

            return parseTokenResponse(raw, authorizationCode, state)
        } finally {
            connection.disconnect()
        }
    }

    fun parseTokenResponse(
        raw: JSObject,
        authorizationCode: String? = null,
        state: String? = null,
    ): JSObject {
        return JSObject().apply {
            put("accessToken", raw.getString("access_token") ?: "")
            raw.getString("refresh_token")?.let { put("refreshToken", it) }
            raw.getString("id_token")?.let { put("idToken", it) }
            raw.getString("token_type")?.let { put("tokenType", it) }
            if (raw.has("expires_in") && !raw.isNull("expires_in")) {
                val value = raw.opt("expires_in")
                when (value) {
                    is Number -> put("expiresIn", value.toLong())
                    is String -> value.toLongOrNull()?.let { put("expiresIn", it) }
                }
            }
            raw.getString("scope")?.let { put("scope", it) }
            if (!authorizationCode.isNullOrBlank()) {
                put("authorizationCode", authorizationCode)
            }
            if (!state.isNullOrBlank()) {
                put("state", state)
            }
            put("rawResponse", raw)
        }
    }

    private fun appendQueryParameters(baseUrl: String, newParams: Map<String, String>): String {
        val uri = try {
            URI(baseUrl)
        } catch (e: Exception) {
            throw OAuthException("Invalid URL: $baseUrl", cause = e)
        }
        if (uri.scheme.isNullOrBlank()) {
            throw OAuthException("Invalid URL: $baseUrl")
        }

        val merged = LinkedHashMap<String, String>()
        parseQueryString(uri.rawQuery, merged)
        merged.putAll(newParams)

        val baseWithoutQueryAndFragment = buildString {
            append(uri.scheme)
            append("://")
            if (!uri.rawUserInfo.isNullOrEmpty()) {
                append(uri.rawUserInfo)
                append("@")
            }
            if (!uri.host.isNullOrEmpty()) {
                append(uri.host)
            }
            if (uri.port != -1) {
                append(":")
                append(uri.port)
            }
            if (!uri.rawPath.isNullOrEmpty()) {
                append(uri.rawPath)
            }
        }

        val queryPart = if (merged.isEmpty()) {
            ""
        } else {
            "?" + merged.entries.joinToString("&") { (key, value) ->
                "${percentEncode(key)}=${percentEncode(value)}"
            }
        }

        val fragmentPart = if (uri.rawFragment.isNullOrEmpty()) "" else "#${uri.rawFragment}"
        return "$baseWithoutQueryAndFragment$queryPart$fragmentPart"
    }

    private fun parseQueryString(raw: String?, destination: MutableMap<String, String>) {
        if (raw.isNullOrEmpty()) {
            return
        }
        for (pair in raw.split("&")) {
            if (pair.isEmpty()) continue
            val idx = pair.indexOf('=')
            val key = if (idx >= 0) pair.substring(0, idx) else pair
            val value = if (idx >= 0) pair.substring(idx + 1) else ""
            val decodedKey = URLDecoder.decode(key, StandardCharsets.UTF_8.name())
            val decodedValue = URLDecoder.decode(value, StandardCharsets.UTF_8.name())
            destination[decodedKey] = decodedValue
        }
    }

    private fun percentEncode(value: String): String {
        return URLEncoder.encode(value, StandardCharsets.UTF_8.name())
            .replace("+", "%20")
            .replace("*", "%2A")
            .replace("%7E", "~")
    }

    private fun readStream(stream: InputStream?): String {
        if (stream == null) return ""
        return BufferedReader(InputStreamReader(stream, StandardCharsets.UTF_8)).use { reader ->
            reader.readText()
        }
    }

    private fun parseRawResponseBody(body: String): JSObject {
        if (body.isBlank()) {
            return JSObject()
        }
        return try {
            JSObject(body)
        } catch (e: Exception) {
            val map = LinkedHashMap<String, String>()
            parseQueryString(body, map)
            JSObject().apply {
                map.forEach { (key, value) -> put(key, value) }
            }
        }
    }
}
