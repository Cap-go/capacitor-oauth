package app.capgo.oauth

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.Handler
import android.os.Looper
import androidx.browser.customtabs.CustomTabsIntent
import com.getcapacitor.JSObject
import com.getcapacitor.Plugin
import com.getcapacitor.PluginCall
import com.getcapacitor.PluginMethod
import com.getcapacitor.annotation.CapacitorPlugin
import java.util.UUID
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

@CapacitorPlugin(name = "OAuth")
class OAuthPlugin : Plugin() {

    private data class PendingSession(
        val id: String = UUID.randomUUID().toString(),
        val call: PluginCall,
        val isLogout: Boolean,
        val redirectUrl: String?,
        val expectedState: String? = null,
        val codeVerifier: String? = null,
        val clientId: String? = null,
        val clientSecret: String? = null,
        val accessTokenEndpoint: String? = null,
        val additionalTokenParameters: Map<String, String>? = null,
        var wasBackgrounded: Boolean = false,
    )

    private val implementation = OAuth()
    private val executor: ExecutorService = Executors.newCachedThreadPool()
    private val mainHandler = Handler(Looper.getMainLooper())

    @Volatile
    private var pendingSession: PendingSession? = null

    @PluginMethod
    fun authenticate(call: PluginCall) {
        val clientId = call.getString("clientId")
        if (clientId.isNullOrBlank()) {
            call.reject("clientId is required")
            return
        }
        val redirectUrl = call.getString("redirectUrl")
        if (redirectUrl.isNullOrBlank()) {
            call.reject("redirectUrl is required")
            return
        }

        val discoveryUrl = call.getString("discoveryUrl")
        val explicitAuthUrl = call.getString("authorizationBaseUrl")
        val explicitTokenUrl = call.getString("accessTokenEndpoint")

        if (!discoveryUrl.isNullOrBlank() && (explicitAuthUrl.isNullOrBlank() || explicitTokenUrl.isNullOrBlank())) {
            executor.execute {
                try {
                    val discovery = implementation.discoverConfiguration(discoveryUrl)
                    val authUrl = if (!explicitAuthUrl.isNullOrBlank()) {
                        explicitAuthUrl
                    } else {
                        discovery.getString("authorizationEndpoint")
                    }
                    val tokenUrl = if (!explicitTokenUrl.isNullOrBlank()) {
                        explicitTokenUrl
                    } else {
                        discovery.getString("tokenEndpoint")
                    }
                    startAuthentication(call, clientId, redirectUrl, authUrl, tokenUrl)
                } catch (e: OAuthException) {
                    call.reject(e.message ?: "OIDC discovery failed", e.code)
                } catch (e: Exception) {
                    call.reject(e.message ?: "OIDC discovery failed")
                }
            }
            return
        }

        startAuthentication(call, clientId, redirectUrl, explicitAuthUrl, explicitTokenUrl)
    }

    @PluginMethod
    fun refreshToken(call: PluginCall) {
        val refreshToken = call.getString("refreshToken")
        if (refreshToken.isNullOrBlank()) {
            call.reject("refreshToken is required")
            return
        }
        val clientId = call.getString("clientId")
        if (clientId.isNullOrBlank()) {
            call.reject("clientId is required")
            return
        }

        val explicitTokenUrl = call.getString("accessTokenEndpoint")
        val discoveryUrl = call.getString("discoveryUrl")
        val clientSecret = call.getString("clientSecret")
        val scope = call.getString("scope")
        val additionalParameters = toStringMap(call.getObject("additionalParameters"))

        if (explicitTokenUrl.isNullOrBlank() && discoveryUrl.isNullOrBlank()) {
            call.reject("accessTokenEndpoint or discoveryUrl is required")
            return
        }

        executor.execute {
            try {
                val tokenEndpoint = if (!explicitTokenUrl.isNullOrBlank()) {
                    explicitTokenUrl
                } else {
                    val discovery = implementation.discoverConfiguration(discoveryUrl!!)
                    discovery.getString("tokenEndpoint")
                        ?: throw OAuthException("OIDC discovery document is missing token_endpoint")
                }

                val params = mutableListOf(
                    "grant_type" to "refresh_token",
                    "refresh_token" to refreshToken,
                    "client_id" to clientId,
                )
                if (!clientSecret.isNullOrBlank()) {
                    params.add("client_secret" to clientSecret)
                }
                if (!scope.isNullOrBlank()) {
                    params.add("scope" to scope)
                }
                additionalParameters?.toSortedMap()?.forEach { (key, value) ->
                    params.add(key to value)
                }

                val result = implementation.exchangeToken(tokenEndpoint, params)
                call.resolve(result)
            } catch (e: OAuthException) {
                call.reject(e.message ?: "Token refresh failed", e.code)
            } catch (e: Exception) {
                call.reject(e.message ?: "Token refresh failed")
            }
        }
    }

    @PluginMethod
    fun logout(call: PluginCall) {
        val explicitEndSession = call.getString("endSessionEndpoint")
        val discoveryUrl = call.getString("discoveryUrl")

        if (!explicitEndSession.isNullOrBlank()) {
            startLogoutSession(call, explicitEndSession)
            return
        }

        if (discoveryUrl.isNullOrBlank()) {
            call.reject("endSessionEndpoint or discoveryUrl is required")
            return
        }

        executor.execute {
            try {
                val discovery = implementation.discoverConfiguration(discoveryUrl)
                val endSessionEndpoint = discovery.getString("endSessionEndpoint")
                    ?: throw OAuthException("OIDC discovery document is missing end_session_endpoint")
                startLogoutSession(call, endSessionEndpoint)
            } catch (e: OAuthException) {
                call.reject(e.message ?: "OIDC discovery failed", e.code)
            } catch (e: Exception) {
                call.reject(e.message ?: "OIDC discovery failed")
            }
        }
    }

    @PluginMethod
    fun discoverConfiguration(call: PluginCall) {
        val discoveryUrl = call.getString("discoveryUrl")
        if (discoveryUrl.isNullOrBlank()) {
            call.reject("discoveryUrl is required")
            return
        }

        executor.execute {
            try {
                val document = implementation.discoverConfiguration(discoveryUrl)
                call.resolve(document)
            } catch (e: OAuthException) {
                call.reject(e.message ?: "OIDC discovery failed", e.code)
            } catch (e: Exception) {
                call.reject(e.message ?: "OIDC discovery failed")
            }
        }
    }

    @PluginMethod
    fun getPluginVersion(call: PluginCall) {
        val ret = JSObject().apply {
            put("version", implementation.getPluginVersion())
        }
        call.resolve(ret)
    }

    override fun handleOnNewIntent(intent: Intent) {
        super.handleOnNewIntent(intent)
        val callbackUri = intent.data ?: return
        val callbackUrl = callbackUri.toString()

        val session = pendingSession ?: return
        val expectedRedirect = session.redirectUrl
        if (!expectedRedirect.isNullOrBlank() && !implementation.matchesRedirectUri(callbackUrl, expectedRedirect)) {
            return
        }

        pendingSession = null

        if (session.isLogout) {
            session.call.resolve()
            return
        }

        handleAuthCallback(session, callbackUrl)
    }

    override fun handleOnPause() {
        super.handleOnPause()
        pendingSession?.wasBackgrounded = true
    }

    override fun handleOnResume() {
        super.handleOnResume()
        val session = pendingSession ?: return
        if (!session.wasBackgrounded) {
            return
        }

        val sessionId = session.id
        mainHandler.postDelayed({
            val current = pendingSession
            if (current != null && current.id == sessionId) {
                pendingSession = null
                if (current.isLogout) {
                    if (current.redirectUrl.isNullOrBlank()) {
                        current.call.resolve()
                    } else {
                        current.call.reject("User cancelled logout", "USER_CANCELLED")
                    }
                } else {
                    current.call.reject("User cancelled authentication", "USER_CANCELLED")
                }
            }
        }, 400L)
    }

    override fun handleOnDestroy() {
        super.handleOnDestroy()
        pendingSession = null
        executor.shutdownNow()
    }

    private fun startAuthentication(
        call: PluginCall,
        clientId: String,
        redirectUrl: String,
        authorizationBaseUrl: String?,
        accessTokenEndpoint: String?,
    ) {
        if (authorizationBaseUrl.isNullOrBlank()) {
            call.reject("authorizationBaseUrl or discoveryUrl is required")
            return
        }

        val responseType = call.getString("responseType") ?: "code"
        val scope = call.getString("scope")
        val pkceEnabled = call.getBoolean("pkceEnabled", true) ?: true
        val clientSecret = call.getString("clientSecret")
        val additionalParameters = toStringMap(call.getObject("additionalParameters"))
        val additionalTokenParameters = toStringMap(call.getObject("additionalTokenParameters"))
        val state = call.getString("state")?.takeIf { it.isNotBlank() } ?: implementation.generateState()

        val responseTypes = responseType.split(Regex("\\s+"))
        val codeVerifier = if (pkceEnabled && responseTypes.contains("code")) {
            implementation.generateCodeVerifier()
        } else {
            null
        }
        val codeChallenge = codeVerifier?.let { implementation.generateCodeChallenge(it) }

        val authUrl = try {
            implementation.buildAuthorizationUrl(
                authorizationBaseUrl = authorizationBaseUrl,
                clientId = clientId,
                redirectUrl = redirectUrl,
                responseType = responseType,
                scope = scope,
                state = state,
                codeChallenge = codeChallenge,
                additionalParameters = additionalParameters,
            )
        } catch (e: OAuthException) {
            call.reject(e.message ?: "Failed to build authorization URL", e.code)
            return
        }

        val session = PendingSession(
            call = call,
            isLogout = false,
            redirectUrl = redirectUrl,
            expectedState = state,
            codeVerifier = codeVerifier,
            clientId = clientId,
            clientSecret = clientSecret,
            accessTokenEndpoint = accessTokenEndpoint,
            additionalTokenParameters = additionalTokenParameters,
        )

        launchCustomTab(session, authUrl)
    }

    private fun startLogoutSession(call: PluginCall, endSessionEndpoint: String) {
        val idTokenHint = call.getString("idTokenHint")
        val postLogoutRedirectUri = call.getString("postLogoutRedirectUri")
        val clientId = call.getString("clientId")
        val state = call.getString("state")
        val additionalParameters = toStringMap(call.getObject("additionalParameters"))

        val logoutUrl = try {
            implementation.buildLogoutUrl(
                endSessionEndpoint = endSessionEndpoint,
                idTokenHint = idTokenHint,
                postLogoutRedirectUri = postLogoutRedirectUri,
                clientId = clientId,
                state = state,
                additionalParameters = additionalParameters,
            )
        } catch (e: OAuthException) {
            call.reject(e.message ?: "Failed to build logout URL", e.code)
            return
        }

        val session = PendingSession(
            call = call,
            isLogout = true,
            redirectUrl = postLogoutRedirectUri,
        )

        launchCustomTab(session, logoutUrl)
    }

    private fun launchCustomTab(session: PendingSession, url: String) {
        val currentActivity = activity
        if (currentActivity == null) {
            session.call.reject("Activity is not available")
            return
        }

        pendingSession?.let { previous ->
            previous.call.reject("A new OAuth session superseded the previous request", "SESSION_SUPERSEDED")
        }
        pendingSession = session

        currentActivity.runOnUiThread {
            try {
                val uri = Uri.parse(url)
                val customTabsIntent = CustomTabsIntent.Builder().build()
                customTabsIntent.launchUrl(currentActivity, uri)
            } catch (e: ActivityNotFoundException) {
                try {
                    val fallbackIntent = Intent(Intent.ACTION_VIEW, Uri.parse(url))
                    currentActivity.startActivity(fallbackIntent)
                } catch (fallbackError: Exception) {
                    if (pendingSession?.id == session.id) {
                        pendingSession = null
                    }
                    session.call.reject("No browser available to open authentication URL: ${fallbackError.message}")
                }
            } catch (e: Exception) {
                if (pendingSession?.id == session.id) {
                    pendingSession = null
                }
                session.call.reject("Failed to launch authentication browser: ${e.message}")
            }
        }
    }

    private fun handleAuthCallback(session: PendingSession, callbackUrl: String) {
        val params = implementation.extractCallbackParameters(callbackUrl)

        val oauthError = params["error"]
        if (!oauthError.isNullOrBlank()) {
            val description = params["error_description"]
            val message = if (!description.isNullOrBlank()) "$oauthError: $description" else oauthError
            session.call.reject(message, oauthError)
            return
        }

        val returnedState = params["state"]
        if (!session.expectedState.isNullOrBlank() && returnedState != session.expectedState) {
            session.call.reject("OAuth state mismatch (possible CSRF attack)", "STATE_MISMATCH")
            return
        }

        val code = params["code"]
        val implicitAccessToken = params["access_token"]
        val tokenEndpoint = session.accessTokenEndpoint

        if (!code.isNullOrBlank() && !tokenEndpoint.isNullOrBlank()) {
            val tokenParams = mutableListOf(
                "grant_type" to "authorization_code",
                "code" to code,
                "redirect_uri" to (session.redirectUrl ?: ""),
                "client_id" to (session.clientId ?: ""),
            )
            if (!session.clientSecret.isNullOrBlank()) {
                tokenParams.add("client_secret" to session.clientSecret)
            }
            if (!session.codeVerifier.isNullOrBlank()) {
                tokenParams.add("code_verifier" to session.codeVerifier)
            }
            session.additionalTokenParameters?.toSortedMap()?.forEach { (key, value) ->
                tokenParams.add(key to value)
            }

            executor.execute {
                try {
                    val result = implementation.exchangeToken(
                        tokenEndpoint = tokenEndpoint,
                        parameters = tokenParams,
                        authorizationCode = code,
                        state = returnedState,
                    )
                    session.call.resolve(result)
                } catch (e: OAuthException) {
                    session.call.reject(e.message ?: "Token exchange failed", e.code)
                } catch (e: Exception) {
                    session.call.reject(e.message ?: "Token exchange failed")
                }
            }
            return
        }

        val rawParams = JSObject().apply {
            params.forEach { (key, value) -> put(key, value) }
        }

        if (!implicitAccessToken.isNullOrBlank()) {
            val result = implementation.parseTokenResponse(rawParams, code, returnedState)
            session.call.resolve(result)
            return
        }

        if (!code.isNullOrBlank()) {
            val result = JSObject().apply {
                put("accessToken", "")
                put("authorizationCode", code)
                if (!returnedState.isNullOrBlank()) {
                    put("state", returnedState)
                }
                put("rawResponse", rawParams)
            }
            session.call.resolve(result)
            return
        }

        session.call.reject("Authorization callback did not contain a code or access_token")
    }

    private fun toStringMap(jsObject: JSObject?): Map<String, String>? {
        if (jsObject == null) return null
        val map = LinkedHashMap<String, String>()
        val keys = jsObject.keys()
        while (keys.hasNext()) {
            val key = keys.next()
            val value = jsObject.opt(key)
            if (value != null && value != JSObject.NULL) {
                map[key] = value.toString()
            }
        }
        return if (map.isEmpty()) null else map
    }
}
