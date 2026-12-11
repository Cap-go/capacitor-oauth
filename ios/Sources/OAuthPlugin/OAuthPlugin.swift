import AuthenticationServices
import Capacitor
import Foundation
import UIKit

@objc(OAuthPlugin)
public class OAuthPlugin: CAPPlugin, CAPBridgedPlugin, ASWebAuthenticationPresentationContextProviding {
    public let identifier = "OAuthPlugin"
    public let jsName = "OAuth"
    public let pluginMethods: [CAPPluginMethod] = [
        CAPPluginMethod(name: "authenticate", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "refreshToken", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "logout", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "discoverConfiguration", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "getPluginVersion", returnType: CAPPluginReturnPromise)
    ]

    let implementation = OAuth()
    var activeSession: ASWebAuthenticationSession?

    public func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        if let window = bridge?.webView?.window {
            return window
        }
        if let scene = UIApplication.shared.connectedScenes.first as? UIWindowScene,
           let window = scene.windows.first(where: { $0.isKeyWindow }) ?? scene.windows.first {
            return window
        }
        return ASPresentationAnchor()
    }

    @objc func authenticate(_ call: CAPPluginCall) {
        guard let clientId = call.getString("clientId"), !clientId.isEmpty else {
            call.reject("clientId is required")
            return
        }
        guard let redirectUrl = call.getString("redirectUrl"), !redirectUrl.isEmpty else {
            call.reject("redirectUrl is required")
            return
        }

        let explicitAuth = call.getString("authorizationBaseUrl")
        let explicitToken = call.getString("accessTokenEndpoint")
        let needsDiscovery = (explicitAuth?.isEmpty != false) || (explicitToken?.isEmpty != false)

        if let discoveryUrl = call.getString("discoveryUrl"), !discoveryUrl.isEmpty, needsDiscovery {
            implementation.discoverConfiguration(discoveryUrl: discoveryUrl) { [weak self] result in
                guard let self = self else { return }
                switch result {
                case .success(let doc):
                    let authUrl = explicitAuth?.isEmpty == false ? explicitAuth : doc["authorizationEndpoint"] as? String
                    let tokenUrl = explicitToken?.isEmpty == false ? explicitToken : doc["tokenEndpoint"] as? String
                    self.startAuthentication(call: call, authUrl: authUrl, tokenUrl: tokenUrl)
                case .failure(let error):
                    call.reject(error.localizedDescription)
                }
            }
            return
        }

        startAuthentication(call: call, authUrl: explicitAuth, tokenUrl: explicitToken)
    }

    @objc func refreshToken(_ call: CAPPluginCall) {
        guard let refreshToken = call.getString("refreshToken"), !refreshToken.isEmpty else {
            call.reject("refreshToken is required")
            return
        }
        guard let clientId = call.getString("clientId"), !clientId.isEmpty else {
            call.reject("clientId is required")
            return
        }

        if let tokenEndpoint = call.getString("accessTokenEndpoint"), !tokenEndpoint.isEmpty {
            performTokenRefresh(call: call, tokenEndpoint: tokenEndpoint, clientId: clientId, refreshToken: refreshToken)
            return
        }

        guard let discoveryUrl = call.getString("discoveryUrl"), !discoveryUrl.isEmpty else {
            call.reject("accessTokenEndpoint or discoveryUrl is required")
            return
        }

        implementation.discoverConfiguration(discoveryUrl: discoveryUrl) { [weak self] result in
            guard let self = self else { return }
            switch result {
            case .success(let doc):
                guard let tokenEndpoint = doc["tokenEndpoint"] as? String, !tokenEndpoint.isEmpty else {
                    call.reject("OIDC discovery document is missing token_endpoint")
                    return
                }
                self.performTokenRefresh(call: call, tokenEndpoint: tokenEndpoint, clientId: clientId, refreshToken: refreshToken)
            case .failure(let error):
                call.reject(error.localizedDescription)
            }
        }
    }

    @objc func logout(_ call: CAPPluginCall) {
        if let endSession = call.getString("endSessionEndpoint"), !endSession.isEmpty {
            startLogoutSession(call: call, endSessionEndpoint: endSession)
            return
        }

        guard let discoveryUrl = call.getString("discoveryUrl"), !discoveryUrl.isEmpty else {
            call.reject("endSessionEndpoint or discoveryUrl is required")
            return
        }

        implementation.discoverConfiguration(discoveryUrl: discoveryUrl) { [weak self] result in
            guard let self = self else { return }
            switch result {
            case .success(let doc):
                guard let endSession = doc["endSessionEndpoint"] as? String, !endSession.isEmpty else {
                    call.reject("OIDC discovery document is missing end_session_endpoint")
                    return
                }
                self.startLogoutSession(call: call, endSessionEndpoint: endSession)
            case .failure(let error):
                call.reject(error.localizedDescription)
            }
        }
    }

    @objc func discoverConfiguration(_ call: CAPPluginCall) {
        guard let discoveryUrl = call.getString("discoveryUrl"), !discoveryUrl.isEmpty else {
            call.reject("discoveryUrl is required")
            return
        }
        implementation.discoverConfiguration(discoveryUrl: discoveryUrl) { result in
            switch result {
            case .success(let doc):
                call.resolve(doc)
            case .failure(let error):
                call.reject(error.localizedDescription)
            }
        }
    }

    @objc func getPluginVersion(_ call: CAPPluginCall) {
        call.resolve(["version": implementation.getPluginVersion()])
    }

    private func startAuthentication(call: CAPPluginCall, authUrl: String?, tokenUrl: String?) {
        guard let authorizationBaseUrl = authUrl, !authorizationBaseUrl.isEmpty,
              let clientId = call.getString("clientId"),
              let redirectUrl = call.getString("redirectUrl") else {
            call.reject("authorizationBaseUrl or discoveryUrl is required")
            return
        }

        let responseType = call.getString("responseType") ?? "code"
        let pkceEnabled = call.getBool("pkceEnabled") ?? true
        let prefersEphemeral = call.getBool("prefersEphemeralWebBrowserSession") ?? false

        do {
            let state = try call.getString("state") ?? implementation.generateState()
            let shouldUsePkce = pkceEnabled && responseType.split(separator: " ").contains("code")
            let codeVerifier = shouldUsePkce ? try implementation.generateCodeVerifier() : nil
            let codeChallenge = codeVerifier.map { implementation.generateCodeChallenge(codeVerifier: $0) }

            let request = AuthorizationRequest(
                authorizationBaseUrl: authorizationBaseUrl,
                clientId: clientId,
                redirectUrl: redirectUrl,
                state: state,
                responseType: responseType,
                scope: call.getString("scope"),
                codeChallenge: codeChallenge,
                additionalParameters: stringDictionary(from: call.getObject("additionalParameters"))
            )
            let url = try implementation.buildAuthorizationURL(request)
            let context = AuthCallbackContext(
                expectedState: state,
                codeVerifier: codeVerifier,
                clientId: clientId,
                clientSecret: call.getString("clientSecret"),
                redirectUrl: redirectUrl,
                accessTokenEndpoint: tokenUrl,
                additionalTokenParameters: stringDictionary(from: call.getObject("additionalTokenParameters"))
            )
            launchAuthSession(url: url, redirectUrl: redirectUrl, prefersEphemeral: prefersEphemeral, call: call, context: context)
        } catch {
            call.reject(error.localizedDescription)
        }
    }

    private func launchAuthSession(
        url: URL,
        redirectUrl: String,
        prefersEphemeral: Bool,
        call: CAPPluginCall,
        context: AuthCallbackContext
    ) {
        DispatchQueue.main.async { [weak self] in
            guard let self = self else { return }
            let session = self.createWebAuthSession(url: url, redirectUrl: redirectUrl) { [weak self] callbackURL, error in
                guard let self = self else { return }
                self.activeSession = nil
                if let error = error {
                    self.rejectSessionError(call, error: error, cancelMessage: OAuthError.cancelled.localizedDescription)
                    return
                }
                guard let callbackURL = callbackURL else {
                    call.reject("Authentication session finished without a callback URL")
                    return
                }
                self.handleAuthCallback(call: call, callbackURL: callbackURL, context: context)
            }
            session.presentationContextProvider = self
            session.prefersEphemeralWebBrowserSession = prefersEphemeral
            self.activeSession = session
            if !session.start() {
                self.activeSession = nil
                call.reject("Failed to start ASWebAuthenticationSession")
            }
        }
    }

    private func handleAuthCallback(call: CAPPluginCall, callbackURL: URL, context: AuthCallbackContext) {
        let params = implementation.extractCallbackParameters(from: callbackURL)
        if let oauthError = params["error"], !oauthError.isEmpty {
            let message = OAuthError.providerError(oauthError, params["error_description"]).localizedDescription
            call.reject(message, oauthError)
            return
        }

        let returnedState = params["state"]
        guard returnedState == context.expectedState else {
            call.reject(OAuthError.stateMismatch.localizedDescription, "STATE_MISMATCH")
            return
        }

        if let code = params["code"], !code.isEmpty,
           let tokenEndpoint = context.accessTokenEndpoint, !tokenEndpoint.isEmpty {
            let tokenParams = buildAuthCodeTokenParameters(code: code, context: context)
            implementation.exchangeToken(
                tokenEndpoint: tokenEndpoint,
                parameters: tokenParams,
                authorizationCode: code,
                state: returnedState
            ) { result in
                switch result {
                case .success(let payload):
                    call.resolve(payload)
                case .failure(let error):
                    call.reject(error.localizedDescription)
                }
            }
            return
        }

        resolveCallbackWithoutExchange(call: call, params: params, returnedState: returnedState)
    }
}
