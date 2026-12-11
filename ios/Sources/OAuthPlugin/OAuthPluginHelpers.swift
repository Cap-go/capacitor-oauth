import AuthenticationServices
import Capacitor
import Foundation

extension OAuthPlugin {
    func buildAuthCodeTokenParameters(code: String, context: AuthCallbackContext) -> [(String, String)] {
        var params: [(String, String)] = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", context.redirectUrl),
            ("client_id", context.clientId)
        ]
        if let secret = context.clientSecret, !secret.isEmpty {
            params.append(("client_secret", secret))
        }
        if let verifier = context.codeVerifier, !verifier.isEmpty {
            params.append(("code_verifier", verifier))
        }
        if let extra = context.additionalTokenParameters {
            for key in extra.keys.sorted() {
                if let value = extra[key] {
                    params.append((key, value))
                }
            }
        }
        return params
    }

    func resolveCallbackWithoutExchange(
        call: CAPPluginCall,
        params: [String: String],
        returnedState: String?
    ) {
        let code = params["code"]
        if let implicitToken = params["access_token"], !implicitToken.isEmpty {
            call.resolve(implementation.parseTokenResponse(params, authorizationCode: code, state: returnedState))
            return
        }
        if let code = code, !code.isEmpty {
            var payload: [String: Any] = ["accessToken": "", "authorizationCode": code, "rawResponse": params]
            if let state = returnedState {
                payload["state"] = state
            }
            call.resolve(payload)
            return
        }
        call.reject("Authorization callback did not contain a code or access_token")
    }

    func createWebAuthSession(
        url: URL,
        redirectUrl: String?,
        completionHandler: @escaping (URL?, Error?) -> Void
    ) -> ASWebAuthenticationSession {
        if let redirectUrl = redirectUrl,
           let parsed = URL(string: redirectUrl),
           let scheme = parsed.scheme?.lowercased() {
            if scheme == "https", let host = parsed.host {
                if #available(iOS 17.4, *) {
                    let callback = ASWebAuthenticationSession.Callback.https(
                        host: host,
                        path: parsed.path.isEmpty ? "/" : parsed.path
                    )
                    return ASWebAuthenticationSession(
                        url: url,
                        callback: callback,
                        completionHandler: completionHandler
                    )
                }
            }
            return ASWebAuthenticationSession(
                url: url,
                callbackURLScheme: scheme,
                completionHandler: completionHandler
            )
        }
        return ASWebAuthenticationSession(
            url: url,
            callbackURLScheme: nil,
            completionHandler: completionHandler
        )
    }

    func rejectSessionError(_ call: CAPPluginCall, error: Error, cancelMessage: String) {
        let nsError = error as NSError
        if nsError.domain == ASWebAuthenticationSessionErrorDomain &&
            nsError.code == ASWebAuthenticationSessionError.canceledLogin.rawValue {
            call.reject(cancelMessage, "USER_CANCELLED")
        } else {
            call.reject(error.localizedDescription)
        }
    }

    func stringDictionary(from object: JSObject?) -> [String: String]? {
        guard let object = object else { return nil }
        var dict: [String: String] = [:]
        for (key, value) in object {
            dict[key] = (value as? String) ?? "\(value)"
        }
        return dict.isEmpty ? nil : dict
    }

    func performTokenRefresh(
        call: CAPPluginCall,
        tokenEndpoint: String,
        clientId: String,
        refreshToken: String
    ) {
        var params: [(String, String)] = [
            ("grant_type", "refresh_token"),
            ("refresh_token", refreshToken),
            ("client_id", clientId)
        ]
        if let secret = call.getString("clientSecret"), !secret.isEmpty {
            params.append(("client_secret", secret))
        }
        if let scope = call.getString("scope"), !scope.isEmpty {
            params.append(("scope", scope))
        }
        if let extra = stringDictionary(from: call.getObject("additionalParameters")) {
            for key in extra.keys.sorted() {
                if let value = extra[key] {
                    params.append((key, value))
                }
            }
        }
        implementation.exchangeToken(tokenEndpoint: tokenEndpoint, parameters: params) { result in
            switch result {
            case .success(let payload):
                call.resolve(payload)
            case .failure(let error):
                call.reject(error.localizedDescription)
            }
        }
    }

    func startLogoutSession(call: CAPPluginCall, endSessionEndpoint: String) {
        let postLogoutRedirectUri = call.getString("postLogoutRedirectUri")
        let prefersEphemeral = call.getBool("prefersEphemeralWebBrowserSession") ?? false
        let request = LogoutRequest(
            endSessionEndpoint: endSessionEndpoint,
            idTokenHint: call.getString("idTokenHint"),
            postLogoutRedirectUri: postLogoutRedirectUri,
            clientId: call.getString("clientId"),
            state: call.getString("state"),
            additionalParameters: stringDictionary(from: call.getObject("additionalParameters"))
        )

        let logoutURL: URL
        do {
            logoutURL = try implementation.buildLogoutURL(request)
        } catch {
            call.reject(error.localizedDescription)
            return
        }

        DispatchQueue.main.async { [weak self] in
            guard let self = self else { return }
            let session = self.createWebAuthSession(url: logoutURL, redirectUrl: postLogoutRedirectUri) { [weak self] _, error in
                guard let self = self else { return }
                self.activeSession = nil
                if let error = error {
                    self.rejectSessionError(call, error: error, cancelMessage: "User cancelled logout")
                    return
                }
                call.resolve()
            }
            session.presentationContextProvider = self
            session.prefersEphemeralWebBrowserSession = prefersEphemeral
            self.activeSession = session
            if !session.start() {
                self.activeSession = nil
                call.reject("Failed to start ASWebAuthenticationSession for logout")
            }
        }
    }
}
