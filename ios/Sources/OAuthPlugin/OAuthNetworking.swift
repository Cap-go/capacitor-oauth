import Foundation

extension OAuth {
    public func discoverConfiguration(
        discoveryUrl: String,
        completion: @escaping (Result<[String: Any], Error>) -> Void
    ) {
        let url: URL
        do {
            url = try normalizeDiscoveryURL(discoveryUrl)
        } catch {
            completion(.failure(error))
            return
        }

        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.timeoutInterval = 30

        URLSession.shared.dataTask(with: request) { [weak self] data, response, error in
            guard let self = self else { return }
            completion(self.parseDiscoveryResponse(data: data, response: response, error: error, discoveryUrl: url.absoluteString))
        }.resume()
    }

    public func exchangeToken(
        tokenEndpoint: String,
        parameters: [(String, String)],
        authorizationCode: String? = nil,
        state: String? = nil,
        completion: @escaping (Result<[String: Any], Error>) -> Void
    ) {
        guard let url = URL(string: tokenEndpoint), url.scheme != nil, url.host != nil else {
            completion(.failure(OAuthError.invalidURL(tokenEndpoint)))
            return
        }

        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.timeoutInterval = 30
        request.httpBody = formURLEncodedBody(parameters)

        URLSession.shared.dataTask(with: request) { [weak self] data, response, error in
            guard let self = self else { return }
            let result = self.handleTokenHTTPResponse(
                data: data,
                response: response,
                error: error,
                authorizationCode: authorizationCode,
                state: state
            )
            completion(result)
        }.resume()
    }

    private func parseDiscoveryResponse(
        data: Data?,
        response: URLResponse?,
        error: Error?,
        discoveryUrl: String
    ) -> Result<[String: Any], Error> {
        if let error = error {
            return .failure(OAuthError.networkError("OIDC discovery failed: \(error.localizedDescription)"))
        }
        guard let http = response as? HTTPURLResponse else {
            return .failure(OAuthError.invalidResponse("OIDC discovery returned an invalid response"))
        }
        guard (200...299).contains(http.statusCode) else {
            return .failure(OAuthError.networkError("OIDC discovery failed with HTTP \(http.statusCode)"))
        }
        guard let data = data,
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return .failure(OAuthError.invalidResponse("OIDC discovery response was not valid JSON"))
        }
        guard let authEndpoint = json["authorization_endpoint"] as? String, !authEndpoint.isEmpty else {
            return .failure(OAuthError.invalidResponse("OIDC discovery document is missing authorization_endpoint"))
        }
        do {
            try validateDiscoveryDocument(json, discoveryUrl: discoveryUrl)
        } catch {
            return .failure(error)
        }

        var doc: [String: Any] = [
            "issuer": json["issuer"] as? String ?? "",
            "authorizationEndpoint": authEndpoint,
            "rawDocument": json
        ]
        copyString("token_endpoint", to: "tokenEndpoint", from: json, into: &doc)
        copyString("end_session_endpoint", to: "endSessionEndpoint", from: json, into: &doc)
        copyString("userinfo_endpoint", to: "userinfoEndpoint", from: json, into: &doc)
        copyString("revocation_endpoint", to: "revocationEndpoint", from: json, into: &doc)
        copyString("jwks_uri", to: "jwksUri", from: json, into: &doc)
        return .success(doc)
    }

    private func handleTokenHTTPResponse(
        data: Data?,
        response: URLResponse?,
        error: Error?,
        authorizationCode: String?,
        state: String?
    ) -> Result<[String: Any], Error> {
        if let error = error {
            return .failure(OAuthError.networkError("Token request failed: \(error.localizedDescription)"))
        }
        guard let http = response as? HTTPURLResponse else {
            return .failure(OAuthError.invalidResponse("Token endpoint returned an invalid response"))
        }
        let raw = parseRawResponseData(data)
        guard (200...299).contains(http.statusCode) else {
            let oauthError = raw["error"] as? String ?? "HTTP \(http.statusCode)"
            let desc = raw["error_description"] as? String ?? data.flatMap { String(data: $0, encoding: .utf8) }
            return .failure(OAuthError.providerError("Token request failed (\(oauthError))", desc))
        }
        return .success(parseTokenResponse(raw, authorizationCode: authorizationCode, state: state))
    }

    private func parseRawResponseData(_ data: Data?) -> [String: Any] {
        guard let data = data, !data.isEmpty else { return [:] }
        if let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            return json
        }
        guard let text = String(data: data, encoding: .utf8) else { return [:] }
        var components = URLComponents()
        components.percentEncodedQuery = text
        var dict: [String: Any] = [:]
        for item in components.queryItems ?? [] {
            dict[item.name] = item.value ?? ""
        }
        return dict
    }
}
