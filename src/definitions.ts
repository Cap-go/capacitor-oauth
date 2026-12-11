/**
 * Options for initiating an OAuth 2.0 / OpenID Connect (OIDC) authentication flow.
 */
export interface AuthenticateOptions {
  /**
   * OIDC discovery URL (for example `https://issuer.example.com/.well-known/openid-configuration`
   * or the issuer base URL `https://issuer.example.com`).
   *
   * When provided, `authorizationBaseUrl` and `accessTokenEndpoint` are automatically resolved
   * from the discovery document unless explicitly overridden.
   */
  discoveryUrl?: string;

  /**
   * OAuth 2.0 authorization endpoint URL.
   * Required when `discoveryUrl` is not provided.
   */
  authorizationBaseUrl?: string;

  /**
   * OAuth 2.0 token endpoint URL used to exchange the authorization code for tokens.
   *
   * If omitted and `discoveryUrl` is provided, the discovered `token_endpoint` is used.
   * If neither is available, `authenticate()` resolves with `authorizationCode` without exchanging it.
   */
  accessTokenEndpoint?: string;

  /**
   * OAuth 2.0 client identifier issued by the identity provider.
   */
  clientId: string;

  /**
   * Optional OAuth 2.0 client secret for confidential clients.
   * Public mobile and SPA clients should rely on PKCE (`pkceEnabled: true`) instead of embedding a secret.
   */
  clientSecret?: string;

  /**
   * Redirect URI registered with the OAuth 2.0 provider
   * (for example `com.example.app://callback` on iOS/Android or `https://app.example.com/callback` on Web).
   */
  redirectUrl: string;

  /**
   * Space-separated list of OAuth 2.0 / OIDC scopes (for example `openid profile email offline_access`).
   */
  scope?: string;

  /**
   * OAuth 2.0 response type.
   *
   * @default 'code'
   */
  responseType?: string;

  /**
   * Enable Proof Key for Code Exchange (PKCE) with `S256` code challenge method.
   *
   * @default true
   */
  pkceEnabled?: boolean;

  /**
   * Custom opaque CSRF `state` value.
   * When omitted, a cryptographically random state value is generated and verified automatically.
   */
  state?: string;

  /**
   * Additional query parameters appended to the authorization URL
   * (for example `{ prompt: 'login', audience: 'https://api.example.com', login_hint: 'user@example.com' }`).
   */
  additionalParameters?: Record<string, string>;

  /**
   * Additional form parameters sent to the token endpoint when exchanging the authorization code.
   */
  additionalTokenParameters?: Record<string, string>;

  /**
   * iOS only. Sets `ASWebAuthenticationSession.prefersEphemeralWebBrowserSession`.
   *
   * When `true`, the authentication session uses an ephemeral browser context that does not share
   * cookies with Safari and suppresses the system SSO consent alert.
   *
   * @default false
   */
  prefersEphemeralWebBrowserSession?: boolean;

  /**
   * Web only. When `true`, opens the authorization URL in a popup window; when `false`,
   * performs a full-page redirect and completes the exchange when `authenticate()` is invoked
   * on the redirect callback page.
   *
   * @default true
   */
  webUsePopup?: boolean;

  /**
   * Web only. Width of the OAuth popup window in pixels.
   *
   * @default 500
   */
  webPopupWidth?: number;

  /**
   * Web only. Height of the OAuth popup window in pixels.
   *
   * @default 650
   */
  webPopupHeight?: number;
}

/**
 * Result returned from `authenticate()` and `refreshToken()`.
 */
export interface AuthenticateResult {
  /**
   * OAuth 2.0 access token issued by the authorization server.
   * May be an empty string if no token exchange was performed (code-only flow).
   */
  accessToken: string;

  /**
   * Refresh token issued by the authorization server, if granted.
   */
  refreshToken?: string;

  /**
   * OpenID Connect ID token (JWT), if `openid` scope was granted.
   */
  idToken?: string;

  /**
   * Token type returned by the authorization server (typically `Bearer`).
   */
  tokenType?: string;

  /**
   * Access token lifetime in seconds, if returned by the authorization server.
   */
  expiresIn?: number;

  /**
   * Granted scope string returned by the authorization server.
   */
  scope?: string;

  /**
   * Authorization code received from the authorization endpoint.
   */
  authorizationCode?: string;

  /**
   * State parameter returned from the authorization redirect.
   */
  state?: string;

  /**
   * Raw JSON response payload from the token endpoint (or redirect parameters if no token exchange occurred).
   */
  rawResponse?: Record<string, unknown>;
}

/**
 * Options for refreshing an access token using a refresh token.
 */
export interface RefreshTokenOptions {
  /**
   * Refresh token previously issued by the authorization server.
   */
  refreshToken: string;

  /**
   * OAuth 2.0 token endpoint URL.
   * Required when `discoveryUrl` is not provided.
   */
  accessTokenEndpoint?: string;

  /**
   * OIDC discovery URL used to resolve `token_endpoint` when `accessTokenEndpoint` is omitted.
   */
  discoveryUrl?: string;

  /**
   * OAuth 2.0 client identifier.
   */
  clientId: string;

  /**
   * Optional OAuth 2.0 client secret for confidential clients.
   */
  clientSecret?: string;

  /**
   * Optional space-separated list of scopes to request when refreshing the token.
   */
  scope?: string;

  /**
   * Additional form parameters sent to the token endpoint.
   */
  additionalParameters?: Record<string, string>;
}

/**
 * Options for ending an OIDC / OAuth 2.0 session in the system authentication browser.
 */
export interface LogoutOptions {
  /**
   * OIDC `end_session_endpoint` URL.
   * Required when `discoveryUrl` is not provided.
   */
  endSessionEndpoint?: string;

  /**
   * OIDC discovery URL used to resolve `end_session_endpoint` when `endSessionEndpoint` is omitted.
   */
  discoveryUrl?: string;

  /**
   * Previously issued ID token sent as `id_token_hint`.
   */
  idTokenHint?: string;

  /**
   * Redirect URI sent as `post_logout_redirect_uri` and used as the native callback URL scheme.
   */
  postLogoutRedirectUri?: string;

  /**
   * Optional OAuth 2.0 client identifier sent as `client_id`.
   */
  clientId?: string;

  /**
   * Optional opaque `state` parameter sent to the end-session endpoint.
   */
  state?: string;

  /**
   * Additional query parameters appended to the logout URL (for example `{ returnTo: '...' }` on Auth0).
   */
  additionalParameters?: Record<string, string>;

  /**
   * iOS only. Sets `ASWebAuthenticationSession.prefersEphemeralWebBrowserSession`.
   *
   * @default false
   */
  prefersEphemeralWebBrowserSession?: boolean;
}

/**
 * Options for fetching an OpenID Connect discovery document.
 */
export interface DiscoverConfigurationOptions {
  /**
   * Discovery URL pointing to `/.well-known/openid-configuration` or an issuer base URL.
   */
  discoveryUrl: string;
}

/**
 * Parsed OpenID Connect discovery metadata (`.well-known/openid-configuration`).
 */
export interface OidcDiscoveryDocument {
  /**
   * OpenID Connect issuer identifier URL.
   */
  issuer: string;

  /**
   * Authorization endpoint URL (`authorization_endpoint`).
   */
  authorizationEndpoint: string;

  /**
   * Token endpoint URL (`token_endpoint`).
   */
  tokenEndpoint?: string;

  /**
   * End-session (logout) endpoint URL (`end_session_endpoint`).
   */
  endSessionEndpoint?: string;

  /**
   * UserInfo endpoint URL (`userinfo_endpoint`).
   */
  userinfoEndpoint?: string;

  /**
   * Token revocation endpoint URL (`revocation_endpoint`).
   */
  revocationEndpoint?: string;

  /**
   * JSON Web Key Set URL (`jwks_uri`).
   */
  jwksUri?: string;

  /**
   * Full raw discovery JSON document returned by the identity provider.
   */
  rawDocument?: Record<string, unknown>;
}

/**
 * Plugin version payload.
 */
export interface PluginVersionResult {
  /**
   * Version identifier returned by the platform implementation.
   */
  version: string;
}

/**
 * Generic OAuth 2.0 and OpenID Connect (OIDC) authentication plugin with PKCE (S256).
 */
export interface OAuthPlugin {
  /**
   * Start an OAuth 2.0 / OIDC authentication flow using `ASWebAuthenticationSession` on iOS,
   * Android Custom Tabs on Android, or Web Crypto PKCE popup/redirect on Web.
   */
  authenticate(options: AuthenticateOptions): Promise<AuthenticateResult>;

  /**
   * Exchange a refresh token for a fresh access token against the OAuth 2.0 token endpoint.
   */
  refreshToken(options: RefreshTokenOptions): Promise<AuthenticateResult>;

  /**
   * End the user's identity provider session by opening the `end_session_endpoint`
   * in the native authentication browser session.
   */
  logout(options: LogoutOptions): Promise<void>;

  /**
   * Fetch and parse an OpenID Connect `.well-known/openid-configuration` document.
   */
  discoverConfiguration(options: DiscoverConfigurationOptions): Promise<OidcDiscoveryDocument>;

  /**
   * Return the platform implementation version identifier.
   */
  getPluginVersion(): Promise<PluginVersionResult>;
}
