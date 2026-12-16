# @capgo/capacitor-oauth

<a href="https://capgo.app/?ref=plugin_oauth"><img src="https://capgo.app/readme-banner.svg?repo=Cap-go/capacitor-oauth" alt="Capgo - Build Capacitor apps with AI, ship updates instantly" /></a>

<div align="center">
  <p><b>Capgo</b>: push fixes to your Capacitor users in minutes, build signed iOS and Android apps without a Mac, and roll back in one click.</p>
  <h2><a href="https://capgo.app/register/?ref=plugin_oauth">➡️ Get started for free</a></h2>
  <p>14-day unlimited free trial. No credit card required</p>
</div>

> 🤖 **Building with an AI coding agent?** Install [Capgo skills](https://capgo.app/skills/?ref=plugin_oauth) so Claude Code, Codex, Cursor, Copilot, or Gemini CLI know how to install and use `@capgo/capacitor-oauth` in your Capacitor app: `npx skills add Cap-go/capgo-skills`. Then ask your agent: *"Add @capgo/capacitor-oauth to my Capacitor app and wire it up."* [Agent setup guides](https://capgo.app/agents/?ref=plugin_oauth) · [Hosted MCP](https://capgo.app/docs/ai/mcp/?ref=plugin_oauth)

## Built and maintained with AI

We build, improve and fix our plugins with heavy use of AI, so issues usually get fixed in under a day and pull requests get feedback the same day. A human still reviews, tests and merges 50+ pull requests daily.

- Most plugin issues get a fix pull request the same day, often within a couple of hours, and are usually resolved in one to two days.
- Every pull request goes through our AI review system, usually within minutes.
- Our AI pre-checks tests, code review, conventions and security, then a human reviews, tests and merges.
- A human, Martin, reviews, tests and merges 50+ pull requests every day.
- In the last 90 days, 95% of plugin issues were resolved.

[Learn more about how we build with AI](https://capgo.app/docs/plugins/ai-engineering/)

## Overview

`@capgo/capacitor-oauth` is an open-source, production-ready Capacitor 9 plugin for generic **OAuth 2.0** and **OpenID Connect (OIDC)** authentication with **PKCE (S256)** across iOS, Android, and Web.

It is designed as a drop-in open-source alternative to **Ionic Auth Connect** (`@ionic-enterprise/auth`), `@capawesome-team/capacitor-oauth`, and `@capacitor-community/generic-oauth2`, working out of the box with **Okta**, **Auth0**, **Microsoft Entra ID**, **Keycloak**, **AWS Cognito**, and any standard OAuth 2.0 / OIDC identity provider.

### Key Features

- **Native system browsers**: Uses `ASWebAuthenticationSession` (`AuthenticationServices`) on iOS and Android Custom Tabs (`androidx.browser`) on Android (RFC 8252 compliant).
- **PKCE S256 by default**: Cryptographically secure random `code_verifier` and SHA-256 `code_challenge` using `CryptoKit` (iOS), `MessageDigest` (Android), and Web Crypto API (Web).
- **CSRF `state` verification**: Automatically generates and validates opaque `state` values on callback.
- **OIDC Discovery**: Automatically resolves authorization, token, and end-session endpoints from `.well-known/openid-configuration`.
- **Full token lifecycle**: `authenticate()`, `refreshToken()`, `logout()`, and `discoverConfiguration()`.
- **Zero App Store 2.5.2 risks**: Pure typed Swift APIs with no dynamic dispatch or private API usage.

## Compatibility

| Plugin version | Capacitor compatibility | Maintained |
| -------------- | ----------------------- | ---------- |
| v9.\*.\*       | v9.\*.\*                | ✅         |

Capacitor 9 requires Node.js 24+, iOS 16+ (Xcode 27), and Android `minSdk 26` / `compileSdk 37`.

## Install

You can use our AI-Assisted Setup to install the plugin. Add the Capgo skills to your AI tool using the following command:

```bash
npx skills add https://github.com/cap-go/capacitor-skills --skill capacitor-plugins
```

Then use the following prompt:

```text
Use the `capacitor-plugins` skill from `cap-go/capacitor-skills` to install the `@capgo/capacitor-oauth` plugin in my project.
```

If you prefer Manual Setup, install the plugin and sync your native projects:

```bash
npm install @capgo/capacitor-oauth
npx cap sync
```

## Platform Setup

### iOS

No additional `Info.plist` URL scheme registration is required for `ASWebAuthenticationSession` when using a custom redirect scheme (for example `com.example.app://callback`).

- Set `prefersEphemeralWebBrowserSession: true` if you want an isolated session that does not share Safari cookies and skips the iOS SSO consent prompt.
- On iOS 17.4+, HTTPS Universal Link redirect URIs (`https://app.example.com/callback`) are automatically supported via `ASWebAuthenticationSession.Callback.https(host:path:)`.

### Android

Register your redirect URI scheme on `MainActivity` inside `android/app/src/main/AndroidManifest.xml` so Android routes the Custom Tabs redirect back to your app and triggers `handleOnNewIntent`:

```xml
<activity
    android:name=".MainActivity"
    android:launchMode="singleTask"
    android:exported="true">

    <!-- Existing MAIN / LAUNCHER intent-filter -->

    <intent-filter>
        <action android:name="android.intent.action.VIEW" />
        <category android:name="android.intent.category.DEFAULT" />
        <category android:name="android.intent.category.BROWSABLE" />
        <data
            android:scheme="com.example.app"
            android:host="callback" />
    </intent-filter>
</activity>
```

> Make sure `android:launchMode="singleTask"` is set on `MainActivity` so the redirect delivers the callback URI to the existing activity instead of spawning a duplicate instance.

### Web

- Uses the Web Crypto API (`crypto.subtle.digest('SHA-256', ...)`) for PKCE S256 (requires a secure context: `https://` or `http://localhost`).
- Defaults to a centered popup window (`webUsePopup: true`). Set `webUsePopup: false` for a full-page redirect flow (call `OAuth.authenticate(...)` again on your redirect route to complete the code exchange).
- Your identity provider's discovery and token endpoints must allow CORS from your web app origin.

### OIDC discovery checks

On every platform, `discoveryUrl` must use `https`. The discovery document must report an `issuer` that matches the `discoveryUrl` (the URL without `/.well-known/openid-configuration`; a trailing slash is ignored), and every endpoint it lists (`authorization_endpoint`, `token_endpoint`, `end_session_endpoint`, `userinfo_endpoint`, `revocation_endpoint`, `jwks_uri`) must use `https`. Otherwise the call fails with an error and nothing is sent to the listed endpoints. If your provider reports a different issuer than the one in your URL, pass the explicit `authorizationBaseUrl` and `accessTokenEndpoint` instead of `discoveryUrl`.

## Quick Start

```typescript
import { OAuth } from '@capgo/capacitor-oauth';

// 1. Authenticate with OIDC Discovery + PKCE S256
const tokens = await OAuth.authenticate({
  discoveryUrl: 'https://your-domain.okta.com/oauth2/default/.well-known/openid-configuration',
  clientId: 'YOUR_CLIENT_ID',
  redirectUrl: 'com.example.app://callback',
  scope: 'openid profile email offline_access',
  pkceEnabled: true,
});

console.log('Access token:', tokens.accessToken);
console.log('ID token:', tokens.idToken);

// 2. Refresh the access token
if (tokens.refreshToken) {
  const refreshed = await OAuth.refreshToken({
    discoveryUrl: 'https://your-domain.okta.com/oauth2/default/.well-known/openid-configuration',
    clientId: 'YOUR_CLIENT_ID',
    refreshToken: tokens.refreshToken,
  });
  console.log('New access token:', refreshed.accessToken);
}

// 3. Log out of the IdP session
await OAuth.logout({
  discoveryUrl: 'https://your-domain.okta.com/oauth2/default/.well-known/openid-configuration',
  idTokenHint: tokens.idToken,
  postLogoutRedirectUri: 'com.example.app://callback',
});
```

## Provider Configuration Examples

### Okta

```typescript
const result = await OAuth.authenticate({
  discoveryUrl: 'https://dev-123456.okta.com/oauth2/default/.well-known/openid-configuration',
  clientId: '0oa1234567890abcdef',
  redirectUrl: 'com.example.app://callback',
  scope: 'openid profile email offline_access',
});
```

### Auth0

```typescript
const result = await OAuth.authenticate({
  discoveryUrl: 'https://your-tenant.us.auth0.com/.well-known/openid-configuration',
  clientId: 'YOUR_AUTH0_CLIENT_ID',
  redirectUrl: 'com.example.app://callback',
  scope: 'openid profile email offline_access',
  additionalParameters: {
    audience: 'https://api.example.com',
  },
});

// Auth0 logout uses /v2/logout with client_id and returnTo
await OAuth.logout({
  endSessionEndpoint: 'https://your-tenant.us.auth0.com/v2/logout',
  clientId: 'YOUR_AUTH0_CLIENT_ID',
  postLogoutRedirectUri: 'com.example.app://callback',
  additionalParameters: {
    returnTo: 'com.example.app://callback',
  },
});
```

### Microsoft Entra ID (Azure AD)

```typescript
const result = await OAuth.authenticate({
  discoveryUrl: 'https://login.microsoftonline.com/YOUR_TENANT_ID/v2.0/.well-known/openid-configuration',
  clientId: 'YOUR_AZURE_APP_CLIENT_ID',
  redirectUrl: 'msauth.com.example.app://auth',
  scope: 'openid profile email offline_access User.Read',
});
```

### Keycloak

```typescript
const result = await OAuth.authenticate({
  discoveryUrl: 'https://keycloak.example.com/realms/my-realm/.well-known/openid-configuration',
  clientId: 'my-mobile-client',
  redirectUrl: 'com.example.app://callback',
  scope: 'openid profile email offline_access',
});
```

### AWS Cognito

```typescript
const result = await OAuth.authenticate({
  discoveryUrl: 'https://cognito-idp.us-east-1.amazonaws.com/us-east-1_XXXXXXXXX/.well-known/openid-configuration',
  clientId: 'YOUR_COGNITO_APP_CLIENT_ID',
  redirectUrl: 'com.example.app://callback',
  scope: 'openid profile email',
});
```

## Migration Guides

### Migrating from Ionic Auth Connect (`@ionic-enterprise/auth`)

Replace `@ionic-enterprise/auth` with `@capgo/capacitor-oauth` (pair with `@capgo/capacitor-secure-storage` if you also want encrypted Keychain/Keystore token persistence):

```typescript
// Before (@ionic-enterprise/auth)
import { AuthConnect, Auth0Provider } from '@ionic-enterprise/auth';

const provider = new Auth0Provider();
const authResult = await AuthConnect.login(provider, {
  clientId: 'YOUR_CLIENT_ID',
  discoveryUrl: 'https://your-tenant.auth0.com/.well-known/openid-configuration',
  redirectUri: 'com.example.app://callback',
  scope: 'openid profile email offline_access',
  logoutUrl: 'com.example.app://callback',
  audience: 'https://api.example.com',
});
const refreshed = await AuthConnect.refreshSession(provider, authResult);
await AuthConnect.logout(provider, authResult);

// After (@capgo/capacitor-oauth)
import { OAuth } from '@capgo/capacitor-oauth';

const authResult = await OAuth.authenticate({
  clientId: 'YOUR_CLIENT_ID',
  discoveryUrl: 'https://your-tenant.auth0.com/.well-known/openid-configuration',
  redirectUrl: 'com.example.app://callback',
  scope: 'openid profile email offline_access',
  additionalParameters: {
    audience: 'https://api.example.com',
  },
});
const refreshed = await OAuth.refreshToken({
  clientId: 'YOUR_CLIENT_ID',
  discoveryUrl: 'https://your-tenant.auth0.com/.well-known/openid-configuration',
  refreshToken: authResult.refreshToken!,
});
await OAuth.logout({
  discoveryUrl: 'https://your-tenant.auth0.com/.well-known/openid-configuration',
  idTokenHint: authResult.idToken,
  postLogoutRedirectUri: 'com.example.app://callback',
});
```

### Migrating from `@capacitor-community/generic-oauth2`

```typescript
// Before (@capacitor-community/generic-oauth2)
import { GenericOAuth2 } from '@capacitor-community/generic-oauth2';

const response = await GenericOAuth2.authenticate({
  appId: 'YOUR_CLIENT_ID',
  authorizationBaseUrl: 'https://idp.example.com/authorize',
  accessTokenEndpoint: 'https://idp.example.com/token',
  scope: 'openid profile email',
  responseType: 'code',
  pkceEnabled: true,
  ios: { customScheme: 'com.example.app://callback' },
  android: { customScheme: 'com.example.app://callback' },
});

// After (@capgo/capacitor-oauth)
import { OAuth } from '@capgo/capacitor-oauth';

const response = await OAuth.authenticate({
  clientId: 'YOUR_CLIENT_ID',
  authorizationBaseUrl: 'https://idp.example.com/authorize',
  accessTokenEndpoint: 'https://idp.example.com/token',
  redirectUrl: 'com.example.app://callback',
  scope: 'openid profile email',
  responseType: 'code',
  pkceEnabled: true,
});
```

Key option mappings:
- `appId` -> `clientId`
- `ios.customScheme` / `android.customScheme` / `web.redirectUrl` -> unified `redirectUrl`
- `discoveryUrl` is now natively supported across iOS, Android, and Web.

<!-- capgo-related-plugins:start -->
## Related Capgo Plugins

### Need more features? Full-suite Capgo plugins

This plugin is a focused, lightweight package. If you need a broader native feature set in one plugin:

- [`@capgo/capacitor-social-login`](https://github.com/Cap-go/capacitor-social-login) ([docs](https://capgo.app/docs/plugins/social-login/)) — Need more than Generic OAuth 2.0 & OpenID Connect (OIDC) authentication with PKCE, token refresh, and logout across iOS, Android, and Web? `@capgo/capacitor-social-login` includes this plus Native SDK integrations for Google, Apple, Facebook, Twitter/X, Telegram, LinkedIn, TikTok, plus Auth Connect compatibility presets and ID token decoding.

### Complementary Capgo plugins

- [`@capgo/capacitor-passkey`](https://github.com/Cap-go/capacitor-passkey) ([docs](https://capgo.app/docs/plugins/passkey/)) — Combine OIDC/OAuth 2.0 (`capacitor-oauth`) with passwordless WebAuthn Passkeys (`capacitor-passkey`).
- [`@capgo/capacitor-firebase`](https://github.com/Cap-go/capacitor-firebase) ([docs](https://capgo.app/docs/plugins/firebase-app/)) — Generic OAuth 2.0 / OIDC PKCE login without Firebase Auth. Use for Okta/Auth0/Entra ID/Keycloak/Cognito without Firebase.
<!-- capgo-related-plugins:end -->

## API

<docgen-index>

* [`authenticate(...)`](#authenticate)
* [`refreshToken(...)`](#refreshtoken)
* [`logout(...)`](#logout)
* [`discoverConfiguration(...)`](#discoverconfiguration)
* [`getPluginVersion()`](#getpluginversion)
* [Interfaces](#interfaces)
* [Type Aliases](#type-aliases)

</docgen-index>

<docgen-api>
<!--Update the source file JSDoc comments and rerun docgen to update the docs below-->

Generic OAuth 2.0 and OpenID Connect (OIDC) authentication plugin with PKCE (S256).

### authenticate(...)

```typescript
authenticate(options: AuthenticateOptions) => Promise<AuthenticateResult>
```

Start an OAuth 2.0 / OIDC authentication flow using `ASWebAuthenticationSession` on iOS,
Android Custom Tabs on Android, or Web Crypto PKCE popup/redirect on Web.

| Param         | Type                                                                |
| ------------- | ------------------------------------------------------------------- |
| **`options`** | <code><a href="#authenticateoptions">AuthenticateOptions</a></code> |

**Returns:** <code>Promise&lt;<a href="#authenticateresult">AuthenticateResult</a>&gt;</code>

--------------------


### refreshToken(...)

```typescript
refreshToken(options: RefreshTokenOptions) => Promise<AuthenticateResult>
```

Exchange a refresh token for a fresh access token against the OAuth 2.0 token endpoint.

| Param         | Type                                                                |
| ------------- | ------------------------------------------------------------------- |
| **`options`** | <code><a href="#refreshtokenoptions">RefreshTokenOptions</a></code> |

**Returns:** <code>Promise&lt;<a href="#authenticateresult">AuthenticateResult</a>&gt;</code>

--------------------


### logout(...)

```typescript
logout(options: LogoutOptions) => Promise<void>
```

End the user's identity provider session by opening the `end_session_endpoint`
in the native authentication browser session.

| Param         | Type                                                    |
| ------------- | ------------------------------------------------------- |
| **`options`** | <code><a href="#logoutoptions">LogoutOptions</a></code> |

--------------------


### discoverConfiguration(...)

```typescript
discoverConfiguration(options: DiscoverConfigurationOptions) => Promise<OidcDiscoveryDocument>
```

Fetch and parse an OpenID Connect `.well-known/openid-configuration` document.

| Param         | Type                                                                                  |
| ------------- | ------------------------------------------------------------------------------------- |
| **`options`** | <code><a href="#discoverconfigurationoptions">DiscoverConfigurationOptions</a></code> |

**Returns:** <code>Promise&lt;<a href="#oidcdiscoverydocument">OidcDiscoveryDocument</a>&gt;</code>

--------------------


### getPluginVersion()

```typescript
getPluginVersion() => Promise<PluginVersionResult>
```

Return the platform implementation version identifier.

**Returns:** <code>Promise&lt;<a href="#pluginversionresult">PluginVersionResult</a>&gt;</code>

--------------------


### Interfaces


#### AuthenticateResult

Result returned from `authenticate()` and `refreshToken()`.

| Prop                    | Type                                                             | Description                                                                                                                            |
| ----------------------- | ---------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| **`accessToken`**       | <code>string</code>                                              | OAuth 2.0 access token issued by the authorization server. May be an empty string if no token exchange was performed (code-only flow). |
| **`refreshToken`**      | <code>string</code>                                              | Refresh token issued by the authorization server, if granted.                                                                          |
| **`idToken`**           | <code>string</code>                                              | OpenID Connect ID token (JWT), if `openid` scope was granted.                                                                          |
| **`tokenType`**         | <code>string</code>                                              | Token type returned by the authorization server (typically `Bearer`).                                                                  |
| **`expiresIn`**         | <code>number</code>                                              | Access token lifetime in seconds, if returned by the authorization server.                                                             |
| **`scope`**             | <code>string</code>                                              | Granted scope string returned by the authorization server.                                                                             |
| **`authorizationCode`** | <code>string</code>                                              | Authorization code received from the authorization endpoint.                                                                           |
| **`state`**             | <code>string</code>                                              | State parameter returned from the authorization redirect.                                                                              |
| **`rawResponse`**       | <code><a href="#record">Record</a>&lt;string, unknown&gt;</code> | Raw JSON response payload from the token endpoint (or redirect parameters if no token exchange occurred).                              |


#### AuthenticateOptions

Options for initiating an OAuth 2.0 / OpenID Connect (OIDC) authentication flow.

| Prop                                    | Type                                                            | Description                                                                                                                                                                                                                                                                                              | Default             |
| --------------------------------------- | --------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------- |
| **`discoveryUrl`**                      | <code>string</code>                                             | OIDC discovery URL (for example `https://issuer.example.com/.well-known/openid-configuration` or the issuer base URL `https://issuer.example.com`). When provided, `authorizationBaseUrl` and `accessTokenEndpoint` are automatically resolved from the discovery document unless explicitly overridden. |                     |
| **`authorizationBaseUrl`**              | <code>string</code>                                             | OAuth 2.0 authorization endpoint URL. Required when `discoveryUrl` is not provided.                                                                                                                                                                                                                      |                     |
| **`accessTokenEndpoint`**               | <code>string</code>                                             | OAuth 2.0 token endpoint URL used to exchange the authorization code for tokens. If omitted and `discoveryUrl` is provided, the discovered `token_endpoint` is used. If neither is available, `authenticate()` resolves with `authorizationCode` without exchanging it.                                  |                     |
| **`clientId`**                          | <code>string</code>                                             | OAuth 2.0 client identifier issued by the identity provider.                                                                                                                                                                                                                                             |                     |
| **`clientSecret`**                      | <code>string</code>                                             | Optional OAuth 2.0 client secret for confidential clients. Public mobile and SPA clients should rely on PKCE (`pkceEnabled: true`) instead of embedding a secret.                                                                                                                                        |                     |
| **`redirectUrl`**                       | <code>string</code>                                             | Redirect URI registered with the OAuth 2.0 provider (for example `com.example.app://callback` on iOS/Android or `https://app.example.com/callback` on Web).                                                                                                                                              |                     |
| **`scope`**                             | <code>string</code>                                             | Space-separated list of OAuth 2.0 / OIDC scopes (for example `openid profile email offline_access`).                                                                                                                                                                                                     |                     |
| **`responseType`**                      | <code>string</code>                                             | OAuth 2.0 response type.                                                                                                                                                                                                                                                                                 | <code>'code'</code> |
| **`pkceEnabled`**                       | <code>boolean</code>                                            | Enable Proof Key for Code Exchange (PKCE) with `S256` code challenge method.                                                                                                                                                                                                                             | <code>true</code>   |
| **`state`**                             | <code>string</code>                                             | Custom opaque CSRF `state` value. When omitted, a cryptographically random state value is generated and verified automatically.                                                                                                                                                                          |                     |
| **`additionalParameters`**              | <code><a href="#record">Record</a>&lt;string, string&gt;</code> | Additional query parameters appended to the authorization URL (for example `{ prompt: 'login', audience: 'https://api.example.com', login_hint: 'user@example.com' }`).                                                                                                                                  |                     |
| **`additionalTokenParameters`**         | <code><a href="#record">Record</a>&lt;string, string&gt;</code> | Additional form parameters sent to the token endpoint when exchanging the authorization code.                                                                                                                                                                                                            |                     |
| **`prefersEphemeralWebBrowserSession`** | <code>boolean</code>                                            | iOS only. Sets `ASWebAuthenticationSession.prefersEphemeralWebBrowserSession`. When `true`, the authentication session uses an ephemeral browser context that does not share cookies with Safari and suppresses the system SSO consent alert.                                                            | <code>false</code>  |
| **`webUsePopup`**                       | <code>boolean</code>                                            | Web only. When `true`, opens the authorization URL in a popup window; when `false`, performs a full-page redirect and completes the exchange when `authenticate()` is invoked on the redirect callback page.                                                                                             | <code>true</code>   |
| **`webPopupWidth`**                     | <code>number</code>                                             | Web only. Width of the OAuth popup window in pixels.                                                                                                                                                                                                                                                     | <code>500</code>    |
| **`webPopupHeight`**                    | <code>number</code>                                             | Web only. Height of the OAuth popup window in pixels.                                                                                                                                                                                                                                                    | <code>650</code>    |


#### RefreshTokenOptions

Options for refreshing an access token using a refresh token.

| Prop                       | Type                                                            | Description                                                                                |
| -------------------------- | --------------------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| **`refreshToken`**         | <code>string</code>                                             | Refresh token previously issued by the authorization server.                               |
| **`accessTokenEndpoint`**  | <code>string</code>                                             | OAuth 2.0 token endpoint URL. Required when `discoveryUrl` is not provided.                |
| **`discoveryUrl`**         | <code>string</code>                                             | OIDC discovery URL used to resolve `token_endpoint` when `accessTokenEndpoint` is omitted. |
| **`clientId`**             | <code>string</code>                                             | OAuth 2.0 client identifier.                                                               |
| **`clientSecret`**         | <code>string</code>                                             | Optional OAuth 2.0 client secret for confidential clients.                                 |
| **`scope`**                | <code>string</code>                                             | Optional space-separated list of scopes to request when refreshing the token.              |
| **`additionalParameters`** | <code><a href="#record">Record</a>&lt;string, string&gt;</code> | Additional form parameters sent to the token endpoint.                                     |


#### LogoutOptions

Options for ending an OIDC / OAuth 2.0 session in the system authentication browser.

| Prop                                    | Type                                                            | Description                                                                                          | Default            |
| --------------------------------------- | --------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------- | ------------------ |
| **`endSessionEndpoint`**                | <code>string</code>                                             | OIDC `end_session_endpoint` URL. Required when `discoveryUrl` is not provided.                       |                    |
| **`discoveryUrl`**                      | <code>string</code>                                             | OIDC discovery URL used to resolve `end_session_endpoint` when `endSessionEndpoint` is omitted.      |                    |
| **`idTokenHint`**                       | <code>string</code>                                             | Previously issued ID token sent as `id_token_hint`.                                                  |                    |
| **`postLogoutRedirectUri`**             | <code>string</code>                                             | Redirect URI sent as `post_logout_redirect_uri` and used as the native callback URL scheme.          |                    |
| **`clientId`**                          | <code>string</code>                                             | Optional OAuth 2.0 client identifier sent as `client_id`.                                            |                    |
| **`state`**                             | <code>string</code>                                             | Optional opaque `state` parameter sent to the end-session endpoint.                                  |                    |
| **`additionalParameters`**              | <code><a href="#record">Record</a>&lt;string, string&gt;</code> | Additional query parameters appended to the logout URL (for example `{ returnTo: '...' }` on Auth0). |                    |
| **`prefersEphemeralWebBrowserSession`** | <code>boolean</code>                                            | iOS only. Sets `ASWebAuthenticationSession.prefersEphemeralWebBrowserSession`.                       | <code>false</code> |


#### OidcDiscoveryDocument

Parsed OpenID Connect discovery metadata (`.well-known/openid-configuration`).

| Prop                        | Type                                                             | Description                                                         |
| --------------------------- | ---------------------------------------------------------------- | ------------------------------------------------------------------- |
| **`issuer`**                | <code>string</code>                                              | OpenID Connect issuer identifier URL.                               |
| **`authorizationEndpoint`** | <code>string</code>                                              | Authorization endpoint URL (`authorization_endpoint`).              |
| **`tokenEndpoint`**         | <code>string</code>                                              | Token endpoint URL (`token_endpoint`).                              |
| **`endSessionEndpoint`**    | <code>string</code>                                              | End-session (logout) endpoint URL (`end_session_endpoint`).         |
| **`userinfoEndpoint`**      | <code>string</code>                                              | UserInfo endpoint URL (`userinfo_endpoint`).                        |
| **`revocationEndpoint`**    | <code>string</code>                                              | Token revocation endpoint URL (`revocation_endpoint`).              |
| **`jwksUri`**               | <code>string</code>                                              | JSON Web Key Set URL (`jwks_uri`).                                  |
| **`rawDocument`**           | <code><a href="#record">Record</a>&lt;string, unknown&gt;</code> | Full raw discovery JSON document returned by the identity provider. |


#### DiscoverConfigurationOptions

Options for fetching an OpenID Connect discovery document.

| Prop               | Type                | Description                                                                          |
| ------------------ | ------------------- | ------------------------------------------------------------------------------------ |
| **`discoveryUrl`** | <code>string</code> | Discovery URL pointing to `/.well-known/openid-configuration` or an issuer base URL. |


#### PluginVersionResult

Plugin version payload.

| Prop          | Type                | Description                                                 |
| ------------- | ------------------- | ----------------------------------------------------------- |
| **`version`** | <code>string</code> | Version identifier returned by the platform implementation. |


### Type Aliases


#### Record

Construct a type with a set of properties K of type T

<code>{ [P in K]: T; }</code>

</docgen-api>
